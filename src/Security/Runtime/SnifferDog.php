<?php

declare(strict_types=1);

namespace SiloKit\Security\Runtime;

use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Security\FreezeCheck;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Contracts\Time\Timestamp;
use SiloKit\Security\Freeze\FreezeService;
use SiloKit\Security\Inspection\Finding;
use SiloKit\Security\Mode;

/**
 * Runtime threat detection (spec 10; v12 smells). observe() counts every matching rule, records
 * findings and returns a verdict. Puppy reports only. Guard Dog and Attack Dog block, require approval,
 * or freeze through FreezeService as the Silo's own Sniffer Dog principal, so freeze authority
 * (spec 10.2) applies to rules too. Counted values are hashed: no phone, address or id is stored or
 * reported in clear.
 */
final class SnifferDog
{
    private const RANK = [Verdict::ALLOW => 0, Verdict::REQUIRE_APPROVAL => 1, Verdict::BLOCK => 2];

    /**
     * @param list<Rule> $rules
     * @param \Closure(SiloId): SiloContext $snifferIn the Silo's Sniffer Dog service-principal context
     * @param (\Closure(Finding): void)|null $report where findings go (alerting, audit, dashboards)
     */
    public function __construct(
        private readonly array $rules,
        private readonly WindowCounter $counter,
        private readonly FreezeService $freezes,
        private readonly FreezeCheck $freezeCheck,
        private readonly \Closure $snifferIn,
        private readonly Clock $clock,
        private readonly Mode $mode,
        private readonly ?\Closure $report = null,
    ) {
    }

    public function observe(Signal $signal): Verdict
    {
        $now = $this->clock->now();
        $decision = Verdict::ALLOW;
        $findings = [];
        $freezeIds = [];

        foreach ($this->rules as $rule) {
            if ($rule->signal !== $signal->type || !$this->triggered($rule, $signal, $now)) {
                continue;
            }
            $finding = new Finding('runtime', $rule->severity, "runtime.{$rule->id}", $rule->summary, $this->location($rule, $signal));
            $findings[] = $finding;
            if ($this->report !== null) {
                ($this->report)($finding);
            }
            if ($this->mode === Mode::Puppy) {
                continue; // report, never act
            }

            $response = match ($rule->response) {
                Rule::BLOCK => Verdict::BLOCK,
                Rule::REQUIRE_APPROVAL => Verdict::REQUIRE_APPROVAL,
                Rule::FREEZE => $this->freeze($rule, $signal, $now, $freezeIds),
                default => Verdict::ALLOW,
            };
            if (self::RANK[$response] > self::RANK[$decision]) {
                $decision = $response;
            }
        }

        return new Verdict($decision, $findings, $freezeIds);
    }

    private function triggered(Rule $rule, Signal $signal, Timestamp $now): bool
    {
        if ($rule->amountOver !== null) {
            if ($signal->amount === null) {
                return false;
            }
            // A different currency can't be compared to the threshold: ask for approval.
            return !$signal->amount->currency->equals($rule->amountOver->currency) || $signal->amount->minor > $rule->amountOver->minor;
        }
        $value = $signal->attributes[$rule->countBy] ?? null;
        if ($value === null || $value === '') {
            return false;
        }
        if ($rule->distinctBy !== []) {
            return $this->distinct($rule, $signal, $value, $now->value);
        }

        $over = $this->counter->hit(self::key($rule, $signal, $value), $rule->windowSeconds, $now->value) > $rule->limit;
        if ($rule->lockSeconds === null) {
            return $over;
        }
        $lock = self::key($rule, $signal, "lock|{$value}");
        if ($over) {
            $this->counter->hit($lock, $rule->lockSeconds, $now->value); // (re)starts the lock

            return true;
        }

        return $this->counter->count($lock, $rule->lockSeconds, $now->value) > 0;
    }

    /** Every distinctBy attribute must have more than $limit distinct values for this counted value. */
    private function distinct(Rule $rule, Signal $signal, string $value, \DateTimeImmutable $now): bool
    {
        $over = true;
        foreach ($rule->distinctBy as $attribute) {
            $seen = $signal->attributes[$attribute] ?? null;
            if ($seen === null || $seen === '') {
                return false; // can't tell; the catalog makes these attributes mandatory
            }
            $sighting = self::key($rule, $signal, "{$value}|{$attribute}|{$seen}");
            $isNew = $this->counter->count($sighting, $rule->windowSeconds, $now) === 0;
            $this->counter->hit($sighting, $rule->windowSeconds, $now);
            $distinctKey = self::key($rule, $signal, "{$value}|{$attribute}");
            $distinct = $isNew ? $this->counter->hit($distinctKey, $rule->windowSeconds, $now) : $this->counter->count($distinctKey, $rule->windowSeconds, $now);
            if ($distinct <= $rule->limit) {
                $over = false; // keep going: every attribute's sighting must still be recorded
            }
        }

        return $over;
    }

    /** @param list<string> $freezeIds */
    private function freeze(Rule $rule, Signal $signal, Timestamp $now, array &$freezeIds): string
    {
        $target = $signal->attributes[$rule->freezeTarget] ?? null;
        if ($signal->siloId === null || $target === null || $target === '') {
            return Verdict::BLOCK; // can't freeze precisely; still stop this action
        }
        try {
            $sniffer = ($this->snifferIn)($signal->siloId);
            if ($this->freezeCheck->blockingFreeze($sniffer, $rule->freezeScope, $target) === null) {
                $freeze = $this->freezes->freeze($sniffer, $rule->freezeScope, $target, $rule->summary,
                    ["runtime.{$rule->id}", 'key:' . substr(self::key($rule, $signal, (string) ($signal->attributes[$rule->countBy] ?? '')), 0, 23)],
                    Timestamp::fromDateTime($now->value->modify('+1 hour')), [$target], $rule->id);
                if ($freeze !== null) {
                    $freezeIds[] = $freeze['freeze_id'];
                }
            }
        } catch (\Throwable) {
            // The freeze couldn't be recorded; the action is still blocked (fail closed).
        }

        return Verdict::BLOCK;
    }

    private static function key(Rule $rule, Signal $signal, string $value): string
    {
        return 'sha256:' . hash('sha256', "{$rule->id}|" . ($signal->siloId?->value ?? 'hub') . "|{$value}");
    }

    private function location(Rule $rule, Signal $signal): string
    {
        return ($signal->siloId?->value ?? 'hub') . ($rule->countBy !== null ? " by {$rule->countBy}" : " {$signal->type}");
    }
}
