<?php

declare(strict_types=1);

namespace SiloKit\Security\Emergency;

use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Time\Timestamp;
use SiloKit\Security\Freeze\FreezeService;

/**
 * Attack Dog: emergency containment (spec 10.1). A response is a set of granular targets (accounts,
 * wallets, orders, Silos, the platform), so platform-wide shutdown is never the only option. Every
 * target goes through the freeze authority rules (10.2): the actor freezes only what it may, and each
 * freeze is audited. Freezes are emergency freezes (mode attack_dog), so lifting them needs strong
 * MFA (FreezeService). Partial containment beats none: targets the actor may not freeze are
 * reported, never silently dropped, and the rest still apply. Responders are always alerted; an
 * alert outage never undoes or blocks containment (Sniffer Dog must not block its own response).
 */
final class AttackDog
{
    public const MAX_TARGETS = 500;

    public function __construct(
        private readonly FreezeService $freezes,
        private readonly Alerter $alerter,
    ) {
    }

    /** @param list<Target> $targets @param list<string> $evidenceRefs */
    public function contain(
        SiloContext $actor,
        array $targets,
        string $reason,
        array $evidenceRefs,
        Timestamp $reviewDeadline,
        ?string $ruleId = null,
        bool $predefinedCriticalThreat = false,
        ?string $escalationRef = null,
    ): Containment {
        if ($targets === [] || \count($targets) > self::MAX_TARGETS || !array_is_list($targets)
            || array_filter($targets, static fn ($t): bool => !$t instanceof Target) !== []) {
            throw new SiloKitException(ErrorCode::ValidationFailed, 'Containment needs 1–' . self::MAX_TARGETS . ' targets.');
        }
        $emergency = $this->freezes->emergency();
        $applied = $refused = [];
        foreach ($targets as $t) {
            try {
                $applied[] = $emergency->freeze($actor, $t->scope, $t->targetRef, $reason, $evidenceRefs, $reviewDeadline,
                    $t->subjectPrincipalIds, $ruleId, $predefinedCriticalThreat, $escalationRef, $t->inSilo);
            } catch (SiloKitException $e) {
                if ($e->errorCode === ErrorCode::AuditUnavailable && $applied === []) {
                    throw $e; // nothing applied yet and nothing can be audited: refuse loudly
                }
                $refused[] = ['target' => $t, 'code' => $e->errorCode];
            }
        }

        try {
            $alertRef = $this->alerter->alert('attack_dog.containment', [
                'actor' => $actor->principal->id()->value,
                'silo_id' => $actor->siloId->value,
                'reason' => $reason,
                'freeze_ids' => array_column($applied, 'freeze_id'),
                'refused' => array_map(static fn (array $r): array => ['scope' => $r['target']->scope->value, 'code' => $r['code']->value], $refused),
            ]);
        } catch (\Throwable) {
            $alertRef = null;
        }

        return new Containment($applied, $refused, $alertRef);
    }
}
