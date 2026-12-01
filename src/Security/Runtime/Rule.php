<?php

declare(strict_types=1);

namespace SiloKit\Security\Runtime;

use SiloKit\Contracts\Money\Money;
use SiloKit\Contracts\Security\FreezeScope;

/**
 * A runtime detection rule. Velocity: more than $limit signals with the same $countBy value within
 * $windowSeconds. Amount: a single signal whose amount exceeds $amountOver. The response is the most
 * Sniffer Dog may do; Puppy mode only reports.
 */
final class Rule
{
    public const REPORT = 'report';
    public const BLOCK = 'block';
    public const REQUIRE_APPROVAL = 'require_approval';
    public const FREEZE = 'freeze';

    private function __construct(
        public readonly string $id,
        public readonly string $signal,
        public readonly string $severity,
        public readonly string $response,
        public readonly string $summary,
        public readonly ?string $countBy = null,
        public readonly ?int $limit = null,
        public readonly ?int $windowSeconds = null,
        public readonly ?Money $amountOver = null,
        public readonly ?FreezeScope $freezeScope = null,
        public readonly ?string $freezeTarget = null,
        public readonly ?int $lockSeconds = null,
        /** @var list<string> */
        public readonly array $distinctBy = [],
    ) {
    }

    /** $lockSeconds: once triggered, keep triggering for this long even after the window slides (smell 4: "lock 30 min"). */
    public static function velocity(string $id, string $signal, string $countBy, int $limit, int $windowSeconds, string $severity, string $response, string $summary, ?FreezeScope $freezeScope = null, ?string $freezeTarget = null, ?int $lockSeconds = null): self
    {
        if ($limit < 1 || $windowSeconds < 1 || ($lockSeconds !== null && $lockSeconds < 1)) {
            throw new \InvalidArgumentException('Velocity rules need a positive limit, window and lock.');
        }

        return self::make($id, $signal, $severity, $response, $summary, $countBy, $limit, $windowSeconds, null, $freezeScope, $freezeTarget, $lockSeconds);
    }

    /**
     * Distinct: one $countBy value seen with more than $limit distinct values of EVERY attribute in
     * $distinctBy within $windowSeconds (smell 2: a token reused from another address AND device).
     *
     * @param list<string> $distinctBy
     */
    public static function distinct(string $id, string $signal, string $countBy, array $distinctBy, int $limit, int $windowSeconds, string $severity, string $response, string $summary): self
    {
        if ($distinctBy === [] || !array_is_list($distinctBy) || \in_array($countBy, $distinctBy, true) || $limit < 1 || $windowSeconds < 1) {
            throw new \InvalidArgumentException('Distinct rules need attributes other than the counted one, a positive limit and window.');
        }

        return self::make($id, $signal, $severity, $response, $summary, $countBy, $limit, $windowSeconds, null, null, null, null, $distinctBy);
    }

    /** Seconds any counter key of this rule must be kept. */
    public function retentionSeconds(): int
    {
        return max($this->windowSeconds ?? 0, $this->lockSeconds ?? 0);
    }

    public static function amount(string $id, string $signal, Money $over, string $severity, string $response, string $summary): self
    {
        return self::make($id, $signal, $severity, $response, $summary, null, null, null, $over, null, null);
    }

    private static function make(string $id, string $signal, string $severity, string $response, string $summary, ?string $countBy, ?int $limit, ?int $window, ?Money $over, ?FreezeScope $scope, ?string $target, ?int $lock = null, array $distinctBy = []): self
    {
        if (!\in_array($response, [self::REPORT, self::BLOCK, self::REQUIRE_APPROVAL, self::FREEZE], true)) {
            throw new \InvalidArgumentException("Unknown response '{$response}'.");
        }
        if ($response === self::FREEZE && (!\in_array($scope, [FreezeScope::Account, FreezeScope::Wallet, FreezeScope::Order], true) || $target === null)) {
            // Spec 10.2: rules freeze accounts, wallets and orders; Silo freezes need a predefined critical threat.
            throw new \InvalidArgumentException('Rule freezes target an account, wallet or order attribute.');
        }

        return new self($id, $signal, $severity, $response, $summary, $countBy, $limit, $window, $over, $scope, $target, $lock, $distinctBy);
    }
}
