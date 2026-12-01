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
    ) {
    }

    public static function velocity(string $id, string $signal, string $countBy, int $limit, int $windowSeconds, string $severity, string $response, string $summary, ?FreezeScope $freezeScope = null, ?string $freezeTarget = null): self
    {
        if ($limit < 1 || $windowSeconds < 1) {
            throw new \InvalidArgumentException('Velocity rules need a positive limit and window.');
        }

        return self::make($id, $signal, $severity, $response, $summary, $countBy, $limit, $windowSeconds, null, $freezeScope, $freezeTarget);
    }

    public static function amount(string $id, string $signal, Money $over, string $severity, string $response, string $summary): self
    {
        return self::make($id, $signal, $severity, $response, $summary, null, null, null, $over, null, null);
    }

    private static function make(string $id, string $signal, string $severity, string $response, string $summary, ?string $countBy, ?int $limit, ?int $window, ?Money $over, ?FreezeScope $scope, ?string $target): self
    {
        if (!\in_array($response, [self::REPORT, self::BLOCK, self::REQUIRE_APPROVAL, self::FREEZE], true)) {
            throw new \InvalidArgumentException("Unknown response '{$response}'.");
        }
        if ($response === self::FREEZE && (!\in_array($scope, [FreezeScope::Account, FreezeScope::Wallet, FreezeScope::Order], true) || $target === null)) {
            // Spec 10.2: rules freeze accounts, wallets and orders; Silo freezes need a predefined critical threat.
            throw new \InvalidArgumentException('Rule freezes target an account, wallet or order attribute.');
        }

        return new self($id, $signal, $severity, $response, $summary, $countBy, $limit, $window, $over, $scope, $target);
    }
}
