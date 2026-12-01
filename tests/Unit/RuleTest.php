<?php

declare(strict_types=1);

namespace SiloKit\Security\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Security\SecurityEvent;
use SiloKit\Contracts\Security\FreezeScope;
use SiloKit\Security\Runtime\Rule;
use SiloKit\Security\Runtime\RuleSet;

final class RuleTest extends TestCase
{
    public function testRulesCanOnlyFreezeAccountsWalletsAndOrders(): void
    {
        foreach ([FreezeScope::Silo, FreezeScope::Platform, null] as $scope) {
            try {
                Rule::velocity('x', 'order_created', 'account', 1, 60, 'high', Rule::FREEZE, 'x', $scope, 'account');
                self::fail('Defined a rule freezing ' . ($scope?->value ?? 'nothing'));
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
        self::assertSame(Rule::FREEZE, Rule::velocity('x', 'order_created', 'account', 1, 60, 'high', Rule::FREEZE, 'x', FreezeScope::Wallet, 'wallet')->response);
    }

    public function testDefaultsMatchTheProductSpecNumbers(): void
    {
        $byId = [];
        foreach (RuleSet::defaults() as $r) {
            $byId[$r->id] = [$r->limit, $r->windowSeconds, $r->amountOver?->minor, $r->response];
        }
        self::assertSame([5, 600, null, Rule::BLOCK], $byId['otp-brute-force'], '5 OTPs per 10 minutes');
        self::assertSame([10, 60, null, Rule::FREEZE], $byId['order-velocity'], '10 orders per minute');
        self::assertSame([null, null, 1_000_000, Rule::REQUIRE_APPROVAL], $byId['large-payout'], 'payouts over R10 000');
        self::assertSame([null, null, 100_000, Rule::REQUIRE_APPROVAL], $byId['large-refund'], 'refunds over R1 000');
        self::assertSame([3, 3600, null, Rule::BLOCK], $byId['signup-burst'], '3 sign-ups per address per hour');
        self::assertSame([100, 60, null, Rule::BLOCK], $byId['request-flood'], '100 requests per address per minute');
    }

    public function testEveryDefaultRuleCountsWhatItsCatalogSignalCarries(): void
    {
        $optionalCounts = ['order_created' => ['device']]; // counted only when the caller knows the device
        foreach (RuleSet::defaults() as $r) {
            self::assertArrayHasKey($r->signal, SecurityEvent::CATALOG, "{$r->id}: its signal must be in the contracts catalog");
            $carried = SecurityEvent::CATALOG[$r->signal];
            foreach (array_filter([$r->countBy, $r->freezeTarget, ...$r->distinctBy]) as $attribute) {
                self::assertTrue(\in_array($attribute, $carried, true) || \in_array($attribute, $optionalCounts[$r->signal] ?? [], true),
                    "{$r->id}: {$r->signal} does not always carry '{$attribute}', so the rule could silently never count");
            }
        }
    }

    public function testLocksAndDistinctRulesAreValidatedAndKeptLongEnough(): void
    {
        $byId = [];
        foreach (RuleSet::defaults() as $r) {
            $byId[$r->id] = $r;
        }
        self::assertSame([5, 600, 1800], [$byId['otp-brute-force']->limit, $byId['otp-brute-force']->windowSeconds, $byId['otp-brute-force']->lockSeconds], 'smell 4: lock 30 min');
        self::assertSame([1, 60, ['ip', 'device'], Rule::BLOCK], [$byId['token-replay']->limit, $byId['token-replay']->windowSeconds, $byId['token-replay']->distinctBy, $byId['token-replay']->response]);
        self::assertSame(3600, RuleSet::longestWindow(RuleSet::defaults()));
        self::assertSame(7200, RuleSet::longestWindow([Rule::velocity('x', 'otp_failed', 'phone', 1, 60, 'low', Rule::BLOCK, 's', null, null, 7200)]), 'locks count');

        foreach ([
            fn () => Rule::velocity('x', 's', 'ip', 1, 60, 'low', Rule::BLOCK, 's', null, null, 0),
            fn () => Rule::distinct('x', 's', 'token', [], 1, 60, 'low', Rule::BLOCK, 's'),
            fn () => Rule::distinct('x', 's', 'token', ['token'], 1, 60, 'low', Rule::BLOCK, 's'),
            fn () => Rule::distinct('x', 's', 'token', ['ip'], 0, 60, 'low', Rule::BLOCK, 's'),
            fn () => Rule::distinct('x', 's', 'token', [1 => 'ip'], 1, 60, 'low', Rule::BLOCK, 's'),
        ] as $bad) {
            try {
                $bad();
                $accepted = true;
            } catch (\InvalidArgumentException) {
                $accepted = false;
            }
            self::assertFalse($accepted);
        }
    }
}
