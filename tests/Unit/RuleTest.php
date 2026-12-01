<?php

declare(strict_types=1);

namespace SiloKit\Security\Tests\Unit;

use PHPUnit\Framework\TestCase;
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
}
