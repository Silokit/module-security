<?php

declare(strict_types=1);

namespace SiloKit\Security\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Money\Money;
use SiloKit\Contracts\Security\FreezeScope;
use SiloKit\Security\Freeze\FreezeService;
use SiloKit\Security\Freeze\StoredFreezeCheck;
use SiloKit\Security\Inspection\Finding;
use SiloKit\Security\Mode;
use SiloKit\Security\Runtime\RuleSet;
use SiloKit\Security\Runtime\Signal;
use SiloKit\Security\Runtime\SnifferDog;
use SiloKit\Security\Runtime\Verdict;
use SiloKit\Security\Tests\Doubles\Fixture as F;
use SiloKit\Security\Tests\Doubles\InMemoryFreezeStore;
use SiloKit\Security\Tests\Doubles\InMemoryWindowCounter;

final class SnifferDogTest extends TestCase
{
    private F $f;
    private InMemoryFreezeStore $store;
    private InMemoryWindowCounter $counter;
    /** @var list<Finding> */
    private array $reported = [];

    protected function setUp(): void
    {
        $this->f = new F();
        $this->store = new InMemoryFreezeStore();
        $this->counter = new InMemoryWindowCounter();
    }

    private function dog(Mode $mode = Mode::GuardDog): SnifferDog
    {
        $freezes = new FreezeService($this->store, $this->f->authorizer(), $this->f->recorder(), $this->f, $mode, SiloId::of(F::PLATFORM));

        return new SnifferDog(RuleSet::defaults(), $this->counter, $freezes, new StoredFreezeCheck($this->store),
            fn (SiloId $silo) => $this->f->snifferIn($silo->value), $this->f, $mode, function (Finding $f): void { $this->reported[] = $f; });
    }

    private static function signal(string $type, array $attrs, string $silo = F::SHOP, ?Money $amount = null): Signal
    {
        return new Signal($type, SiloId::of($silo), $attrs, $amount);
    }

    /** @return list<string> decisions for $n identical signals */
    private function repeat(SnifferDog $dog, int $n, Signal $s): array
    {
        $out = [];
        for ($i = 0; $i < $n; ++$i) {
            $out[] = $dog->observe($s)->decision;
        }

        return $out;
    }

    public function testOtpBruteForceLocksOnTheSixthFailure(): void
    {
        $decisions = $this->repeat($this->dog(), 6, self::signal('otp_failed', ['phone' => '+27820000001']));
        self::assertSame([...array_fill(0, 5, Verdict::ALLOW), Verdict::BLOCK], $decisions);
        self::assertSame(Verdict::ALLOW, $this->dog()->observe(self::signal('otp_failed', ['phone' => '+27820000002']))->decision, 'another phone is unaffected');
    }

    public function testPuppyReportsButNeverActs(): void
    {
        $decisions = $this->repeat($this->dog(Mode::Puppy), 12, self::signal('order_created', ['account' => 'psn_buyer']));
        self::assertSame(array_fill(0, 12, Verdict::ALLOW), $decisions);
        self::assertCount(2, $this->reported, 'the 11th and 12th orders are reported');
        self::assertSame([], $this->store->freezes);
    }

    public function testOrderVelocityFreezesTheAccountOnceThroughFreezeAuthority(): void
    {
        $dog = $this->dog();
        $decisions = $this->repeat($dog, 12, self::signal('order_created', ['account' => 'psn_buyer']));
        self::assertSame([...array_fill(0, 10, Verdict::ALLOW), Verdict::BLOCK, Verdict::BLOCK], $decisions);
        self::assertCount(1, $this->store->freezes, 'no duplicate freeze while one is active');
        $freeze = array_values($this->store->freezes)[0];
        self::assertSame(['account', 'psn_buyer', F::SHOP, 'detection_rule', 'order-velocity', ['psn_buyer']],
            [$freeze['scope'], $freeze['target_ref'], $freeze['silo_id'], $freeze['initiated_by']['type'], $freeze['initiated_by']['id'], $freeze['subject_principal_ids']]);
        self::assertNotNull((new StoredFreezeCheck($this->store))->blockingFreeze(F::persona(F::SHOP, ['buyer']), FreezeScope::Account, 'psn_buyer'));
    }

    public function testAFailedFreezeStillBlocks(): void
    {
        $this->f->policy(F::SHOP, []); // Sniffer Dog may not freeze here
        $verdicts = array_map(fn () => $this->dog()->observe(self::signal('order_created', ['account' => 'psn_buyer'])), range(1, 11));
        self::assertSame(Verdict::BLOCK, end($verdicts)->decision);
        self::assertSame([], end($verdicts)->freezeIds);
        self::assertSame([], $this->store->freezes);
    }

    public function testLargePayoutsAndRefundsNeedApprovalAndUnknownCurrenciesFailClosed(): void
    {
        $dog = $this->dog();
        $payout = fn (int $cents, string $cur = 'ZAR') => $dog->observe(self::signal('payout_requested', ['account' => 'psn_s'], F::SHOP, Money::of($cents, $cur)))->decision;
        self::assertSame(Verdict::ALLOW, $payout(1_000_000), 'exactly R10 000 is fine');
        self::assertSame(Verdict::REQUIRE_APPROVAL, $payout(1_000_001));
        self::assertSame(Verdict::REQUIRE_APPROVAL, $payout(5_00, 'USD'), "can't compare another currency to the threshold");
        self::assertSame(Verdict::REQUIRE_APPROVAL, $dog->observe(self::signal('refund_requested', [], F::SHOP, Money::of(100_001, 'ZAR')))->decision);
    }

    public function testTheWindowSlidesAndSilosAreCountedApart(): void
    {
        $dog = $this->dog();
        $this->repeat($dog, 5, self::signal('otp_failed', ['phone' => '+27820000001']));
        self::assertSame(Verdict::ALLOW, $dog->observe(self::signal('otp_failed', ['phone' => '+27820000001'], F::OTHER))->decision, 'other Silo, own count');
        $this->f->now = $this->f->now->modify('+601 seconds');
        self::assertSame(Verdict::ALLOW, $dog->observe(self::signal('otp_failed', ['phone' => '+27820000001']))->decision, 'old failures left the window');
    }

    public function testNothingPersonalIsStoredOrReported(): void
    {
        $this->repeat($this->dog(), 6, self::signal('otp_failed', ['phone' => '+27820000001']));
        foreach (array_keys($this->counter->hits) as $key) {
            self::assertMatchesRegularExpression('/^sha256:[0-9a-f]{64}$/', $key);
        }
        self::assertSame(['runtime.otp-brute-force', F::SHOP . ' by phone'], [$this->reported[0]->ruleId, $this->reported[0]->location]);
        self::assertStringNotContainsString('27820000001', json_encode(array_map(static fn (Finding $f): array => (array) $f, $this->reported)));
    }

    public function testSignalsWithoutTheCountedAttributeAndUnrelatedSignalsPass(): void
    {
        self::assertSame(array_fill(0, 7, Verdict::ALLOW), $this->repeat($this->dog(), 7, self::signal('otp_failed', [])));
        self::assertSame(Verdict::ALLOW, $this->dog()->observe(self::signal('profile_viewed', ['ip' => '198.51.100.7']))->decision);
    }

    public function testAnOtpLockOutlastsTheWindowForThirtyMinutes(): void
    {
        $dog = $this->dog();
        $phone = self::signal('otp_failed', ['phone' => '+27820000001']);
        self::assertSame(Verdict::BLOCK, $this->repeat($dog, 6, $phone)[5]);
        $this->f->now = $this->f->now->modify('+11 minutes'); // the 10-minute window has slid
        self::assertSame(Verdict::BLOCK, $dog->observe($phone)->decision, 'smell 4: lock 30 min');
        $this->f->now = $this->f->now->modify('+18 minutes +59 seconds'); // 29:59 after the lock started
        self::assertSame(Verdict::BLOCK, $dog->observe($phone)->decision, 'still inside 30 minutes of the lock');
        $this->f->now = $this->f->now->modify('+2 seconds');
        self::assertSame(Verdict::ALLOW, $dog->observe($phone)->decision, 'lock over');
    }

    public function testATokenReusedFromAnotherAddressAndDeviceIsBlocked(): void
    {
        $dog = $this->dog();
        $use = static fn (string $ip, string $device): Signal => self::signal('token_used', ['token' => 'jti-1', 'ip' => $ip, 'device' => $device]);
        self::assertSame([Verdict::ALLOW, Verdict::ALLOW], $this->repeat($dog, 2, $use('198.51.100.1', 'dev-a')));
        self::assertSame(Verdict::ALLOW, $dog->observe($use('198.51.100.2', 'dev-a'))->decision, 'a new address alone (mobile networks) is not replay');
        $v = $dog->observe($use('203.0.113.9', 'dev-b'));
        self::assertSame([Verdict::BLOCK, 'runtime.token-replay', 'critical'], [$v->decision, $v->findings[0]->ruleId, $v->findings[0]->severity]);
        self::assertSame(Verdict::ALLOW, $dog->observe(self::signal('token_used', ['token' => 'jti-2', 'ip' => '203.0.113.9', 'device' => 'dev-b']))->decision, 'tokens counted apart');

        $this->f->now = $this->f->now->modify('+61 seconds');
        self::assertSame(Verdict::ALLOW, $dog->observe($use('198.51.100.1', 'dev-a'))->decision, 'sightings leave the window');
        $fresh = $this->dog();
        $fresh->observe(self::signal('token_used', ['token' => 'jti-3', 'ip' => '1.1.1.1', 'device' => 'd1']));
        self::assertSame(Verdict::ALLOW, $fresh->observe(self::signal('token_used', ['token' => 'jti-3', 'ip' => '2.2.2.2']))->decision, 'missing device: no verdict on the address alone');

        // Every attribute's sighting is recorded even when an earlier one is under the limit.
        $order = $this->dog();
        $t = static fn (string $ip, string $d): Signal => self::signal('token_used', ['token' => 'jti-4', 'ip' => $ip, 'device' => $d]);
        self::assertSame([Verdict::ALLOW, Verdict::ALLOW, Verdict::BLOCK], [$order->observe($t('10.0.0.1', 'A'))->decision,
            $order->observe($t('10.0.0.1', 'B'))->decision, $order->observe($t('10.0.0.2', 'A'))->decision], 'two addresses and two devices within the minute');
    }

    public function testOrderVelocityAlsoCountsByAddressAndDevice(): void
    {
        $dog = $this->dog();
        $decisions = [];
        for ($i = 0; $i < 11; ++$i) {
            $decisions[] = $dog->observe(self::signal('order_created', ['account' => "psn_{$i}", 'ip' => '198.51.100.7']))->decision;
        }
        self::assertSame([...array_fill(0, 10, Verdict::ALLOW), Verdict::BLOCK], $decisions, 'smell 7: same address, different accounts');
        self::assertSame([], $this->store->freezes, 'an address is blocked, no account is frozen');
        for ($i = 0; $i < 10; ++$i) {
            $dog->observe(self::signal('order_created', ['account' => "psn_d{$i}", 'ip' => "203.0.113.{$i}", 'device' => 'dev-x']));
        }
        $v = $dog->observe(self::signal('order_created', ['account' => 'psn_dz', 'ip' => '203.0.113.99', 'device' => 'dev-x']));
        self::assertSame([Verdict::BLOCK, 'runtime.order-velocity-device'], [$v->decision, $v->findings[0]->ruleId]);
    }
}
