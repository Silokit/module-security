<?php

declare(strict_types=1);

namespace SiloKit\Security\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Security\FreezeGuard;
use SiloKit\Contracts\Security\FreezeScope;
use SiloKit\Security\Freeze\FreezeService;
use SiloKit\Security\Freeze\StoredFreezeCheck;
use SiloKit\Security\Mode;
use SiloKit\Security\Tests\Doubles\Fixture as F;
use SiloKit\Security\Tests\Doubles\InMemoryFreezeStore;

/** Spec 10.2: freeze authority, reversal and review deadlines. */
final class FreezeServiceTest extends TestCase
{
    private F $f;
    private InMemoryFreezeStore $store;

    protected function setUp(): void
    {
        $this->f = new F();
        $this->store = new InMemoryFreezeStore();
    }

    private function service(Mode $mode = Mode::GuardDog): FreezeService
    {
        return new FreezeService($this->store, $this->f->authorizer(), $this->f->recorder(), $this->f, $mode, SiloId::of(F::PLATFORM));
    }

    private function refused(ErrorCode $code, callable $fn): SiloKitException
    {
        try {
            $fn();
            self::fail("Expected {$code->value}.");
        } catch (SiloKitException $e) {
            self::assertSame($code, $e->errorCode, $e->getMessage());

            return $e;
        }
    }

    private function blocked(string $silo, FreezeScope $scope, string $target): ?string
    {
        return (new StoredFreezeCheck($this->store))->blockingFreeze(F::persona($silo, ['buyer']), $scope, $target);
    }

    private function ruleFreezesWallet(array $subjects = []): array
    {
        return $this->service()->freeze($this->f->snifferIn(F::SHOP), FreezeScope::Wallet, 'wal_1', 'velocity', ['ev-1'], $this->f->in(60), $subjects, 'velocity-10-per-minute');
    }

    public function testARuleFreezesAWalletAndOnlyThatWalletIsBlocked(): void
    {
        $freeze = $this->ruleFreezesWallet();
        self::assertSame(['detection_rule', 'approved', 'guard_dog', F::SHOP], [$freeze['initiated_by']['type'], $freeze['initiated_by']['authority'], $freeze['mode'], $freeze['silo_id']]);
        self::assertSame($freeze['freeze_id'], $this->blocked(F::SHOP, FreezeScope::Wallet, 'wal_1'));
        self::assertNull($this->blocked(F::SHOP, FreezeScope::Wallet, 'wal_2'));
        self::assertNull($this->blocked(F::OTHER, FreezeScope::Wallet, 'wal_1'), 'same id in another Silo is a different wallet');

        $this->refused(ErrorCode::Frozen, fn () => FreezeGuard::assertNotFrozen(new StoredFreezeCheck($this->store), F::persona(F::SHOP, ['buyer']), FreezeScope::Wallet, 'wal_1'));
    }

    public function testRulesNeverFreezeThePlatformAndFreezeASiloOnlyForCriticalThreats(): void
    {
        $sniffer = $this->f->snifferIn(F::SHOP);
        $this->refused(ErrorCode::PolicyDenied, fn () => $this->service()->freeze($sniffer, FreezeScope::Platform, 'all', 'x', ['ev'], $this->f->in(60), [], 'r'));
        $this->refused(ErrorCode::PolicyDenied, fn () => $this->service()->freeze($sniffer, FreezeScope::Silo, F::SHOP, 'x', ['ev'], $this->f->in(60), [], 'r'));
        $this->refused(ErrorCode::PolicyDenied, fn () => $this->service()->freeze($sniffer, FreezeScope::Silo, F::SHOP, 'x', ['ev'], $this->f->in(60), [], 'r', true));
        self::assertSame([], $this->store->freezes);

        $freeze = $this->service()->freeze($sniffer, FreezeScope::Silo, F::SHOP, 'mass silo leak', ['ev'], $this->f->in(15), [], 'silo-leak-burst', true, 'esc-77');
        self::assertSame('esc-77', $freeze['escalation_ref']);
        self::assertNotNull($this->blocked(F::SHOP, FreezeScope::Order, 'ord_any'), 'a Silo freeze covers everything in it');
    }

    public function testRulesCantFreezeThePlatformEvenFromThePlatformSilo(): void
    {
        $this->f->policy(F::PLATFORM, [['rule_id' => 'sniffer', 'effect' => 'ALLOW', 'service_principal_ids' => [$this->f->sniffer->value],
            'actions' => ['FREEZE'], 'resource_types' => ['freeze']]]);
        $this->refused(ErrorCode::PolicyDenied, fn () => $this->service()->freeze($this->f->snifferIn(F::PLATFORM), FreezeScope::Platform, 'all', 'x', ['ev'], $this->f->in(60), [], 'r'));
        self::assertSame([], $this->store->freezes);
    }

    public function testAHumanMustLiftEvenIfAPolicyWronglyLetsAServiceDoIt(): void
    {
        $wallet = $this->ruleFreezesWallet();
        $this->f->policy(F::SHOP, [['rule_id' => 'misconfigured', 'effect' => 'ALLOW', 'service_principal_ids' => [$this->f->sniffer->value],
            'actions' => ['FREEZE', 'UNFREEZE'], 'resource_types' => ['freeze']]]);
        $this->refused(ErrorCode::PolicyDenied, fn () => $this->service()->lift($this->f->snifferIn(F::SHOP), $wallet['freeze_id'], 'auto', false));
        self::assertSame('active', $this->store->freezes[$wallet['freeze_id']]['status']);
    }

    public function testPuppyModeReportsButNeverFreezes(): void
    {
        self::assertNull($this->service(Mode::Puppy)->freeze($this->f->snifferIn(F::SHOP), FreezeScope::Wallet, 'wal_1', 'x', ['ev'], $this->f->in(60), [], 'r'));
        self::assertSame([], $this->store->freezes);
    }

    public function testOnlyPlatformOperatorsActAcrossSilosOrOnThePlatform(): void
    {
        $shopReviewer = F::persona(F::SHOP, ['reviewer']);
        $this->refused(ErrorCode::PolicyDenied, fn () => $this->service()->freeze($shopReviewer, FreezeScope::Wallet, 'wal_9', 'x', ['ev'], $this->f->in(60), [], null, false, null, SiloId::of(F::OTHER)));
        $this->refused(ErrorCode::PolicyDenied, fn () => $this->service()->freeze($shopReviewer, FreezeScope::Platform, 'all', 'x', ['ev'], $this->f->in(60)));
        $this->refused(ErrorCode::PolicyDenied, fn () => $this->service()->freeze($this->f->snifferIn(F::SHOP), FreezeScope::Wallet, 'wal_9', 'x', ['ev'], $this->f->in(60), [], 'r', false, null, SiloId::of(F::OTHER)));

        $lead = F::persona(F::PLATFORM, ['security_lead']);
        $wallet = $this->service()->freeze($lead, FreezeScope::Wallet, 'wal_9', 'fraud report', ['case-1'], $this->f->in(60), [], null, false, null, SiloId::of(F::OTHER));
        self::assertSame([F::OTHER, 'operator'], [$wallet['silo_id'], $wallet['initiated_by']['type']]);
        $platform = $this->service()->freeze($lead, FreezeScope::Platform, 'all-payouts', 'provider breach', ['inc-1'], $this->f->in(30));
        self::assertSame([null, 'attack_dog', 'platform_security_authority'], [$platform['silo_id'], $platform['mode'], $platform['initiated_by']['authority']]);
        self::assertSame($platform['freeze_id'], $this->blocked(F::SHOP, FreezeScope::Order, 'ord_1'), 'the platform freeze reaches every Silo');
    }

    public function testTheSubjectCanNeverLiftItsOwnFreeze(): void
    {
        $person = Id::generate(IdType::Person);
        $freeze = $this->ruleFreezesWallet([$person->value]);
        $subject = F::persona(F::SHOP, ['reviewer'], $person);
        $this->refused(ErrorCode::PolicyDenied, fn () => $this->service()->lift($subject, $freeze['freeze_id'], 'it was me', true));
        self::assertContains('UNFREEZE:denied', $this->f->auditOf(F::SHOP));
        self::assertSame('active', $this->store->freezes[$freeze['freeze_id']]['status']);

        $lifted = $this->service()->lift(F::persona(F::SHOP, ['reviewer']), $freeze['freeze_id'], 'customer verified by phone', true);
        self::assertSame(['lifted', 'authorized_human_reviewer', true], [$lifted['status'], $lifted['lifted']['authority'], $lifted['false_positive']]);
        self::assertNull($this->blocked(F::SHOP, FreezeScope::Wallet, 'wal_1'));
        $this->refused(ErrorCode::InvalidTransition, fn () => $this->service()->lift(F::persona(F::SHOP, ['reviewer']), $freeze['freeze_id'], 'again', false));
    }

    public function testLiftNeedsTheScopesAuthorityAndAHuman(): void
    {
        $siloFreeze = $this->service()->freeze(F::persona(F::PLATFORM, ['security_lead']), FreezeScope::Silo, F::SHOP, 'investigation', ['case'], $this->f->in(60), [], null, false, null, SiloId::of(F::SHOP));
        $this->refused(ErrorCode::PolicyDenied, fn () => $this->service()->lift(F::persona(F::SHOP, ['reviewer']), $siloFreeze['freeze_id'], 'x', false));
        $this->refused(ErrorCode::ResourceNotFound, fn () => $this->service()->lift(F::persona(F::OTHER, ['reviewer']), $siloFreeze['freeze_id'], 'x', false));

        $wallet = $this->ruleFreezesWallet();
        $this->refused(ErrorCode::PolicyDenied, fn () => $this->service()->lift($this->f->snifferIn(F::SHOP), $wallet['freeze_id'], 'auto', false));

        $lifted = $this->service()->lift(F::persona(F::PLATFORM, ['security_lead']), $siloFreeze['freeze_id'], 'cleared', false);
        self::assertSame('authorized_security_lead', $lifted['lifted']['authority']);
    }

    public function testAMissedReviewDeadlineEscalatesAndNeverUnfreezes(): void
    {
        $freeze = $this->ruleFreezesWallet();
        $this->f->now = $this->f->now->modify('+61 minutes');
        $escalated = [];
        self::assertSame(1, $this->service()->escalateOverdue($this->f->snifferIn(F::SHOP), function (array $f) use (&$escalated): string {
            $escalated[] = $f['freeze_id'];

            return 'page-security-lead-1';
        }));
        self::assertSame([$freeze['freeze_id']], $escalated);
        self::assertSame(['review_overdue', 'page-security-lead-1'], [$this->store->freezes[$freeze['freeze_id']]['status'], $this->store->freezes[$freeze['freeze_id']]['escalation_ref']]);
        self::assertNotNull($this->blocked(F::SHOP, FreezeScope::Wallet, 'wal_1'), 'still in force');
        self::assertSame(0, $this->service()->escalateOverdue($this->f->snifferIn(F::SHOP), fn () => 'x'), 'escalated once');
        self::assertSame('lifted', $this->service()->lift(F::persona(F::SHOP, ['reviewer']), $freeze['freeze_id'], 'reviewed late', false)['status']);
    }

    public function testInvalidRequestsAndUnverifiableStatus(): void
    {
        $sniffer = $this->f->snifferIn(F::SHOP);
        $this->refused(ErrorCode::ValidationFailed, fn () => $this->service()->freeze($sniffer, FreezeScope::Wallet, 'wal_1', 'x', [], $this->f->in(60), [], 'r'));
        $this->refused(ErrorCode::ValidationFailed, fn () => $this->service()->freeze($sniffer, FreezeScope::Wallet, 'wal_1', 'x', ['ev'], $this->f->in(-1), [], 'r'));
        $this->refused(ErrorCode::ValidationFailed, fn () => $this->service()->freeze($sniffer, FreezeScope::Wallet, 'wal_1', 'x', ['ev'], $this->f->in(60)));

        $this->store->down = true;
        $this->refused(ErrorCode::Frozen, fn () => $this->blocked(F::SHOP, FreezeScope::Wallet, 'wal_1'));
    }
}
