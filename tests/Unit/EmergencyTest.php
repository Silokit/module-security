<?php

declare(strict_types=1);

namespace SiloKit\Security\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Context\AuthenticationAssurance as A;
use SiloKit\Contracts\Context\Principal;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Security\FreezeScope;
use SiloKit\Security\Emergency\Alerter;
use SiloKit\Security\Emergency\AttackDog;
use SiloKit\Security\Emergency\BreakGlass;
use SiloKit\Security\Emergency\BreakGlassStore;
use SiloKit\Security\Emergency\EmergencyAuthorizations;
use SiloKit\Security\Emergency\RecoveryCredentials;
use SiloKit\Security\Emergency\Target;
use SiloKit\Security\Freeze\FreezeService;
use SiloKit\Security\Freeze\StoredFreezeCheck;
use SiloKit\Security\Mode;
use SiloKit\Security\Tests\Doubles\Fixture as F;
use SiloKit\Security\Tests\Doubles\InMemoryFreezeStore;

/** Spec 10.1 Attack Dog containment and 10.3 emergency access. */
final class EmergencyTest extends TestCase implements Alerter, RecoveryCredentials, EmergencyAuthorizations, BreakGlassStore
{
    private F $f;
    private InMemoryFreezeStore $freezes;
    /** @var list<array{0: string, 1: array<string, mixed>}> */
    public array $alerts = [];
    public bool $alertsDown = false;
    public bool $credentialOk = true;
    public bool $authorizationOk = true;
    public bool $storeDown = false;
    /** @var list<array<string, mixed>> */
    public array $sessions = [];

    protected function setUp(): void
    {
        $this->f = new F();
        $this->freezes = new InMemoryFreezeStore();
    }

    private function attackDog(Mode $configured = Mode::GuardDog): AttackDog
    {
        return new AttackDog(new FreezeService($this->freezes, $this->f->authorizer(), $this->f->recorder(), $this->f, $configured, SiloId::of(F::PLATFORM)), $this);
    }

    private function breakGlass(): BreakGlass
    {
        return new BreakGlass($this, $this, $this, $this->f->recorder(), $this, $this->f, 3600);
    }

    private static function refused(ErrorCode $code, callable $fn): void
    {
        try {
            $fn();
            self::fail("Expected {$code->value}.");
        } catch (SiloKitException $e) {
            self::assertSame($code, $e->errorCode, $e->getMessage());
        }
    }

    /** @return list<string> reasons of the Silo's audit records */
    private function reasons(string $silo): array
    {
        return array_map(static fn (array $r): string => "{$r['action']}:{$r['result']}:" . ($r['reason'] ?? ''), $this->f->audit["silo:{$silo}"] ?? []);
    }

    // --- ports ---
    public function alert(string $event, array $details): string
    {
        if ($this->alertsDown) {
            throw new \RuntimeException('pager down');
        }
        $this->alerts[] = [$event, $details];

        return 'alert-' . \count($this->alerts);
    }

    public function verify(string $credentialRef, Principal $principal): bool
    {
        return $this->credentialOk && $credentialRef === 'vault://recovery/ops-1';
    }

    public function permits(string $authorizationRef, Principal $principal, \DateTimeImmutable $at): bool
    {
        return $this->authorizationOk && $authorizationRef === 'incident-42';
    }

    public function insert(array $session): void
    {
        $this->sessions[] = $session;
    }

    public function activeFor(string $actor, \DateTimeImmutable $at): array
    {
        if ($this->storeDown) {
            throw new \RuntimeException('down');
        }

        return array_values(array_filter($this->sessions, static fn (array $s): bool => $s['actor'] === $actor && new \DateTimeImmutable($s['expires_at']) > $at));
    }

    // --- Attack Dog ---
    public function testContainmentIsGranularAuditedEmergencyAndAlerted(): void
    {
        $reviewer = F::persona(F::SHOP, ['reviewer']);
        $c = $this->attackDog()->contain($reviewer, [new Target(FreezeScope::Wallet, 'wal_1'), new Target(FreezeScope::Order, 'ord_7')],
            'card testing burst', ['ev-1'], $this->f->in(60));

        self::assertTrue($c->complete());
        self::assertSame(['attack_dog', 'attack_dog'], array_column($c->applied, 'mode'));
        $check = new StoredFreezeCheck($this->freezes);
        self::assertNotNull($check->blockingFreeze(F::persona(F::SHOP, ['buyer']), FreezeScope::Wallet, 'wal_1'));
        self::assertNull($check->blockingFreeze(F::persona(F::SHOP, ['buyer']), FreezeScope::Wallet, 'wal_2'), 'only the targets, not the Silo');
        self::assertSame(array_fill(0, 4, 'FREEZE:success'), $this->f->auditOf(F::SHOP), 'each freeze: the Authorizer decision and the freeze');
        self::assertSame(['attack_dog.containment', array_column($c->applied, 'freeze_id')], [$this->alerts[0][0], $this->alerts[0][1]['freeze_ids']]);
        self::assertSame('alert-1', $c->alertRef);
    }

    public function testAuthorityStillAppliesAndRefusedTargetsAreReportedNotDropped(): void
    {
        $c = $this->attackDog()->contain(F::persona(F::SHOP, ['reviewer']), [new Target(FreezeScope::Platform, 'payouts'), new Target(FreezeScope::Wallet, 'wal_1'),
            new Target(FreezeScope::Order, 'ord_1', SiloId::of(F::OTHER))], 'x', ['ev'], $this->f->in(60));

        self::assertFalse($c->complete());
        self::assertSame(['wal_1'], array_column($c->applied, 'target_ref'), 'the rest still applies');
        self::assertSame([ErrorCode::PolicyDenied, ErrorCode::PolicyDenied], array_column($c->refused, 'code'));
        self::assertSame([['scope' => 'platform', 'code' => 'POLICY_DENIED'], ['scope' => 'order', 'code' => 'POLICY_DENIED']], $this->alerts[0][1]['refused']);
    }

    public function testRulesContainEvenWherePuppyWouldOnlyReportButNeverThePlatform(): void
    {
        $sniffer = $this->f->snifferIn(F::SHOP);
        $c = $this->attackDog(Mode::Puppy)->contain($sniffer, [new Target(FreezeScope::Wallet, 'wal_1'), new Target(FreezeScope::Platform, 'all'),
            new Target(FreezeScope::Silo, F::SHOP)], 'ledger mismatch', ['ev'], $this->f->in(15), 'ledger-check');
        self::assertSame(['wallet'], array_column($c->applied, 'scope'));
        self::assertSame(2, \count($c->refused), 'no platform; no Silo without a predefined critical threat and escalation');

        $silo = $this->attackDog()->contain($sniffer, [new Target(FreezeScope::Silo, F::SHOP)], 'silo leak burst', ['ev'], $this->f->in(15), 'silo-leak', true, 'esc-1');
        self::assertTrue($silo->complete());
    }

    public function testAnAlertOutageNeverBlocksContainmentButAnAuditOutageRefuses(): void
    {
        $this->alertsDown = true;
        $c = $this->attackDog()->contain(F::persona(F::SHOP, ['reviewer']), [new Target(FreezeScope::Wallet, 'wal_1')], 'x', ['ev'], $this->f->in(60));
        self::assertSame([1, null], [\count($c->applied), $c->alertRef]);

        $this->f->auditDown = true;
        self::refused(ErrorCode::AuditUnavailable, fn () => $this->attackDog()->contain(F::persona(F::SHOP, ['reviewer']), [new Target(FreezeScope::Wallet, 'wal_2')], 'x', ['ev'], $this->f->in(60)));
        self::assertNull((new StoredFreezeCheck($this->freezes))->blockingFreeze(F::persona(F::SHOP, ['buyer']), FreezeScope::Wallet, 'wal_2'));
    }

    public function testContainmentNeedsTargets(): void
    {
        foreach ([[], ['wal_1'], [1 => new Target(FreezeScope::Wallet, 'w')], array_fill(0, AttackDog::MAX_TARGETS + 1, new Target(FreezeScope::Wallet, 'w'))] as $bad) {
            self::refused(ErrorCode::ValidationFailed, fn () => $this->attackDog()->contain(F::persona(F::SHOP, ['reviewer']), $bad, 'x', ['ev'], $this->f->in(60)));
        }
    }

    public function testLiftingAnEmergencyFreezeNeedsStrongMfaButOrdinaryFreezesDoNot(): void
    {
        $emergency = $this->attackDog()->contain(F::persona(F::SHOP, ['reviewer']), [new Target(FreezeScope::Wallet, 'wal_1')], 'x', ['ev'], $this->f->in(60))->applied[0];
        $svc = new FreezeService($this->freezes, $this->f->authorizer(), $this->f->recorder(), $this->f, Mode::GuardDog, SiloId::of(F::PLATFORM));
        $ordinary = $svc->freeze(F::persona(F::SHOP, ['reviewer']), FreezeScope::Wallet, 'wal_2', 'x', ['ev'], $this->f->in(60));

        self::refused(ErrorCode::PolicyDenied, fn () => $svc->lift(F::persona(F::SHOP, ['reviewer']), $emergency['freeze_id'], 'ok', false));
        self::assertContains('UNFREEZE:denied:strong_mfa_required', $this->reasons(F::SHOP));
        self::assertSame('lifted', $svc->lift(F::persona(F::SHOP, ['reviewer'], null, A::PhishingResistant), $emergency['freeze_id'], 'ok', false)['status']);
        self::assertSame('lifted', $svc->lift(F::persona(F::SHOP, ['reviewer']), $ordinary['freeze_id'], 'ok', false)['status']);
    }

    // --- Break-glass ---
    public function testBreakGlassOpensWithEveryRequirementAndNoPolicyAtAll(): void
    {
        $this->f->policies = []; // the Policy store may be what failed
        $ops = F::persona(F::PLATFORM, ['anyone'], null, A::PhishingResistant);
        $s = $this->breakGlass()->open($ops, 'vault://recovery/ops-1', 'incident-42', 'policy store corrupted', 900);

        self::assertSame([$ops->principal->id()->value, 'phishing_resistant', 'alert-1', '2026-12-01T10:15:00Z'],
            [$s['actor'], $s['authentication_assurance'], $s['alert_ref'], $s['expires_at']]);
        self::assertSame([$s], $this->sessions);
        $record = $this->f->audit['silo:' . F::PLATFORM][0];
        self::assertSame([$s['audit_id'], 'BREAK_GLASS', 'success'], [$record['audit_id'], $record['action'], $record['result']]);
        self::assertStringNotContainsString('recovery', json_encode($record), 'the credential reference is not audited');
        self::assertSame('break_glass.opened', $this->alerts[0][0]);

        self::assertTrue($this->breakGlass()->active($ops));
        $this->f->now = $this->f->now->modify('+16 minutes');
        self::assertFalse($this->breakGlass()->active($ops), 'expires');
        $this->f->now = $this->f->now->modify('-16 minutes');
        $this->storeDown = true;
        self::assertFalse($this->breakGlass()->active($ops), 'fails closed');
    }

    public function testBreakGlassRefusesWithoutAnyOneRequirement(): void
    {
        $strong = fn (): \SiloKit\Contracts\Context\SiloContext => F::persona(F::PLATFORM, ['ops'], null, A::PhishingResistant);
        $cases = [
            'human_only' => [fn () => $this->f->snifferIn(F::PLATFORM), null],
            'strong_mfa_required' => [fn () => F::persona(F::PLATFORM, ['ops']), null],
            'recovery_credential_invalid' => [$strong, fn () => $this->credentialOk = false],
            'authorization_not_documented' => [$strong, fn () => $this->authorizationOk = false],
            'alert_failed' => [$strong, fn () => $this->alertsDown = true],
        ];
        foreach ($cases as $why => [$actor, $break]) {
            $this->credentialOk = $this->authorizationOk = true;
            $this->alertsDown = false;
            $this->alerts = [];
            $this->f->audit = [];
            if ($break !== null) {
                $break();
            }
            self::refused(ErrorCode::PolicyDenied, fn () => $this->breakGlass()->open($actor(), 'vault://recovery/ops-1', 'incident-42', 'r', 900));
            self::assertSame(["BREAK_GLASS:denied:{$why}"], $this->reasons(F::PLATFORM), $why);
            self::assertSame($why === 'alert_failed' ? [] : ['break_glass.refused'], array_column($this->alerts, 0), $why); // a down pager can't alert either
        }
        self::assertSame([], $this->sessions);
    }

    public function testBreakGlassIsBoundedAndNeverUnaudited(): void
    {
        $ops = F::persona(F::PLATFORM, ['ops'], null, A::PhishingResistant);
        foreach ([['vault://recovery/ops-1', 'incident-42', 'r', 3601], ['vault://recovery/ops-1', 'incident-42', 'r', 59],
            ['s3cr3t-password', 'incident-42', 'r', 900], ['vault://recovery/ops-1', ' ', 'r', 900], ['vault://recovery/ops-1', 'incident-42', ' ', 900]] as $args) {
            self::refused(ErrorCode::ValidationFailed, fn () => $this->breakGlass()->open($ops, ...$args));
        }
        $this->f->auditDown = true;
        self::refused(ErrorCode::AuditUnavailable, fn () => $this->breakGlass()->open($ops, 'vault://recovery/ops-1', 'incident-42', 'r', 900));
        self::assertSame([], $this->sessions);
    }
}
