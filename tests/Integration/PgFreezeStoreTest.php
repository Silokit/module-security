<?php

declare(strict_types=1);

namespace SiloKit\Security\Tests\Integration;

use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Context\AuthenticationAssurance;
use SiloKit\Contracts\Context\Principal;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Security\FreezeScope;
use SiloKit\Core\Database\Migrator;
use SiloKit\Security\Freeze\FreezeService;
use SiloKit\Security\Freeze\StoredFreezeCheck;
use SiloKit\Security\Mode;
use SiloKit\Security\Emergency\Alerter;
use SiloKit\Security\Emergency\BreakGlass;
use SiloKit\Security\Emergency\EmergencyAuthorizations;
use SiloKit\Security\Emergency\RecoveryCredentials;
use SiloKit\Security\Postgres\PgBreakGlassStore;
use SiloKit\Security\Postgres\PgFreezeStore;
use SiloKit\Security\Postgres\PgWindowCounter;
use SiloKit\Security\Tests\Doubles\Fixture as F;

/** Freezes in a real PostgreSQL Hub database, as a non-superuser application role. */
#[Group('pgsql')]
final class PgFreezeStoreTest extends TestCase
{
    private static ?\PDO $admin = null;
    private static ?\PDO $app = null;
    private static string $db;
    private static string $role;

    public static function setUpBeforeClass(): void
    {
        $dsn = getenv('SILOKIT_TEST_PG_DSN');
        if ($dsn === false || $dsn === '') {
            if (getenv('SILOKIT_REQUIRE_PG') === '1') {
                self::fail('SILOKIT_REQUIRE_PG is set but SILOKIT_TEST_PG_DSN is not.');
            }
            self::markTestSkipped('PostgreSQL integration tests need SILOKIT_TEST_PG_DSN.');
        }
        $suffix = bin2hex(random_bytes(4));
        self::$db = "silokit_sec_{$suffix}";
        self::$role = "silokit_secapp_{$suffix}";
        $root = self::connect($dsn, (string) getenv('SILOKIT_TEST_PG_USER'), (string) getenv('SILOKIT_TEST_PG_PASSWORD'));
        $root->exec('CREATE DATABASE ' . self::$db);
        $root->exec('CREATE ROLE ' . self::$role . " LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD 'p'");
        self::$admin = self::connect(self::dsnFor(self::$db), (string) getenv('SILOKIT_TEST_PG_USER'), (string) getenv('SILOKIT_TEST_PG_PASSWORD'));
        (new Migrator())->migrate(self::$admin, \dirname(__DIR__, 2) . '/database/migrations/hub');
        self::$admin->exec('GRANT USAGE ON SCHEMA public TO ' . self::$role . '; GRANT SELECT, INSERT, UPDATE ON silokit_freezes TO ' . self::$role . '; GRANT SELECT, INSERT, DELETE ON silokit_security_hits TO ' . self::$role . '; GRANT SELECT, INSERT ON silokit_break_glass_sessions TO ' . self::$role);
        self::$app = self::connect(self::dsnFor(self::$db), self::$role, 'p');
    }

    public static function tearDownAfterClass(): void
    {
        if (!isset(self::$db)) {
            return;
        }
        self::$admin = self::$app = null;
        $root = self::connect((string) getenv('SILOKIT_TEST_PG_DSN'), (string) getenv('SILOKIT_TEST_PG_USER'), (string) getenv('SILOKIT_TEST_PG_PASSWORD'));
        $root->exec('DROP DATABASE IF EXISTS ' . self::$db . ' WITH (FORCE)');
        $root->exec('DROP ROLE IF EXISTS ' . self::$role);
    }

    /** jsonb stores object keys in its own order; compare content, strictly. */
    private static function sorted(mixed $v): mixed
    {
        if (!\is_array($v)) {
            return $v;
        }
        if (!array_is_list($v)) {
            ksort($v);
        }

        return array_map(self::sorted(...), $v);
    }

    private static function connect(string $dsn, string $user, string $pass): \PDO
    {
        return new \PDO($dsn, $user, $pass, [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION, \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC]);
    }

    private static function dsnFor(string $db): string
    {
        return (string) preg_replace('/dbname=[^;]*/', "dbname={$db}", (string) getenv('SILOKIT_TEST_PG_DSN'));
    }

    public function testFreezesBlockLiftAndEscalateInPostgres(): void
    {
        $f = new F();
        $store = new PgFreezeStore(self::$app);
        $svc = new FreezeService($store, $f->authorizer(), $f->recorder(), $f, Mode::GuardDog, SiloId::of(F::PLATFORM));
        $check = new StoredFreezeCheck($store);
        $buyer = F::persona(F::SHOP, ['buyer']);

        $wallet = $svc->freeze($f->snifferIn(F::SHOP), FreezeScope::Wallet, 'wal_1', 'velocity', ['ev'], $f->in(60), [], 'velocity');
        self::assertSame(self::sorted($wallet), self::sorted($store->find($wallet['freeze_id'])), 'round-trips exactly (jsonb reorders keys)');
        self::assertSame($wallet['freeze_id'], $check->blockingFreeze($buyer, FreezeScope::Wallet, 'wal_1'));
        self::assertNull($check->blockingFreeze($buyer, FreezeScope::Wallet, 'wal_2'));
        self::assertNull($check->blockingFreeze(F::persona(F::OTHER, ['buyer']), FreezeScope::Wallet, 'wal_1'));

        $f->now = $f->now->modify('+2 hours');
        self::assertSame(1, $svc->escalateOverdue($f->snifferIn(F::SHOP), fn (): string => 'page-1'));
        self::assertNotNull($check->blockingFreeze($buyer, FreezeScope::Wallet, 'wal_1'), 'overdue stays in force');
        $svc->lift(F::persona(F::SHOP, ['reviewer']), $wallet['freeze_id'], 'reviewed', true);
        self::assertNull($check->blockingFreeze($buyer, FreezeScope::Wallet, 'wal_1'));

        $platform = $svc->freeze(F::persona(F::PLATFORM, ['security_lead']), FreezeScope::Platform, 'payouts', 'breach', ['inc'], $f->in(30));
        self::assertSame($platform['freeze_id'], $check->blockingFreeze(F::persona(F::OTHER, ['buyer']), FreezeScope::Order, 'ord_9'));
    }

    public function testTheDatabaseItselfEnforcesTheLifecycle(): void
    {
        $f = new F();
        $store = new PgFreezeStore(self::$app);
        $svc = new FreezeService($store, $f->authorizer(), $f->recorder(), $f, Mode::GuardDog, SiloId::of(F::PLATFORM));
        $freeze = $svc->freeze($f->snifferIn(F::SHOP), FreezeScope::Order, 'ord_1', 'x', ['ev'], $f->in(60), [], 'r');
        $id = $freeze['freeze_id'];

        self::assertFalse($store->update(['status' => 'lifted'] + $freeze, 'review_overdue'), 'compare-and-set');
        foreach ([
            "DELETE FROM silokit_freezes WHERE freeze_id = '{$id}'",
            "UPDATE silokit_freezes SET status = 'active' WHERE freeze_id = '{$id}'",
            "UPDATE silokit_freezes SET target_ref = 'ord_2' WHERE freeze_id = '{$id}'",
        ] as $sql) {
            try {
                self::$admin->exec($sql);
                self::fail("Allowed: {$sql}");
            } catch (\PDOException) {
                $this->addToAssertionCount(1);
            }
        }
        $svc->lift(F::persona(F::SHOP, ['reviewer']), $id, 'ok', false);
        $this->expectException(\PDOException::class);
        self::$admin->exec("UPDATE silokit_freezes SET status = 'review_overdue' WHERE freeze_id = '{$id}'"); // lifted is final
    }

    public function testBreakGlassSessionsRoundTripExpireAndCannotBeChanged(): void
    {
        $f = new F();
        $store = new PgBreakGlassStore(self::$app);
        $alerter = new class () implements Alerter {
            public function alert(string $event, array $details): string
            {
                return 'alert-1';
            }
        };
        $yes = new class () implements RecoveryCredentials, EmergencyAuthorizations {
            public function verify(string $credentialRef, Principal $principal): bool
            {
                return true;
            }

            public function permits(string $authorizationRef, Principal $principal, \DateTimeImmutable $at): bool
            {
                return true;
            }
        };
        $f->now = new \DateTimeImmutable('2026-12-01T10:00:00.25Z');
        $glass = new BreakGlass($yes, $yes, $alerter, $f->recorder(), $store, $f, 3600);
        $ops = F::persona(F::PLATFORM, ['ops'], null, AuthenticationAssurance::PhishingResistant);
        $session = $glass->open($ops, 'vault://recovery/ops-1', 'incident-42', 'policy store down', 900);

        self::assertSame([$session], $store->activeFor($session['actor'], $f->now->modify('+899 seconds')), 'round-trips exactly, fractions included');
        self::assertTrue($glass->active($ops));
        self::assertSame([], $store->activeFor($session['actor'], $f->now->modify('+900 seconds')), 'expired at expires_at');
        self::assertSame([], $store->activeFor($session['actor'], $f->now->modify('-1 second')), 'not before it started');
        self::assertSame([], $store->activeFor('psn_someone_else', $f->now));

        $id = $session['audit_id'];
        foreach ([
            "UPDATE silokit_break_glass_sessions SET expires_at = expires_at + interval '1 day' WHERE audit_id = '{$id}'",
            "DELETE FROM silokit_break_glass_sessions WHERE audit_id = '{$id}'",
            'TRUNCATE silokit_break_glass_sessions',
        ] as $sql) {
            try {
                self::$admin->exec($sql);
                $allowed = true;
            } catch (\PDOException) {
                $allowed = false;
            }
            self::assertFalse($allowed, "Allowed: {$sql}");
        }
        $bad = static fn (array $change): array => $change + ['audit_id' => 'aud_' . str_repeat('A', 26)] + $session;
        foreach ([['authentication_assurance' => 'multi_factor'], ['recovery_credential_ref' => 'hunter2'], ['reason' => ' '],
            ['expires_at' => $session['started_at']], ['authorization_ref' => '']] as $change) {
            try {
                $store->insert($bad($change));
                $allowed = true;
            } catch (\PDOException) {
                $allowed = false;
            }
            self::assertFalse($allowed, 'Stored ' . json_encode($change));
        }
    }

    public function testTheWindowCounterSlidesAndPrunesInPostgres(): void
    {
        $counter = new PgWindowCounter(self::$app);
        $key = 'sha256:' . hash('sha256', 'otp|SILO-SHOP-ZA|+27820000001');
        $t0 = new \DateTimeImmutable('2026-12-01T10:00:00.250Z');
        self::assertSame([1, 2, 3], [$counter->hit($key, 600, $t0), $counter->hit($key, 600, $t0->modify('+1 second')), $counter->hit($key, 600, $t0->modify('+2 seconds'))]);
        self::assertSame(1, $counter->hit($key, 600, $t0->modify('+700 seconds')), 'earlier hits left the window');
        self::assertSame(1, $counter->hit('sha256:' . hash('sha256', 'other'), 600, $t0), 'keys are separate');
        self::assertSame([1, 1], [$counter->count($key, 600, $t0->modify('+700 seconds')), $counter->count($key, 600, $t0->modify('+700 seconds'))], 'count() records nothing');

        self::assertSame(5, $counter->prune(600, $t0->modify('+2 hours')), 'all five hits are older than the longest window');
        self::assertSame(0, (int) self::$admin->query('SELECT count(*) FROM silokit_security_hits')->fetchColumn());
        try {
            $counter->hit('+27820000001', 60, $t0);
            self::fail('Stored a key in clear.');
        } catch (\PDOException) {
            $this->addToAssertionCount(1); // CHECK constraint: hashed keys only
        }
    }
}
