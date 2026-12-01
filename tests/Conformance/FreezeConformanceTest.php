<?php

declare(strict_types=1);

namespace SiloKit\Security\Tests\Conformance;

use Opis\JsonSchema\Validator;
use SiloKit\Contracts\Context\AuthenticationAssurance;
use SiloKit\Contracts\Context\Principal;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Security\FreezeScope;
use SiloKit\Contracts\Time\Timestamp;
use SiloKit\Security\Emergency\Alerter;
use SiloKit\Security\Emergency\AttackDog;
use SiloKit\Security\Emergency\BreakGlass;
use SiloKit\Security\Emergency\BreakGlassStore;
use SiloKit\Security\Emergency\EmergencyAuthorizations;
use SiloKit\Security\Emergency\RecoveryCredentials;
use SiloKit\Security\Emergency\Target;
use SiloKit\Security\Freeze\FreezeService;
use SiloKit\Security\Inspection\Finding;
use SiloKit\Security\Mode;
use SiloKit\Security\Tests\Doubles\Fixture as F;
use SiloKit\Security\Tests\Doubles\InMemoryFreezeStore;

final class FreezeConformanceTest extends ContractsTestCase
{
    private function valid(array $doc, string $schema): void
    {
        $v = new Validator();
        $v->resolver()->registerPrefix('https://silokit.local/contracts/', self::dir() . '/');
        $result = $v->validate(json_decode(json_encode($doc)), "https://silokit.local/contracts/{$schema}");
        self::assertTrue($result->isValid(), json_encode($doc, JSON_PRETTY_PRINT));
    }

    public function testEveryFreezeRecordTheServiceProducesIsAValidContractRecord(): void
    {
        $f = new F();
        $store = new InMemoryFreezeStore();
        $svc = new FreezeService($store, $f->authorizer(), $f->recorder(), $f, Mode::GuardDog, SiloId::of(F::PLATFORM));
        $lead = F::persona(F::PLATFORM, ['security_lead']);

        $records = [
            $svc->freeze($f->snifferIn(F::SHOP), FreezeScope::Wallet, 'wal_1', 'velocity', ['ev'], $f->in(60), ['per_x'], 'velocity'),
            $svc->freeze($f->snifferIn(F::SHOP), FreezeScope::Silo, F::SHOP, 'leak burst', ['ev'], $f->in(15), [], 'silo-leak', true, 'esc-1'),
            $svc->freeze($lead, FreezeScope::Order, 'ord_1', 'manual', ['case'], $f->in(60), [], null, false, null, SiloId::of(F::OTHER)),
            $svc->freeze($lead, FreezeScope::Platform, 'payouts', 'breach', ['inc'], $f->in(30)),
        ];
        $f->now = $f->now->modify('+2 hours');
        $svc->escalateOverdue($f->snifferIn(F::SHOP), fn (): string => 'page-1');
        $records[] = $store->find($records[0]['freeze_id']);
        $records[] = $svc->lift($lead, $records[2]['freeze_id'], 'cleared', true);

        foreach ($records as $record) {
            $this->valid($record, 'schemas/security/freeze.schema.json');
        }
    }

    public function testEmergencyFreezesAndBreakGlassRecordsAreValidContractRecords(): void
    {
        $f = new F();
        $svc = new FreezeService(new InMemoryFreezeStore(), $f->authorizer(), $f->recorder(), $f, Mode::GuardDog, SiloId::of(F::PLATFORM));
        $alerter = new class () implements Alerter {
            public function alert(string $event, array $details): string
            {
                return 'alert-1';
            }
        };
        $c = (new AttackDog($svc, $alerter))->contain(F::persona(F::SHOP, ['reviewer']), [new Target(FreezeScope::Wallet, 'wal_1'), new Target(FreezeScope::Order, 'ord_1')],
            'burst', ['ev'], $f->in(60));
        foreach ($c->applied as $record) {
            $this->valid($record, 'schemas/security/freeze.schema.json');
        }

        $yes = new class () implements RecoveryCredentials, EmergencyAuthorizations, BreakGlassStore {
            public function verify(string $credentialRef, Principal $principal): bool
            {
                return true;
            }

            public function permits(string $authorizationRef, Principal $principal, \DateTimeImmutable $at): bool
            {
                return true;
            }

            public function insert(array $session): void
            {
            }

            public function activeFor(string $actor, \DateTimeImmutable $at): array
            {
                return [];
            }
        };
        $session = (new BreakGlass($yes, $yes, $alerter, $f->recorder(), $yes, $f, 3600))
            ->open(F::persona(F::PLATFORM, ['ops'], null, AuthenticationAssurance::PhishingResistant), 'vault://recovery/ops-1', 'incident-42', 'policy store down', 900);
        $this->valid($session, 'schemas/security/break-glass.schema.json');
    }

    public function testTheModuleManifestIsValid(): void
    {
        $manifest = json_decode((string) file_get_contents(\dirname(__DIR__, 2) . '/silokit-module.json'), true);
        $this->valid($manifest, 'schemas/module/manifest.schema.json');
        self::assertSame('mandatory_foundation', $manifest['class'], 'production boot fails without security enforcement (5.4)');
    }

    public function testFindingsAreValidInEveryMode(): void
    {
        foreach (Mode::cases() as $mode) {
            foreach (Finding::SEVERITIES as $severity) {
                $this->valid((new Finding('secret', $severity, 'secret.x', 'Something', 'a.php:1'))->toContract($mode, Timestamp::parse('2026-12-01T10:00:00Z')),
                    'schemas/security/finding.schema.json');
            }
        }
        $schema = self::json('schemas/security/finding.schema.json')['properties'];
        self::assertSame($schema['layer']['enum'], Finding::LAYERS);
        self::assertSame($schema['severity']['enum'], Finding::SEVERITIES);
    }
}
