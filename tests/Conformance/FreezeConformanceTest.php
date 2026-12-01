<?php

declare(strict_types=1);

namespace SiloKit\Security\Tests\Conformance;

use Opis\JsonSchema\Validator;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Security\FreezeScope;
use SiloKit\Security\Freeze\FreezeService;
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

    public function testTheModuleManifestIsValid(): void
    {
        $manifest = json_decode((string) file_get_contents(\dirname(__DIR__, 2) . '/silokit-module.json'), true);
        $this->valid($manifest, 'schemas/module/manifest.schema.json');
        self::assertSame('mandatory_foundation', $manifest['class'], 'production boot fails without security enforcement (5.4)');
    }
}
