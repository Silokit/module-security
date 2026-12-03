<?php

declare(strict_types=1);

namespace SiloKit\Security;

use SiloKit\Contracts\Context\AuthenticationAssurance;
use SiloKit\Contracts\Context\Principal;
use SiloKit\Contracts\Context\RiskLevel;
use SiloKit\Contracts\Context\SecurityContext;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Module\Extension;
use SiloKit\Contracts\Module\Provider;
use SiloKit\Contracts\Module\Services;
use SiloKit\Contracts\Security\FreezeCheck;
use SiloKit\Contracts\Security\SecurityExtension;
use SiloKit\Contracts\Security\SecuritySignals;
use SiloKit\Security\Freeze\FreezeService;
use SiloKit\Security\Freeze\StoredFreezeCheck;
use SiloKit\Security\Postgres\PgFreezeStore;
use SiloKit\Security\Postgres\PgWindowCounter;
use SiloKit\Security\Runtime\RuleSet;
use SiloKit\Security\Runtime\SnifferDog;
use SiloKit\Security\Runtime\SnifferDogSignals;

/**
 * Sniffer Dog as an application gets it (D36): `$kit->extension('security')`. Booted by Core from
 * silokit.yaml; freezes are authorized and audited on their own sessions, so a freeze decided while an
 * application transaction is open never waits on it. Runtime configuration: `sniffer_principal_id`,
 * the service principal Sniffer Dog acts as.
 */
final class SecurityModule implements Provider, SecurityExtension
{
    private function __construct(
        private readonly FreezeService $freezeService,
        private readonly FreezeCheck $freezeCheck,
        private readonly SecuritySignals $signals,
    ) {
    }

    public static function name(): string
    {
        return 'security';
    }

    public static function after(): array
    {
        return [];
    }

    public static function boot(Services $services): Extension
    {
        $principal = Id::of(IdType::ServicePrincipal, (string) ($services->config()['sniffer_principal_id'] ?? ''));
        $mode = Mode::from($services->securityMode());
        $store = new PgFreezeStore($services->hub());
        $check = new StoredFreezeCheck($store);
        $freezes = new FreezeService($store, $services->ownSessionAuthorization(), $services->ownSessionAudit(), $services->clock(), $mode, $services->platformSiloId());
        $snifferIn = static fn (SiloId $silo): SiloContext => new SiloContext($silo, Principal::service($principal), Id::generate(IdType::Request),
            Id::generate(IdType::Correlation), new SecurityContext(null, null, AuthenticationAssurance::ServiceCredential, RiskLevel::Low), [],
            $services->connectionFor($silo), new \DateTimeImmutable());
        $dog = new SnifferDog(RuleSet::defaults(), new PgWindowCounter($services->hub()), $freezes, $check, $snifferIn, $services->clock(), $mode);

        return new self($freezes, $check, new SnifferDogSignals($dog));
    }

    public function freezeCheck(): FreezeCheck
    {
        return $this->freezeCheck;
    }

    public function signals(): SecuritySignals
    {
        return $this->signals;
    }

    public function freezes(): FreezeService
    {
        return $this->freezeService;
    }
}
