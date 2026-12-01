<?php

declare(strict_types=1);

namespace SiloKit\Security\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Context\AuthenticatedRequest;
use SiloKit\Contracts\Context\AuthenticationAssurance;
use SiloKit\Contracts\Context\Principal;
use SiloKit\Contracts\Context\RiskLevel;
use SiloKit\Contracts\Context\SecurityContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Core\Silo\MembershipCheck;
use SiloKit\Core\Silo\MembershipDirectory;
use SiloKit\Core\Silo\MembershipResult;
use SiloKit\Core\Silo\Placements;
use SiloKit\Core\Silo\Resolver;
use SiloKit\Core\Silo\ServicePrincipalDirectory;
use SiloKit\Core\Silo\ServicePrincipalGrant;
use SiloKit\Core\Silo\SiloRecord;
use SiloKit\Core\Silo\SiloRegistry;
use SiloKit\Security\Freeze\FreezeService;
use SiloKit\Security\Freeze\StoredFreezeCheck;
use SiloKit\Security\Inspection\Finding;
use SiloKit\Security\Mode;
use SiloKit\Security\Runtime\RuleSet;
use SiloKit\Security\Runtime\SnifferDog;
use SiloKit\Security\Runtime\SnifferDogSignals;
use SiloKit\Security\Tests\Doubles\Fixture as F;
use SiloKit\Security\Tests\Doubles\InMemoryFreezeStore;
use SiloKit\Security\Tests\Doubles\InMemoryWindowCounter;

/** Core's real resolver wired to Sniffer Dog through the contracts SecuritySignals interface. */
final class CoreIntegrationTest extends TestCase implements MembershipDirectory, Placements
{
    private Id $person;
    private Id $persona;
    /** @var list<Finding> */
    private array $findings = [];

    public function check(Id $personId, Id $personaId, SiloId $siloId, bool $live): ?MembershipCheck
    {
        return new MembershipCheck($personId, $personaId, $siloId, $siloId->value === F::SHOP ? MembershipResult::Member : MembershipResult::NotMember, ['buyer'], new \DateTimeImmutable());
    }

    public function connectionFor(string $placementRef): ?string
    {
        return 'conn';
    }

    private function resolver(): Resolver
    {
        $f = new F();
        $store = new InMemoryFreezeStore();
        $dog = new SnifferDog(RuleSet::defaults(), new InMemoryWindowCounter(),
            new FreezeService($store, $f->authorizer(), $f->recorder(), $f, Mode::GuardDog, SiloId::of(F::PLATFORM)),
            new StoredFreezeCheck($store), fn (SiloId $s) => $f->snifferIn($s->value), $f, Mode::GuardDog,
            function (Finding $finding): void { $this->findings[] = $finding; });

        $principals = new class implements ServicePrincipalDirectory {
            public function find(Id $servicePrincipalId): ?ServicePrincipalGrant
            {
                return null;
            }
        };
        $silos = new class implements SiloRegistry {
            public function find(SiloId $siloId): ?SiloRecord
            {
                return new SiloRecord($siloId, 'active', 'pl');
            }
        };

        return new Resolver($this, $principals, $silos, $this, $f, new SnifferDogSignals($dog));
    }

    private function request(string $silo, string $ip, ?string $device = null, ?string $credentialId = null): AuthenticatedRequest
    {
        return new AuthenticatedRequest(Principal::persona($this->person, $this->persona), Id::generate(IdType::Request), Id::generate(IdType::Correlation),
            new SecurityContext($ip, $device, AuthenticationAssurance::MultiFactor, RiskLevel::Low), $silo, $credentialId);
    }

    protected function setUp(): void
    {
        $this->person = Id::generate(IdType::Person);
        $this->persona = Id::generate(IdType::Persona);
    }

    public function testProbingOtherSilosRaisesACriticalFinding(): void
    {
        $resolver = $this->resolver();
        for ($i = 0; $i < 4; ++$i) {
            try {
                $resolver->resolve($this->request(F::OTHER, '198.51.100.' . $i));
            } catch (SiloKitException $e) {
                self::assertSame(ErrorCode::SiloAccessDenied, $e->errorCode);
            }
        }
        self::assertSame(['runtime.silo-leak-probe:critical'], array_map(static fn (Finding $f): string => "{$f->ruleId}:{$f->severity}", $this->findings));
    }

    public function testTheHundredAndFirstRequestInAMinuteIsRateLimited(): void
    {
        $resolver = $this->resolver();
        for ($i = 0; $i < 100; ++$i) {
            $resolver->resolve($this->request(F::SHOP, '203.0.113.9'));
        }
        try {
            $resolver->resolve($this->request(F::SHOP, '203.0.113.9'));
            self::fail('Request 101 was served.');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::RateLimited, $e->errorCode);
        }
        $resolver->resolve($this->request(F::SHOP, '203.0.113.10')); // another address is unaffected
        $this->addToAssertionCount(1);
    }

    public function testAStolenTokenUsedFromAnotherAddressAndDeviceIsRefused(): void
    {
        $resolver = $this->resolver();
        $resolver->resolve($this->request(F::SHOP, '198.51.100.7', 'phone-owner', 'jti-9'));
        $resolver->resolve($this->request(F::SHOP, '198.51.100.8', 'phone-owner', 'jti-9')); // owner's address changed
        try {
            $resolver->resolve($this->request(F::SHOP, '203.0.113.66', 'laptop-thief', 'jti-9'));
            self::fail('A replayed token was accepted.');
        } catch (SiloKitException $e) {
            self::assertSame(ErrorCode::Unauthenticated, $e->errorCode);
        }
        self::assertSame(['runtime.token-replay:critical'], array_map(static fn (Finding $f): string => "{$f->ruleId}:{$f->severity}", $this->findings));
    }
}
