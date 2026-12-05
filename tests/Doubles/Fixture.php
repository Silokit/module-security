<?php

declare(strict_types=1);

namespace SiloKit\Security\Tests\Doubles;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Context\AuthenticationAssurance;
use SiloKit\Contracts\Context\Principal;
use SiloKit\Contracts\Context\RiskLevel;
use SiloKit\Contracts\Context\SecurityContext;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Contracts\Time\Timestamp;
use SiloKit\Core\Audit\AuditLog;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Policy\Authorizer;
use SiloKit\Core\Policy\PolicyDocument;
use SiloKit\Core\Policy\PolicyStore;
use SiloKit\Core\Policy\StoredPolicy;

/** Real Core Authorizer, Policy and AuditRecorder over in-memory storage, with per-Silo policies. */
final class Fixture implements PolicyStore, AuditLog, Clock
{
    public const PLATFORM = 'SILO-PLATFORM';
    public const SHOP = 'SILO-SHOP-ZA';
    public const OTHER = 'SILO-OTHER-ZA';

    /** @var array<string, PolicyDocument> */
    public array $policies = [];
    /** @var array<string, list<array<string, mixed>>> */
    public array $audit = [];
    public \DateTimeImmutable $now;
    public Id $sniffer;
    public bool $auditDown = false;

    public function __construct()
    {
        $this->now = new \DateTimeImmutable('2026-12-01T10:00:00Z');
        $this->sniffer = Id::generate(IdType::ServicePrincipal);
        $this->policy(self::PLATFORM, [['rule_id' => 'lead', 'effect' => 'ALLOW', 'roles' => ['security_lead'], 'actions' => ['FREEZE', 'UNFREEZE'], 'resource_types' => ['freeze']]]);
        foreach ([self::SHOP, self::OTHER] as $silo) {
            $this->policy($silo, [
                ['rule_id' => 'sniffer', 'effect' => 'ALLOW', 'service_principal_ids' => [$this->sniffer->value], 'actions' => ['FREEZE'], 'resource_types' => ['freeze']],
                ['rule_id' => 'reviewer', 'effect' => 'ALLOW', 'roles' => ['reviewer'], 'actions' => ['UNFREEZE', 'FREEZE'], 'resource_types' => ['freeze'],
                    'conditions' => [['attribute' => 'authority', 'operator' => 'in', 'value' => ['authorized_human_reviewer', 'authorized_operator']]]],
            ]);
        }
    }

    public function policy(string $silo, array $rules): void
    {
        $this->policies[$silo] = PolicyDocument::fromContract(['policy_id' => (string) Id::generate(IdType::Policy), 'version' => '1.0.0', 'silo_id' => $silo, 'rules' => $rules]);
    }

    public function authorizer(): Authorizer
    {
        return new Authorizer(new StoredPolicy($this), $this->recorder());
    }

    public function recorder(): AuditRecorder
    {
        return new AuditRecorder($this, $this);
    }

    public static function persona(string $silo, array $roles, ?Id $person = null, AuthenticationAssurance $assurance = AuthenticationAssurance::MultiFactor): SiloContext
    {
        return self::context(Principal::persona($person ?? Id::generate(IdType::Person), Id::generate(IdType::Persona)), $silo, $roles, $assurance);
    }

    public function snifferIn(string $silo): SiloContext
    {
        return self::context(Principal::service($this->sniffer), $silo, ['FREEZE']);
    }

    public function in(int $minutes): Timestamp
    {
        return Timestamp::fromDateTime($this->now->modify(sprintf('%+d minutes', $minutes))); // "+-1" reads as +1 on some PHP versions
    }

    /** @return list<string> "ACTION:result" in a Silo's audit stream */
    public function auditOf(string $silo): array
    {
        return array_map(static fn (array $r): string => "{$r['action']}:{$r['result']}", $this->audit["silo:{$silo}"] ?? []);
    }

    // --- PolicyStore, AuditLog, Clock ---
    public function activeFor(SiloContext $context): ?PolicyDocument
    {
        return $this->policies[$context->siloId->value] ?? null;
    }

    public function head(Scope $stream): ?array
    {
        $records = $this->audit[self::key($stream)] ?? [];
        if ($records === []) {
            return null;
        }
        $last = $records[array_key_last($records)];

        return ['sequence' => $last['sequence'], 'hash' => $last['hash']];
    }

    public function append(Scope $stream, array $record): void
    {
        if ($this->auditDown) {
            throw new \RuntimeException('audit storage unreachable');
        }
        $this->audit[self::key($stream)][] = json_decode(json_encode($record), true);
    }

    public function now(): Timestamp
    {
        return Timestamp::fromDateTime($this->now);
    }

    private static function key(Scope $s): string
    {
        return $s->isHub() ? 'hub' : 'silo:' . $s->siloId;
    }

    private static function context(Principal $p, string $silo, array $roles, AuthenticationAssurance $assurance = AuthenticationAssurance::MultiFactor): SiloContext
    {
        return new SiloContext(SiloId::of($silo), $p, Id::generate(IdType::Request), Id::generate(IdType::Correlation),
            new SecurityContext(null, null, $assurance, RiskLevel::Low), $roles, 'conn', new \DateTimeImmutable());
    }
}
