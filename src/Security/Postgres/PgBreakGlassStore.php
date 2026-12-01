<?php

declare(strict_types=1);

namespace SiloKit\Security\Postgres;

use SiloKit\Contracts\Time\Timestamp;
use SiloKit\Security\Emergency\BreakGlassStore;

/** Break-glass sessions in the Hub (module-security hub migration 0003): append-only, expire by time. */
final class PgBreakGlassStore implements BreakGlassStore
{
    private const COLUMNS = ['actor', 'recovery_credential_ref', 'authentication_assurance', 'authorization_ref', 'reason', 'started_at', 'expires_at', 'alert_ref', 'audit_id']; // contract order

    public function __construct(private readonly \PDO $hub)
    {
    }

    public function insert(array $session): void
    {
        $row = [];
        foreach (self::COLUMNS as $c) {
            $row[$c] = $session[$c] ?? throw new \InvalidArgumentException("Break-glass session without {$c}.");
        }
        $this->hub->prepare('INSERT INTO silokit_break_glass_sessions (' . implode(', ', self::COLUMNS) . ')
            VALUES (:' . implode(', :', self::COLUMNS) . ')')->execute($row);
    }

    public function activeFor(string $actor, \DateTimeImmutable $at): array
    {
        $q = $this->hub->prepare('SELECT ' . implode(', ', self::COLUMNS) . ' FROM silokit_break_glass_sessions
            WHERE actor = :actor AND started_at <= :at::timestamptz AND expires_at > :at::timestamptz ORDER BY started_at');
        $q->execute(['actor' => $actor, 'at' => $at->format('Y-m-d\TH:i:s.uP')]);
        $sessions = [];
        foreach ($q->fetchAll(\PDO::FETCH_ASSOC) as $row) {
            foreach (['started_at', 'expires_at'] as $c) {
                $row[$c] = Timestamp::fromDateTime(new \DateTimeImmutable($row[$c]))->toString();
            }
            $sessions[] = $row;
        }

        return $sessions;
    }
}
