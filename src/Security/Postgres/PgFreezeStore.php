<?php

declare(strict_types=1);

namespace SiloKit\Security\Postgres;

use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Security\FreezeScope;
use SiloKit\Security\Freeze\FreezeStore;

/** Freezes in the Hub database (module-security hub migration 0001). */
final class PgFreezeStore implements FreezeStore
{
    public function __construct(private readonly \PDO $hub)
    {
    }

    public function insert(array $freeze): void
    {
        $this->hub->prepare('INSERT INTO silokit_freezes (freeze_id, scope, target_ref, silo_id, status, review_deadline, record)
            VALUES (:id, :scope, :target, :silo, :status, :deadline, :record::jsonb)')->execute([
            'id' => $freeze['freeze_id'], 'scope' => $freeze['scope'], 'target' => $freeze['target_ref'], 'silo' => $freeze['silo_id'],
            'status' => $freeze['status'], 'deadline' => $freeze['review_deadline'], 'record' => self::json($freeze),
        ]);
    }

    public function find(string $freezeId): ?array
    {
        $q = $this->hub->prepare('SELECT record::text FROM silokit_freezes WHERE freeze_id = :id');
        $q->execute(['id' => $freezeId]);
        $json = $q->fetchColumn();

        return $json === false ? null : json_decode($json, true, flags: JSON_THROW_ON_ERROR);
    }

    public function update(array $freeze, string $expectedStatus): bool
    {
        $u = $this->hub->prepare('UPDATE silokit_freezes SET status = :status, record = :record::jsonb
            WHERE freeze_id = :id AND status = :expected');
        $u->execute(['status' => $freeze['status'], 'record' => self::json($freeze), 'id' => $freeze['freeze_id'], 'expected' => $expectedStatus]);

        return $u->rowCount() === 1;
    }

    public function blocking(?SiloId $siloId, FreezeScope $scope, string $targetRef): array
    {
        $q = $this->hub->prepare("SELECT freeze_id FROM silokit_freezes WHERE status <> 'lifted' AND (
                scope = 'platform'
             OR (scope = 'silo' AND silo_id = :silo)
             OR (scope = :scope AND silo_id = :silo AND target_ref = :target))
            ORDER BY created_at, freeze_id");
        $q->execute(['silo' => $siloId?->value, 'scope' => $scope->value, 'target' => $targetRef]);

        return $q->fetchAll(\PDO::FETCH_COLUMN);
    }

    public function overdue(\DateTimeImmutable $now): array
    {
        $q = $this->hub->prepare("SELECT record::text FROM silokit_freezes WHERE status = 'active' AND review_deadline < :now ORDER BY review_deadline");
        $q->execute(['now' => $now->format(\DATE_RFC3339_EXTENDED)]);

        return array_map(static fn (string $j): array => json_decode($j, true, flags: JSON_THROW_ON_ERROR), $q->fetchAll(\PDO::FETCH_COLUMN));
    }

    /** @param array<string, mixed> $freeze */
    private static function json(array $freeze): string
    {
        return json_encode($freeze, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }
}
