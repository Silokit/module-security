<?php

declare(strict_types=1);

namespace SiloKit\Security\Tests\Doubles;

use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Security\FreezeScope;
use SiloKit\Security\Freeze\FreezeStore;

final class InMemoryFreezeStore implements FreezeStore
{
    /** @var array<string, array<string, mixed>> */
    public array $freezes = [];
    public bool $down = false;

    public function insert(array $freeze): void
    {
        $this->freezes[$freeze['freeze_id']] = $freeze;
    }

    public function find(string $freezeId): ?array
    {
        return $this->freezes[$freezeId] ?? null;
    }

    public function update(array $freeze, string $expectedStatus): bool
    {
        if (($this->freezes[$freeze['freeze_id']]['status'] ?? null) !== $expectedStatus) {
            return false;
        }
        $this->freezes[$freeze['freeze_id']] = $freeze;

        return true;
    }

    public function blocking(?SiloId $siloId, FreezeScope $scope, string $targetRef): array
    {
        if ($this->down) {
            throw new \RuntimeException('hub unreachable');
        }
        $ids = [];
        foreach ($this->freezes as $f) {
            if ($f['status'] !== 'lifted' && ($f['scope'] === 'platform'
                || ($f['scope'] === 'silo' && $f['silo_id'] === $siloId?->value)
                || ($f['scope'] === $scope->value && $f['silo_id'] === $siloId?->value && $f['target_ref'] === $targetRef))) {
                $ids[] = $f['freeze_id'];
            }
        }

        return $ids;
    }

    public function overdue(\DateTimeImmutable $now): array
    {
        return array_values(array_filter($this->freezes, static fn (array $f): bool => $f['status'] === 'active' && new \DateTimeImmutable($f['review_deadline']) < $now));
    }
}
