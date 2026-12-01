<?php

declare(strict_types=1);

namespace SiloKit\Security\Freeze;

use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Security\FreezeScope;

/** Freezes in the Hub, stored as contract security/freeze records. Never deleted. */
interface FreezeStore
{
    /** @param array<string, mixed> $freeze */
    public function insert(array $freeze): void;

    /** @return array<string, mixed>|null */
    public function find(string $freezeId): ?array;

    /**
     * Replaces the record only if its status is still $expectedStatus (compare-and-set).
     *
     * @param array<string, mixed> $freeze
     * @return bool false when the status changed concurrently
     */
    public function update(array $freeze, string $expectedStatus): bool;

    /**
     * Not-lifted freezes that block this target: the platform, the Silo, or the target itself.
     *
     * @return list<string> freeze ids
     */
    public function blocking(?SiloId $siloId, FreezeScope $scope, string $targetRef): array;

    /** @return list<array<string, mixed>> active freezes whose review deadline has passed */
    public function overdue(\DateTimeImmutable $now): array;
}
