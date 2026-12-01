<?php

declare(strict_types=1);

namespace SiloKit\Security\Emergency;

/** Break-glass sessions (contracts security/break-glass). */
interface BreakGlassStore
{
    /** @param array<string, mixed> $session */
    public function insert(array $session): void;

    /** @return list<array<string, mixed>> sessions of this actor in force at $at */
    public function activeFor(string $actor, \DateTimeImmutable $at): array;
}
