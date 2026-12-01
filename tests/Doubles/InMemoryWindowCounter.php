<?php

declare(strict_types=1);

namespace SiloKit\Security\Tests\Doubles;

use SiloKit\Security\Runtime\WindowCounter;

final class InMemoryWindowCounter implements WindowCounter
{
    /** @var array<string, list<int>> key => hit timestamps */
    public array $hits = [];

    public function hit(string $key, int $windowSeconds, \DateTimeImmutable $now): int
    {
        $t = $now->getTimestamp();
        $this->hits[$key][] = $t;

        return $this->count($key, $windowSeconds, $now);
    }

    public function count(string $key, int $windowSeconds, \DateTimeImmutable $now): int
    {
        $t = $now->getTimestamp();

        return \count(array_filter($this->hits[$key] ?? [], static fn (int $h): bool => $h > $t - $windowSeconds));
    }
}
