<?php

declare(strict_types=1);

namespace SiloKit\Security\Runtime;

/** Sliding-window counting shared by every application server (so limits hold across a cluster). */
interface WindowCounter
{
    /** Records one hit now and returns the hits for $key within the last $windowSeconds, including it. */
    public function hit(string $key, int $windowSeconds, \DateTimeImmutable $now): int;

    /** The hits for $key within the last $windowSeconds, without recording one. */
    public function count(string $key, int $windowSeconds, \DateTimeImmutable $now): int;
}
