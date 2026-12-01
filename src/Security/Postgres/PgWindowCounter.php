<?php

declare(strict_types=1);

namespace SiloKit\Security\Postgres;

use SiloKit\Security\Runtime\WindowCounter;

/** Hub-backed sliding window (module-security hub migration 0002). */
final class PgWindowCounter implements WindowCounter
{
    public function __construct(private readonly \PDO $hub)
    {
    }

    public function hit(string $key, int $windowSeconds, \DateTimeImmutable $now): int
    {
        $at = $now->format('Y-m-d\TH:i:s.uP');
        $this->hub->prepare('INSERT INTO silokit_security_hits (key, at) VALUES (:key, :at)')->execute(['key' => $key, 'at' => $at]);

        return $this->count($key, $windowSeconds, $now);
    }

    public function count(string $key, int $windowSeconds, \DateTimeImmutable $now): int
    {
        $at = $now->format('Y-m-d\TH:i:s.uP');
        $q = $this->hub->prepare('SELECT count(*) FROM silokit_security_hits WHERE key = :key AND at > :at::timestamptz - make_interval(secs => :window)');
        $q->bindValue('key', $key);
        $q->bindValue('at', $at);
        $q->bindValue('window', $windowSeconds, \PDO::PARAM_INT);
        $q->execute();

        return (int) $q->fetchColumn();
    }

    /** Deletes hits older than the longest window or lock in use (RuleSet::longestWindow). Run periodically. @return int rows removed */
    public function prune(int $longestWindowSeconds, \DateTimeImmutable $now): int
    {
        $q = $this->hub->prepare('DELETE FROM silokit_security_hits WHERE at < :at::timestamptz - make_interval(secs => :window)');
        $q->bindValue('at', $now->format('Y-m-d\TH:i:s.uP'));
        $q->bindValue('window', $longestWindowSeconds, \PDO::PARAM_INT);
        $q->execute();

        return $q->rowCount();
    }
}
