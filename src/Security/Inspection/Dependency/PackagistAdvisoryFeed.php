<?php

declare(strict_types=1);

namespace SiloKit\Security\Inspection\Dependency;

/**
 * Advisories from a saved Packagist security-advisories response
 * (GET https://packagist.org/api/security-advisories/?packages[]=…). Fetching is left to CI or the
 * operator: Sniffer Dog itself makes no network calls. A feed older than $maxAgeSeconds is refused,
 * so a stale snapshot can't pass for a current check.
 */
final class PackagistAdvisoryFeed implements AdvisorySource
{
    /** @param array<string, list<Advisory>> $advisories */
    private function __construct(private readonly array $advisories)
    {
    }

    /** @throws \RuntimeException stale, future-dated or malformed feed */
    public static function fromJson(string $json, \DateTimeImmutable $fetchedAt, \DateTimeImmutable $now, int $maxAgeSeconds): self
    {
        if ($now->getTimestamp() - $fetchedAt->getTimestamp() > $maxAgeSeconds || $fetchedAt > $now) {
            throw new \RuntimeException('The advisory feed is stale or from the future.');
        }
        try {
            $data = json_decode($json, true, 64, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new \RuntimeException('The advisory feed is not valid JSON.', 0, $e);
        }
        if (!\is_array($data) || !\is_array($data['advisories'] ?? null)) {
            throw new \RuntimeException('Not a Packagist security-advisories response.');
        }
        $byPackage = [];
        foreach ($data['advisories'] as $package => $list) {
            if (!\is_string($package) || !\is_array($list)) {
                throw new \RuntimeException('Malformed advisory feed.');
            }
            foreach ($list as $a) {
                if (!\is_string($a['advisoryId'] ?? null) || !\is_string($a['affectedVersions'] ?? null)) {
                    throw new \RuntimeException("Malformed advisory for {$package}.");
                }
                $byPackage[strtolower($package)][] = new Advisory(strtolower($package), $a['advisoryId'], $a['affectedVersions'],
                    \is_string($a['title'] ?? null) ? $a['title'] : $a['advisoryId'], \is_string($a['severity'] ?? null) ? strtolower($a['severity']) : null);
            }
        }

        return new self($byPackage);
    }

    public function advisoriesFor(array $packageNames): array
    {
        $out = [];
        foreach ($packageNames as $name) {
            $out[$name] = $this->advisories[strtolower($name)] ?? [];
        }

        return $out;
    }
}
