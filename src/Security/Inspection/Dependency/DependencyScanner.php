<?php

declare(strict_types=1);

namespace SiloKit\Security\Inspection\Dependency;

use Composer\Semver\Semver;
use Composer\Semver\VersionParser;
use SiloKit\Security\Inspection\Finding;

/**
 * Dependency vulnerability analysis and supply-chain verification for a Composer project (spec 10
 * inspection layers "dependency" and "supply_chain"; 5.5 pinned versions, approved sources).
 *
 * supply_chain: the lock file exists, parses and matches composer.json (Composer's content hash);
 * every package comes from an approved host over HTTPS, pinned to a commit, not from a local path;
 * Composer plugins (which run code at install time) are allowed by name, never globally; moving
 * dev branches and abandoned packages are warned about.
 * dependency: every locked package is checked against advisories; if advisories can't be fetched,
 * or a version can't be compared, that is a finding, never a silent pass.
 */
final class DependencyScanner
{
    private const HASH_KEYS = ['name', 'version', 'require', 'require-dev', 'conflict', 'replace', 'provide', 'minimum-stability', 'prefer-stable', 'repositories', 'extra'];

    /** @param list<string> $approvedHosts hosts packages may be downloaded from, e.g. api.github.com */
    public function __construct(
        private readonly AdvisorySource $advisories,
        private readonly array $approvedHosts,
    ) {
        if ($approvedHosts === []) {
            throw new \InvalidArgumentException('Name the approved package hosts; an empty list would approve nothing.');
        }
    }

    /** @return list<Finding> */
    public function scanProject(string $directory, string $composerFile = 'composer.json'): array
    {
        $manifestPath = rtrim($directory, '/') . '/' . $composerFile;
        $lockFile = preg_replace('/\.json$/D', '.lock', $composerFile);
        $lockPath = rtrim($directory, '/') . '/' . $lockFile;

        $manifest = self::json($manifestPath);
        if ($manifest === null) {
            return [new Finding('supply_chain', 'high', 'supply_chain.manifest-unreadable', 'composer.json is missing or not valid JSON.', $composerFile)];
        }
        $lock = self::json($lockPath);
        if ($lock === null) {
            return [new Finding('supply_chain', 'high', 'supply_chain.lock-missing',
                'No valid lock file: dependency versions are not pinned (spec 5.5).', $lockFile)];
        }

        $findings = [];
        if (!\is_string($lock['content-hash'] ?? null) || !hash_equals($lock['content-hash'], self::contentHash($manifest))) {
            $findings[] = new Finding('supply_chain', 'high', 'supply_chain.lock-stale',
                'The lock file does not match composer.json: what is installed is not what was reviewed.', $lockFile);
        }
        $allowPlugins = $manifest['config']['allow-plugins'] ?? [];
        if ($allowPlugins === true) {
            $findings[] = new Finding('supply_chain', 'high', 'supply_chain.plugins-allowed-globally',
                'config.allow-plugins is true: any dependency may run code during install.', "{$composerFile}#config.allow-plugins");
        }

        $packages = [...(\is_array($lock['packages'] ?? null) ? $lock['packages'] : []), ...(\is_array($lock['packages-dev'] ?? null) ? $lock['packages-dev'] : [])];
        $versions = [];
        foreach ($packages as $p) {
            $name = \is_string($p['name'] ?? null) ? strtolower($p['name']) : null;
            $version = \is_string($p['version'] ?? null) ? $p['version'] : null;
            if ($name === null || $version === null) {
                $findings[] = new Finding('supply_chain', 'high', 'supply_chain.lock-malformed', 'A locked package has no name or version.', $lockFile);
                continue;
            }
            $where = "{$lockFile}#{$name}";
            $versions[$name] = $version;
            array_push($findings, ...$this->provenance($p, $name, $where));
            if (($p['type'] ?? null) === 'composer-plugin' && $allowPlugins !== true && (\is_array($allowPlugins) ? $allowPlugins[$name] ?? null : null) !== true) {
                $findings[] = new Finding('supply_chain', 'high', 'supply_chain.plugin-not-allowed', "{$name} is a Composer plugin not explicitly allowed.", $where);
            }
            if (str_starts_with($version, 'dev-') || str_ends_with($version, '-dev')) {
                $findings[] = new Finding('supply_chain', 'medium', 'supply_chain.dev-version', "{$name} is locked to a development branch ({$version}), not a release.", $where);
            }
            if (!empty($p['abandoned'])) {
                $findings[] = new Finding('supply_chain', 'medium', 'supply_chain.abandoned', "{$name} is abandoned" . (\is_string($p['abandoned']) ? "; use {$p['abandoned']}" : '') . '.', $where);
            }
        }

        return [...$findings, ...$this->vulnerabilities($versions, $lockFile)];
    }

    /** Composer's own lock content hash (Locker::getContentHash). */
    public static function contentHash(array $manifest): string
    {
        $relevant = [];
        foreach (array_intersect(self::HASH_KEYS, array_keys($manifest)) as $key) {
            $relevant[$key] = $manifest[$key];
        }
        if (isset($manifest['config']['platform'])) {
            $relevant['config']['platform'] = $manifest['config']['platform'];
        }
        ksort($relevant);

        return md5((string) json_encode($relevant, 0));
    }

    /** @return list<Finding> */
    private function provenance(array $p, string $name, string $where): array
    {
        $dist = \is_array($p['dist'] ?? null) ? $p['dist'] : [];
        $source = \is_array($p['source'] ?? null) ? $p['source'] : [];
        if (($dist['type'] ?? null) === 'path' || ($source['type'] ?? null) === 'path') {
            return [new Finding('supply_chain', 'high', 'supply_chain.path-dependency', "{$name} comes from a local path, not a reviewed release.", $where)];
        }
        $findings = [];
        $urls = array_filter([$dist['url'] ?? null, $source['url'] ?? null], 'is_string');
        if ($urls === []) {
            $findings[] = new Finding('supply_chain', 'high', 'supply_chain.no-source', "{$name} has no download or source URL.", $where);
        }
        foreach ($urls as $url) {
            $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
            $host = strtolower((string) parse_url($url, PHP_URL_HOST));
            if ($scheme !== 'https') {
                $findings[] = new Finding('supply_chain', 'high', 'supply_chain.insecure-transport', "{$name} is fetched without HTTPS.", $where);
            } elseif (!\in_array($host, $this->approvedHosts, true)) {
                $findings[] = new Finding('supply_chain', 'high', 'supply_chain.unapproved-host', "{$name} is fetched from an unapproved host ({$host}).", $where);
            }
        }
        $reference = $dist['reference'] ?? $source['reference'] ?? null;
        if (!\is_string($reference) || preg_match('/^[0-9a-f]{40}$/D', $reference) !== 1) {
            $findings[] = new Finding('supply_chain', 'high', 'supply_chain.unpinned-reference', "{$name} is not pinned to a commit.", $where);
        }

        return $findings;
    }

    /** @param array<string, string> $versions @return list<Finding> */
    private function vulnerabilities(array $versions, string $lockFile): array
    {
        if ($versions === []) {
            return [];
        }
        try {
            $advisories = $this->advisories->advisoriesFor(array_keys($versions));
        } catch (\Throwable) {
            return [new Finding('dependency', 'high', 'dependency.advisories-unavailable',
                'Security advisories could not be checked; dependencies are unverified.', $lockFile)];
        }
        $parser = new VersionParser();
        $findings = [];
        foreach ($versions as $name => $version) {
            foreach ($advisories[$name] ?? [] as $a) {
                $where = "{$lockFile}#{$name}";
                try {
                    // A development branch has no release number to compare: Semver would answer
                    // "not affected", which is a silent pass. It is unverifiable instead.
                    if ($parser->parseStability($version) === 'dev') {
                        throw new \UnexpectedValueException('development version');
                    }
                    $affected = Semver::satisfies($version, $a->affectedVersions);
                } catch (\Throwable) {
                    $findings[] = new Finding('dependency', 'medium', 'dependency.version-unverifiable',
                        "{$name} {$version} could not be compared with advisory {$a->advisoryId}.", $where);
                    continue;
                }
                if ($affected) {
                    $findings[] = new Finding('dependency', $a->findingSeverity(), 'dependency.known-vulnerability',
                        "{$name} {$version} is affected by {$a->advisoryId}: {$a->title}", $where);
                }
            }
        }

        return $findings;
    }

    private static function json(string $path): ?array
    {
        if (!is_file($path)) {
            return null;
        }
        try {
            $data = json_decode((string) file_get_contents($path), true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }

        return \is_array($data) ? $data : null;
    }
}
