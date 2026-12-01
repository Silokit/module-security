<?php

declare(strict_types=1);

namespace SiloKit\Security\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Time\Timestamp;
use SiloKit\Security\Inspection\Dependency\Advisory;
use SiloKit\Security\Inspection\Dependency\AdvisorySource;
use SiloKit\Security\Inspection\Dependency\DependencyScanner;
use SiloKit\Security\Inspection\Dependency\PackagistAdvisoryFeed;
use SiloKit\Security\Inspection\Finding;
use SiloKit\Security\Mode;

/** Spec 10 inspection layers "dependency" and "supply_chain"; 5.5 pinned versions and approved sources. */
final class DependencyScannerTest extends TestCase implements AdvisorySource
{
    private string $dir;
    /** @var array<string, list<Advisory>> */
    public array $known = [];
    public bool $feedDown = false;
    private array $manifest;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/silokit-dep-' . bin2hex(random_bytes(5));
        mkdir($this->dir, 0700);
        $this->manifest = ['name' => 'acme/shop', 'require' => ['php' => '^8.2', 'acme/money' => '^1.2'], 'config' => ['allow-plugins' => ['acme/installer' => true]]];
    }

    protected function tearDown(): void
    {
        exec('rm -r ' . escapeshellarg($this->dir));
    }

    public function advisoriesFor(array $packageNames): array
    {
        if ($this->feedDown) {
            throw new \RuntimeException('feed down');
        }

        return array_intersect_key($this->known, array_flip($packageNames));
    }

    private static function package(string $name, string $version, array $override = []): array
    {
        $ref = sha1($name . $version);

        return array_replace(['name' => $name, 'version' => $version, 'type' => 'library',
            'source' => ['type' => 'git', 'url' => "https://github.com/{$name}.git", 'reference' => $ref],
            'dist' => ['type' => 'zip', 'url' => "https://api.github.com/repos/{$name}/zipball/{$ref}", 'reference' => $ref, 'shasum' => '']], $override);
    }

    /** @return list<string> "severity rule location" */
    private function scan(array $packages, ?array $manifest = null, bool $writeLock = true, ?string $hash = null): array
    {
        $manifest ??= $this->manifest;
        file_put_contents("{$this->dir}/composer.json", json_encode($manifest));
        if ($writeLock) {
            file_put_contents("{$this->dir}/composer.lock", json_encode(['content-hash' => $hash ?? DependencyScanner::contentHash($manifest), 'packages' => $packages, 'packages-dev' => []]));
        }

        return array_map(static fn (Finding $f): string => "{$f->severity} {$f->ruleId} {$f->location}",
            (new DependencyScanner($this, ['api.github.com', 'github.com']))->scanProject($this->dir));
    }

    public function testAPinnedLockFromApprovedHostsWithNoAdvisoriesIsClean(): void
    {
        self::assertSame([], $this->scan([self::package('acme/money', '1.2.3')]));
    }

    public function testTheContentHashIsComposersOwn(): void
    {
        foreach (['composer.local.json', 'composer.json'] as $file) {
            $lock = \dirname(__DIR__, 2) . '/' . preg_replace('/json$/', 'lock', $file);
            if (is_file($lock)) {
                $manifest = json_decode((string) file_get_contents(\dirname(__DIR__, 2) . "/{$file}"), true);
                self::assertSame(json_decode((string) file_get_contents($lock), true)['content-hash'], DependencyScanner::contentHash($manifest), "{$file}: matches what Composer wrote");
            }
        }
    }

    public function testMissingStaleOrUnreadableLocksAreHighFindings(): void
    {
        self::assertSame(['high supply_chain.lock-missing composer.lock'], $this->scan([], writeLock: false));
        self::assertSame(['high supply_chain.lock-stale composer.lock'], $this->scan([self::package('acme/money', '1.2.3')], hash: md5('other')));
        file_put_contents("{$this->dir}/composer.lock", '{nope');
        self::assertSame(['high supply_chain.lock-missing composer.lock'], (array_map(static fn (Finding $f): string => "{$f->severity} {$f->ruleId} {$f->location}",
            (new DependencyScanner($this, ['github.com']))->scanProject($this->dir))));
        unlink("{$this->dir}/composer.json");
        self::assertSame('supply_chain.manifest-unreadable', (new DependencyScanner($this, ['github.com']))->scanProject($this->dir)[0]->ruleId);
    }

    public function testPlatformConfigIsPartOfTheHash(): void
    {
        $withPlatform = $this->manifest + ['config' => []];
        $withPlatform['config']['platform'] = ['php' => '8.2.0'];
        self::assertSame(['high supply_chain.lock-stale composer.lock'],
            $this->scan([self::package('acme/money', '1.2.3')], $withPlatform, hash: DependencyScanner::contentHash($this->manifest)));
        self::assertSame([], $this->scan([self::package('acme/money', '1.2.3')], $withPlatform));
    }

    public function testProvenanceMustBeHttpsApprovedPinnedAndNotALocalPath(): void
    {
        $f = $this->scan([
            self::package('acme/a', '1.0.0', ['dist' => ['type' => 'zip', 'url' => 'http://api.github.com/x.zip', 'reference' => sha1('a')]]),
            self::package('acme/b', '1.0.0', ['source' => ['type' => 'git', 'url' => 'https://evil.example/b.git', 'reference' => sha1('b')], 'dist' => null]),
            self::package('acme/c', '1.0.0', ['source' => null, 'dist' => ['type' => 'zip', 'url' => 'https://api.github.com/c.zip', 'reference' => 'main']]),
            self::package('acme/d', 'dev-main', ['dist' => ['type' => 'path', 'url' => '../d', 'reference' => sha1('d')], 'source' => null]),
            self::package('acme/e', '1.0.0', ['source' => null, 'dist' => null]),
            self::package('acme/f', '1.0.0', ['source' => ['type' => 'path', 'url' => '../f', 'reference' => sha1('f')], 'dist' => null]),
        ]);
        self::assertSame([
            'high supply_chain.insecure-transport composer.lock#acme/a',
            'high supply_chain.unapproved-host composer.lock#acme/b',
            'high supply_chain.unpinned-reference composer.lock#acme/c',
            'high supply_chain.path-dependency composer.lock#acme/d',
            'medium supply_chain.dev-version composer.lock#acme/d',
            'high supply_chain.no-source composer.lock#acme/e',
            'high supply_chain.unpinned-reference composer.lock#acme/e',
            'high supply_chain.path-dependency composer.lock#acme/f',
        ], $f);
    }

    public function testPluginsRunCodeAtInstallSoTheyMustBeAllowedByName(): void
    {
        $plugin = self::package('acme/sneaky', '1.0.0', ['type' => 'composer-plugin']);
        self::assertSame(['high supply_chain.plugin-not-allowed composer.lock#acme/sneaky'], $this->scan([$plugin, self::package('acme/installer', '1.0.0', ['type' => 'composer-plugin'])]));
        self::assertSame(['high supply_chain.plugins-allowed-globally composer.json#config.allow-plugins'],
            $this->scan([$plugin], ['name' => 'acme/shop', 'config' => ['allow-plugins' => true]]));
        self::assertSame(['high supply_chain.plugin-not-allowed composer.lock#acme/sneaky'],
            $this->scan([$plugin], ['name' => 'acme/shop', 'config' => ['allow-plugins' => ['acme/sneaky' => false]]]));
    }

    public function testDevBranchesAndAbandonedPackagesWarn(): void
    {
        self::assertSame(['medium supply_chain.dev-version composer.lock#acme/a', 'medium supply_chain.dev-version composer.lock#acme/b',
            'medium supply_chain.abandoned composer.lock#acme/c'], $this->scan([self::package('acme/a', 'dev-main'), self::package('acme/b', '2.x-dev'),
            self::package('acme/c', '1.0.0', ['abandoned' => 'acme/d'])]));
    }

    public function testKnownVulnerabilitiesMatchTheLockedVersionOnly(): void
    {
        $this->known['acme/money'] = [
            new Advisory('acme/money', 'PKSA-1', '>=1.0,<1.2.4|>=2.0,<2.0.1', 'Rounding lets refunds exceed payments', 'critical'),
            new Advisory('acme/money', 'PKSA-2', '<1.0', 'Old bug', 'low'),
            new Advisory('acme/money', 'PKSA-3', '>=1.2.0,<1.3.0', 'No severity given', null),
        ];
        self::assertSame(['critical dependency.known-vulnerability composer.lock#acme/money', 'high dependency.known-vulnerability composer.lock#acme/money'],
            $this->scan([self::package('acme/money', '1.2.3')]));
        self::assertSame([], $this->scan([self::package('acme/money', '1.3.0')]));
        self::assertSame(['critical dependency.known-vulnerability composer.lock#acme/money'], $this->scan([self::package('acme/money', 'v2.0.0')]));
    }

    public function testWhatCantBeCheckedIsAFindingNeverAPass(): void
    {
        $this->known['acme/money'] = [new Advisory('acme/money', 'PKSA-9', 'not a constraint ~~', 't', 'high')];
        self::assertSame(['medium dependency.version-unverifiable composer.lock#acme/money'], $this->scan([self::package('acme/money', '1.2.3')]));
        $this->known['acme/money'] = [new Advisory('acme/money', 'PKSA-8', '<1.2.4', 't', 'high')];
        self::assertSame(['medium supply_chain.dev-version composer.lock#acme/money', 'medium dependency.version-unverifiable composer.lock#acme/money'],
            $this->scan([self::package('acme/money', 'dev-main')]), 'a branch is never silently "not affected"');
        self::assertSame([], $this->scan([self::package('acme/money', '1.2.4')]));
        $this->known = [];
        $this->feedDown = true;
        self::assertSame(['high dependency.advisories-unavailable composer.lock'], $this->scan([self::package('acme/money', '1.2.3')]));
    }

    public function testGuardDogBlocksSupplyChainProblemsPuppyWarns(): void
    {
        $finding = (new DependencyScanner($this, ['github.com']))->scanProject('/nonexistent')[0];
        self::assertSame(['block', 'warn'], [$finding->action(Mode::GuardDog), $finding->action(Mode::Puppy)]);
        self::assertSame('supply_chain', $finding->toContract(Mode::GuardDog, Timestamp::parse('2026-12-01T10:00:00Z'))['layer']);
        $this->expectException(\InvalidArgumentException::class);
        new DependencyScanner($this, []);
    }

    public function testThePackagistFeedParsesAndRefusesStaleOrMalformedSnapshots(): void
    {
        $now = new \DateTimeImmutable('2026-12-01T10:00:00Z');
        $json = json_encode(['advisories' => ['Acme/Money' => [['advisoryId' => 'PKSA-1', 'packageName' => 'acme/money', 'affectedVersions' => '<1.2.4',
            'title' => 'Rounding', 'severity' => 'HIGH', 'cve' => null]]]]);
        $feed = PackagistAdvisoryFeed::fromJson($json, $now->modify('-1 hour'), $now, 86400);
        $a = $feed->advisoriesFor(['acme/money', 'acme/other']);
        self::assertSame(['PKSA-1', '<1.2.4', 'high', []], [$a['acme/money'][0]->advisoryId, $a['acme/money'][0]->affectedVersions, $a['acme/money'][0]->severity, $a['acme/other']]);

        self::assertSame('PKSA-1', $feed->advisoriesFor(['ACME/money'])['ACME/money'][0]->advisoryId, 'names are case-insensitive');
        self::assertCount(1, PackagistAdvisoryFeed::fromJson($json, $now->modify('-1 day'), $now, 86400)->advisoriesFor(['acme/money'])['acme/money'], 'exactly the limit');
        foreach ([[$json, '-1 day -1 second'], [$json, '+1 second'], ['{"x":1}', '-1 hour'], ['{"advisories":{"a/b":[{"advisoryId":"x"}]}}', '-1 hour'], ['nope', '-1 hour']] as [$body, $age]) {
            $accepted = true;
            try {
                PackagistAdvisoryFeed::fromJson($body, $now->modify($age), $now, 86400);
            } catch (\RuntimeException) {
                $accepted = false; // (PHPUnit's fail() is a RuntimeException too, so assert outside the try)
            }
            self::assertFalse($accepted, "Accepted {$age}: {$body}");
        }
    }
}
