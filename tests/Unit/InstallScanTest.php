<?php

declare(strict_types=1);

namespace SiloKit\Security\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Security\Inspection\InstallScan;
use SiloKit\Security\Mode;
use SiloKit\Security\Tests\Doubles\Fixture;

final class InstallScanTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/silokit-mod-' . bin2hex(random_bytes(5));
        mkdir("{$this->dir}/src", 0700, true);
    }

    protected function tearDown(): void
    {
        exec('rm -r ' . escapeshellarg($this->dir));
    }

    private function module(string $php): string
    {
        file_put_contents("{$this->dir}/src/Stokvel.php", "<?php\n{$php}\n");

        return $this->dir;
    }

    public function testACleanModulePasses(): void
    {
        $r = (new InstallScan(new Fixture(), Mode::GuardDog))->scan('stokvel', '1.0.0', $this->module('final class Stokvel { public function members(): array { return []; } }'));
        self::assertTrue($r->passed);
        self::assertSame([], $r->findings);
    }

    public function testRawAccessOrSecretsFailInProductionAndOnlyWarnInPuppy(): void
    {
        $dir = $this->module("\$db = new \\PDO('pgsql:host=db');\n\$k = 'sk_' . 'live_abc'; \$x = getenv('KEY');");
        $prod = (new InstallScan(new Fixture(), Mode::GuardDog))->scan('stokvel', '1.0.0', $dir);
        self::assertFalse($prod->passed);
        self::assertContains('never-raw.raw-pdo', array_column($prod->findings, 'rule_id'));
        self::assertSame(['block'], array_values(array_unique(array_column($prod->findings, 'action'))));

        $dev = (new InstallScan(new Fixture(), Mode::Puppy))->scan('stokvel', '1.0.0', $dir);
        self::assertTrue($dev->passed, 'Puppy warns and lets development continue');
        self::assertSame(['warn'], array_values(array_unique(array_column($dev->findings, 'action'))));
    }

    public function testReviewedExceptionsApplyToThatExactVersionOnly(): void
    {
        $dir = $this->module("\$dir = getenv('STOKVEL_EXPORT_DIR');");
        $reviewed = ['stokvel@1.0.0' => ['src/Stokvel.php' => ['env-secrets']]];
        self::assertTrue((new InstallScan(new Fixture(), Mode::GuardDog, $reviewed))->scan('stokvel', '1.0.0', $dir)->passed);
        self::assertFalse((new InstallScan(new Fixture(), Mode::GuardDog, $reviewed))->scan('stokvel', '1.0.1', $dir)->passed, 'a new version is reviewed again');
    }

    public function testMissingSourceNeverPasses(): void
    {
        self::assertFalse((new InstallScan(new Fixture(), Mode::GuardDog))->scan('stokvel', '1.0.0', "{$this->dir}/nope")->passed);
    }
}
