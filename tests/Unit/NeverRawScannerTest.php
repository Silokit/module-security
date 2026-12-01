<?php

declare(strict_types=1);

namespace SiloKit\Security\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Security\Inspection\Finding;
use SiloKit\Security\Inspection\NeverRawScanner;

/** Spec 2.10, 5.5: module code must not bypass Core. */
final class NeverRawScannerTest extends TestCase
{
    /** @return list<string> "rule@line" */
    private static function scan(string $php): array
    {
        return array_map(static fn (Finding $f): string => substr($f->ruleId, 10) . '@' . explode(':', (string) $f->location)[1],
            (new NeverRawScanner())->scanSource($php, 'Module.php'));
    }

    public function testEachRawAccessIsCaughtOnItsLine(): void
    {
        $php = <<<'PHP'
            <?php
            exec('rm -rf /');
            \shell_exec('id');
            $out = `whoami`;
            $db = new PDO('pgsql:host=db');
            $db2 = new \PDO('pgsql:host=db');
            curl_init('https://evil.example');
            file_get_contents('https://evil.example/pay');
            $k = getenv('PAYFAST_KEY');
            $k2 = $_ENV['PAYFAST_KEY'];
            eval($code);
            $pdo->query("SELECT set_config('silokit.silo_id', 'SILO-X', true)");
            $pdo->query('SELECT * FROM silokit_audit_records');
            use SiloKit\Core\Kernel;
            $o = unserialize($input);
            PHP;
        self::assertSame(['raw-shell@2', 'raw-shell@3', 'raw-shell@4', 'raw-shell@4', 'raw-pdo@5', 'raw-pdo@6', 'raw-network@7', 'raw-network@8',
            'env-secrets@9', 'env-secrets@10', 'dynamic-code@11', 'silo-context@12', 'core-tables@13', 'core-internal@14', 'dynamic-code@15'], self::scan($php));
    }

    public function testCommentsBetweenTokensDontHideCalls(): void
    {
        $php = <<<'PHP'
            <?php
            exec /* hidden */ ('ls');
            $db = new /* x */ \PDO('pgsql:');
            shell_exec // trailing
                ('id');
            PHP;
        self::assertSame(['raw-shell@2', 'raw-pdo@3', 'raw-shell@4'], self::scan($php));
    }

    public function testLookalikesAreNotFlagged(): void
    {
        $php = <<<'PHP'
            <?php
            // exec('this is only a comment'); new PDO();
            /* `not code` */
            $pdo->exec('CREATE TABLE shop_orders (id int)');
            $stmt?->exec();
            Runner::exec('job');
            function exec_report(): void {}
            class Job { public function exec(): void {} }
            $msg = 'please exec( nothing ) and new PDO';
            $text = file_get_contents(__DIR__ . '/template.html');
            $pdo->query('SELECT * FROM shop_orders WHERE silo_id = :silo');
            use SiloKit\Contracts\Security\FreezeCheck;
            PHP;
        self::assertSame([], self::scan($php));
    }

    public function testThisModuleScansClean(): void
    {
        $findings = (new NeverRawScanner())->scanDirectory(\dirname(__DIR__, 2) . '/src');
        self::assertSame([], array_map(static fn (Finding $f): string => "{$f->ruleId} {$f->location}", $findings));
    }

    public function testTheReviewersAllowlistRemovesOnlyTheReviewedRuleInTheReviewedFile(): void
    {
        $dir = sys_get_temp_dir() . '/silokit-raw-' . bin2hex(random_bytes(5));
        mkdir("{$dir}/src", 0700, true);
        mkdir("{$dir}/tests", 0700);
        file_put_contents("{$dir}/src/Report.php", "<?php\n\$k = getenv('REPORT_DIR');\nexec('ls');\n");
        file_put_contents("{$dir}/src/Other.php", "<?php\n\$k = getenv('X');\n");
        file_put_contents("{$dir}/tests/T.php", "<?php\nexec('ls');\n");
        $found = (new NeverRawScanner())->scanDirectory($dir, ['src/Report.php' => ['env-secrets']]);
        exec('rm -r ' . escapeshellarg($dir));

        self::assertEqualsCanonicalizing(['never-raw.raw-shell src/Report.php:3', 'never-raw.env-secrets src/Other.php:2'],
            array_map(static fn (Finding $f): string => "{$f->ruleId} {$f->location}", $found), 'tests/ is skipped; other rules and files are not');
    }
}
