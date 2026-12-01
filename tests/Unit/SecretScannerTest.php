<?php

declare(strict_types=1);

namespace SiloKit\Security\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Time\Timestamp;
use SiloKit\Security\Inspection\Finding;
use SiloKit\Security\Inspection\SecretScanner;
use SiloKit\Security\Mode;

/** Spec 14.4: secret exposure is detected; findings never contain the secret. */
final class SecretScannerTest extends TestCase
{
    /** Built at runtime so this test file doesn't itself contain secret-shaped literals. */
    private static function s(string ...$parts): string
    {
        return implode('', $parts);
    }

    public function testEachKindOfSecretIsFoundWithItsLine(): void
    {
        $text = implode("\n", [
            'harmless line',
            self::s('-----BEGIN ', 'RSA PRIVATE KEY-----'),
            '$key = "' . self::s('sk', '_live_', 'abcdefghijklmnop1234') . '";',
            'aws=' . self::s('AKIA', 'ABCDEFGHIJKLMNOP'),
            'DATABASE_URL=' . self::s('postgres://app:', 'hunter2secret', '@db.internal:5432/hub'),
            "'dsn' => 'pgsql:host=db;" . self::s('password=', 'hunter2') . "'",
            "'client_secret' => '" . self::s('Zx9', 'Qw8Er7Ty6') . "',",
            'Authorization: Bearer ' . self::s('eyJ', 'hbGciOiJIUzI1NiJ9', '.eyJ', 'zdWIiOiIxMjM0NTYifQ', '.abcdefghijklmnop'),
        ]);
        $findings = (new SecretScanner())->scanText($text, 'config/app.env');
        $found = array_map(static fn (Finding $f): string => "{$f->ruleId}@{$f->location}", $findings);
        foreach (['secret.private-key@config/app.env:2', 'secret.live-api-key@config/app.env:3', 'secret.aws-access-key@config/app.env:4',
            'secret.connection-string-password@config/app.env:5', 'secret.dsn-password@config/app.env:6',
            'secret.assigned-secret@config/app.env:7', 'secret.jwt@config/app.env:8'] as $expected) {
            self::assertContains($expected, $found);
        }
        self::assertNotContains('config/app.env:1', array_map(static fn (Finding $f): ?string => $f->location, $findings));

        $json = json_encode(array_map(static fn (Finding $f): array => $f->toContract(Mode::GuardDog, Timestamp::parse('2026-12-01T10:00:00Z')), $findings));
        foreach (['hunter2', 'abcdefghijklmnop1234', 'Zx9Qw8Er7Ty6'] as $secret) {
            self::assertStringNotContainsString($secret, $json, 'a finding says where, never what');
        }
    }

    public function testReferencesPlaceholdersAndProseAreNotSecrets(): void
    {
        $clean = implode("\n", [
            "'credential_ref' => 'vault://payfast/merchant-key',",
            "'password' => 'changeme-please',",
            "'api_key' => '\${PAYFAST_KEY}',",
            'Forgot your password? Use the reset link.',
            "\$secret = \$vault->get('vault://audit/k1');",
        ]);
        self::assertSame([], (new SecretScanner())->scanText($clean, 'x'));
    }

    public function testDirectoriesSkipVendorAndThisModuleHasNoSecrets(): void
    {
        $dir = sys_get_temp_dir() . '/silokit-secrets-' . bin2hex(random_bytes(5));
        mkdir("{$dir}/vendor/x", 0700, true);
        mkdir("{$dir}/config", 0700);
        file_put_contents("{$dir}/vendor/x/leak.php", self::s('sk', '_live_', 'abcdefghijklmnop1234'));
        file_put_contents("{$dir}/config/.env", 'KEY=' . self::s('sk', '_live_', 'abcdefghijklmnop5678'));
        $found = (new SecretScanner())->scanDirectory($dir);
        exec('rm -r ' . escapeshellarg($dir));
        self::assertSame(['config/.env:1'], array_map(static fn (Finding $f): ?string => $f->location, $found));

        self::assertSame([], (new SecretScanner())->scanDirectory(\dirname(__DIR__, 2) . '/src'));
    }
}
