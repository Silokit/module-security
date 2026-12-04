<?php

declare(strict_types=1);

namespace SiloKit\Security\Inspection;

/**
 * Secret exposure detection (spec 10, 14.4; v12 smell 9): finds credentials in source, config, logs or
 * audit text and reports file and line, never the value. Pattern scanning is one layer only; it
 * proves nothing on its own (spec 10). Vault references (vault://…) and obvious placeholders are fine.
 */
final class SecretScanner
{
    /** rule id => [regex, severity, summary]. Patterns are anchored on structure, not entropy alone. */
    private const RULES = [
        'private-key' => ['/-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/', 'critical', 'Private key material'],
        'live-api-key' => ['/\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/', 'critical', 'Live payment API key'],
        'aws-access-key' => ['/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/', 'high', 'Cloud access key id'],
        'github-token' => ['/\bgh[pousr]_[A-Za-z0-9]{36,}\b/', 'high', 'Source-host access token'],
        'slack-token' => ['/\bxox[abposr]-[A-Za-z0-9-]{10,}\b/', 'high', 'Chat workspace token'],
        'jwt' => ['/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/', 'high', 'Bearer token (JWT)'],
        'connection-string-password' => ['#\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?)://[^\s:/@]+:[^\s@/]{3,}@#i', 'critical', 'Connection string with an embedded password'],
        'dsn-password' => ['/\bpassword=[^;\s"\']{4,}/i', 'high', 'DSN with an embedded password'],
        'assigned-secret' => ['/(?<![A-Za-z0-9_])(?:password|passwd|secret|api_?key|access_?token|auth_?token|private_?key|client_?secret)["\']?\s*(?:=>|=|:)\s*["\']([^"\'\s]{8,})["\']/i', 'high', 'Credential assigned in code or config'],
    ];

    /** Values that are obviously not real secrets. */
    private const PLACEHOLDER = '/^(?:vault:\/\/|\$\{|\{\{|%|<|changeme|change-me|example|placeholder|dummy|test|xxx+|\*+|your[_-])/i';

    /** @return list<Finding> */
    public function scanText(string $text, string $source): array
    {
        $findings = [];
        foreach (preg_split('/\R/', $text) ?: [] as $i => $line) {
            foreach (self::RULES as $id => [$regex, $severity, $summary]) {
                if (preg_match($regex, $line, $m) === 1 && !($id === 'assigned-secret' && preg_match(self::PLACEHOLDER, $m[1]) === 1)) {
                    $findings[] = new Finding('secret', $severity, "secret.{$id}", $summary, $source . ':' . ($i + 1));
                }
            }
        }

        return $findings;
    }

    /**
     * Scans every text file under $root, skipping vendor/, .git/ and binaries.
     *
     * @return list<Finding>
     */
    public function scanDirectory(string $root): array
    {
        $findings = [];
        $it = new \RecursiveIteratorIterator(new \RecursiveCallbackFilterIterator(
            new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS),
            static fn (\SplFileInfo $f): bool => !($f->isDir() && \in_array($f->getFilename(), ['vendor', '.git', 'node_modules', '.contracts'], true)),
        ));
        foreach ($it as $file) {
            if (!$file->isFile() || $file->getSize() > 2_000_000) {
                continue;
            }
            $text = (string) file_get_contents($file->getPathname());
            if (str_contains($text, "\0")) {
                continue; // binary
            }
            array_push($findings, ...$this->scanText($text, str_replace('\\', '/', substr($file->getPathname(), \strlen(rtrim($root, '/\\')) + 1))));
        }

        return $findings;
    }
}
