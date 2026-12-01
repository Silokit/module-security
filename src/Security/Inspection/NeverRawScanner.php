<?php

declare(strict_types=1);

namespace SiloKit\Security\Inspection;

/**
 * "Never Raw" static checks for module code (spec 2.10, 5.5; v12 smell 10). Works on PHP tokens, so
 * comments don't trigger it, `$pdo->exec()` isn't mistaken for the shell function, and `\exec(` or
 * backticks are still caught. One layer among several: static checks are not a sandbox and prove
 * nothing alone (spec 5.5, 10).
 */
final class NeverRawScanner
{
    /** function => [rule, severity, summary] */
    private const CALLS = [
        'exec' => ['raw-shell', 'critical', 'Shell execution'], 'shell_exec' => ['raw-shell', 'critical', 'Shell execution'],
        'system' => ['raw-shell', 'critical', 'Shell execution'], 'passthru' => ['raw-shell', 'critical', 'Shell execution'],
        'proc_open' => ['raw-shell', 'critical', 'Shell execution'], 'popen' => ['raw-shell', 'critical', 'Shell execution'],
        'pcntl_exec' => ['raw-shell', 'critical', 'Shell execution'],
        'curl_init' => ['raw-network', 'high', 'Raw HTTP client'], 'curl_exec' => ['raw-network', 'high', 'Raw HTTP client'],
        'curl_multi_exec' => ['raw-network', 'high', 'Raw HTTP client'], 'fsockopen' => ['raw-network', 'high', 'Raw socket'],
        'pfsockopen' => ['raw-network', 'high', 'Raw socket'], 'stream_socket_client' => ['raw-network', 'high', 'Raw socket'],
        'socket_create' => ['raw-network', 'high', 'Raw socket'], 'socket_connect' => ['raw-network', 'high', 'Raw socket'],
        'eval' => ['dynamic-code', 'critical', 'Dynamic code execution'], 'create_function' => ['dynamic-code', 'critical', 'Dynamic code execution'],
        'unserialize' => ['dynamic-code', 'high', 'Unserialize of possibly untrusted data'],
        'getenv' => ['env-secrets', 'high', 'Reads the environment; secrets come from the vault via the SDK'],
        'putenv' => ['env-secrets', 'high', 'Changes the environment'],
    ];

    private const URL_READERS = ['file_get_contents', 'fopen', 'file', 'readfile', 'copy', 'get_headers'];
    private const SUPERGLOBALS = ['$_ENV' => true];

    /** Core-owned tables a module must never query directly. */
    private const CORE_TABLES = '/\bsilokit_(?:audit_records|hub_audit_records|idempotency_records|outbox_messages|hub_outbox|policy_documents|consumer_receipts|hub_consumer_receipts|silos|persons|personas|service_principals|control_entries|tombstones|workflows|legal_holds|recovery_reports|migrations)\b/i';
    private const SILO_CONTEXT = '/silokit\.silo_id|set_config\s*\(|\bBYPASSRLS\b|ROW\s+LEVEL\s+SECURITY|\bSET\s+(?:LOCAL\s+)?ROLE\b/i';

    /** @return list<Finding> */
    public function scanSource(string $php, string $source): array
    {
        $tokens = \PhpToken::tokenize($php);
        $findings = [];
        $add = static function (string $rule, string $severity, string $summary, int $line) use (&$findings, $source): void {
            $findings[] = new Finding('static', $severity, "never-raw.{$rule}", $summary, "{$source}:{$line}");
        };

        $code = array_values(array_filter($tokens, static fn (\PhpToken $t): bool => !$t->isIgnorable()));
        foreach ($code as $i => $t) {
            $prev = $code[$i - 1] ?? null;
            $next = $code[$i + 1] ?? null;

            // Function calls: name followed by "(", not a method, static call, definition or `new`.
            if (($t->is([T_STRING, T_NAME_FULLY_QUALIFIED, T_EVAL])) && $next?->text === '(' && !$prev?->is([T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_NEW, T_CONST])) {
                $name = strtolower(ltrim($t->text, '\\'));
                if (isset(self::CALLS[$name])) {
                    [$rule, $severity, $summary] = self::CALLS[$name];
                    $add($rule, $severity, $summary, $t->line);
                }
                if (\in_array($name, self::URL_READERS, true) && preg_match('#^[\'"](?:https?|ftps?)://#i', $code[$i + 2]->text ?? '') === 1) {
                    $add('raw-network', 'high', 'Reads a URL directly', $t->line);
                }
            }
            if ($t->text === '`') {
                $add('raw-shell', 'critical', 'Shell execution (backticks)', $t->line);
            }
            if ($t->is(T_NEW) && $next !== null && preg_match('/^\\\\?PDO$/i', $next->text) === 1) {
                $add('raw-pdo', 'high', 'Opens its own database connection; use connections from Core', $t->line);
            }
            if ($t->is(T_VARIABLE) && isset(self::SUPERGLOBALS[$t->text])) {
                $add('env-secrets', 'high', 'Reads $_ENV; secrets come from the vault via the SDK', $t->line);
            }
            if ($t->is([T_NAME_QUALIFIED, T_NAME_FULLY_QUALIFIED]) && preg_match('/^\\\\?SiloKit\\\\Core\\\\/', $t->text) === 1) {
                $add('core-internal', 'high', 'Depends on Core internals; modules depend only on module-core-contracts (5.3)', $t->line);
            }
            if ($t->is([T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE])) {
                if (preg_match(self::SILO_CONTEXT, $t->text) === 1) {
                    $add('silo-context', 'critical', 'Touches Silo context or row-level security; only Core may', $t->line);
                }
                if (preg_match(self::CORE_TABLES, $t->text) === 1) {
                    $add('core-tables', 'high', 'Queries a Core-owned table directly', $t->line);
                }
            }
        }

        return $findings;
    }

    /**
     * Every PHP file under $root, excluding vendor/ and tests/. $allow comes from the reviewer running
     * the scan, never from the scanned module: relative path => rule names accepted after review.
     *
     * @param array<string, list<string>> $allow
     * @return list<Finding>
     */
    public function scanDirectory(string $root, array $allow = []): array
    {
        $findings = [];
        $it = new \RecursiveIteratorIterator(new \RecursiveCallbackFilterIterator(
            new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS),
            static fn (\SplFileInfo $f): bool => !($f->isDir() && \in_array($f->getFilename(), ['vendor', 'tests', '.git', '.contracts'], true)),
        ));
        foreach ($it as $file) {
            if ($file->isFile() && $file->getExtension() === 'php') {
                $relative = substr($file->getPathname(), \strlen(rtrim($root, '/')) + 1);
                foreach ($this->scanSource((string) file_get_contents($file->getPathname()), $relative) as $finding) {
                    if (!\in_array(substr($finding->ruleId, \strlen('never-raw.')), $allow[$relative] ?? [], true)) {
                        $findings[] = $finding;
                    }
                }
            }
        }

        return $findings;
    }
}
