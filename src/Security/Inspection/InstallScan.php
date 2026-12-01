<?php

declare(strict_types=1);

namespace SiloKit\Security\Inspection;

use SiloKit\Contracts\Module\ModuleScanResult;
use SiloKit\Contracts\Module\ModuleSecurityScan;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Security\Mode;

/**
 * Install-time scan of a module's unpacked source (spec 5.5; v12 smell 10): Never Raw static checks
 * and secret scanning. Under Guard Dog or Attack Dog any finding whose action is "block" (high or
 * critical) fails the scan and the install is rejected; Puppy reports and lets development go on.
 * Reviewed exceptions come from the operator per module@version, never from the module itself.
 */
final class InstallScan implements ModuleSecurityScan
{
    /** @param array<string, array<string, list<string>>> $reviewed "name@version" => [relative path => rules] */
    public function __construct(
        private readonly Clock $clock,
        private readonly Mode $mode,
        private readonly array $reviewed = [],
        private readonly NeverRawScanner $neverRaw = new NeverRawScanner(),
        private readonly SecretScanner $secrets = new SecretScanner(),
    ) {
    }

    public function scan(string $name, string $version, string $sourceDirectory): ModuleScanResult
    {
        if (!is_dir($sourceDirectory)) {
            // Nothing to inspect is a failure, never a pass.
            return new ModuleScanResult(false, [], "scan:{$name}@{$version}:missing-source");
        }
        $findings = [
            ...$this->neverRaw->scanDirectory($sourceDirectory, $this->reviewed["{$name}@{$version}"] ?? []),
            ...$this->secrets->scanDirectory($sourceDirectory),
        ];
        $now = $this->clock->now();
        $records = array_map(fn (Finding $f): array => $f->toContract($this->mode, $now), $findings);
        $blocked = array_filter($records, static fn (array $r): bool => $r['action'] === 'block');

        return new ModuleScanResult($blocked === [], array_values($records),
            "scan:{$name}@{$version}:" . substr(hash('sha256', json_encode($records, JSON_THROW_ON_ERROR)), 0, 16));
    }
}
