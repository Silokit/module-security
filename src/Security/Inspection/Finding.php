<?php

declare(strict_types=1);

namespace SiloKit\Security\Inspection;

use SiloKit\Contracts\Time\Timestamp;
use SiloKit\Security\Mode;

/**
 * Contracts security/finding. Never carries a secret value (secret_value_included is always false):
 * a finding says where, never what.
 */
final class Finding
{
    public const LAYERS = ['static', 'dependency', 'secret', 'sast', 'dast', 'isolation_test', 'financial_invariant_test', 'runtime', 'supply_chain'];
    public const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];

    public function __construct(
        public readonly string $layer,
        public readonly string $severity,
        public readonly string $ruleId,
        public readonly string $summary,
        public readonly ?string $location,
    ) {
        if (!\in_array($layer, self::LAYERS, true) || !\in_array($severity, self::SEVERITIES, true)) {
            throw new \InvalidArgumentException('Unknown finding layer or severity.');
        }
    }

    /**
     * What Sniffer Dog does about it (spec 10.1): Puppy only reports (warns from medium up); Guard Dog
     * and Attack Dog block high and critical findings. Freezing is decided by runtime rules, not here.
     */
    public function action(Mode $mode): string
    {
        $rank = array_search($this->severity, self::SEVERITIES, true);

        return match (true) {
            $mode === Mode::Puppy => $rank >= 2 ? 'warn' : 'report',
            $rank >= 3 => 'block',
            $rank === 2 => 'warn',
            default => 'report',
        };
    }

    /** @return array<string, mixed> */
    public function toContract(Mode $mode, Timestamp $at): array
    {
        return [
            'layer' => $this->layer,
            'mode' => $mode->value,
            'severity' => $this->severity,
            'rule_id' => $this->ruleId,
            'summary' => $this->summary,
            'location' => $this->location,
            'action' => $this->action($mode),
            'detected_at' => $at->toString(),
            'secret_value_included' => false,
        ];
    }
}
