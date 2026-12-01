<?php

declare(strict_types=1);

namespace SiloKit\Security\Emergency;

use SiloKit\Contracts\Error\ErrorCode;

/** What an Attack Dog response did: freezes applied, targets refused (with why), and the alert. */
final class Containment
{
    /**
     * @param list<array<string, mixed>> $applied freeze records
     * @param list<array{target: Target, code: ErrorCode}> $refused
     */
    public function __construct(
        public readonly array $applied,
        public readonly array $refused,
        public readonly ?string $alertRef,
    ) {
    }

    public function complete(): bool
    {
        return $this->refused === [];
    }
}
