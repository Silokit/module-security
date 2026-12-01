<?php

declare(strict_types=1);

namespace SiloKit\Security\Runtime;

use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Money\Money;

/** Something that happened that Sniffer Dog should look at. Attributes are what rules count by. */
final class Signal
{
    /** @param array<string, string> $attributes e.g. principal, phone, ip, wallet, endpoint (never secrets) */
    public function __construct(
        public readonly string $type,
        public readonly ?SiloId $siloId,
        public readonly array $attributes,
        public readonly ?Money $amount = null,
    ) {
        if (preg_match('/^[a-z][a-z0-9_]{2,63}$/D', $type) !== 1) {
            throw new \InvalidArgumentException('Signal types are snake_case.');
        }
    }
}
