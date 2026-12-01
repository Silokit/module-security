<?php

declare(strict_types=1);

namespace SiloKit\Security\Runtime;

use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Money\Money;
use SiloKit\Contracts\Security\SecuritySignals;
use SiloKit\Contracts\Security\SignalDecision;

/** Core and modules report through the contracts interface; this routes them to Sniffer Dog. */
final class SnifferDogSignals implements SecuritySignals
{
    public function __construct(private readonly SnifferDog $dog)
    {
    }

    public function observe(string $type, ?SiloId $siloId, array $attributes, ?Money $amount = null): SignalDecision
    {
        return match ($this->dog->observe(new Signal($type, $siloId, $attributes, $amount))->decision) {
            Verdict::BLOCK => SignalDecision::Block,
            Verdict::REQUIRE_APPROVAL => SignalDecision::RequireApproval,
            default => SignalDecision::Allow,
        };
    }
}
