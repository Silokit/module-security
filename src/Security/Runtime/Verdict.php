<?php

declare(strict_types=1);

namespace SiloKit\Security\Runtime;

use SiloKit\Security\Inspection\Finding;

final class Verdict
{
    public const ALLOW = 'allow';
    public const REQUIRE_APPROVAL = 'require_approval';
    public const BLOCK = 'block';

    /**
     * @param list<Finding> $findings
     * @param list<string> $freezeIds
     */
    public function __construct(public readonly string $decision, public readonly array $findings, public readonly array $freezeIds)
    {
    }

    public function allowed(): bool
    {
        return $this->decision === self::ALLOW;
    }
}
