<?php

declare(strict_types=1);

namespace SiloKit\Security\Inspection\Dependency;

/** Where advisories come from. Throws when it can't answer; the scanner then fails closed. */
interface AdvisorySource
{
    /**
     * @param list<string> $packageNames
     * @return array<string, list<Advisory>> by package name
     */
    public function advisoriesFor(array $packageNames): array;
}
