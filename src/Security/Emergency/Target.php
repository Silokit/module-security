<?php

declare(strict_types=1);

namespace SiloKit\Security\Emergency;

use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Security\FreezeScope;

/** One thing to contain: an account, wallet, order, Silo or the platform (spec 10.1). */
final class Target
{
    /** @param list<string> $subjectPrincipalIds principals the freeze is about; they can never lift it */
    public function __construct(
        public readonly FreezeScope $scope,
        public readonly string $targetRef,
        public readonly ?SiloId $inSilo = null,
        public readonly array $subjectPrincipalIds = [],
    ) {
    }
}
