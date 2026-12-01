<?php

declare(strict_types=1);

namespace SiloKit\Security\Emergency;

use SiloKit\Contracts\Context\Principal;

/**
 * Documented authorization for break-glass (spec 10.3), e.g. a signed incident record naming who may
 * break glass and until when. Deliberately independent of the Policy store, which may be what failed.
 */
interface EmergencyAuthorizations
{
    public function permits(string $authorizationRef, Principal $principal, \DateTimeImmutable $at): bool;
}
