<?php

declare(strict_types=1);

namespace SiloKit\Security\Emergency;

use SiloKit\Contracts\Context\Principal;

/**
 * Independent recovery credentials (spec 10.3): issued and stored apart from everyday sign-in, so
 * break-glass works when the normal identity path is down or compromised.
 */
interface RecoveryCredentials
{
    /** True only if the referenced credential belongs to this principal, is unrevoked, and was just presented. */
    public function verify(string $credentialRef, Principal $principal): bool;
}
