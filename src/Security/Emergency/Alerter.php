<?php

declare(strict_types=1);

namespace SiloKit\Security\Emergency;

/**
 * Sends a security alert to the people on call (spec 10.3 "alerting"; v12: every admin, by every
 * channel configured). Implementations deliver outside the application's own failure domain.
 */
interface Alerter
{
    /**
     * @param array<string, mixed> $details never secrets or raw personal data
     * @return string an alert reference
     * @throws \Throwable when the alert could not be sent
     */
    public function alert(string $event, array $details): string;
}
