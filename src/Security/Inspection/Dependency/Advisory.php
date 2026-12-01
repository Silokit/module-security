<?php

declare(strict_types=1);

namespace SiloKit\Security\Inspection\Dependency;

/** A published security advisory for one package (Packagist / FriendsOfPHP format). */
final class Advisory
{
    public const SEVERITIES = ['low', 'medium', 'high', 'critical'];

    public function __construct(
        public readonly string $packageName,
        public readonly string $advisoryId,
        /** Composer constraint, e.g. ">=1.0,<1.2.3|>=2.0,<2.0.5". */
        public readonly string $affectedVersions,
        public readonly string $title,
        /** null when the advisory doesn't say: treated as high. */
        public readonly ?string $severity,
    ) {
    }

    public function findingSeverity(): string
    {
        return \in_array($this->severity, self::SEVERITIES, true) ? $this->severity : 'high';
    }
}
