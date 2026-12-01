<?php

declare(strict_types=1);

namespace SiloKit\Security\Freeze;

use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Security\FreezeCheck;
use SiloKit\Contracts\Security\FreezeScope;

/** The `no_active_freeze` guard over the Hub freeze store. If it can't check, it refuses (FROZEN). */
final class StoredFreezeCheck implements FreezeCheck
{
    public function __construct(private readonly FreezeStore $store)
    {
    }

    public function blockingFreeze(SiloContext $context, FreezeScope $scope, string $targetRef): ?string
    {
        try {
            return $this->store->blocking($context->siloId, $scope, $targetRef)[0] ?? null;
        } catch (\Throwable $e) {
            throw new SiloKitException(ErrorCode::Frozen, 'Freeze status cannot be verified; treating as frozen.', $e);
        }
    }
}
