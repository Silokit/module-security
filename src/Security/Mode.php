<?php

declare(strict_types=1);

namespace SiloKit\Security;

/** Sniffer Dog modes (spec 10.1). Puppy only in development and staging (AppConfig enforces it). */
enum Mode: string
{
    /** Warnings and reports: detection rules don't freeze. */
    case Puppy = 'puppy';
    /** Production: blocking, alerting, freezing and containment. */
    case GuardDog = 'guard_dog';
    /** Emergency: may freeze an account, wallet, order, Silo or the platform. */
    case AttackDog = 'attack_dog';
}
