<?php

declare(strict_types=1);

namespace SiloKit\Security\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SiloKit\Security\Inspection\Finding;
use SiloKit\Security\Mode;

/** Spec 10.1: Puppy warns and reports; Guard Dog and Attack Dog block. */
final class FindingTest extends TestCase
{
    public function testActionsByModeAndSeverity(): void
    {
        $actions = [];
        foreach (Mode::cases() as $mode) {
            foreach (Finding::SEVERITIES as $severity) {
                $actions[$mode->value][$severity] = (new Finding('runtime', $severity, 'r', 's', null))->action($mode);
            }
        }
        self::assertSame(['info' => 'report', 'low' => 'report', 'medium' => 'warn', 'high' => 'warn', 'critical' => 'warn'], $actions['puppy'], 'Puppy never blocks');
        $blocking = ['info' => 'report', 'low' => 'report', 'medium' => 'warn', 'high' => 'block', 'critical' => 'block'];
        self::assertSame($blocking, $actions['guard_dog']);
        self::assertSame($blocking, $actions['attack_dog']);
    }
}
