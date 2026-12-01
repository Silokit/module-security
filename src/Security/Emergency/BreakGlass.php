<?php

declare(strict_types=1);

namespace SiloKit\Security\Emergency;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Audit\AuditWriter;
use SiloKit\Contracts\Context\AuthenticationAssurance;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Contracts\Time\Timestamp;

/**
 * Break-glass access (spec 10.3; contracts security/break-glass). Opens only with ALL of:
 * a human actor, phishing-resistant MFA, an independent recovery credential, documented
 * authorization, a recorded reason, a time limit, an alert that was actually sent, and an audit
 * record. It does not consult the Policy store or Sniffer Dog, which may be what failed: Sniffer Dog
 * must not prevent legitimate recovery. Refused attempts are audited when the audit is reachable.
 * Recovery testing (also required by 10.3) is an operational drill, not code.
 */
final class BreakGlass
{
    private const SECRET_REF = '/^vault:\/\/[A-Za-z0-9\/_.-]+$/D';

    public function __construct(
        private readonly RecoveryCredentials $credentials,
        private readonly EmergencyAuthorizations $authorizations,
        private readonly Alerter $alerter,
        private readonly AuditWriter $audit,
        private readonly BreakGlassStore $store,
        private readonly Clock $clock,
        private readonly int $maxSeconds,
    ) {
        if ($maxSeconds < 60) {
            throw new \InvalidArgumentException('Break-glass sessions last at least a minute.');
        }
    }

    /** @return array<string, mixed> the contract break-glass record */
    public function open(SiloContext $actor, string $recoveryCredentialRef, string $authorizationRef, string $reason, int $seconds): array
    {
        if (preg_match(self::SECRET_REF, $recoveryCredentialRef) !== 1 || trim($authorizationRef) === ''
            || trim($reason) === '' || mb_strlen($reason) > 2000 || $seconds < 60 || $seconds > $this->maxSeconds) {
            throw new SiloKitException(ErrorCode::ValidationFailed,
                "Break-glass needs a vault:// recovery credential, an authorization reference, a reason and 60–{$this->maxSeconds} seconds.");
        }
        $p = $actor->principal;
        $refusal = match (true) {
            $p->isService() => 'human_only',
            $actor->security->assurance !== AuthenticationAssurance::PhishingResistant => 'strong_mfa_required',
            !$this->credentials->verify($recoveryCredentialRef, $p) => 'recovery_credential_invalid',
            !$this->authorizations->permits($authorizationRef, $p, $this->clock->now()->value) => 'authorization_not_documented',
            default => null,
        };
        if ($refusal !== null) {
            $this->refuse($actor, $refusal);
        }

        $now = $this->clock->now();
        $expires = Timestamp::fromDateTime($now->value->modify("+{$seconds} seconds"));
        try {
            $alertRef = $this->alerter->alert('break_glass.opened', [
                'actor' => $p->id()->value, 'silo_id' => $actor->siloId->value, 'reason' => $reason,
                'authorization_ref' => $authorizationRef, 'expires_at' => $expires->toString(),
            ]);
        } catch (\Throwable $e) {
            // Unalerted emergency access is what an attacker wants: no alert, no access.
            $this->refuse($actor, 'alert_failed', $e);
        }

        $session = [
            'actor' => $p->id()->value,
            'recovery_credential_ref' => $recoveryCredentialRef,
            'authentication_assurance' => AuthenticationAssurance::PhishingResistant->value,
            'authorization_ref' => $authorizationRef,
            'reason' => $reason,
            'started_at' => $now->toString(),
            'expires_at' => $expires->toString(),
            'alert_ref' => $alertRef,
        ];
        // AUDIT_UNAVAILABLE propagates: unaudited emergency access is refused.
        $session['audit_id'] = $this->audit->record($actor, 'BREAK_GLASS', 'emergency_access', null, AuditResult::Success, $reason, null,
            array_diff_key($session, ['recovery_credential_ref' => true]));
        $this->store->insert($session);

        return $session;
    }

    /** Is this actor inside an unexpired break-glass session right now? Fails closed (false) if the store can't answer. */
    public function active(SiloContext $actor): bool
    {
        try {
            return $this->store->activeFor($actor->principal->id()->value, $this->clock->now()->value) !== [];
        } catch (\Throwable) {
            return false;
        }
    }

    private function refuse(SiloContext $actor, string $why, ?\Throwable $cause = null): never
    {
        try {
            $this->audit->record($actor, 'BREAK_GLASS', 'emergency_access', null, AuditResult::Denied, $why);
        } catch (\Throwable) {
            // still refused
        }
        try {
            $this->alerter->alert('break_glass.refused', ['actor' => $actor->principal->id()->value, 'why' => $why]);
        } catch (\Throwable) {
            // still refused
        }
        throw new SiloKitException(ErrorCode::PolicyDenied, "Break-glass refused: {$why}.", $cause);
    }
}
