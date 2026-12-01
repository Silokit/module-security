<?php

declare(strict_types=1);

namespace SiloKit\Security\Freeze;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Audit\AuditWriter;
use SiloKit\Contracts\Context\AuthenticationAssurance;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Lifecycle\Machines;
use SiloKit\Contracts\Policy\Authorization;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Contracts\Security\FreezeScope;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Contracts\Time\Timestamp;
use SiloKit\Security\Mode;

/**
 * Freeze authority (spec 10.2; contracts security/freeze and the freeze lifecycle):
 * - account, wallet, order: a detection rule or an authorized operator freezes; an authorized human
 *   reviewer lifts;
 * - silo: an operator freezes, or a rule only for a predefined critical threat with escalation; the
 *   security lead lifts;
 * - platform: an operator only (BDFL / delegated security lead; on self-hosted installs the
 *   installation owner, F6); platform security authority lifts.
 * The subject of a freeze can never lift it. A missed review deadline escalates and never unfreezes.
 * Who holds each authority is decided by the Policy of the actor's Silo (actions FREEZE / UNFREEZE on
 * resource "freeze", attributes scope and authority); the rules above are enforced here regardless.
 * Only operators in the platform-owned Silo act across Silos or on the platform; anyone else acts
 * only within their own Silo.
 */
final class FreezeService
{
    public const LIFT_AUTHORITY = [
        'account' => 'authorized_human_reviewer',
        'wallet' => 'authorized_human_reviewer',
        'order' => 'authorized_human_reviewer',
        'silo' => 'authorized_security_lead',
        'platform' => 'platform_security_authority',
    ];

    public function __construct(
        private readonly FreezeStore $store,
        private readonly Authorization $authorization,
        private readonly AuditWriter $audit,
        private readonly Clock $clock,
        private readonly Mode $mode,
        private readonly SiloId $platformSilo,
    ) {
    }

    /** The same authority rules, applied in Attack Dog mode (spec 10.1): every freeze it makes is an emergency freeze. */
    public function emergency(): self
    {
        return new self($this->store, $this->authorization, $this->audit, $this->clock, Mode::AttackDog, $this->platformSilo);
    }

    /**
     * An operator (a PERSONA) or a detection rule (a service principal, $ruleId required) freezes.
     *
     * @param list<string> $evidenceRefs
     * @param list<string> $subjectPrincipalIds principals the freeze is about; none of them can lift it
     * @return array<string, mixed>|null the freeze record, or null when Puppy mode only reports
     */
    public function freeze(
        SiloContext $actor,
        FreezeScope $scope,
        string $targetRef,
        string $reason,
        array $evidenceRefs,
        Timestamp $reviewDeadline,
        array $subjectPrincipalIds = [],
        ?string $ruleId = null,
        bool $predefinedCriticalThreat = false,
        ?string $escalationRef = null,
        ?SiloId $inSilo = null,
    ): ?array {
        $byRule = $actor->principal->isService();
        $inSilo ??= $actor->siloId;
        $fromPlatform = $actor->siloId->equals($this->platformSilo);
        if (!$inSilo->equals($actor->siloId) && ($byRule || !$fromPlatform)) {
            throw new SiloKitException(ErrorCode::PolicyDenied, 'Only platform operators freeze in another Silo.');
        }
        if ($scope === FreezeScope::Platform && !$fromPlatform) {
            throw new SiloKitException(ErrorCode::PolicyDenied, 'Only platform operators freeze the platform.');
        }
        $now = $this->clock->now();
        self::validate($targetRef, $reason, $evidenceRefs, $reviewDeadline, $now);

        if ($byRule) {
            if ($ruleId === null || trim($ruleId) === '') {
                throw new SiloKitException(ErrorCode::ValidationFailed, 'A detection-rule freeze names its rule.');
            }
            if ($scope === FreezeScope::Platform) {
                throw new SiloKitException(ErrorCode::PolicyDenied, 'Only an operator may freeze the platform.');
            }
            if ($scope === FreezeScope::Silo && (!$predefinedCriticalThreat || $escalationRef === null || trim($escalationRef) === '')) {
                throw new SiloKitException(ErrorCode::PolicyDenied, 'A rule may freeze a Silo only for a predefined critical threat, with escalation.');
            }
            if ($this->mode === Mode::Puppy) {
                return null; // development and staging: report, never freeze
            }
        }

        $authority = $scope === FreezeScope::Platform ? 'platform_security_authority' : ($byRule ? 'approved' : 'authorized_operator');
        $this->authorization->authorize(new PolicyRequest($actor, 'FREEZE', 'freeze', null,
            ['scope' => $scope->value, 'authority' => $authority, 'cross_silo' => !$inSilo->equals($actor->siloId)]), sensitive: true);

        $freeze = [
            'freeze_id' => Id::generate(IdType::Freeze)->value,
            'scope' => $scope->value,
            'target_ref' => $targetRef,
            'silo_id' => $scope === FreezeScope::Platform ? null : $inSilo->value,
            'mode' => $this->mode === Mode::AttackDog || $scope === FreezeScope::Platform ? 'attack_dog' : 'guard_dog',
            'initiated_by' => ['type' => $byRule ? 'detection_rule' : 'operator', 'id' => $byRule ? $ruleId : $actor->principal->id()->value, 'authority' => $authority],
            'evidence_refs' => array_values($evidenceRefs),
            'reason' => $reason,
            'initiated_at' => $now->toString(),
            'review_deadline' => $reviewDeadline->toString(),
            'status' => 'active',
            'subject_principal_ids' => array_values($subjectPrincipalIds),
            'predefined_critical_threat' => $predefinedCriticalThreat,
            'escalation_ref' => $escalationRef,
            'lifted' => null,
            'false_positive' => null,
        ];
        $freeze['audit_id'] = $this->audit->record($actor, 'FREEZE', 'freeze', $freeze['freeze_id'], AuditResult::Success, $reason,
            null, self::auditView($freeze));
        $this->store->insert($freeze);

        return $freeze;
    }

    /** @return array<string, mixed> the lifted freeze */
    public function lift(SiloContext $actor, string $freezeId, string $reason, bool $falsePositive): array
    {
        if (trim($reason) === '' || mb_strlen($reason) > 2000) {
            throw new SiloKitException(ErrorCode::ValidationFailed, 'A reason of 1–2000 characters is required.');
        }
        $freeze = $this->store->find($freezeId) ?? throw new SiloKitException(ErrorCode::ResourceNotFound, 'Unknown freeze.');
        $fromPlatform = $actor->siloId->equals($this->platformSilo);
        $ownSilo = $freeze['silo_id'] !== null && $freeze['silo_id'] === $actor->siloId->value;
        if (!$fromPlatform && !$ownSilo) {
            throw new SiloKitException(ErrorCode::ResourceNotFound, 'Unknown freeze.'); // never reveal another Silo's freezes
        }
        $authority = self::LIFT_AUTHORITY[$freeze['scope']];
        $transition = Machines::get('freeze')->require($freeze['status'], 'lifted', 'lift');

        $p = $actor->principal;
        $mine = array_filter([$p->personId?->value, $p->personaId?->value, $p->servicePrincipalId?->value]);
        $isSubject = array_intersect($mine, $freeze['subject_principal_ids']) !== [];
        if ($isSubject) {
            $this->audit->record($actor, 'UNFREEZE', 'freeze', $freezeId, AuditResult::Denied, 'subject_cannot_lift');
            throw new SiloKitException(ErrorCode::PolicyDenied, 'The subject of a freeze cannot lift it.');
        }
        // An emergency (attack_dog) freeze is a critical security control: lifting it overrides that
        // control, which needs strong MFA (spec 10.3; phishing-resistant, the contracts reading).
        if ($freeze['mode'] === 'attack_dog' && $actor->security->assurance !== AuthenticationAssurance::PhishingResistant) {
            $this->audit->record($actor, 'UNFREEZE', 'freeze', $freezeId, AuditResult::Denied, 'strong_mfa_required');
            throw new SiloKitException(ErrorCode::PolicyDenied, 'Lifting an emergency freeze requires phishing-resistant MFA.');
        }
        if ($p->isService() && $authority === 'authorized_human_reviewer') {
            throw new SiloKitException(ErrorCode::PolicyDenied, 'A human reviewer must lift this freeze.');
        }
        $this->authorization->authorize(new PolicyRequest($actor, 'UNFREEZE', 'freeze', $freezeId,
            ['scope' => $freeze['scope'], 'authority' => $authority]), sensitive: true);
        if ($transition->guards !== ['reverser_has_authority', 'reverser_not_subject']) {
            throw new \LogicException('Freeze lifecycle guards changed; review FreezeService.');
        }

        $before = $freeze['status'];
        $freeze['status'] = 'lifted';
        $freeze['lifted'] = ['by' => $p->id()->value, 'authority' => $authority, 'at' => $this->clock->now()->toString(), 'reason' => $reason];
        $freeze['false_positive'] = $falsePositive;
        if (!$this->store->update($freeze, $before)) {
            throw new SiloKitException(ErrorCode::ConcurrencyConflict, 'The freeze changed concurrently; retry.');
        }
        $this->audit->record($actor, 'UNFREEZE', 'freeze', $freezeId, AuditResult::Success, $reason,
            ['status' => $before], ['status' => 'lifted', 'false_positive' => $falsePositive]);

        return $freeze;
    }

    /**
     * Active freezes past their review deadline become review_overdue and are escalated. They stay
     * in force: an overdue review never unfreezes (spec 10.2).
     *
     * @param \Closure(array<string, mixed>): string $escalate returns an escalation reference
     * @return int freezes escalated
     */
    public function escalateOverdue(SiloContext $system, \Closure $escalate): int
    {
        $count = 0;
        foreach ($this->store->overdue($this->clock->now()->value) as $freeze) {
            Machines::get('freeze')->require('active', 'review_overdue', 'deadline_missed');
            $freeze['status'] = 'review_overdue';
            $freeze['escalation_ref'] = $escalate($freeze);
            if ($this->store->update($freeze, 'active')) {
                $this->audit->record($system, 'ESCALATE', 'freeze', $freeze['freeze_id'], AuditResult::Success, 'review_deadline_missed',
                    ['status' => 'active'], ['status' => 'review_overdue']);
                ++$count;
            }
        }

        return $count;
    }

    /** @param list<string> $evidenceRefs */
    private static function validate(string $targetRef, string $reason, array $evidenceRefs, Timestamp $deadline, Timestamp $now): void
    {
        if (trim($targetRef) === '' || trim($reason) === '' || mb_strlen($reason) > 2000 || $evidenceRefs === []
            || array_filter($evidenceRefs, static fn ($e): bool => !\is_string($e) || $e === '') !== []) {
            throw new SiloKitException(ErrorCode::ValidationFailed, 'A freeze needs a target, a reason and evidence.');
        }
        if ($deadline->value <= $now->value) {
            throw new SiloKitException(ErrorCode::ValidationFailed, 'The review deadline must be in the future.');
        }
    }

    /** @param array<string, mixed> $freeze @return array<string, mixed> */
    private static function auditView(array $freeze): array
    {
        return array_intersect_key($freeze, array_flip(['freeze_id', 'scope', 'target_ref', 'silo_id', 'mode', 'review_deadline', 'status']));
    }
}
