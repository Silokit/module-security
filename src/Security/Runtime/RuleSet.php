<?php

declare(strict_types=1);

namespace SiloKit\Security\Runtime;

use SiloKit\Contracts\Money\Money;
use SiloKit\Contracts\Security\FreezeScope;

/** Default runtime rules from the v12 product spec (smells 1, 2, 4, 5, 6, 7, 8, 12). Override per installation. Signals come from contracts SecurityEvent. */
final class RuleSet
{
    /** @return list<Rule> */
    public static function defaults(string $currency = 'ZAR'): array
    {
        return [
            Rule::velocity('silo-leak-probe', 'silo_access_denied', 'principal', 3, 600, 'critical', Rule::REPORT,
                'Repeated attempts to reach Silos this principal may not use'),
            Rule::velocity('otp-brute-force', 'otp_failed', 'phone', 5, 600, 'high', Rule::BLOCK,
                'Too many failed one-time codes for this phone', null, null, 1800),
            Rule::distinct('token-replay', 'token_used', 'token', ['ip', 'device'], 1, 60, 'critical', Rule::BLOCK,
                'Access token used from another address and device within a minute'),
            Rule::velocity('login-brute-force', 'login_failed', 'account', 10, 900, 'high', Rule::BLOCK,
                'Too many failed logins for this account'),
            Rule::velocity('policy-denial-burst', 'policy_denied', 'principal', 10, 600, 'high', Rule::REPORT,
                'Repeated Policy denials for one principal'),
            Rule::velocity('fake-webhook', 'webhook_rejected', 'endpoint', 5, 60, 'critical', Rule::REPORT,
                'Repeated webhooks failing verification'),
            Rule::velocity('order-velocity', 'order_created', 'account', 10, 60, 'high', Rule::FREEZE,
                'Unusual order velocity from one account', FreezeScope::Account, 'account'),
            Rule::velocity('order-velocity-ip', 'order_created', 'ip', 10, 60, 'high', Rule::BLOCK,
                'Unusual order velocity from one address'),
            Rule::velocity('order-velocity-device', 'order_created', 'device', 10, 60, 'high', Rule::BLOCK,
                'Unusual order velocity from one device'),
            Rule::amount('large-payout', 'payout_requested', Money::of(1_000_000, $currency), 'medium', Rule::REQUIRE_APPROVAL,
                'Payout above the approval threshold'),
            Rule::amount('large-refund', 'refund_requested', Money::of(100_000, $currency), 'medium', Rule::REQUIRE_APPROVAL,
                'Refund above the approval threshold'),
            Rule::velocity('signup-burst', 'signup', 'ip', 3, 3600, 'medium', Rule::BLOCK,
                'Too many sign-ups from one address'),
            Rule::velocity('request-flood', 'request', 'ip', 100, 60, 'high', Rule::BLOCK,
                'Request rate above the per-address limit'),
        ];
    }

    /** What PgWindowCounter::prune() must keep: the longest window or lock among $rules. @param list<Rule> $rules */
    public static function longestWindow(array $rules): int
    {
        return max([0, ...array_map(static fn (Rule $r): int => $r->retentionSeconds(), $rules)]);
    }
}
