# silokit/module-security

*Sniffer Dog keeps it safe from thieves.*

SiloKit's security module (build step 3, Gate 2; spec v12.1.1 §10). Mandatory in production: the
module manifest is `mandatory_foundation`, and Core refuses to boot without it where required.
Depends at build time only on [`silokit/module-core-contracts`](https://github.com/Silokit/module-core-contracts).

**Status:** 0.1.0-dev. Conforms to contracts **0.2.0** (`contracts.lock.json`). Not released.

## Built so far: freezes (spec 10.2)

| Scope | Who may freeze | Who may lift |
| --- | --- | --- |
| account, wallet, order | A detection rule, or an authorized operator | An authorized **human** reviewer |
| silo | An operator; a rule **only** for a predefined critical threat, with an escalation reference | The security lead |
| platform | An operator in the platform-owned Silo (BDFL / delegated security lead; on self-hosted installs the installation owner, F6) | Platform security authority |

- The subject of a freeze can never lift it, whatever a Policy says.
- A missed review deadline escalates (`review_overdue`) and the freeze **stays in force**.
- Only operators in the platform-owned Silo act across Silos or on the platform; others act only in
  their own Silo and can't even see another Silo's freezes.
- Who holds each authority is decided by Policy (`FREEZE` / `UNFREEZE` on resource `freeze`, with
  attributes `scope` and `authority`); the rules above hold even against a misconfigured Policy.
- **Puppy** mode (development, staging): detection rules report and never freeze.
- `StoredFreezeCheck` implements the contracts `FreezeCheck` (the `no_active_freeze` guard used by
  money operations). A platform or Silo freeze covers everything in it. If it can't check, it
  answers `FROZEN`.
- Freezes live in the Hub (`database/migrations/hub`), so they survive a Silo restore; a database
  trigger also enforces the lifecycle (no deletes, `lifted` is final, contract transitions only).

Every freeze record is validated against the contract schema.

## Built so far: inspection

Findings follow contracts `security/finding` and never carry a secret value. Puppy reports and
warns; Guard Dog and Attack Dog block high and critical findings. Static checks are one layer and
prove nothing on their own (spec 10).

| Scanner | Layer | Catches |
| --- | --- | --- |
| `SecretScanner` | secret | Private keys, live payment keys, cloud and source-host tokens, JWTs, connection strings and DSNs with passwords, credentials assigned in code or config. Vault references and placeholders are ignored. Reports file and line, never the value (spec 14.4 "secret exposure is detected") |
| `NeverRawScanner` | static | In module code: shell execution (also via `\exec`, backticks, or a comment between name and parenthesis), raw DB connections, raw HTTP and sockets, `eval`/`unserialize`, reading the environment, touching Silo context or row-level security, Core-owned tables, Core internals (spec 2.10, 5.5). Token-based: method calls, declarations, comments and strings don't trigger it. Exceptions come only from the reviewer's allowlist, never from the scanned module |
| `NeverRawScanner::scanSql` | static | Module SQL migrations, which run with migration privileges: Core tables, row-level security or Silo context (use `silokit_protect_table()`), roles and grants, `SECURITY DEFINER`, server settings and extensions, `COPY` to files or programs, server file and network functions, dynamic SQL, `search_path` changes. Matched on the whole text, so a statement split across lines is still caught |
| `InstallScan` | static + secret | Implements the contracts `ModuleSecurityScan` (the `security_scan_passed` install guard): any blocking finding fails the install under Guard Dog; Puppy warns. Reviewed exceptions are per module@version |

## Built so far: dependencies and supply chain

`Inspection\Dependency\DependencyScanner` checks a Composer project (layers `supply_chain` and
`dependency`; spec 10 and 5.5). Under Guard Dog every high finding blocks.

| Rule | Severity | Finding |
| --- | --- | --- |
| `lock-missing`, `manifest-unreadable` | high | No valid lock file: versions are not pinned |
| `lock-stale` | high | The lock doesn't match `composer.json` (Composer's own content hash, verified against real lock files) |
| `insecure-transport`, `unapproved-host` | high | A package isn't fetched over HTTPS from an approved host |
| `unpinned-reference`, `no-source` | high | A package isn't pinned to a commit |
| `path-dependency` | high | A package comes from a local path, not a reviewed release |
| `plugin-not-allowed`, `plugins-allowed-globally` | high | A Composer plugin (runs code at install) isn't allowed by name |
| `dev-version`, `abandoned` | medium | A moving development branch, or an abandoned package |
| `known-vulnerability` | the advisory's (unknown → high) | The locked version is affected (Composer constraint syntax, via `composer/semver`) |
| `advisories-unavailable` | high | Advisories couldn't be checked: never a silent pass |
| `version-unverifiable` | medium | A dev branch or odd constraint can't be compared with an advisory |

Advisories come from an `AdvisorySource`; `PackagistAdvisoryFeed` reads a saved Packagist
security-advisories response (CI fetches it: Sniffer Dog makes no network calls) and refuses one
older than the configured maximum age. Run against this repository's own `composer.local.lock`,
it reports exactly the two local path dependencies used for development.

## Built so far: runtime detection

`SnifferDog::observe(Signal)` counts every matching rule and returns a verdict: allow, require
approval, or block. Puppy only reports. Guard Dog and Attack Dog act; freezes go through
`FreezeService` as the Silo's own Sniffer Dog principal, so freeze authority applies to rules too,
and rules can only freeze accounts, wallets and orders. A freeze that can't be recorded still blocks
the action. Counted values (phones, addresses, ids) are hashed and never reported in clear.

| Default rule | Trigger | Response |
| --- | --- | --- |
| `otp-brute-force` | more than 5 failed OTPs per phone in 10 min | block, and stay blocked for 30 min |
| `token-replay` | one credential used from more than one address **and** more than one device within a minute (a new address alone, common on mobile networks, is not enough) | block (critical); Core answers `UNAUTHENTICATED` |
| `login-brute-force` | more than 10 failed logins per account in 15 min | block |
| `order-velocity` | more than 10 orders per account per minute | freeze the account |
| `large-payout` / `large-refund` | above R10 000 / R1 000 (any other currency: always) | require approval |
| `signup-burst` | more than 3 sign-ups per address per hour | block |
| `request-flood` | more than 100 requests per address per minute | block |
| `order-velocity-ip` / `order-velocity-device` | more than 10 orders per address / per device per minute | block |
| `silo-leak-probe` | more than 3 denied Silo accesses per principal in 10 min | critical finding |
| `fake-webhook` | more than 5 rejected webhooks per endpoint per minute | critical finding |
| `policy-denial-burst` | more than 10 Policy denials per principal in 10 min | high finding |

**Wiring:** Core reports through the contracts `SecuritySignals` interface, which
`SnifferDogSignals` implements, so Core never depends on this module. Pass it to
`Kernel::postgres(…, $signals)`. The resolver rate-checks every request by address (a block is
`RATE_LIMITED` before anything else runs) and reports denied Silo access; the Authorizer reports
Policy denials. If Sniffer Dog errors, request rate checks fail open and denials stay denials.

Counts are sliding windows in the Hub (`PgWindowCounter`), so limits hold across servers.

**Run Sniffer Dog on its own database connections.** When it freezes something while an application's
unit of work is open, its Policy check and audit then happen in their own session. Applications report
signals before their transaction writes any audit record (Core's `PgAuditWriter` bounds any wait, so a
mistake fails closed instead of hanging). Core's Gate 2 acceptance test shows the wiring.

## Built so far: emergencies (spec 10.1, 10.3)

| Component | What it guarantees |
| --- | --- |
| `Emergency\AttackDog` | Containment is a set of granular targets (accounts, wallets, orders, Silos, the platform), so platform-wide shutdown is never the only option. Every target goes through the freeze authority above, as an emergency (`attack_dog`) freeze. Targets the actor may not freeze are reported, never dropped, and the rest still apply. Responders are always alerted; an alert outage never blocks containment; an audit outage refuses it |
| Emergency freezes | Lifting an `attack_dog` freeze overrides a critical security control: it also needs phishing-resistant MFA (refusals audited as `strong_mfa_required`) |
| `Emergency\BreakGlass` | Contract `break-glass` records. Opens only with **all** of: a human, phishing-resistant MFA, an independent recovery credential (`vault://` reference, verified by `RecoveryCredentials`), documented authorization (`EmergencyAuthorizations`), a reason, a time limit (60 s up to a configured maximum), an alert that was actually sent, and an audit record. It never consults the Policy store or Sniffer Dog, which may be what failed. Refusals are audited and alerted when possible. The credential reference is not written to the audit |

Ports to implement per installation: `Alerter`, `RecoveryCredentials`, `EmergencyAuthorizations`.
`Postgres\PgBreakGlassStore` (hub migration 0003) stores sessions append-only: never edited, extended
or deleted, and the database itself refuses a session without phishing-resistant assurance, a
`vault://` credential reference, a reason, an authorization reference or a positive duration. Recovery testing (also required by 10.3) is an operational drill.

72 tests, including 4 against PostgreSQL 16 (`scripts/test-postgres.sh`).

## Not built yet

- **Callers** for login, OTP, sign-up and checkout signals: the vocabulary (contracts
  `SecurityEvent`) and the rules are ready; identity and ecommerce flows must call them when they are
  built.
- Wiring the dependency scan into deploy readiness (the Deployment Controller).
- Awaiting BDFL approval: the F4 control journal (proposed in contracts
  `docs/amendments/v12.1.4-f4-control-journal-PROPOSED.md`) and operation-level freezes ("freeze all
  payouts" in a Silo; proposed in `v12.1.5-operation-freezes-PROPOSED.md`).

## Develop

```bash
COMPOSER=composer.local.json composer install   # path repos to ../module-core-contracts and ../module-core
git clone https://github.com/Silokit/contracts .contracts && git -C .contracts checkout v0.2.0
composer test                                   # or scripts/test-postgres.sh for the PostgreSQL tests
```
