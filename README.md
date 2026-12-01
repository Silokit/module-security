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

Every freeze record is validated against the contract schema; 14 tests, including 2 against
PostgreSQL 16 (`scripts/test-postgres.sh`).

## Not built yet

The 12 smells' runtime detectors (silo-leak bursts, brute force, velocity, fake webhooks …),
findings and secret scanning, module "Never Raw" scanning, Attack Dog emergency controls,
break-glass access, and the F4 control journal for freezes.

## Develop

```bash
COMPOSER=composer.local.json composer install   # path repos to ../module-core-contracts and ../module-core
git clone https://github.com/Silokit/contracts .contracts && git -C .contracts checkout v0.2.0
composer test                                   # or scripts/test-postgres.sh for the PostgreSQL tests
```
