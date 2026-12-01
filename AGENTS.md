# Instructions for agents

- Contracts first: `Silokit/contracts` at `contracts.lock.json`, then `silokit/module-core-contracts`.
  This module depends on Core only as a dev dependency (tests).
- The authority rules in `FreezeService` are spec 10.2 and must hold even against a wrong Policy.
  Never weaken them, never add an automatic unfreeze, and keep `FreezeCheck` failing closed.
- Every PostgreSQL change needs an integration test; `scripts/test-postgres.sh` must pass.
- Don't claim a Sniffer Dog smell is detected until its detector and tests exist.
