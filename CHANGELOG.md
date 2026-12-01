# Changelog

## Unreleased (0.1.0-dev)

- Freezes with enforced authority (spec 10.2): FreezeService, StoredFreezeCheck, Puppy / Guard Dog /
  Attack Dog modes, Hub storage with a lifecycle trigger. Records validated against the contract;
  module manifest validated.
- Findings (contracts security/finding; mode decides report / warn / block). SecretScanner and the
  token-based NeverRawScanner, with a reviewer-supplied allowlist. 24 tests (2 on PostgreSQL 16).
