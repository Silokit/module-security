# Changelog

## Unreleased (0.1.0-dev)

- Freezes with enforced authority (spec 10.2): FreezeService, StoredFreezeCheck, Puppy / Guard Dog /
  Attack Dog modes, Hub storage with a lifecycle trigger. Records validated against the contract;
  module manifest validated.
- Findings (contracts security/finding; mode decides report / warn / block). SecretScanner and the
  token-based NeverRawScanner, with a reviewer-supplied allowlist.
- Runtime detection: SnifferDog, Signal, Rule, default RuleSet (v12 thresholds), Verdict;
  PgWindowCounter (hub migration 0002, hashed keys only).
- SnifferDogSignals (contracts SecuritySignals) and a policy-denial-burst rule; end-to-end test with
  Core's resolver.
- InstallScan (contracts ModuleSecurityScan) for the security_scan_passed install guard.
  41 tests (3 on PostgreSQL 16).
