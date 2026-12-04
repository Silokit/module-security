# Changelog

## Unreleased (0.1.0-dev)

- Never-raw scanner: Core's newer tables are Core-internal too (`silokit_auth_refs`,
  `silokit_hub_idempotency_records` from Core hub migration 0008; `silokit_changes`, 0007;
  `silokit_module_installations`, 0006).
- **Fix (Windows):** scanned paths are reported with `/` on every OS, so a reviewer's allowlist entry
  (`src/Report.php`) now matches on Windows too; it silently did not before.
- `SecurityModule`: the provider Core boots from silokit.yaml (D36). An application gets Sniffer Dog as
  `$kit->extension('security')`; other modules get its freeze checks and signals through Core.
- Install scans now read modules' SQL migrations (`NeverRawScanner::scanSql`): until now only `.php`
  was scanned, so a migration could disable row-level security on Core's tables and pass.
- Login, OTP and checkout signals (v12 smells 2, 4, 7, 12): rules may hold a lock after they
  trigger (`otp-brute-force` now locks 30 min); `Rule::distinct` (`token-replay`: address and
  device); order velocity per address and per device; `WindowCounter::count()`;
  `RuleSet::longestWindow()` for pruning. A test checks every default rule counts an attribute its
  contracts `SecurityEvent` always carries. 69 tests.
- `PgBreakGlassStore` and hub migration 0003: append-only break-glass sessions with the contract's
  requirements repeated as database checks. Integration test on PostgreSQL 16 (63 tests).
- Dependency and supply-chain inspection: `DependencyScanner` (lock present and current by
  Composer's content hash; HTTPS from approved hosts; pinned commits; no path packages; plugins
  allowed by name; dev branches and abandoned packages warned; advisories matched with
  `composer/semver`, new runtime dependency), `Advisory`, `AdvisorySource`, `PackagistAdvisoryFeed`
  (saved snapshot, maximum age). Mutation testing found that dev branches would silently pass as
  "not affected"; they are now `version-unverifiable`. 62 tests.
- Emergencies (spec 10.1, 10.3): `AttackDog` granular containment through the freeze authority
  rules, with alerting; lifting an emergency freeze needs phishing-resistant MFA; `BreakGlass`
  emergency access per the contract record, independent of Policy and Sniffer Dog. Ports:
  `Alerter`, `RecoveryCredentials`, `EmergencyAuthorizations`, `BreakGlassStore`. 51 tests; 17 of 18
  emergency mutants killed; the 18th exposed redundant code, now removed.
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
