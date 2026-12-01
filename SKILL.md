---
name: silokit-module-security
description: Use when code must check whether money or an account may move (freezes), or when freezing or lifting a freeze.
---

1. Before releasing escrow, paying out or refunding, call
   `FreezeGuard::assertNotFrozen($freezeCheck, $context, FreezeScope::Wallet, $walletId)` (or the
   order / account scope). It throws `FROZEN`. Never skip it on an error: the check fails closed.
2. Freeze through `FreezeService::freeze()`. Detection rules run as a service principal and must name
   their rule; they can't freeze the platform, and freeze a Silo only for a predefined critical threat.
3. Lifting needs the scope's authority and a human for account, wallet and order freezes. The
   subject of a freeze never lifts it.
4. Never delete or edit a freeze row. Escalate overdue reviews; never auto-lift.
