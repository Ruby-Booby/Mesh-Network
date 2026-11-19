# Outbound resource-control validation

Date: 2026-11-19. Work began November 18. Windows x86_64 MSVC; native-library hardening. The listed functional/static checks are complete. Desktop networking and consumer distributions remain incomplete; public release is blocked.

## Implemented

`DialController` adds local admission for simultaneous dial calls and pending/established connection reservations, plus a sliding-window attempt budget. Free dial helpers use a shared process-default pool; a trusted local host can configure and retain its own controller. Overload returns immediately without a waiting queue. Established reservations survive transport/coordinator handoff; shutdown closes associated links without deleting local queued messages. Usage reports expose aggregate counts only.

Existing exact address approvals, Privacy-mode refusal, identity pins, MLS, A/B/C framing, replay checks, per-call retries and peer permission revocation remain in place. No cryptographic algorithm, dependency version, wire schema, persistent cache schema, collector privilege or remote configuration endpoint changed.

## Executed checks

- Initial eight focused controller tests: **8 passed, 0 failed**, `.local/dial-budget-focused-tests.log`.
- Expanded dialing/controller integration run: **20 passed, 0 failed, 21 filtered**, `.local/dial-budget-integration-tests.log`. Includes real pinned TLS/MLS delivery, acknowledgments, coordinator-held reservations, no-probe overload and queue preservation after revocation. The filtered tests are not counted as passes.
- Workspace/all-target Clippy with warnings denied passed, `.local/dial-budget-clippy.log`.
- Full Rust workspace: **124 passed, 0 failed, 0 ignored**, `.local/dial-budget-workspace-tests.log`. Breakdown: core 11, crypto 1, discovery 18, identity 8, messaging 29, network 41, scheduler 2, storage 1, transport 9, peer integration 3, recovery integration 1. Empty doc-test targets are excluded.
- TypeScript/Vite build and **five UI tests passed**, `.local/dial-budget-web-build.log`, `.local/dial-budget-ui-tests.log`.
- Rust formatting and repository Prettier passed, `.local/dial-budget-format.log`.
- Starting November 18 full npm audit **FAILED**, six high package findings, `.local/continuation-npm-audit.json`. The November 19 full audit **passed with zero findings**, `.local/dial-budget-npm-audit.json`. GitHub withdrew [GHSA-fc5q-39xc-vjpf](https://github.com/advisories/GHSA-fc5q-39xc-vjpf) as not a security issue. The same lockfile and picomatch 4.0.7 remain; no upgrade, suppression or forced downgrade caused this change. Registry evidence: `.local/dial-budget-picomatch-version.json`.
- Refreshed Rust advisory scan: zero vulnerability-category entries and **six warnings** (five unmaintained, one unsound), `.local/dial-budget-rustsec.json`; no stderr errors. No dependency/lockfile change. License inventory remains 451 package records and 18 unresolved root-notice investigations; that unchanged inventory is inherited, not a repeated artifact audit or legal clearance.

Cargo.lock SHA-256: `f2b3cc2251d4332fefdf8a6cf587c41985c21ec1bf7f80084cfa45b80dbcf5b6`. package-lock.json SHA-256: `f2d34cf4c99090442521236cd42412114bde8c38fadddecf3a7575f841f482d4`.

The tests exercise invalid limits, exact rate-window boundaries, 24 threads sharing a seven-attempt quota, rejection before socket creation, immediate overload without probing a new destination, failed-attempt accounting, cancellation without rate refunds, shutdown during a real handshake, normal connection drop, controller drop/shutdown and continued accounting after coordinator handoff. Synthetic opaque key packages are confined to transport-only fixtures; the coordinator test uses real MLS packages and encrypted SQLite records. Controlled monotonic time exists only in tests. These are functional assertions, not a 24-participant network benchmark or production throughput measurement.

## Limits and reproduction

The controller bounds cooperative outbound native callers sharing that instance. It does not bound inbound accepts, low-level transport callers, separate controllers/processes, retained endpoint handles, QUIC draining or modified clients. It is not a bandwidth/CPU/battery quota. Runtime scheduling can delay closure and already sent packets cannot be recalled. GUI configuration, public agent API, authenticated remote permissions, privacy relays, automatic fresh-key recovery, large-file transfer and Internet-device acceptance remain unfinished.

No native GUI smoke or new signed installer is claimed for this increment; desktop code is unchanged. The existing local app launches through `scripts/Start-TriPath.ps1`. Native API usage and lifecycle rules appear in [local dial budgets](../protocols/local-dial-budgets.md); security findings are in [the scoped review](../security/dial-budget-review.md). These checks do not replace the required independent assessments or final system audit.

```powershell
. .\scripts\Use-Toolchain.ps1
cargo test -p tripath-network dial
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
npm.cmd run build
npm.cmd test
npm.cmd run format:check
npm.cmd audit
```

The current full npm audit returns zero following advisory withdrawal; historical failed audit results above are retained. Real idle/expiry checks rely on operating-system time; avoid suspending the host during validation. This run includes a long interruption in the discovery target (49,040.35 seconds elapsed, all 18 tests passed), so elapsed totals are not usable performance measurements. Nothing in this increment disables time-based protections.

Added `crates/network/src/dial_controller.rs`, its tests, protocol/review/validation reports. Updated native dialing/exports, routing availability preflight, coordinator integration assertions, architecture/protocol/legal status and README. Source remains private; no public release or registry publication is authorized.
