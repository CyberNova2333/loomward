---
title: Architecture & Security ADRs
description: Three-tier isolation model, interactive topology diagram, diagram-vs-source protocol notes, and key security ADRs.
---

::: info Official documentation and older entry points
Current official documentation is at [docs.cbnv.me/loomward](https://docs.cbnv.me/loomward/en/). Older sites and documentation paths retain their addresses and may represent different deployed versions. Check the official Docker-default and optional native-mode boundaries when choosing an execution mode. Older paths do not redirect automatically.
:::


::: warning AI Translation Notice
Translated/synchronized from the authoritative Chinese documentation ([架构全景与安全决策](/docs/architecture)). Check source files or Chinese docs if subtle phrasing differs.
:::

# Architecture & Security ADRs

The default Docker backend has three separation planes: **no persisted workspace secrets on Cloudflare**, **no direct host command/file execution in the connector process**, and **no host tokens or default outbound networking inside the Linux container**.

In [native host mode](./configuration.md#native-host-mode), the connector acts directly on selected directories and registered services after local approval and receipt checks. The diagram shows the Docker path.

## Interactive Topology Diagram

<DiagramFrame
  src="/diagrams/worker-architecture.html"
  title="LoomWard Topology (pan / zoom / inspect supported)"
  aspect="940 / 448"
  new-tab-label="Open Fullscreen ↗"
/>

> **Diagram vs. Source Note**: The visual diagram summarizes the four zones at a conceptual level. In actual code, client RPCs use stateless HTTP `POST /mcp` (JSON-RPC 2.0 rather than SSE log streams), `OAuth 2.1 + PKCE (S256)`, an outbound `WSS /bridge` WebSocket from the host connector, and per-call `docker create` + `docker start --attach` after `Approve.cmd` or `~/.agentdock-bridge/approve`.

## Core Subsystem Handoff

- **Cloudflare Worker (`cloud/`)**: Routes public traffic, runs `AuthCoordinator` (`owner-v2-*` SQLite DO) for OAuth 2.1 + PKCE + refresh rotation, and forwards validated JSON-RPC envelopes via `BridgeRelay` (`primary` DO).
- **Host Connector (`local/` + `scripts/`)**: Loads secrets per platform (Windows DPAPI via `Secrets.ps1`; macOS Keychain, Linux Secret Service, or `0600` `posix-file` via `host-secrets.mjs`), re-validates envelopes (`validateRequestEnvelope`), enforces exact canonical SHA-256 approvals (`Approve.cmd` / `approve`) and pre-execution `RequestReceipts`, checks Windows NTFS DACLs before file replacement, and drives the Docker CLI.
- **Linux Sandbox (`container/`)**: Runs PID 1 `runner.mjs` (20s host lease watchdog, unprivileged child UID `1000` or Linux host non-root UID/GID) dispatching either `bash --noprofile --norc` or `file-worker.mjs` (`allowExec: false` + `file-safety.mjs`).

Follow a single call end-to-end in [End-to-End Request Walkthrough](/en/docs/walkthrough) or locate files in [Source & Test Code Map](/en/docs/code-map).

## Security ADRs and Migration {#security-adrs-and-migration}

### ADR-01: Password-Hash Generation Isolation (`owner-v2-*`) & CIMD Metadata Repair

To prevent downgraded CIMD or legacy grants from surviving re-authorization or password changes (`R4-01`), `AuthStore.completeMetadata` reconstructs canonical `grant:*` metadata on every write/list, and `cloud/index.mjs` namespaces `AuthCoordinator` as `owner-v2-${sha256(OWNER_PASSWORD_HASH)}`. Any password rotation invalidates all prior grants immediately; clients must re-authorize.

### ADR-02: Out-of-Lock Preparation & Optimistic Revision Commits

To keep slow HTTP uploads or external CIMD/JWKS fetches from blocking all OAuth and MCP traffic (`R4-03`), `cloud/index.mjs` buffers bounded request bodies before entering `AuthCoordinator`, and `AuthTransactions` executes preparation outside `AuthQueue`, checking `revision` before synchronous SQLite commits with lane caps (`authorization: 4`, `mcp: 32`, `stop: 4`, `other: 16`) and 12 retries.

### ADR-03: Dedicated Stop Lane & Cleanup-Failure Fallback

To ensure a saturated control receipt cache or failed `docker rm -f` never prevents an owner from stopping active jobs (`R4-04` / `FINAL-01`), `stop_command` has dedicated concurrency limits and `StopReceipts` (128 FIFO), and `sandbox.mjs` evaluates owner-scoped `command_status`/`stop_command` **before** rejecting new operations under `closed = true`.

### ADR-04: Compact JSON Approval Budget, Merged CSP & Host Hardening

`approval-store.mjs` validates compact UTF-8 size (`1,200,000 B`) before temp-file creation; `/authorize` merges rather than overwrites zero-script CSP headers; `Install-NodeRuntime.ps1` and `local/node-toolchains.mjs` pin Node `24.22.1` (SHA-256 + platform signature checks) inside permission-verified private toolchains; `windows-acl.mjs` refuses atomic Linux `rename` over files with custom explicit NTFS DACLs.

### ADR-05: Cordis 4 Microkernel Guard, Single-Origin Unified Console & Zero-Coupling Out-of-Process Extensions

To consolidate anti-leak guardrails, the decision ledger, third-party MCP aggregation and standalone project adapters (`CloudForge` / `ModelBridge`) without weakening host security or forcing multi-port browser popups:

- `@loomward/kernel` enforces manifest-driven Root Plugin Manifests (`rpm.json`, scoped by `components.manifest.json` profiles `local-core` / `desktop` / `remote` / `full` via `scripts/generate-rpm.mjs`), blocks non-root access to closed `vault:backend@1`, enforces mechanical package layering (`pnpm run layering`), forbids `replace` hooks on `tool:invoke@1` and `tool:stream@1`, and applies monotonic `blocked` / `forceApproval` latches across hooks; `cloud/rate-limiter.mjs` (`RateLimiter` DO) fails closed with HTTP `503` when `RATE_LIMITER` binding is absent.
- `@loomward/console` unifies management and telemetry onto a **single-origin loopback console (`127.0.0.1:18797`)** guarded by WebAuthn PassKey / strong password auth, per-tab session isolation, strict same-origin CSP, SSE real-time telemetry, a private `0600` `control.sock` metadata bus, and zero-JS schema-validated declarative `console:panel@1` views alongside exact two-step approval, kill switches, and write-only plugin secret storage.
- Every extension in `plugins/*` declares `executionBoundary: "out-of-process"` and executes inside isolated child processes managed by `packages/kernel/src/extension-host.mjs` / `extension-worker.mjs` (NDJSON IPC + secret broker RPC, failing closed on mandatory inspector exit), binding only to versioned `@loomward/shared` contracts (`ContentInspect`, `plugin:secrets@1`, `console:panel@1`) with zero edits to `@loomward/console` or `@loomward/host`.

### Upgrade Checklist

1. Run `pnpm install --frozen-lockfile && pnpm run check && pnpm test` in the updated checkout.
2. Run `Stop.cmd` (Windows) or `~/.agentdock-bridge/stop` (Linux/macOS), rebuild `container/Dockerfile`, and re-run `.\scripts\Install-Hardened.ps1 -Workspace "<workspace-path>"` or `node scripts/host-cli.mjs install --workspace "<workspace-path>"` (preserves protected `~/.agentdock-bridge` secrets and receipts).
3. Run `pnpm run deploy` if `cloud/` or `wrangler.jsonc` changed, then restart with `Start.cmd` / `start` and verify `Status.cmd` / `status`.

## Evidence & Verification Boundaries

Verification snapshots for real Windows ACLs, pinned Docker runs, macOS Sequoia, and live Cloudflare endpoints belong to `repo-docs/change-log.md` and `SECURITY-FIXES.md`. Cross-platform test checks on Linux automatically skip the 19 Windows/Docker-specific cases (301/320 pass on Linux, 12/12 layering pass).
