<p align="center">
  <img src="assets/loomward-brand.png" alt="LoomWard" width="112" />
</p>

<h1 align="center">LoomWard</h1>

<p align="center">
  <img src="assets/loomward-logo.svg" alt="LoomWard — Cordis 4 Local Agent Security Platform" width="460" />
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-AGPL--3.0--only-blue.svg" alt="License: AGPL-3.0-only" /></a>
  <a href="package.json"><img src="https://img.shields.io/badge/Node-%3E%3D24-339933.svg" alt="Node &gt;= 24" /></a>
  <a href="pnpm-workspace.yaml"><img src="https://img.shields.io/badge/Architecture-Cordis%204%20Monorepo-7c3aed.svg" alt="Architecture" /></a>
  <a href="wrangler.jsonc.example"><img src="https://img.shields.io/badge/Runtime-CF%20Worker%20%2B%20Win%20%2F%20macOS%20%2F%20Linux-0969da.svg" alt="Runtime" /></a>
</p>

<p align="center">
  <a href="README.md">简体中文</a> | <strong>English</strong>
</p>

<p align="center">
  <a href="https://docs.cbnv.me/loomward/en/">Live Documentation</a> · <a href="https://loomward.cbnv.me/">Read-only Console Demo</a> · <a href="docs-site/en/index.md">Docs Source</a> · <a href="repo-docs/README.md">Source Walkthrough (ZH)</a>
</p>

Personal local Agent security and control plane: built on a **Cordis 4** microkernel with frozen Root Plugin Manifests (RPM) and stateless `PolicyTree` guards, unifying Cloudflare Workers OAuth 2.1 remote MCP relay, exact local approval on Windows/macOS/Linux, a default Docker sandbox for files and commands, an optional native backend for host workspaces, process inventory and registered services, third-party MCP aggregation, R1–R7 anti-leak guardrails, and a Human-Agent decision ledger.

## Public read-only console demo

The [online demo](https://loomward.cbnv.me/) uses the same console source as the local application. Explore navigation, synthetic approval parameters, audit views and the API workbench. All records are original built-in examples: no device, gateway or MCP server is connected, and approval, execution, writes, service management and credential input are unavailable. Real operations require a protected local installation.

The public preview workflow builds and verifies the exact `main` revision before publishing to GitHub Pages. The page links to its precise source commit, licenses and `demo-info.json` receipt. See the [preview maintenance guide](repo-docs/modules/public-preview.md) for verification commands and boundaries. Documentation remains on the [central documentation site](https://docs.cbnv.me/loomward/en/); the public site never starts the local `pnpm preview` daemon.

## Monorepo Layout & Archive Branches

Workspace packages live under `packages/*` (core root packages) and `plugins/*` (strictly `out-of-process` extensions), while the existing v2 bridge runtime (`cloud/`, `local/`, `container/`, `scripts/`, `test/`) stays active and regression-tested during incremental migration:

- **Core Packages (`packages/*`)**: `@loomward/shared` (zero-host contracts, declarative `console:panel@1`, zero-coupling `ContentInspect v1/v2`, monotonic safety slots), `@loomward/kernel` (Cordis 4 + `KernelGuard` + frozen RPM + `PolicyTree` + `pnpm run layering`), `@loomward/cloud-relay`, `@loomward/sandbox`, `@loomward/host` (`ToolDispatchPipeline` + daemon), `@loomward/console` (single-origin unified loopback WebUI `127.0.0.1:18797` + `0600` `control.sock` + offline `esbuild` web bundles).
- **Platform Plugins (`plugins/*`, strictly `out-of-process`)**: `@loomward/plugin-antileak` (offline R1–R7 fail-closed pre-inspection from `archive/claude-code-antileak-hooks`), `@loomward/plugin-decisions` (loopback Python+SQLite ledger with CAS/idempotency from `archive/agent-decisions-dashboard`), `@loomward/plugin-mcp-hub`, and `@loomward/plugin-adapters` (OAuth 2.1 Streamable HTTP MCP for standalone **CloudForge** + read-only 12s-bounded telemetry for standalone **ModelBridge**, without touching either repo).

> **Runtime boundaries, profiles & installer verification**: `components.manifest.json` defines `core`, `provider`, and `extension` layers across four official profiles (`local-core`, `desktop`, `remote`, `full`); protected installs freeze only the selected profile's packages in `rpm.json` alongside full release file hashes in `installation.json`. Release bundles built with `pnpm run bundle` (`scripts/build-release-bundle.mjs`) ship trimmed zero-symlink dependencies and post-quantum signatures (`ml-dsa-*`/`slh-dsa-*`), verified by `scripts/install.sh` and `scripts/install.ps1` over HTTPS + TLS 1.3 `X25519MLKEM768`. Every `plugins/*` extension declares `executionBoundary: "out-of-process"` and runs inside isolated child processes via `packages/kernel/src/extension-host.mjs` / `extension-worker.mjs` (NDJSON IPC + secret broker RPC; mandatory inspector exits fail closed), with extensions discovered and mounted from the manifest.
- **Archive Branches**: `archive/agentdock-worker-remote`, `archive/agent-decisions-dashboard`, and `archive/claude-code-antileak-hooks` preserve the complete signed pre-consolidation histories.

Built-in LLM semantic moderation, model lifecycle management, and dedicated injection alerts have been separated from LoomWard. The ContentInspect v1/v2 contract, generic tool and streaming safety hooks, and deterministic R1–R7 anti-leak guardrails remain. No LLM inspector is connected by default; existing moderation configuration, secrets and alert databases are not automatically migrated or deleted.

## Core Capabilities & Flow

- **Edge OAuth 2.1 with Password-Generation Isolation**: Splits `AuthCoordinator` and `BridgeRelay` across two SQLite Durable Objects, requiring PKCE `S256`, zero-script CSP consent HTML, and refresh-token family revocation; rotating the owner password advances the generation prefix and immediately invalidates old grants.
- **Exact Local Approval & Pre-Execution Replay Ledger**: Except for context/status/stop controls, every tool invocation binds `origin`, client identity, scopes, method, and full arguments into a canonical SHA-256 digest for manual review in `Approve.cmd` on Windows, or through `approve` or the authenticated loopback WebUI on Linux and macOS; retries consume the approval file before claiming a 24-hour durable receipt.
- **Disposable Linux Container Sandbox & File Policy**: In Docker mode, commands and file operations execute under an unprivileged child UID/GID (`1000` on Windows/macOS Docker Desktop, or dynamically matched to the non-root host UID/GID on native Linux) with `--read-only`, `--cap-drop ALL` (retaining only `SETUID`/`SETGID`), `no-new-privileges`, and `--network none` by default; `file-safety` rejects symlinks, multi-hardlinks, malformed Unicode, and custom Windows DACL replacement.
- **Fail-Closed Cleanup Guard**: Any unconfirmed `docker rm -f` halts all new file or command operations while keeping `command_status` and `stop_command` available to the owning client without falsely reporting cleanup success.
- **Hardened Host Copy & Pinned Toolchain**: Isolates config, secrets, and runtime files into `~/.agentdock-bridge` (`%USERPROFILE%\.agentdock-bridge` on Windows), verifies ancestor directory permissions, OS credential protection (Windows DPAPI, macOS Keychain, or Linux Secret Service / `0600` file), and pinned Node `24.22.1` SHA-256 checksums, and clears preload/dynamic-linker override variables on launch.

## Capabilities & Explicit Non-Goals

| Dimension | What LoomWard Delivers | Explicit Non-Goals & Hard Bounds |
| --- | --- | --- |
| Cloud Auth & Relay | OAuth 2.1 + PKCE S256, zero-script CSP consent HTML, generation-based password invalidation, outbound `WSS /bridge`, opt-in SSE streaming on `POST /mcp` | **No** multi-tenancy (single `owner` only); SSE streaming activates only with exclusive `Accept: text/event-stream` or combined with `X-LoomWard-Stream: 1` / `params._meta.loomwardStream: true` (with `: keepalive` heartbeats); Cloudflare & upstream AI platforms see payloads |
| Local Approval | All tools outside `computer_context`, `command_status`, `stop_command` require exact local approval in the terminal or POSIX WebUI | `5`-minute pending TTL (`64` queue cap); **zero auto-replay** on `504`; headless Linux without a keyring uses `0600` file secrets |
| Docker tools (default) | 10 built-in MCP tools available before capability filtering, isolated in `--read-only`, `--cap-drop ALL`, unprivileged UID, `--network none` Linux containers | `1 MiB` RPC / `2 MiB` reply / `110s` cap; `<= 1 MiB` file mutations; unconfirmed cleanup locks down new tasks |
| Native tools (opt-in) | Six file tools, workspace context, process inventory and optional status/start/stop for registered OS services | 1–32 workspace directories, up to 64 named services, host-account permissions and exact per-request approval |

```mermaid
flowchart LR
  MCPClient["MCP Client (POST /mcp)"] --> Worker["Cloudflare Worker (OAuth 2.1 + BridgeRelay)"]
  Worker --> Connector["Local Connector (Policy + Queue)"]
  Connector --> Approve["Exact Review in Terminal or POSIX WebUI"]
  Approve --> Ledger["Consume Approval + Claim Receipt"]
  Ledger --> Container["Docker (default) — /workspace and container commands"]
  Ledger --> Native["Native (opt-in) — host roots, processes and registered services"]
```

Tool responses and heartbeats travel back over the outbound `WSS /bridge` WebSocket initiated by the connector and resolve the pending `/mcp` HTTP call; routine start, stop, status, and password prompts invoke the protected launchers in `~/.agentdock-bridge` (`{Start,Stop,Status,Password,Approve}.cmd` on Windows, or `{start,stop,status,password,approve}` on Linux/macOS).

## Quick Start

The Docker quick start requires a Cloudflare CLI login and a local Docker engine. The MCP client connects to `https://<PUBLIC_ORIGIN>/mcp`.

For multiple host directories, process inventory and registered service lifecycle, follow [Native host mode](docs-site/en/docs/configuration.md#native-host-mode). Both modes use the same protected installation and exact local approval. The commands below select the default Docker backend.

**Windows (PowerShell)**:

```powershell
pnpm install --frozen-lockfile && pnpm run check && pnpm test
Copy-Item wrangler.jsonc.example wrangler.jsonc   # Set PUBLIC_ORIGIN to your domain
.\scripts\Setup.ps1 -Roots "<workspace-path>" -Origin "https://<your-bridge-domain>"
.\scripts\Secrets.ps1 -Action Upload
docker build -f container/Dockerfile -t loomward-dev:2026-10-28 .
.\scripts\Install-Hardened.ps1 -Workspace "<workspace-path>"
pnpm run deploy
& "$env:USERPROFILE\.agentdock-bridge\Start.cmd"
```

**Linux / macOS (Bash / Zsh)**:

```sh
pnpm install --frozen-lockfile && pnpm run check && pnpm test
cp wrangler.jsonc.example wrangler.jsonc          # Set PUBLIC_ORIGIN to your domain
node scripts/host-cli.mjs setup --roots "<workspace-path>" --origin "https://<your-bridge-domain>"
node scripts/host-cli.mjs upload-secrets
docker build -f container/Dockerfile -t loomward-dev:2026-10-28 .
node scripts/host-cli.mjs install --workspace "<workspace-path>"
pnpm run deploy
~/.agentdock-bridge/start
```

The protected Linux and macOS installation also includes a loopback WebUI. For first-time setup, run `~/.agentdock-bridge/webui-auth init` in a local interactive terminal to obtain a single-use setup code. If the console is offline, start it with `~/.agentdock-bridge/webui`. Open `http://localhost:18797/` to authenticate and review pending requests in the Approvals queue.

Other deployment modes and platform guides:

| Scenario / Mode | Scope & Behavior Summary | Detailed Docs |
| --- | --- | --- |
| Cloud Worker & Local Dev (`8797`) | `wrangler.jsonc`, `BRIDGE_TOKEN` / `OWNER_PASSWORD_HASH`, `wrangler dev --ip 127.0.0.1 --port 8797` | [Getting Started](docs-site/en/docs/index.md) · [Configuration](docs-site/en/docs/configuration.md) |
| Hardened Host & Rotation | Protected `~/.agentdock-bridge`, pinned Node `24.22.1` SHA-256, DPAPI/Keychain/Secret Service & two-step rotation | [Configuration Guide](docs-site/en/docs/configuration.md) |
| Execution modes & tool contracts | Docker command and network limits, native workspace roots, process inventory and registered service actions | [Contracts & Boundaries](docs-site/en/docs/contracts.md) |
| Public & Lifecycle Verification | Explicit CLI runs of `acceptance-v2.mjs` / `verify-lifecycle.mjs` against live `/healthz` and `/mcp` | [Configuration](docs-site/en/docs/configuration.md) · [Security Fixes](SECURITY-FIXES.md) |
| Cross-Platform Verification | Run `pnpm run check` and `pnpm test` (platform-specific Windows/POSIX/Docker tests auto-skip when prerequisites are absent) | [Troubleshooting FAQ](docs-site/en/docs/faq.md) · [Source Guide (ZH)](repo-docs/README.md) |

## Pre-Adoption FAQ

- **Why route through Cloudflare Workers instead of connecting straight to my workstation?**

  Remote MCP clients require a public trusted-HTTPS `/mcp` and OAuth 2.1 callback endpoint; the Worker provides edge TLS and OAuth state while the connector dials out over WSS without opening inbound router ports.

- **Can multiple users or teams share one gateway?**

  Every grant resolves to a single `owner` identity. Docker mounts one workspace for that owner. Native mode can register multiple directories for the same owner. Separate owners require separate Workers and host connectors.

- **Is traffic hidden from Cloudflare or the upstream AI client platform?**

  No. Cloudflare terminates TLS and routes OAuth and `/mcp` JSON-RPC envelopes, and tool arguments/outputs pass through your AI client provider. This bridge enforces owner authorization and per-action local approval, not blind E2E encryption.

- **Does Docker isolation protect secrets stored inside the mounted workspace?**

  No. The workspace mount is intentionally readable and writable inside `/workspace`; approved tools can read project-local files, and prompt injection inside untrusted repository text remains a risk you must review during `Approve.cmd` or `approve`.

- **Can I run the production host connector natively on Linux or macOS?**

  Yes. Windows uses `scripts/*.ps1` (DPAPI + NTFS ACL + PowerShell 5.1), while Linux and macOS use `scripts/host-cli.mjs` (backed by `local/host-safety.mjs`, `local/host-secrets.mjs`, and `local/node-toolchains.mjs`): macOS stores credentials in the login Keychain by default, desktop Linux uses Secret Service (`secret-tool`), and headless Linux can fall back to `0600` private file storage (`posix-file`), all enforcing `0700` state directory and ancestor write-protection checks.

## Reading Paths

| Goal | Docs Site | Source Guide (`repo-docs/`, ZH) |
| --- | --- | --- |
| Deploy Worker, configure host, troubleshoot errors | [Getting Started](docs-site/en/docs/index.md) · [Config](docs-site/en/docs/configuration.md) · [FAQ](docs-site/en/docs/faq.md) | [Overview & Verification](repo-docs/README.md) |
| Inspect OAuth 2.1, tool schemas, approval & sandbox contracts | [Contracts & Boundaries](docs-site/en/docs/contracts.md) · [API & Component Reference](docs-site/en/api-reference/index.md) | [Cloud](repo-docs/modules/cloud-oauth-and-relay.md) · [Local Approval](repo-docs/modules/local-approval-and-replay.md) · [Container Policy](repo-docs/modules/container-sandbox-and-file-policy.md) |
| Follow end-to-end execution, architecture & ADRs | [Architecture & ADRs](docs-site/en/docs/architecture.md) · [Walkthrough](docs-site/en/docs/walkthrough.md) · [Code Map](docs-site/en/docs/code-map.md) | [One Real Run](repo-docs/walkthroughs/one-real-run.md) · [Code Map](repo-docs/code-map.md) · [Glossary](repo-docs/glossary.md) |
| Audit security fixes, reporting & contributions | [ADRs & Migration](docs-site/en/docs/architecture.md#security-adrs-and-migration) | [Security Fixes](SECURITY-FIXES.md) · [Evidence Audit](repo-docs/references/source-evidence.md) · [Security](SECURITY.md) |

## License & Acknowledgements

**Separate documentation licensing:** Original documentation content included in the official documentation site for which CyberNova holds the necessary rights is additionally licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), for publication through the [central documentation site](https://docs.cbnv.me/loomward/). This non-exclusive grant does not extend to software code, third-party materials, or separately licensed assets and does not revoke or restrict any existing license. See [ASSETS_LICENSES.md](ASSETS_LICENSES.md) and [CONTRIBUTING.md](CONTRIBUTING.md) for scope and contribution requirements.

Licensed under the [GNU Affero General Public License v3.0](LICENSE) (`AGPL-3.0-only`). Built on `@cloudflare/workers-oauth-provider` for OAuth 2.1 edge handling and VitePress for static documentation; source guides in `repo-docs/` are kept in sync with behavior changes (see `repo-docs/change-log.md`). Read [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) before modifying or distributing changes.

- **Additional Terms & Assets**: Pursuant to Section 7 of GNU AGPLv3, Covered Material is governed by [`LICENSE-ADDITIONAL_TERMS-zh-CN.md`](LICENSE-ADDITIONAL_TERMS-zh-CN.md) (English reference translation: [`LICENSE-ADDITIONAL_TERMS-en.md`](LICENSE-ADDITIONAL_TERMS-en.md); the Simplified Chinese Full Text prevails), setting forth provenance, modification marking, anti-impersonation, conditional permissive-extension exemptions, and project identifier boundaries; engineering guidance is provided in [`IMPLEMENTATION-GUIDE.zh-en.md`](IMPLEMENTATION-GUIDE.zh-en.md), and the unified four-section manifest of human authors, AI assistants, upstream/third-party code, and independent artwork, fonts, and project identifiers is maintained in [`ASSETS_LICENSES.md`](ASSETS_LICENSES.md). Authorization for additional requirements and for Sections 9.5–9.6 additional permissions is verified separately per copyright holder; third-party or upstream materials remain governed by their existing valid licenses.
