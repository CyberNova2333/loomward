---
title: Public Read-only Console Preview
description: Browse the same console UI with synthetic data, without device connections or privileged actions.
---

# Public read-only console preview

The [online preview](https://loomward.cbnv.me/) reuses the local console source for navigation, synthetic approval parameters, audit views and API contracts. All records are original built-in examples. No device, gateway or MCP server is connected, and no approval, command, service, configuration or credential operation is enabled.

## Isolation and verification

The public build replaces only the console transport import with an in-memory adapter. Unknown endpoints and write requests fail closed. The one supported review lookup returns a fixed example without granting authorization. New buttons are disabled unless explicitly allowed for navigation, filtering, display or copying public examples. The normal console build keeps its original client.

The browser bundle input list is checked exactly, network transport is excluded, and the page CSP forbids connections, form submission and workers. Theme preferences are optional; blocked browser storage does not prevent startup. This static build never starts the local `pnpm preview` daemon.

```sh
node --test test/public-preview.test.mjs
node scripts/build-public-preview.mjs --out ../loomward-preview-check --test-build
pnpm exec playwright install chromium
node scripts/verify-public-preview.mjs --site ../loomward-preview-check --report ../loomward-preview-evidence
```

Use `--browser /absolute/path/to/browser` for an existing compatible Chromium executable. The verifier exercises all eight pages at desktop and mobile widths, including denied-storage startup, fixture review, disabled forms, overflow and unexpected network or credential API calls. Test builds are labeled `testBuild: true` with `sourceCommit: null` and must not be published.

## Publication

The public preview workflow runs for relevant `main` changes or manual validation. It checks syntax and the full test suite, requires a clean checkout for the public build, then verifies the result in a real browser. A separate Pages job publishes only after successful checks; documentation snapshots continue through their independent central publishing workflow.

The page exposes the exact source commit, license files and `demo-info.json`, including per-file byte counts and SHA-256 values. Known legacy documentation links point to the central documentation site. Verify the live deployment separately with `node scripts/verify-public-preview.mjs --url https://loomward.cbnv.me/ --report ../loomward-live-evidence` and compare its receipt with the published source revision.

This browser-only verification does not certify local installation, real devices, Docker or OAuth end-to-end behavior. The [Chinese maintenance guide](/docs/public-preview) is the authoritative detailed reference.
