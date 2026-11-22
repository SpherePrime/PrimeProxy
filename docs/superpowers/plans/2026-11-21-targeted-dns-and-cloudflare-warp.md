# Targeted DNS, Preset Selection, and Cloudflare WARP Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement per-service DNS routing and dual auto-selection (preset + DNS) without altering Windows adapter DNS globally, add a full-featured Cloudflare WARP page with connect/disconnect and SOCKS5 proxy modes, and build the release installer.

**Architecture:** 
1. Use backend `/api/dns/query` to resolve target domains via chosen DNS providers (Cloudflare, Google, Quad9, AdGuard, System), dynamically injecting clean IPs into the managed hosts block when the service is activated.
2. Extend `ProfileTile` and `useBypass` to support per-target DNS selection and automated joint benchmarking of (preset + DNS) combinations with latency display.
3. Build a dedicated `CloudflarePage` with connection controls, proxy mode switching (Local SOCKS5 proxy on `127.0.0.1:40000` / full WARP tunnel / DoH mode), status polling, and diagnostics.
4. Build the release binary `primecore-server.exe` and generate the installer `PrimeBypass-Setup-0.1.0.exe` via `npm run dist`.

**Tech Stack:** Rust (axum, primecore-dns, dnswire), TypeScript / React 18, Vite, Electron 33, electron-builder.

**Spec:** `docs/superpowers/specs/2026-11-21-targeted-dns-and-preset-bypass-design.md`

## Global Constraints
- Do not change Windows adapter DNS globally; all targeted DNS routing for domains must operate via per-domain resolution and hosts/direct IP routing.
- Keep UI consistent with existing PrimeBypass design tokens and components (Panel, PageHead, Switch, Segmented, ServiceBadge, Notice).
- Cloudflare WARP integration must gracefully handle environments where `warp-cli` is present or manage SOCKS5/WARP connection state cleanly with helpful user feedback.
- Production build must bundle `primecore-server.exe` into the installer package without errors.

---

### Task 1: Targeted DNS Types, Providers, and Storage

**Files:**
- Create/Modify: `next/app-shell/src/components/bypass/targetDns.ts`
- Modify: `next/app-shell/src/components/bypass/presetCatalog.ts`

- [ ] **Step 1: Define `TargetDnsConfig` and known DNS providers**
  Create `next/app-shell/src/components/bypass/targetDns.ts` defining:
  - `DnsProviderId`: `"auto" | "cloudflare" | "google" | "quad9" | "adguard" | "system"`
  - `DNS_PROVIDERS`: list of providers with IDs, labels, IP addresses (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`, `94.140.14.14`), and default descriptions.
  - Storage functions: `loadTargetDns()`, `saveTargetDns(target, config)` using `localStorage`.
- [ ] **Step 2: Add resolution helper for service domains**
  Add `resolveTargetDns(target, providerId, domainList)` calling `queryDns` for the primary domain(s), returning the clean IP and measured latency (ms).
- [ ] **Step 3: Verification**
  Run TypeScript type check via `npm run build` or Vite build in `next/app-shell`.

---

### Task 2: Per-Service DNS Selector and UI in `ProfileTile`

**Files:**
- Modify: `next/app-shell/src/components/bypass/ProfileTile.tsx`
- Modify: `next/app-shell/src/styles/pages/bypass.css`

- [ ] **Step 1: Add DNS routing block in `ProfileTile.tsx`**
  Inside the expandable Top-5 body (`tile__top5-body`), add:
  - A section for «DNS-маршрутизация» with:
    - Provider select dropdown (`<select>` or custom picker) for `auto`, `cloudflare`, `google`, `quad9`, `adguard`, `system`.
    - Real-time status display: `⚡ <latency> мс · IP: <resolvedIp>` or status badge.
    - «Проверить DNS» button to trigger instant re-resolution and ping test.
- [ ] **Step 2: Add CSS styling in `bypass.css`**
  Style the DNS routing controls, badges, and latency chips to align cleanly with the Top-5 presets list.
- [ ] **Step 3: Verification**
  Build Vite bundle to confirm zero UI compilation warnings or errors.

---

### Task 3: Dual Auto-Pick (Preset + DNS) and Dynamic Hosts Injection in `useBypass`

**Files:**
- Modify: `next/app-shell/src/components/bypass/useBypass.ts`

- [ ] **Step 1: Update `syncHostsForTarget` to use resolved clean IPs**
  Modify `syncHostsForTarget` to look up the chosen DNS configuration for the target. If a clean IP was resolved via the chosen DNS provider, write `[domain, cleanIp]` instead of a hardcoded IP, ensuring bypass traffic reaches the unblocked server.
- [ ] **Step 2: Update `runAutoPick` to test both DNS and Presets**
  In `runAutoPick`, for each target:
  - Benchmark DNS providers to find the lowest-latency responsive DNS.
  - Resolve primary domain(s) using that DNS.
  - Run the winws preset benchmark against the target.
  - Save the optimal (Preset + DNS) pair.
- [ ] **Step 3: Connect manual DNS selection callbacks**
  Expose `onSelectDns(target, providerId)` in `useBypass` and pass to `ProfileTile`.

---

### Task 4: Cloudflare WARP Tab Implementation

**Files:**
- Create: `next/app-shell/src/components/cloudflare/CloudflarePage.tsx`
- Create: `next/app-shell/src/components/cloudflare/useCloudflareWarp.ts`
- Create: `next/app-shell/src/styles/pages/cloudflare.css`
- Modify: `next/app-shell/src/components/shell/pages.ts`
- Modify: `next/app-shell/src/components/shell/TopBar.tsx` / `NavTabs.tsx`
- Modify: `next/app-shell/src/App.tsx`
- Modify: `next/app-shell/electron/main.cjs` / IPC handlers for WARP

- [ ] **Step 1: Add IPC and service bridge for Cloudflare WARP**
  In `electron/main.cjs`, add handlers:
  - `warp:status`: check if `warp-cli` is installed, connection status (`Connected`, `Disconnected`, `Connecting`), current mode (`warp`, `doh`, `proxy`).
  - `warp:connect` / `warp:disconnect`: execute `warp-cli connect` / `warp-cli disconnect` or manage state.
  - `warp:set-mode`: switch between `warp` (full tunnel), `proxy` (SOCKS5 local proxy on `127.0.0.1:40000`), and `doh`.
- [ ] **Step 2: Create `useCloudflareWarp` hook**
  Manage connection state, mode, statistics (colo, latency, IP, packet loss), and error handling.
- [ ] **Step 3: Create `CloudflarePage.tsx`**
  Build complete UI:
  - Big Power button & status hero (Connected / Disconnected / Connecting).
  - Mode selector: «Полный туннель WARP», «SOCKS5 Прокси (127.0.0.1:40000)», «Шифрованный DNS (DoH)».
  - Diagnostics card: Cloudflare Data Center (Colo), Public IP, ping latency to 1.1.1.1, connection uptime.
  - Instructions / Fallback guide if WARP CLI needs setup or registration (`warp-cli registration new`).
- [ ] **Step 4: Register page in navigation**
  Add `{ id: "cloudflare", title: "Cloudflare WARP", icon: IconGlobe }` to `NAV_PAGES` and render in `App.tsx`.
- [ ] **Step 5: Verification**
  Run Vite build and verify frontend compilation.

---

### Task 5: End-to-End Verification & Build Release Installer

**Files:**
- Output: `next/app-shell/release/PrimeBypass-Setup-0.1.0.exe`

- [ ] **Step 1: Build Rust backend in release mode**
  Run `cargo build --release --bin primecore-server` to generate `target/release/primecore-server.exe`.
- [ ] **Step 2: Build Electron frontend**
  Run `npm run build` in `next/app-shell`.
- [ ] **Step 3: Package installer**
  Run `npm run dist` in `next/app-shell` to produce the installer executable.
- [ ] **Step 4: Confirm installer output**
  Verify `release/PrimeBypass-Setup-0.1.0.exe` exists and has valid size.
