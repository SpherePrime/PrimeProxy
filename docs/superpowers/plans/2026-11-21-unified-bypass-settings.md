# Unified Bypass & Settings Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Unify Bypass and Unblock into a single smart screen, add latency metrics to DNS chooser, implement settings modal (with elevated non-UAC autostart, run minimized, auto-bypass, auto-telegram, update check), and ensure installer launches and schedules elevated run without UAC prompts.

**Architecture:** 
1. Electron IPC layer (`main.cjs`, `preload.cjs`, `installer.cjs`) manages settings persistence, task scheduler (`schtasks`) for elevated autostart without UAC, elevated launching, and minimized start options.
2. React state and API bridge (`electronBridge.ts`, `api.ts`) provides clean interface for settings and autostart.
3. TopBar gets a gear Settings button opening a rich `SettingsModal` dialog.
4. Navigation and pages (`pages.ts`, `App.tsx`, `BypassPage.tsx`, `ProfilesPanel.tsx`, `useBypass.ts`) merge Bypass and Unblock into a unified "Обход и Разблокировка" experience with selective smart routing and per-service preset & hosts coordination.
5. DNS page (`DnsChooser.tsx`) measures and renders server latency chips for each DNS provider.

**Tech Stack:** React, TypeScript, Electron, Node.js child_process (schtasks / PowerShell), CSS tokens.

**Spec:** `docs/superpowers/specs/2026-11-21-unified-bypass-settings-design.md`

## Global Constraints
- Keep dark theme palette consistent with `tokens.css`.
- Ensure Windows-safe path quoting and non-blocking background executions.
- Do not break existing Linux or standalone browser builds.
- TypeScript strict types, no linter or build errors.

---

### Task 1: Installer and Electron Elevation & Non-UAC Autostart via Task Scheduler
**Files:**
- Modify: `next/app-shell/electron/installer.cjs`
- Modify: `next/app-shell/electron/main.cjs`
- Modify: `next/app-shell/electron/preload.cjs`
- Modify: `next/app-shell/src/electronBridge.ts`

**Interfaces:**
- Produces `window.primeBypass.settings: { get(): Promise<AppSettings>, save(s: AppSettings): Promise<boolean> }`
- Produces `window.primeBypass.autostart: { get(): Promise<boolean>, set(enable: boolean, minimized: boolean): Promise<boolean> }`
- Produces `launchInstalled` in `installer.cjs` with `Verb RunAs` and shortcut admin bit flags.

- [ ] **Step 1: Implement shortcut RunAsAdmin flag and elevated launcher in `installer.cjs`**
- [ ] **Step 2: Implement `schtasks` based elevated non-UAC autostart and settings file in `main.cjs`**
- [ ] **Step 3: Expose IPC methods in `preload.cjs` and types in `electronBridge.ts`**
- [ ] **Step 4: Verify build and types**

---

### Task 2: Settings Modal & TopBar Gear Icon
**Files:**
- Create: `next/app-shell/src/components/settings/SettingsModal.tsx`
- Create: `next/app-shell/src/styles/components/settings.css`
- Modify: `next/app-shell/src/components/shell/TopBar.tsx`
- Modify: `next/app-shell/src/components/Icons.tsx`
- Modify: `next/app-shell/src/App.tsx`

**Interfaces:**
- `SettingsModal({ isOpen: boolean, onClose: () => void })`
- Exposes options: Autostart with Windows (Admin, no UAC), Start Minimized, Auto-start Bypass on launch, Auto-start Telegram proxy on launch, Check updates button.
- Reads and updates stored settings; `App.tsx` performs auto-bypass and auto-telegram on launch if enabled.

- [ ] **Step 1: Add `IconSettings` in `Icons.tsx`**
- [ ] **Step 2: Create `SettingsModal.tsx` with toggle switches and update check**
- [ ] **Step 3: Connect gear button in `TopBar.tsx`**
- [ ] **Step 4: Wire autostart trigger on startup in `App.tsx`**
- [ ] **Step 5: Verify build**

---

### Task 3: DNS Chooser Latency (Ping) Display
**Files:**
- Modify: `next/app-shell/src/components/dns/DnsChooser.tsx`
- Modify: `next/app-shell/src/styles/pages/dns.css`

**Interfaces:**
- Displays latency in ms (e.g. `<span className="chip chip--ok">18 мс</span>`) for each DNS provider option.
- Probes latency using existing `queryDns` API with a lightweight test domain, caching measurements and updating state.

- [ ] **Step 1: Add latency state and parallel probe logic in `DnsChooser.tsx`**
- [ ] **Step 2: Render latency chips with color-coded response times**
- [ ] **Step 3: Verify build and test DNS ping rendering**

---

### Task 4: Unified «Обход и Разблокировка» Page & Smart Routing
**Files:**
- Modify: `next/app-shell/src/components/shell/pages.ts`
- Modify: `next/app-shell/src/App.tsx`
- Modify: `next/app-shell/src/components/bypass/BypassPage.tsx`
- Modify: `next/app-shell/src/components/bypass/ProfilesPanel.tsx`
- Modify: `next/app-shell/src/components/bypass/ProfileTile.tsx`
- Modify: `next/app-shell/src/components/bypass/useBypass.ts`
- Modify: `next/app-shell/src/styles/pages/bypass.css`

**Interfaces:**
- Nav tab becomes "Обход и Разблокировка" (combining DPI bypass and hosts unblock).
- Profile tiles provide coordinated toggling of DPI preset and Hosts file routing.
- Shows per-app recommended preset, latency, and status: selective bypass only targets blocked / problematic services while direct traffic passes untransformed.

- [ ] **Step 1: Update `pages.ts` and `App.tsx` to unify navigation**
- [ ] **Step 2: Integrate hosts management into `useBypass.ts`**
- [ ] **Step 3: Enhance `ProfileTile.tsx` and `ProfilesPanel.tsx` with unified indicators and controls**
- [ ] **Step 4: Verify build and visual appearance**

---

### Task 5: End-to-End Verification and Acceptance
- [ ] **Step 1: Run TypeScript compiler and Vite build**
- [ ] **Step 2: Test in Electron / browser environment**
- [ ] **Step 3: Confirm all user requirements are fulfilled**
