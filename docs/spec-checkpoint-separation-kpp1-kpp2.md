# Specification: Strict Two-Checkpoint Separation (КПП 1 → КПП 2), Transport Fixes, Process Resolution, and Firewall UI

**Status:** ready-for-agent  
**Labels:** `ready-for-agent`, `architecture`, `firewall`, `routing`, `ui`

---

## Problem Statement

1. **Broken `Direct` / `WhiteList` routing in `ProxyOnly` and `TunOnly` under `Normal` FireWall:**  
   When FireWall is enabled (`Normal` / Default Deny) and transport is `ProxyOnly` or `TunOnly`, even if an application has FireWall `Allow *`, only traffic matching explicit `Proxy` rules succeeds. Normal `Direct` and `WhiteList` traffic fails (`ERR_TUNNEL_CONNECTION_FAILED` in browsers), while switching to `Mixed` makes the same configuration work.
2. **Coupled FireWall and Proxy rules:**  
   FireWall and Proxy rules currently live in one shared priority ladder. Proxy rules, `BlackList`/`WhiteList` mode, and application list entries can leak into WFP plan compilation or override FireWall boundaries, and 1-click actions in the FireWall Monitor create a single hybrid rule (`Origin = Firewall` with `Action = Proxy`) instead of separate FireWall and Proxy rules.
3. **Processes misidentified as `Unknown`:**  
   Many legitimate processes are resolved as `Unknown`, causing `UnknownPidFailClosed` or WFP mismatches to block them even when an explicit `Allow` rule exists for the application.
4. **Missing manual transfer and broken button layout in UI:**  
   Users lack a safe, manual, one-way way to copy existing Proxy rules into FireWall, and toolbar/action buttons on the FireWall and Rules screens clip or shift out of view at standard window sizes.

---

## Solution

1. **Strict Two-Checkpoint Architecture (КПП 1 → КПП 2):**  
   Separate packet/connection evaluation into two sequential, independent checkpoints:
   - **КПП 1 (FireWall):** Binary access gate (`Allow` / `LanOnly` vs `Block`). Evaluates **only** FireWall rules, FireWall `Block` overlays, essential/system exceptions, and `ProtectionMode` (`Normal`, `AllowOutgoing`, `BlockAll`, `Disabled`). It never reads Proxy rules, proxy profiles, `ListMode` (`BlackList`/`WhiteList`), or the Proxy app list.
   - **КПП 2 (Proxy):** Routing gate (`Direct`, `Proxy(profileId)`, `Block`). Runs **only** after КПП 1 permits the traffic (or when FireWall is `Disabled`). Evaluates Proxy rules, Proxy `Block` overlays, `BlackList`/`WhiteList` mode defaults, and Proxy app entries.
2. **Fix `ProxyOnly` and `TunOnly` `Direct`/`WhiteList` failures:**  
   Ensure КПП 1 → КПП 2 evaluation and core/WFP compilation behave consistently across `ProxyOnly`, `TunOnly`, and `Mixed`, including narrow loopback access for domain-scoped FireWall rules in `ProxyOnly` + `Normal` without leaking direct internet access.
3. **Fix `Unknown` process identification:**  
   Investigate and fix root causes of `Unknown` process resolution across socket-to-PID lookup, process identity monitoring, and WFP event parsing (drawing on proven patterns from TinyWall, v2rayN, and Happ), while preserving `UnknownPidFailClosed` in `Normal` mode for genuinely unidentifiable processes.
4. **UI & UX Improvements:**  
   - Add a manual, one-way **Proxy → FireWall** import button on the FireWall rules screen with duplicate detection and a confirmation summary.
   - Replace instant hybrid 1-click creation in the FireWall Monitor with an **editable preset modal** that creates independent rules in КПП 1 and КПП 2 upon confirmation.
   - Fix button/toolbar wrapping and layout on the FireWall and Rules screens so all controls remain visible and aligned.

---

## User Stories

1. As a user with FireWall in `Normal` mode and `ProxyOnly` transport, I want `Direct` and `WhiteList` traffic for FireWall-allowed apps to succeed without `ERR_TUNNEL_CONNECTION_FAILED`, so that I do not have to switch to `Mixed` mode as a workaround.
2. As a user with FireWall in `Normal` mode and `TunOnly` transport, I want `Direct` and `WhiteList` traffic for FireWall-allowed apps to succeed alongside `Proxy` rules, so that `TunOnly` behaves consistently with `Mixed`.
3. As a security-conscious user, I want КПП 1 (FireWall) to block any app that has no FireWall `Allow` rule in `Normal` mode—even if Proxy rules exist for that app or domain—so that Proxy rules never bypass FireWall protection.
4. As a user, I want `BlackList` and `WhiteList` modes to control only КПП 2 (Proxy routing) and have zero effect on КПП 1 (FireWall), so that switching between `BlackList` and `WhiteList` never unexpectedly opens or closes FireWall access.
5. As a user, I want `chrome.exe` with FireWall `Allow *`, Proxy rule `google.com → Proxy`, and `WhiteList` mode to route `google.com` via `Proxy`, `youtube.com` via `Direct`, and block `edge.exe` (no FireWall rule) at КПП 1, so that both checkpoints behave predictably.
6. As a user with a domain-specific FireWall rule (`chrome.exe` `Allow google.com`) in `ProxyOnly` + `Normal`, I want `google.com` to work via the local proxy while `youtube.com` is blocked at КПП 1 and direct internet bypasses remain blocked by WFP, so that there is no traffic leak.
7. As a user who disables FireWall (`Disabled` mode), I want КПП 1 to be completely transparent (all WFP filters removed) while КПП 2 continues enforcing `Proxy`, `Direct`, and Proxy `Block` rules when Proxy is enabled, so that Proxy routing still works independently.
8. As a user upgrading from an earlier version, I want existing `monitor-*` rules that previously had `Action = Proxy` to be treated strictly as `Allow` in КПП 1 without auto-creating Proxy rules, so that my FireWall rules remain predictable under the new separation.
9. As a user running apps on Windows, I want legitimate processes (including short-lived connections, dual-stack sockets, and protected/system-adjacent apps) to be identified by their real process name/path instead of `Unknown`, so that my FireWall `Allow` rules actually apply to them.
10. As a security-conscious user, I want genuinely unidentifiable processes (`Unknown` after all lookups) to remain blocked (`UnknownPidFailClosed`) in `Normal` mode with clear diagnostic logs, so that `Default Deny` is never silently weakened.
11. As a user configuring FireWall after setting up Proxy rules, I want a manual one-way **Proxy → FireWall** import button on the FireWall rules screen, so that I can quickly grant FireWall `Allow` for apps/domains already configured in Proxy.
12. As a user clicking **Proxy → FireWall**, I want it to copy only allowing rules (`Proxy`/`Direct` → `Allow` in FireWall, including global domain rules), skip existing duplicates, and show a confirmation dialog with counts of rules to add and skip, so that I stay in full control and never get `Block` rules or reverse syncing.
13. As a user reviewing blocked events in the FireWall Monitor, I want clicking a 1-click action to open a modal pre-filled with a preset (process/global, target domain/IP/`*`, КПП 1 checkbox+action, КПП 2 checkbox+action/profile), so that I can review or tweak both rules before confirming.
14. As a user confirming an Allow preset in the FireWall Monitor modal, I want the app to create two independent rules—one `Allow` in КПП 1 and one `Proxy`/`Direct` in КПП 2—so that traffic immediately works and each rule can later be edited or deleted independently.
15. As a user confirming a `Block` preset in the FireWall Monitor modal, I want it to create the block rule only in КПП 1 by default (with КПП 2 unchecked), so that FireWall blocks stay cleanly inside КПП 1.
16. As a user on standard desktop resolutions, I want all toolbar and action buttons on the FireWall and Rules screens to wrap cleanly and remain fully visible without clipping or shifting, so that every control is usable.

---

## Implementation Decisions

1. **Sequential Two-Checkpoint Evaluation (`КПП 1 → КПП 2`):**
   - Split policy evaluation into two explicit stages:
     - **Checkpoint 1 (FireWall Evaluator):** Consumes only FireWall rules (`Origin == Firewall` / `fw-*` / `monitor-*`), FireWall `Block` overlays, essential rules, system exceptions, and `ProtectionMode`. Returns `Allow` (with `LanOnly` flag if applicable) or `Block`.
     - **Checkpoint 2 (Proxy Evaluator):** Runs only if Checkpoint 1 returned `Allow`. Consumes only Proxy rules (`Origin == Proxy` / `ui-*`), Proxy `Block` overlays, Proxy app entries (`Apps`), `GlobalDefaultRoute`, and `ListMode` (`BlackList` → `Proxy`, `WhiteList` → `Direct`). Returns `Direct`, `Proxy(profileId)`, or `Block`.
   - `PolicySimulator` ("Why this decision?") must report both checkpoints clearly (which checkpoint blocked or allowed, and which rule in each checkpoint matched).

2. **WFP Plan & Core Config Compilation Separation:**
   - **WFP Plan Builder (КПП 1 only):** Stops reading `ListMode`, Proxy rules, proxy profiles (except active core upstream endpoints), and `Apps` (`AppPolicyEntry`).
   - In `ProxyOnly` + `Normal`, any app with at least one active FireWall `Allow` rule receives narrow WFP loopback access to `LocalProxyPort` and `LocalDnsPort` (without granting wildcard internet `Allow *` unless the FireWall rule itself is `*`), while the local proxy server enforces domain-level КПП 1 checks before КПП 2.
   - **Core Config Generators (`sing-box` / `Xray`) & Local Proxy Server:** Must reflect КПП 1 → КПП 2 ordering so `TunOnly`, `ProxyOnly`, and `Mixed` all permit `Direct` and `WhiteList` traffic once КПП 1 allows the app/domain, while keeping `Default Deny` (`Block`) when КПП 1 denies it.
   - When `ProtectionMode == Disabled`, all WFP filters are removed (КПП 1 passes everything) and КПП 2 continues routing (`Proxy` / `Direct` / `Block`) when Proxy is enabled.

3. **Backward Compatibility / Migration:**
   - Legacy `monitor-*` rules with `Action = Proxy` and `Origin = Firewall` are interpreted strictly as `Allow` in КПП 1 during evaluation and WFP compilation, without automatically generating КПП 2 Proxy rules.

4. **Process Identification (`Unknown` Fix):**
   - Audit and fix PID/process resolution across IPv4/IPv6/dual-stack socket tables, short-lived connection races, elevated/protected process name/path retrieval, and WFP event `AppId` parsing (applying proven Windows techniques used by TinyWall, v2rayN, and Happ).
   - Keep `UnknownPidFailClosed` active in `Normal` mode when a process genuinely cannot be identified, and emit structured diagnostic logs explaining why lookup failed.

5. **Manual One-Way `Proxy → FireWall` Import:**
   - Placed on the FireWall rules screen.
   - Strictly manual and strictly one-way (`Proxy → FireWall`, never automatic, never `FireWall → Proxy`).
   - Copies only enabling Proxy rules (`Proxy` and `Direct`, including global domain rules) as FireWall `Allow` rules; skips `Block` rules and skips existing `(App, Destination)` duplicates in FireWall.
   - Shows a confirmation dialog displaying how many rules will be added and how many duplicates skipped before applying.

6. **FireWall Monitor Preset Modal:**
   - Clicking an action on a blocked event opens a modal pre-populated with a preset:
     - Editable App/Process (specific app or `*` global) and Destination (`domain`, `*.domain`, IP, or `*`).
     - КПП 1 section: checkbox ("Create in FireWall") + action (`Allow` / `LanOnly` / `Block`) + direction.
     - КПП 2 section: checkbox ("Create in Proxy") + action (`Proxy` with profile selector defaulting to `DefaultProxyProfileId`, `Direct`, or `Block`).
   - Confirming creates independent rules in the checked checkpoints (no hidden coupling when editing or deleting later).

7. **UI Button & Toolbar Layout Fixes:**
   - Refactor toolbar and action button containers on the FireWall and Rules views to use proper wrapping, sizing, and spacing so controls do not clip or shift out of view, preserving the existing visual theme.

---

## Testing Decisions

Good tests verify **external observable behavior** (routing outcomes, WFP plan contents, generated core configs, connection allow/block results, and ViewModel state/rule lists) rather than internal helper structure.

**Proposed Test Seams (minimal, high-level):**
1. **Policy & Core Compilation Seam** (policy evaluation + WFP plan builder + `sing-box`/`Xray` config generation):  
   - Verify КПП 1 → КПП 2 independence across all `ProtectionMode` (`Normal`, `AllowOutgoing`, `BlockAll`, `Disabled`), `TransportMode` (`ProxyOnly`, `TunOnly`, `Mixed`), and `ListMode` (`BlackList`, `WhiteList`) combinations.
   - Regression tests for the `ProxyOnly`/`TunOnly` + `Normal` `Direct`/`WhiteList` failure, `chrome.exe` + `Allow *` + `WhiteList` + `google.com → Proxy` vs `edge.exe` blocked, and legacy `monitor-*` `Action = Proxy` handling.
2. **Local Proxy & Process Identity Seam** (local proxy service with simulated PID/process identity and local loopback connections):  
   - Verify `ProxyOnly` + `Normal` with domain-specific FireWall rules (permitted domain succeeds via local proxy, non-permitted domain is blocked at КПП 1, no direct bypass).
   - Verify improved process resolution avoids `Unknown` for valid processes while genuinely unknown PIDs still trigger `UnknownPidFailClosed` in `Normal` mode.
3. **UI ViewModel Seam** (FireWall Monitor & Rules ViewModels + UI policy synchronizer):  
   - Verify manual one-way `Proxy → FireWall` import (copies only enabling rules, includes global domains, skips duplicates, never touches Proxy rules).
   - Verify FireWall Monitor preset modal creates independent КПП 1 and КПП 2 rules (and only КПП 1 for `Block`).

**Prior Art:** Existing policy evaluation, WFP plan compilation, dual-core routing, local proxy fail-closed, and ViewModel unit/integration tests in the repository's test suite.

---

## Out of Scope

- Automatic or real-time rule synchronization between Proxy and FireWall, or reverse import (`FireWall → Proxy`).
- Weakening or disabling `UnknownPidFailClosed` in `Normal` mode for genuinely unresolvable processes.
- Redesigning the overall application color scheme or unrelated UI screens.

---

## Further Notes

- Live verification on Windows should cover `ProxyOnly`, `TunOnly`, and `Mixed` in `Normal` mode with `WhiteList` and `BlackList` configurations, plus real browser traffic (`Direct` and `Proxy`) to confirm `ERR_TUNNEL_CONNECTION_FAILED` is resolved.
- Reference implementation patterns for Windows process/PID resolution without `Unknown` regressions: TinyWall, v2rayN, and Happ.
