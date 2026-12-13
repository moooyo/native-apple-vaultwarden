# iOS 26 Liquid Glass Audit & Optimization Handoff

- **Date:** 2026-12-13
- **Baseline commit:** `90e6f3a` (`main`, clean working tree)
- **Previous session:** `8ebf22aa-e075-46ec-9745-dc95db395afb` ("全面重新审视技术方案")
- **Why handed off:** The previous session accumulated ~20 MB of history and then loaded 8 full-resolution simulator PNG screenshots (`1398x2034` / `1512x2316`) in a single turn, exceeding the inference gateway payload limit (`API Error: 502`). No UI code edits were started before the error.

---

## 1. Completed & Verified Baseline on `main`

Everything prior to the iOS Liquid Glass optimization pass is already merged, verified, and pushed to `main`:

- **Architecture v3 (Phases 0–4)** (`d4a3c2b`, `1fa5d84`):
  - Consolidated 18 SwiftPM libraries into 6 security-boundary modules (`CArgon2`, `VaultPrimitives`, `VaultCoreAPI` + macros, `VaultAutoFillEngine`, `VaultCore`, `VaultUI`), aligned to iOS 26.0 / macOS 26.0.
  - Unified `VaultUI`, added `RepromptPasswordSheet`, multi-account switching, on-device privacy protections, upgraded Audit/Transfer/Generator engines, release scripts, and `VaultUITests`.
- **Dual-platform UI regression & live Vaultwarden integration** (`9df6f1b`):
  - `./Scripts/test-ui-regression.sh` passed (`OpenVault-MacReview --check-all`, iPhone XCUITest 7/7, iPad XCUITest 5/5, 23 review PNGs validated).
  - `./Scripts/test-integration.sh --ssh-host test-env` passed (5/5 end-to-end tests against disposable `vaultwarden/server:latest`).
- **Zero-warning cleanup** (`90e6f3a`):
  - Replaced deprecated `String(cString:)` in `Sources/VaultPrimitives/Crypto/BlindIndex.swift`.
  - Confirmed 0 repo compiler warnings across SwiftPM `swift test`, macOS signed targets, and iOS Simulator targets.
- **iOS 26 Liquid Glass audit artifacts ready for this continuation:**
  - Full code-level audit completed across `VaultUI`, `App/iOS`, and `App/AutoFill` against iOS 26 Liquid Glass HIG, `GlassResolution`, and `Design/openvault-ui-handoff/{HANDOFF.md,REVIEW.md}` (14 findings detailed in Section 2).
  - All 23 baseline iPhone & iPad screenshots exported to `/tmp/openvault-ios-audit/ios/` via:
    ```sh
    ./Scripts/test-ui-regression.sh --ios-only --output-dir /tmp/openvault-ios-audit
    ```

### Guardrail for Visual Screenshot Inspection

Do **not** load many full-resolution PNGs directly into the main conversation context. When inspecting screenshots from `/tmp/openvault-ios-audit/ios/` (or after applying fixes):

1. Inspect screenshots inside a dedicated short-lived subagent (so image payloads stay out of the main session context) and keep only its concise text findings, **or**
2. Downscale previews into a temporary folder (e.g., `sips -Z 960`) and read at most 2–3 images per turn.

Remember to remove `/tmp/openvault-ios-audit` (and any downscaled copies) once verification is complete.

---

## 2. iOS 26 Liquid Glass Audit Findings (14 Items)

Two core Liquid Glass boundaries are already respected across the codebase: content cards (`ConcentricRectangleCard`) and `List` rows remain opaque (`VaultTokens.Colors.cardBackground`), and no screen forces `.toolbarBackground(.visible, ...)` or opaque fills over native navigation bars.

The 14 concrete defects to resolve are prioritized below.

### P0 — Critical Liquid Glass, Accessibility & Layout Collisions

#### 1. Floating `VaultToastBanner` collides with iOS 26 floating Tab Bar / Search bar and stacks glass-on-glass
- **Locations:**
  - `App/iOS/App/IOSUnlockedWorkspace.swift:447-458` — `.overlay(alignment: .bottom)` on the outer `TabView` does not receive bottom tab-bar safe-area insets on iOS 26, rendering directly over the floating Liquid Glass Tab Bar and Search pill.
  - `App/iOS/App/IOSSearchTab.swift:51-91` — `.overlay(alignment: .bottom)` inside `Tab(role: .search)` with 12pt bottom padding collides with the iOS 26 bottom `.searchable` bar and keyboard transitions.
  - `App/iOS/App/IOSVaultTab.swift:219-257`, `App/iOS/App/IOSFolderAndHiddenViews.swift:300-311`, `Sources/VaultUI/SharedUI/ItemDetailScreen.swift:141-151` — Independent `.overlay(alignment: .bottom)` toast hosts exist simultaneously at workspace, tab, and pushed-detail levels, allowing two `GlassScrim` capsules to stack on top of each other (glass-on-glass).
- **Target fix:** Consolidate bottom operation/undo toasts into a single coordinated toast presenter mounted inside the active tab content's safe area (e.g., `.safeAreaInset(edge: .bottom)` on the active tab container with single-active-toast state) so only one `VaultToastBanner` can appear at once and it always clears the floating Tab Bar and bottom search bar.

#### 2. Legacy `.regularMaterial` bottom bar in AutoFill bypasses Liquid Glass & `GlassResolution`
- **Location:** `App/AutoFill/CredentialProviderViewController.swift:1165-1185` (`AutoFillPickerContainerView`).
- **Issue:** Renders the "Unlock Again" retry bar with a hard `Divider()` and legacy `.background(.regularMaterial)` inside `.safeAreaInset(edge: .bottom, spacing: 0)`, bypassing `GlassResolution` (`reduceTransparency` / `increasedContrast`), and uses raw `.buttonStyle(.borderedProminent)` instead of `ProminentActionButton` or `.buttonStyle(.glassProminent)` (losing dark high-contrast `onAccentForeground` legibility).
- **Target fix:** Remove `Divider()` and `.background(.regularMaterial)`. Render a floating capsule control inside `.safeAreaInset(edge: .bottom)` using `GlassScrim(in: Capsule(), interactive: true)` or `.buttonStyle(.glassProminent)` with `GlassResolution`-driven fallback to `ProminentActionButton`.

#### 3. Hand-rolled `.glassEffect` bypasses `GlassResolution`, and `GlassScrim` lacks `.interactive()` support
- **Locations:**
  - `Sources/VaultUI/DesignSystem/Components.swift:84-126` — `GlassScrim` hardcodes `.glassEffect(.regular, in: shape)` with no `interactive` or `tint` support.
  - `Sources/VaultUI/DesignSystem/MotionComponents.swift:339-371` — `VaultToastBanner` wraps interactive `Undo` and dismiss buttons in non-interactive `GlassScrim(in: Capsule())`.
  - `Sources/VaultUI/SharedUI/UnlockScreen.swift:255-270, 992-1002` — Private `ConditionalInteractiveGlassCircleModifier` calls `.glassEffect(.regular.interactive(), in: Circle())` directly instead of `GlassScrim` (diverging on fallback border width `0.5pt` vs `1pt` and dropping shadow).
  - `App/AutoFill/AutoFillPickerView.swift:317-332, 474-484` — Private `AutoFillConditionalGlassCapsuleModifier` calls `.glassEffect(.regular.interactive(), in: Capsule())` directly instead of `GlassScrim`.
- **Target fix:** Add `interactive: Bool = false` (and optional `tint: Color? = nil` if needed) to `GlassScrim`, applying `.glassEffect(interactive ? .regular.interactive() : .regular, in: shape)` when `GlassResolution.resolve` returns `.glass`. Delete both private conditional modifiers and migrate `UnlockScreen`, `AutoFillPickerView`, and `VaultToastBanner` onto `GlassScrim`.

#### 4. Zero usage of `GlassEffectContainer` across the codebase
- **Locations:**
  - `App/AutoFill/AutoFillPickerView.swift:266-334` (`inlineSearchBar`) — Places a flat `VaultTokens.Colors.subtleFill` search field beside a Liquid Glass Cancel capsule in a bare `HStack`, breaking shared backdrop sampling and morphing.
  - `App/iOS/App/IOSDetailAndEditHosts.swift:161-247` (`IOSTypeFilterStrip`), `Sources/VaultUI/SharedUI/SendWorkspaceScreen.swift:397-438` (`sendFilterCapsules`), `App/AutoFill/AutoFillTextInsertView.swift:99-127` (`categoryBar`) — Adjacent filter pills have no `GlassEffectContainer(spacing:)`.
- **Target fix:** Wrap `inlineSearchBar` in `GlassEffectContainer(spacing: VaultTokens.Spacing.sm)` and render both the search capsule and Cancel pill via `GlassScrim(..., interactive: true)` (with `.glassEffectID` for smooth morphing). Where filter strips are styled as floating Liquid Glass controls, wrap the pill `HStack` in `GlassEffectContainer(spacing: VaultTokens.Spacing.sm)`.

---

### P1 — High-Impact Scroll Edge, Touch Target, Toolbar & Contrast Defects

#### 5. Static headers in `VStack(spacing: 0)` above `List` break iOS 26 navigation bar scroll-edge melting
- **Locations:**
  - `Sources/VaultUI/SharedUI/SendWorkspaceScreen.swift:323-393` (`sendFilterCapsules` in `VStack(spacing: 0)` above `List` on iOS).
  - `App/AutoFill/AutoFillTextInsertView.swift:23-28` (`categoryBar` in `VStack(spacing: 0)` above `List`).
  - `App/AutoFill/AutoFillPickerView.swift:76-136` (requesting-domain header, `inlineSearchBar`, and `statusMessage` in `VStack(spacing: 0)` above `List`).
- **Target fix:** Move filter strips/status headers into top `List` sections with `.listRowBackground(Color.clear)` (matching `IOSVaultTab.swift:499-510`) or host floating filter/search chrome in `.safeAreaInset(edge: .top)` with `GlassEffectContainer` + `.scrollEdgeEffectStyle(.soft, for: .top)`.

#### 6. 12 interactive controls fall below the 44x44pt minimum touch target
- **Locations:**
  - `Sources/VaultUI/DesignSystem/MotionComponents.swift:346-368` — `VaultToastBanner` `Undo` and `xmark` dismiss buttons (`xmark` is `.caption`).
  - `App/iOS/App/IOSDetailAndEditHosts.swift:287` — `IOSTypeFilterStrip` chips (`minHeight: minTouchTarget - 8` = 36pt).
  - `Sources/VaultUI/SharedUI/SendWorkspaceScreen.swift:425` — `sendFilterCapsules` chips (`minHeight: 36`).
  - `App/AutoFill/AutoFillTextInsertView.swift:116-125` — `categoryChip` (`.padding(.vertical, 6)`).
  - `App/AutoFill/AutoFillPickerView.swift:294-303` — Inline search clear button (`xmark.circle.fill`).
  - `App/AutoFill/AutoFillSavePasswordView.swift:90-97` — Password reveal eye button.
  - `App/iOS/App/IOSVaultTab.swift:652-658` — `Folders` section header `+` button.
  - `Sources/VaultUI/SharedUI/ItemDetailScreen+TypeSections.swift:544-556` — Notes card eye reveal button.
  - `Sources/VaultUI/SharedUI/ItemEditSheet.swift:476-483, 836-843` — Remove website & remove custom field `minus.circle.fill` buttons.
  - `Sources/VaultUI/SharedUI/LoginScreen.swift:258-261, 779-780` — `serverCapsuleMenu` (~30pt) and `"Get Master Password Hint"` (`minHeight: 36`).
  - `Sources/VaultUI/SharedUI/AuditScreen.swift:346-362` — Reused-password item buttons (`.padding(.vertical, 2)`).
  - `Sources/VaultUI/SharedUI/SendDetailView.swift:43-47, 99-103` & `Sources/VaultUI/SharedUI/ItemDetailScreen.swift:430-448` — `.controlSize(.small)` action buttons.
- **Target fix:** Enforce `.frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)` with `.contentShape(...)` on all icon buttons/interactive rows, and raise filter chips/small buttons to at least 44pt hit height.

#### 7. Toolbar confirmation & close buttons fight native iOS 26 Liquid Glass toolbar chrome
- **Locations:**
  - `Sources/VaultUI/SharedUI/ItemEditSheet.swift:106-134`, `Sources/VaultUI/SharedUI/RepromptPasswordSheet.swift:100-122`, `Sources/VaultUI/SharedUI/SendEditorSheet.swift:293-323` — Manually apply `.buttonStyle(.borderedProminent)` and foreground overrides inside `ToolbarItem(placement: .confirmationAction)`. `SendEditorSheet.swift:306` also puts verbose `"Create & Copy Link"` in the inline toolbar.
  - `App/AutoFill/AutoFillPickerView.swift:248-256` & `App/AutoFill/AutoFillTextInsertView.swift:83-91` — Hand-rolled `Image(systemName: "xmark")` in `.topBarTrailing` instead of `Button(role: .close)`.
  - `Sources/VaultUI/SharedUI/SendDetailView.swift:354-360` — Places `"Done"` in `.cancellationAction` (leading), inconsistent with `SettingsScreen` (`IOSUnlockedWorkspace.swift:404`) and `GeneratorScreen.swift:681` (`.confirmationAction`).
- **Target fix:** Use native `Button(role: .confirm)` / unstyled `.confirmationAction` (or `.buttonStyle(.glassProminent)`), shorten `SendEditorSheet`'s toolbar label to `"Create"` (keeping `"Create & Copy Link"` as a form action if desired), adopt `Button(role: .close)` for modal close controls, and align `SendDetailSheet`'s dismiss placement.

#### 8. Dead Light/Dark icon gradient, contrast defects, missing focus ring & missing `.privacySensitive()`
- **Locations:**
  - `Sources/VaultUI/DesignSystem/MotionComponents.swift:22-24` — `OpenVaultAppIconTile` has identical Light and Dark `gradientColors` (`[cardBackground, groupedBackground]`), blending the tile bottom into `groupedBackground` in both appearances.
  - `App/AutoFill/AutoFillTextInsertView.swift:120` — Hardcodes `isSelected ? Color.white : .primary` over `Color.accentColor` instead of `VaultTokens.Colors.onAccentForeground(colorScheme:contrast:)`, and omits `.accessibilityAddTraits(isSelected ? .isSelected : [])`.
  - `App/iOS/App/IOSDetailAndEditHosts.swift:288-292` & `Sources/VaultUI/SharedUI/SendWorkspaceScreen.swift:426-430` — Unselected filter chips lack `highContrastBorder` under `contrast == .increased`.
  - `Sources/VaultUI/SharedUI/UnlockScreen.swift:439-442` — iOS master password input box lacks a focus ring when `isPasswordFieldFocused` is true and lacks `highContrastBorder` under Increase Contrast (`Design/openvault-ui-handoff/HANDOFF.md:43`).
  - `App/AutoFill/AutoFillSavePasswordView.swift:81-83` & `App/AutoFill/AutoFillGeneratePasswordView.swift:49-53` — Revealed/generated plaintext passwords use plain `Text(...)` without `ColoredSecretText` or `.privacySensitive()`.

---

### P2 — Medium-Priority Sheets, iPad Split Views, Glass Buttons, Haptics & VoiceOver

#### 9. Sheet detents, drag indicators & accidental dismiss protection
- `Sources/VaultUI/SharedUI/RepromptPasswordSheet.swift:141` — Change `.presentationDetents([.medium])` to `.presentationDetents([.medium, .large])` + `.presentationDragIndicator(.visible)` so AX1–AX5 + keyboard + error banner never clip.
- `Sources/VaultUI/SharedUI/ItemEditSheet.swift:47-189` & `Sources/VaultUI/SharedUI/SendEditorSheet.swift:80-337` — Add `.interactiveDismissDisabled(...)` while saving/submitting (or when unsaved edits exist).
- `Sources/VaultUI/SharedUI/SendWorkspaceScreen.swift:204-239` & `Sources/VaultUI/SharedUI/GeneratorScreen.swift:100-106` — Add `.presentationDragIndicator(.visible)` (and `.presentationSizing(.page)` on `SendDetailSheet`).

#### 10. Manual `HStack + Divider()` iPad split views bypass native `NavigationSplitView` Liquid Glass chrome
- `Sources/VaultUI/SharedUI/SendWorkspaceScreen.swift:64-120` — Replace manual `HStack` + `Divider()` iPad split layout with native `NavigationSplitView`.
- `Sources/VaultUI/SharedUI/SettingsScreen.swift:168-251` — Replace manual `padSplitSettings` `HStack` + `Divider()` inside a single `NavigationStack` (which leaks child `.navigationTitle`/`.toolbar` into the parent sheet bar) with proper split navigation.
- `App/iOS/App/IOSVaultTab.swift:850-868` — Migrate iPad split-view list from manual `Button` + `.listRowBackground(Color.accentColor.opacity(0.14))` to native `List(selection:)` for native iPadOS selection visuals, keyboard navigation, and Increase Contrast support.

#### 11. Custom pill/lock controls not adopting Liquid Glass button styles
- `Sources/VaultUI/SharedUI/LoginScreen.swift:240-262` — Migrate `serverCapsuleMenu` from flat `subtleFill` capsule + `.buttonStyle(.plain)` to `.buttonStyle(.glass)` / `GlassScrim(in: Capsule(), interactive: true)`.
- `Sources/VaultUI/SharedUI/UnlockScreen.swift:355-388, 461-517` — Adopt `.buttonStyle(.glassProminent)` / `.buttonStyle(.glass)` (gated via `GlassResolution` fallback) on the lock canvas and eliminate duplication of `ProminentActionButton` at lines 462–493.

#### 12. Missing `.vaultHaptic(...)` feedback across iOS flows
- `Sources/VaultUI/SharedUI/RepromptPasswordSheet.swift:63` (`.error` on `failCount`).
- `Sources/VaultUI/SharedUI/LoginScreen.swift:947-955` (`.error` + `.vaultShake` on auth/2FA failure; `.success` on sign-in).
- `Sources/VaultUI/SharedUI/GeneratorScreen.swift:268-272` (haptic on `Regenerate`).
- `Sources/VaultUI/SharedUI/ItemDetailScreen.swift:280-290` (`.selection` on Pin star toggle).
- `ItemEditSheet.swift`, `SettingsFoldersScreen.swift`, `AuditScreen.swift`, `SyncStatusScreen.swift`, `TransferScreen.swift`, and `App/AutoFill/*.swift` — Add appropriate `.selection` / `.success` / `.warning` / `.error` haptics on key actions.

#### 13. Send list missing iOS swipe actions & Audit/Sync missing pull-to-refresh
- `Sources/VaultUI/SharedUI/SendWorkspaceScreen.swift:385-388` — Add `.swipeActions` on iOS Send rows (leading Copy Link, trailing Delete) for parity with `IOSVaultTab`, `IOSSearchTab`, `IOSHiddenItemsView`, and `SettingsFoldersScreen`.
- `Sources/VaultUI/SharedUI/AuditScreen.swift:25-91` & `Sources/VaultUI/SharedUI/SyncStatusScreen.swift:28-53` — Add `.refreshable` on iOS.

#### 14. Privacy shield brand mark & VoiceOver row grouping
- `App/iOS/App/IOSPrivacyShield.swift:59` — Switch raw `OpenVaultMark(size: 76)` to `OpenVaultAppIconTile(size: 76)` for seamless launch → privacy shield → unlock transitions.
- `Sources/VaultUI/SharedUI/VaultItemRow.swift:125-127` — Enable `.accessibilityElement(children: .combine)` on iOS as well as macOS so VoiceOver steps cleanly row-by-row.

---

## 3. Recommended Continuation Plan

1. **Visual baseline pass (subagent-isolated):** Launch one short-lived subagent to inspect the key baseline screenshots in `/tmp/openvault-ios-audit/ios/` (`iPhone-Vault.png`, `iPhone-Vault-Dark.png`, `iPhone-Send.png`, `iPhone-AutoFill.png`, `iPhone-Unlock.png`, `iPhone-NewItem.png`, `iPhone-Login.png`, `iPad-Vault.png`, `iPad-Send.png`, `iPad-Settings.png`, `iPad-Unlock.png`) and append any purely visual defects (clipping, alignment, contrast, bar crowding) not caught by code review.
2. **Implement in 3 clean batches (on a task branch, keeping macOS unaffected):**
   - **Batch A (DesignSystem + P0):** `GlassScrim` (`interactive` support), unified iOS toast presenter (no Tab Bar/Search overlap or glass-on-glass), `GlassEffectContainer` adoption, AutoFill bottom bar Liquid Glass migration, and `OpenVaultAppIconTile` gradient fix.
   - **Batch B (P1):** Scroll-edge `List` / `.safeAreaInset` fixes, 44pt minimum touch targets across all 12 sites, native iOS 26 toolbar confirmation/`Button(role: .close)` alignment, high-contrast borders, Unlock focus ring, and AutoFill `.privacySensitive()` / `ColoredSecretText`.
   - **Batch C (P2):** Sheet detents/dismiss guards, iPad `NavigationSplitView` + `List(selection:)`, Lock/Login Liquid Glass pills, `.vaultHaptic` coverage, Send swipe actions + Audit/Sync `.refreshable`, Privacy shield tile, and iOS VoiceOver row grouping.
3. **Full verification before merging to `main`:**
   ```sh
   DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer swift test
   ./Scripts/verify-security-boundaries.sh
   ./Scripts/build-ios.sh --profile local --destination simulator --skip-tests
   ./Scripts/test-ui-regression.sh --output-dir /tmp/openvault-ios-audit-after
   ```
   Verify 0 compiler warnings on both iOS and macOS, visually spot-check before/after screenshots via an isolated subagent, and clean up `/tmp/openvault-ios-audit*` before pushing `main`.
