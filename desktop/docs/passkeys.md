# Passkeys and security keys

How WebAuthn (`navigator.credentials.create/get` with `publicKey`) can work in our
Alloy-style CEF 156 pages, and what has to change. It was researched from source
on Linux, on 2026-11-22: Chromium `refs/tags/156.0.8078.80`, the tag that CEF
branch 8078 at `cf671c0` pins in `CHROMIUM_BUILD_COMPATIBILITY.txt`. Nothing here
has run on a Mac.

The three routes:

- (a) iCloud Keychain and Touch ID: Apple's platform passkeys.
- (b) A phone as the passkey: hybrid, with a QR code.
- (c) USB security keys, with PIN entry and touch prompts.

All three go through one Chrome object, so one bridge covers them. The drafts in
`patches/cef/drafts/` are **unbuilt and untested** (see [The drafts](#the-drafts)).

## 1. What happens today

### The delegates are Chrome's

`ChromeContentBrowserClientCef` (`libcef/browser/chrome/chrome_content_browser_client_cef.{h,cc}`)
subclasses `ChromeContentBrowserClient` and overrides neither WebAuthn method.
None of CEF's 118 patches in `patch/patches/` touches WebAuthn either. So an
Alloy page gets exactly what Chrome uses:

- `GetWebAuthenticationDelegate()` returns `ChromeWebAuthenticationDelegate`
  (`chrome/browser/webauthn/chrome_web_authentication_delegate.cc`).
- `GetWebAuthenticationRequestDelegate()` calls
  `AuthenticatorRequestScheduler::CreateRequestDelegate()`, which makes a
  `ChromeAuthenticatorRequestDelegate`. That holds an
  `AuthenticatorRequestDialogModel` and an `AuthenticatorRequestDialogController`.

So yes, the request reaches `ChromeAuthenticatorRequestDelegate`. It gets past
`AuthenticatorCommonImpl` (`content/browser/webauth/authenticator_common_impl.cc`).
Two checks there should pass, and only a Mac run can confirm it:

- The secure-context check uses `SecurityStateTabHelper`. CEF attaches it through
  `TabHelpers::AttachTabHelpers()` in `CefBrowserPlatformDelegateAlloy::AttachHelpers()`.
- `IsFocused()` is `GetVisibility() == VISIBLE`.

### Where it breaks: three places

**1. No NSWindow, so no iCloud Keychain.**
`ChromeAuthenticatorRequestDelegate::ConfigureNSWindow()` calls `FindBrowserWithTab`.
That returns null for our tabs, but only matters for PWAs. Then it asks
`views::Widget::GetTopLevelWidgetForNativeView(web_contents->GetNativeView())`.
Our page view sits in gpui's own NSWindow, which has no `views::Widget`, so
`set_nswindow()` is never called.

`FidoDiscoveryFactory::MaybeCreatePlatformDiscovery()` (`device/fido/fido_discovery_factory.cc`)
only creates the iCloud Keychain discovery when there is a window. It also needs
`fido::icloud_keychain::IsSupported()`: macOS 13.5 or later, and
`ProcessHasEntitlement()` in `device/fido/mac/icloud_keychain_sys.mm` finding
`com.apple.developer.web-browser.public-key-credential`. So even an entitled
build would not offer iCloud Keychain. This is the WebAuthn counterpart of the
password manager's `FindBrowserWithTab` null check.

**2. No Touch ID authenticator of Chrome's.**
`TouchIdAuthenticatorConfigForProfile()` wants the keychain access group
`MAC_TEAM_IDENTIFIER_STRING "." MAC_BUNDLE_IDENTIFIER_STRING ".webauthn"`. For a
Chromium-branded build, `chrome/app/theme/chromium/BRANDING` makes that
`.org.chromium.Chromium.webauthn`, with an empty team. So
`TouchIdContext::TouchIdAvailableImpl()` fails its entitlement check, and the
profile authenticator never appears. We do not want it anyway. Its passkeys stay
in one local keychain and do not sync.

**3. Chrome's dialog has nowhere to go.**
`ShowUI()` → `AuthenticatorRequestDialogController::StartFlow()` →
`SetCurrentStep()` → `AuthenticatorRequestDialogModel::SetStep()`. For every
"dialog" step, `SetStep()` calls `AuthenticatorRequestDialogViewController::Create()`
(`chrome/browser/ui/views/webauthn/authenticator_request_dialog_view_controller_views.cc`).

That `Create()` does find a `WebContentsModalDialogManager`, because
`AlloyWebContentsDialogHelper` and `TabHelpers` both create one. It then calls
`constrained_window::ShowWebModalDialogViewsOwned()`. The dialog host is
`AlloyWebContentsDialogHelper`, and its `GetHostView()` has nothing to give for an
Alloy browser with a native parent on macOS:

- it starts with `DCHECK(!browser_delegate_->HasExternalParent())`, which is true
  for our pages;
- `GetWindowWidget()` returns null.

So the dialog widget is created with no parent. In our official build, DCHECKs
are off, so `NativeWidgetMac::InitModalType()` lets a child-modal dialog with no
parent through as a plain window. The expected result is a free-floating Chrome
window placed by `CefBrowserPlatformDelegate::GetDialogPosition()`, or nothing
visible. A DCHECK build would crash. Only a Mac shows which.

The rest of the request runs underneath:

- A USB key is sent the request as soon as it is found.
  `EmbedderControlsAuthenticatorDispatch()` only holds back `kInternal`.
- So a security key that needs no PIN may already work by touch alone.
- The QR code, the PIN, the account picker and every error need the dialog.

### In short, today

| | Today |
|---|---|
| `isUserVerifyingPlatformAuthenticatorAvailable()` | false. It is the Touch ID check of point 2. The smoke test's `passkey` check is xfail. |
| `isConditionalMediationAvailable()` | true: `ContinueIsConditionalMediationAvailableAfterOverrideCheck()` answers true on desktop. Autofill requests then wait, showing nothing. |
| iCloud Keychain | Never offered, even with the entitlement (point 1). |
| Phone (QR) | Discovery is set up, but the QR sheet goes to the stray dialog. |
| USB key | A key without a PIN may work. PIN entry, account choice and errors need the dialog. |

## 2. The patch: hand the model to the app

### Where to hook

`AuthenticatorRequestDialogModel` (`chrome/browser/webauthn/authenticator_request_dialog_model.h`)
is already built for this. It is a plain observable struct:

- the controller sets fields, then calls `SetStep()`;
- views observe it (`OnStepTransition`, `OnSheetModelChanged`, `OnButtonsStateChanged`);
- views answer by calling the model's event methods, which go back to the
  controller. Those are `CancelAuthenticatorRequest`, `StartOver`, `OnHavePIN`,
  `OnAccountSelected`, `OnAccountPreselectedIndex`,
  `OnUserConfirmedPriorityMechanism`, `PowerOnBleAdapter`, `OpenBlePreferences`,
  `ContinueWithFlowAfterBleAdapterPowered`, `OnOffTheRecordInterstitialAccepted`
  and `OnBioEnrollmentDone`. For a mechanism, they run `mechanisms[i].callback`.

So the bridge is a third kind of view: an `AuthenticatorRequestDialogViewController`
that is also an `AuthenticatorRequestDialogModel::Observer`. Instead of drawing,
it reports to the app over C.

It follows the password manager's pattern:

- a small seam in a Chrome-layer class;
- plain C functions exported from the framework;
- the app draws natively.

**Chromium seam** (`chromium-webauthn-seam.patch`, about 100 added lines):

1. `AuthenticatorRequestDialogModel::SetEmbedderViewFactory(factory)`.
   - `SetStep()` asks the factory once per request, at its first step.
   - If the factory returns a view, that view stands in for Chrome's dialog and
     window for every step, including `kPasskeyAutofill` and
     `kPlatformAuthenticator`, which Chrome shows nothing for.
   - The model owns the view (`embedder_view_`), so it lives exactly as long as
     the request.
   - `view_controller_` and `ShowAuthenticatorRequestWindow()` are skipped.
2. `ConfigureNSWindow()` gets a fallback.
   - With no widget, it takes `[web_contents->GetNativeView() window]`, through
     a new `GetNativeWindowOfView()` in `chrome_authenticator_request_delegate_mac.mm`.
   - This alone fixes point 1. Off-screen rendering (`ORBIT_OSR`) has no view, so
     it still gets no iCloud Keychain.
3. `ChromeWebAuthenticationDelegate::SetICloudKeychainIsPlatformAuthenticator(bool)`.
   - When set, `IsUserVerifyingPlatformAuthenticatorAvailableOverride()` answers
     true wherever `icloud_keychain::IsSupported()` is true.
   - `ConfigureICloudKeychain()` makes iCloud Keychain the place to create
     passkeys (`set_should_create_in_icloud_keychain(true)`). Otherwise
     `IndexOfMakeCredentialPriorityMechanism()` would look for the absent Touch ID
     authenticator and fall through to the QR code. Today that choice hangs on
     `IsICloudKeychainConfiguredForPasskeys()` and on two features that are off
     by default.

**CEF bridge** (`cef-webauthn-bridge.patch`): `libcef/browser/embedder_webauthn.{h,cc}`.

- It sets the factory and the flag above when the app registers a handler.
- The factory only takes requests whose `WebContents` has a CEF browser
  (`CefBrowserHostBase::GetBrowserForContents`). Any other request keeps Chrome's UI.
- It adds `//chrome/browser/webauthn` and `//chrome/browser/ui/webauthn` to
  `libcef_static`'s deps.

### The C API

The full header is in the draft. In outline:

```c
typedef struct {
  size_t size;
  void (*on_state)(void* user_data, int browser_id, const bark_webauthn_state_t*);
  void (*on_prompt_gone)(void* user_data, int browser_id, int prompt_id);
  void* user_data;
} bark_webauthn_handler_t;

int bark_webauthn_set_handler(const bark_webauthn_handler_t*);  // null clears
int bark_webauthn_act(int browser_id, int prompt_id, int step_serial,
                      int action, int index, const char* text);
```

`bark_webauthn_state_t` carries everything one sheet needs:

- `prompt_id`, for the whole request;
- `step_serial`, which changes whenever what is shown changes;
- `show` and `error`;
- `is_create`, `rp_id` and `user_name`;
- `qr_code`;
- `busy` and `offer_try_again`;
- the PIN fields: mode, error, minimum length and attempts left;
- the UV and fingerprint counters;
- `mechanisms[]`, each with a kind, a source, Chrome's localized name and a
  description, plus `priority_mechanism`;
- `accounts[]`, each with a name, a display name and a source.

The `show` and `error` values are the bridge's own, not Chromium's `Step` numbers,
so a Chromium bump does not reorder them. A `Step` the bridge does not know comes
out as `SHOW_UNSUPPORTED`, and the app cancels it.

The rules:

- An action is ignored unless its `step_serial` is still current and it applies
  to the step shown.
- Indexes are bounds-checked before `creds.at()`, and before
  `OnAccountPreselected()`, which CHECKs.
- `on_state` may be called from inside `bark_webauthn_act`. The app should queue
  events for the pump, as `crates/gpui-cef/src/platform/cef/passwords.rs` does.

The prefix follows `bark_passwords_*` and will be renamed along with it.

### What each route needs from the app

| Route | Show | Actions back |
|---|---|---|
| all | `CHOOSE` (`kMechanismSelection`), `CONFIRM` (`kSelectPriorityMechanism`), `ERROR`, `NOTHING`, `UNSUPPORTED` | `CHOOSE i`, `CONFIRM`, `START_OVER`, `CANCEL` |
| (a) iCloud | Usually `NOTHING`. Chrome goes straight to `kPlatformAuthenticator`, and macOS shows its own sheet for permission, Touch ID or password, and the account. `CHOOSE`/`CONFIRM` appear for several accounts, or before passkey permission is granted. | as above |
| (b) phone | `QR_CODE` (draw `qr_code`), `PHONE_CONNECTING`, `PHONE_CONNECTED`, `BLUETOOTH_OFF` (`can_power_on_bluetooth`), `BLUETOOTH_DENIED`, `ERROR_PHONE` | `POWER_ON_BLUETOOTH`, `CONFIRM` (turned on by hand), `BLUETOOTH_SETTINGS`, `START_OVER` |
| (c) USB key | `SECURITY_KEY` ("insert and touch"), `PIN` (enter, set or change; `pin_error`, `pin_attempts`, `pin_min_length`), `TOUCH_AGAIN`, `RETRY_UV`, `ACCOUNTS` (after the key answers), `BIO_ENROLL`, and errors: PIN soft or hard block, key removed, not registered, already registered, missing capability, storage full | `PIN text` (the app asks twice when setting a PIN), `ACCOUNT i`, `CONFIRM` (fingerprint enrolled) |
| conditional | `AUTOFILL` with `accounts[]` | `ACCOUNT i`, `OTHER_DEVICE` (`TransitionToModalWebAuthnRequest()`) |

The app side:

- `crates/gpui-cef/src/platform/cef/webauthn.rs` finds the two symbols with
  `dlsym`, as `passwords.rs` does, and does without them.
- `app/src/browser/passkeys.rs` draws a panel window over the browser window, as
  `site_info.rs` does, because gpui cannot draw over a windowed page.
- The QR code needs an encoder. The `qrcode` crate is MIT or Apache-2.0.
- Use the app's own strings, chosen by `kind`. Use Chrome's `name` only for
  account names.
- Always show `rp_id`.

**NFC:** Chromium's desktop FIDO stack has no NFC transport, so (c) is USB only.

## 3. `isUserVerifyingPlatformAuthenticatorAvailable()` and conditional mediation

**UVPAA:**

- On macOS, `content::IsUVPlatformAuthenticatorAvailable()` (`content/browser/webauth/is_uvpaa.cc`)
  only asks `TouchIdAuthenticator::IsAvailable()`, which is false here (point 2).
- Chrome's override is true only for Google Password Manager, which needs a
  signed-in Google account.
- So UVPAA needs the seam's
  `SetICloudKeychainIsPlatformAuthenticator`. That turns on with the handler, so
  UVPAA is true exactly when the build is entitled and the app can show the
  chooser. This is also `getClientCapabilities()`'s
  `userVerifyingPlatformAuthenticator`, and it turns the smoke test's `passkey`
  check from xfail to FIXED.

**Conditional mediation** (`mediation: "conditional"`):

- It is already reported available.
- The request reaches `StartAutofillRequest()`, which hands the credentials to
  `ChromeWebAuthnCredentialsDelegate` for Chrome's autofill dropdown, and sets
  `kPasskeyAutofill`.
- With the bridge, that step is reported as `SHOW_AUTOFILL` with `accounts[]`.
  `ACCOUNT i` ends in `OnAccountPreselectedIndex()`, which dispatches to iCloud
  Keychain with the credential narrowed.
- The app does not know when the page focuses an `autocomplete="webauthn"`
  field. So the proposal is a passkey chip in the address field, shown while an
  autofill request has accounts.

Two limits:

- iCloud Keychain only lists accounts after the user has once granted passkey
  permission. That happens in a modal request, through
  `requestAuthorizationForPublicKeyCredentials`. Until then `accounts[]` is empty.
- `isConditionalMediationAvailable()` cannot be told apart from UVPAA's override.
  It stays true, and before the chip exists, conditional requests just wait, as
  they do today.

## 4. Risks, unknowns, and what only a Mac can prove

- **Today's stray dialog.** Point 3 is read from source. Whether it shows up
  somewhere, nowhere, or trips a CHECK is unknown.
- **Widget lookup.** That `GetTopLevelWidgetForNativeView()` returns null for
  gpui's window is inferred, not seen.
- **The entitlement:**
  - It is the other agent's work: Apple has to grant it, it needs a provisioning
    profile, and an ad-hoc build cannot carry it (see `docs/release.md`).
  - Unentitled builds must keep working. `IsSupported()` is then false, so iCloud
    Keychain is not offered and UVPAA stays false.
  - Whether `ProcessHasEntitlement()`'s `SecTaskCreateFromSelf` finds it in our
    main executable can only be checked on a signed build.
- **The system sheet.** It is anchored to gpui's NSWindow through
  `ICloudKeychainPresentationDelegate`. Whether it attaches properly, and stays
  above our panel windows, needs a Mac.
- **Third-party passkey managers.** 1Password and others may come through the
  same ASAuthorization API, with `provider_name` set. That is unverified.
- **Bluetooth:**
  - `NSBluetoothAlwaysUsageDescription` is in the Info.plist.
  - The TCC prompt comes from `request_ble_permission_callback_`.
  - If permission is denied, `kBlePermissionMac` follows, and macOS wants the app
    restarted after the setting changes.
- **Hybrid networking:**
  - It needs `SystemNetworkContextManager::GetInstance()` to exist under CEF.
  - It talks to the tunnel server the phone names: `cable.ua5v.com` (Google) or
    `cable.auth.com` (Apple).
  - Linked phones are kept in profile prefs (`CableLinkingEventHandler`).
  - Update `website/privacy.html` when (b) ships.
- **Secrets in the app.**
  - `qr_code` is a session secret. Never log it.
  - The PIN crosses as UTF-8. The Rust side should zero its buffer (the
    `zeroize` crate) and never log it.
  - Chromium keeps it in a `std::u16string`, as Chrome does.
- **Steps the app cannot finish.** Google Password Manager steps (`kGPM*`) and
  passkey upgrade (`kPasskeyUpgrade`) are unreachable without a Google account.
  The app gets `UNSUPPORTED` and cancels.
- **Password mechanisms.** These are `MECHANISM_PASSWORD`, from immediate
  mediation. The app can leave them out of its list in the first version.
- **Chrome's autofill dropdown.** `ChromeWebAuthnCredentialsDelegate` still feeds
  it. If that dropdown ever shows in Alloy, passkeys appear twice. Unknown.
- **Patch upkeep.** The `Step` list changes often. A new step comes out as
  `UNSUPPORTED`, which is safe but needs a look at every bump. The seam touches
  seven files in `chrome/browser/webauthn/`.

What only a Mac can prove: everything above marked unknown, plus that the patches
compile and link, including `gn check` on the new deps. After that, end to end:

| Route | Test |
|---|---|
| (a) | webauthn.io create/get with iCloud Keychain, including first-time permission, several accounts, and cancel |
| (b) | An iPhone and an Android phone scanning the QR code, with Bluetooth off, denied and on |
| (c) | A YubiKey with and without a PIN, a wrong PIN until soft block, and a key with two resident credentials |

Logs help: `--enable-logging=stderr --vmodule=device_event_log_impl=1` prints
`FIDO_LOG` lines, including every `UI step: kMechanismSelection`.

The smoke test can partly automate this:

- Over CDP, `WebAuthn.enable` with `enableUI: true` and
  `WebAuthn.addVirtualAuthenticator` keep the UI path on
  (`MaybeCreateRequestDelegate` only disables it when `enableUI` is false).
- A `create()` should then reach the bridge, for example as `SECURITY_KEY`.

## Recommended order of work

1. **Probe today on a Mac**, about an hour, on a stock or codec bundle. Note what
   a USB key without a PIN does, what a QR request does, and the `UI step:` log
   lines. This settles point 3.
2. **Build the two drafts.** Move them from `patches/cef/drafts/` into
   `patches/cef/` and run `scripts/build-cef-codecs.sh`. It is an incremental
   build: about 40 minutes and 70 GB free. Fix what does not compile.
3. **Add the app side for the shared states and (c):**
   - `webauthn.rs` and the panel;
   - `SECURITY_KEY`, `PIN`, `TOUCH_AGAIN`, `ACCOUNTS`, `CHOOSE`, `CONFIRM`, `ERROR`.
   - This needs no entitlement and no phone, and the virtual-authenticator smoke
     check can cover it.
4. **(a) iCloud Keychain**, once the signed, entitled build exists. The NSWindow
   fix alone should make `create()` and allow-listed `get()` work through
   Apple's sheet. Step 3's `CHOOSE` covers the rest. The `passkey` smoke check
   should then pass.
5. **(b) Phone:**
   - `QR_CODE`, `PHONE_*` and `BLUETOOTH_*`;
   - the QR encoder;
   - the privacy page.
6. **Conditional mediation:** the address-field chip for `AUTOFILL`.
7. **Rarer states:** `BIO_ENROLL`, `RETRY_UV`, `PRIVATE_PROFILE`.

## The drafts

`patches/cef/drafts/` holds two drafts, both **unbuilt and untested**:

- `chromium-webauthn-seam.patch`, for `chromium/src`;
- `cef-webauthn-bridge.patch`, for `chromium/src/cef`.

Both are `git diff`s against the pinned sources:

- `git apply --check` passes for each against those files;
- the CEF one applies on top of `cef-save-prompt-bridge.patch`, whose `BUILD.gn`
  lines it neighbours.

They are in a subfolder so that `scripts/build-cef-codecs.sh` does not pick them
up, because it only applies `patches/cef/*.patch`. The script only accepts the
names `chromium-*` and `cef-*`, so the requested name `webauthn-bridge.patch`
would have stopped it. Once a Mac build has proven them, move them up and add
them to the table in `docs/codecs.md`.
