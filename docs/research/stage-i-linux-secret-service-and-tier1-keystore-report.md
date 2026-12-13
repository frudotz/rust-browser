# Stage I Report: Linux Secret Service (`org.freedesktop.secrets`) & 3/3 Tier-1 OS Keystore Parity

## Executive Summary

Stage I closes **3/3 Tier-1 OS-protected master key backend parity** in `crates/rb-storage` with **zero new external crates** (`Cargo.lock` remains at 179 audited crates, zero GPL/AGPL-only dependencies) and **zero external CLI subprocesses** (no `secret-tool` invocation, zero argv/env secret exposure).

| Tier-1 Platform | OS Keystore Backend (`rb-storage::os_key`) | Protection Boundary | Fail-Closed Behavior |
|---|---|---|---|
| **Windows** | `WindowsDpapiKeyProvider` (`windows-dpapi`) | Win32 DPAPI (`CryptProtectData`/`CryptUnprotectData`, `CRYPTPROTECT_UI_FORBIDDEN`) + per-profile canonical entropy binding | Rejects cross-profile blobs, tampered blobs, and non-Human profiles; never falls back to plaintext keyfiles |
| **macOS** | `MacOsKeychainKeyProvider` (`macos-keychain-this-device-only`) | `Security.framework` Data Protection Keychain (`kSecUseDataProtectionKeychain = true`, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`) + profile-bound account keys | Fails closed with `OsKeychainUnavailable` when locked or unentitled; zero disk keyfiles created |
| **Linux** | `LinuxSecretServiceKeyProvider` (`linux-secret-service-dbus`) | Pure-Rust `AF_UNIX` (`SOCK_CLOEXEC`) D-Bus `EXTERNAL` SASL client speaking `org.freedesktop.secrets` with mandatory `SO_PEERCRED` (`ucred.uid == geteuid()`) verification | Rejects non-Unix transports (`tcp:`/`nonce-tcp:`), peer UID mismatches, locked items/collections (`Prompt != "/"`), duplicate items, and non-32-byte secrets without touching disk keyfiles |

## Security Architecture (`dbus_wire.rs` & `linux_secret_service.rs`)

1. **Strict Local Transport Allowlist**:
   - `parse_unix_dbus_address()` accepts ONLY pure-local `unix:path=<abs_path>` (no `..`, no NUL, `<= 107` bytes) or `unix:abstract=<name>` (non-empty, no NUL, `<= 106` bytes), enforcing D-Bus Specification escaping rules (`[0-9A-Za-z_\-./\*]` unescaped).
   - Any address or multi-entry list containing a remote transport (`tcp:`, `nonce-tcp:`, `autolaunch:`) fails closed wholesale with `VaultError::OsKeychainUnavailable`.
   - When `DBUS_SESSION_BUS_ADDRESS` is unset, falls back only to an existing validated `$XDG_RUNTIME_DIR/bus` local socket.
2. **Kernel Peer Credential Pinning (`SO_PEERCRED`), Bounded Connect & Lossless Profile Binding**:
   - Opens the session bus socket atomically via `socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)`, bounds `connect()` via `poll(POLLOUT)` under a unified 5-second operation deadline, and verifies `getsockopt(..., SO_PEERCRED)` reports `ucred.uid == geteuid()` before sending any SASL or D-Bus bytes.
   - Validates the D-Bus SASL `OK <guid>` 32-hex-digit server GUID.
   - Binds keyring items to a lossless, versioned SHA-256 digest (`v1:sha256:...`) over raw canonical Unix path bytes (`OsStrExt::as_bytes()`), profile kind, and profile name so distinct non-UTF-8 profile roots cannot collide.
3. **Bounds-Checked D-Bus Wire Codec, Strict Reply Verification & Memory Zeroization**:
   - Caps header fields (`64 KiB`) and message bodies (`256 KiB`), supports both little-endian (`'l'`) and big-endian (`'B'`) replies, rejects incorrectly typed or repeated known headers, rejects duplicate `GetSecrets` keys and trailing payload bytes, and verifies exact expected D-Bus reply signatures on every RPC.
   - Pre-reserves `DbusEncoder` capacity before writing the 32-byte key so `Zeroizing<Vec<u8>>` never reallocates secret-bearing buffers.
   - `SecretServiceClient::drop` closes the opened `org.freedesktop.Secret.Session` cleanly.
   - `load_or_create` verifies the Secret Service connection, existing items, and default collection `Locked` property (`org.freedesktop.DBus.Properties.Get`) BEFORE creating `.storage.masterkey.secretservice.lock`, guaranteeing zero filesystem side effects when the bus/keyring is unavailable, locked, or already populated; the lockfile is created only when serializing actual mutation against an unlocked collection. `delete_key` shares the same lock and fails closed on ambiguous duplicate matches without deleting either item.
4. **Documented Same-UID Threat Boundary**:
   - Uses Freedesktop Secret Service `"plain"` session transport over the `SO_PEERCRED`-verified same-UID local Unix socket. Consistent with the documented same-UID boundary across `vault.rs`, `os_key.rs`, and `rb-extensions/registry.rs`, a same-UID debugger or `dbus-monitor` is outside the unprivileged cross-user/cross-profile threat boundary.

## Verification Coverage

- **Cross-platform (`ubuntu-latest`, `macos-latest`, `windows-latest`)**:
  - `dbus_wire::tests`: validates `unix:path`/`unix:abstract` parsing, rejection of `tcp:`/`nonce-tcp:`/traversal/NUL, and exact D-Bus alignment for `METHOD_CALL`, `METHOD_RETURN`, `ERROR`, and `a{o(oayays)}` secret decoding.
- **Linux Live Unix-Socket Integration (`ubuntu-latest`)**:
  - `linux_secret_service::tests::linux_secret_service_round_trips_isolates_profiles_and_fails_closed`: runs a live in-process mock `org.freedesktop.secrets` D-Bus server over a real Linux `UnixListener` (`SO_PEERCRED` + SASL `EXTERNAL` + unsolicited `NameAcquired` signal injection), verifying Human-only enforcement, full `CredentialVault` AEAD round-trip, distinct per-profile bindings, and fail-closed behavior for remote addresses, locked items, locked collections, truncated secrets, and duplicate items.
- **CLI Integration (`rb-cli`)**:
  - Added read-only `--os-key` mode to `rb-cli storage-status <profiles_root> <human_profile> [--os-key]`.
  - Updated `rb-cli cri-report` to reflect 3/3 Tier-1 OS parser sandboxes and 3/3 Tier-1 OS-protected keystores while honestly keeping `seatbelt_sandbox_100pct: false` pending Linux and Windows live CEF renderer sandbox proofs.
