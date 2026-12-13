//! OS-protected profile master key providers (`rb-storage::os_key`):
//! - **Windows (`WindowsDpapiKeyProvider`)**: Protects the 256-bit profile master key using Win32
//!   DPAPI (`CryptProtectData` / `CryptUnprotectData` with `CRYPTPROTECT_UI_FORBIDDEN` and
//!   per-profile entropy binding), persisted via `PinnedProfileDir::publish_atomic_no_replace`.
//! - **macOS (`MacOsKeychainKeyProvider`)**: Stores the 256-bit profile master key directly in the
//!   macOS Data Protection Keychain via `Security.framework` (`SecItemAdd` / `SecItemCopyMatching`
//!   / `SecItemDelete`) with `kSecUseDataProtectionKeychain` +
//!   `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and profile-bound account keys.
//! - **Linux (`LinuxSecretServiceKeyProvider`)**: Stores the 256-bit profile master key in the
//!   Freedesktop Secret Service (`org.freedesktop.secrets`) over a `SO_PEERCRED`-verified local
//!   Unix-domain D-Bus socket (`EXTERNAL` SASL, zero CLI subprocesses, zero new external crates).
//! - **Fail-Closed Guarantee**: [`OsProtectedKeyProvider`] NEVER silently falls back to plaintext
//!   keyfiles if the OS keystore is locked, unavailable, or unimplemented on the target OS.

#[cfg(target_os = "linux")]
pub use crate::linux_secret_service::LinuxSecretServiceKeyProvider;
use crate::vault::{MasterKey, MasterKeyProvider, VaultError};
use rb_core::profile::ProfileHandle;
#[cfg(any(windows, target_os = "macos"))]
use rb_core::profile::ProfileKind;

/// Stable identifier of the OS-protected key backend compiled for the current target.
pub const fn os_key_backend_name() -> &'static str {
    #[cfg(windows)]
    {
        "windows-dpapi"
    }
    #[cfg(target_os = "macos")]
    {
        "macos-keychain-this-device-only"
    }
    #[cfg(target_os = "linux")]
    {
        "linux-secret-service-dbus"
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        "unsupported-fail-closed"
    }
}

/// Cross-platform OS-protected master key provider.
/// Fails closed with [`VaultError::OsKeychainUnavailable`] if the OS keystore is unavailable or
/// unimplemented (never silently downgrades to [`crate::vault::ProfileKeyFileProvider`]).
#[derive(Debug, Default, Clone)]
pub struct OsProtectedKeyProvider {
    #[cfg(target_os = "macos")]
    inner: MacOsKeychainKeyProvider,
    #[cfg(windows)]
    inner: WindowsDpapiKeyProvider,
    #[cfg(target_os = "linux")]
    inner: LinuxSecretServiceKeyProvider,
}

impl MasterKeyProvider for OsProtectedKeyProvider {
    fn load_or_create(&self, profile: &ProfileHandle) -> Result<MasterKey, VaultError> {
        #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
        {
            self.inner.load_or_create(profile)
        }
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        {
            let _ = profile;
            Err(VaultError::OsKeychainUnavailable(
                "os_keychain_backend_not_implemented_for_platform",
            ))
        }
    }

    fn load_existing(&self, profile: &ProfileHandle) -> Result<Option<MasterKey>, VaultError> {
        #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
        {
            self.inner.load_existing(profile)
        }
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        {
            let _ = profile;
            Err(VaultError::OsKeychainUnavailable(
                "os_keychain_backend_not_implemented_for_platform",
            ))
        }
    }
}

#[cfg(windows)]
mod win_dpapi {
    use super::*;
    use crate::vault::{PinnedProfileDir, profile_binding_string};
    use std::ffi::c_void;
    use std::io::Read as _;
    use zeroize::{Zeroize, Zeroizing};

    const DPAPI_KEY_FILE_NAME: &str = "storage.master.key.dpapi";
    const DPAPI_KEY_LOCK_NAME: &str = ".storage.masterkey.dpapi.lock";
    const MAX_DPAPI_BLOB_BYTES: u64 = 16 * 1024;
    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    #[repr(C)]
    struct CryptIntegerBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CryptProtectData(
            p_data_in: *const CryptIntegerBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const CryptIntegerBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut CryptIntegerBlob,
        ) -> i32;

        fn CryptUnprotectData(
            p_data_in: *const CryptIntegerBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const CryptIntegerBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut CryptIntegerBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    struct LocalFreeGuard {
        ptr: *mut u8,
        len: usize,
        zeroize_on_drop: bool,
    }

    impl Drop for LocalFreeGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe {
                    if self.zeroize_on_drop && self.len > 0 {
                        std::slice::from_raw_parts_mut(self.ptr, self.len).zeroize();
                    }
                    LocalFree(self.ptr.cast());
                }
            }
        }
    }

    fn profile_entropy(profile: &ProfileHandle) -> Vec<u8> {
        format!("rb-storage-dpapi-v1:{}", profile_binding_string(profile)).into_bytes()
    }

    fn dpapi_protect(plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, VaultError> {
        let in_blob = CryptIntegerBlob {
            cb_data: u32::try_from(plaintext.len()).map_err(|_| VaultError::QuotaExceeded)?,
            pb_data: plaintext.as_ptr().cast_mut(),
        };
        let entropy_blob = CryptIntegerBlob {
            cb_data: u32::try_from(entropy.len()).map_err(|_| VaultError::QuotaExceeded)?,
            pb_data: entropy.as_ptr().cast_mut(),
        };
        let mut out_blob = CryptIntegerBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };
        // SAFETY: All input blobs reference valid slices alive for the duration of the call;
        // `out_blob` receives a LocalAlloc buffer freed by `LocalFreeGuard`.
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                std::ptr::null(),
                &entropy_blob,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pb_data.is_null() || out_blob.cb_data == 0 {
            return Err(VaultError::OsKeychainUnavailable(
                "windows_dpapi_protect_failed",
            ));
        }
        let guard = LocalFreeGuard {
            ptr: out_blob.pb_data,
            len: out_blob.cb_data as usize,
            zeroize_on_drop: false,
        };
        // SAFETY: `guard.ptr` is valid for `guard.len` bytes until `guard` drops.
        let bytes = unsafe { std::slice::from_raw_parts(guard.ptr, guard.len) }.to_vec();
        Ok(bytes)
    }

    fn dpapi_unprotect(ciphertext: &[u8], entropy: &[u8]) -> Result<MasterKey, VaultError> {
        if ciphertext.is_empty() || (ciphertext.len() as u64) > MAX_DPAPI_BLOB_BYTES {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let in_blob = CryptIntegerBlob {
            cb_data: u32::try_from(ciphertext.len())
                .map_err(|_| VaultError::IntegrityCheckFailed)?,
            pb_data: ciphertext.as_ptr().cast_mut(),
        };
        let entropy_blob = CryptIntegerBlob {
            cb_data: u32::try_from(entropy.len()).map_err(|_| VaultError::QuotaExceeded)?,
            pb_data: entropy.as_ptr().cast_mut(),
        };
        let mut out_blob = CryptIntegerBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };
        // SAFETY: Input blobs are valid for the call; `out_blob` is zeroized & freed by `LocalFreeGuard`.
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                std::ptr::null_mut(),
                &entropy_blob,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let guard = LocalFreeGuard {
            ptr: out_blob.pb_data,
            len: out_blob.cb_data as usize,
            zeroize_on_drop: true,
        };
        if guard.len != 32 {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let mut raw = Zeroizing::new([0u8; 32]);
        // SAFETY: `guard.ptr` is valid for `guard.len == 32` bytes.
        raw.copy_from_slice(unsafe { std::slice::from_raw_parts(guard.ptr, 32) });
        Ok(MasterKey::from_bytes(*raw))
    }

    fn read_dpapi_key_file(
        mut file: std::fs::File,
        profile: &ProfileHandle,
    ) -> Result<MasterKey, VaultError> {
        let mut buf = Vec::new();
        file.by_ref()
            .take(MAX_DPAPI_BLOB_BYTES + 1)
            .read_to_end(&mut buf)?;
        if (buf.len() as u64) > MAX_DPAPI_BLOB_BYTES {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let entropy = profile_entropy(profile);
        dpapi_unprotect(&buf, &entropy)
    }

    /// Windows DPAPI-backed per-profile master key provider with profile-bound entropy.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WindowsDpapiKeyProvider;

    impl MasterKeyProvider for WindowsDpapiKeyProvider {
        fn load_or_create(&self, profile: &ProfileHandle) -> Result<MasterKey, VaultError> {
            if profile.kind() != ProfileKind::Human {
                return Err(VaultError::ForbiddenProfileKind(profile.kind()));
            }
            let dir = PinnedProfileDir::open(profile)?;
            let _lock = dir.acquire_lock(DPAPI_KEY_LOCK_NAME)?;

            if let Some(existing) = dir.open_regular_read(DPAPI_KEY_FILE_NAME, true)? {
                return read_dpapi_key_file(existing, profile);
            }

            let fresh = MasterKey::generate()?;
            let entropy = profile_entropy(profile);
            let protected = dpapi_protect(fresh.as_bytes(), &entropy)?;
            if (protected.len() as u64) > MAX_DPAPI_BLOB_BYTES {
                return Err(VaultError::QuotaExceeded);
            }
            let created = dir.publish_atomic_no_replace(DPAPI_KEY_FILE_NAME, &protected)?;
            if created {
                return Ok(fresh);
            }

            let existing = dir
                .open_regular_read(DPAPI_KEY_FILE_NAME, true)?
                .ok_or(VaultError::IntegrityCheckFailed)?;
            read_dpapi_key_file(existing, profile)
        }

        fn load_existing(&self, profile: &ProfileHandle) -> Result<Option<MasterKey>, VaultError> {
            if profile.kind() != ProfileKind::Human {
                return Err(VaultError::ForbiddenProfileKind(profile.kind()));
            }
            let dir = PinnedProfileDir::open(profile)?;
            match dir.open_regular_read(DPAPI_KEY_FILE_NAME, true)? {
                Some(file) => Ok(Some(read_dpapi_key_file(file, profile)?)),
                None => Ok(None),
            }
        }
    }
}

#[cfg(windows)]
pub use win_dpapi::WindowsDpapiKeyProvider;

#[cfg(target_os = "macos")]
mod macos_keychain {
    use super::*;
    use crate::vault::{PinnedProfileDir, profile_binding_string};
    use std::ffi::c_void;
    use zeroize::Zeroizing;

    const DEFAULT_KEYCHAIN_SERVICE: &str = "net.rust-browser.storage.master-key.v1";
    const KEYCHAIN_LOCK_NAME: &str = ".storage.keychain.lock";
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const ERR_SEC_SUCCESS: i32 = 0;
    const ERR_SEC_AUTH_FAILED: i32 = -25293;
    const ERR_SEC_NO_SUCH_KEYCHAIN: i32 = -25294;
    const ERR_SEC_DUPLICATE_ITEM: i32 = -25299;
    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
    const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;
    const ERR_SEC_MISSING_ENTITLEMENT: i32 = -34018;

    fn classify_keychain_error(status: OsStatus, fallback: &'static str) -> VaultError {
        match status {
            ERR_SEC_MISSING_ENTITLEMENT => {
                VaultError::OsKeychainUnavailable("macos_keychain_missing_entitlement")
            }
            ERR_SEC_INTERACTION_NOT_ALLOWED => {
                VaultError::OsKeychainUnavailable("macos_keychain_locked_or_non_interactive")
            }
            ERR_SEC_NO_SUCH_KEYCHAIN => {
                VaultError::OsKeychainUnavailable("macos_keychain_not_found")
            }
            ERR_SEC_AUTH_FAILED => VaultError::OsKeychainUnavailable("macos_keychain_auth_failed"),
            _ => VaultError::OsKeychainUnavailable(fallback),
        }
    }

    #[repr(C)]
    struct CfTypeRefMarker {
        _private: [u8; 0],
    }
    type CfTypeRef = *const CfTypeRefMarker;
    type CfIndex = isize;
    type OsStatus = i32;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFBooleanTrue: CfTypeRef;
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;

        fn CFRelease(cf: CfTypeRef);
        fn CFGetTypeID(cf: CfTypeRef) -> usize;
        fn CFDataGetTypeID() -> usize;

        fn CFStringCreateWithBytes(
            alloc: *const c_void,
            bytes: *const u8,
            num_bytes: CfIndex,
            encoding: u32,
            is_external_representation: u8,
        ) -> CfTypeRef;

        fn CFDataCreate(alloc: *const c_void, bytes: *const u8, length: CfIndex) -> CfTypeRef;
        fn CFDataGetLength(the_data: CfTypeRef) -> CfIndex;
        fn CFDataGetBytePtr(the_data: CfTypeRef) -> *const u8;

        fn CFDictionaryCreate(
            allocator: *const c_void,
            keys: *const CfTypeRef,
            values: *const CfTypeRef,
            num_values: CfIndex,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CfTypeRef;
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecClass: CfTypeRef;
        static kSecClassGenericPassword: CfTypeRef;
        static kSecAttrService: CfTypeRef;
        static kSecAttrAccount: CfTypeRef;
        static kSecValueData: CfTypeRef;
        static kSecAttrAccessible: CfTypeRef;
        static kSecAttrAccessibleWhenUnlockedThisDeviceOnly: CfTypeRef;
        static kSecUseDataProtectionKeychain: CfTypeRef;
        static kSecReturnData: CfTypeRef;
        static kSecMatchLimit: CfTypeRef;
        static kSecMatchLimitOne: CfTypeRef;

        fn SecItemAdd(attributes: CfTypeRef, result: *mut CfTypeRef) -> OsStatus;
        fn SecItemCopyMatching(query: CfTypeRef, result: *mut CfTypeRef) -> OsStatus;
        fn SecItemDelete(query: CfTypeRef) -> OsStatus;
    }

    struct CfOwned(CfTypeRef);

    impl CfOwned {
        fn new(ptr: CfTypeRef) -> Result<Self, VaultError> {
            if ptr.is_null() {
                return Err(VaultError::OsKeychainUnavailable("cf_allocation_failed"));
            }
            Ok(Self(ptr))
        }

        fn as_ref(&self) -> CfTypeRef {
            self.0
        }
    }

    impl Drop for CfOwned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `CfOwned` exclusively owns one retained CoreFoundation reference.
                unsafe { CFRelease(self.0) };
            }
        }
    }

    fn cf_string(s: &str) -> Result<CfOwned, VaultError> {
        let len = CfIndex::try_from(s.len()).map_err(|_| VaultError::QuotaExceeded)?;
        // SAFETY: `s.as_ptr()` is valid UTF-8 for `len` bytes.
        let ptr = unsafe {
            CFStringCreateWithBytes(
                std::ptr::null(),
                s.as_ptr(),
                len,
                K_CF_STRING_ENCODING_UTF8,
                0,
            )
        };
        CfOwned::new(ptr)
    }

    fn cf_data(bytes: &[u8]) -> Result<CfOwned, VaultError> {
        let len = CfIndex::try_from(bytes.len()).map_err(|_| VaultError::QuotaExceeded)?;
        // SAFETY: `bytes.as_ptr()` is valid for `len` bytes.
        let ptr = unsafe { CFDataCreate(std::ptr::null(), bytes.as_ptr(), len) };
        CfOwned::new(ptr)
    }

    fn cf_dict(pairs: &[(CfTypeRef, CfTypeRef)]) -> Result<CfOwned, VaultError> {
        let keys: Vec<CfTypeRef> = pairs.iter().map(|(k, _)| *k).collect();
        let vals: Vec<CfTypeRef> = pairs.iter().map(|(_, v)| *v).collect();
        let len = CfIndex::try_from(pairs.len()).map_err(|_| VaultError::QuotaExceeded)?;
        // SAFETY: `keys` and `vals` contain `len` valid `CfTypeRef` pointers retained by `CFDictionaryCreate`.
        let ptr = unsafe {
            CFDictionaryCreate(
                std::ptr::null(),
                keys.as_ptr(),
                vals.as_ptr(),
                len,
                &raw const kCFTypeDictionaryKeyCallBacks,
                &raw const kCFTypeDictionaryValueCallBacks,
            )
        };
        CfOwned::new(ptr)
    }

    /// macOS `Security.framework` Keychain master key provider (`WhenUnlockedThisDeviceOnly`).
    #[derive(Debug, Clone)]
    pub struct MacOsKeychainKeyProvider {
        service_name: String,
    }

    impl Default for MacOsKeychainKeyProvider {
        fn default() -> Self {
            Self {
                service_name: DEFAULT_KEYCHAIN_SERVICE.to_string(),
            }
        }
    }

    impl MacOsKeychainKeyProvider {
        /// Construct a provider using a custom Keychain service namespace (useful for isolated tests).
        pub fn with_service_name(service_name: impl Into<String>) -> Self {
            Self {
                service_name: service_name.into(),
            }
        }

        /// Remove the stored Keychain item for `profile` (returns `true` if an item was deleted).
        pub fn delete_key(&self, profile: &ProfileHandle) -> Result<bool, VaultError> {
            if profile.kind() != ProfileKind::Human {
                return Err(VaultError::ForbiddenProfileKind(profile.kind()));
            }
            profile.verify_directory_identity()?;
            let svc = cf_string(&self.service_name)?;
            let acct = cf_string(&profile_binding_string(profile))?;
            let query = unsafe {
                cf_dict(&[
                    (kSecClass, kSecClassGenericPassword),
                    (kSecUseDataProtectionKeychain, kCFBooleanTrue),
                    (kSecAttrService, svc.as_ref()),
                    (kSecAttrAccount, acct.as_ref()),
                ])?
            };
            let status = unsafe { SecItemDelete(query.as_ref()) };
            match status {
                ERR_SEC_SUCCESS => Ok(true),
                ERR_SEC_ITEM_NOT_FOUND => Ok(false),
                other => Err(classify_keychain_error(
                    other,
                    "macos_keychain_delete_failed",
                )),
            }
        }

        fn fetch_existing_key(
            &self,
            profile: &ProfileHandle,
        ) -> Result<Option<MasterKey>, VaultError> {
            let svc = cf_string(&self.service_name)?;
            let acct = cf_string(&profile_binding_string(profile))?;
            let query = unsafe {
                cf_dict(&[
                    (kSecClass, kSecClassGenericPassword),
                    (kSecUseDataProtectionKeychain, kCFBooleanTrue),
                    (kSecAttrService, svc.as_ref()),
                    (kSecAttrAccount, acct.as_ref()),
                    (kSecReturnData, kCFBooleanTrue),
                    (kSecMatchLimit, kSecMatchLimitOne),
                ])?
            };
            let mut result: CfTypeRef = std::ptr::null();
            let status = unsafe { SecItemCopyMatching(query.as_ref(), &mut result) };
            match status {
                ERR_SEC_ITEM_NOT_FOUND => Ok(None),
                ERR_SEC_SUCCESS => {
                    let owned = CfOwned::new(result)?;
                    // SAFETY: `owned` is a valid CFTypeRef returned by SecItemCopyMatching.
                    let is_data = unsafe { CFGetTypeID(owned.as_ref()) == CFDataGetTypeID() };
                    if !is_data {
                        return Err(VaultError::IntegrityCheckFailed);
                    }
                    let len = unsafe { CFDataGetLength(owned.as_ref()) };
                    if len != 32 {
                        return Err(VaultError::IntegrityCheckFailed);
                    }
                    let ptr = unsafe { CFDataGetBytePtr(owned.as_ref()) };
                    if ptr.is_null() {
                        return Err(VaultError::IntegrityCheckFailed);
                    }
                    let mut raw = Zeroizing::new([0u8; 32]);
                    // SAFETY: `ptr` is valid for 32 bytes while `owned` is alive.
                    raw.copy_from_slice(unsafe { std::slice::from_raw_parts(ptr, 32) });
                    Ok(Some(MasterKey::from_bytes(*raw)))
                }
                other => Err(classify_keychain_error(
                    other,
                    "macos_keychain_query_failed",
                )),
            }
        }
    }

    impl MasterKeyProvider for MacOsKeychainKeyProvider {
        fn load_or_create(&self, profile: &ProfileHandle) -> Result<MasterKey, VaultError> {
            if profile.kind() != ProfileKind::Human {
                return Err(VaultError::ForbiddenProfileKind(profile.kind()));
            }
            let dir = PinnedProfileDir::open(profile)?;
            let _lock = dir.acquire_lock(KEYCHAIN_LOCK_NAME)?;

            if let Some(existing) = self.fetch_existing_key(profile)? {
                return Ok(existing);
            }

            let fresh = MasterKey::generate()?;
            let svc = cf_string(&self.service_name)?;
            let acct = cf_string(&profile_binding_string(profile))?;
            let data = cf_data(fresh.as_bytes())?;
            let attrs = unsafe {
                cf_dict(&[
                    (kSecClass, kSecClassGenericPassword),
                    (kSecUseDataProtectionKeychain, kCFBooleanTrue),
                    (kSecAttrService, svc.as_ref()),
                    (kSecAttrAccount, acct.as_ref()),
                    (kSecValueData, data.as_ref()),
                    (
                        kSecAttrAccessible,
                        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                    ),
                ])?
            };
            let status = unsafe { SecItemAdd(attrs.as_ref(), std::ptr::null_mut()) };
            match status {
                ERR_SEC_SUCCESS => Ok(fresh),
                ERR_SEC_DUPLICATE_ITEM => self
                    .fetch_existing_key(profile)?
                    .ok_or(VaultError::IntegrityCheckFailed),
                other => Err(classify_keychain_error(other, "macos_keychain_add_failed")),
            }
        }

        fn load_existing(&self, profile: &ProfileHandle) -> Result<Option<MasterKey>, VaultError> {
            if profile.kind() != ProfileKind::Human {
                return Err(VaultError::ForbiddenProfileKind(profile.kind()));
            }
            profile.verify_directory_identity()?;
            self.fetch_existing_key(profile)
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos_keychain::MacOsKeychainKeyProvider;

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(any(windows, target_os = "macos"))]
    use crate::vault::{CredentialVault, OriginKey, StoredSecret};
    use rb_core::profile::{ProfileKind, ProfileManager};

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_os_protected_provider_reports_backend_and_rejects_agent_profiles() {
        assert_eq!(os_key_backend_name(), "linux-secret-service-dbus");
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();
        let agent = mgr
            .open_or_create(ProfileKind::Agent, "linux-oskey-agent")
            .unwrap();
        let provider = OsProtectedKeyProvider::default();
        assert!(matches!(
            provider.load_or_create(&agent),
            Err(VaultError::ForbiddenProfileKind(ProfileKind::Agent))
        ));
        assert!(matches!(
            provider.load_existing(&agent),
            Err(VaultError::ForbiddenProfileKind(ProfileKind::Agent))
        ));
    }

    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    #[test]
    fn os_protected_provider_fails_closed_on_unsupported_platforms() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();
        let human = mgr
            .open_or_create(ProfileKind::Human, "linux-test")
            .unwrap();
        let provider = OsProtectedKeyProvider::default();
        assert!(matches!(
            provider.load_or_create(&human),
            Err(VaultError::OsKeychainUnavailable(_))
        ));
        assert!(matches!(
            provider.load_existing(&human),
            Err(VaultError::OsKeychainUnavailable(_))
        ));
    }

    #[cfg(windows)]
    #[test]
    fn windows_dpapi_protects_profile_bound_master_key_and_rejects_cross_profile_or_tamper() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();
        let human_a = mgr.open_or_create(ProfileKind::Human, "dpapi-a").unwrap();
        let human_b = mgr.open_or_create(ProfileKind::Human, "dpapi-b").unwrap();
        let agent = mgr.open_or_create(ProfileKind::Agent, "bot-dpapi").unwrap();

        let provider = WindowsDpapiKeyProvider;

        // 1. Agent profile MUST be rejected.
        assert!(matches!(
            provider.load_or_create(&agent),
            Err(VaultError::ForbiddenProfileKind(ProfileKind::Agent))
        ));
        // 2. Read-only load_existing before creation returns None without creating files.
        assert!(provider.load_existing(&human_a).unwrap().is_none());
        assert!(!human_a.data_dir().join("storage.master.key.dpapi").exists());

        // 3. Create DPAPI-protected key, verify round-trip + full CredentialVault integration.
        let key1 = provider.load_or_create(&human_a).unwrap();
        let key2 = provider.load_existing(&human_a).unwrap().unwrap();
        assert_eq!(key1.as_bytes(), key2.as_bytes());

        let blob_path = human_a.data_dir().join("storage.master.key.dpapi");
        let raw_blob = std::fs::read(&blob_path).unwrap();
        assert!(!raw_blob.windows(32).any(|w| w == key1.as_bytes()));

        let vault = CredentialVault::open(human_a.clone(), &provider).unwrap();
        let origin = OriginKey::parse_https("https://bank.example/login").unwrap();
        let secret = StoredSecret::new("dpapi-secret-pw").unwrap();
        vault.put(&origin, "alice", &secret).unwrap();
        let home_origin = OriginKey::parse_https("https://bank.example/home").unwrap();
        let got = vault.get_for_exact_origin(&home_origin).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].username, "alice");
        assert_eq!(got[0].secret.expose(), "dpapi-secret-pw");

        // 4. Copying profile A's DPAPI blob into profile B MUST fail decryption (entropy bound)!
        let b_blob_path = human_b.data_dir().join("storage.master.key.dpapi");
        std::fs::write(&b_blob_path, &raw_blob).unwrap();
        assert!(matches!(
            provider.load_existing(&human_b),
            Err(VaultError::IntegrityCheckFailed)
        ));

        // 5. Flipping a bit in profile A's DPAPI blob MUST fail closed!
        let mut tampered = raw_blob;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x55;
        std::fs::write(&blob_path, &tampered).unwrap();
        assert!(matches!(
            provider.load_existing(&human_a),
            Err(VaultError::IntegrityCheckFailed)
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_keychain_provider_round_trips_or_fails_closed_when_locked() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();
        let human = mgr.open_or_create(ProfileKind::Human, "kc-human").unwrap();
        let agent = mgr.open_or_create(ProfileKind::Agent, "kc-agent").unwrap();

        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let svc = format!("net.rust-browser.test.keychain.{}", hex::encode(nonce));
        let provider = MacOsKeychainKeyProvider::with_service_name(svc);

        struct CleanupGuard<'a> {
            provider: &'a MacOsKeychainKeyProvider,
            profile: &'a ProfileHandle,
        }
        impl Drop for CleanupGuard<'_> {
            fn drop(&mut self) {
                let _ = self.provider.delete_key(self.profile);
            }
        }
        let _cleanup = CleanupGuard {
            provider: &provider,
            profile: &human,
        };

        // 1. Agent profiles are always rejected before touching Keychain.
        assert!(matches!(
            provider.load_or_create(&agent),
            Err(VaultError::ForbiddenProfileKind(ProfileKind::Agent))
        ));

        // 2. On unlocked macOS user sessions, full round-trip + CredentialVault succeeds;
        //    on headless CI runners without an unlocked login keychain, it MUST fail closed with
        //    OsKeychainUnavailable (never silently fall back to disk!).
        match provider.load_or_create(&human) {
            Ok(key1) => {
                let key2 = provider.load_existing(&human).unwrap().unwrap();
                assert_eq!(key1.as_bytes(), key2.as_bytes());
                assert!(!human.data_dir().join("storage.master.key").exists());

                let vault = CredentialVault::open(human.clone(), &provider).unwrap();
                let origin = OriginKey::parse_https("https://mail.example/signin").unwrap();
                let secret = StoredSecret::new("kc-secret-pw").unwrap();
                vault.put(&origin, "bob", &secret).unwrap();
                let inbox_origin = OriginKey::parse_https("https://mail.example/inbox").unwrap();
                let got = vault.get_for_exact_origin(&inbox_origin).unwrap();
                assert_eq!(got.len(), 1);
                assert_eq!(got[0].username, "bob");
                assert_eq!(got[0].secret.expose(), "kc-secret-pw");

                assert!(provider.delete_key(&human).unwrap());
                assert!(provider.load_existing(&human).unwrap().is_none());
            }
            // Only specific environment-provisioning conditions are accepted when running an
            // unsigned cargo test binary or locked headless CI session (never generic param/query errors!).
            Err(VaultError::OsKeychainUnavailable(
                "macos_keychain_missing_entitlement"
                | "macos_keychain_locked_or_non_interactive"
                | "macos_keychain_not_found",
            )) => {
                // Unsigned test binary or headless CI runner without Data Protection entitlement:
                // verified fail-closed without touching plaintext disk keyfiles!
                assert!(!human.data_dir().join("storage.master.key").exists());
            }
            Err(other) => panic!("unexpected macOS Keychain error (regression!): {other:?}"),
        }
    }
}
