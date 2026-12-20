//! The key in the macOS Keychain that Chromium encrypts cookies and saved
//! passwords with: which item it is kept in, and bringing it over from the
//! item it used to be in.
//!
//! Left alone, Chromium keeps the key in an item called "Chromium Safe
//! Storage", the same for every unbranded Chromium on the Mac. An Orbit that
//! used it shared its key with those, and where one of them had made the
//! item first, macOS asked on Orbit's first launch whether it may read
//! another app's secret. So the engine is told to use an item of Orbit's own
//! ([`item`]), which Orbit makes itself and is never asked about.
//!
//! A profile from before that has everything in it encrypted with the key
//! under the old name. Chromium would not find a key under the new name, make
//! a new one, and read none of it: signed out of every site, with the saved
//! passwords lost. So before the engine starts, the old key is copied to the
//! new name, once.
//!
//! Only for a profile that has been used. On a first run there is nothing to
//! read, and looking at the old name is exactly the question a new user is
//! not to be asked.

use std::path::Path;

/// Orbit's own item. Changing either name signs everyone out: the key stays
/// behind under the old one.
/// Named after `brand::PROFILE_NAME`, which stays through the rebrand.
const SERVICE: &str = concat!(crate::brand::profile_name!(), " Safe Storage");
const ACCOUNT: &str = crate::brand::PROFILE_NAME;

/// The item Chromium uses when it is not told, and Orbit did up to 0.1.0.
const OLD_SERVICE: &str = "Chromium Safe Storage";
const OLD_ACCOUNT: &str = "Chromium";

/// What Chromium writes in a profile on its first run, so a profile that has
/// it has been used.
const WRITTEN_ON_FIRST_RUN: &str = "Local State";

/// The item the engine is to keep its key in, as service and account names.
pub fn item() -> (String, String) {
    (SERVICE.to_string(), ACCOUNT.to_string())
}

/// Whether the old key is to be looked for: the profile has been used and
/// has no key under the new name yet.
fn old_key_wanted(profile_used: bool, has_new_key: bool) -> bool {
    profile_used && !has_new_key
}

/// Copies the key of a profile from before Orbit had a Keychain item of its
/// own to that item. Has to run before the engine starts, which makes a new
/// key the moment it finds none.
///
/// Whatever goes wrong is logged and left: the engine then does what it
/// would have done without this.
pub fn bring_key_over(profile: &Path) {
    let profile_used = profile.join(WRITTEN_ON_FIRST_RUN).exists();
    if !profile_used {
        return;
    }
    let has_new_key = match store::exists(SERVICE, ACCOUNT) {
        Ok(has) => has,
        Err(error) => {
            log::warn!("could not look for the Keychain item: {error}");
            return;
        }
    };
    if !old_key_wanted(profile_used, has_new_key) {
        return;
    }
    match store::read(OLD_SERVICE, OLD_ACCOUNT) {
        Ok(Some(key)) => match store::add(SERVICE, ACCOUNT, &key) {
            Ok(()) => log::info!("brought the profile's key over to {SERVICE}"),
            Err(error) => log::warn!("could not save the key as {SERVICE}: {error}"),
        },
        // A profile that never used the Keychain, such as a development one.
        Ok(None) => {}
        Err(error) => log::warn!("could not read the key in {OLD_SERVICE}: {error}"),
    }
}

#[cfg(target_os = "macos")]
mod store {
    //! Generic passwords in the user's login keychain, which is where
    //! Chromium keeps its own.

    use std::ffi::{c_char, c_void};

    /// `errSecItemNotFound`.
    const NOT_FOUND: i32 = -25300;

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        fn SecKeychainFindGenericPassword(
            keychain: *const c_void,
            service_length: u32,
            service: *const c_char,
            account_length: u32,
            account: *const c_char,
            password_length: *mut u32,
            password: *mut *mut c_void,
            item: *mut *const c_void,
        ) -> i32;
        fn SecKeychainAddGenericPassword(
            keychain: *const c_void,
            service_length: u32,
            service: *const c_char,
            account_length: u32,
            account: *const c_char,
            password_length: u32,
            password: *const c_void,
            item: *mut *const c_void,
        ) -> i32;
        fn SecKeychainItemFreeContent(attributes: *const c_void, data: *mut c_void) -> i32;
        #[cfg(test)]
        fn SecKeychainItemDelete(item: *const c_void) -> i32;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFRelease(object: *const c_void);
    }

    /// Finds an item and gives back a reference to it, without its secret:
    /// macOS only asks the user anything when the secret is read.
    fn find(service: &str, account: &str) -> Result<Option<*const c_void>, i32> {
        let mut item: *const c_void = std::ptr::null();
        // SAFETY: the strings are passed with their lengths, the keychain
        // may be null for the default search list, and the secret is not
        // asked for.
        let status = unsafe {
            SecKeychainFindGenericPassword(
                std::ptr::null(),
                service.len() as u32,
                service.as_ptr().cast(),
                account.len() as u32,
                account.as_ptr().cast(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut item,
            )
        };
        match status {
            0 if !item.is_null() => Ok(Some(item)),
            0 | NOT_FOUND => Ok(None),
            other => Err(other),
        }
    }

    pub fn exists(service: &str, account: &str) -> Result<bool, String> {
        let found = find(service, account).map_err(|status| format!("status {status}"))?;
        if let Some(item) = found {
            // SAFETY: a reference `find` was given to hold.
            unsafe { CFRelease(item) };
        }
        Ok(found.is_some())
    }

    /// The secret of an item, or `None` if there is no such item.
    pub fn read(service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
        let mut length = 0u32;
        let mut data: *mut c_void = std::ptr::null_mut();
        // SAFETY: as in `find`. What comes back in `data` is `length` bytes
        // that are copied and then freed the way the call asks.
        unsafe {
            let status = SecKeychainFindGenericPassword(
                std::ptr::null(),
                service.len() as u32,
                service.as_ptr().cast(),
                account.len() as u32,
                account.as_ptr().cast(),
                &mut length,
                &mut data,
                std::ptr::null_mut(),
            );
            match status {
                0 if !data.is_null() => {
                    let secret =
                        std::slice::from_raw_parts(data.cast::<u8>(), length as usize).to_vec();
                    SecKeychainItemFreeContent(std::ptr::null(), data);
                    Ok(Some(secret))
                }
                0 | NOT_FOUND => Ok(None),
                other => Err(format!("status {other}")),
            }
        }
    }

    /// Makes an item. The app that makes one may read it without the user
    /// being asked, which is the point of making it here.
    pub fn add(service: &str, account: &str, secret: &[u8]) -> Result<(), String> {
        // SAFETY: as in `find`, and the secret is passed with its length.
        let status = unsafe {
            SecKeychainAddGenericPassword(
                std::ptr::null(),
                service.len() as u32,
                service.as_ptr().cast(),
                account.len() as u32,
                account.as_ptr().cast(),
                secret.len() as u32,
                secret.as_ptr().cast(),
                std::ptr::null_mut(),
            )
        };
        match status {
            0 => Ok(()),
            other => Err(format!("status {other}")),
        }
    }

    #[cfg(test)]
    pub fn delete(service: &str, account: &str) -> Result<(), i32> {
        let Some(item) = find(service, account)? else {
            return Ok(());
        };
        // SAFETY: a reference `find` was given to hold.
        unsafe {
            let status = SecKeychainItemDelete(item);
            CFRelease(item);
            match status {
                0 => Ok(()),
                other => Err(other),
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod store {
    const UNSUPPORTED: &str = "macOS Keychain is unsupported on this platform";

    pub fn exists(_service: &str, _account: &str) -> Result<bool, String> {
        Err(UNSUPPORTED.into())
    }

    pub fn read(_service: &str, _account: &str) -> Result<Option<Vec<u8>>, String> {
        Err(UNSUPPORTED.into())
    }

    pub fn add(_service: &str, _account: &str, _secret: &[u8]) -> Result<(), String> {
        Err(UNSUPPORTED.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_item_is_not_the_one_every_chromium_shares() {
        assert_eq!(
            item(),
            (
                "Orbit Browser Safe Storage".to_string(),
                "Orbit Browser".to_string()
            )
        );
        assert_ne!(SERVICE, OLD_SERVICE);
    }

    #[test]
    fn a_new_user_is_never_asked_about_the_old_key() {
        assert!(!old_key_wanted(false, false));
        assert!(!old_key_wanted(false, true));
    }

    #[test]
    fn a_used_profile_gets_its_key_once() {
        assert!(old_key_wanted(true, false));
        assert!(!old_key_wanted(true, true));
    }

    /// Makes, reads and deletes an item in the login keychain of whoever
    /// runs it, so it is run by hand:
    /// `cargo test -p orbit-browser keychain -- --ignored`.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "writes to the login keychain"]
    fn an_item_made_here_reads_back() {
        let service = format!("Orbit Browser Test Storage {}", std::process::id());
        let account = "Orbit Browser Test";
        assert_eq!(store::exists(&service, account), Ok(false));
        assert_eq!(store::read(&service, account), Ok(None));
        store::add(&service, account, b"a key").unwrap();
        assert_eq!(store::exists(&service, account), Ok(true));
        assert_eq!(store::read(&service, account), Ok(Some(b"a key".to_vec())));
        store::delete(&service, account).unwrap();
        assert_eq!(store::exists(&service, account), Ok(false));
    }
}
