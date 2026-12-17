//! Pointer Lock (`requestPointerLock`) for windowed Alloy browsers.
//!
//! Alloy browsers have no permission UI and CEF denies every
//! `on_show_permission_prompt` it is not told about, so a game's
//! `canvas.requestPointerLock()` was refused: the cursor stayed visible and
//! could leave the page, which then paused. Chromium's own native-window mouse
//! lock (cursor hidden, clipped to the view, Esc releases it) takes over once
//! the request is accepted. Only a prompt that asks for nothing but pointer
//! lock is accepted; the page still needs a user gesture to make the request,
//! and every other permission stays with the default (denied here).

use cef::{rc::Rc as _, *};

// cef_permission_request_types_t::CEF_PERMISSION_TYPE_POINTER_LOCK.
const PERMISSION_POINTER_LOCK: u32 = 1 << 17;

/// Whether a permission prompt is solely a pointer-lock request.
pub(crate) fn is_pointer_lock_only(requested_permissions: u32) -> bool {
    requested_permissions == PERMISSION_POINTER_LOCK
}

wrap_permission_handler! {
    pub(crate) struct GpuiCefWinPermissionHandler {
        unused: (),
    }

    impl PermissionHandler {
        fn on_show_permission_prompt(
            &self,
            _browser: Option<&mut Browser>,
            _prompt_id: u64,
            _requesting_origin: Option<&CefString>,
            requested_permissions: u32,
            callback: Option<&mut PermissionPromptCallback>,
        ) -> ::std::os::raw::c_int {
            let Some(callback) = callback else { return 0 };
            if !is_pointer_lock_only(requested_permissions) {
                return 0;
            }
            callback.cont(PermissionRequestResult::ACCEPT);
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_bare_pointer_lock_request_is_accepted() {
        assert!(is_pointer_lock_only(131072));
        assert!(!is_pointer_lock_only(131072 | 4)); // + camera
        assert!(!is_pointer_lock_only(4));
        assert!(!is_pointer_lock_only(0));
    }
}
