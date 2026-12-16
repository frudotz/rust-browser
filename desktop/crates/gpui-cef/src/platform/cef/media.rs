//! Camera, microphone and screen access: what a page is asking for, what it
//! is using, and the application's answers.
//!
//! Alloy-style browsers (the windowed page among them) have no permission UI
//! of their own, and CEF's default there is to deny every `getUserMedia`, so
//! without this no call site gets a camera or a microphone. Requests are
//! queued here instead, for the application to show and answer whenever the
//! user decides; CEF holds the page's promise until then.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

// The wrap_* macros name CEF's traits unqualified, as in `handlers`.
use cef::{rc::Rc as _, *};

use super::shared::Shared;
use crate::{MediaAccess, MediaPermissions, PermissionRequest};

// cef_media_access_permission_types_t: what `getUserMedia` and
// `getDisplayMedia` ask for.
const MEDIA_MICROPHONE: u32 = 1;
const MEDIA_CAMERA: u32 = 2;
const MEDIA_SCREEN_AUDIO: u32 = 4;
const MEDIA_SCREEN_VIDEO: u32 = 8;

// cef_permission_request_types_t.
const PROMPT_CAMERA: u32 = 4;
const PROMPT_CLIPBOARD: u32 = 16;
const PROMPT_LOCATION: u32 = 256;
const PROMPT_MICROPHONE: u32 = 4096;
const PROMPT_NOTIFICATIONS: u32 = 32768;
/// The rest, in words. Prompts for anything not here keep CEF's default.
const PROMPT_OTHERS: &[(u32, &str)] = &[
    (128, "use the fonts on this Mac"),
    (2048, "know when you are away"),
    (8192, "use MIDI devices"),
    (16384, "download several files"),
    (65536, "capture your keyboard"),
    (131072, "lock your pointer"),
    (524288, "open links of a kind"),
    (1048576, "use its data on other sites"),
    (8388608, "place windows on your screens"),
    (16777216, "edit files on this Mac"),
    (67108864, "reach devices on your network"),
];

/// The settings Chromium keeps a permission prompt's answer in. Each has to be
/// a content setting, not a website setting: setting those takes a different
/// call, and Chromium checks.
pub(crate) const REMEMBERED_SETTINGS: [ContentSettingTypes; 14] = [
    ContentSettingTypes::MEDIASTREAM_CAMERA,
    ContentSettingTypes::MEDIASTREAM_MIC,
    ContentSettingTypes::GEOLOCATION,
    ContentSettingTypes::NOTIFICATIONS,
    ContentSettingTypes::CLIPBOARD_READ_WRITE,
    ContentSettingTypes::MIDI_SYSEX,
    ContentSettingTypes::AUTOMATIC_DOWNLOADS,
    ContentSettingTypes::LOCAL_FONTS,
    ContentSettingTypes::IDLE_DETECTION,
    ContentSettingTypes::KEYBOARD_LOCK,
    ContentSettingTypes::POINTER_LOCK,
    ContentSettingTypes::WINDOW_MANAGEMENT,
    ContentSettingTypes::STORAGE_ACCESS,
    ContentSettingTypes::LOCAL_NETWORK,
];

/// How a queued request is answered: the two CEF paths take different
/// callbacks.
enum Answer {
    /// `OnRequestMediaAccessPermission`: grant all of `requested`, or none.
    Media {
        callback: MediaAccessCallback,
        requested: u32,
    },
    /// `OnShowPermissionPrompt`, which CEF can also take back on its own
    /// (`prompt_id`) when the page navigates away.
    Prompt {
        callback: PermissionPromptCallback,
        prompt_id: u64,
    },
    /// The application raised this itself, and looks after its own answer.
    Application,
}

struct Pending {
    request: PermissionRequest,
    answer: Answer,
}

/// One webview's media state.
pub(crate) struct MediaState {
    shared: Rc<Shared>,
    pending: RefCell<Vec<Pending>>,
    next_id: Cell<u64>,
    access: Cell<MediaAccess>,
}

impl MediaState {
    pub(crate) fn new(shared: Rc<Shared>) -> Rc<Self> {
        Rc::new(Self {
            shared,
            pending: RefCell::new(Vec::new()),
            next_id: Cell::new(1),
            access: Cell::new(MediaAccess::default()),
        })
    }

    pub(crate) fn requests(&self) -> Vec<PermissionRequest> {
        self.pending
            .borrow()
            .iter()
            .map(|pending| pending.request.clone())
            .collect()
    }

    pub(crate) fn access(&self) -> MediaAccess {
        self.access.get()
    }

    pub(crate) fn set_access(&self, access: MediaAccess) {
        if self.access.replace(access) != access {
            self.shared.mark_dirty();
        }
    }

    /// Answers request `id`. Unknown ids (already answered, or withdrawn by
    /// CEF) are ignored.
    pub(crate) fn answer(&self, id: u64, allow: bool) {
        let pending = {
            let mut queue = self.pending.borrow_mut();
            let Some(index) = queue.iter().position(|p| p.request.id == id) else {
                return;
            };
            queue.remove(index)
        };
        // Outside the borrow: CEF may call straight back into this handler.
        match pending.answer {
            Answer::Media {
                callback,
                requested,
            } => callback.cont(if allow { requested } else { 0 }),
            Answer::Prompt { callback, .. } => callback.cont(if allow {
                PermissionRequestResult::ACCEPT
            } else {
                PermissionRequestResult::DENY
            }),
            Answer::Application => {}
        }
        self.shared.mark_dirty();
    }

    /// Denies everything still waiting, for a closing webview: an unanswered
    /// callback leaves the page's promise pending forever.
    pub(crate) fn deny_all(&self) {
        let ids: Vec<u64> = self.pending.borrow().iter().map(|p| p.request.id).collect();
        for id in ids {
            self.answer(id, false);
        }
    }

    /// Queues a request CEF knows nothing about, so that it is shown and
    /// answered like the rest.
    pub(crate) fn ask(&self, origin: String, wants: MediaPermissions) -> u64 {
        self.queue(origin, wants, Answer::Application)
    }

    /// Takes back a request from [`Self::ask`] that nobody is waiting on any
    /// more.
    pub(crate) fn withdraw(&self, id: u64) {
        let mut queue = self.pending.borrow_mut();
        let before = queue.len();
        queue.retain(|pending| {
            pending.request.id != id || !matches!(pending.answer, Answer::Application)
        });
        if queue.len() != before {
            drop(queue);
            self.shared.mark_dirty();
        }
    }

    fn queue(&self, origin: String, wants: MediaPermissions, answer: Answer) -> u64 {
        let id = self.next_id.get();
        self.next_id.set(id + 1);
        log::debug!("{origin} asks for {wants:?} (request {id})");
        self.pending.borrow_mut().push(Pending {
            request: PermissionRequest { id, origin, wants },
            answer,
        });
        self.shared.mark_dirty();
        id
    }

    fn withdraw_prompt(&self, prompt_id: u64) {
        let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut *self.pending.borrow_mut())
            .into_iter()
            .partition(|pending| {
                matches!(pending.answer, Answer::Prompt { prompt_id: id, .. } if id == prompt_id)
            });
        *self.pending.borrow_mut() = kept;
        if !gone.is_empty() {
            self.shared.mark_dirty();
        }
        // Outside the borrow, as CEF may call back in as the callback goes.
        drop(gone);
    }
}

fn origin_text(origin: Option<&CefString>) -> String {
    origin.map(|origin| origin.to_string()).unwrap_or_default()
}

fn media_wants(requested: u32) -> MediaPermissions {
    MediaPermissions {
        camera: requested & MEDIA_CAMERA != 0,
        microphone: requested & MEDIA_MICROPHONE != 0,
        screen: requested & (MEDIA_SCREEN_VIDEO | MEDIA_SCREEN_AUDIO) != 0,
        ..Default::default()
    }
}

/// What a permission prompt is for. `None` for something this does not know
/// how to ask about, which then keeps CEF's default: Alloy style ignores it,
/// and the page never gets an answer.
fn prompt_wants(requested: u32) -> Option<MediaPermissions> {
    let named = PROMPT_CAMERA
        | PROMPT_CLIPBOARD
        | PROMPT_LOCATION
        | PROMPT_MICROPHONE
        | PROMPT_NOTIFICATIONS;
    let others = requested & !named;
    let other = PROMPT_OTHERS
        .iter()
        .find(|(bit, _)| others == *bit)
        .map(|(_, words)| *words);
    if requested == 0 || (others != 0 && other.is_none()) {
        return None;
    }
    Some(MediaPermissions {
        camera: requested & PROMPT_CAMERA != 0,
        microphone: requested & PROMPT_MICROPHONE != 0,
        screen: false,
        location: requested & PROMPT_LOCATION != 0,
        notifications: requested & PROMPT_NOTIFICATIONS != 0,
        clipboard: requested & PROMPT_CLIPBOARD != 0,
        other,
    })
}

wrap_permission_handler! {
    pub(crate) struct GpuiCefPermissionHandler {
        media: Rc<MediaState>,
    }

    impl PermissionHandler {
        fn on_request_media_access_permission(
            &self,
            _browser: Option<&mut Browser>,
            _frame: Option<&mut Frame>,
            requesting_origin: Option<&CefString>,
            requested_permissions: u32,
            callback: Option<&mut MediaAccessCallback>,
        ) -> ::std::os::raw::c_int {
            let Some(callback) = callback else { return 0 };
            self.media.queue(
                origin_text(requesting_origin),
                media_wants(requested_permissions),
                Answer::Media {
                    callback: callback.clone(),
                    requested: requested_permissions,
                },
            );
            1
        }

        fn on_show_permission_prompt(
            &self,
            _browser: Option<&mut Browser>,
            prompt_id: u64,
            requesting_origin: Option<&CefString>,
            requested_permissions: u32,
            callback: Option<&mut PermissionPromptCallback>,
        ) -> ::std::os::raw::c_int {
            let (Some(wants), Some(callback)) = (prompt_wants(requested_permissions), callback)
            else {
                return 0;
            };
            self.media.queue(
                origin_text(requesting_origin),
                wants,
                Answer::Prompt {
                    callback: callback.clone(),
                    prompt_id,
                },
            );
            1
        }

        fn on_dismiss_permission_prompt(
            &self,
            _browser: Option<&mut Browser>,
            prompt_id: u64,
            _result: PermissionRequestResult,
        ) {
            self.media.withdraw_prompt(prompt_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_asks_for_camera_and_microphone() {
        let wants = media_wants(MEDIA_CAMERA | MEDIA_MICROPHONE);
        assert!(wants.camera && wants.microphone && !wants.screen);
    }

    #[test]
    fn screen_sharing_counts_with_or_without_its_audio() {
        assert!(media_wants(MEDIA_SCREEN_VIDEO).screen);
        assert!(media_wants(MEDIA_SCREEN_VIDEO | MEDIA_SCREEN_AUDIO).screen);
    }

    #[test]
    fn prompts_say_what_they_are_for() {
        assert_eq!(
            prompt_wants(PROMPT_CAMERA | PROMPT_MICROPHONE),
            Some(MediaPermissions {
                camera: true,
                microphone: true,
                ..Default::default()
            })
        );
        assert_eq!(
            prompt_wants(PROMPT_NOTIFICATIONS),
            Some(MediaPermissions {
                notifications: true,
                ..Default::default()
            })
        );
        assert_eq!(
            prompt_wants(PROMPT_LOCATION).map(|wants| wants.location),
            Some(true)
        );
        assert_eq!(
            prompt_wants(8192).and_then(|wants| wants.other),
            Some("use MIDI devices")
        );
    }

    #[test]
    fn a_prompt_nobody_can_put_into_words_is_left_alone() {
        assert_eq!(prompt_wants(0), None);
        // Augmented reality is not one Orbit asks about.
        assert_eq!(prompt_wants(1), None);
        assert_eq!(prompt_wants(1 | PROMPT_CAMERA), None);
    }
}
