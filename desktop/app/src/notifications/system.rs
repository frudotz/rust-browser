//! Handing notifications to macOS.
//!
//! `UNUserNotificationCenter` first. It wants a signed app and may turn an
//! ad-hoc build away, so `NSUserNotificationCenter`, deprecated but not
//! fussy, stands by. Which one works is only known once macOS has answered.
//!
//! macOS calls back on threads of its own, so everything it reports comes back
//! over a channel, and everything here runs on the main thread. gpui has a
//! notification API of its own over the same center and would set its own
//! delegate: Orbit does not use it, as it cannot say whether a notification got
//! through, which is what the fallback goes by.

use futures::channel::mpsc::UnboundedSender;

use super::{Center, SystemNotice};

/// What macOS reports back.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub enum SystemEvent {
    /// Which center to use, after asking for authorization.
    Decided(Center),
    Shown(String),
    Failed(String),
    Clicked(String),
}

pub type Events = UnboundedSender<SystemEvent>;

#[cfg(target_os = "macos")]
pub use macos::{ask, post, remove, start};

#[cfg(not(target_os = "macos"))]
pub use other::{ask, post, remove, start};

#[cfg(not(target_os = "macos"))]
mod other {
    use super::{Center, Events, SystemEvent, SystemNotice};

    pub fn start(_events: Events) {}

    pub fn ask(events: Events) {
        events
            .unbounded_send(SystemEvent::Decided(Center::None))
            .ok();
    }

    pub fn post(_center: Center, notice: &SystemNotice, events: Events) {
        log::warn!("system notifications are unsupported on this platform");
        events
            .unbounded_send(SystemEvent::Failed(notice.id.clone()))
            .ok();
    }

    pub fn remove(_center: Center, _id: &str) {}
}

#[cfg(target_os = "macos")]
#[allow(deprecated)] // NSUserNotification, which is the whole point of the fallback.
mod macos {
    use block2::RcBlock;
    use objc2::{
        define_class, msg_send, rc::Retained, runtime::Bool, runtime::ProtocolObject, AnyThread,
        DefinedClass,
    };
    use objc2_foundation::{
        NSArray, NSBundle, NSError, NSObject, NSObjectProtocol, NSString, NSUserNotification,
        NSUserNotificationCenter, NSUserNotificationCenterDelegate,
        NSUserNotificationDefaultSoundName,
    };
    use objc2_user_notifications::{
        UNAuthorizationOptions, UNMutableNotificationContent, UNNotification,
        UNNotificationDefaultActionIdentifier, UNNotificationPresentationOptions,
        UNNotificationRequest, UNNotificationResponse, UNNotificationSound,
        UNUserNotificationCenter, UNUserNotificationCenterDelegate,
    };

    use super::{Center, Events, SystemEvent, SystemNotice};

    struct Ivars {
        events: Events,
    }

    define_class!(
        // SAFETY: NSObject has no subclassing requirements, and this has no Drop.
        #[unsafe(super(NSObject))]
        #[ivars = Ivars]
        struct Delegate;

        unsafe impl NSObjectProtocol for Delegate {}

        unsafe impl UNUserNotificationCenterDelegate for Delegate {
            #[unsafe(method(userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:))]
            fn did_receive_response(
                &self,
                _center: &UNUserNotificationCenter,
                response: &UNNotificationResponse,
                completion: &block2::DynBlock<dyn Fn()>,
            ) {
                let action = response.actionIdentifier();
                // SAFETY: an immutable constant of the framework.
                if &*action == unsafe { UNNotificationDefaultActionIdentifier } {
                    let id = response.notification().request().identifier();
                    self.send(SystemEvent::Clicked(id.to_string()));
                }
                completion.call(());
            }

            // Without this macOS shows nothing while Orbit is frontmost, and
            // the tab that notified may well be behind another.
            #[unsafe(method(userNotificationCenter:willPresentNotification:withCompletionHandler:))]
            fn will_present(
                &self,
                _center: &UNUserNotificationCenter,
                _notification: &UNNotification,
                completion: &block2::DynBlock<dyn Fn(UNNotificationPresentationOptions)>,
            ) {
                completion.call((UNNotificationPresentationOptions::Banner
                    | UNNotificationPresentationOptions::List
                    | UNNotificationPresentationOptions::Sound,));
            }
        }

        unsafe impl NSUserNotificationCenterDelegate for Delegate {
            #[unsafe(method(userNotificationCenter:didActivateNotification:))]
            fn did_activate(
                &self,
                _center: &NSUserNotificationCenter,
                notification: &NSUserNotification,
            ) {
                if let Some(id) = notification.identifier() {
                    self.send(SystemEvent::Clicked(id.to_string()));
                }
            }

            #[unsafe(method(userNotificationCenter:shouldPresentNotification:))]
            fn should_present(
                &self,
                _center: &NSUserNotificationCenter,
                _notification: &NSUserNotification,
            ) -> bool {
                true
            }
        }
    );

    impl Delegate {
        fn new(events: Events) -> Retained<Self> {
            let this = Self::alloc().set_ivars(Ivars { events });
            // SAFETY: NSObject's init is its designated initializer.
            unsafe { msg_send![super(this), init] }
        }

        fn send(&self, event: SystemEvent) {
            self.ivars().events.unbounded_send(event).ok();
        }
    }

    /// Both centers raise an exception that takes the process down when
    /// there is no app bundle around it, as under `cargo run`.
    fn in_a_bundle() -> bool {
        NSBundle::mainBundle().bundleIdentifier().is_some()
    }

    /// Listens for clicks, including one that launched the app. Asks macOS
    /// for nothing yet.
    pub fn start(events: Events) {
        if !in_a_bundle() {
            log::info!("no notifications: not running from an app bundle");
            return;
        }
        let delegate = Delegate::new(events);
        UNUserNotificationCenter::currentNotificationCenter()
            .setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        // SAFETY: the delegate lives for as long as the app does, see below.
        unsafe {
            NSUserNotificationCenter::defaultUserNotificationCenter()
                .setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        }
        // Both centers hold their delegate weakly, and it is needed until quit.
        std::mem::forget(delegate);
    }

    /// Requests authorization, which shows macOS's own prompt the first time.
    pub fn ask(events: Events) {
        if !in_a_bundle() {
            events
                .unbounded_send(SystemEvent::Decided(Center::None))
                .ok();
            return;
        }
        let completion = RcBlock::new(move |granted: Bool, error: *mut NSError| {
            // SAFETY: when not null, a valid error for the length of this call.
            let error = unsafe { error.as_ref() };
            if let Some(error) = error {
                log::warn!(
                    "macOS would not authorize notifications: {}",
                    error.localizedDescription()
                );
            }
            let center = Center::after_asking(granted.as_bool(), error.is_some());
            events.unbounded_send(SystemEvent::Decided(center)).ok();
        });
        UNUserNotificationCenter::currentNotificationCenter()
            .requestAuthorizationWithOptions_completionHandler(
                UNAuthorizationOptions::Alert | UNAuthorizationOptions::Sound,
                &completion,
            );
    }

    pub fn post(center: Center, notice: &SystemNotice, events: Events) {
        match center {
            Center::Modern => post_modern(notice, events),
            Center::Legacy => {
                post_legacy(notice);
                events
                    .unbounded_send(SystemEvent::Shown(notice.id.clone()))
                    .ok();
            }
            Center::None => {
                events
                    .unbounded_send(SystemEvent::Failed(notice.id.clone()))
                    .ok();
            }
        }
    }

    fn post_modern(notice: &SystemNotice, events: Events) {
        let content = UNMutableNotificationContent::new();
        content.setTitle(&NSString::from_str(&notice.title));
        content.setSubtitle(&NSString::from_str(&notice.site));
        content.setBody(&NSString::from_str(&notice.body));
        content.setThreadIdentifier(&NSString::from_str(&notice.group));
        if !notice.silent {
            content.setSound(Some(&UNNotificationSound::defaultSound()));
        }
        // No trigger means now. The same identifier replaces what is showing.
        let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
            &NSString::from_str(&notice.id),
            &content,
            None,
        );
        let id = notice.id.clone();
        let completion = RcBlock::new(move |error: *mut NSError| {
            // SAFETY: when not null, a valid error for the length of this call.
            let event = match unsafe { error.as_ref() } {
                Some(error) => {
                    log::warn!(
                        "macOS would not show a notification: {}",
                        error.localizedDescription()
                    );
                    SystemEvent::Failed(id.clone())
                }
                None => SystemEvent::Shown(id.clone()),
            };
            events.unbounded_send(event).ok();
        });
        UNUserNotificationCenter::currentNotificationCenter()
            .addNotificationRequest_withCompletionHandler(&request, Some(&completion));
    }

    fn post_legacy(notice: &SystemNotice) {
        let notification = NSUserNotification::new();
        notification.setTitle(Some(&NSString::from_str(&notice.title)));
        notification.setSubtitle(Some(&NSString::from_str(&notice.site)));
        notification.setInformativeText(Some(&NSString::from_str(&notice.body)));
        notification.setIdentifier(Some(&NSString::from_str(&notice.id)));
        if !notice.silent {
            // SAFETY: an immutable constant of the framework.
            notification.setSoundName(Some(unsafe { NSUserNotificationDefaultSoundName }));
        }
        NSUserNotificationCenter::defaultUserNotificationCenter()
            .deliverNotification(&notification);
    }

    /// Takes a notification back off the screen.
    pub fn remove(center: Center, id: &str) {
        match center {
            Center::Modern => {
                let ids = NSArray::from_retained_slice(&[NSString::from_str(id)]);
                UNUserNotificationCenter::currentNotificationCenter()
                    .removeDeliveredNotificationsWithIdentifiers(&ids);
            }
            Center::Legacy => {
                let center = NSUserNotificationCenter::defaultUserNotificationCenter();
                let wanted = NSString::from_str(id);
                for notification in center.deliveredNotifications().to_vec() {
                    if notification.identifier().as_deref() == Some(&*wanted) {
                        center.removeDeliveredNotification(&notification);
                    }
                }
            }
            Center::None => {}
        }
    }
}
