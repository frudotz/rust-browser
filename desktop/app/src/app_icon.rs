//! The app's icon, in the colors someone picked in Settings.
//!
//! They are all the same pixel drawing, on a ground of its own for each and
//! in the outline macOS gives an icon: the Dock shows what it is handed, so
//! one without that outline would stand there with square pixel corners.
//! Dark ones first, then light. The first is the one the app bundle
//! carries (`xtask` makes its .icns from the same file).
//!
//! The choice goes two places. The Dock is handed it each time the browser
//! starts, which lasts until it quits. And it is kept on the bundle the way
//! Finder keeps an icon pasted into Get Info, so the Dock, Finder and
//! Spotlight show it while the browser is not running too. That one sits
//! beside `Contents`, not in it: nothing the signature seals changes, the
//! app launches and updates as before, and only `codesign --verify --strict`
//! minds the extra file. An update brings a bundle without it, and the next
//! start puts it back.

/// One icon to choose: its id in `settings.json`, the name Settings shows,
/// and the drawing.
pub struct AppIcon {
    pub id: &'static str,
    pub name: &'static str,
    pub svg: &'static str,
}

macro_rules! icons {
    ($(($id:literal, $name:literal)),* $(,)?) => {
        &[$(AppIcon {
            id: $id,
            name: $name,
            svg: include_str!(concat!("../assets/app-icons/", $id, ".svg")),
        }),*]
    };
}

/// Every icon, the bundle's own first.
pub const ICONS: &[AppIcon] = icons![
    ("mono", "Mono"),
    ("pixel-color", "Pixel Color"),
    ("cyber", "Cyber"),
    ("ocean", "Ocean"),
    ("ember", "Ember"),
    ("vapor", "Vapor"),
    ("mono-light", "Mono Light"),
    ("candy", "Candy"),
    ("amber", "Amber"),
    ("ice", "Ice"),
    ("dawn", "Dawn"),
];

/// The icon the app bundle has.
pub const DEFAULT: &str = ICONS[0].id;

pub fn find(id: &str) -> Option<&'static AppIcon> {
    ICONS.iter().find(|icon| icon.id == id)
}

/// The file an icon is served as to the browser's own pages.
pub fn page_file(id: &str) -> String {
    format!("app-icon-{id}.svg")
}

/// Shows the chosen icon on the Dock, and keeps it on the bundle for when
/// the browser is closed. From the main thread only.
pub fn apply(id: &str) {
    // The bundle's own icon is sharper than a drawing scaled by the Dock,
    // and is what a build without a bundle falls back to as well.
    let icon = find(id).filter(|icon| icon.id != DEFAULT);
    if !native::set_dock_icon(icon.map(|icon| icon.svg.as_bytes())) {
        log::warn!("could not show the {id} icon on the Dock");
    }
    kept::keep(icon);
}

/// The icon on the bundle itself, which is what shows while the browser is
/// not running.
mod kept {
    use std::{
        path::{Path, PathBuf},
        sync::Mutex,
    };

    use super::{native, AppIcon};

    /// The last icon asked for, `None` for the bundle's own.
    static WANTED: Mutex<Option<&'static AppIcon>> = Mutex::new(None);
    /// Held while the bundle is written, so two changes in a row end with
    /// the later one.
    static WRITING: Mutex<()> = Mutex::new(());

    /// The bundle this runs from, if it runs from one.
    fn bundle() -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        let bundle = exe.ancestors().nth(3)?;
        (bundle.extension()? == "app").then(|| bundle.to_path_buf())
    }

    /// Whether the bundle already shows what is wanted, going by the icon
    /// `marked` says this app last put there. With none of ours there and
    /// none wanted there is nothing to do, which also leaves alone an icon
    /// someone pasted in Finder themselves.
    pub(super) fn settled(marked: Option<&str>, wanted: Option<&str>) -> bool {
        marked == wanted
    }

    /// Makes the bundle show `icon` from now on, `None` for its own. Returns
    /// at once: writing an icon takes about half a second, so that happens
    /// on a thread of its own, and only when the bundle shows another.
    pub fn keep(icon: Option<&'static AppIcon>) {
        let Some(bundle) = bundle() else {
            return;
        };
        *WANTED.lock().unwrap_or_else(|e| e.into_inner()) = icon;
        if settled(native::marked(&bundle).as_deref(), icon.map(|icon| icon.id)) {
            return;
        }
        let spawned = std::thread::Builder::new()
            .name("app-icon".into())
            .spawn(move || write(&bundle));
        if let Err(error) = spawned {
            log::warn!("could not keep the app icon: {error}");
        }
    }

    fn write(bundle: &Path) {
        let _one_at_a_time = WRITING.lock().unwrap_or_else(|e| e.into_inner());
        let icon = *WANTED.lock().unwrap_or_else(|e| e.into_inner());
        if settled(native::marked(bundle).as_deref(), icon.map(|icon| icon.id)) {
            return;
        }
        // Fails where the bundle cannot be written: on a disk image, or
        // installed by another user. The Dock still has it while running.
        if !native::set_bundle_icon(bundle, icon) {
            log::warn!("could not keep the app icon on {}", bundle.display());
        }
    }
}

#[cfg(target_os = "macos")]
mod native {
    use std::{
        ffi::{CStr, CString},
        os::unix::ffi::OsStrExt,
        path::Path,
    };

    use objc2::{
        msg_send,
        runtime::{AnyClass, AnyObject},
    };
    use objc2_foundation::NSString;

    use super::AppIcon;

    /// Puts an SVG on the Dock, or with `None` the bundle's icon back.
    pub fn set_dock_icon(svg: Option<&[u8]>) -> bool {
        // SAFETY: plain AppKit calls on the main thread. The data object
        // copies the bytes, the image keeps the data, and the application
        // keeps the image; the ones made here are released when done with.
        unsafe {
            let Some(app_class) = AnyClass::get(c"NSApplication") else {
                return false;
            };
            let app: *mut AnyObject = msg_send![app_class, sharedApplication];
            let Some(app) = app.as_ref() else {
                return false;
            };
            let Some(svg) = svg else {
                let none: *mut AnyObject = std::ptr::null_mut();
                let _: () = msg_send![app, setApplicationIconImage: none];
                return true;
            };
            let Some(image) = image(svg) else {
                return false;
            };
            let _: () = msg_send![app, setApplicationIconImage: image];
            let _: () = msg_send![image, release];
            true
        }
    }

    /// An image of an SVG, for the caller to release.
    ///
    /// SAFETY: inside an autorelease pool, which the main thread has.
    unsafe fn image(svg: &[u8]) -> Option<*mut AnyObject> {
        let data_class = AnyClass::get(c"NSData")?;
        let image_class = AnyClass::get(c"NSImage")?;
        let data: *mut AnyObject = msg_send![
            data_class,
            dataWithBytes: svg.as_ptr().cast::<std::ffi::c_void>(),
            length: svg.len(),
        ];
        let image: *mut AnyObject = msg_send![image_class, alloc];
        let image: *mut AnyObject = msg_send![image, initWithData: data];
        image.as_ref()?;
        let valid: bool = msg_send![image, isValid];
        if !valid {
            let _: () = msg_send![image, release];
            return None;
        }
        Some(image)
    }

    /// Finder keeps a custom icon in a file of this name inside the folder.
    const ICON_FILE: &str = "Icon\r";
    /// On that file: the id of the icon in it, when this app put it there.
    const MARK: &CStr = c"com.browsewithorbit.app-icon";

    fn icon_file(bundle: &Path) -> Option<CString> {
        CString::new(bundle.join(ICON_FILE).as_os_str().as_bytes()).ok()
    }

    /// The id of the icon this app last put on the bundle, if the bundle
    /// still has it.
    pub fn marked(bundle: &Path) -> Option<String> {
        let file = icon_file(bundle)?;
        let mut id = [0u8; 64];
        // SAFETY: both strings end in a nul, and no more than the buffer
        // holds is written to it.
        let length = unsafe {
            libc::getxattr(
                file.as_ptr(),
                MARK.as_ptr(),
                id.as_mut_ptr().cast(),
                id.len(),
                0,
                0,
            )
        };
        let id = id.get(..usize::try_from(length).ok()?)?;
        Some(std::str::from_utf8(id).ok()?.to_string())
    }

    /// Gives the bundle an icon as Finder's Get Info would, or with `None`
    /// takes that away so its own shows again. From any thread.
    pub fn set_bundle_icon(bundle: &Path, icon: Option<&AppIcon>) -> bool {
        let Some(path) = bundle.to_str() else {
            return false;
        };
        let set = objc2::rc::autoreleasepool(|_| {
            // SAFETY: AppKit calls that are fine off the main thread, in a
            // pool of their own. The image made here is released here.
            unsafe {
                let Some(workspace_class) = AnyClass::get(c"NSWorkspace") else {
                    return false;
                };
                let workspace: *mut AnyObject = msg_send![workspace_class, sharedWorkspace];
                let Some(workspace) = workspace.as_ref() else {
                    return false;
                };
                let image = match icon {
                    Some(icon) => match image(icon.svg.as_bytes()) {
                        Some(image) => image,
                        None => return false,
                    },
                    None => std::ptr::null_mut(),
                };
                let path = NSString::from_str(path);
                let set: bool =
                    msg_send![workspace, setIcon: image, forFile: &*path, options: 0usize];
                if !image.is_null() {
                    let _: () = msg_send![image, release];
                }
                set
            }
        });
        if !set {
            return false;
        }
        let (Some(icon), Some(file)) = (icon, icon_file(bundle)) else {
            return true;
        };
        // SAFETY: both strings end in a nul, and the id is as long as said.
        let marked = unsafe {
            libc::setxattr(
                file.as_ptr(),
                MARK.as_ptr(),
                icon.id.as_ptr().cast(),
                icon.id.len(),
                0,
                0,
            )
        };
        // Unmarked, it would be written again at each start and never be
        // taken away again.
        marked == 0
    }
}

#[cfg(not(target_os = "macos"))]
mod native {
    use std::path::Path;

    use super::AppIcon;

    pub fn set_dock_icon(_: Option<&[u8]>) -> bool {
        false
    }

    pub fn marked(_: &Path) -> Option<String> {
        None
    }

    pub fn set_bundle_icon(_: &Path, _: Option<&AppIcon>) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_icon_is_a_drawing_with_its_own_id() {
        for (index, icon) in ICONS.iter().enumerate() {
            assert!(icon.svg.starts_with("<svg "), "{}", icon.id);
            // They go out as page files, where `{{` marks a placeholder.
            assert!(!icon.svg.contains("{{"), "{}", icon.id);
            assert!(ICONS[..index].iter().all(|other| other.id != icon.id));
        }
        assert!(find(DEFAULT).is_some());
        assert!(find("no-such-icon").is_none());
    }

    #[test]
    fn the_bundle_is_only_written_when_it_shows_another_icon() {
        // Its own icon wanted and none of ours there, which is also how an
        // icon someone pasted in Finder looks: left alone.
        assert!(kept::settled(None, None));
        assert!(kept::settled(Some("cyber"), Some("cyber")));
        assert!(!kept::settled(None, Some("cyber")));
        assert!(!kept::settled(Some("cyber"), Some("ocean")));
        // Back to the bundle's own: ours is taken away.
        assert!(!kept::settled(Some("cyber"), None));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn an_icon_kept_on_a_bundle_is_marked_and_can_be_taken_away() {
        let bundle = std::env::temp_dir().join(format!("orbit-icon-{}.app", std::process::id()));
        let _ = std::fs::remove_dir_all(&bundle);
        std::fs::create_dir_all(bundle.join("Contents")).unwrap();
        assert_eq!(native::marked(&bundle), None);

        let icon = find("cyber").unwrap();
        assert!(native::set_bundle_icon(&bundle, Some(icon)));
        assert_eq!(native::marked(&bundle).as_deref(), Some("cyber"));
        assert!(bundle.join("Icon\r").exists());

        assert!(native::set_bundle_icon(&bundle, None));
        assert_eq!(native::marked(&bundle), None);
        assert!(!bundle.join("Icon\r").exists());
        std::fs::remove_dir_all(&bundle).unwrap();
    }
}
