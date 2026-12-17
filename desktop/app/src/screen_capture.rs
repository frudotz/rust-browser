//! What macOS has to offer for sharing: screens, windows and small pictures of
//! them. What this reports is shown in the picker, and the id of what was
//! picked goes to Chromium, which does the capturing itself.

/// Windows smaller than this are palettes and helpers, not something to share.
const MIN_WINDOW_WIDTH: f64 = 120.;
const MIN_WINDOW_HEIGHT: f64 = 80.;
/// Below this an untitled window is more likely a helper than an app's main
/// window. macOS lists plenty of those.
const MIN_UNTITLED_WIDTH: f64 = 320.;
const MIN_UNTITLED_HEIGHT: f64 = 240.;
/// How big a thumbnail is, at most.
pub const THUMBNAIL_WIDTH: u32 = 320;
pub const THUMBNAIL_HEIGHT: u32 = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    /// A `CGDirectDisplayID`.
    Screen(u32),
    /// A `CGWindowID`.
    Window(u32),
}

impl SourceKind {
    /// The source in the form Chromium's `DesktopMediaID::Parse` reads, which
    /// is what `chromeMediaSourceId` is handed to.
    pub fn media_id(self) -> String {
        match self {
            Self::Screen(id) => format!("screen:{id}:0"),
            Self::Window(id) => format!("window:{id}:0"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub kind: SourceKind,
    pub name: String,
}

/// A window as macOS lists it.
#[derive(Clone, Debug, Default)]
pub struct ListedWindow {
    pub id: u32,
    pub owner: String,
    pub title: String,
    pub layer: i64,
    pub alpha: f64,
    pub width: f64,
    pub height: f64,
}

/// A small picture in the pixel order gpui draws: BGRA, row by row.
pub struct Thumbnail {
    pub width: u32,
    pub height: u32,
    pub bgra: Vec<u8>,
}

/// Picks out what a person would call a window. Layer 0 is where ordinary
/// windows live: the menu bar, the Dock and Orbit's own panels are above it.
pub fn shareable_windows(windows: Vec<ListedWindow>) -> Vec<Source> {
    windows
        .into_iter()
        .filter(|window| {
            let big_enough = if window.title.is_empty() {
                window.width >= MIN_UNTITLED_WIDTH && window.height >= MIN_UNTITLED_HEIGHT
            } else {
                window.width >= MIN_WINDOW_WIDTH && window.height >= MIN_WINDOW_HEIGHT
            };
            window.layer == 0 && window.alpha > 0. && !window.owner.is_empty() && big_enough
        })
        .map(|window| Source {
            kind: SourceKind::Window(window.id),
            name: if window.title.is_empty() {
                window.owner
            } else {
                format!("{}: {}", window.owner, window.title)
            },
        })
        .collect()
}

/// The size to draw a `width` by `height` picture at, keeping its shape.
pub fn thumbnail_size(width: u32, height: u32) -> Option<(u32, u32)> {
    if width == 0 || height == 0 {
        return None;
    }
    let scale = (f64::from(THUMBNAIL_WIDTH) / f64::from(width))
        .min(f64::from(THUMBNAIL_HEIGHT) / f64::from(height))
        .min(1.);
    let fitted = |side: u32| ((f64::from(side) * scale).round() as u32).max(1);
    Some((fitted(width), fitted(height)))
}

#[cfg(target_os = "macos")]
pub use macos::{has_access, request_access, sources, thumbnail};

#[cfg(not(target_os = "macos"))]
pub use other::{has_access, request_access, sources, thumbnail};

#[cfg(not(target_os = "macos"))]
mod other {
    use super::{Source, SourceKind, Thumbnail};

    pub fn has_access() -> bool {
        false
    }
    pub fn request_access() {}
    pub fn sources() -> Vec<Source> {
        Vec::new()
    }
    pub fn thumbnail(_kind: SourceKind) -> Option<Thumbnail> {
        None
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::{collections::HashMap, ffi::c_void, mem::transmute};

    use core_foundation::{
        array::{CFArray, CFArrayRef},
        base::{CFType, TCFType},
        dictionary::CFDictionary,
        number::CFNumber,
        string::{CFString, CFStringRef},
    };
    use objc2::{msg_send, runtime::AnyClass, runtime::AnyObject};
    use objc2_foundation::NSString;

    use super::{shareable_windows, thumbnail_size, ListedWindow, Source, SourceKind, Thumbnail};

    type Image = *const c_void;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Rect {
        x: f64,
        y: f64,
        width: f64,
        height: f64,
    }

    /// `CGRectNull`: for a window's picture, as big as the window is.
    const NULL_RECT: Rect = Rect {
        x: f64::INFINITY,
        y: f64::INFINITY,
        width: 0.,
        height: 0.,
    };

    // CGWindowListOption.
    const ON_SCREEN_ONLY: u32 = 1 << 0;
    const EXCLUDE_DESKTOP_ELEMENTS: u32 = 1 << 4;
    const INCLUDING_WINDOW: u32 = 1 << 3;
    // CGWindowImageOption.
    const BOUNDS_IGNORE_FRAMING: u32 = 1 << 0;
    const NOMINAL_RESOLUTION: u32 = 1 << 4;
    // kCGImageAlphaPremultipliedFirst | kCGBitmapByteOrder32Little: BGRA.
    const BITMAP_BGRA: u32 = 2 | (2 << 12);

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGPreflightScreenCaptureAccess() -> bool;
        fn CGRequestScreenCaptureAccess() -> bool;
        fn CGGetActiveDisplayList(max: u32, displays: *mut u32, count: *mut u32) -> i32;
        fn CGMainDisplayID() -> u32;
        fn CGWindowListCopyWindowInfo(option: u32, relative_to: u32) -> CFArrayRef;
        fn CGImageGetWidth(image: Image) -> usize;
        fn CGImageGetHeight(image: Image) -> usize;
        fn CGImageRelease(image: Image);
        fn CGColorSpaceCreateDeviceRGB() -> *mut c_void;
        fn CGColorSpaceRelease(space: *mut c_void);
        fn CGBitmapContextCreate(
            data: *mut c_void,
            width: usize,
            height: usize,
            bits_per_component: usize,
            bytes_per_row: usize,
            space: *mut c_void,
            bitmap_info: u32,
        ) -> *mut c_void;
        fn CGContextDrawImage(context: *mut c_void, rect: Rect, image: Image);
        fn CGContextRelease(context: *mut c_void);

        static kCGWindowNumber: CFStringRef;
        static kCGWindowOwnerName: CFStringRef;
        static kCGWindowName: CFStringRef;
        static kCGWindowLayer: CFStringRef;
        static kCGWindowAlpha: CFStringRef;
        static kCGWindowBounds: CFStringRef;
    }

    /// Whether macOS lets Orbit see the screen (Screen Recording, in Privacy &
    /// Security). Without it window titles are missing and pictures are
    /// blank, and Chromium's capture gets no real frames.
    pub fn has_access() -> bool {
        // SAFETY: takes nothing and only reads this app's own permission.
        unsafe { CGPreflightScreenCaptureAccess() }
    }

    /// Puts Orbit on the Screen Recording list, with macOS's prompt the first
    /// time. A yes only takes effect after Orbit restarts.
    pub fn request_access() {
        // SAFETY: as `has_access`.
        let granted = unsafe { CGRequestScreenCaptureAccess() };
        log::info!("screen recording access requested: {granted}");
    }

    pub fn sources() -> Vec<Source> {
        let mut sources = screens();
        sources.extend(shareable_windows(listed_windows()));
        sources
    }

    fn screens() -> Vec<Source> {
        let mut ids = [0u32; 16];
        let mut count = 0u32;
        // SAFETY: the buffer holds as many ids as it says, and `count` outlives
        // the call.
        let status =
            unsafe { CGGetActiveDisplayList(ids.len() as u32, ids.as_mut_ptr(), &mut count) };
        if status != 0 {
            log::warn!("could not list the screens: {status}");
            return Vec::new();
        }
        let names = screen_names();
        // SAFETY: takes nothing.
        let main = unsafe { CGMainDisplayID() };
        let mut ids = ids[..(count as usize).min(ids.len())].to_vec();
        ids.sort_by_key(|id| *id != main);
        ids.iter()
            .enumerate()
            .map(|(index, id)| Source {
                kind: SourceKind::Screen(*id),
                name: names
                    .get(id)
                    .cloned()
                    .unwrap_or_else(|| format!("Screen {}", index + 1)),
            })
            .collect()
    }

    /// What each screen is called in System Settings. Main thread only, as
    /// everything in AppKit.
    fn screen_names() -> HashMap<u32, String> {
        let mut names = HashMap::new();
        let Some(class) = AnyClass::get(c"NSScreen") else {
            return names;
        };
        let key = NSString::from_str("NSScreenNumber");
        // SAFETY: documented NSScreen and collection messages on the main
        // thread, with each result checked before it is used. `localizedName`
        // is there from macOS 10.15, which CEF requires anyway.
        unsafe {
            let screens: *mut AnyObject = msg_send![class, screens];
            let Some(screens) = screens.as_ref() else {
                return names;
            };
            let count: usize = msg_send![screens, count];
            for index in 0..count {
                let screen: *mut AnyObject = msg_send![screens, objectAtIndex: index];
                let Some(screen) = screen.as_ref() else {
                    continue;
                };
                let description: *mut AnyObject = msg_send![screen, deviceDescription];
                let Some(description) = description.as_ref() else {
                    continue;
                };
                let number: *mut AnyObject = msg_send![description, objectForKey: &*key];
                let Some(number) = number.as_ref() else {
                    continue;
                };
                let id: u32 = msg_send![number, unsignedIntValue];
                let name: *mut NSString = msg_send![screen, localizedName];
                if let Some(name) = name.as_ref() {
                    names.insert(id, name.to_string());
                }
            }
        }
        names
    }

    fn listed_windows() -> Vec<ListedWindow> {
        // SAFETY: returns an owned array or null, checked below.
        let list =
            unsafe { CGWindowListCopyWindowInfo(ON_SCREEN_ONLY | EXCLUDE_DESKTOP_ELEMENTS, 0) };
        if list.is_null() {
            return Vec::new();
        }
        // SAFETY: not null, and the Copy in the name makes it ours to release.
        let list: CFArray<CFDictionary<CFString, CFType>> =
            unsafe { TCFType::wrap_under_create_rule(list) };
        list.iter().map(|info| listed_window(&info)).collect()
    }

    fn listed_window(info: &CFDictionary<CFString, CFType>) -> ListedWindow {
        // SAFETY: CoreGraphics's constants, there for the life of the process.
        let key = |name: &CFStringRef| unsafe { CFString::wrap_under_get_rule(*name) };
        let number = |name: &CFStringRef| {
            info.find(key(name))
                .and_then(|value| value.downcast::<CFNumber>())
        };
        let text = |name: &CFStringRef| {
            info.find(key(name))
                .and_then(|value| value.downcast::<CFString>())
                .map(|text| text.to_string())
                .unwrap_or_default()
        };
        // SAFETY: as above.
        let (id, owner, title, layer, alpha, bounds) = unsafe {
            (
                &kCGWindowNumber,
                &kCGWindowOwnerName,
                &kCGWindowName,
                &kCGWindowLayer,
                &kCGWindowAlpha,
                &kCGWindowBounds,
            )
        };
        let side = |name: &'static str| {
            let bounds = info.find(key(bounds))?;
            if !bounds.instance_of::<CFDictionary>() {
                return None;
            }
            // SAFETY: just checked to be a dictionary, and this holds its own
            // reference. macOS keys it by string, with numbers for values.
            let bounds: CFDictionary<CFString, CFType> =
                unsafe { TCFType::wrap_under_get_rule(bounds.as_CFTypeRef().cast()) };
            let side = bounds.find(CFString::from_static_string(name))?;
            side.downcast::<CFNumber>()?.to_f64()
        };
        ListedWindow {
            id: number(id).and_then(|id| id.to_i64()).unwrap_or(0) as u32,
            owner: text(owner),
            title: text(title),
            layer: number(layer).and_then(|layer| layer.to_i64()).unwrap_or(-1),
            alpha: number(alpha).and_then(|alpha| alpha.to_f64()).unwrap_or(0.),
            width: side("Width").unwrap_or(0.),
            height: side("Height").unwrap_or(0.),
        }
    }

    /// Looks a function up as the app runs. Apple has been retiring these two
    /// in favor of ScreenCaptureKit: linked directly, one going away would
    /// stop Orbit launching, where this only costs the pictures.
    fn system_function(name: &std::ffi::CStr) -> Option<*mut c_void> {
        // SAFETY: a plain lookup with a terminated name.
        let found = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) };
        (!found.is_null()).then_some(found)
    }

    /// A small picture of `kind`. Takes a moment: not for the main thread.
    pub fn thumbnail(kind: SourceKind) -> Option<Thumbnail> {
        let image = match kind {
            SourceKind::Screen(id) => {
                let create = system_function(c"CGDisplayCreateImage")?;
                // SAFETY: the signature CoreGraphics documents.
                let create: unsafe extern "C" fn(u32) -> Image = unsafe { transmute(create) };
                // SAFETY: any id is safe to ask about; a bad one returns null.
                unsafe { create(id) }
            }
            SourceKind::Window(id) => {
                let create = system_function(c"CGWindowListCreateImage")?;
                // SAFETY: the signature CoreGraphics documents.
                let create: unsafe extern "C" fn(Rect, u32, u32, u32) -> Image =
                    unsafe { transmute(create) };
                // SAFETY: as above.
                unsafe {
                    create(
                        NULL_RECT,
                        INCLUDING_WINDOW,
                        id,
                        BOUNDS_IGNORE_FRAMING | NOMINAL_RESOLUTION,
                    )
                }
            }
        };
        if image.is_null() {
            return None;
        }
        let thumbnail = shrink(image);
        // SAFETY: `create` made it ours, and it is used no more.
        unsafe { CGImageRelease(image) };
        thumbnail
    }

    fn shrink(image: Image) -> Option<Thumbnail> {
        // SAFETY: `image` is valid, and the context is given a buffer of
        // exactly the size it is told, which outlives it.
        unsafe {
            let (width, height) = thumbnail_size(
                u32::try_from(CGImageGetWidth(image)).ok()?,
                u32::try_from(CGImageGetHeight(image)).ok()?,
            )?;
            let (columns, rows) = (width as usize, height as usize);
            let mut bgra = vec![0u8; columns * rows * 4];
            let space = CGColorSpaceCreateDeviceRGB();
            let context = CGBitmapContextCreate(
                bgra.as_mut_ptr().cast(),
                columns,
                rows,
                8,
                columns * 4,
                space,
                BITMAP_BGRA,
            );
            CGColorSpaceRelease(space);
            if context.is_null() {
                return None;
            }
            let rect = Rect {
                x: 0.,
                y: 0.,
                width: f64::from(width),
                height: f64::from(height),
            };
            CGContextDrawImage(context, rect, image);
            CGContextRelease(context);
            Some(Thumbnail {
                width,
                height,
                bgra,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn window(title: &str, width: f64, height: f64) -> ListedWindow {
        ListedWindow {
            id: 7,
            owner: "Figma".into(),
            title: title.into(),
            layer: 0,
            alpha: 1.,
            width,
            height,
        }
    }

    #[test]
    fn a_source_is_named_the_way_chromium_reads_it() {
        assert_eq!(SourceKind::Window(123).media_id(), "window:123:0");
        assert_eq!(SourceKind::Screen(69733632).media_id(), "screen:69733632:0");
    }

    #[test]
    fn a_window_reads_as_its_app_and_title() {
        let sources = shareable_windows(vec![window("Roadmap", 800., 600.)]);
        assert_eq!(
            sources,
            vec![Source {
                kind: SourceKind::Window(7),
                name: "Figma: Roadmap".into(),
            }]
        );
    }

    #[test]
    fn a_big_untitled_window_goes_by_its_app() {
        let sources = shareable_windows(vec![window("", 800., 600.)]);
        assert_eq!(sources[0].name, "Figma");
    }

    #[test]
    fn what_nobody_would_call_a_window_is_left_out() {
        let menu_bar = ListedWindow {
            layer: 24,
            ..window("Menubar", 1440., 24.)
        };
        let invisible = ListedWindow {
            alpha: 0.,
            ..window("Hidden", 800., 600.)
        };
        let helper = window("", 200., 200.);
        let tiny = window("Palette", 40., 40.);
        let nameless = ListedWindow {
            owner: String::new(),
            ..window("Ghost", 800., 600.)
        };
        assert!(shareable_windows(vec![menu_bar, invisible, helper, tiny, nameless]).is_empty());
    }

    #[test]
    fn a_thumbnail_keeps_its_shape_and_fits() {
        assert_eq!(thumbnail_size(3200, 2000), Some((320, 200)));
        assert_eq!(thumbnail_size(1600, 2000), Some((160, 200)));
        assert_eq!(thumbnail_size(6400, 400), Some((320, 20)));
    }

    #[test]
    fn a_small_picture_is_not_blown_up() {
        assert_eq!(thumbnail_size(100, 50), Some((100, 50)));
    }

    #[test]
    fn a_picture_of_nothing_has_no_thumbnail() {
        assert_eq!(thumbnail_size(0, 100), None);
        assert_eq!(thumbnail_size(100, 0), None);
    }

    #[test]
    fn an_extreme_shape_still_has_pixels() {
        assert_eq!(thumbnail_size(100_000, 1), Some((320, 1)));
    }
}
