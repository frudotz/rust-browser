//! The glass look: palette, surfaces, and icons.
//!
//! There are two palettes, light and dark, and the window follows the
//! system's appearance between them. Each is built mostly from white or black
//! at some opacity, so the blurred desktop and the space's color behind the
//! window tint the whole UI.

use std::sync::atomic::{AtomicBool, Ordering};

use gpui::{
    div, prelude::*, px, rgba, svg, BoxShadow, Div, Hsla, MouseDownEvent, SharedString, Window,
    WindowAppearance,
};

/// Every color the UI draws with, as RGBA.
pub struct Palette {
    /// The opacity of the window's tint at its top and bottom: dense enough
    /// that text stays readable over any desktop, with just enough
    /// translucency that the blur still shows color from behind.
    pub tint_top_alpha: u32,
    pub tint_bottom_alpha: u32,
    pub glass: u32,
    pub glass_hover: u32,
    pub glass_active: u32,
    /// Glass laid over the page rather than the desktop. The page is not
    /// blurred, so this has to be mostly opaque to stay legible.
    pub glass_over_page: u32,
    /// A menu's own ground. Solid: a menu opens over tabs and icons, and
    /// what shows through one reads as clutter between its rows.
    pub menu: u32,
    pub stroke: u32,
    pub highlight: u32,
    pub shadow: u32,
    /// The soft shadow under a raised glass pane, and under a floating one.
    pub raised_shadow: u32,
    pub floating_shadow: u32,
    pub text: u32,
    pub text_dim: u32,
    pub text_faint: u32,
    pub accent: u32,
    /// Text on an accent-filled button.
    pub on_accent: u32,
    /// Selected text: a wash of the text's own color, so
    /// it sits in whatever space it is in, where a blue stood apart from all
    /// of them.
    pub selection: u32,
    pub danger: u32,
}

pub const DARK: Palette = Palette {
    tint_top_alpha: 0xd9,
    tint_bottom_alpha: 0xeb,
    glass: 0xffffff0f,
    glass_hover: 0xffffff1a,
    glass_active: 0xffffff24,
    glass_over_page: 0x242424e8,
    menu: 0x272727ff,
    stroke: 0xffffff17,
    highlight: 0xffffff21,
    shadow: 0x00000059,
    raised_shadow: 0x0000001f,
    floating_shadow: 0x00000066,
    text: 0xf4f4f7ff,
    text_dim: 0xffffff8f,
    text_faint: 0xffffff4d,
    accent: 0xf4f4f5ff,
    on_accent: 0x151516ff,
    selection: 0xffffff29,
    danger: 0xff8f8fff,
};

/// Arc's light look: the active tab is a bright white pill on the tinted
/// glass, and text is near black.
pub const LIGHT: Palette = Palette {
    tint_top_alpha: 0xc2,
    tint_bottom_alpha: 0xd6,
    glass: 0xffffff73,
    glass_hover: 0xffffff8c,
    glass_active: 0xffffffc7,
    glass_over_page: 0xf8f8f8f0,
    menu: 0xfbfbfbff,
    stroke: 0x0000000f,
    highlight: 0xffffffb3,
    shadow: 0x0000002e,
    raised_shadow: 0x00000014,
    floating_shadow: 0x00000038,
    text: 0x1b1c22ff,
    text_dim: 0x1b1c22a6,
    text_faint: 0x1b1c2266,
    accent: 0x1c1c1eff,
    on_accent: 0xffffffff,
    selection: 0x1b1c2224,
    danger: 0xd43c3cff,
};

static DARK_MODE: AtomicBool = AtomicBool::new(true);

/// Follows the system's appearance. Returns whether it changed.
pub fn set_appearance(appearance: WindowAppearance) -> bool {
    // Dev tool: ORBIT_DEV_APPEARANCE=light or =dark overrides the system.
    let dark = match crate::dev::var("ORBIT_DEV_APPEARANCE").as_deref() {
        Ok("light") => false,
        Ok("dark") => true,
        _ => matches!(
            appearance,
            WindowAppearance::Dark | WindowAppearance::VibrantDark
        ),
    };
    DARK_MODE.swap(dark, Ordering::Relaxed) != dark
}

/// What a first run's window is painted in, where the welcome page is not:
/// `--page` in welcome.css, light and dark, so the two cannot be told apart.
const ONBOARDING_GROUND: (u32, u32) = (0xf4f4f2ff, 0x0d0d0dff);
/// The strip above the welcome page on a first run, which the window is
/// dragged by and the traffic lights sit in.
pub const ONBOARDING_STRIP: f32 = 38.;

/// The welcome page's own background, as the system looks now.
pub fn onboarding_ground() -> u32 {
    if is_dark() {
        ONBOARDING_GROUND.1
    } else {
        ONBOARDING_GROUND.0
    }
}

pub fn is_dark() -> bool {
    DARK_MODE.load(Ordering::Relaxed)
}

/// The palette for the system's current appearance.
pub fn colors() -> &'static Palette {
    if is_dark() {
        &DARK
    } else {
        &LIGHT
    }
}

/// A space's colors, as Arc has them: one to three colors picked on a pad
/// of hues, how strongly they show, and whether a fine grain lies over them.
/// The same theme is deep in dark mode and pale in light mode.
#[derive(Clone, PartialEq)]
pub struct SpaceTheme {
    /// One to three colors, the first leading.
    pub colors: Vec<ThemeColor>,
    /// From 0, nearly neutral, to 1, as vivid as the colors go.
    pub intensity: f32,
    pub grain: bool,
}

/// A color on the theme pad: a hue, and how saturated it is.
#[derive(Clone, Copy, PartialEq)]
pub struct ThemeColor {
    /// In degrees.
    pub hue: f32,
    /// From 0 to 1.
    pub saturation: f32,
}

pub const MAX_THEME_COLORS: usize = 3;

const fn color(hue: f32, saturation: f32) -> ThemeColor {
    ThemeColor { hue, saturation }
}

/// Ready-made themes. A space's theme used to be an index into a list of
/// themes; those indices now pick the preset of the same name.
pub fn theme_presets() -> Vec<SpaceTheme> {
    let preset = |colors: &[ThemeColor], intensity: f32| SpaceTheme {
        colors: colors.to_vec(),
        intensity,
        grain: false,
    };
    vec![
        // Graphite
        preset(&[color(232., 0.08)], 0.5),
        // Indigo
        preset(&[color(228., 0.62), color(256., 0.55)], 0.6),
        // Violet
        preset(&[color(268., 0.58), color(304., 0.5)], 0.6),
        // Rose
        preset(&[color(338., 0.66), color(356., 0.6)], 0.6),
        // Sunset
        preset(&[color(22., 0.82), color(340., 0.7)], 0.65),
        // Amber
        preset(&[color(44., 0.82), color(24., 0.75)], 0.6),
        // Forest
        preset(&[color(140., 0.5), color(172., 0.45)], 0.55),
        // Ocean
        preset(&[color(196., 0.72), color(222., 0.62)], 0.6),
        // Dusk
        preset(
            &[color(256., 0.52), color(204., 0.56), color(322., 0.46)],
            0.6,
        ),
        // Aurora
        preset(
            &[color(160., 0.62), color(206., 0.6), color(272., 0.5)],
            0.6,
        ),
    ]
}

/// The preset at `index`, falling back to the first for a bad saved index.
pub fn theme_preset(index: usize) -> SpaceTheme {
    let mut presets = theme_presets();
    if index < presets.len() {
        presets.swap_remove(index)
    } else {
        presets.swap_remove(0)
    }
}

impl SpaceTheme {
    /// One of the theme's colors as the window shows it, `depth` from 0 at
    /// the light end of the gradient to 1 at the deep end; below 0 is a glow
    /// lighter still.
    pub fn shade(&self, index: usize, depth: f32) -> u32 {
        let color = self.colors[index.min(self.colors.len() - 1)];
        let vivid = self.intensity.clamp(0., 1.);
        if is_dark() {
            // Deep colors need more saturation than pale ones to read as a
            // color rather than a muddy grey-brown.
            let saturation = (color.saturation * (0.5 + 0.7 * vivid)).min(1.);
            let lightness = (0.12 + 0.12 * vivid) * (1. - 0.4 * depth);
            hsl(color.hue, saturation, lightness)
        } else {
            let saturation = color.saturation * (0.4 + 0.6 * vivid);
            let lightness = 0.94 - 0.15 * vivid - 0.05 * depth;
            hsl(color.hue, saturation, lightness)
        }
    }

    /// The colors the gradient runs between, top left and bottom right.
    pub fn tint(&self) -> (u32, u32) {
        match self.colors.len() {
            1 => (self.shade(0, 0.), self.shade(0, 1.)),
            _ => (self.shade(0, 0.2), self.shade(1, 0.8)),
        }
    }

    /// The space's own color, bright enough to stand out on its tint.
    pub fn accent(&self) -> u32 {
        let color = self.colors[0];
        let saturation = (color.saturation * 1.3).min(0.9);
        if is_dark() {
            hsl(color.hue, saturation, 0.72)
        } else {
            hsl(color.hue, saturation, 0.46)
        }
    }

    /// The space's own color as a light: vivid and bright whatever the mode,
    /// for a glow or a shimmer on something that is not the space's tint. A
    /// space with next to no color gets a plain white with only as much of
    /// its hue as it has: a grey space's hue is no color anyone picked, and
    /// brought out it shows as a tint from nowhere (pink, for a hue of 0).
    pub fn glow(&self) -> u32 {
        let color = self.colors[0];
        if color.saturation < 0.2 {
            return hsl(color.hue, color.saturation.min(0.08), 0.9);
        }
        hsl(color.hue, (color.saturation * 1.3).min(0.92), 0.62)
    }

    /// A theme color as the pad shows it: bright, whatever the mode.
    pub fn display(color: ThemeColor) -> u32 {
        hsl(color.hue, color.saturation * 0.9, 0.62)
    }
}

/// The soft light in a space's backdrop, in a window `width` by `height`:
/// its color and alpha, where its middle is, and how big it is.
fn backdrop_glow(theme: &SpaceTheme, width: f32, height: f32) -> (u32, u32, f32, f32, f32) {
    match theme.colors.len() {
        1 => (
            theme.shade(0, -0.6),
            0x66,
            width * 0.1,
            height * 0.05,
            width * 0.35,
        ),
        2 => (
            theme.shade(0, -0.3),
            0x4d,
            width * 0.05,
            height * 0.0,
            width * 0.3,
        ),
        _ => (
            theme.shade(2, 0.1),
            0xb3,
            width * 0.0,
            height * 0.95,
            width * 0.4,
        ),
    }
}

/// The window's background for a space, Arc's way: a gradient between the
/// theme's first two colors, a soft glow (lighter for one color, the third
/// color for three), and a fine grain over it all. `size` is the window's.
pub fn space_backdrop(theme: &SpaceTheme, size: gpui::Size<gpui::Pixels>) -> Div {
    let p = colors();
    let (top, bottom) = theme.tint();
    let (width, height) = (f32::from(size.width), f32::from(size.height));
    let glow = |rgb: u32, alpha: u32, x: f32, y: f32, radius: f32| {
        // A blurred shadow of an empty circle is a soft blob of color.
        div()
            .absolute()
            .left(px(x - radius))
            .top(px(y - radius))
            .size(px(radius * 2.))
            .rounded_full()
            .shadow(vec![BoxShadow::new(
                px(0.),
                px(0.),
                rgba(rgb << 8 | alpha).into(),
            )
            .blur_radius(px(radius))])
    };
    let (rgb, alpha, x, y, radius) = backdrop_glow(theme, width, height);
    let glow = glow(rgb, alpha, x, y, radius);
    div()
        .absolute()
        .top_0()
        .left_0()
        .size_full()
        .overflow_hidden()
        .bg(gpui::linear_gradient(
            150.,
            gpui::linear_color_stop(rgba(top << 8 | p.tint_top_alpha), 0.),
            gpui::linear_color_stop(rgba(bottom << 8 | p.tint_bottom_alpha), 1.),
        ))
        .child(glow)
        // Without the grain a little of it stays, too faint to see as grain:
        // a dark gradient has only a handful of shades to cross the window
        // with, and they show as bands, in arcs where the glow is.
        .child(grain(
            size,
            if theme.grain {
                if is_dark() {
                    0.045
                } else {
                    0.06
                }
            } else {
                DITHER
            },
        ))
}

/// How strong the grain is when it only breaks up the bands of a gradient.
const DITHER: f32 = 0.014;

/// Arc's grain: a fixed noise texture, tiled over the window, as strong as
/// `strength` (0 to 1).
fn grain(size: gpui::Size<gpui::Pixels>, strength: f32) -> Div {
    use std::sync::{Arc, OnceLock};
    static NOISE: OnceLock<Arc<gpui::RenderImage>> = OnceLock::new();
    // Drawn at half its pixel size, so each grain is one device pixel on a
    // Retina screen.
    const PIXELS: u32 = 384;
    const TILE: f32 = PIXELS as f32 / 2.;
    let noise = NOISE.get_or_init(|| {
        let mut state = 0x9e37_79b9_u32;
        let image = image::RgbaImage::from_fn(PIXELS, PIXELS, |_, _| {
            // xorshift32
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let value = (state >> 24) as u8;
            image::Rgba([value, value, value, 0xff])
        });
        Arc::new(gpui::RenderImage::new(vec![image::Frame::new(image)]))
    });
    let columns = (f32::from(size.width) / TILE).ceil() as usize;
    let rows = (f32::from(size.height) / TILE).ceil() as usize;
    div()
        .absolute()
        .top_0()
        .left_0()
        .size_full()
        .opacity(strength)
        .children((0..rows * columns).map(|tile| {
            gpui::img(gpui::ImageSource::Render(noise.clone()))
                .absolute()
                .left(px((tile % columns) as f32 * TILE))
                .top(px((tile / columns) as f32 * TILE))
                .size(px(TILE))
        }))
}

/// An RGB color from hue (degrees), saturation and lightness (0 to 1).
pub fn hsl(hue: f32, saturation: f32, lightness: f32) -> u32 {
    let c = (1. - (2. * lightness - 1.).abs()) * saturation;
    let h = hue.rem_euclid(360.) / 60.;
    let x = c * (1. - (h % 2. - 1.).abs());
    let (r, g, b) = match h as u32 {
        0 => (c, x, 0.),
        1 => (x, c, 0.),
        2 => (0., c, x),
        3 => (0., x, c),
        4 => (x, 0., c),
        _ => (c, 0., x),
    };
    let m = lightness - c / 2.;
    let byte = |v: f32| (((v + m) * 255.).round().clamp(0., 255.)) as u32;
    byte(r) << 16 | byte(g) << 8 | byte(b)
}

/// Blends two RGB colors, `t` of the way from `a` to `b`.
pub fn mix_rgb(a: u32, b: u32, t: f32) -> u32 {
    let channel = |shift: u32| {
        let (a, b) = (((a >> shift) & 0xff) as f32, ((b >> shift) & 0xff) as f32);
        ((a + (b - a) * t).round() as u32) << shift
    };
    channel(16) | channel(8) | channel(0)
}

pub const SIDEBAR_WIDTH: f32 = 248.;
/// Where the traffic lights sit: the close button's top left corner.
pub const TRAFFIC_LIGHTS_ORIGIN: (f32, f32) = (20., 19.);
/// Height of the strip the traffic lights sit in.
pub const TITLEBAR_HEIGHT: f32 = 52.;
/// Room left of the titlebar controls for the traffic lights.
pub const TRAFFIC_LIGHTS_WIDTH: f32 = 84.;

pub fn icon(name: &str, color: impl Into<Hsla>) -> impl IntoElement {
    svg()
        .path(SharedString::from(format!("icons/{name}.svg")))
        .size(px(16.))
        .flex_shrink_0()
        .text_color(color)
}

/// The thin bright line along the top edge that makes a pane read as glass.
pub fn edge_highlight() -> BoxShadow {
    BoxShadow::new(px(0.), px(1.), rgba(colors().highlight).into()).inset()
}

/// A raised glass surface: translucent fill, hairline border, lit top edge.
pub fn glass(element: Div) -> Div {
    element
        .bg(rgba(colors().glass))
        .border_1()
        .border_color(rgba(colors().stroke))
        .shadow(vec![
            edge_highlight(),
            BoxShadow::new(px(0.), px(2.), rgba(colors().raised_shadow).into()).blur_radius(px(6.)),
        ])
}

/// A floating glass panel over the page: command bar, find bar, toasts.
pub fn floating_glass() -> Div {
    div()
        .bg(rgba(colors().glass_over_page))
        .border_1()
        .border_color(rgba(colors().stroke))
        .shadow(vec![
            edge_highlight(),
            BoxShadow::new(px(0.), px(16.), rgba(colors().floating_shadow).into())
                .blur_radius(px(40.)),
        ])
}

/// A menu: what a right-click or a menu button opens. Its rows are
/// `menu_item`s, 4px inside it, so their corners follow its own.
pub fn menu_surface() -> Div {
    div()
        .bg(rgba(colors().menu))
        .border_1()
        .border_color(rgba(colors().stroke))
        .shadow(vec![
            edge_highlight(),
            BoxShadow::new(px(0.), px(12.), rgba(colors().floating_shadow).into())
                .blur_radius(px(32.)),
        ])
        .p_1()
        .rounded(px(12.))
        .flex()
        .flex_col()
        .text_color(rgba(colors().text))
}

/// The line that sets a menu's last, destructive row apart from the rest.
pub fn menu_separator() -> Div {
    div()
        .flex_shrink_0()
        .h(px(1.))
        .mx_2()
        .my_1()
        .bg(rgba(colors().stroke))
}

/// The background of a card that floats over the page as a piece of the
/// space: what the window's own backdrop is where the card lies, made solid
/// so nothing of the page shows through. `card` is the card's place in a
/// window of `size`, and `radius` its corners'. It fills the card.
///
/// It is put together again from flat layers, each rounded for itself,
/// because nothing here can clip the window's backdrop to round corners: the
/// gradient as it runs across the card, the glow as it falls on it, and the
/// grain.
pub fn space_card_backdrop(
    theme: &SpaceTheme,
    size: gpui::Size<gpui::Pixels>,
    card: gpui::Bounds<gpui::Pixels>,
    radius: f32,
) -> Div {
    card_backdrop(theme, size, card, radius, true)
}

fn card_backdrop(
    theme: &SpaceTheme,
    size: gpui::Size<gpui::Pixels>,
    card: gpui::Bounds<gpui::Pixels>,
    radius: f32,
    with_grain: bool,
) -> Div {
    let (width, height) = (f32::from(size.width), f32::from(size.height));
    let corner = |x: gpui::Pixels, y: gpui::Pixels| (f32::from(x), f32::from(y));
    let near = corner(card.origin.x, card.origin.y);
    let far = corner(
        card.origin.x + card.size.width,
        card.origin.y + card.size.height,
    );
    // How far along the window's gradient a point is: it runs at 150 degrees,
    // down and a little to the right.
    let (across, down) = (0.5_f32, 0.866_f32);
    let along = |(x, y): (f32, f32)| {
        let length = width * across + height * down;
        (((x - width / 2.) * across + (y - height / 2.) * down) / length + 0.5).clamp(0., 1.)
    };
    let (top, bottom) = theme.tint();
    let mix = |t: f32| mix_rgb(top, bottom, t);
    // How much of the glow reaches a point: all of it in the middle, none
    // twice its size away.
    let (glow, alpha, x, y, reach) = backdrop_glow(theme, width, height);
    let lit = |(px, py): (f32, f32)| {
        let away = ((px - x).powi(2) + (py - y).powi(2)).sqrt();
        let share = (1. - away / (2. * reach)).clamp(0., 1.);
        glow << 8 | (alpha as f32 * share) as u32
    };
    let strength = if theme.grain {
        if is_dark() {
            0.045
        } else {
            0.06
        }
    } else {
        DITHER
    };
    let layer = || {
        div()
            .absolute()
            .top_0()
            .left_0()
            .size_full()
            .rounded(px(radius))
    };
    let color = layer()
        .overflow_hidden()
        .bg(gpui::linear_gradient(
            150.,
            gpui::linear_color_stop(gpui::rgb(mix(along(near))), 0.),
            gpui::linear_color_stop(gpui::rgb(mix(along(far))), 1.),
        ))
        .child(layer().bg(gpui::linear_gradient(
            150.,
            gpui::linear_color_stop(rgba(lit(near)), 0.),
            gpui::linear_color_stop(rgba(lit(far)), 1.),
        )));
    if with_grain {
        color.child(grain(card.size, strength))
    } else {
        color
    }
}

/// The same with no grain at all, not even what keeps a gradient from
/// banding: for a small card with small things on it, where any grain is
/// noise behind them.
pub fn space_card_color(
    theme: &SpaceTheme,
    size: gpui::Size<gpui::Pixels>,
    card: gpui::Bounds<gpui::Pixels>,
    radius: f32,
) -> Div {
    card_backdrop(theme, size, card, radius, false)
}

/// The shadow under the page. On a light backdrop it is wide and soft. On
/// a dark one it is kept close: a wide shadow there fades through only a
/// few shades of near-black, each a stripe several points across with a
/// sharp edge, and they show as lines down the sidebar, curling round the
/// page's corner.
pub fn page_card_shadow() -> Vec<BoxShadow> {
    let (down, blur) = if is_dark() { (3., 10.) } else { (12., 32.) };
    vec![
        BoxShadow::new(px(0.), px(down), rgba(colors().shadow).into()).blur_radius(px(blur)),
        BoxShadow::new(px(0.), px(1.), rgba(0x0000003d).into()).blur_radius(px(3.)),
    ]
}

/// The shadow under a card that floats over the page in the space's own
/// color: the hover sidebar, and what is made to match it.
pub fn floating_card_shadow() -> Vec<BoxShadow> {
    vec![
        edge_highlight(),
        BoxShadow::new(px(0.), px(12.), rgba(colors().shadow).into()).blur_radius(px(32.)),
    ]
}

/// A keycap, for shortcut hints.
pub fn key_hint(keys: &'static str) -> Div {
    div()
        .px(px(6.))
        .py(px(1.))
        .rounded(px(5.))
        .bg(rgba(colors().glass))
        .border_1()
        .border_color(rgba(colors().stroke))
        .text_xs()
        .text_color(rgba(colors().text_dim))
        .child(keys)
}

/// Height of the strip Windows gives the page for the caption buttons when
/// the sidebar, which normally carries them, is away.
pub const CAPTION_STRIP: f32 = 32.;
/// One caption button's width; three fill [`TRAFFIC_LIGHTS_WIDTH`].
const CAPTION_BUTTON_WIDTH: f32 = TRAFFIC_LIGHTS_WIDTH / 3.;

/// Marks an element as part of the window's caption on Windows: `WM_NCHITTEST`
/// answers `HTCAPTION` over it, so the system drags the window by it, maximizes
/// on a double click and snaps it (Aero). Anything clickable laid over it has
/// to `occlude()` it. A no-op elsewhere, where gpui's mouse handlers do it.
pub trait DragRegion: InteractiveElement + Sized {
    fn drag_region(self) -> Self {
        #[cfg(target_os = "windows")]
        {
            self.window_control_area(gpui::WindowControlArea::Drag)
        }
        #[cfg(not(target_os = "windows"))]
        {
            self
        }
    }
}

impl<T: InteractiveElement> DragRegion for T {}

/// Windows' minimize, maximize/restore and close, drawn by us since the
/// window has no native title bar. Each answers `WM_NCHITTEST` with its own
/// button code (`HTMINBUTTON`, `HTMAXBUTTON`, `HTCLOSE`), so the system does the
/// work: snap layouts, the click itself, and Alt+F4 stay native.
pub fn caption_buttons(maximized: bool) -> Div {
    use gpui::{Role, WindowControlArea};
    // Segoe MDL2 Assets: ChromeMinimize, ChromeMaximize, ChromeRestore,
    // ChromeClose.
    let button = |id: &'static str,
                  label: &'static str,
                  glyph: &'static str,
                  area: WindowControlArea,
                  close: bool| {
        div()
            .id(id)
            .role(Role::Button)
            .aria_label(label)
            .flex()
            .items_center()
            .justify_center()
            .w(px(CAPTION_BUTTON_WIDTH))
            .h(px(28.))
            .rounded(px(6.))
            .font_family("Segoe MDL2 Assets")
            .text_size(px(10.))
            .text_color(rgba(colors().text))
            .occlude()
            .window_control_area(area)
            .hover(move |style| {
                if close {
                    style.bg(rgba(0xe81123ff)).text_color(rgba(0xffffffff))
                } else {
                    style.bg(rgba(colors().glass_hover))
                }
            })
            .child(glyph)
    };
    div()
        .flex()
        .items_center()
        .child(button(
            "caption-minimize",
            "Minimize",
            "\u{E921}",
            WindowControlArea::Min,
            false,
        ))
        .child(button(
            "caption-maximize",
            if maximized { "Restore" } else { "Maximize" },
            if maximized { "\u{E923}" } else { "\u{E922}" },
            WindowControlArea::Max,
            false,
        ))
        .child(button(
            "caption-close",
            "Close",
            "\u{E8BB}",
            WindowControlArea::Close,
            true,
        ))
}

/// Lets a strip of the window drag it around, the way a native titlebar does.
pub fn window_drag_handle(event: &MouseDownEvent, window: &mut Window, _: &mut gpui::App) {
    if event.click_count == 2 {
        window.titlebar_double_click();
    } else {
        window.start_window_move();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_grey_space_glows_white_not_in_its_unpicked_hue() {
        let grey = SpaceTheme {
            colors: vec![color(0., 0.)],
            intensity: 0.,
            grain: false,
        };
        let glow = grey.glow();
        let (r, g, b) = (glow >> 16 & 0xff, glow >> 8 & 0xff, glow & 0xff);
        assert!(r == g && g == b, "{glow:06x} has a tint");
    }

    #[test]
    fn hsl_hits_the_primaries() {
        assert_eq!(hsl(0., 1., 0.5), 0xff0000);
        assert_eq!(hsl(120., 1., 0.5), 0x00ff00);
        assert_eq!(hsl(240., 1., 0.5), 0x0000ff);
        assert_eq!(hsl(-120., 1., 0.5), 0x0000ff);
        assert_eq!(hsl(42., 0., 1.), 0xffffff);
    }

    #[test]
    fn mix_rgb_blends_each_channel() {
        assert_eq!(mix_rgb(0x000000, 0xff8040, 0.5), 0x804020);
        assert_eq!(mix_rgb(0x123456, 0xabcdef, 0.), 0x123456);
    }
}
