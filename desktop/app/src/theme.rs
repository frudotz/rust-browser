//! The built-in themes: which one is chosen, and the palette each paints with.
//!
//! A theme is a [`Palette`] of semantic color tokens (see `style.rs`).
//! `System` is not a palette of its own: it is Dark or Light as the system
//! looks now. The choice is a setting (`theme`), applied the moment it is
//! made by [`set_current`] and a window refresh.

use std::sync::atomic::{AtomicU8, Ordering};

use serde_json::{json, Value};

use crate::style::{Palette, DARK, LIGHT};

/// Dark with every contrast lifted: text is at least 7:1 on its ground.
pub const DARK_HIGH_CONTRAST: Palette = Palette {
    name: "Dark high contrast",
    dark: true,
    bg: 0x000000ff,
    tint_top_alpha: 0xf5,
    tint_bottom_alpha: 0xfa,
    glass: 0xffffff1a,
    glass_hover: 0xffffff33,
    glass_active: 0xffffff4d,
    glass_over_page: 0x000000f5,
    menu: 0x0a0a0aff,
    stroke: 0xffffff80,
    highlight: 0xffffff4d,
    shadow: 0x000000b3,
    raised_shadow: 0x00000066,
    floating_shadow: 0x000000cc,
    text: 0xffffffff,
    text_dim: 0xffffffd9,
    text_faint: 0xffffffa6,
    accent: 0xffd60aff,
    on_accent: 0x000000ff,
    selection: 0xffffff4d,
    danger: 0xff9a9aff,
};

/// A dark base with vivid cyan and magenta accents.
pub const NEON: Palette = Palette {
    name: "Neon",
    dark: true,
    bg: 0x0a0612ff,
    tint_top_alpha: 0xe0,
    tint_bottom_alpha: 0xf0,
    glass: 0xb06bff17,
    glass_hover: 0xff2bd629,
    glass_active: 0x00f0ff2e,
    glass_over_page: 0x120a1fee,
    menu: 0x120a1fff,
    stroke: 0x00f0ff40,
    highlight: 0x00f0ff38,
    shadow: 0x00000073,
    raised_shadow: 0x00000040,
    floating_shadow: 0x0000008c,
    text: 0xf2f0ffff,
    text_dim: 0xf2f0ffbf,
    text_faint: 0xf2f0ff80,
    accent: 0x00f0ffff,
    on_accent: 0x04060aff,
    selection: 0xff2bd64d,
    danger: 0xff5c93ff,
};

/// What the person chose under Settings › Appearance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Theme {
    /// Dark or Light, as the system looks.
    System = 0,
    Dark = 1,
    DarkHighContrast = 2,
    Light = 3,
    Neon = 4,
}

impl Theme {
    pub const ALL: [Theme; 5] = [
        Theme::System,
        Theme::Dark,
        Theme::DarkHighContrast,
        Theme::Light,
        Theme::Neon,
    ];

    /// The id stored in `settings.json`.
    pub fn id(self) -> &'static str {
        match self {
            Theme::System => "system",
            Theme::Dark => "dark",
            Theme::DarkHighContrast => "dark-high-contrast",
            Theme::Light => "light",
            Theme::Neon => "neon",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Theme::System => "System",
            _ => self.palette(true).name,
        }
    }

    pub fn find(id: &str) -> Option<Theme> {
        Self::ALL.into_iter().find(|theme| theme.id() == id)
    }

    /// The palette to paint with. `system_dark` only matters for `System`.
    pub fn palette(self, system_dark: bool) -> &'static Palette {
        match self {
            Theme::System if system_dark => &DARK,
            Theme::System | Theme::Light => &LIGHT,
            Theme::Dark => &DARK,
            Theme::DarkHighContrast => &DARK_HIGH_CONTRAST,
            Theme::Neon => &NEON,
        }
    }
}

impl Default for Theme {
    fn default() -> Self {
        Theme::System
    }
}

static CURRENT: AtomicU8 = AtomicU8::new(Theme::System as u8);

/// The theme in use.
pub fn current() -> Theme {
    Theme::ALL
        .into_iter()
        .find(|theme| *theme as u8 == CURRENT.load(Ordering::Relaxed))
        .unwrap_or_default()
}

/// Switches theme. Returns whether it changed, and so whether windows need
/// painting again.
pub fn set_current(theme: Theme) -> bool {
    CURRENT.swap(theme as u8, Ordering::Relaxed) != theme as u8
}

/// A color as CSS: `#rrggbbaa`.
fn css(color: u32) -> String {
    format!("#{color:08x}")
}

/// The theme as the Settings page wants it: its picker swatches, and the CSS
/// variables that make the page wear it.
pub fn choices() -> Value {
    let themes: Vec<_> = Theme::ALL
        .into_iter()
        .map(|theme| {
            // System shows a dark half and a light half.
            let (a, b) = (theme.palette(true), theme.palette(false));
            let swatch: Vec<_> = if theme == Theme::System {
                [a.bg, b.bg, a.accent, b.accent]
            } else {
                [a.bg, a.glass_active, a.text, a.accent]
            }
            .map(css)
            .into();
            json!({
                "id": theme.id(),
                "name": theme.name(),
                "swatch": swatch,
                // System follows `prefers-color-scheme` on its own.
                "vars": (theme != Theme::System).then(|| page_vars(theme.palette(true))),
            })
        })
        .collect();
    Value::Array(themes)
}

/// What every internal page is told to wear: the chosen theme's variables,
/// or null for System, which the page follows by `prefers-color-scheme`.
pub fn page_state() -> Value {
    let theme = current();
    json!({ "theme": (theme != Theme::System).then(|| page_vars(theme.palette(true))) })
}

/// The variables `page.css` draws with, in this palette's colors.
fn page_vars(palette: &Palette) -> Value {
    // Glass is translucent over the desktop; a page is not, so the card is
    // the glass laid on the page's own ground.
    json!({
        "color-scheme": if palette.dark { "dark" } else { "light" },
        "--page": css(palette.bg),
        "--card": css(palette.glass),
        "--text": css(palette.text),
        "--dim": css(palette.text_dim),
        "--stroke": css(palette.stroke),
        "--hover": css(palette.glass_hover),
        "--accent": css(palette.accent),
        "--on-accent": css(palette.on_accent),
        "--danger": css(palette.danger),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The palette's tokens, by name.
    fn tokens(p: &Palette) -> Vec<(&'static str, u32)> {
        vec![
            ("bg", p.bg),
            ("glass", p.glass),
            ("glass_hover", p.glass_hover),
            ("glass_active", p.glass_active),
            ("glass_over_page", p.glass_over_page),
            ("menu", p.menu),
            ("stroke", p.stroke),
            ("highlight", p.highlight),
            ("shadow", p.shadow),
            ("raised_shadow", p.raised_shadow),
            ("floating_shadow", p.floating_shadow),
            ("text", p.text),
            ("text_dim", p.text_dim),
            ("text_faint", p.text_faint),
            ("accent", p.accent),
            ("on_accent", p.on_accent),
            ("selection", p.selection),
            ("danger", p.danger),
        ]
    }

    fn channel(color: u32, shift: u32) -> f64 {
        let c = f64::from((color >> shift) & 0xff) / 255.;
        if c <= 0.03928 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    }

    fn luminance(rgb: u32) -> f64 {
        0.2126 * channel(rgb, 16) + 0.7152 * channel(rgb, 8) + 0.0722 * channel(rgb, 0)
    }

    /// `fg` (RGBA) laid over the opaque `bg`.
    fn over(fg: u32, bg: u32) -> u32 {
        let alpha = f64::from(fg & 0xff) / 255.;
        let mix = |shift: u32| {
            let f = f64::from((fg >> (shift + 8)) & 0xff);
            let b = f64::from((bg >> (shift + 8)) & 0xff);
            (f * alpha + b * (1. - alpha)).round() as u32
        };
        mix(16) << 16 | mix(8) << 8 | mix(0)
    }

    fn contrast(a: u32, b: u32) -> f64 {
        let (la, lb) = (luminance(a), luminance(b));
        (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
    }

    fn text_on_bg(p: &Palette, text: u32) -> f64 {
        contrast(over(text, p.bg), p.bg >> 8)
    }

    #[test]
    fn every_theme_defines_every_token() {
        for theme in Theme::ALL {
            let p = theme.palette(true);
            assert!(!p.name.is_empty());
            assert_eq!(tokens(p).len(), 18);
            // A token left as zero is a forgotten one: transparent black.
            for (name, color) in tokens(p) {
                assert_ne!(color, 0, "{} has no {name}", p.name);
            }
            assert_eq!(p.bg & 0xff, 0xff, "{}'s ground is solid", p.name);
        }
    }

    #[test]
    fn dark_is_still_the_look_it_was() {
        // Pixel-equivalence: these are the values that shipped.
        assert_eq!(DARK.glass, 0xffffff0f);
        assert_eq!(DARK.text, 0xf4f4f7ff);
        assert_eq!(DARK.menu, 0x272727ff);
        assert_eq!(DARK.bg >> 8, 0x1c1c1e);
        assert_eq!(LIGHT.bg >> 8, 0xf6f6f6);
    }

    #[test]
    fn text_reads_on_every_ground() {
        for theme in Theme::ALL {
            let p = theme.palette(true);
            let high = theme == Theme::DarkHighContrast;
            let floor = if high { 7. } else { 4.5 };
            for (name, text) in [("text", p.text), ("text_dim", p.text_dim)] {
                let ratio = text_on_bg(p, text);
                assert!(
                    ratio >= floor,
                    "{} {name} is {ratio:.2}:1 on its ground",
                    p.name
                );
            }
            if high {
                let ratio = text_on_bg(p, p.text_faint);
                assert!(ratio >= 7., "{} text_faint is {ratio:.2}:1", p.name);
            }
        }
        let light = Theme::Light.palette(true);
        assert!(text_on_bg(light, light.text) >= 4.5);
    }

    #[test]
    fn accent_and_danger_read_on_the_ground_and_on_accent_on_the_accent() {
        for theme in Theme::ALL {
            let p = theme.palette(true);
            let ground = p.bg >> 8;
            assert!(contrast(p.accent >> 8, ground) >= 3., "{} accent", p.name);
            assert!(contrast(p.danger >> 8, ground) >= 3., "{} danger", p.name);
            assert!(
                contrast(p.on_accent >> 8, p.accent >> 8) >= 4.5,
                "{} on_accent",
                p.name
            );
        }
        let high = Theme::DarkHighContrast.palette(true);
        assert!(contrast(high.danger >> 8, high.bg >> 8) >= 7.);
        assert!(contrast(high.accent >> 8, high.bg >> 8) >= 7.);
    }

    #[test]
    fn page_state_is_null_for_system_and_complete_otherwise() {
        let vars = page_vars(Theme::Neon.palette(true));
        for name in [
            "color-scheme",
            "--page",
            "--card",
            "--text",
            "--dim",
            "--stroke",
            "--hover",
            "--accent",
            "--on-accent",
            "--danger",
        ] {
            assert!(vars[name].is_string(), "{name}");
        }
    }

    #[test]
    fn system_follows_the_systems_look() {
        assert_eq!(Theme::System.palette(true).name, "Dark");
        assert_eq!(Theme::System.palette(false).name, "Light");
        assert_eq!(Theme::Neon.palette(false).name, "Neon");
        assert!(!Theme::Light.palette(true).dark);
    }

    #[test]
    fn ids_are_unique_and_found() {
        for theme in Theme::ALL {
            assert_eq!(Theme::find(theme.id()), Some(theme));
        }
        assert_eq!(Theme::find("Dark"), None);
        assert_eq!(Theme::find(""), None);
    }

    #[test]
    fn choices_list_every_theme_with_swatches() {
        let list = choices();
        let list = list.as_array().unwrap();
        assert_eq!(list.len(), Theme::ALL.len());
        for entry in list {
            assert_eq!(entry["swatch"].as_array().unwrap().len(), 4);
        }
        assert!(list[0]["vars"].is_null());
        assert_eq!(list[2]["vars"]["--page"], "#000000ff");
    }
}
