//! Design tokens for the GPUI companion window.
//!
//! Slice S1 of the UI plan replaces the inline `rgb(0x…)` literals and magic
//! sizes scattered through `gpui_view` with the named values below. The values
//! are byte-for-byte the ones the shipped V1 palette already uses, so this is a
//! pure refactor: every token resolves to exactly what the UI rendered before.
//!
//! Colours are stored as `u32` hex so this module stays gpui-free and compiles
//! on every target. The gpui builders (`button`, `ghost_button`, `focus_ring`)
//! are gated behind `gpui-window`.

// ---------------------------------------------------------------------------
// Surfaces
// ---------------------------------------------------------------------------

/// Window background.
pub const BG: u32 = 0x111b28;
/// Text fields (address bar, suggestion list, settings field).
pub const FIELD: u32 = 0x1b2a3d;
/// Buttons and inactive tabs.
pub const CONTROL: u32 = 0x24364b;
/// Pointer-hover background for controls.
pub const HOVER: u32 = 0x365679;
/// Selection highlight for the focused address-bar span and the keyboard
/// selected suggestion row. Same value as [`HOVER`] today; kept as a distinct
/// name so the two intents can diverge without touching call sites.
pub const SELECTION: u32 = 0x365679;

// ---------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------

/// Primary text.
pub const TEXT: u32 = 0xe6edf6;
/// Secondary text: inactive tabs, icons, suggestion URLs.
pub const MUTED: u32 = 0x9fb4c9;
/// Dimmest secondary text, used for settings-row notes.
pub const MUTED_SUBTLE: u32 = 0x8fa3bb;

// ---------------------------------------------------------------------------
// Accents
// ---------------------------------------------------------------------------

/// Product accent: headings, bookmarked star, suggestion markers.
pub const ACCENT: u32 = 0x71d7c5;
/// Warning / safe-mode / notice text.
pub const WARNING: u32 = 0xffca76;
/// Error text.
pub const ERROR: u32 = 0xff7a7a;

// ---------------------------------------------------------------------------
// Spacing scale (4 px base)
// ---------------------------------------------------------------------------

pub const SPACE_1: f32 = 4.0;
pub const SPACE_2: f32 = 8.0;
pub const SPACE_3: f32 = 12.0;
pub const SPACE_4: f32 = 16.0;
pub const SPACE_6: f32 = 24.0;
pub const SPACE_8: f32 = 32.0;

// ---------------------------------------------------------------------------
// Radius
// ---------------------------------------------------------------------------

/// Target card corner radius in px. Not yet applied to existing widgets: they
/// currently use gpui's `rounded_md` (6 px) and S1 preserves that exactly, so
/// the value is reserved for the surface rework in S2.
pub const RADIUS: f32 = 8.0;

// ---------------------------------------------------------------------------
// Font sizes
// ---------------------------------------------------------------------------

pub const FONT_SIZE_LG: f32 = 15.0;
pub const FONT_SIZE_SM: f32 = 14.0;
pub const FONT_SIZE_BODY: f32 = 13.0;

// ---------------------------------------------------------------------------
// Component sizes
// ---------------------------------------------------------------------------

/// Widest a tab cell is allowed to grow before its label truncates.
pub const TAB_MAX_WIDTH: f32 = 180.0;
pub const WINDOW_WIDTH: f32 = 470.0;
pub const WINDOW_HEIGHT: f32 = 700.0;

// ---------------------------------------------------------------------------
// gpui builders
// ---------------------------------------------------------------------------

#[cfg(feature = "gpui-window")]
pub use gpui_builders::{button, focus_ring, ghost_button};

#[cfg(feature = "gpui-window")]
mod gpui_builders {
    use gpui::{
        ClickEvent, Div, ElementId, InteractiveElement, IntoElement, ParentElement, Stateful,
        StatefulInteractiveElement, Styled, Window, div, px, rgb,
    };

    use super::{ACCENT, CONTROL, HOVER, SPACE_1, SPACE_2, TEXT};

    /// Standard clickable button: control surface, hover highlight.
    pub fn button(
        id: impl Into<ElementId>,
        label: impl IntoElement,
        on_click: impl Fn(&ClickEvent, &mut Window, &mut gpui::App) + 'static,
    ) -> Stateful<Div> {
        div()
            .id(id)
            .cursor_pointer()
            .rounded_md()
            .px(px(SPACE_2))
            .py(px(SPACE_1))
            .bg(rgb(CONTROL))
            .hover(|s| s.bg(rgb(HOVER)))
            .child(label)
            .on_click(on_click)
    }

    /// Borderless button that only reveals a surface on hover. Reserved for
    /// the toolbar rework; not yet wired into `gpui_view`.
    pub fn ghost_button(
        id: impl Into<ElementId>,
        label: impl IntoElement,
        on_click: impl Fn(&ClickEvent, &mut Window, &mut gpui::App) + 'static,
    ) -> Stateful<Div> {
        div()
            .id(id)
            .cursor_pointer()
            .rounded_md()
            .px(px(SPACE_2))
            .py(px(SPACE_1))
            .text_color(rgb(TEXT))
            .hover(|s| s.bg(rgb(HOVER)))
            .child(label)
            .on_click(on_click)
    }

    /// Accent outline for keyboard focus. Defined now so S2 can apply it
    /// without re-deriving the style.
    pub fn focus_ring(s: gpui::StyleRefinement) -> gpui::StyleRefinement {
        s.border_1().border_color(rgb(ACCENT))
    }
}

// ---------------------------------------------------------------------------
// Contrast helpers + tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    /// sRGB channel value (0..=255) to linear light.
    fn channel_to_linear(value: u8) -> f64 {
        let v = f64::from(value) / 255.0;
        if v <= 0.040_45 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    }

    /// WCAG relative luminance of a `0xRRGGBB` colour.
    fn relative_luminance(hex: u32) -> f64 {
        let r = channel_to_linear(((hex >> 16) & 0xff) as u8);
        let g = channel_to_linear(((hex >> 8) & 0xff) as u8);
        let b = channel_to_linear((hex & 0xff) as u8);
        0.2126 * r + 0.7152 * g + 0.0722 * b
    }

    /// WCAG 2.x contrast ratio between two `0xRRGGBB` colours.
    fn contrast_ratio(a: u32, b: u32) -> f64 {
        let la = relative_luminance(a);
        let lb = relative_luminance(b);
        let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
        (hi + 0.05) / (lo + 0.05)
    }

    const WCAG_AA_NORMAL: f64 = 4.5;

    #[test]
    fn semantic_names_are_unique() {
        // Names, not just values: two tokens may share a value (see
        // SELECTION/HOVER) but each intent must own exactly one name.
        let names = [
            "BG",
            "FIELD",
            "CONTROL",
            "HOVER",
            "SELECTION",
            "TEXT",
            "MUTED",
            "MUTED_SUBTLE",
            "ACCENT",
            "WARNING",
            "ERROR",
            "SPACE_1",
            "SPACE_2",
            "SPACE_3",
            "SPACE_4",
            "SPACE_6",
            "SPACE_8",
            "RADIUS",
            "FONT_SIZE_LG",
            "FONT_SIZE_SM",
            "FONT_SIZE_BODY",
            "TAB_MAX_WIDTH",
            "WINDOW_WIDTH",
            "WINDOW_HEIGHT",
        ];
        let mut seen = std::collections::BTreeSet::new();
        for name in names {
            assert!(seen.insert(name), "duplicate semantic token name: {name}");
        }
        // SELECTION intentionally mirrors HOVER today; assert the alias is
        // explicit so a future divergence is a deliberate edit.
        assert_eq!(super::SELECTION, super::HOVER);
    }

    #[test]
    fn primary_text_meets_wcag_aa_on_every_surface() {
        let surfaces = [
            ("BG", super::BG),
            ("FIELD", super::FIELD),
            ("CONTROL", super::CONTROL),
            ("HOVER", super::HOVER),
        ];
        for (name, surface) in surfaces {
            let ratio = contrast_ratio(super::TEXT, surface);
            assert!(
                ratio >= WCAG_AA_NORMAL,
                "TEXT on {name} is {ratio:.3}:1, below WCAG AA {WCAG_AA_NORMAL}:1"
            );
        }
    }

    #[test]
    fn record_measured_contrast_ratios() {
        // Table-driven record of the shipped palette. Only the primary-text
        // pairs above are asserted; secondary/accent pairs are documented for
        // the S2 colour work, which may choose to adjust the palette.
        let pairs = [
            ("ACCENT on BG", super::ACCENT, super::BG),
            ("ACCENT on FIELD", super::ACCENT, super::FIELD),
            ("ACCENT on CONTROL", super::ACCENT, super::CONTROL),
            ("ACCENT on HOVER", super::ACCENT, super::HOVER),
            ("WARNING on BG", super::WARNING, super::BG),
            ("WARNING on FIELD", super::WARNING, super::FIELD),
            ("ERROR on BG", super::ERROR, super::BG),
            ("ERROR on FIELD", super::ERROR, super::FIELD),
            ("MUTED on BG", super::MUTED, super::BG),
            ("MUTED on FIELD", super::MUTED, super::FIELD),
            ("MUTED on CONTROL", super::MUTED, super::CONTROL),
            ("MUTED on HOVER", super::MUTED, super::HOVER),
            ("MUTED_SUBTLE on BG", super::MUTED_SUBTLE, super::BG),
            ("MUTED_SUBTLE on HOVER", super::MUTED_SUBTLE, super::HOVER),
        ];
        for (label, fg, bg) in pairs {
            let ratio = contrast_ratio(fg, bg);
            println!("{label}: {ratio:.3}:1");
            assert!(ratio.is_finite() && ratio >= 1.0);
        }
    }
}
