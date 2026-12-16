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
/// Pointer-pressed background for controls. Darker than [`CONTROL`] so the
/// press reads as a depression even while the pointer is still over it.
pub const PRESSED: u32 = 0x18263a;
/// Text and glyphs of a disabled control: present, but clearly not actionable.
pub const DISABLED_TEXT: u32 = 0x5f7189;
/// Selection highlight for the focused address-bar span and the keyboard
/// selected suggestion row (T6). Deliberately an accent-derived teal, so the
/// keyboard-selected row is unmistakable next to the blue pointer [`HOVER`]
/// wash — the two states must never render identically.
pub const SELECTION: u32 = 0x294a4f;
/// Fixed favicon placeholder tile (S6): a small rounded box that carries the
/// first letter of the tab's host. Distinct from inactive-tab [`CONTROL`] and
/// [`HOVER`] so the tile reads on both active and inactive tabs.
pub const BADGE_SURFACE: u32 = 0x2b4a66;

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
// Omnibox security chip
// ---------------------------------------------------------------------------

/// Chip glyph and label on an HTTPS page. Same green as [`ACCENT`], but named
/// for the security intent so it can diverge from product accent later.
pub const SECURE: u32 = 0x71d7c5;
/// Chip glyph and "Not secure" label on a plain-HTTP page. Deliberately the
/// warning colour: an insecure transport is a warning, not an error.
pub const INSECURE: u32 = 0xffca76;
/// Chip on an internal page (`about:blank`, `about:config`). Neutral grey, so
/// it never reads as either a secure or an insecure marker.
pub const CHIP_NEUTRAL: u32 = 0x9fb4c9;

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
/// Minimum width and height of every pointer hit target (WCAG 2.5.8 / V8).
pub const HIT_TARGET: f32 = 32.0;
/// Window accent ring thickness used for keyboard focus (V5).
pub const FOCUS_RING_WIDTH: f32 = 2.0;

/// Default window size. Wider and less tall than the V1 sliver so the omnibox
/// and toolbar have room for their controls (W1).
pub const WINDOW_WIDTH: f32 = 960.0;
pub const WINDOW_HEIGHT: f32 = 720.0;
/// Smallest size the user may resize the window to before the toolbar wraps
/// into unusable slivers.
pub const WINDOW_MIN_WIDTH: f32 = 640.0;
pub const WINDOW_MIN_HEIGHT: f32 = 400.0;

// ---------------------------------------------------------------------------
// gpui builders
// ---------------------------------------------------------------------------

#[cfg(feature = "gpui-window")]
pub use gpui_builders::{button, disabled_button, focus_ring, ghost_button};

#[cfg(feature = "gpui-window")]
mod gpui_builders {
    use gpui::{
        ClickEvent, Div, ElementId, InteractiveElement, IntoElement, ParentElement, Stateful,
        StatefulInteractiveElement, Styled, Window, div, px, rgb,
    };

    use super::{
        ACCENT, CONTROL, DISABLED_TEXT, HIT_TARGET, HOVER, PRESSED, SPACE_1, SPACE_2, TEXT,
    };

    /// Standard clickable button: control surface, hover highlight, pressed
    /// state and a hit target no smaller than [`HIT_TARGET`].
    pub fn button(
        id: impl Into<ElementId>,
        label: impl IntoElement,
        on_click: impl Fn(&ClickEvent, &mut Window, &mut gpui::App) + 'static,
    ) -> Stateful<Div> {
        div()
            .id(id)
            .cursor_pointer()
            .flex()
            .items_center()
            .justify_center()
            .min_w(px(HIT_TARGET))
            .min_h(px(HIT_TARGET))
            .rounded_md()
            .px(px(SPACE_2))
            .py(px(SPACE_1))
            .bg(rgb(CONTROL))
            .hover(|s| s.bg(rgb(HOVER)))
            .active(|s| s.bg(rgb(PRESSED)))
            .focusable()
            .focus(focus_ring)
            .child(label)
            .on_click(on_click)
    }

    /// Non-interactive twin of [`button`]: muted text, no hover/pressed state
    /// and no click handler, so a click is ignored rather than queued.
    pub fn disabled_button(id: impl Into<ElementId>, label: impl IntoElement) -> Stateful<Div> {
        div()
            .id(id)
            .flex()
            .items_center()
            .justify_center()
            .min_w(px(HIT_TARGET))
            .min_h(px(HIT_TARGET))
            .rounded_md()
            .px(px(SPACE_2))
            .py(px(SPACE_1))
            .bg(rgb(CONTROL))
            .text_color(rgb(DISABLED_TEXT))
            .child(label)
    }

    /// Borderless button that only reveals a surface on hover.
    pub fn ghost_button(
        id: impl Into<ElementId>,
        label: impl IntoElement,
        on_click: impl Fn(&ClickEvent, &mut Window, &mut gpui::App) + 'static,
    ) -> Stateful<Div> {
        div()
            .id(id)
            .cursor_pointer()
            .flex()
            .items_center()
            .justify_center()
            .min_w(px(HIT_TARGET))
            .min_h(px(HIT_TARGET))
            .rounded_md()
            .px(px(SPACE_2))
            .py(px(SPACE_1))
            .text_color(rgb(TEXT))
            .hover(|s| s.bg(rgb(HOVER)))
            .active(|s| s.bg(rgb(PRESSED)))
            .focusable()
            .focus(focus_ring)
            .child(label)
            .on_click(on_click)
    }

    /// Two-pixel accent outline for keyboard focus (V5). Applied on top of the
    /// element's own style, so callers keep their background, padding and text
    /// color.
    pub fn focus_ring(s: gpui::StyleRefinement) -> gpui::StyleRefinement {
        s.border_2().border_color(rgb(ACCENT)).rounded_md()
    }
}

// ---------------------------------------------------------------------------
// Contrast helpers + tests
// ---------------------------------------------------------------------------

#[cfg(test)]
// These checks intentionally assert properties of the design constants.
#[allow(clippy::assertions_on_constants)]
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
            "PRESSED",
            "DISABLED_TEXT",
            "SELECTION",
            "BADGE_SURFACE",
            "TEXT",
            "MUTED",
            "MUTED_SUBTLE",
            "ACCENT",
            "WARNING",
            "ERROR",
            "SECURE",
            "INSECURE",
            "CHIP_NEUTRAL",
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
            "HIT_TARGET",
            "FOCUS_RING_WIDTH",
            "WINDOW_WIDTH",
            "WINDOW_HEIGHT",
            "WINDOW_MIN_WIDTH",
            "WINDOW_MIN_HEIGHT",
        ];
        let mut seen = std::collections::BTreeSet::new();
        for name in names {
            assert!(seen.insert(name), "duplicate semantic token name: {name}");
        }
    }

    #[test]
    fn selected_row_is_distinct_from_hover() {
        // Mutation proof for T6: if SELECTION were re-aliased to HOVER (the
        // old V1 behaviour) the keyboard selection would again be
        // indistinguishable from the pointer hover wash.
        assert_ne!(super::SELECTION, super::HOVER);
        assert_ne!(super::SELECTION, super::CONTROL);
        assert_ne!(super::SELECTION, super::PRESSED);
        assert_ne!(super::SELECTION, super::FIELD);
        assert_ne!(super::SELECTION, super::BG);
    }

    #[test]
    fn primary_text_meets_wcag_aa_on_every_surface() {
        let surfaces = [
            ("BG", super::BG),
            ("FIELD", super::FIELD),
            ("CONTROL", super::CONTROL),
            ("HOVER", super::HOVER),
            ("PRESSED", super::PRESSED),
            ("SELECTION", super::SELECTION),
            ("BADGE_SURFACE", super::BADGE_SURFACE),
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
            ("MUTED on SELECTION", super::MUTED, super::SELECTION),
            ("TEXT on SELECTION", super::TEXT, super::SELECTION),
            ("MUTED_SUBTLE on BG", super::MUTED_SUBTLE, super::BG),
            ("MUTED_SUBTLE on HOVER", super::MUTED_SUBTLE, super::HOVER),
            ("TEXT on BADGE_SURFACE", super::TEXT, super::BADGE_SURFACE),
        ];
        for (label, fg, bg) in pairs {
            let ratio = contrast_ratio(fg, bg);
            println!("{label}: {ratio:.3}:1");
            assert!(ratio.is_finite() && ratio >= 1.0);
        }
    }

    #[test]
    fn hit_target_meets_minimum_size() {
        assert!(
            super::HIT_TARGET >= 32.0,
            "hit target {} is below the 32x32 minimum",
            super::HIT_TARGET
        );
    }

    #[test]
    fn focus_ring_is_two_pixels() {
        assert_eq!(super::FOCUS_RING_WIDTH, 2.0);
    }

    #[test]
    fn pressed_state_is_visually_distinct() {
        // Mutation proof: if `.active()` reused CONTROL (or HOVER) the press
        // feedback would vanish and this fails.
        assert_ne!(super::PRESSED, super::CONTROL);
        assert_ne!(super::PRESSED, super::HOVER);
    }

    #[test]
    fn disabled_text_is_distinct_from_enabled_text() {
        // Mutation proof: disabled buttons must not look enabled.
        assert_ne!(super::DISABLED_TEXT, super::TEXT);
        assert_ne!(super::DISABLED_TEXT, super::MUTED);
    }

    #[test]
    fn window_min_size_is_usable() {
        assert!(super::WINDOW_MIN_WIDTH >= super::HIT_TARGET * 4.0);
        assert!(super::WINDOW_MIN_HEIGHT >= super::HIT_TARGET * 4.0);
        assert!(super::WINDOW_MIN_WIDTH > 0.0 && super::WINDOW_MIN_HEIGHT > 0.0);
    }

    #[test]
    fn default_window_fits_inside_minimum() {
        assert!(super::WINDOW_WIDTH >= super::WINDOW_MIN_WIDTH);
        assert!(super::WINDOW_HEIGHT >= super::WINDOW_MIN_HEIGHT);
    }
}
