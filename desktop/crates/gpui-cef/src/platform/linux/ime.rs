//! Bridges GPUI Linux text input (`zwp_text_input_v3` on Wayland and `XIM` on
//! X11) to CEF's OSR IME methods (`ime_set_composition`, `ime_commit_text`,
//! `ime_finish_composing_text`, `ime_cancel_composition`).
//!
//! All offsets exchanged between GPUI's [`EntityInputHandler`] and CEF's
//! `cef_range_t` are counted in UTF-16 code units.

use std::ops::Range;

use cef::{CompositionUnderline, ImplBrowserHost, Range as CefRange};
use gpui::{Bounds, Context, EntityInputHandler, Pixels, Point, UTF16Selection, Window};

use super::Webview;

impl Webview {
    pub(super) fn commit_now(
        &self,
        text: &str,
        was_composing: bool,
        pending_key: Option<&gpui::Keystroke>,
    ) {
        let Some(host) = self.shared.host() else {
            return;
        };
        if was_composing {
            if text.is_empty() {
                host.ime_cancel_composition();
            } else {
                let replacement_range = invalid_cef_range();
                host.ime_commit_text(Some(&text.into()), Some(&replacement_range), 0);
            }
        } else {
            if let Some(keystroke) = pending_key {
                host.send_key_event(Some(&super::input::key_down_event(keystroke)));
            }
            for event in super::input::text_events(text) {
                host.send_key_event(Some(&event));
            }
        }
        super::pump::schedule(0);
    }

    pub(super) fn compose_now(&self, text: &str, selection: Option<Range<usize>>) {
        let Some(host) = self.shared.host() else {
            return;
        };
        let len = utf16_len(text) as u32;
        let underlines = [CompositionUnderline {
            range: CefRange { from: 0, to: len },
            color: 0xff00_0000,
            ..Default::default()
        }];
        let replacement_range = invalid_cef_range();
        let caret = selection
            .map(cef_range)
            .unwrap_or(CefRange { from: len, to: len });
        host.ime_set_composition(
            Some(&text.into()),
            Some(&underlines),
            Some(&replacement_range),
            Some(&caret),
        );
        super::pump::schedule(0);
    }
}

impl EntityInputHandler for Webview {
    fn text_for_range(
        &mut self,
        range: Range<usize>,
        adjusted_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let composition = self.shared.composition();
        let length = utf16_len(&composition);
        let clamped = range.start.min(length)..range.end.min(length);
        if clamped != range {
            *adjusted_range = Some(clamped.clone());
        }
        Some(utf16_slice(&composition, clamped))
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        let caret = utf16_len(&self.shared.composition());
        Some(UTF16Selection {
            range: caret..caret,
            reversed: false,
        })
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        let length = utf16_len(&self.shared.composition());
        (length > 0).then_some(0..length)
    }

    fn unmark_text(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.shared.set_composition("");
        self.pending_printable_key = None;
        cx.defer_in(window, |this, _, _| {
            if let Some(host) = this.shared.host() {
                host.ime_finish_composing_text(0);
                super::pump::schedule(0);
            }
        });
    }

    fn replace_text_in_range(
        &mut self,
        _range: Option<Range<usize>>,
        text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let was_composing = !self.shared.composition().is_empty();
        self.shared.set_composition("");
        let pending_key = if was_composing {
            None
        } else {
            self.pending_printable_key.take()
        };
        self.pending_printable_key = None;
        let text = text.to_owned();
        cx.defer_in(window, move |this, _, _| {
            this.commit_now(&text, was_composing, pending_key.as_ref());
        });
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        _range: Option<Range<usize>>,
        new_text: &str,
        new_selected_range: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if new_text.is_empty() {
            self.shared.set_composition("");
            self.pending_printable_key = None;
            cx.defer_in(window, |this, _, _| {
                if let Some(host) = this.shared.host() {
                    host.ime_cancel_composition();
                    super::pump::schedule(0);
                }
            });
            return;
        }
        self.shared.set_composition(new_text);
        self.pending_printable_key = None;
        let text = new_text.to_owned();
        cx.defer_in(window, move |this, _, _| {
            this.compose_now(&text, new_selected_range);
        });
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        element_bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let mut bounds = self.shared.composition_bounds(range_utf16)?;
        bounds.origin += element_bounds.origin;
        Some(bounds)
    }

    fn character_index_for_point(
        &mut self,
        _point: Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        None
    }
}

fn cef_range(range: Range<usize>) -> CefRange {
    CefRange {
        from: range.start as u32,
        to: range.end as u32,
    }
}

fn invalid_cef_range() -> CefRange {
    CefRange {
        from: u32::MAX,
        to: u32::MAX,
    }
}

fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

fn utf16_slice(text: &str, range: Range<usize>) -> String {
    let units: Vec<u16> = text.encode_utf16().collect();
    let end = range.end.min(units.len());
    let start = range.start.min(end);
    String::from_utf16_lossy(&units[start..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_helpers_handle_bmp_and_surrogate_pairs_safely() {
        assert_eq!(utf16_len("にほんご"), 4);
        assert_eq!(utf16_len("\u{1F600}"), 2);
        assert_eq!(utf16_slice("にほんご", 1..3), "ほん");
        assert_eq!(utf16_slice("abc", 1..99), "bc");
        assert_eq!(utf16_slice("\u{1F600}", 0..1).chars().count(), 1);
    }
}
