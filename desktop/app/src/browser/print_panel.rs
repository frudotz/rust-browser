//! The print panel: Print (Cmd/Ctrl-P, the page's own menu) makes a PDF of
//! the page, opens it in a tab so it can be looked over, and hangs a card
//! over it with what to do next: save it, print it, or leave. The system's
//! print dialog, which has no preview, comes only from the Print button.
//!
//! The PDF is made by `Webview::print_to_pdf` into the temp directory, and
//! the preview is the engine's own PDF viewer showing that file.

use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
};

use gpui::{div, prelude::*, AnyElement, Context, Window};
use gpui_cef::{PdfMargins, PdfOptions};

use super::{
    notice,
    page_ui::{downloads_dir, pdf_file_name},
    BrowserWindow,
};

/// The print in progress in a window.
pub(super) struct PrintPanel {
    /// The tab being printed.
    source: u64,
    /// The tab showing the preview, once there is one.
    preview: Option<u64>,
    /// The PDF being made, or showing in `preview`.
    pdf: PathBuf,
    /// The one `preview` shows while a newer one is made.
    old_pdf: Option<PathBuf>,
    ready: bool,
    options: PdfOptions,
    /// What the PDF is called when saved.
    name: String,
}

impl PrintPanel {
    fn discard_files(&mut self) {
        for path in std::iter::once(&self.pdf).chain(self.old_pdf.as_ref()) {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Where the next preview goes: a name not used before in this run.
fn temp_pdf() -> PathBuf {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    std::env::temp_dir().join(format!(
        "orbit-print-{}-{}.pdf",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ))
}

/// A `file:` URL for `path`, with what a URL cannot hold escaped.
fn file_url(path: &Path) -> String {
    let path = path.to_string_lossy().replace('\\', "/");
    let mut url = String::from("file://");
    if !path.starts_with('/') {
        url.push('/');
    }
    for byte in path.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'/' | b'-' | b'_' | b'.' | b'~' | b':' => {
                url.push(byte as char)
            }
            _ => url.push_str(&format!("%{byte:02X}")),
        }
    }
    url
}

fn next_margins(margins: PdfMargins) -> PdfMargins {
    match margins {
        PdfMargins::Default => PdfMargins::None,
        PdfMargins::None => PdfMargins::Minimum,
        PdfMargins::Minimum => PdfMargins::Default,
    }
}

fn margins_label(margins: PdfMargins) -> &'static str {
    match margins {
        PdfMargins::Default => "Margins: Default",
        PdfMargins::None => "Margins: None",
        PdfMargins::Minimum => "Margins: Minimum",
    }
}

impl BrowserWindow {
    /// Starts a print of `tab` (the active one if none is given): makes the
    /// PDF for the preview. Printing the preview itself goes straight to the
    /// system dialog, as there is nothing to preview.
    pub(super) fn start_print(
        &mut self,
        tab: Option<u64>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(source) = tab.or(self.active) else {
            return;
        };
        if self
            .print_panel
            .as_ref()
            .is_some_and(|panel| panel.preview == Some(source))
        {
            if let Some(page) = self.page_of(source) {
                page.read(cx).print();
            }
            return;
        }
        let Some(page) = self.page_of(source) else {
            return;
        };
        let name = self
            .all_tabs()
            .find(|tab| tab.id == source)
            .map(|tab| pdf_file_name(&tab.title(cx)))
            .unwrap_or_else(|| pdf_file_name(""));
        self.close_print_panel(_window, cx);
        let panel = PrintPanel {
            source,
            preview: None,
            pdf: temp_pdf(),
            old_pdf: None,
            ready: false,
            options: PdfOptions::default(),
            name,
        };
        page.read(cx).print_to_pdf(&panel.pdf, panel.options);
        self.print_panel = Some(panel);
        cx.notify();
    }

    /// Makes the PDF again after an option changed.
    fn remake_print(&mut self, cx: &mut Context<Self>) {
        let Some(source) = self
            .print_panel
            .as_ref()
            .filter(|panel| panel.ready)
            .map(|panel| panel.source)
        else {
            return;
        };
        let Some(page) = self.page_of(source) else {
            return;
        };
        let Some(panel) = self.print_panel.as_mut() else {
            return;
        };
        panel.ready = false;
        if let Some(old) = panel.old_pdf.replace(std::mem::replace(&mut panel.pdf, temp_pdf())) {
            let _ = std::fs::remove_file(old);
        }
        page.read(cx).print_to_pdf(&panel.pdf, panel.options);
        cx.notify();
    }

    /// A PDF the page was asked for is done. Returns whether the print panel
    /// asked for it, and so whether it is spoken for.
    pub(super) fn on_print_pdf(
        &mut self,
        path: &Path,
        ok: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(panel) = self.print_panel.as_mut() else {
            return false;
        };
        if panel.pdf.file_name() != path.file_name() {
            return false;
        }
        if !ok {
            self.close_print_panel(window, cx);
            self.show_toast("Could not prepare the print preview", cx);
            return true;
        }
        panel.ready = true;
        let url = file_url(&panel.pdf);
        let previous = panel.preview;
        let id = self.add_tab(url, String::new(), "world", false);
        if let Some(panel) = self.print_panel.as_mut() {
            panel.preview = Some(id);
        }
        self.activate(id, window, cx);
        if let Some(previous) = previous {
            self.remove_tab(previous, window, cx);
        }
        if let Some(old) = self.print_panel.as_mut().and_then(|p| p.old_pdf.take()) {
            let _ = std::fs::remove_file(old);
        }
        cx.notify();
        true
    }

    /// Leaves the preview: its tab and its files go.
    pub(super) fn close_print_panel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(mut panel) = self.print_panel.take() else {
            return;
        };
        panel.discard_files();
        if let Some(preview) = panel.preview {
            if self.all_tabs().any(|tab| tab.id == preview) {
                self.remove_tab(preview, window, cx);
            }
        }
        cx.notify();
    }

    /// Asks where to put the PDF being shown, and copies it there.
    fn save_print(&mut self, cx: &mut Context<Self>) {
        let Some(panel) = self.print_panel.as_ref().filter(|panel| panel.ready) else {
            return;
        };
        let (source, name) = (panel.pdf.clone(), panel.name.clone());
        let chosen = cx.prompt_for_new_path(&downloads_dir(), Some(&name));
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(path))) = chosen.await {
                let saved = std::fs::copy(&source, &path).is_ok();
                this.update(cx, |this, cx| this.on_pdf_saved(saved, cx)).ok();
            }
        })
        .detach();
    }

    /// The Print button: the system's dialog, for the page that was printed.
    fn print_for_real(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(source) = self.print_panel.as_ref().map(|panel| panel.source) else {
            return;
        };
        self.close_print_panel(window, cx);
        if let Some(page) = self.page_of(source) {
            self.activate(source, window, cx);
            page.read(cx).print();
        }
    }

    /// The card over the preview, while the preview is what is showing.
    pub(super) fn render_print_panel(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let panel = self.print_panel.as_ref()?;
        let showing = match panel.preview {
            Some(preview) => self.active == Some(preview),
            None => self.active == Some(panel.source),
        };
        if !showing {
            return None;
        }
        let detail = if panel.ready {
            "Look it over, then save it or print it."
        } else {
            "Preparing the preview…"
        };
        let options = div()
            .flex()
            .gap_1()
            .child(
                notice::button(
                    "print-orientation",
                    if panel.options.landscape {
                        "Landscape"
                    } else {
                        "Portrait"
                    },
                    false,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    if let Some(panel) = this.print_panel.as_mut() {
                        panel.options.landscape = !panel.options.landscape;
                    }
                    this.remake_print(cx);
                })),
            )
            .child(
                notice::button("print-margins", margins_label(panel.options.margins), false)
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Some(panel) = this.print_panel.as_mut() {
                            panel.options.margins = next_margins(panel.options.margins);
                        }
                        this.remake_print(cx);
                    })),
            );
        let body = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(notice::text("Print", Some(detail.to_string())))
            .child(options);
        let buttons = vec![
            notice::button("print-cancel", "Cancel", false)
                .on_click(cx.listener(|this, _, window, cx| this.close_print_panel(window, cx)))
                .into_any_element(),
            notice::button("print-save", "Save as PDF", false)
                .on_click(cx.listener(|this, _, _, cx| this.save_print(cx)))
                .into_any_element(),
            notice::button("print-print", "Print", true)
                .on_click(cx.listener(|this, _, window, cx| this.print_for_real(window, cx)))
                .into_any_element(),
        ];
        Some(notice::card("print-panel", "download", body, buttons).into_any_element())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_urls_are_escaped() {
        assert_eq!(
            file_url(Path::new("/tmp/a b/orbit#1.pdf")),
            "file:///tmp/a%20b/orbit%231.pdf"
        );
        assert_eq!(
            file_url(Path::new(r"C:\Users\x\print.pdf")),
            "file:///C:/Users/x/print.pdf"
        );
    }

    #[test]
    fn margins_cycle_through_all() {
        let mut margins = PdfMargins::Default;
        let mut seen = vec![];
        for _ in 0..3 {
            margins = next_margins(margins);
            seen.push(margins);
        }
        assert_eq!(seen, [PdfMargins::None, PdfMargins::Minimum, PdfMargins::Default]);
    }
}
