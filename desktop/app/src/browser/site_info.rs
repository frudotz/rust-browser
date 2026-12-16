//! The site info popover, from the button in the address field: how the page
//! got here, its certificate, and what the site has been allowed.
//!
//! It is a panel window laid over the browser window, like the command bar,
//! because gpui cannot draw over a windowed page.

use gpui::{
    div, point, prelude::*, px, rgba, App, Context, Div, ElementId, EventEmitter, FocusHandle,
    FontWeight, KeyDownEvent, MouseButton, Pixels, Point, Role, SharedString, Stateful,
    Subscription, Window, WindowBackgroundAppearance, WindowBounds, WindowKind, WindowOptions,
};
use gpui_cef::{PageSecurity, SiteCertificate};

use super::{close_overlay, BrowserWindow};
use crate::{
    site_settings::{self, SitePermission},
    style::*,
    url::display_host,
};

/// How wide the popover is, and how far down it hangs from the address.
const WIDTH: f32 = 320.;
const ANCHOR_TOP: f32 = TITLEBAR_HEIGHT + 42.;
const SECONDS_PER_DAY: i64 = 86_400;

/// The popover is done with. `deactivated`: because something else was clicked,
/// which keeps the keyboard.
pub(super) struct Dismissed {
    deactivated: bool,
}

pub(super) struct SiteInfo {
    /// The site, if decisions can be kept for it.
    origin: Option<String>,
    host: String,
    connection: Connection,
    certificate: Option<SiteCertificate>,
    permissions: Vec<SitePermission>,
    anchor: Point<Pixels>,
    focus: FocusHandle,
    done: bool,
    _activation: Option<Subscription>,
}

impl EventEmitter<Dismissed> for SiteInfo {}

/// How a page got here, as the user is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Connection {
    icon: &'static str,
    title: &'static str,
    detail: &'static str,
}

const NOT_ENCRYPTED: Connection = Connection {
    icon: "alert-triangle",
    title: "Not secure",
    detail: "Anything sent to this site can be read on the way.",
};
const BAD_CERTIFICATE: Connection = Connection {
    icon: "alert-triangle",
    title: "Not secure",
    detail: "This site's certificate has a problem.",
};
const MIXED_CONTENT: Connection = Connection {
    icon: "alert-triangle",
    title: "Partly secure",
    detail: "Parts of this page came over an unencrypted connection.",
};
const SECURE: Connection = Connection {
    icon: "lock",
    title: "Connection is secure",
    detail: "This page came over an encrypted connection.",
};
const NOT_KNOWN_YET: Connection = Connection {
    icon: "world",
    title: "Checking this page",
    detail: "Nothing is known about its connection yet.",
};
const LOCAL_FILE: Connection = Connection {
    icon: "world",
    title: "File on this Mac",
    detail: "This page did not come from the network.",
};
const EXTENSION_PAGE: Connection = Connection {
    icon: "puzzle",
    title: "Extension page",
    detail: "This page is part of an extension.",
};
const NO_SITE: Connection = Connection {
    icon: "world",
    title: "No site",
    detail: "This page did not come from the network.",
};

/// What to say about the page at `url`. A page on its way in has an empty
/// status with nothing wrong in it, and is not called insecure for that.
fn connection(url: &str, security: Option<&PageSecurity>) -> Connection {
    let (scheme, _) = url.split_once(':').unwrap_or_default();
    match scheme.to_ascii_lowercase().as_str() {
        "http" => NOT_ENCRYPTED,
        "file" => LOCAL_FILE,
        "chrome-extension" => EXTENSION_PAGE,
        "https" => match security {
            Some(security) if security.certificate_errors => BAD_CERTIFICATE,
            Some(security) if security.encrypted && security.insecure_content => MIXED_CONTENT,
            Some(security) if security.encrypted => SECURE,
            _ => NOT_KNOWN_YET,
        },
        _ => NO_SITE,
    }
}

/// A date as "12 Mar 2027", from seconds since the Unix epoch. In UTC, which
/// is what a certificate's dates are in.
fn format_date(seconds: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    // Howard Hinnant's civil_from_days: counts in 400-year eras from a year
    // that starts in March, which puts the leap day last.
    let days = seconds.div_euclid(SECONDS_PER_DAY) + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + (month <= 2) as i64;
    format!("{day} {} {year}", MONTHS[(month - 1) as usize])
}

impl SiteInfo {
    fn new(url: &str, security: Option<PageSecurity>, cx: &mut Context<Self>) -> Self {
        let origin = site_settings::origin_of(url);
        Self {
            permissions: site_settings::permissions(url),
            origin,
            host: display_host(url),
            connection: connection(url, security.as_ref()),
            certificate: security.and_then(|security| security.certificate),
            anchor: point(px(10.), px(ANCHOR_TOP)),
            focus: cx.focus_handle(),
            done: false,
            _activation: None,
        }
    }

    /// Takes the keyboard in the window it shows in, and goes when that stops
    /// being the active one.
    fn attach(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        window.focus(&self.focus, cx);
        self._activation = Some(cx.observe_window_activation(window, |this, window, cx| {
            if !window.is_window_active() {
                this.finish(true, cx);
            }
        }));
    }

    fn finish(&mut self, deactivated: bool, cx: &mut Context<Self>) {
        if !std::mem::replace(&mut self.done, true) {
            cx.emit(Dismissed { deactivated });
        }
    }

    fn revoke(&mut self, kind: &str, cx: &mut Context<Self>) {
        if let Some(origin) = &self.origin {
            site_settings::revoke(origin, kind, cx);
            self.permissions = site_settings::permissions(origin);
            cx.notify();
        }
    }

    fn revoke_all(&mut self, cx: &mut Context<Self>) {
        if let Some(origin) = &self.origin {
            site_settings::revoke_site(origin, cx);
            self.permissions.clear();
            cx.notify();
        }
    }

    fn render_certificate(certificate: &SiteCertificate) -> Div {
        let row = |label: &'static str, value: String| {
            div()
                .flex()
                .gap_2()
                .text_xs()
                .child(
                    div()
                        .w(px(56.))
                        .flex_shrink_0()
                        .text_color(rgba(colors().text_faint))
                        .child(label),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_color(rgba(colors().text_dim))
                        .child(SharedString::from(value)),
                )
        };
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(row("Issued to", certificate.subject.clone()))
            .child(row("Issued by", certificate.issuer.clone()))
            .children(
                certificate
                    .expires
                    .map(|expires| row("Expires", format_date(expires))),
            )
    }

    fn render_permission(
        &self,
        index: usize,
        permission: &SitePermission,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let kind = permission.kind.clone();
        div()
            .flex()
            .items_center()
            .gap_2()
            .h(px(28.))
            .text_sm()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_color(rgba(colors().text))
                    .child(SharedString::from(permission.label())),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .text_xs()
                    .text_color(rgba(colors().text_dim))
                    .child(if permission.allowed {
                        "Allowed"
                    } else {
                        "Blocked"
                    }),
            )
            .child(
                revoke_button(
                    ElementId::NamedInteger("revoke".into(), index as u64),
                    "Revoke",
                )
                .on_click(cx.listener(move |this, _, _, cx| this.revoke(&kind, cx))),
            )
    }
}

/// Goes back to asking. The site only has to ask again, so this has no need to
/// look dangerous.
fn revoke_button(id: impl Into<ElementId>, label: &'static str) -> Stateful<Div> {
    div()
        .id(id)
        .flex_shrink_0()
        .px_2()
        .py(px(3.))
        .rounded(px(6.))
        .text_xs()
        .cursor_pointer()
        .text_color(rgba(colors().text_dim))
        .hover(|style| style.bg(rgba(colors().glass_hover)))
        .child(label)
}

impl Render for SiteInfo {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let permissions: Vec<_> = self
            .permissions
            .clone()
            .iter()
            .enumerate()
            .map(|(index, permission)| self.render_permission(index, permission, cx))
            .collect();
        let divider = || div().h(px(1.)).my_2().bg(rgba(colors().stroke));
        let panel = floating_glass()
            .absolute()
            .left(self.anchor.x)
            .top(self.anchor.y)
            .w(px(WIDTH))
            .p_3()
            .rounded(px(12.))
            .flex()
            .flex_col()
            .text_color(rgba(colors().text))
            // Clicks inside the panel must not count as clicks outside it.
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(
                div()
                    .truncate()
                    .text_sm()
                    .font_weight(FontWeight::MEDIUM)
                    .child(SharedString::from(self.host.clone())),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .mt_1()
                    .text_sm()
                    .child(icon(self.connection.icon, rgba(colors().text_dim)))
                    .child(self.connection.title),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgba(colors().text_dim))
                    .child(self.connection.detail),
            )
            .when_some(self.certificate.as_ref(), |panel, certificate| {
                panel
                    .child(divider())
                    .child(Self::render_certificate(certificate))
            })
            .when(self.origin.is_some(), |panel| {
                let empty = permissions.is_empty();
                let several = permissions.len() > 1;
                panel
                    .child(divider())
                    .when(empty, |panel| {
                        panel.child(
                            div()
                                .text_xs()
                                .text_color(rgba(colors().text_dim))
                                .child("Nothing has been allowed or blocked for this site."),
                        )
                    })
                    .children(permissions)
                    .when(several, |panel| {
                        panel.child(
                            div().flex().justify_end().mt_1().child(
                                revoke_button("revoke-all", "Revoke All")
                                    .on_click(cx.listener(|this, _, _, cx| this.revoke_all(cx))),
                            ),
                        )
                    })
            });

        // The window is see-through. A click on it anywhere but the panel
        // closes the panel.
        div()
            .relative()
            .size_full()
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, _, cx| {
                if event.keystroke.key == "escape" {
                    this.finish(false, cx);
                }
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| this.finish(false, cx)),
            )
            .child(panel)
    }
}

impl BrowserWindow {
    /// The button at the end of the address field, for the page's controls.
    /// It shows only while the pointer is on the field, as in Arc, unless
    /// something is wrong with the connection: that warning always shows.
    /// The warning in the address pill when something is wrong with the
    /// connection, which opens site info. Nothing otherwise: site info is a
    /// command then (Site Info), and the pill keeps to the address.
    pub(super) fn render_site_info_button(
        &self,
        cx: &mut Context<Self>,
    ) -> Option<impl IntoElement> {
        let url = self.active_tab().map(|tab| tab.url(cx));
        let security = self
            .active_webview()
            .and_then(|page| page.read(cx).page_security());
        let icon_name = connection(&url.clone().unwrap_or_default(), security.as_ref()).icon;
        if icon_name != "alert-triangle" {
            return None;
        }
        // Part of the address pill: no tile of its own until the pointer is on
        // it. Not `icon_button`: gpui panics when `hover` is set twice on one
        // element.
        let enabled = url.is_some();
        let tile = div()
            .id("site-info")
            .role(Role::Button)
            .aria_label("Connection Not Secure")
            .flex()
            .flex_shrink_0()
            .items_center()
            .justify_center()
            .size(px(26.))
            .rounded(px(7.))
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(icon(
                icon_name,
                if enabled {
                    rgba(colors().text_dim)
                } else {
                    rgba(colors().text_faint)
                },
            ));
        Some(if enabled {
            tile.cursor_pointer()
                .hover(|style| style.bg(rgba(colors().glass_active)))
                .on_click(cx.listener(|this, _, window, cx| {
                    cx.stop_propagation();
                    this.open_site_info(window, cx)
                }))
        } else {
            tile
        })
    }

    pub(super) fn open_site_info(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.close_site_info(cx);
        let Some(url) = self.active_tab().map(|tab| tab.url(cx)) else {
            return;
        };
        let security = self
            .active_webview()
            .and_then(|page| page.read(cx).page_security());
        let info = cx.new(|cx| SiteInfo::new(&url, security, cx));
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(window.bounds())),
            titlebar: None,
            focus: true,
            show: true,
            kind: WindowKind::PopUp,
            is_movable: false,
            is_resizable: false,
            is_minimizable: false,
            display_id: window.display(cx).map(|display| display.id()),
            window_background: WindowBackgroundAppearance::Transparent,
            ..Default::default()
        };
        let over = crate::window_chrome::screen_frame(window);
        let opened = cx.open_window(options, {
            let info = info.clone();
            move |window, cx| {
                crate::window_chrome::lay_over(window, over, cx);
                info.update(cx, |info, cx| info.attach(window, cx));
                info
            }
        });
        match opened {
            Ok(handle) => {
                let dismissed = cx.subscribe_in(&info, window, |this, _, event, window, cx| {
                    let Dismissed { deactivated } = event;
                    this.close_site_info(cx);
                    if !deactivated {
                        window.activate_window();
                        this.focus_page(window, cx);
                    }
                });
                self.page_ui.site_info = Some((handle, dismissed));
            }
            Err(error) => log::error!("could not open site info: {error}"),
        }
    }

    fn close_site_info(&mut self, cx: &mut App) {
        if let Some((handle, _)) = self.page_ui.site_info.take() {
            close_overlay(handle.into(), cx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn security(encrypted: bool) -> PageSecurity {
        PageSecurity {
            encrypted,
            ..Default::default()
        }
    }

    #[test]
    fn a_plain_http_page_is_not_secure_whatever_it_claims() {
        assert_eq!(connection("http://a.com/", None), NOT_ENCRYPTED);
        assert_eq!(
            connection("HTTP://a.com/", Some(&security(true))),
            NOT_ENCRYPTED
        );
    }

    #[test]
    fn an_encrypted_page_with_a_good_certificate_is_secure() {
        assert_eq!(connection("https://a.com/", Some(&security(true))), SECURE);
    }

    #[test]
    fn a_certificate_problem_outweighs_the_encryption() {
        let bad = PageSecurity {
            certificate_errors: true,
            ..security(true)
        };
        assert_eq!(connection("https://a.com/", Some(&bad)), BAD_CERTIFICATE);
    }

    #[test]
    fn plain_content_on_an_encrypted_page_is_called_out() {
        let mixed = PageSecurity {
            insecure_content: true,
            ..security(true)
        };
        assert_eq!(connection("https://a.com/", Some(&mixed)), MIXED_CONTENT);
    }

    #[test]
    fn a_page_on_its_way_in_is_not_accused_of_anything() {
        assert_eq!(connection("https://a.com/", None), NOT_KNOWN_YET);
        assert_eq!(
            connection("https://a.com/", Some(&security(false))),
            NOT_KNOWN_YET
        );
    }

    #[test]
    fn pages_that_are_not_sites_say_what_they_are() {
        assert_eq!(connection("file:///a.html", None), LOCAL_FILE);
        assert_eq!(
            connection("chrome-extension://abc/page.html", None),
            EXTENSION_PAGE
        );
        assert_eq!(connection("about:blank", None), NO_SITE);
        assert_eq!(connection("", None), NO_SITE);
    }

    #[test]
    fn a_date_reads_as_a_date() {
        assert_eq!(format_date(0), "1 Jan 1970");
        assert_eq!(format_date(1_709_164_800), "29 Feb 2024");
        assert_eq!(format_date(1_709_251_199), "29 Feb 2024");
        assert_eq!(format_date(1_709_251_200), "1 Mar 2024");
        assert_eq!(format_date(4_102_444_800), "1 Jan 2100");
        assert_eq!(format_date(-86_400), "31 Dec 1969");
    }
}
