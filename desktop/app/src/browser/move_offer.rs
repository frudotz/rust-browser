//! The card that offers to move the app to Applications, where it can
//! update. See `move_to_applications`.

use gpui::{prelude::*, AnyElement, AsyncApp, Context, WeakEntity};

use super::BrowserWindow;
use crate::move_to_applications::{self, Misplaced};

/// Where the offer has got to.
pub(super) enum MoveOffer {
    Asking(Misplaced),
    Moving,
    /// The copy is in Applications, and the person chose not to quit yet.
    Copied,
    Failed(String),
}

impl BrowserWindow {
    /// Shows the offer on this window, until it is answered.
    pub fn offer_move_to_applications(&mut self, misplaced: Misplaced, cx: &mut Context<Self>) {
        self.move_offer = Some(MoveOffer::Asking(misplaced));
        cx.notify();
    }

    /// Copies the app to Applications off the main thread, then quits and
    /// opens the copy. What goes wrong stays on the card.
    ///
    /// Quitting asks first while something is downloading, and the answer
    /// comes before the copy is told to open once this one is gone: said no
    /// to, nothing is left waiting to open it at some later quit, and the
    /// card says what is left to do.
    pub fn move_to_applications(&mut self, cx: &mut Context<Self>) {
        if matches!(self.move_offer, Some(MoveOffer::Moving)) {
            return;
        }
        self.move_offer = Some(MoveOffer::Moving);
        cx.notify();
        cx.spawn(async move |this, cx| {
            let moved = cx
                .background_executor()
                .spawn(async move { move_to_applications::move_this_app() })
                .await;
            let moved = match moved {
                Ok(moved) => moved,
                Err(error) => return fail(&this, error.message(), cx),
            };
            let agreed = match cx.update(crate::ask_to_quit) {
                Some(answer) => answer.await == Ok(1),
                None => true,
            };
            if !agreed {
                log::info!("copied to Applications; not quitting while downloads are going");
                this.update(cx, |this, cx| {
                    this.move_offer = Some(MoveOffer::Copied);
                    cx.notify();
                })
                .ok();
                return;
            }
            match move_to_applications::open_when_gone(&moved) {
                Ok(()) => {
                    log::info!("copied to Applications; quitting to open the copy");
                    // Deferred, as the Quit command is: quitting looks at
                    // every window, this one included. The question about
                    // downloads has been answered.
                    cx.update(|cx| cx.defer(crate::quit_now));
                }
                Err(error) => fail(
                    &this,
                    format!(
                        "{} was copied to Applications but could not be opened from there \
                         ({error}). Quit, then open it from Applications.",
                        crate::brand::SHORT_NAME
                    ),
                    cx,
                ),
            }
        })
        .detach();
    }
}

/// Leaves what went wrong on the card.
fn fail(this: &WeakEntity<BrowserWindow>, failure: String, cx: &mut AsyncApp) {
    log::warn!("could not move to Applications: {failure}");
    this.update(cx, |this, cx| {
        this.move_offer = Some(MoveOffer::Failed(failure));
        cx.notify();
    })
    .ok();
}

impl BrowserWindow {
    pub(super) fn render_move_offer(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let offer = self.move_offer.as_ref()?;
        let dismiss = |label: &'static str| {
            super::notice::button("move-offer-dismiss", label, false)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.move_offer = None;
                    cx.notify();
                }))
                .into_any_element()
        };
        let (heading, detail, buttons) = match offer {
            MoveOffer::Asking(misplaced) => (
                misplaced.message().to_string(),
                Some("Move it to Applications so it can update?".to_string()),
                vec![
                    dismiss("Not Now"),
                    super::notice::button("move-offer-move", "Move to Applications", true)
                        .on_click(cx.listener(|this, _, _, cx| this.move_to_applications(cx)))
                        .into_any_element(),
                ],
            ),
            MoveOffer::Moving => (
                "Moving to Applications…".to_string(),
                Some(format!(
                    "{} will open again from there.",
                    crate::brand::SHORT_NAME
                )),
                Vec::new(),
            ),
            MoveOffer::Copied => (
                "Copied to Applications".to_string(),
                Some(format!(
                    "Quit {} when the downloads are done, then open it from Applications.",
                    crate::brand::SHORT_NAME
                )),
                vec![dismiss("OK")],
            ),
            MoveOffer::Failed(why) => (
                "Could not move to Applications".to_string(),
                Some(why.clone()),
                vec![dismiss("OK")],
            ),
        };
        Some(
            super::notice::card(
                "move-offer",
                "download",
                super::notice::text(heading, detail),
                buttons,
            )
            .into_any_element(),
        )
    }
}
