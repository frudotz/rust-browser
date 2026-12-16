//! Who is waiting for what on a DevTools connection.
//!
//! Everything Chromium sends on the pipe is one of two things: the answer to a
//! command, which carries the command's `id`, or an event, which carries a
//! `method` and, for a page this client is attached to, that page's
//! `sessionId`. The router hands each to whoever asked for it: an answer to
//! the call that is waiting on it, an event to everyone who subscribed to its
//! session.
//!
//! When a session ends (`Target.detachedFromTarget`, which Chromium sends when
//! a page closes, crashes or is detached), calls still waiting on it are told
//! so at once instead of running out their time, and its subscribers' streams
//! end.
//!
//! Nothing here touches Chromium, so it is the same on every platform and is
//! tested without a browser.

use std::{
    collections::HashMap,
    sync::{mpsc, Mutex},
};

use serde_json::Value;

/// What a command came back with: its `result`, or the reason it failed.
pub type Answer = Result<Value, String>;

/// Something that happened in a page, as DevTools reported it.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    /// Such as `Page.frameNavigated`.
    pub method: String,
    pub params: Value,
}

/// What a waiting call is told when its page goes away before answering.
pub const SESSION_ENDED: &str = "the page went away";

struct Waiting {
    sender: mpsc::Sender<Answer>,
    /// The session the command was sent in, if any.
    session: Option<String>,
}

#[derive(Default)]
struct State {
    waiting: HashMap<u64, Waiting>,
    /// Per session, everyone listening. A listener that has gone is dropped
    /// the next time an event finds it gone.
    listeners: HashMap<String, Vec<mpsc::Sender<Event>>>,
}

/// See the module documentation.
#[derive(Default)]
pub struct Router {
    state: Mutex<State>,
}

impl Router {
    /// Notes that command `id` is about to be sent, in `session` if given, and
    /// gives the receiver its answer will arrive on.
    pub fn expect(&self, id: u64, session: Option<&str>) -> mpsc::Receiver<Answer> {
        let (sender, receiver) = mpsc::channel();
        self.lock().waiting.insert(
            id,
            Waiting {
                sender,
                session: session.map(str::to_string),
            },
        );
        receiver
    }

    /// Stops waiting for command `id`, as when it timed out.
    pub fn forget(&self, id: u64) {
        self.lock().waiting.remove(&id);
    }

    /// Everything that happens from now on in `session`. The stream ends when
    /// the session does.
    pub fn subscribe(&self, session: &str) -> mpsc::Receiver<Event> {
        let (sender, receiver) = mpsc::channel();
        self.lock()
            .listeners
            .entry(session.to_string())
            .or_default()
            .push(sender);
        receiver
    }

    /// Ends `session` as far as this side is concerned: its waiting calls fail
    /// and its streams end. For a detach this client asked for itself, which
    /// Chromium may not report as an event.
    pub fn end_session(&self, session: &str) {
        let mut state = self.lock();
        state.listeners.remove(session);
        let ended: Vec<u64> = state
            .waiting
            .iter()
            .filter(|(_, waiting)| waiting.session.as_deref() == Some(session))
            .map(|(id, _)| *id)
            .collect();
        for id in ended {
            if let Some(waiting) = state.waiting.remove(&id) {
                waiting.sender.send(Err(SESSION_ENDED.to_string())).ok();
            }
        }
    }

    /// Passes on one message from Chromium.
    pub fn handle(&self, message: &Value) {
        if let Some(id) = message.get("id").and_then(Value::as_u64) {
            self.answer(id, message);
            return;
        }
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            return;
        };
        let event = Event {
            method: method.to_string(),
            params: message.get("params").cloned().unwrap_or(Value::Null),
        };
        match message.get("sessionId").and_then(Value::as_str) {
            Some(session) => self.tell(session, event),
            // Of the browser's own events, only one matters here: a session
            // of ours ended, so nobody should wait on its page any longer.
            None if event.method == "Target.detachedFromTarget" => {
                if let Some(session) = event.params.get("sessionId").and_then(Value::as_str) {
                    self.end_session(session);
                }
            }
            None => {}
        }
    }

    fn answer(&self, id: u64, message: &Value) {
        let Some(waiting) = self.lock().waiting.remove(&id) else {
            // Its caller gave up waiting.
            return;
        };
        let answer = match message.get("error") {
            Some(error) => Err(error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("DevTools refused the command")
                .to_string()),
            None => Ok(message.get("result").cloned().unwrap_or(Value::Null)),
        };
        waiting.sender.send(answer).ok();
    }

    fn tell(&self, session: &str, event: Event) {
        let mut state = self.lock();
        let Some(listeners) = state.listeners.get_mut(session) else {
            return;
        };
        listeners.retain(|listener| listener.send(event.clone()).is_ok());
        if listeners.is_empty() {
            state.listeners.remove(session);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // A panic while holding the lock leaves nothing half-done that matters
        // here: every change is a single insert or remove.
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;

    const SOON: Duration = Duration::from_millis(100);

    #[test]
    fn an_answer_reaches_its_call() {
        let router = Router::default();
        let answer = router.expect(7, None);
        router.handle(&json!({ "id": 7, "result": { "ok": true } }));
        assert_eq!(
            answer.recv_timeout(SOON).unwrap(),
            Ok(json!({ "ok": true }))
        );
    }

    #[test]
    fn an_error_says_why() {
        let router = Router::default();
        let answer = router.expect(1, None);
        router.handle(&json!({ "id": 1, "error": { "code": -32000, "message": "No node" } }));
        assert_eq!(
            answer.recv_timeout(SOON).unwrap(),
            Err("No node".to_string())
        );
    }

    #[test]
    fn an_answer_nobody_waits_for_is_dropped() {
        let router = Router::default();
        let answer = router.expect(3, None);
        router.forget(3);
        router.handle(&json!({ "id": 3, "result": {} }));
        assert!(answer.recv_timeout(SOON).is_err());
    }

    #[test]
    fn events_go_to_their_session_only() {
        let router = Router::default();
        let first = router.subscribe("A");
        let second = router.subscribe("B");
        router.handle(&json!({
            "sessionId": "A",
            "method": "Page.frameNavigated",
            "params": { "frame": { "id": "main" } },
        }));
        let event = first.recv_timeout(SOON).unwrap();
        assert_eq!(event.method, "Page.frameNavigated");
        assert_eq!(event.params["frame"]["id"], "main");
        assert!(second.recv_timeout(SOON).is_err());
    }

    #[test]
    fn every_listener_of_a_session_hears_it() {
        let router = Router::default();
        let first = router.subscribe("A");
        let second = router.subscribe("A");
        router.handle(&json!({ "sessionId": "A", "method": "Page.loadEventFired", "params": {} }));
        assert!(first.recv_timeout(SOON).is_ok());
        assert!(second.recv_timeout(SOON).is_ok());
    }

    #[test]
    fn a_listener_that_left_is_let_go() {
        let router = Router::default();
        drop(router.subscribe("A"));
        let staying = router.subscribe("A");
        router.handle(&json!({ "sessionId": "A", "method": "X.y", "params": {} }));
        assert!(staying.recv_timeout(SOON).is_ok());
        assert_eq!(router.lock().listeners["A"].len(), 1);
    }

    #[test]
    fn a_detached_session_fails_its_calls_and_ends_its_stream() {
        let router = Router::default();
        let in_session = router.expect(10, Some("A"));
        let elsewhere = router.expect(11, Some("B"));
        let events = router.subscribe("A");
        router.handle(&json!({
            "method": "Target.detachedFromTarget",
            "params": { "sessionId": "A", "targetId": "T" },
        }));
        assert_eq!(
            in_session.recv_timeout(SOON).unwrap(),
            Err(SESSION_ENDED.to_string())
        );
        assert!(matches!(
            events.recv_timeout(SOON),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
        // Another session's call is still waiting for its answer.
        assert!(matches!(
            elsewhere.recv_timeout(SOON),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
    }

    #[test]
    fn ending_a_session_here_does_the_same() {
        let router = Router::default();
        let call = router.expect(4, Some("A"));
        router.end_session("A");
        assert_eq!(
            call.recv_timeout(SOON).unwrap(),
            Err(SESSION_ENDED.to_string())
        );
    }

    #[test]
    fn a_message_that_is_neither_is_ignored() {
        let router = Router::default();
        router.handle(&json!({ "something": "else" }));
        router.handle(&json!("not even an object"));
    }
}
