//! Authenticated per-tab tracking of live `WebSocket` / `WebTransport`
//! connections and running Web Audio (`AudioContext`) pipelines.
//!
//! Each tab gets a fresh 128-bit secret nonce that exists solely inside the
//! injected page-world closure (never attached to `window` or reachable from
//! page scripts). Console markers without a constant-time matching nonce are
//! rejected and swallowed before reaching application message handlers.
//!
//! The nonce is rotated on every main-frame navigation and renderer
//! termination, so delayed reports from a previous document are rejected.
//! Frames re-report ("heartbeat") every few seconds while active and a frame's
//! active state expires after [`FRAME_TTL`] unless refreshed, so a frame that
//! vanishes without a `pagehide` cannot pin its tab awake forever.
//!
//! # Known limitation (accepted, not security-impacting)
//!
//! The shim captures `console.debug` when it is injected. A page that shadows
//! `console.debug` before injection could observe the nonce and forge
//! "active" reports. This is accepted: a page can already keep itself awake
//! legitimately by opening a `WebSocket`, and forged reports only affect that
//! tab's own sleep eligibility.

use std::collections::HashMap;
use std::time::{Duration, Instant};

pub(crate) const MARKER_PREFIX: &str = "__gpui_cef_activity__:";
pub(crate) const MAX_FRAMES: usize = 32;
const MAX_FRAME_ID: usize = 16;
const MAX_MARKER_LEN: usize = 128;
/// How long a frame's active state survives without a refresh. The shim
/// heartbeat is 5s, so this tolerates several missed beats.
pub(crate) const FRAME_TTL: Duration = Duration::from_secs(20);
const WARN_INTERVAL: Duration = Duration::from_secs(10);

/// Live in-page connections or Web Audio pipelines that would break if a
/// background tab were put to sleep or discarded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PageActivity {
    /// At least one frame holds an open `WebSocket` (`OPEN`) or established
    /// `WebTransport` session.
    pub live_connection: bool,
    /// At least one frame holds an `AudioContext` in the `running` state.
    pub web_audio: bool,
}

impl PageActivity {
    /// Whether any live connection or running Web Audio context is active.
    pub fn any(&self) -> bool {
        self.live_connection || self.web_audio
    }
}

/// 128-bit random nonce encoded as 32 lowercase hex characters.
pub(crate) fn generate_nonce() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("OS randomness unavailable");
    encode_nonce(&bytes)
}

pub(crate) fn encode_nonce(bytes: &[u8; 16]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Substitutes the per-tab secret nonce into the closure template.
pub(crate) fn shim_source(template: &str, nonce: &str) -> String {
    template.replace("__NONCE__", nonce)
}

/// Whether a frame at `url` should receive the page-world activity shim.
/// Internal `chrome*` and `devtools://` pages are skipped.
pub(crate) fn should_inject(url: &str) -> bool {
    let lower = url.get(..20).unwrap_or(url).to_ascii_lowercase();
    !lower.starts_with("devtools:")
        && !lower.starts_with("chrome:")
        && !lower.starts_with("chrome-")
}

/// Why a console line was not accepted as an activity marker.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MarkerError {
    /// Not an activity marker line at all.
    NotMarker,
    /// Marker prefix present, but nonce missing/wrong or payload malformed.
    Rejected,
}

/// Parsed activity report from a single frame in a tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FrameReport {
    pub(crate) frame: String,
    pub(crate) activity: PageActivity,
}

/// Outcome of inspecting a console line against a tab's [`ActivityTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MarkerOutcome {
    /// Ordinary console line or application message; pass through.
    NotMarker,
    /// Marker prefix matched (accepted or rejected) and must be suppressed.
    Consumed { changed: bool },
}

/// Parses `__gpui_cef_activity__:<nonce>:<frame>:<0|1>:<0|1>`.
/// The nonce is verified in constant time with respect to its contents.
pub(crate) fn parse_marker(line: &str, nonce: &str) -> Result<FrameReport, MarkerError> {
    let rest = line
        .strip_prefix(MARKER_PREFIX)
        .ok_or(MarkerError::NotMarker)?;
    if line.len() > MAX_MARKER_LEN {
        return Err(MarkerError::Rejected);
    }
    let (got_nonce, rest) = rest.split_once(':').ok_or(MarkerError::Rejected)?;
    if nonce.is_empty() || !ct_eq(got_nonce.as_bytes(), nonce.as_bytes()) {
        return Err(MarkerError::Rejected);
    }
    let (frame, rest) = rest.split_once(':').ok_or(MarkerError::Rejected)?;
    if frame.is_empty()
        || frame.len() > MAX_FRAME_ID
        || !frame.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(MarkerError::Rejected);
    }
    let (conn, audio) = rest.split_once(':').ok_or(MarkerError::Rejected)?;
    let live_connection = parse_bit(conn)?;
    let web_audio = parse_bit(audio)?;
    Ok(FrameReport {
        frame: frame.to_string(),
        activity: PageActivity {
            live_connection,
            web_audio,
        },
    })
}

fn parse_bit(s: &str) -> Result<bool, MarkerError> {
    match s {
        "1" => Ok(true),
        "0" => Ok(false),
        _ => Err(MarkerError::Rejected),
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

struct FrameEntry {
    activity: PageActivity,
    seen: Instant,
}

/// Host-side per-tab aggregator of authenticated frame activity markers.
pub(crate) struct ActivityTracker {
    nonce: String,
    frames: HashMap<String, FrameEntry>,
    last_warn: Option<Instant>,
    suppressed_warns: u32,
}

impl Default for ActivityTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ActivityTracker {
    pub(crate) fn new() -> Self {
        Self::with_nonce(generate_nonce())
    }

    pub(crate) fn with_nonce(nonce: String) -> Self {
        Self {
            nonce,
            frames: HashMap::new(),
            last_warn: None,
            suppressed_warns: 0,
        }
    }

    pub(crate) fn shim(&self) -> String {
        shim_source(ACTIVITY_SHIM, &self.nonce)
    }

    pub(crate) fn state(&self) -> PageActivity {
        self.state_at(Instant::now())
    }

    /// Aggregate of frames whose last report is within [`FRAME_TTL`].
    pub(crate) fn state_at(&self, now: Instant) -> PageActivity {
        let live = || {
            self.frames
                .values()
                .filter(|f| now.saturating_duration_since(f.seen) < FRAME_TTL)
        };
        PageActivity {
            live_connection: live().any(|f| f.activity.live_connection),
            web_audio: live().any(|f| f.activity.web_audio),
        }
    }

    /// Clears all frame state and rotates the nonce on main-frame navigation
    /// or renderer termination; reports carrying the old nonce are rejected.
    pub(crate) fn reset(&mut self) -> bool {
        let was_active = self.state().any();
        self.frames.clear();
        self.nonce = generate_nonce();
        was_active
    }

    /// Inspects a console line and updates frame state if authenticated.
    pub(crate) fn handle_console_line(&mut self, line: &str) -> MarkerOutcome {
        self.handle_console_line_at(line, Instant::now())
    }

    pub(crate) fn handle_console_line_at(&mut self, line: &str, now: Instant) -> MarkerOutcome {
        match parse_marker(line, &self.nonce) {
            Ok(report) => {
                let before = self.state_at(now);
                // Drop expired frames so they free capacity.
                self.frames
                    .retain(|_, f| now.saturating_duration_since(f.seen) < FRAME_TTL);
                if !report.activity.any() {
                    self.frames.remove(&report.frame);
                } else if self.frames.len() < MAX_FRAMES
                    || self.frames.contains_key(&report.frame)
                {
                    self.frames.insert(
                        report.frame,
                        FrameEntry {
                            activity: report.activity,
                            seen: now,
                        },
                    );
                }
                // A report rejected at the frame limit is not remembered; the
                // shim's periodic heartbeat re-reports it once capacity returns.
                let changed = self.state_at(now) != before;
                MarkerOutcome::Consumed { changed }
            }
            Err(MarkerError::Rejected) => {
                self.warn_rejected(now);
                MarkerOutcome::Consumed { changed: false }
            }
            Err(MarkerError::NotMarker) => MarkerOutcome::NotMarker,
        }
    }

    fn warn_rejected(&mut self, now: Instant) {
        match self.last_warn {
            Some(t) if now.saturating_duration_since(t) < WARN_INTERVAL => {
                self.suppressed_warns = self.suppressed_warns.saturating_add(1);
            }
            _ => {
                log::warn!(
                    "gpui-cef: rejected malformed or unauthenticated page-activity marker \
                     ({} similar suppressed)",
                    self.suppressed_warns
                );
                self.last_warn = Some(now);
                self.suppressed_warns = 0;
            }
        }
    }
}

/// Page-world IIFE observing `WebSocket`, `WebTransport`, and `AudioContext`
/// (`running` state). `__NONCE__` is substituted per tab and never leaves this
/// closure; all intrinsics and property getters are captured up front so later
/// page monkey-patching cannot forge markers or break tracking.
pub(crate) const ACTIVITY_SHIM: &str = r#"(function(){
try{
if(window.__gpuiCefPA)return;
var P='__gpui_cef_activity__:__NONCE__:',
 L=console.debug.bind(console),
 Prx=Proxy,
 apply=Reflect.apply,
 construct=Reflect.construct,
 defProp=Object.defineProperty,
 getDesc=Object.getOwnPropertyDescriptor,
 isProto=Object.prototype.isPrototypeOf,
 S=Set,
 sAdd=S.prototype.add,
 sDel=S.prototype.delete,
 sHas=S.prototype.has,
 sForEach=S.prototype.forEach,
 sSize=getDesc(S.prototype,'size').get,
 addEv=EventTarget.prototype.addEventListener,
 wAddEv=typeof window.addEventListener==='function'&&window.addEventListener.bind(window),
 pThen=Promise.prototype.then,
 setT=setTimeout.bind(window),
 clrT=clearTimeout.bind(window),
 rnd=Math.random,
 flr=Math.floor;
defProp(window,'__gpuiCefPA',{value:1});
var chars='0123456789abcdefghijklmnopqrstuvwxyz',fid='',i=0;
for(;i<10;i++)fid+=chars[flr(rnd()*36)];
var wsSet=new S(),wtOpen=new S(),wtPend=new S(),acSet=new S(),
 said='0:0',tmr=0;
var NWS=window.WebSocket,
 wsState=NWS&&getDesc(NWS.prototype,'readyState')&&getDesc(NWS.prototype,'readyState').get;
var NWT=window.WebTransport,
 wtReady=NWT&&getDesc(NWT.prototype,'ready')&&getDesc(NWT.prototype,'ready').get,
 wtClosed=NWT&&getDesc(NWT.prototype,'closed')&&getDesc(NWT.prototype,'closed').get;
var NAC=window.AudioContext||window.webkitAudioContext,
 BAC=window.BaseAudioContext||NAC,
 acState=BAC&&getDesc(BAC.prototype,'state')&&getDesc(BAC.prototype,'state').get;
function check(gone,beat){
 var conn=0,aud=0;
 if(gone!==true){
  if(wsState){
   apply(sForEach,wsSet,[function(ws){
    try{
     var st=apply(wsState,ws,[]);
     if(st===1)conn=1;
     else if(st===3)apply(sDel,wsSet,[ws]);
    }catch(e){apply(sDel,wsSet,[ws]);}
   }]);
  }
  if(apply(sSize,wtOpen,[])>0)conn=1;
  if(acState){
   apply(sForEach,acSet,[function(ac){
    try{
     var st=apply(acState,ac,[]);
     if(st==='running')aud=1;
     else if(st==='closed')apply(sDel,acSet,[ac]);
    }catch(e){apply(sDel,acSet,[ac]);}
   }]);
  }
 }
 var cur=conn+':'+aud;
 if(cur!==said||(beat===true&&cur!=='0:0')){
  said=cur;
  try{L(P+fid+':'+cur);}catch(e){}
 }
 clrT(tmr);
 tmr=(gone!==true&&(conn||aud))?setT(function(){check(false,true);},5000):0;
}
var onEv=function(){check(false);};
function trackWS(ws){
 if(!wsState||!ws||apply(sHas,wsSet,[ws]))return;
 var st=apply(wsState,ws,[]);
 if(st===3)return;
 apply(sAdd,wsSet,[ws]);
 apply(addEv,ws,['open',onEv]);
 apply(addEv,ws,['close',onEv]);
 apply(addEv,ws,['error',onEv]);
 if(st===1)check(false);
}
if(NWS&&wsState){
 var WWS=new Prx(NWS,{
  construct:function(t,a,nt){
   var ws=construct(t,a,nt);
   try{trackWS(ws);}catch(e){}
   return ws;
  }
 });
 defProp(NWS.prototype,'constructor',{value:WWS,writable:true,configurable:true});
 defProp(window,'WebSocket',{value:WWS,writable:true,configurable:true});
 var wsSend=NWS.prototype.send;
 if(typeof wsSend==='function'){
  defProp(NWS.prototype,'send',{
   value:new Prx(wsSend,{
    apply:function(t,th,a){try{trackWS(th);}catch(e){}return apply(t,th,a);}
   }),
   writable:true,configurable:true,enumerable:true
  });
 }
 var msgD=getDesc(NWS.prototype,'onmessage');
 if(msgD&&typeof msgD.set==='function'){
  defProp(NWS.prototype,'onmessage',{
   get:msgD.get,
   set:new Prx(msgD.set,{
    apply:function(t,th,a){try{trackWS(th);}catch(e){}return apply(t,th,a);}
   }),
   configurable:msgD.configurable,enumerable:msgD.enumerable
  });
 }
}
function trackWT(wt){
 if(!wtReady||!wtClosed||!wt||apply(sHas,wtPend,[wt])||apply(sHas,wtOpen,[wt]))return;
 var r=apply(wtReady,wt,[]),c=apply(wtClosed,wt,[]);
 apply(sAdd,wtPend,[wt]);
 apply(pThen,r,[
  function(){if(apply(sHas,wtPend,[wt])){apply(sAdd,wtOpen,[wt]);check(false);}},
  function(){apply(sDel,wtOpen,[wt]);check(false);}
 ]);
 var fin=function(){apply(sDel,wtPend,[wt]);apply(sDel,wtOpen,[wt]);check(false);};
 apply(pThen,c,[fin,fin]);
}
if(NWT&&wtReady&&wtClosed){
 var WWT=new Prx(NWT,{
  construct:function(t,a,nt){
   var wt=construct(t,a,nt);
   try{trackWT(wt);}catch(e){}
   return wt;
  }
 });
 defProp(NWT.prototype,'constructor',{value:WWT,writable:true,configurable:true});
 defProp(window,'WebTransport',{value:WWT,writable:true,configurable:true});
}
function trackAC(ac){
 if(!NAC||!acState||!ac||!apply(isProto,NAC.prototype,[ac])||apply(sHas,acSet,[ac]))return;
 var st=apply(acState,ac,[]);
 if(st==='closed')return;
 apply(sAdd,acSet,[ac]);
 apply(addEv,ac,['statechange',onEv]);
 if(st==='running')check(false);
}
if(NAC&&acState){
 var hadWk=window.webkitAudioContext===NAC;
 var WAC=new Prx(NAC,{
  construct:function(t,a,nt){
   var ac=construct(t,a,nt);
   try{trackAC(ac);}catch(e){}
   return ac;
  }
 });
 defProp(NAC.prototype,'constructor',{value:WAC,writable:true,configurable:true});
 if(window.AudioContext)defProp(window,'AudioContext',{value:WAC,writable:true,configurable:true});
 if(hadWk)defProp(window,'webkitAudioContext',{value:WAC,writable:true,configurable:true});
 var acRes=BAC.prototype.resume;
 if(typeof acRes==='function'){
  defProp(BAC.prototype,'resume',{
   value:new Prx(acRes,{
    apply:function(t,th,a){try{trackAC(th);}catch(e){}return apply(t,th,a);}
   }),
   writable:true,configurable:true,enumerable:true
  });
 }
 var AN=window.AudioNode,
  anCtx=AN&&getDesc(AN.prototype,'context')&&getDesc(AN.prototype,'context').get,
  anCon=AN&&AN.prototype.connect;
 if(anCtx&&typeof anCon==='function'){
  defProp(AN.prototype,'connect',{
   value:new Prx(anCon,{
    apply:function(t,th,a){try{trackAC(apply(anCtx,th,[]));}catch(e){}return apply(t,th,a);}
   }),
   writable:true,configurable:true,enumerable:true
  });
 }
}
if(wAddEv){
 wAddEv('pagehide',function(){check(true);},true);
 wAddEv('pageshow',onEv,true);
}
}catch(e){}
})();"#;

#[cfg(test)]
mod tests {
    use super::*;

    const N: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn nonce_is_128_bit_lowercase_hex() {
        let s = encode_nonce(&[0x5a; 16]);
        assert_eq!(s.len(), 32);
        assert!(s.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        let g = generate_nonce();
        assert_eq!(g.len(), 32);
        assert_ne!(g, generate_nonce());
    }

    #[test]
    fn accepts_authenticated_frame_markers() {
        assert_eq!(
            parse_marker(&format!("{MARKER_PREFIX}{N}:f1a2b3:1:0"), N),
            Ok(FrameReport {
                frame: "f1a2b3".into(),
                activity: PageActivity {
                    live_connection: true,
                    web_audio: false,
                },
            })
        );
        assert_eq!(
            parse_marker(&format!("{MARKER_PREFIX}{N}:frame9:0:1"), N),
            Ok(FrameReport {
                frame: "frame9".into(),
                activity: PageActivity {
                    live_connection: false,
                    web_audio: true,
                },
            })
        );
        assert_eq!(
            parse_marker(&format!("{MARKER_PREFIX}{N}:frame9:0:0"), N),
            Ok(FrameReport {
                frame: "frame9".into(),
                activity: PageActivity::default(),
            })
        );
    }

    #[test]
    fn rejects_unauthenticated_or_malformed_markers() {
        let wrong = "ffffffffffffffffffffffffffffffff";
        for bad in [
            format!("{MARKER_PREFIX}"),
            format!("{MARKER_PREFIX}:f1:1:0"),
            format!("{MARKER_PREFIX}{wrong}:f1:1:0"),
            format!("{MARKER_PREFIX}short:f1:1:0"),
            format!("{MARKER_PREFIX}{N}::1:0"),
            format!("{MARKER_PREFIX}{N}:bad-id!:1:0"),
            format!("{MARKER_PREFIX}{N}:{}:1:0", "a".repeat(MAX_FRAME_ID + 1)),
            format!("{MARKER_PREFIX}{N}:f1:2:0"),
            format!("{MARKER_PREFIX}{N}:f1:1:x"),
            format!("{MARKER_PREFIX}{N}:f1:1:0:extra"),
            format!("{MARKER_PREFIX}{N}:f1:1"),
            format!("{MARKER_PREFIX}{}", "a".repeat(MAX_MARKER_LEN)),
        ] {
            assert_eq!(parse_marker(&bad, N), Err(MarkerError::Rejected), "{bad}");
        }
        assert_eq!(
            parse_marker(&format!("{MARKER_PREFIX}{N}:f1:1:0"), ""),
            Err(MarkerError::Rejected)
        );
        assert_eq!(parse_marker("gpui-cef:message:hi", N), Err(MarkerError::NotMarker));
        assert_eq!(parse_marker("ordinary log", N), Err(MarkerError::NotMarker));
    }

    #[test]
    fn tracker_aggregates_frames_bounds_count_and_resets() {
        let mut tracker = ActivityTracker::with_nonce(N.into());
        assert_eq!(tracker.state(), PageActivity::default());
        assert_eq!(
            tracker.handle_console_line("plain console"),
            MarkerOutcome::NotMarker
        );

        // Spoofed nonce is consumed without changing state.
        let spoof = format!("{MARKER_PREFIX}ffffffffffffffffffffffffffffffff:f1:1:1");
        assert_eq!(
            tracker.handle_console_line(&spoof),
            MarkerOutcome::Consumed { changed: false }
        );
        assert!(!tracker.state().any());

        // Frame A opens a WebSocket; Frame B starts Web Audio.
        assert_eq!(
            tracker.handle_console_line(&format!("{MARKER_PREFIX}{N}:fa:1:0")),
            MarkerOutcome::Consumed { changed: true }
        );
        assert_eq!(
            tracker.state(),
            PageActivity {
                live_connection: true,
                web_audio: false,
            }
        );
        assert_eq!(
            tracker.handle_console_line(&format!("{MARKER_PREFIX}{N}:fb:0:1")),
            MarkerOutcome::Consumed { changed: true }
        );
        assert_eq!(
            tracker.state(),
            PageActivity {
                live_connection: true,
                web_audio: true,
            }
        );

        // Frame A closes its WebSocket; Frame B's Web Audio remains active.
        assert_eq!(
            tracker.handle_console_line(&format!("{MARKER_PREFIX}{N}:fa:0:0")),
            MarkerOutcome::Consumed { changed: true }
        );
        assert_eq!(
            tracker.state(),
            PageActivity {
                live_connection: false,
                web_audio: true,
            }
        );

        // Frame flooding stops at MAX_FRAMES, while tracked frames can still clear.
        for idx in 0..(MAX_FRAMES * 2) {
            tracker.handle_console_line(&format!("{MARKER_PREFIX}{N}:flood{idx}:1:0"));
        }
        assert_eq!(tracker.frames.len(), MAX_FRAMES);
        assert!(tracker.reset());
        assert!(!tracker.reset());
        assert_eq!(tracker.state(), PageActivity::default());
    }

    #[test]
    fn skips_internal_chrome_and_devtools_urls() {
        assert!(should_inject("https://app.example.com/chat"));
        assert!(should_inject("http://localhost:3000/"));
        assert!(should_inject("about:blank"));
        assert!(should_inject("about:srcdoc"));
        assert!(should_inject(""));
        assert!(!should_inject("devtools://devtools/bundled/inspector.html"));
        assert!(!should_inject("chrome-extension://abcdef/settings.html"));
        assert!(!should_inject("chrome://version"));
        assert!(!should_inject("chrome-error://chromewebdata/"));
    }

    #[test]
    fn shim_tracks_websocket_webtransport_and_running_audiocontext_in_v8() {
        let mut tracker = ActivityTracker::with_nonce(N.into());
        let shim = tracker.shim();
        let harness = format!(
            r#"
const assert = require('node:assert/strict');
const lines = [];
const winEvents = new EventTarget();
global.window = global;
window.addEventListener = winEvents.addEventListener.bind(winEvents);
window.dispatchEvent = winEvents.dispatchEvent.bind(winEvents);
console.debug = (...args) => lines.push(args.join(' '));
const timers = [];
global.setTimeout = (fn) => {{ timers.push(fn); return timers.length; }};
global.clearTimeout = () => {{}};
let live = 0;
{{
  const add = Set.prototype.add, del = Set.prototype.delete, has = Set.prototype.has;
  Set.prototype.add = function (v) {{ if (!has.call(this, v)) live++; return add.call(this, v); }};
  Set.prototype.delete = function (v) {{ if (has.call(this, v)) live--; return del.call(this, v); }};
}}

class FakeSocket extends EventTarget {{
  #state = 0;
  #onmessage = null;
  constructor(url) {{
    super();
    if (url === 'bad') throw new SyntaxError('bad url');
  }}
  get readyState() {{ return this.#state; }}
  get onmessage() {{ return this.#onmessage; }}
  set onmessage(fn) {{ this.#onmessage = fn; }}
  send(_data) {{}}
  _open() {{ this.#state = 1; this.dispatchEvent(new Event('open')); }}
  _close() {{ this.#state = 3; this.dispatchEvent(new Event('close')); }}
}}
FakeSocket.CONNECTING = 0;
FakeSocket.OPEN = 1;
FakeSocket.CLOSING = 2;
FakeSocket.CLOSED = 3;
window.WebSocket = FakeSocket;

class FakeTransport {{
  #ready; #closed;
  openResolve; openReject; closeResolve; closeReject;
  constructor() {{
    this.#ready = new Promise((res, rej) => {{ this.openResolve = res; this.openReject = rej; }});
    this.#closed = new Promise((res, rej) => {{ this.closeResolve = res; this.closeReject = rej; }});
  }}
  get ready() {{ return this.#ready; }}
  get closed() {{ return this.#closed; }}
}}
window.WebTransport = FakeTransport;

class BaseAudioContext extends EventTarget {{
  #state = 'suspended';
  get state() {{ return this.#state; }}
  resume() {{ this.#state = 'running'; this.dispatchEvent(new Event('statechange')); return Promise.resolve(); }}
  suspend() {{ this.#state = 'suspended'; this.dispatchEvent(new Event('statechange')); return Promise.resolve(); }}
  close() {{ this.#state = 'closed'; this.dispatchEvent(new Event('statechange')); return Promise.resolve(); }}
}}
class AudioContext extends BaseAudioContext {{}}
class OfflineAudioContext extends BaseAudioContext {{}}
class AudioNode {{
  #ctx;
  constructor(ctx) {{ this.#ctx = ctx; }}
  get context() {{ return this.#ctx; }}
  connect(dest) {{ return dest; }}
}}
window.BaseAudioContext = BaseAudioContext;
window.AudioContext = AudioContext;
window.webkitAudioContext = AudioContext;
window.OfflineAudioContext = OfflineAudioContext;
window.AudioNode = AudioNode;

// Pre-existing socket and AudioContext created before shim injection.
const earlyWs = new FakeSocket('wss://early.example');
const earlyAc = new AudioContext();

{shim}

// Nonce is never reachable on window.
for (const key of Reflect.ownKeys(window)) {{
  if (typeof key === 'string') {{
    assert(!key.includes('{N}'));
    const desc = Object.getOwnPropertyDescriptor(window, key);
    if (desc && typeof desc.value === 'string') assert(!desc.value.includes('{N}'));
  }}
}}
assert.equal(window.AudioContext, window.webkitAudioContext);
assert.equal(window.WebSocket.OPEN, 1);
assert.throws(() => new window.WebSocket('bad'), SyntaxError);

// Hostile post-load prototype monkey-patching cannot break tracking.
Set.prototype.add = () => {{ throw new Error('tampered'); }};
console.debug = () => {{ throw new Error('tampered console'); }};

// 1. Subclassed WebSocket open -> close.
class SubWS extends window.WebSocket {{}}
const ws = new SubWS('wss://live.example');
assert(ws instanceof window.WebSocket);
assert(ws instanceof SubWS);
assert.equal(lines.length, 0, 'CONNECTING is not yet OPEN');
ws._open();
assert.equal(lines.length, 1);
ws._close();
assert.equal(lines.length, 2);

// 2. Pre-existing socket enrolled via onmessage setter.
earlyWs.onmessage = () => {{}};
earlyWs._open();
assert.equal(lines.length, 3);
earlyWs._close();
assert.equal(lines.length, 4);

// 3. OfflineAudioContext is ignored; AudioContext running -> suspended -> running -> closed.
const offline = new window.OfflineAudioContext();
offline.resume();
assert.equal(lines.length, 4);

const ac = new window.webkitAudioContext();
assert.equal(lines.length, 4, 'suspended AudioContext does not report active');
ac.resume();
assert.equal(lines.length, 5);
ac.suspend();
assert.equal(lines.length, 6);
ac.resume();
assert.equal(lines.length, 7);
ac.close();
assert.equal(lines.length, 8);

// Pre-existing AudioContext enrolled via AudioNode.prototype.connect.
new window.AudioNode(earlyAc).connect({{}});
earlyAc.resume();
assert.equal(lines.length, 9);
earlyAc.close();
assert.equal(lines.length, 10);

// 4. WebTransport ready -> closed (and failed ready).
(async () => {{
  const failedWt = new window.WebTransport();
  failedWt.openReject(new Error('nope'));
  failedWt.closeReject(new Error('nope'));
  await failedWt.ready.catch(() => {{}});
  await failedWt.closed.catch(() => {{}});
  assert.equal(lines.length, 10);

  // Completed transports are dropped from every internal set (bounded state).
  const baseline = live;
  for (let i = 0; i < 200; i++) {{
    const t = new window.WebTransport();
    t.openResolve();
    await t.ready;
    t.closeResolve();
    await t.closed;
    await Promise.resolve();
  }}
  assert.equal(live, baseline, 'WebTransport bookkeeping must not grow');
  lines.length = 10; // drop the open/close pairs above from the output

  const wt = new window.WebTransport();
  wt.openResolve();
  await wt.ready;
  assert.equal(lines.length, 11);

  // pagehide clears, pageshow restores while wt is still open.
  window.dispatchEvent(new Event('pagehide'));
  assert.equal(lines.length, 12);
  window.dispatchEvent(new Event('pageshow'));
  assert.equal(lines.length, 13);

  wt.closeReject(new Error('network reset'));
  await wt.closed.catch(() => {{}});
  assert.equal(lines.length, 14);

  // Heartbeat: the periodic re-check repeats the active report unchanged.
  const hb = new SubWS('wss://hb.example');
  hb._open();
  assert.equal(lines.length, 15);
  timers[timers.length - 1]();
  assert.equal(lines.length, 16);
  assert.equal(lines[15], lines[14]);
  lines.pop(); // heartbeat duplicate is not a state change
  hb._close();
  assert.equal(lines.length, 16);

  process.stdout.write(lines.join('\n'));
  process.exit(0);
}})();
"#
        );

        let output = match std::process::Command::new("node")
            .arg("-e")
            .arg(&harness)
            .output()
        {
            Ok(done) => done,
            Err(_) => {
                eprintln!("node is not installed: page_activity V8 shim test not run");
                return;
            }
        };
        assert!(
            output.status.success(),
            "node shim test failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        let states: Vec<PageActivity> = stdout
            .lines()
            .map(|line| {
                assert!(matches!(
                    tracker.handle_console_line(line),
                    MarkerOutcome::Consumed { changed: true }
                ));
                tracker.state()
            })
            .collect();
        let conn = PageActivity {
            live_connection: true,
            web_audio: false,
        };
        let audio = PageActivity {
            live_connection: false,
            web_audio: true,
        };
        let idle = PageActivity::default();
        assert_eq!(
            states,
            vec![
                conn, idle, // SubWS open, close
                conn, idle, // earlyWs open, close
                audio, idle, audio, idle, // AudioContext resume, suspend, resume, close
                audio, idle, // earlyAc enrolled via AudioNode.connect -> resume, close
                conn, idle, conn, idle, // WebTransport ready, pagehide, pageshow, closed
                conn, idle, // heartbeat socket open, close
            ]
        );
    }

    fn line(nonce: &str, frame: &str, c: u8, a: u8) -> String {
        format!("{MARKER_PREFIX}{nonce}:{frame}:{c}:{a}")
    }

    fn nonce_of(tracker: &ActivityTracker) -> String {
        let shim = tracker.shim();
        let start = shim.find(MARKER_PREFIX).unwrap() + MARKER_PREFIX.len();
        shim[start..start + 32].to_string()
    }

    #[test]
    fn reset_rotates_nonce_and_rejects_stale_reports() {
        let mut tracker = ActivityTracker::with_nonce(N.into());
        tracker.handle_console_line(&line(N, "fa", 1, 0));
        assert!(tracker.state().any());
        assert!(tracker.reset());
        let fresh = nonce_of(&tracker);
        assert_ne!(fresh, N);
        // Delayed report from the previous document is consumed but ignored.
        assert_eq!(
            tracker.handle_console_line(&line(N, "fa", 1, 1)),
            MarkerOutcome::Consumed { changed: false }
        );
        assert!(!tracker.state().any());
        assert_eq!(
            tracker.handle_console_line(&line(&fresh, "fa", 1, 0)),
            MarkerOutcome::Consumed { changed: true }
        );
        // Each reset rotates again.
        tracker.reset();
        assert_ne!(nonce_of(&tracker), fresh);
    }

    #[test]
    fn frame_state_expires_after_ttl_unless_refreshed() {
        let mut tracker = ActivityTracker::with_nonce(N.into());
        let t0 = Instant::now();
        tracker.handle_console_line_at(&line(N, "fa", 1, 0), t0);
        tracker.handle_console_line_at(&line(N, "fb", 0, 1), t0);
        let almost = t0 + FRAME_TTL - Duration::from_secs(1);
        assert!(tracker.state_at(almost).any());
        // fa heartbeats, fb does not.
        tracker.handle_console_line_at(&line(N, "fa", 1, 0), almost);
        let later = t0 + FRAME_TTL + Duration::from_secs(1);
        assert_eq!(
            tracker.state_at(later),
            PageActivity {
                live_connection: true,
                web_audio: false,
            }
        );
        // Without another refresh fa expires too.
        assert!(!tracker.state_at(almost + FRAME_TTL + Duration::from_secs(1)).any());
        // pagehide-style inactive report removes the frame immediately.
        assert_eq!(
            tracker.handle_console_line_at(&line(N, "fa", 0, 0), later),
            MarkerOutcome::Consumed { changed: true }
        );
        assert!(!tracker.state_at(later).any());
    }

    #[test]
    fn rejected_frames_succeed_once_capacity_returns() {
        let mut tracker = ActivityTracker::with_nonce(N.into());
        let t0 = Instant::now();
        for idx in 0..MAX_FRAMES {
            tracker.handle_console_line_at(&line(N, &format!("f{idx}"), 1, 0), t0);
        }
        // At the limit: a new frame's audio report is not tracked.
        tracker.handle_console_line_at(&line(N, "late", 0, 1), t0);
        assert!(!tracker.state_at(t0).web_audio);
        assert_eq!(tracker.frames.len(), MAX_FRAMES);
        // Expired frames free capacity; the late frame's re-report is accepted.
        let later = t0 + FRAME_TTL + Duration::from_secs(1);
        assert_eq!(
            tracker.handle_console_line_at(&line(N, "late", 0, 1), later),
            MarkerOutcome::Consumed { changed: true }
        );
        assert_eq!(tracker.frames.len(), 1);
        assert!(tracker.state_at(later).web_audio);
    }

    #[test]
    fn rejected_marker_warnings_are_rate_limited() {
        let mut tracker = ActivityTracker::with_nonce(N.into());
        let t0 = Instant::now();
        tracker.warn_rejected(t0);
        assert_eq!(tracker.suppressed_warns, 0);
        for i in 1..=5 {
            tracker.warn_rejected(t0 + Duration::from_millis(i));
        }
        assert_eq!(tracker.suppressed_warns, 5);
        tracker.warn_rejected(t0 + WARN_INTERVAL + Duration::from_secs(1));
        assert_eq!(tracker.suppressed_warns, 0);
    }
}
