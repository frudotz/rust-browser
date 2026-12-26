//! The binary CEF spawns for its child processes (renderer, GPU, utility, ...).
//!
//! macOS requires those to be a separate executable, shipped inside the `.app`
//! as `Frameworks/<name> Helper.app`. `bundle-cef-app` reads
//! `package.metadata.cef.bundle.helper_name` and puts this binary there.
//!
//! Only macOS uses CEF, so on every other platform this is an empty program that
//! exists to keep the target list identical across platforms.
//!
//! In a renderer it also runs Orbit's page scripts, in every frame of every web
//! page before anything of the page's own: what Alloy-style pages lack, such
//! as `Notification`, can only be filled in from the inside, and only if the
//! page has not looked yet. They run in the page's own world, so the page can
//! read and overwrite them: what they report is input from the page.

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod renderer {
    use cef::{rc::Rc as _, *};

    /// Everything run in a page, in order. Each file is one function
    /// expression's worth of script that keeps its names to itself.
    const PAGE_SCRIPT: &str = concat!(
        include_str!("../page_scripts/first_paint.js"),
        include_str!("../page_scripts/notifications.js"),
        include_str!("../page_scripts/audio.js"),
        include_str!("../page_scripts/display_capture.js"),
        include_str!("../page_scripts/web_store.js"),
    );

    /// Whether a frame showing `url` is a web page. Extension pages and
    /// Chromium's own have their own APIs and nothing to gain.
    pub(super) fn is_web_page(url: &str) -> bool {
        url.starts_with("http://") || url.starts_with("https://") || url == "about:blank"
    }

    wrap_render_process_handler! {
        pub(super) struct OrbitRenderProcessHandler;

        impl RenderProcessHandler {
            fn on_context_created(
                &self,
                _browser: Option<&mut Browser>,
                frame: Option<&mut Frame>,
                context: Option<&mut V8Context>,
            ) {
                let (Some(frame), Some(context)) = (frame, context) else {
                    return;
                };
                let url = CefStringUtf16::from(&frame.url()).to_string();
                if is_web_page(&url) {
                    let mut value = None;
                    let mut exception = None;
                    context.eval(
                        Some(&PAGE_SCRIPT.into()),
                        Some(&"orbit:page".into()),
                        1,
                        Some(&mut value),
                        Some(&mut exception),
                    );
                }
            }
        }
    }

    wrap_app! {
        pub(super) struct OrbitHelperApp;

        impl App {
            fn render_process_handler(&self) -> Option<RenderProcessHandler> {
                Some(OrbitRenderProcessHandler::new())
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn main() {
    use cef::{api_hash, args::Args, execute_process, library_loader, sys};

    let args = Args::new();

    // cef-dll-sys is built with the sandbox enabled (USE_SANDBOX=ON) by
    // default. Skipping this call makes the GPU and network child processes die
    // immediately with exit_code=5, and then nothing loads and nothing paints.
    let _sandbox = {
        let mut sandbox = cef::sandbox::Sandbox::new();
        sandbox.initialize(args.as_main_args());
        sandbox
    };

    // The helper sits three levels below Frameworks/, hence `helper = true`.
    let _loader = {
        let loader = library_loader::LibraryLoader::new(&std::env::current_exe().unwrap(), true);
        assert!(loader.load(), "failed to load the CEF framework");
        loader
    };

    let _ = api_hash(sys::CEF_API_VERSION_LAST, 0);

    let mut app = renderer::OrbitHelperApp::new();
    execute_process(
        Some(args.as_main_args()),
        Some(&mut app),
        std::ptr::null_mut(),
    );
}

#[cfg(target_os = "linux")]
fn main() {
    use cef::{api_hash, args::Args, execute_process, sys};

    let args = Args::new();
    let _ = api_hash(sys::CEF_API_VERSION_LAST, 0);
    let mut app = renderer::OrbitHelperApp::new();
    let code = execute_process(
        Some(args.as_main_args()),
        Some(&mut app),
        std::ptr::null_mut(),
    );
    std::process::exit(code.max(0));
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn main() {
    eprintln!("this helper is only used by CEF on macOS and Linux");
}
