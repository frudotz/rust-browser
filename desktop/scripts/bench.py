#!/usr/bin/env python3
"""Measures Orbit against other browsers: how long each takes to put a window
on the screen, and how much memory each uses with one tab and with ten.

    python3 scripts/bench.py --orbit target/bench/release-bundle/"Orbit Browser.app" --out results.json

It needs `psutil` and `pyobjc-framework-Quartz` (pip install both, in a venv).

What it does, the same for every browser:

  * Each run starts the browser's own executable with a profile folder that
    did not exist a moment before, and ends by stopping it and deleting the
    folder. Nothing of anyone's real profile is opened, and there are no
    extensions, no session to restore and no account.
  * Launch: from when the process began (as the kernel recorded it) to when a
    window of its own was first on the screen. A window being there is not
    the same as it being ready, but it is the one moment every browser has.
  * Memory: `footprint`, macOS's own tool, over the browser's process and
    every process it started, added up. This is the "Memory" Activity Monitor
    shows, for all of them together.
  * Ten tabs: the ten addresses in SITES, opened one at a time two seconds
    apart, so that each is in front once and is drawn. Then left alone for a
    while before weighing.

It will not run while the screen is locked: every window is hidden then, and
a browser neither draws a hidden window nor keeps what drawing needs, so the
numbers would be of something nobody uses.

Only browsers that take a profile folder on the command line can be measured
this way. Arc and Dia cannot: they want an account before they show a window.
"""

import argparse
import ctypes
import json
import os
import platform
import plistlib
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import psutil
import Quartz

SITES = [
    "https://en.wikipedia.org/wiki/Orbit",
    "https://doc.rust-lang.org/book/ch04-01-what-is-ownership.html",
    "https://www.gpui.rs/",
    "https://docs.astro.build/en/getting-started/",
    "https://practicaltypography.com/",
    "https://xkcd.com/",
    "https://lobste.rs/",
    "https://stripe.press/",
    "https://vite.dev/",
    "https://css-tricks.com/snippets/css/complete-guide-grid/",
]
BLANK = "about:blank"
# What a browser has open when it is weighed "at rest": one small page, the
# same in all of them. Not a blank tab: Orbit opens its home page when it is
# given nothing, so a blank tab in the others was being set against a loaded
# page in Orbit.
REST = "https://example.com/"

# How long a browser is left alone before it is weighed.
SETTLE_ONE = 20
SETTLE_TEN = 45
BETWEEN_TABS = 2
# The least a window has to measure to count as the browser's window.
WINDOW_AT_LEAST = (400, 300)


class Browser:
    """How to start one browser on a profile of its own, and open a tab in it."""

    name = ""
    app = ""

    def __init__(self, app=None):
        if app:
            self.app = str(Path(app).resolve())
        with open(Path(self.app) / "Contents" / "Info.plist", "rb") as file:
            self.info = plistlib.load(file)

    @property
    def executable(self):
        return str(Path(self.app) / "Contents" / "MacOS" / self.info["CFBundleExecutable"])

    @property
    def version(self):
        return self.info["CFBundleShortVersionString"]

    def prepare(self, scratch):
        """Anything the profile needs before the first start."""

    def command(self, scratch, urls):
        raise NotImplementedError

    def environment(self, scratch):
        return dict(os.environ)

    def start(self, scratch, urls):
        return subprocess.Popen(
            self.command(scratch, urls),
            env=self.environment(scratch),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )

    def open_tab(self, scratch, url):
        """Hands an address to the copy that is running: started again on the
        same profile, each of these passes it over and leaves."""
        subprocess.Popen(
            self.command(scratch, [url]),
            env=self.environment(scratch),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )


class Orbit(Browser):
    name = "Orbit"

    def prepare(self, scratch):
        support = scratch / "Library" / "Application Support" / "Orbit Browser"
        support.mkdir(parents=True)
        # The welcome page is not part of what is being measured.
        (support / "settings.json").write_text('{"onboarded": true}')
        (scratch / "Downloads").mkdir()

    def environment(self, scratch):
        # Its profile is wherever HOME is. The build has to be an unsigned
        # one: a signed release reads the real Keychain.
        return dict(os.environ, HOME=str(scratch), ORBIT_DOWNLOAD_DIR=str(scratch / "Downloads"))

    def command(self, scratch, urls):
        return [self.executable, *[url for url in urls if url != BLANK]]


class Chrome(Browser):
    name = "Chrome"
    app = "/Applications/Google Chrome.app"

    def command(self, scratch, urls):
        return [
            self.executable,
            f"--user-data-dir={scratch}",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-search-engine-choice-screen",
            *urls,
        ]


class Zen(Browser):
    name = "Zen"
    app = "/Applications/Zen.app"

    def prepare(self, scratch):
        # No welcome, no "what's new", no asking to be the default.
        (scratch / "user.js").write_text(
            "\n".join(
                f'user_pref("{name}", {value});'
                for name, value in {
                    "browser.aboutwelcome.enabled": "false",
                    "zen.welcome-screen.seen": "true",
                    "browser.shell.checkDefaultBrowser": "false",
                    "browser.startup.homepage_override.mstone": '"ignore"',
                    "startup.homepage_welcome_url": '""',
                    "startup.homepage_welcome_url.additional": '""',
                    "datareporting.policy.dataSubmissionPolicyBypassNotification": "true",
                    "browser.startup.page": "0",
                    "app.update.enabled": "false",
                }.items()
            )
        )

    def command(self, scratch, urls):
        return [self.executable, "-profile", str(scratch), *urls]


class Brave(Chrome):
    name = "Brave"
    app = "/Applications/Brave Browser.app"


class Helium(Chrome):
    name = "Helium"
    app = "/Applications/Helium.app"


BROWSERS = {"orbit": Orbit, "chrome": Chrome, "zen": Zen, "brave": Brave, "helium": Helium}


def screen_is_locked():
    session = Quartz.CGSessionCopyCurrentDictionary()
    return bool(session and session.get("CGSSessionScreenIsLocked"))


_libsystem = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
_libsystem.responsibility_get_pid_responsible_for_pid.restype = ctypes.c_int
_libsystem.responsibility_get_pid_responsible_for_pid.argtypes = [ctypes.c_int]


def family(pid):
    """A process and every process that is its, that are still there: the
    ones it started, and the ones macOS started for it. Safari draws its
    pages in WebKit's own processes, which launchd starts and which are
    nobody's children, but macOS knows which app each answers to."""
    try:
        root = psutil.Process(pid)
        members = {member.pid: member for member in [root, *root.children(recursive=True)]}
    except psutil.NoSuchProcess:
        return []
    for process in psutil.process_iter():
        if process.pid in members:
            continue
        if _libsystem.responsibility_get_pid_responsible_for_pid(process.pid) == pid:
            members[process.pid] = process
    return list(members.values())


def window_of(pids):
    """Whether one of these processes has a window of a browser's size on the screen."""
    windows = Quartz.CGWindowListCopyWindowInfo(Quartz.kCGWindowListOptionOnScreenOnly, Quartz.kCGNullWindowID)
    for window in windows or []:
        if window.get("kCGWindowOwnerPID") not in pids or window.get("kCGWindowLayer") != 0:
            continue
        bounds = window.get("kCGWindowBounds", {})
        if bounds.get("Width", 0) >= WINDOW_AT_LEAST[0] and bounds.get("Height", 0) >= WINDOW_AT_LEAST[1]:
            return True
    return False


def wait_for_window(process, timeout=60):
    """Seconds from the process beginning to its window being on the screen."""
    began = psutil.Process(process.pid).create_time()
    deadline = time.time() + timeout
    while time.time() < deadline:
        if window_of({member.pid for member in family(process.pid)}):
            return time.time() - began
        time.sleep(0.005)
    raise TimeoutError("no window")


FOOTPRINT = re.compile(r"\[(\d+)\].*?Footprint:\s*([\d.]+)\s*(B|KB|MB|GB)")
IN_MB = {"B": 1 / 1048576, "KB": 1 / 1024, "MB": 1, "GB": 1024}


def memory_of(pid):
    """What the browser and everything it started take, in MB, and how many
    processes that is."""
    pids = [str(member.pid) for member in family(pid)]
    out = subprocess.run(["footprint", *pids], capture_output=True, text=True).stdout
    each = {int(found[0]): float(found[1]) * IN_MB[found[2]] for found in FOOTPRINT.findall(out)}
    return sum(each.values()), len(each)


def stop(process):
    """Asks it to quit, then makes sure nothing of it is left."""
    members = family(process.pid)
    try:
        os.kill(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    _, alive = psutil.wait_procs(members, timeout=10)
    for member in alive:
        try:
            member.kill()
        except psutil.NoSuchProcess:
            pass
    psutil.wait_procs(alive, timeout=5)


class Run:
    """One start of one browser on a profile made for it and deleted after."""

    def __init__(self, browser, urls):
        self.browser, self.urls = browser, urls

    def __enter__(self):
        self.scratch = Path(tempfile.mkdtemp(prefix=f"bench-{self.browser.name.lower()}-"))
        self.browser.prepare(self.scratch)
        self.process = self.browser.start(self.scratch, self.urls)
        return self

    def __exit__(self, *_):
        stop(self.process)
        shutil.rmtree(self.scratch, ignore_errors=True)
        time.sleep(2)


def measure_launch(browser, runs):
    times = []
    # One more than asked for: the first warms the disk's cache and is not kept.
    for attempt in range(runs + 1):
        with Run(browser, [BLANK]) as run:
            took = wait_for_window(run.process)
            time.sleep(3)
        if attempt:
            times.append(round(took, 3))
        print(f"  launch {attempt}: {took:.3f} s{'' if attempt else ' (warm-up, not kept)'}", flush=True)
    return times


def measure_memory(browser, runs, urls, settle):
    readings = []
    for attempt in range(runs):
        with Run(browser, [urls[0]]) as run:
            wait_for_window(run.process)
            for url in urls[1:]:
                time.sleep(BETWEEN_TABS)
                browser.open_tab(run.scratch, url)
            time.sleep(settle)
            megabytes, processes = memory_of(run.process.pid)
        readings.append({"mb": round(megabytes, 1), "processes": processes})
        print(f"  memory, {len(urls)} tab(s), run {attempt + 1}: {megabytes:.0f} MB in {processes} processes", flush=True)
    return readings


# Arc and Dia. They cannot be given an empty profile from the command line,
# so these are measured on the profile of whoever runs this, as it is: its
# pinned tabs, its extensions, its session. What that does to each number is
# said beside it in the results. They are driven by AppleScript, which macOS
# asks leave for the first time, and they are asked to quit, never killed.


def script(text, timeout=90):
    done = subprocess.run(["osascript", "-e", text], capture_output=True, text=True, timeout=timeout)
    if done.returncode:
        raise RuntimeError(done.stderr.strip())
    return done.stdout.strip()


class Own:
    """A browser on its owner's profile."""

    name = ""
    # Whether it can be asked for a private window: no extensions in one,
    # and nothing of the session.
    private = False

    @property
    def app(self):
        return f"/Applications/{self.name}.app"

    @property
    def version(self):
        with open(Path(self.app) / "Contents" / "Info.plist", "rb") as file:
            return plistlib.load(file)["CFBundleShortVersionString"]

    def running(self):
        found = subprocess.run(["pgrep", "-f", f"^{self.app}/Contents/MacOS/{self.name}"], capture_output=True, text=True).stdout.split()
        return psutil.Process(int(found[0])) if found else None

    def launch(self):
        subprocess.run(["open", "-a", self.app], check=True)
        deadline = time.time() + 30
        while time.time() < deadline:
            process = self.running()
            if process:
                return process
            time.sleep(0.005)
        raise TimeoutError(f"{self.name} did not start")

    def quit(self, process):
        try:
            script(f'tell application "{self.name}" to quit')
        except RuntimeError:
            # It can be gone before it has answered.
            pass
        _, alive = psutil.wait_procs([process], timeout=30)
        if alive:
            sys.exit(f"{self.name} did not quit when asked. It is left running: nothing of it is killed.")
        time.sleep(3)

    def open_window(self):
        """A private window where there is such a thing, and what to open tabs in."""
        if self.private:
            script(f'tell application "{self.name}" to make new window with properties {{incognito:true}}')
        return "front window"

    def open_tab(self, window, url):
        """Opens a tab and says which it was, for closing it again."""
        return script(f'tell application "{self.name}" to tell {window} to make new tab with properties {{URL:"{url}"}}')

    def close_tabs(self, window, opened):
        """Takes away what this opened and nothing else, so the profile is
        left as it was."""
        if self.private:
            script(f'tell application "{self.name}" to close {window}')
            return
        # Last opened first: Safari names a tab by where it stands in its
        # window, and closing one moves those after it.
        for tab in reversed(opened):
            # What `make` answered with has its ids bare, and they have to
            # be in quotes to be said back.
            named = re.sub(r"\bid ([0-9A-Fa-f-]{8,})", r'id "\1"', tab)
            script(f'tell application "{self.name}" to close {named}')


class Arc(Own):
    name = "Arc"
    private = True


class Dia(Own):
    name = "Dia"


class Ardia(Own):
    # It takes no profile folder on the command line either: started with
    # one, it opens the profile it always does.
    name = "Ardia"
    private = True


class Safari(Own):
    # No private window a script can ask for, and no other profile to give it.
    name = "Safari"

    @property
    def app(self):
        # Where it lives on a Mac that keeps it apart from the system.
        apart = "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app"
        return apart if Path(apart).is_dir() else "/Applications/Safari.app"


OWN = {"arc": Arc, "dia": Dia, "ardia": Ardia, "safari": Safari}


def wait_for_own_window(process, timeout=60):
    began = process.create_time()
    deadline = time.time() + timeout
    while time.time() < deadline:
        if window_of({member.pid for member in family(process.pid)}):
            return time.time() - began
        time.sleep(0.005)
    raise TimeoutError("no window")


def measure_own(browser, launches, weighings):
    if browser.running():
        sys.exit(f"{browser.name} is running. Quit it first: this starts and quits it several times.")
    entry = {"version": browser.version, "profile": "the owner's own", "ten_sites_in": "a private window" if browser.private else "the profile's own window"}
    times = []
    for attempt in range(launches + 1 if launches else 0):
        process = browser.launch()
        took = wait_for_own_window(process)
        time.sleep(4)
        browser.quit(process)
        if attempt:
            times.append(round(took, 3))
        print(f"  launch {attempt}: {took:.3f} s{'' if attempt else ' (warm-up, not kept)'}", flush=True)
    if times:
        entry["launch_seconds"] = times
        entry["launch_median"] = round(statistics.median(times), 3)

    entry["runs"] = []
    for attempt in range(weighings):
        process = browser.launch()
        wait_for_own_window(process)
        time.sleep(SETTLE_ONE)
        rest, rest_processes = memory_of(process.pid)
        window = browser.open_window()
        if browser.private:
            # The empty private window is weighed too: what the ten sites
            # add is from here.
            time.sleep(SETTLE_ONE)
        before, _ = memory_of(process.pid)
        opened = []
        for url in SITES:
            opened.append(browser.open_tab(window, url))
            time.sleep(BETWEEN_TABS)
        time.sleep(SETTLE_TEN)
        after, after_processes = memory_of(process.pid)
        browser.close_tabs(window, opened)
        time.sleep(2)
        browser.quit(process)
        run = {"at_rest_mb": round(rest, 1), "at_rest_processes": rest_processes, "before_sites_mb": round(before, 1), "with_sites_mb": round(after, 1), "with_sites_processes": after_processes, "ten_sites_add_mb": round(after - before, 1)}
        entry["runs"].append(run)
        print(f"  run {attempt + 1}: at rest {rest:.0f} MB in {rest_processes}; ten sites add {after - before:.0f} MB (to {after:.0f} MB in {after_processes})", flush=True)
    entry["at_rest_median_mb"] = round(statistics.median(run["at_rest_mb"] for run in entry["runs"]))
    entry["ten_sites_add_median_mb"] = round(statistics.median(run["ten_sites_add_mb"] for run in entry["runs"]))
    return entry


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--orbit", help="an unsigned release bundle of Orbit")
    parser.add_argument("--out", required=True, help="where the results go, as JSON")
    parser.add_argument("--browsers", default="orbit,chrome,zen")
    parser.add_argument("--launches", type=int, default=7)
    parser.add_argument("--weighings", type=int, default=3)
    parser.add_argument("--only", default="launch,one,ten", help="which of the three to measure")
    parser.add_argument("--own", default="", help="arc,dia: measured on your own profile, see above. They must not be running")
    args = parser.parse_args()

    if screen_is_locked():
        sys.exit("The screen is locked: every window is hidden, and the numbers would mean nothing. Unlock it and run this again.")

    only = set(args.only.split(","))
    results = {
        "measured": time.strftime("%Y-%m-%d %H:%M"),
        "machine": {
            "model": subprocess.check_output(["sysctl", "-n", "hw.model"], text=True).strip(),
            "chip": subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip(),
            "memory_gb": round(psutil.virtual_memory().total / 2**30),
            "macos": platform.mac_ver()[0],
        },
        "sites": SITES,
        "settle_seconds": {"one_tab": SETTLE_ONE, "ten_tabs": SETTLE_TEN},
        "browsers": {},
    }
    for key in filter(None, args.own.split(",")):
        browser = OWN[key]()
        print(f"{browser.name} {browser.version}, on your own profile", flush=True)
        results["browsers"][browser.name] = measure_own(browser, args.launches, args.weighings)
        Path(args.out).write_text(json.dumps(results, indent=2) + "\n")
    for key in filter(None, args.browsers.split(",")):
        browser = BROWSERS[key](args.orbit if key == "orbit" else None)
        print(f"{browser.name} {browser.version}", flush=True)
        entry = {"version": browser.version}
        if "launch" in only:
            entry["launch_seconds"] = measure_launch(browser, args.launches)
            entry["launch_median"] = round(statistics.median(entry["launch_seconds"]), 3)
        if "one" in only:
            entry["one_tab"] = measure_memory(browser, args.weighings, [REST], SETTLE_ONE)
            entry["one_tab_median_mb"] = round(statistics.median(r["mb"] for r in entry["one_tab"]))
        if "ten" in only:
            entry["ten_tabs"] = measure_memory(browser, args.weighings, SITES, SETTLE_TEN)
            entry["ten_tabs_median_mb"] = round(statistics.median(r["mb"] for r in entry["ten_tabs"]))
        results["browsers"][browser.name] = entry
        # Written after each browser, so a failure later loses nothing.
        Path(args.out).write_text(json.dumps(results, indent=2) + "\n")
    print(f"Written to {args.out}")


if __name__ == "__main__":
    main()
