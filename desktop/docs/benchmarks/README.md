# Benchmarks

The numbers under "How it performs" on the website, and how they were made.
`scripts/bench.py` runs them. Each file here is what one run wrote, every
reading and not only the medians.

## What is on the website

| Median | Orbit | Chrome | Brave | Safari | Zen | Dia | Arc |
|---|---|---|---|---|---|---|---|
| Launch, to a window on the screen | 0.21 s | 0.43 s | 0.43 s | 0.84 s | 0.98 s | 1.26 s | 2.55 s |
| Memory at rest | 464 MB | 480 MB | 222 MB | 285 MB | 858 MB | 478 MB | 933 MB |
| What ten sites add | 1,494 MB | 1,663 MB | 1,730 MB | 1,104 MB | 1,998 MB | 2,082 MB | 2,188 MB |

Orbit is the quickest to a window by some way. It is not the lightest: Brave
takes half as much at rest, and Safari less both at rest and with the ten
sites.

Measured on 24 and 25 November 2026 on a MacBook Pro (M3 Pro, 18 GB, macOS
26.6.2): Orbit 0.1.1, Chrome 158, Brave 158, Safari 26.6.2, Zen 1.23.4b, Arc
1.174.3 and Dia 1.58.2.

## How

- **Launch** is from when the process began, as the kernel recorded it, to
  when a window of its own was first on the screen. The median of seven
  starts, after one that is not kept. The starts are a few seconds apart, so
  these are warm starts: 45 seconds apart, Orbit took about twice as long, and
  the others were not measured that way.
- **Memory** is the browser's process and every process it started, added up
  with `footprint`, which is what Activity Monitor shows as Memory. The median
  of three.
- **Memory at rest** is with one small page open (example.com), twenty
  seconds after the window appeared (`2026-11-25-at-rest-same-page.json`). The
  first runs gave the others a blank tab, and Orbit, which opens its home page
  when it is given nothing, a loaded one. It made little difference (Orbit
  452 MB then and 464 now, Chrome 469 and 480), but it was not the same thing
  in each.
- **Ten sites** are the ten addresses in `SITES` in the script, opened one at
  a time two seconds apart and left for 45 seconds. What they add is the
  memory then, less the memory before them.
- The script will not run with the screen locked: a browser does not draw a
  window nobody can see.

## What is not like for like

- **Brave** ran on new, empty profiles like Chrome (`2026-11-25-brave.json`):
  1,952 MB with the ten sites open, so they add 1,730 MB to its 222. At rest
  it takes half of what Orbit does, in every process: its own 116 MB to
  Orbit's 154, the GPU's 65 to 132, the page's 21 to 74. With ten sites open
  the two are level (1,952 and 1,958 MB).
- **Safari** ran on a profile in daily use and in an ordinary window, as it
  has no other (`2026-11-25-safari.json`). Its tabs were opened by script
  behind the one showing and never brought to the front, so they may not have
  been drawn, where Orbit's each were: its ten sites may weigh less here than
  they would in use.
- **Orbit, Chrome and Zen** ran on new, empty profiles, made for each start
  and deleted after it.
- **Arc and Dia** will not start without an account, so they ran on a profile
  in daily use. Their launch includes bringing back its session, and their
  memory at rest whatever it had open. For Dia that ranged from 281 to 747 MB
  between runs. On new accounts both would do better by an amount these runs
  cannot tell.
- **The ten sites** were opened in a private window in Arc and in an ordinary
  one in Dia, which has no private window a script can ask for. For Orbit,
  Chrome and Zen what they add is the ten-tab median less the one-tab median,
  from separate starts.
- **Orbit's launch** is from the build after 0.1.1, the median of fifteen
  starts that ranged from 0.19 to 0.23 s (`2026-11-25-orbit-window-first.json`).
  Two things changed since 0.1.1, which took 0.53 s (`2026-11-24.json`). It no
  longer lets Chromium copy the app at every start, which alone brought it to
  0.40 s (`…-orbit-clone-off.json`, `…-off-2.json`). And it opens its window
  before it starts the engine: the window is on the screen in its space's
  color at 0.21 s, and the browser is drawn in it at about 0.32 s, where
  before both came together at about 0.40 s. So this number is of the window,
  as it is for the others, and for Orbit the window is empty for the first
  tenth of a second of it. Memory was measured again on this build and is as
  it was: 453 MB at rest, 1,958 MB with the ten sites.

## Measured and not on the website

- **Helium 0.22.4.1**, on new, empty profiles like Chrome
  (`2026-11-25-helium.json`): launch 0.47 s, at rest 388 MB, 2,240 MB with the
  ten sites open, so they add 1,852 MB. It comes with uBlock Origin in it.
- **Ardia 0.2.48**, on a profile in daily use with thirteen tabs in it:
  launch 0.48 s, at rest 783 MB, ten sites in a private window add 1,621 MB
  (`2026-11-25-ardia.json`).

## Not measured

How long until the window can be typed in, how long the command bar takes to
open, energy at rest, and page speed.
