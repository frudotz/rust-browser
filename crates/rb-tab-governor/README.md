# Tab lifecycle governor (N2.1)

This dependency-free crate only returns hints. It reads no clocks, browser data
or OS signals. The 50% daily RAM reduction versus Chrome is an unverified target.
The [synthetic freeze experiment](../../benchmarks/challenge/results.md) stopped
timers but showed no reliable memory gain. This policy has not been benchmarked.

## Calling the policy

Supply one snapshot per tab in a single session, with elapsed whole seconds
since last active. Duplicate IDs reject the batch. Default protections mean
all signals are confirmed inactive. Set `unknown_signal` for any missing or
stale observation. Any protection blocks both freeze and discard. Protected
frozen or discarded tabs receive priority restore hints.

The host owns Active ↔ Background focus changes. The policy never acts on
Active. Background can freeze, Frozen can be discarded, and either suspended
state can restore to Background before focus. Recheck identity, session,
state, age and protections immediately before acting. Use `Tab::transition`
to check legal edges and only update state after success. A separate frozen
snapshot is required for discard, with no minimum frozen dwell time.

Initial idle thresholds in seconds are tuning assumptions.

| Normal mode | Normal pressure | Warn | Critical |
| --- | ---: | ---: | ---: |
| Freeze | 600 | 200 | 60 |
| Discard | 3600 | 1200 | 360 |

LowResource halves these thresholds and Gaming quarters them. Thresholds
are inclusive. After restores, prefer tabs eligible at lower pressure, then
larger estimated memory, lower restore cost in milliseconds, longer idle time
and smaller ID. This preserves the earlier list as a prefix under increasing
pressure for fixed snapshots, mode and cap. The caller chooses the cap.
Planning takes O(n log n) time and O(n) space.

## Required host behavior for future discard integration

Keep tab identity, navigation history and index, safe reload URL and scroll
position inside the originating profile, session and storage partition.
Retain private sessions in memory only. Restore only in that same context,
including the original agent or personal session. Refuse discard if safe
reconstruction is unavailable. Never replay a POST or copy credentials,
cookies or permissions between contexts. Preserve sandbox and site isolation.

Freeze should retain the live document. Discard destroys the renderer document,
including its JS heap, DOM edits, timers and live connections. Reload may
return different content. Unsaved input must veto discard. No persistence,
reload, browser signal collection or isolation enforcement is implemented here.

The separate `background_discard` API supports hosts without freeze. It
checks the Normal mode discard threshold and all protections directly on
Background. It leaves the staged planner and transition rules unchanged.
See the [desktop integration](../rb-desktop-app/README.md) for signal gaps.
