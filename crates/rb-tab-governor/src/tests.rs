use super::*;

fn tab(id: u64, state: State) -> Tab {
    Tab {
        id,
        state,
        protections: Protections::default(),
        idle_seconds: u64::MAX,
        estimated_bytes: 100,
        restore_ms: 10,
    }
}

const STATES: [State; 4] = [
    State::Active,
    State::Background,
    State::Frozen,
    State::Discarded,
];
const MODES: [Mode; 3] = [Mode::Normal, Mode::LowResource, Mode::Gaming];

#[test]
fn each_signal_vetoes_both_actions() {
    macro_rules! signals {
        ($($field:ident),*) => { [$(Protections { $field: true, ..Default::default() }),*] };
    }
    for protections in signals!(
        unknown_signal,
        media_playing,
        capture,
        web_rtc,
        pending_download,
        pending_upload,
        unsaved_input,
        extension_confirmation,
        security_prompt,
        agent_session_in_use,
        pinned,
        user_exempt
    ) {
        for state in STATES {
            let t = Tab {
                protections,
                ..tab(0, state)
            };
            assert_eq!(t.transition(Action::Freeze), None);
            assert_eq!(t.transition(Action::Discard), None);
            for mode in MODES {
                for pressure in LEVELS {
                    let hints = plan(&[t], pressure, mode, 1).unwrap();
                    assert_eq!(
                        hints.len(),
                        usize::from(matches!(state, State::Frozen | State::Discarded))
                    );
                    assert!(hints.iter().all(|h| h.action == Action::Restore));
                }
            }
        }
    }
}

#[test]
fn legal_edges_only() {
    use State::*;
    let edges = [
        [None, None, None],
        [Some(Frozen), None, None],
        [None, Some(Discarded), Some(Background)],
        [None, None, Some(Background)],
    ];
    for (state, expected) in STATES.into_iter().zip(edges) {
        assert_eq!(
            [Action::Freeze, Action::Discard, Action::Restore].map(|a| tab(0, state).transition(a)),
            expected
        );
    }
}

#[test]
fn generated_batches_are_safe_deterministic_and_monotone() {
    let mut seed = 41_u64;
    let mut next = || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        seed >> 16
    };
    for n in [0, 1, 19, 100, 1000] {
        let tabs: Vec<_> = (0..n)
            .map(|id| Tab {
                idle_seconds: next() % 4000,
                estimated_bytes: next() % 10,
                restore_ms: next() % 5,
                protections: Protections {
                    pinned: next().is_multiple_of(13),
                    ..Default::default()
                },
                ..tab(id, STATES[(next() % 4) as usize])
            })
            .collect();
        let reversed: Vec<_> = tabs.iter().rev().copied().collect();
        for mode in MODES {
            for cap in [0, 1, 32, 200, usize::MAX] {
                let mut previous = Vec::new();
                for pressure in LEVELS {
                    let hints = plan(&tabs, pressure, mode, cap).unwrap();
                    assert!(hints.len() <= cap);
                    assert!(hints.starts_with(&previous));
                    assert_eq!(hints, plan(&tabs, pressure, mode, cap).unwrap());
                    assert_eq!(hints, plan(&reversed, pressure, mode, cap).unwrap());
                    for hint in &hints {
                        let t = tabs[hint.id as usize];
                        assert_ne!(t.state, State::Active);
                        assert!(t.transition(hint.action).is_some());
                        assert!(!hint.reason.is_empty());
                    }
                    previous = hints;
                }
            }
        }
    }
}

#[test]
fn thresholds_and_ranking() {
    let mut tabs = [
        tab(4, State::Background),
        tab(3, State::Frozen),
        tab(2, State::Background),
        tab(1, State::Background),
    ];
    tabs[0].estimated_bytes = u64::MAX;
    tabs[1].restore_ms = 0;
    tabs[2].idle_seconds = 150;
    let ids = |pressure, mode| {
        plan(&tabs, pressure, mode, 4)
            .unwrap()
            .into_iter()
            .map(|h| h.id)
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(MemoryPressure::Normal, Mode::Normal), [4, 3, 1]);
    assert_eq!(ids(MemoryPressure::Warn, Mode::Normal), [4, 3, 1]);
    assert_eq!(ids(MemoryPressure::Critical, Mode::Normal), [4, 3, 1, 2]);
    assert_eq!(ids(MemoryPressure::Normal, Mode::Gaming), [4, 3, 1, 2]);
    assert_eq!(ids(MemoryPressure::Warn, Mode::LowResource), [4, 3, 1, 2]);
}

#[test]
fn exact_ties_break_on_id_not_input_order() {
    let forward: Vec<_> = (0..300).map(|id| tab(id, State::Background)).collect();
    let reversed: Vec<_> = forward.iter().rev().copied().collect();
    for pressure in LEVELS {
        for cap in [1, 7, 64, usize::MAX] {
            let hints = plan(&forward, pressure, Mode::Normal, cap).unwrap();
            assert_eq!(hints, plan(&reversed, pressure, Mode::Normal, cap).unwrap());
            assert!(hints.windows(2).all(|pair| pair[0].id < pair[1].id));
        }
    }
}

#[test]
fn conflicting_ids_fail_closed_even_past_cap() {
    assert_eq!(
        plan(
            &[tab(1, State::Background), tab(1, State::Active)],
            MemoryPressure::Critical,
            Mode::Gaming,
            1
        ),
        Err(DuplicateId(1))
    );
}

#[test]
fn direct_discard_requires_idle_unprotected_background() {
    for (level, seconds) in LEVELS.into_iter().zip([3600, 1200, 360]) {
        for state in STATES {
            let mut t = tab(1, state);
            t.idle_seconds = seconds - 1;
            assert!(background_discard(&t, level).is_none());
            t.idle_seconds += 1;
            assert_eq!(
                background_discard(&t, level).map(|h| h.action),
                (state == State::Background).then_some(Action::Discard)
            );
            t.protections.unknown_signal = true;
            assert!(background_discard(&t, level).is_none());
        }
    }
}
