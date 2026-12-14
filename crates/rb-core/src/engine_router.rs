//! Pure, deterministic engine/tier selection for the adaptive 3-tier architecture.
//!
//! The router never performs I/O and never weakens isolation: when the preferred
//! (least capable) tier is unavailable it escalates to a *more* capable tier, never
//! down to a less capable one. Callers must refuse when [`DecisionReason::NoCapableEngine`]
//! is returned.

use serde::{Deserialize, Serialize};

/// Tier selector re-exported from the crate-level architecture definition.
pub type Tier = crate::EngineTier;

/// Why a page is being opened; drives how conservative the routing may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PagePurpose {
    /// A person is actively browsing.
    HumanBrowse,
    /// An agent only needs to read rendered content.
    AgentRead,
    /// An agent needs to interact with the page.
    AgentInteract,
}

/// A page's requirements. `needs_js: None` means "unknown", which is treated as
/// "JavaScript may be required" (fail toward more capable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageRequest {
    /// Why the page is being opened.
    pub purpose: PagePurpose,
    /// JavaScript requirement; `None` is unknown and routes to a full engine.
    pub needs_js: Option<bool>,
    /// Requires an authenticated login flow.
    pub needs_login: bool,
    /// Requires browser extensions.
    pub needs_extensions: bool,
    /// Requires DRM-protected media.
    pub needs_media_drm: bool,
    /// Requires WebAuthn / passkey support.
    pub needs_webauthn: bool,
    /// Caller-forced tier; honored only when it satisfies the hard requirements.
    pub user_forced: Option<Tier>,
}

/// Which tiers are currently usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineAvailability {
    /// Tier 0 semantic HTTP/HTML parser available.
    pub tier0: bool,
    /// Tier 1 lightweight document engine available.
    pub tier1: bool,
    /// Tier 2 full Chromium/CEF engine available.
    pub tier2: bool,
}

/// Routing policy knobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterPolicy {
    /// Whether the Tier 1 lightweight document engine may be used.
    pub allow_blitz: bool,
}

/// Why the router made its decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecisionReason {
    /// Agent read with no JS: Tier 0 is sufficient.
    AgentRead,
    /// Lightweight document engine selected under policy.
    LightweightDocument,
    /// A hard requirement (JS/login/extensions/DRM/WebAuthn/unknown) needs Tier 2.
    FullCompatibility,
    /// Preferred lower tier was unavailable, so a more capable tier was chosen.
    UpgradedForAvailability,
    /// A capable, available user-forced tier was honored.
    ForcedEngine,
    /// Forced tier cannot satisfy a hard requirement; Tier 2 was chosen instead.
    ForcedEngineInsufficient,
    /// Forced tier was capable but unavailable; escalated to a more capable tier.
    ForcedEngineUnavailable,
    /// No tier capable of the request is available; the caller must refuse.
    NoCapableEngine,
}

/// Result of routing a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    /// Selected engine tier.
    pub engine: Tier,
    /// Why this tier was selected.
    pub reason: DecisionReason,
    /// A strictly more capable tier to escalate to if `engine` fails, if any.
    pub fallback: Option<Tier>,
}

/// True when the non-JS tiers can satisfy every hard requirement.
fn lower_tier_capable(req: &PageRequest) -> bool {
    req.needs_js == Some(false)
        && !req.needs_login
        && !req.needs_extensions
        && !req.needs_media_drm
        && !req.needs_webauthn
}

/// True when `tier` can satisfy the request's hard requirements.
fn tier_capable(tier: Tier, req: &PageRequest) -> bool {
    match tier {
        Tier::Tier0SemanticParser | Tier::Tier1LightweightDoc => lower_tier_capable(req),
        Tier::Tier2Chromium => true,
    }
}

/// True when `tier` is available and allowed by policy for this request.
fn tier_usable(
    tier: Tier,
    req: &PageRequest,
    caps: &EngineAvailability,
    policy: &RouterPolicy,
) -> bool {
    if !tier_capable(tier, req) {
        return false;
    }
    let available = match tier {
        Tier::Tier0SemanticParser => caps.tier0,
        Tier::Tier1LightweightDoc => caps.tier1,
        Tier::Tier2Chromium => caps.tier2,
    };
    let allowed = match tier {
        Tier::Tier0SemanticParser => true,
        Tier::Tier1LightweightDoc => policy.allow_blitz,
        Tier::Tier2Chromium => true,
    };
    available && allowed
}

/// The strictly more capable tiers of `tier`, most preferred first.
fn more_capable(tier: Tier) -> &'static [Tier] {
    const NONE: &[Tier] = &[];
    const FROM_0: &[Tier] = &[Tier::Tier1LightweightDoc, Tier::Tier2Chromium];
    const FROM_1: &[Tier] = &[Tier::Tier2Chromium];
    match tier {
        Tier::Tier0SemanticParser => FROM_0,
        Tier::Tier1LightweightDoc => FROM_1,
        Tier::Tier2Chromium => NONE,
    }
}

/// First usable, strictly more capable tier, if any.
fn escalation(
    engine: Tier,
    req: &PageRequest,
    caps: &EngineAvailability,
    policy: &RouterPolicy,
) -> Option<Tier> {
    more_capable(engine)
        .iter()
        .copied()
        .find(|&tier| tier_usable(tier, req, caps, policy))
}

fn no_capable_engine() -> Decision {
    Decision {
        engine: Tier::Tier2Chromium,
        reason: DecisionReason::NoCapableEngine,
        fallback: None,
    }
}

/// Select an engine for `req` given `caps` and `policy`.
///
/// Pure and deterministic: no I/O, no global state. The result escalates toward
/// more capable, more isolated tiers and never downgrades isolation.
pub fn select_engine(
    req: &PageRequest,
    caps: &EngineAvailability,
    policy: &RouterPolicy,
) -> Decision {
    if let Some(forced) = req.user_forced {
        return route_forced(forced, req, caps, policy);
    }
    route_natural(req, caps, policy)
}

fn route_natural(req: &PageRequest, caps: &EngineAvailability, policy: &RouterPolicy) -> Decision {
    let lower_ok = lower_tier_capable(req);

    let preferred = if req.purpose == PagePurpose::AgentRead && lower_ok {
        Tier::Tier0SemanticParser
    } else if lower_ok
        && policy.allow_blitz
        && !(req.purpose == PagePurpose::AgentInteract && req.needs_login)
    {
        Tier::Tier1LightweightDoc
    } else {
        Tier::Tier2Chromium
    };

    let decision = |engine: Tier| Decision {
        engine,
        reason: if engine == preferred {
            match engine {
                Tier::Tier0SemanticParser => DecisionReason::AgentRead,
                Tier::Tier1LightweightDoc => DecisionReason::LightweightDocument,
                Tier::Tier2Chromium => DecisionReason::FullCompatibility,
            }
        } else {
            DecisionReason::UpgradedForAvailability
        },
        fallback: escalation(engine, req, caps, policy),
    };

    // Escalate only toward more capable tiers; never downgrade.
    let engine = match preferred {
        Tier::Tier0SemanticParser => {
            if tier_usable(Tier::Tier0SemanticParser, req, caps, policy) {
                Tier::Tier0SemanticParser
            } else if tier_usable(Tier::Tier1LightweightDoc, req, caps, policy) {
                Tier::Tier1LightweightDoc
            } else if tier_usable(Tier::Tier2Chromium, req, caps, policy) {
                Tier::Tier2Chromium
            } else {
                return no_capable_engine();
            }
        }
        Tier::Tier1LightweightDoc => {
            if tier_usable(Tier::Tier1LightweightDoc, req, caps, policy) {
                Tier::Tier1LightweightDoc
            } else if tier_usable(Tier::Tier2Chromium, req, caps, policy) {
                Tier::Tier2Chromium
            } else {
                return no_capable_engine();
            }
        }
        Tier::Tier2Chromium => {
            if tier_usable(Tier::Tier2Chromium, req, caps, policy) {
                Tier::Tier2Chromium
            } else {
                return no_capable_engine();
            }
        }
    };

    decision(engine)
}

fn route_forced(
    forced: Tier,
    req: &PageRequest,
    caps: &EngineAvailability,
    policy: &RouterPolicy,
) -> Decision {
    if !tier_capable(forced, req) {
        // The forced tier can never satisfy a hard requirement. Go to Tier 2, the
        // only tier that might, and never to a less capable one.
        return if tier_usable(Tier::Tier2Chromium, req, caps, policy) {
            Decision {
                engine: Tier::Tier2Chromium,
                reason: DecisionReason::ForcedEngineInsufficient,
                fallback: None,
            }
        } else {
            no_capable_engine()
        };
    }

    if tier_usable(forced, req, caps, policy) {
        return Decision {
            engine: forced,
            reason: DecisionReason::ForcedEngine,
            fallback: escalation(forced, req, caps, policy),
        };
    }

    // Forced tier is capable but unavailable (or policy-disallowed); escalate.
    match escalation(forced, req, caps, policy) {
        Some(engine) => Decision {
            engine,
            reason: DecisionReason::ForcedEngineUnavailable,
            fallback: escalation(engine, req, caps, policy),
        },
        None => no_capable_engine(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EngineTier::{
        Tier0SemanticParser as T0, Tier1LightweightDoc as T1, Tier2Chromium as T2,
    };

    const ALL: EngineAvailability = EngineAvailability {
        tier0: true,
        tier1: true,
        tier2: true,
    };
    const NONE: EngineAvailability = EngineAvailability {
        tier0: false,
        tier1: false,
        tier2: false,
    };
    const BLITZ: RouterPolicy = RouterPolicy { allow_blitz: true };
    const NO_BLITZ: RouterPolicy = RouterPolicy { allow_blitz: false };

    fn req(purpose: PagePurpose, needs_js: Option<bool>) -> PageRequest {
        PageRequest {
            purpose,
            needs_js,
            needs_login: false,
            needs_extensions: false,
            needs_media_drm: false,
            needs_webauthn: false,
            user_forced: None,
        }
    }

    fn av(t0: bool, t1: bool, t2: bool) -> EngineAvailability {
        EngineAvailability {
            tier0: t0,
            tier1: t1,
            tier2: t2,
        }
    }

    #[test]
    fn table_natural_routing() {
        struct Case {
            req: PageRequest,
            caps: EngineAvailability,
            policy: RouterPolicy,
            engine: Tier,
            reason: DecisionReason,
            fallback: Option<Tier>,
        }
        let cases = vec![
            // Agent reads with no JS go to Tier 0.
            Case {
                req: req(PagePurpose::AgentRead, Some(false)),
                caps: ALL,
                policy: BLITZ,
                engine: T0,
                reason: DecisionReason::AgentRead,
                fallback: Some(T1),
            },
            // Tier 0 is unaffected by Blitz policy; Blitz-skipping falls to Tier 2.
            Case {
                req: req(PagePurpose::AgentRead, Some(false)),
                caps: ALL,
                policy: NO_BLITZ,
                engine: T0,
                reason: DecisionReason::AgentRead,
                fallback: Some(T2),
            },
            // Tier 0 unavailable -> escalate to Tier 1 when policy allows.
            Case {
                req: req(PagePurpose::AgentRead, Some(false)),
                caps: av(false, true, true),
                policy: BLITZ,
                engine: T1,
                reason: DecisionReason::UpgradedForAvailability,
                fallback: Some(T2),
            },
            // Tier 0 unavailable and Blitz disallowed -> Tier 2.
            Case {
                req: req(PagePurpose::AgentRead, Some(false)),
                caps: av(false, true, true),
                policy: NO_BLITZ,
                engine: T2,
                reason: DecisionReason::UpgradedForAvailability,
                fallback: None,
            },
            // Only Tier 2 left.
            Case {
                req: req(PagePurpose::AgentRead, Some(false)),
                caps: av(false, false, true),
                policy: BLITZ,
                engine: T2,
                reason: DecisionReason::UpgradedForAvailability,
                fallback: None,
            },
            // Human browse with no JS uses the lightweight engine when allowed.
            Case {
                req: req(PagePurpose::HumanBrowse, Some(false)),
                caps: ALL,
                policy: BLITZ,
                engine: T1,
                reason: DecisionReason::LightweightDocument,
                fallback: Some(T2),
            },
            // Human browse with no JS but Blitz disallowed -> Tier 2.
            Case {
                req: req(PagePurpose::HumanBrowse, Some(false)),
                caps: ALL,
                policy: NO_BLITZ,
                engine: T2,
                reason: DecisionReason::FullCompatibility,
                fallback: None,
            },
            // Agent interact without login may use Tier 1.
            Case {
                req: req(PagePurpose::AgentInteract, Some(false)),
                caps: ALL,
                policy: BLITZ,
                engine: T1,
                reason: DecisionReason::LightweightDocument,
                fallback: Some(T2),
            },
            // Unknown JS -> Tier 2.
            Case {
                req: req(PagePurpose::AgentRead, None),
                caps: ALL,
                policy: BLITZ,
                engine: T2,
                reason: DecisionReason::FullCompatibility,
                fallback: None,
            },
            // JS needed -> Tier 2.
            Case {
                req: req(PagePurpose::AgentRead, Some(true)),
                caps: ALL,
                policy: BLITZ,
                engine: T2,
                reason: DecisionReason::FullCompatibility,
                fallback: None,
            },
            // Tier 1 unavailable -> Tier 2 for HumanBrowse.
            Case {
                req: req(PagePurpose::HumanBrowse, Some(false)),
                caps: av(true, false, true),
                policy: BLITZ,
                engine: T2,
                reason: DecisionReason::UpgradedForAvailability,
                fallback: None,
            },
            // Tier 2 down but Tier 0 usable: stay on Tier 0, no fallback.
            Case {
                req: req(PagePurpose::AgentRead, Some(false)),
                caps: av(true, true, false),
                policy: BLITZ,
                engine: T0,
                reason: DecisionReason::AgentRead,
                fallback: Some(T1),
            },
            // Only Tier 0 available and usable.
            Case {
                req: req(PagePurpose::AgentRead, Some(false)),
                caps: av(true, false, false),
                policy: BLITZ,
                engine: T0,
                reason: DecisionReason::AgentRead,
                fallback: None,
            },
            // Only Tier 1 available for HumanBrowse.
            Case {
                req: req(PagePurpose::HumanBrowse, Some(false)),
                caps: av(false, true, false),
                policy: BLITZ,
                engine: T1,
                reason: DecisionReason::LightweightDocument,
                fallback: None,
            },
        ];

        for (i, c) in cases.iter().enumerate() {
            let got = select_engine(&c.req, &c.caps, &c.policy);
            assert_eq!(
                got,
                Decision {
                    engine: c.engine,
                    reason: c.reason,
                    fallback: c.fallback
                },
                "natural case {i}"
            );
        }
    }

    #[test]
    fn table_hard_requirements_force_tier2() {
        let mut login = req(PagePurpose::HumanBrowse, Some(false));
        login.needs_login = true;
        let mut ext = req(PagePurpose::AgentRead, Some(false));
        ext.needs_extensions = true;
        let mut drm = req(PagePurpose::AgentRead, Some(false));
        drm.needs_media_drm = true;
        let mut wa = req(PagePurpose::AgentRead, Some(false));
        wa.needs_webauthn = true;
        // Agent interact with a login flows through JS-capable Tier 2.
        let interact_login = PageRequest {
            needs_login: true,
            ..req(PagePurpose::AgentInteract, Some(false))
        };
        let cases = [login, ext, drm, wa, interact_login];
        for (i, r) in cases.iter().enumerate() {
            let got = select_engine(r, &ALL, &BLITZ);
            assert_eq!(got.engine, T2, "hard requirement {i}");
            assert_eq!(
                got.reason,
                DecisionReason::FullCompatibility,
                "hard requirement {i}"
            );
            assert_eq!(got.fallback, None);
        }
    }

    #[test]
    fn unknown_js_is_treated_as_needing_js() {
        let got = select_engine(&req(PagePurpose::AgentRead, None), &ALL, &BLITZ);
        assert_eq!(got.engine, T2);
        assert_eq!(got.reason, DecisionReason::FullCompatibility);
    }

    #[test]
    fn no_capable_engine_when_nothing_available() {
        let got = select_engine(&req(PagePurpose::AgentRead, Some(false)), &NONE, &BLITZ);
        assert_eq!(
            got,
            Decision {
                engine: T2,
                reason: DecisionReason::NoCapableEngine,
                fallback: None
            }
        );
    }

    #[test]
    fn no_capable_engine_for_hard_requirements_without_tier2() {
        let mut r = req(PagePurpose::HumanBrowse, Some(true));
        r.needs_extensions = true;
        let got = select_engine(&r, &av(true, true, false), &BLITZ);
        assert_eq!(got.engine, T2);
        assert_eq!(got.reason, DecisionReason::NoCapableEngine);
        assert_eq!(got.fallback, None);
    }

    #[test]
    fn availability_never_downgrades_capability() {
        // Every non-empty subset must select the least-capable usable tier, never a
        // tier below the natural preferred one.
        for mask in 1u8..8 {
            let caps = av(mask & 1 != 0, mask & 2 != 0, mask & 4 != 0);
            let got = select_engine(&req(PagePurpose::AgentRead, Some(false)), &caps, &BLITZ);
            let expected = if caps.tier0 {
                T0
            } else if caps.tier1 {
                T1
            } else {
                T2
            };
            assert_eq!(got.engine, expected, "mask {mask}");
            assert_ne!(got.reason, DecisionReason::NoCapableEngine, "mask {mask}");
        }
        let got = select_engine(&req(PagePurpose::AgentRead, Some(false)), &NONE, &BLITZ);
        assert_eq!(got.reason, DecisionReason::NoCapableEngine);
    }

    #[test]
    fn table_forced_engine() {
        struct Case {
            req: PageRequest,
            caps: EngineAvailability,
            policy: RouterPolicy,
            engine: Tier,
            reason: DecisionReason,
            fallback: Option<Tier>,
        }
        let force = |base: PageRequest, tier: Tier| PageRequest {
            user_forced: Some(tier),
            ..base
        };
        let lower = req(PagePurpose::AgentRead, Some(false));
        let cases = vec![
            // Forced Tier 0 satisfied.
            Case {
                req: force(lower, T0),
                caps: ALL,
                policy: BLITZ,
                engine: T0,
                reason: DecisionReason::ForcedEngine,
                fallback: Some(T1),
            },
            // Forced Tier 1 satisfied.
            Case {
                req: force(lower, T1),
                caps: ALL,
                policy: BLITZ,
                engine: T1,
                reason: DecisionReason::ForcedEngine,
                fallback: Some(T2),
            },
            // Forced Tier 2 always honored when available.
            Case {
                req: force(lower, T2),
                caps: ALL,
                policy: BLITZ,
                engine: T2,
                reason: DecisionReason::ForcedEngine,
                fallback: None,
            },
            // Forced Tier 0 cannot satisfy extensions.
            Case {
                req: force(
                    PageRequest {
                        needs_extensions: true,
                        ..lower
                    },
                    T0,
                ),
                caps: ALL,
                policy: BLITZ,
                engine: T2,
                reason: DecisionReason::ForcedEngineInsufficient,
                fallback: None,
            },
            // Forced Tier 1 cannot satisfy needed JS.
            Case {
                req: force(
                    PageRequest {
                        needs_js: Some(true),
                        ..lower
                    },
                    T1,
                ),
                caps: ALL,
                policy: BLITZ,
                engine: T2,
                reason: DecisionReason::ForcedEngineInsufficient,
                fallback: None,
            },
            // Forced Tier 1 cannot satisfy unknown JS.
            Case {
                req: force(
                    PageRequest {
                        needs_js: None,
                        ..lower
                    },
                    T1,
                ),
                caps: ALL,
                policy: BLITZ,
                engine: T2,
                reason: DecisionReason::ForcedEngineInsufficient,
                fallback: None,
            },
            // Forced Tier 0 cannot satisfy WebAuthn.
            Case {
                req: force(
                    PageRequest {
                        needs_webauthn: true,
                        ..lower
                    },
                    T0,
                ),
                caps: ALL,
                policy: BLITZ,
                engine: T2,
                reason: DecisionReason::ForcedEngineInsufficient,
                fallback: None,
            },
            // Forced Tier 0 cannot satisfy login.
            Case {
                req: force(
                    PageRequest {
                        needs_login: true,
                        ..lower
                    },
                    T0,
                ),
                caps: ALL,
                policy: BLITZ,
                engine: T2,
                reason: DecisionReason::ForcedEngineInsufficient,
                fallback: None,
            },
            // Forced Tier 0 unavailable -> Tier 1.
            Case {
                req: force(lower, T0),
                caps: av(false, true, true),
                policy: BLITZ,
                engine: T1,
                reason: DecisionReason::ForcedEngineUnavailable,
                fallback: Some(T2),
            },
            // Forced Tier 0 unavailable and Blitz disallowed -> Tier 2.
            Case {
                req: force(lower, T0),
                caps: av(false, true, true),
                policy: NO_BLITZ,
                engine: T2,
                reason: DecisionReason::ForcedEngineUnavailable,
                fallback: None,
            },
            // Forced Tier 1 unavailable -> Tier 2.
            Case {
                req: force(lower, T1),
                caps: av(true, false, true),
                policy: BLITZ,
                engine: T2,
                reason: DecisionReason::ForcedEngineUnavailable,
                fallback: None,
            },
            // Forced Tier 2 unavailable -> refuse.
            Case {
                req: force(lower, T2),
                caps: av(true, true, false),
                policy: BLITZ,
                engine: T2,
                reason: DecisionReason::NoCapableEngine,
                fallback: None,
            },
            // Forced Tier 2 with hard requirements still honored.
            Case {
                req: force(
                    PageRequest {
                        needs_extensions: true,
                        ..lower
                    },
                    T2,
                ),
                caps: ALL,
                policy: BLITZ,
                engine: T2,
                reason: DecisionReason::ForcedEngine,
                fallback: None,
            },
            // Forced Tier 0 cannot satisfy DRM.
            Case {
                req: force(
                    PageRequest {
                        needs_media_drm: true,
                        ..lower
                    },
                    T0,
                ),
                caps: av(true, false, false),
                policy: BLITZ,
                engine: T2,
                reason: DecisionReason::NoCapableEngine,
                fallback: None,
            },
        ];

        for (i, c) in cases.iter().enumerate() {
            let got = select_engine(&c.req, &c.caps, &c.policy);
            assert_eq!(
                got,
                Decision {
                    engine: c.engine,
                    reason: c.reason,
                    fallback: c.fallback
                },
                "forced case {i}"
            );
        }
    }

    #[test]
    fn forced_insufficient_never_goes_below_tier2() {
        let mut r = req(PagePurpose::AgentRead, Some(false));
        r.user_forced = Some(T0);
        r.needs_webauthn = true;
        for mask in 0u8..8 {
            let caps = av(mask & 1 != 0, mask & 2 != 0, mask & 4 != 0);
            let got = select_engine(&r, &caps, &BLITZ);
            assert_eq!(got.engine, T2, "mask {mask}");
            assert!(matches!(
                got.reason,
                DecisionReason::ForcedEngineInsufficient | DecisionReason::NoCapableEngine
            ));
        }
    }

    #[test]
    fn fallback_is_always_strictly_more_capable() {
        let mut base = req(PagePurpose::AgentRead, Some(false));
        for forced in [None, Some(T0), Some(T1), Some(T2)] {
            base.user_forced = forced;
            let got = select_engine(&base, &ALL, &BLITZ);
            if let Some(fb) = got.fallback {
                let order = |t: Tier| match t {
                    T0 => 0,
                    T1 => 1,
                    T2 => 2,
                };
                assert!(order(fb) > order(got.engine));
            }
        }
    }

    #[test]
    fn table_unknown_inputs() {
        // Unknown JS across every purpose with all tiers available.
        for purpose in [
            PagePurpose::HumanBrowse,
            PagePurpose::AgentRead,
            PagePurpose::AgentInteract,
        ] {
            let got = select_engine(&req(purpose, None), &ALL, &BLITZ);
            assert_eq!(got.engine, T2, "unknown js {purpose:?}");
            assert_eq!(got.reason, DecisionReason::FullCompatibility);
        }
        // Unknown JS with all tiers down refuses rather than guessing a lower tier.
        let got = select_engine(
            &req(PagePurpose::HumanBrowse, None),
            &av(true, true, false),
            &BLITZ,
        );
        assert_eq!(got.reason, DecisionReason::NoCapableEngine);
    }

    #[test]
    fn forced_unknown_js_insufficient() {
        let mut r = req(PagePurpose::HumanBrowse, None);
        r.user_forced = Some(T0);
        let got = select_engine(&r, &ALL, &BLITZ);
        assert_eq!(got.engine, T2);
        assert_eq!(got.reason, DecisionReason::ForcedEngineInsufficient);
    }

    #[test]
    fn blitz_policy_gate_is_enforced() {
        for purpose in [PagePurpose::HumanBrowse, PagePurpose::AgentInteract] {
            let got = select_engine(&req(purpose, Some(false)), &ALL, &NO_BLITZ);
            assert_eq!(got.engine, T2, "policy {purpose:?}");
            assert_eq!(got.reason, DecisionReason::FullCompatibility);
        }
        // AgentRead still prefers Tier 0 regardless of the Blitz gate.
        let got = select_engine(&req(PagePurpose::AgentRead, Some(false)), &ALL, &NO_BLITZ);
        assert_eq!(got.engine, T0);
    }

    #[test]
    fn js_required_routes_to_tier2() {
        for purpose in [
            PagePurpose::HumanBrowse,
            PagePurpose::AgentRead,
            PagePurpose::AgentInteract,
        ] {
            let got = select_engine(&req(purpose, Some(true)), &ALL, &BLITZ);
            assert_eq!(got.engine, T2, "{purpose:?}");
            assert_eq!(got.reason, DecisionReason::FullCompatibility);
            assert_eq!(got.fallback, None);
        }
    }

    #[test]
    fn extensions_require_tier2() {
        let r = PageRequest {
            needs_extensions: true,
            ..req(PagePurpose::HumanBrowse, Some(false))
        };
        let got = select_engine(&r, &ALL, &BLITZ);
        assert_eq!(got.engine, T2);
        assert_eq!(got.reason, DecisionReason::FullCompatibility);
    }

    #[test]
    fn drm_requires_tier2() {
        let r = PageRequest {
            needs_media_drm: true,
            ..req(PagePurpose::AgentRead, Some(false))
        };
        let got = select_engine(&r, &ALL, &BLITZ);
        assert_eq!(got.engine, T2);
        assert_eq!(got.reason, DecisionReason::FullCompatibility);
    }

    #[test]
    fn webauthn_requires_tier2() {
        let r = PageRequest {
            needs_webauthn: true,
            ..req(PagePurpose::AgentRead, Some(false))
        };
        let got = select_engine(&r, &ALL, &BLITZ);
        assert_eq!(got.engine, T2);
        assert_eq!(got.reason, DecisionReason::FullCompatibility);
    }

    #[test]
    fn login_requires_tier2() {
        let r = PageRequest {
            needs_login: true,
            ..req(PagePurpose::HumanBrowse, Some(false))
        };
        let got = select_engine(&r, &ALL, &BLITZ);
        assert_eq!(got.engine, T2);
        assert_eq!(got.reason, DecisionReason::FullCompatibility);
    }

    #[test]
    fn agent_interact_with_login_requires_tier2() {
        let r = PageRequest {
            needs_login: true,
            ..req(PagePurpose::AgentInteract, Some(false))
        };
        let got = select_engine(&r, &ALL, &BLITZ);
        assert_eq!(got.engine, T2);
        assert_eq!(got.reason, DecisionReason::FullCompatibility);
    }

    #[test]
    fn forced_tier1_login_insufficient() {
        let r = PageRequest {
            user_forced: Some(T1),
            needs_login: true,
            ..req(PagePurpose::HumanBrowse, Some(false))
        };
        let got = select_engine(&r, &ALL, &BLITZ);
        assert_eq!(got.engine, T2);
        assert_eq!(got.reason, DecisionReason::ForcedEngineInsufficient);
    }

    #[test]
    fn forced_tier1_blocked_by_policy_escalates() {
        // Forced tier is capable but policy-disallowed; escalate, never downgrade.
        let r = PageRequest {
            user_forced: Some(T1),
            ..req(PagePurpose::HumanBrowse, Some(false))
        };
        let got = select_engine(&r, &ALL, &NO_BLITZ);
        assert_eq!(got.engine, T2);
        assert_eq!(got.reason, DecisionReason::ForcedEngineUnavailable);
        assert_eq!(got.fallback, None);
    }

    #[test]
    fn selection_is_deterministic() {
        let r = req(PagePurpose::AgentRead, Some(false));
        let first = select_engine(&r, &ALL, &BLITZ);
        for _ in 0..32 {
            assert_eq!(select_engine(&r, &ALL, &BLITZ), first);
        }
    }

    #[test]
    fn tier0_requires_agent_read() {
        // HumanBrowse with no JS does not use the semantic-parser Tier 0.
        let got = select_engine(&req(PagePurpose::HumanBrowse, Some(false)), &ALL, &BLITZ);
        assert_eq!(got.engine, T1);
        // AgentInteract with no JS also avoids Tier 0.
        let got = select_engine(&req(PagePurpose::AgentInteract, Some(false)), &ALL, &BLITZ);
        assert_eq!(got.engine, T1);
    }
}
