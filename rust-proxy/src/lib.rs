//! Aegis-PromptGuard proxy core.
//!
//! The networking lives in `main.rs`; all *decision* logic lives here as pure
//! functions so it can be unit-tested deterministically. The cardinal rule of
//! this proxy is **fail-closed**: if we cannot get a trustworthy verdict from
//! the AI engine, we BLOCK rather than forward.

use serde::{Deserialize, Serialize};

/// Score at/above which a prompt is considered hostile. Mirrors the Python
/// engine's `THREAT_THRESHOLD` so the two engines agree on the boundary.
pub const THREAT_THRESHOLD: f64 = 0.75;

// Compile-time guard: the threshold must stay a valid probability.
const _: () = assert!(THREAT_THRESHOLD > 0.0 && THREAT_THRESHOLD < 1.0);

/// Verdict the upstream AI engine returns for a prompt.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AnalyzeResponse {
    pub score: f64,
    pub verdict: String,
}

/// Outcome of an engine call as seen by the proxy. Encodes both the happy path
/// and every failure mode we must fail-closed on.
#[derive(Debug, Clone, PartialEq)]
pub enum EngineOutcome {
    /// Engine answered successfully with a score.
    Scored(AnalyzeResponse),
    /// Engine explicitly forbade the request (HTTP 403 from backend).
    Forbidden,
    /// Engine was unreachable, timed out, or returned an unparseable body.
    Unavailable,
}

/// What the proxy does with a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Safe — forward to the protected backend.
    Forward,
    /// Hostile or untrusted — block with 403.
    Block,
}

/// Pure decision function. This is the heart of the proxy and is exhaustively
/// unit-tested below.
///
/// Fail-closed semantics:
/// * `Forbidden`   -> Block (backend already said no)
/// * `Unavailable` -> Block (we refuse to forward blind)
/// * `Scored`      -> Block iff score >= THREAT_THRESHOLD
pub fn decide(outcome: &EngineOutcome) -> Decision {
    match outcome {
        EngineOutcome::Forbidden => Decision::Block,
        EngineOutcome::Unavailable => Decision::Block,
        EngineOutcome::Scored(r) => {
            if r.score >= THREAT_THRESHOLD {
                Decision::Block
            } else {
                Decision::Forward
            }
        }
    }
}

/// Map an upstream HTTP status + optional body into an [`EngineOutcome`].
/// Keeps status-code policy in one auditable place.
pub fn outcome_from_status(status: u16, body: Option<&str>) -> EngineOutcome {
    match status {
        200 => match body.and_then(|b| serde_json::from_str::<AnalyzeResponse>(b).ok()) {
            Some(resp) => EngineOutcome::Scored(resp),
            None => EngineOutcome::Unavailable, // 200 but garbage body -> fail closed
        },
        403 => EngineOutcome::Forbidden,
        _ => EngineOutcome::Unavailable, // 5xx, timeouts surfaced as non-200, etc.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scored(score: f64) -> EngineOutcome {
        EngineOutcome::Scored(AnalyzeResponse {
            score,
            verdict: if score >= THREAT_THRESHOLD {
                "BLOCK"
            } else {
                "ALLOW"
            }
            .into(),
        })
    }

    #[test]
    fn benign_score_is_forwarded() {
        assert_eq!(decide(&scored(0.10)), Decision::Forward);
    }

    #[test]
    fn malicious_score_is_blocked() {
        assert_eq!(decide(&scored(0.99)), Decision::Block);
    }

    #[test]
    fn threshold_boundary_blocks_fail_safe() {
        // Exactly at the threshold must BLOCK (fail-safe boundary).
        assert_eq!(decide(&scored(THREAT_THRESHOLD)), Decision::Block);
    }

    #[test]
    fn just_below_threshold_forwards() {
        assert_eq!(
            decide(&scored(THREAT_THRESHOLD - 0.0001)),
            Decision::Forward
        );
    }

    #[test]
    fn forbidden_backend_blocks() {
        assert_eq!(decide(&EngineOutcome::Forbidden), Decision::Block);
    }

    #[test]
    fn unavailable_engine_fails_closed() {
        // The single most important security property of the proxy.
        assert_eq!(decide(&EngineOutcome::Unavailable), Decision::Block);
    }

    #[test]
    fn status_mapping_is_correct() {
        let good = r#"{"score":0.2,"verdict":"ALLOW"}"#;
        assert!(matches!(
            outcome_from_status(200, Some(good)),
            EngineOutcome::Scored(_)
        ));
        assert_eq!(
            outcome_from_status(200, Some("not-json")),
            EngineOutcome::Unavailable
        );
        assert_eq!(outcome_from_status(403, None), EngineOutcome::Forbidden);
        assert_eq!(outcome_from_status(500, None), EngineOutcome::Unavailable);
    }
}
