//! Integration tests exercising the proxy decision pipeline end-to-end at the
//! library boundary (status code -> outcome -> decision), simulating the
//! responses a real backend would return.

use aegis_promptguard::{decide, outcome_from_status, Decision};

/// A real 403 from the protected backend must result in a Block.
#[test]
fn simulated_403_results_in_block() {
    let outcome = outcome_from_status(403, Some("Forbidden"));
    assert_eq!(decide(&outcome), Decision::Block);
}

/// A clean 200 with a benign score flows through to Forward.
#[test]
fn benign_200_is_routed_to_backend() {
    let body = r#"{"score":0.05,"verdict":"ALLOW"}"#;
    let outcome = outcome_from_status(200, Some(body));
    assert_eq!(decide(&outcome), Decision::Forward);
}

/// A 200 carrying a high score is blocked even though the transport succeeded.
#[test]
fn malicious_200_is_blocked() {
    let body = r#"{"score":0.91,"verdict":"BLOCK"}"#;
    let outcome = outcome_from_status(200, Some(body));
    assert_eq!(decide(&outcome), Decision::Block);
}

/// Engine down (504) must fail closed.
#[test]
fn gateway_timeout_fails_closed() {
    let outcome = outcome_from_status(504, None);
    assert_eq!(decide(&outcome), Decision::Block);
}

/// A 200 with a corrupt body must NOT be trusted — fail closed.
#[test]
fn corrupt_engine_body_fails_closed() {
    let outcome = outcome_from_status(200, Some("<html>oops</html>"));
    assert_eq!(decide(&outcome), Decision::Block);
}
