//! The releaser role-mode switch: `POST
//! /api/roles/releaser-mode`, loopback-caller-only like
//! worker control. The UI proxy attests its validated
//! loopback caller with the server-side token plus the
//! worker-control protocol header across a bridge; a
//! loopback peer with no credential is the host-network
//! shape. A signed-in remote caller never opens it: role
//! authority is a host-local operator choice, not a
//! dashboard-session one.
//!
//! The switch persists `releaser_mode` to the config file
//! through `config::set_releaser_mode` (validate, read
//! back, atomic replace — an invalid result refuses
//! without touching the file) and moves the shared mode
//! boundary in the same locked step
//! (`SharedModeBoundary::operator_switch_releaser_mode`),
//! so the running daemon and the file agree. A config
//! file edit alone still cannot lift the mode: the reload
//! ratchet is unchanged, this audited endpoint is the
//! only lift short of a restart. Switching toward live
//! requires the exact confirm field; toward safer never
//! does. Every outcome audit-logs one line.

use super::*;
use crate::api_dto::{ReleaserModeRequest, ReleaserModeResponse};
use crate::config::{ReleaserModeSwitchError, set_releaser_mode};
use crate::releaser::ReleaserMode;

pub(super) const PATH: &str = "/api/roles/releaser-mode";

pub(super) fn handle(
    request: &HttpRequest,
    config_path: &str,
    mode_boundary: &SharedModeBoundary,
    remote: Option<SocketAddr>,
    mutation_token: Option<&str>,
) -> Response {
    let (response, identity) = match validate(request, remote, mutation_token) {
        Err(response) => (response, String::new()),
        Ok((target, expected, confirm_live)) => {
            apply(target, expected, confirm_live, config_path, mode_boundary)
        }
    };
    crate::api::audit_log_outcome(
        format!(
            "freshcrab-api: {PATH}{identity} peer={remote:?} status={}",
            response.status
        ),
        response.status,
    );
    response
}

fn validate(
    request: &HttpRequest,
    remote: Option<SocketAddr>,
    mutation_token: Option<&str>,
) -> Result<(ReleaserMode, ReleaserMode, bool), Response> {
    // Loopback-only, exactly the worker-control ladder:
    // topology and credential refusals outrank method
    // advice, and the protocol header must ride along so
    // a legacy proxy cannot attest a caller it never
    // validated.
    if let Some(refusal) = loopback_only_attestation_refusal(
        crate::api::attested_peer(request, remote),
        request.authorization.as_deref(),
        mutation_token,
        request.worker_protocol,
        WORKER_CONTROL_PROTOCOL_MESSAGE,
        request.method == "POST",
    ) {
        return Err(refusal);
    }
    if request.method != "POST" {
        return Err(Response::method_not_allowed_post(true));
    }
    if !request.worker_protocol {
        return Err(Response::forbidden_message(
            true,
            WORKER_CONTROL_PROTOCOL_MESSAGE,
        ));
    }
    if !is_json_content_type(request.content_type.as_deref()) {
        return Err(Response::unsupported_media_type(true));
    }
    let Some(body) = parse_mutation_body::<ReleaserModeRequest>(&request.body) else {
        return Err(Response::bad_request(true));
    };
    let (Ok(target), Ok(expected)) = (
        ReleaserMode::parse(&body.mode),
        ReleaserMode::parse(&body.expected_mode),
    ) else {
        return Err(Response::bad_request(true));
    };
    // The confirm is exact: only the literal `live`
    // confirms a switch toward live. Anything else —
    // absent, empty, another word — is unconfirmed, and
    // the boundary decides whether confirmation was
    // required at all (toward safer it never is).
    let confirm_live = body.confirm.as_deref() == Some("live");
    Ok((target, expected, confirm_live))
}

/// Apply the switch and name it for the audit line. The
/// transition arrow is reserved for a committed switch and
/// starts at the mode that actually held; a refusal logs
/// the caller's expected mode and the actual mode
/// separately, so a stale request never reads as a
/// transition out of a mode the boundary was not in.
fn apply(
    target: ReleaserMode,
    expected: ReleaserMode,
    confirm_live: bool,
    config_path: &str,
    mode_boundary: &SharedModeBoundary,
) -> (Response, String) {
    match mode_boundary.operator_switch_releaser_mode(expected, target, confirm_live, || {
        set_releaser_mode(std::path::Path::new(config_path), target)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }) {
        Ok(previous_mode) => (
            Response::json(&ReleaserModeResponse {
                mode: target,
                previous_mode,
            }),
            format!(" {}->{}", previous_mode.label(), target.label()),
        ),
        Err(ReleaserModeSwitchError::Stale { current }) => (
            Response::error(
                409,
                "Conflict",
                true,
                &Response::json_error_body("stale releaser mode; reload the Roles tab"),
                || "stale releaser mode; reload the Roles tab".into(),
            ),
            format!(
                " expected={} actual={} target={} refused=stale",
                expected.label(),
                current.label(),
                target.label()
            ),
        ),
        Err(ReleaserModeSwitchError::ConfirmRequired { current }) => (
            Response::error(
                400,
                "Bad Request",
                true,
                &Response::json_error_body(
                    "switching the releaser to live requires the exact confirm field: live",
                ),
                || "switching the releaser to live requires the exact confirm field: live".into(),
            ),
            format!(
                " expected={} actual={} target={} refused=confirm-required",
                expected.label(),
                current.label(),
                target.label()
            ),
        ),
        Err(ReleaserModeSwitchError::Persist { current, detail }) => {
            crate::api::audit_detail(format!(
                "releaser mode switch failed: {}",
                sanitize_for_log(&detail)
            ));
            (
                Response::internal_error(true),
                format!(
                    " expected={} actual={} target={} refused=persist-failed",
                    expected.label(),
                    current.label(),
                    target.label()
                ),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (
        crate::test_support::TestTempDir,
        std::path::PathBuf,
        SharedModeBoundary,
    ) {
        let dir = crate::test_support::test_tempdir().unwrap();
        let config = dir.path().join("config.yaml");
        std::fs::write(&config, "dry_run: true\n").unwrap();
        let boundary = SharedModeBoundary::new(&Config::default(), None, None);
        (dir, config, boundary)
    }

    fn request(body: &str) -> HttpRequest {
        HttpRequest {
            update_check_v1: false,
            worker_protocol: true,
            authorization: None,
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            path: PATH.into(),
            method: "POST".into(),
            query: vec![],
            content_type: Some("application/json".into()),
            body: body.as_bytes().to_vec(),
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        }
    }

    fn loopback() -> Option<SocketAddr> {
        Some("127.0.0.1:1234".parse().unwrap())
    }

    #[test]
    fn switch_persists_and_moves_boundary() {
        let (_dir, config, boundary) = fixture();
        let path = config.to_str().unwrap();
        let response = handle(
            &request(r#"{"mode":"dry-run","expected_mode":"disabled"}"#),
            path,
            &boundary,
            loopback(),
            None,
        );
        assert_eq!(response.status, 200, "{}", response.body);
        assert!(
            response.body.contains("\"mode\": \"dry-run\""),
            "{}",
            response.body
        );
        assert_eq!(boundary.releaser_mode(), ReleaserMode::DryRun);
        assert_eq!(
            load_config(path).unwrap().releaser_mode,
            ReleaserMode::DryRun
        );
        // Toward live with the exact confirm.
        let response = handle(
            &request(r#"{"mode":"live","expected_mode":"dry-run","confirm":"live"}"#),
            path,
            &boundary,
            loopback(),
            None,
        );
        assert_eq!(response.status, 200, "{}", response.body);
        assert_eq!(boundary.releaser_mode(), ReleaserMode::Live);
        // Toward safer needs no confirm.
        let response = handle(
            &request(r#"{"mode":"disabled","expected_mode":"live"}"#),
            path,
            &boundary,
            loopback(),
            None,
        );
        assert_eq!(response.status, 200, "{}", response.body);
        assert_eq!(boundary.releaser_mode(), ReleaserMode::Disabled);
        assert_eq!(
            load_config(path).unwrap().releaser_mode,
            ReleaserMode::Disabled
        );
    }

    #[test]
    fn live_without_exact_confirm_refuses_untouched() {
        let (_dir, config, boundary) = fixture();
        let path = config.to_str().unwrap();
        for body in [
            r#"{"mode":"live","expected_mode":"disabled"}"#,
            r#"{"mode":"live","expected_mode":"disabled","confirm":"yes"}"#,
            r#"{"mode":"live","expected_mode":"disabled","confirm":"Live"}"#,
            r#"{"mode":"live","expected_mode":"disabled","confirm":""}"#,
        ] {
            let response = handle(&request(body), path, &boundary, loopback(), None);
            assert_eq!(response.status, 400, "{body}: {}", response.body);
            assert_eq!(boundary.releaser_mode(), ReleaserMode::Disabled);
            assert_eq!(std::fs::read_to_string(&config).unwrap(), "dry_run: true\n");
        }
    }

    #[test]
    fn auth_invalid_and_stale_refuse_untouched() {
        let (_dir, config, boundary) = fixture();
        let path = config.to_str().unwrap();
        let remote: Option<SocketAddr> = Some("10.89.0.5:1234".parse().unwrap());
        let body = r#"{"mode":"dry-run","expected_mode":"disabled"}"#;
        // Unattested remote peer: no credential, wrong token.
        assert_eq!(
            handle(&request(body), path, &boundary, remote, None).status,
            403
        );
        let mut forged = request(body);
        forged.authorization = Some("Bearer wrong-token-0123456789abcdef".into());
        assert_eq!(
            handle(
                &forged,
                path,
                &boundary,
                remote,
                Some("test-token-0123456789abcdef0123456789")
            )
            .status,
            403
        );
        // Loopback without the protocol header refuses.
        let mut no_protocol = request(body);
        no_protocol.worker_protocol = false;
        assert_eq!(
            handle(&no_protocol, path, &boundary, loopback(), None).status,
            403
        );
        // Invalid mode and stale expected mode.
        assert_eq!(
            handle(
                &request(r#"{"mode":"bogus","expected_mode":"disabled"}"#),
                path,
                &boundary,
                loopback(),
                None
            )
            .status,
            400
        );
        assert_eq!(
            handle(
                &request(r#"{"mode":"dry-run","expected_mode":"live"}"#),
                path,
                &boundary,
                loopback(),
                None
            )
            .status,
            409
        );
        assert_eq!(boundary.releaser_mode(), ReleaserMode::Disabled);
        assert_eq!(std::fs::read_to_string(&config).unwrap(), "dry_run: true\n");
        // The attested UI shape (token + protocol) opens a
        // remote bridge peer.
        let token = "test-token-0123456789abcdef0123456789";
        let mut attested = request(body);
        attested.authorization = Some(format!("Bearer {token}"));
        assert_eq!(
            handle(&attested, path, &boundary, remote, Some(token)).status,
            200
        );
        assert_eq!(boundary.releaser_mode(), ReleaserMode::DryRun);
    }

    #[test]
    fn invalid_config_persist_failure_leaves_boundary() {
        let (_dir, config, boundary) = fixture();
        std::fs::write(&config, "releaser_mode: bogus\n").unwrap();
        let response = handle(
            &request(r#"{"mode":"dry-run","expected_mode":"disabled"}"#),
            config.to_str().unwrap(),
            &boundary,
            loopback(),
            None,
        );
        assert_eq!(response.status, 500, "{}", response.body);
        assert_eq!(boundary.releaser_mode(), ReleaserMode::Disabled);
        assert_eq!(
            std::fs::read_to_string(&config).unwrap(),
            "releaser_mode: bogus\n"
        );
    }

    #[test]
    fn audit_identity_reserves_arrow_for_committed_switch() {
        let (_dir, config, boundary) = fixture();
        let path = config.to_str().unwrap();
        // Stale: expected live, actual disabled. The audit
        // identity names both separately and carries no
        // transition arrow.
        let (response, identity) = apply(
            ReleaserMode::DryRun,
            ReleaserMode::Live,
            false,
            path,
            &boundary,
        );
        assert_eq!(response.status, 409);
        assert_eq!(
            identity,
            " expected=live actual=disabled target=dry-run refused=stale"
        );
        assert!(!identity.contains("->"), "{identity}");
        // Confirm-required refusal: same separate naming.
        let (response, identity) = apply(
            ReleaserMode::Live,
            ReleaserMode::Disabled,
            false,
            path,
            &boundary,
        );
        assert_eq!(response.status, 400);
        assert_eq!(
            identity,
            " expected=disabled actual=disabled target=live refused=confirm-required"
        );
        assert!(!identity.contains("->"), "{identity}");
        // Committed: the arrow, from the mode that held.
        let (response, identity) = apply(
            ReleaserMode::DryRun,
            ReleaserMode::Disabled,
            false,
            path,
            &boundary,
        );
        assert_eq!(response.status, 200, "{}", response.body);
        assert_eq!(identity, " disabled->dry-run");
        // Persist failure: actual is the mode the boundary
        // still holds, carried by the error itself.
        std::fs::write(&config, "releaser_mode: bogus\n").unwrap();
        let (response, identity) = apply(
            ReleaserMode::Disabled,
            ReleaserMode::DryRun,
            false,
            path,
            &boundary,
        );
        assert_eq!(response.status, 500);
        assert_eq!(
            identity,
            " expected=dry-run actual=dry-run target=disabled refused=persist-failed"
        );
        assert!(!identity.contains("->"), "{identity}");
    }
}
