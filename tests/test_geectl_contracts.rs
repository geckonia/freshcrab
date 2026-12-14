//! Contract tests for the geectl boundary #597 delegates to.
//!
//! These pin the geectl 0.4.0 surface freshcrab consumes, so a geectl
//! change fails here instead of silently changing freshcrab's behaviour:
//! `CveId` deserialization (through `parse`: case-normalizing, invalid
//! ids refused) and the `is_pending_code` waiting set. They test only
//! the contract freshcrab depends on, not geectl's internals.

use geectl::obs::{is_pending_code, CveId};
use serde::Deserialize;

fn from_json(s: &str) -> Result<CveId, serde_json::Error> {
    serde_json::from_str::<CveId>(s)
}

#[test]
fn cve_id_deserialization_normalizes_case() {
    let id = from_json("\"cve-2026-12345\"").unwrap();
    assert_eq!(id.as_str(), "CVE-2026-12345");
}

#[test]
fn cve_id_deserialization_rejects_invalid_ids() {
    // Year before 1999.
    assert!(from_json("\"CVE-1998-12345\"").is_err());
    // Short number: fewer than 4 digits.
    assert!(from_json("\"CVE-2026-123\"").is_err());
    // Non-numeric number.
    assert!(from_json("\"CVE-2026-abc\"").is_err());
    // Extra segment.
    assert!(from_json("\"CVE-2026-12345-1\"").is_err());
    // Not a CVE id at all.
    assert!(from_json("\"2026-12345\"").is_err());
}

#[test]
fn cve_id_serializes_as_the_plain_string() {
    let id = CveId::parse("cve-2026-12345").unwrap();
    assert_eq!(serde_json::to_string(&id).unwrap(), "\"CVE-2026-12345\"");
}

#[test]
fn cve_id_deserializes_inside_queue_shaped_records() {
    // Queue and handover files carry `cves` lists; deserializing the
    // list must go through `CveId::parse` too.
    #[derive(Deserialize)]
    struct Probe {
        cves: Vec<CveId>,
    }

    let probe: Probe = serde_json::from_str(r#"{"cves":["cve-2026-12345"]}"#).unwrap();
    assert_eq!(probe.cves[0].as_str(), "CVE-2026-12345");
    let bad: Result<Probe, _> = serde_json::from_str(r#"{"cves":["CVE-1998-12345"]}"#);
    assert!(bad.is_err());
}

#[test]
fn pending_code_set_matches_the_waiting_set() {
    for code in [
        "blocked",
        "scheduled",
        "scheduling",
        "dispatching",
        "building",
        "signing",
        "finished",
    ] {
        assert!(
            is_pending_code(code),
            "{code} is a waiting code, so it is pending"
        );
    }
    for code in ["succeeded", "failed", "published", "disabled"] {
        assert!(
            !is_pending_code(code),
            "{code} is not a waiting code, so it is not pending"
        );
    }
}
