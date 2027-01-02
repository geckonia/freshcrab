//! The wire contract between the freshcrab daemon and the
//! freshcrab-ui process, re-exported from the root lib where
//! the DTO definitions live (`freshcrab::api_dto` — see that
//! module for why the definitions cannot live here: the daemon
//! constructs these types and Cargo forbids the resulting
//! dependency cycle). This crate is the surface the UI depends
//! on; the shapes are the daemon's own types, so the two sides
//! cannot drift.

pub use freshcrab::api_dto::*;

#[cfg(test)]
mod tests {
    use super::*;
    use freshcrab::api::CycleStatus;
    use freshcrab::config::Priority;
    use freshcrab::config::PriorityOverride;
    use freshcrab::daemon::{PollAttempt, PollState, PollSummary};
    use freshcrab::dispatcher::ForgeDispatchCounts;
    use freshcrab::filing_diff::Record as ComparisonRecord;
    use freshcrab::observer::BudgetSnapshot;
    use freshcrab::observer::TokenAttribution;
    use freshcrab::queue::{LastCycleDispatch, QueueEntry};
    use freshcrab::review_queue::ReviewRecord;
    use freshcrab::worker::OcrFinding;
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;
    use std::collections::BTreeSet;

    fn round_trip<T>(value: &T) -> T
    where
        T: Serialize + for<'de> Deserialize<'de>,
    {
        let json = serde_json::to_string(value).expect("serialize");
        serde_json::from_str(&json).expect("deserialize")
    }

    fn entry() -> QueueEntry {
        serde_json::from_value(serde_json::json!({
            "package": "tmux",
            "instance": "default",
            "factory_version": "3.5a",
            "upstream_version": "3.6",
            "source": "repology",
            "status": "pending",
            "attempts": 2,
            "comparison_id": "cmp-1",
            "spawn_record": {
                "run_id": "run-1",
                "backend": "opencode",
                "started_at": "1700000100",
                "workdir": "",
                "handover_path": null,
                "container_id": null
            },
            "created_at": "1700000000",
            "updated_at": "1700000300"
        }))
        .expect("entry fixture")
    }

    fn review() -> ReviewRecord {
        serde_json::from_value(serde_json::json!({
            "instance": "default",
            "reference": "obs:1234567",
            "status": "open",
            "created_at": "1700000000",
            "updated_at": "1700000300"
        }))
        .expect("review fixture")
    }

    fn entry_view() -> EntryViewDto {
        EntryViewDto {
            worker_control: None,
            package: "tmux".to_string(),
            instance: "default".to_string(),
            ocr: OcrViewDto {
                verdict: "GO".to_string(),
                binding: "Stored stamp matches the filing tree".to_string(),
                grader: Some("grader-a".to_string()),
                tree: Some("tree-1".to_string()),
                findings: vec![OcrFinding {
                    file: "tmux.spec".to_string(),
                    line: 12,
                    evidence: "nit evidence".to_string(),
                    grade: freshcrab::worker::OcrGrade::Nit,
                }],
                truncated: true,
            },
            comparison: ComparisonViewDto::Missing(ComparisonMissingDto {
                status: UnavailableStatusDto,
                reason: "Comparison missing or evicted".to_string(),
            }),
            decision: Some(DecisionViewDto {
                decision_revision: "a".repeat(64),
                options: vec!["retry".to_string()],
                escalation_reason: Some("content silence".to_string()),
                escalated_at: Some("1700000200".to_string()),
            }),
        }
    }

    fn state() -> StateDto {
        let mut by_forge = BTreeMap::new();
        by_forge.insert(
            "obs/default".to_string(),
            ForgeDispatchCounts {
                dispatched: 3,
                skipped: 1,
                cap_stopped: 2,
            },
        );
        StateDto {
            activity: None,
            api_version: API_VERSION,
            daemon_version: env!("CARGO_PKG_VERSION").to_string(),
            snapshot: SnapshotDto {
                check_instance: None,
                update_checks: Vec::new(),
                entries: vec![entry()],
                reviews: vec![review()],
                batches: Vec::new(),
                unknown_items: Vec::new(),
                last_cycle_dispatch: Some(LastCycleDispatch {
                    at: "1700000300".to_string(),
                    by_forge,
                    cap_stopped: 2,
                }),
                srs_filed_today: 4,
                reserved_sr_slots: 1,
                hygiene_watched: BTreeSet::from(["tmux".to_string(), "vim".to_string()]),
                hygiene: Default::default(),
                snapshot_at: 1_700_000_300,
                incoming: Vec::new(),
                incoming_total: 0,
                incoming_warnings: Vec::new(),
                incoming_last_poll_unix: 0,
                incoming_arms_scanned: 0,
            },
            budget: BudgetDto {
                snapshot: BudgetSnapshot {
                    month: "2026-12".to_string(),
                    spent_month: (1_000_000, 2_500_000),
                    month_caps: (Some(10_000_000), None),
                    spent_today: (50_000, 125_000),
                    daily_allowances: (Some(300_000), Some(750_000)),
                    reserved: (10_000, 25_000),
                    pacing: (Some(9_000_000), None, 14),
                    attribution_today: vec![TokenAttribution {
                        package: "tmux".to_string(),
                        step: "validate".to_string(),
                        model: "model-a".to_string(),
                        backend: "opencode".to_string(),
                        input: 100,
                        output: 200,
                        cache_read: 300,
                        cache_write: 400,
                        cost_micros: 1_234,
                        overflow: Some(false),
                        overflow_unknown: false,
                    }],
                    attribution_month: Vec::new(),
                },
                degraded: None,
                at: 1_700_000_300,
            },
            cycle: CycleStatus {
                in_progress: true,
                started_at: Some(1_700_000_600),
                finished_at: Some(1_700_000_300),
            },
            poll: Some(PollState::from_attempt(PollAttempt::succeeded(
                1_700_000_300,
                PollSummary {
                    items: 7,
                    polled_forges: 2,
                    skipped_down: 1,
                    upserted: 3,
                    ..PollSummary::default()
                },
            ))),
            config_view: ConfigViewDto {
                kill_switch: false,
                config_error: None,
                daily_sr_cap: Some(10),
                max_review_actions_per_day: Some(100),
                max_comment_actions_per_day: Some(60),
                max_request_changes_actions_per_day: Some(40),
                max_follow_up_actions_per_day: Some(20),
                max_accept_actions_per_day: Some(60),
                poll_interval_seconds: 600,
                testing_graduate_after: Some(2),
                priority_overrides: vec![PriorityOverride {
                    handle: "tmux".to_string(),
                    priority: Priority::Security,
                }],
                dry_run: true,
                report_only: true,
                testing: false,
                mode: OperatingMode::DryRun,
                releaser_mode: freshcrab::releaser::ReleaserMode::Disabled,
                review_comment_stage: true,
                review_request_changes_stage: false,
                review_accept_stage: false,
                review_follow_up_stage: false,
                incoming_poll: true,
                github_tracking_repos: vec!["geckonia/geectl".to_string()],
                github_tracking_repos_by_host: BTreeMap::new(),
                watch_warning: None,
                trust: Default::default(),
            },
            instances: InstancesDto {
                present: Some(BTreeSet::from([
                    "default".to_string(),
                    "github.com".to_string(),
                ])),
                stale: false,
                warning: None,
            },
            efficiency_metrics: EfficiencyMetricsDto {
                cycle: 2,
                started_unix: 1_700_000_000,
                cycle_started_unix: 1_700_000_600,
                stages: BTreeMap::from([(
                    "poll".to_string(),
                    StageStatsDto {
                        count: 2,
                        total_ms: 500,
                        avg_ms: 250,
                        max_ms: 300,
                        min_ms: 200,
                        last_ms: 300,
                        last_unix: 1_700_000_600,
                        cycle_max_ms: 300,
                    },
                )]),
            },
            mutation_token_configured: true,
            coverage: Some(CoverageHealthDto::failed_sweep(
                1_700_000_300,
                "partial".to_string(),
            )),
            review_classification: Some(ReviewClassificationHealthDto::failed(
                "review_ruleset.json",
                1_700_000_300,
                "cannot read ruleset file review_ruleset.json: missing".to_string(),
            )),
            releaser_audit: Some(ReleaserAuditDto {
                total: 0,
                records: Vec::new(),
                error: None,
            }),
            watch_health: Vec::new(),
            tool_metrics: ToolMetricsDto {
                geectl: GeectlMetricsDto {
                    http_requests: 100,
                    http_retries: 3,
                    http_errors: 2,
                    cache_hits: 40,
                    cache_misses: 9,
                },
                rpmcrab: Some(RpmcrabMetricsDto {
                    checks_run: 10,
                    checks_skipped: 1,
                    packages_parsed: 2,
                    specfiles_parsed: 3,
                    parse_failures: 0,
                    findings_error: 4,
                    findings_warning: 5,
                    findings_info: 6,
                    findings_filtered: 7,
                }),
            },
        }
    }

    #[test]
    fn state_dto_round_trips_with_api_version_pinned() {
        let state = state();
        let json = serde_json::to_value(&state).expect("serialize");
        assert_eq!(json["api_version"], API_VERSION);
        assert_eq!(json["snapshot"]["entries"][0]["package"], "tmux");
        assert_eq!(json["snapshot"]["reviews"][0]["reference"], "obs:1234567");
        assert_eq!(
            json["config_view"]["priority_overrides"][0]["priority"],
            "security"
        );
        assert!(json["snapshot"].get("entry_views").is_none());
        assert_eq!(
            json["tool_metrics"]["geectl"],
            serde_json::json!({
                "http_requests": 100, "http_retries": 3, "http_errors": 2,
                "cache_hits": 40, "cache_misses": 9
            })
        );
        assert_eq!(
            json["tool_metrics"]["rpmcrab"],
            serde_json::json!({
                "checks_run": 10, "checks_skipped": 1, "packages_parsed": 2,
                "specfiles_parsed": 3, "parse_failures": 0, "findings_error": 4,
                "findings_warning": 5, "findings_info": 6, "findings_filtered": 7
            })
        );
        let view = entry_view();
        let view_json = serde_json::to_value(&view).unwrap();
        assert_eq!(view_json["ocr"]["truncated"], true);
        assert_eq!(view_json["comparison"]["status"], "unavailable");
        let back: StateDto = serde_json::from_value(json).expect("deserialize");
        assert_eq!(back, state);
    }

    #[test]
    fn config_view_mode_rejects_an_unknown_label() {
        // The mode contract is five labels; any other string
        // is not a mode the daemon can be in and must not
        // decode as one.
        let mut json = serde_json::to_value(state()).expect("serialize");
        json["config_view"]["mode"] = serde_json::json!("bogus-mode");
        assert!(
            serde_json::from_value::<StateDto>(json).is_err(),
            "unknown mode label decoded"
        );
    }

    #[test]
    fn config_view_mode_labels_pin_the_wire_spelling() {
        // Each variant's wire form is its label, and the
        // label decodes back to the same variant: the
        // mapping `mode_label` serves is the mapping the
        // wire carries.
        for (mode, label) in [
            (OperatingMode::KillSwitch, "kill-switch"),
            (OperatingMode::DryRun, "dry-run"),
            (OperatingMode::ReportOnly, "report-only"),
            (OperatingMode::Testing, "testing"),
            (OperatingMode::Live, "live"),
        ] {
            assert_eq!(mode.label(), label);
            assert_eq!(
                serde_json::to_value(mode).expect("serialize"),
                serde_json::json!(label)
            );
            let mut json = serde_json::to_value(state()).expect("serialize");
            json["config_view"]["mode"] = serde_json::json!(label);
            let back: StateDto = serde_json::from_value(json).expect("label decodes");
            assert_eq!(back.config_view.mode, mode);
        }
    }

    #[test]
    fn state_dto_without_mutation_token_configured_decodes_as_unconfigured() {
        // An omitted flag in an otherwise compatible state
        // decodes as unconfigured (the loopback-only rule).
        // That is not cross-version compatibility: API v5
        // requires the config view's mode fields and the
        // version probe rejects an older daemon before the
        // full state decodes. An entry view without a
        // `decision` binding likewise decodes as unbound.
        let mut json = serde_json::to_value(state()).expect("serialize");
        json.as_object_mut()
            .unwrap()
            .remove("mutation_token_configured");
        let back: StateDto = serde_json::from_value(json).expect("omitted flag decodes");
        assert!(!back.mutation_token_configured);
        // An omitted stale flag (a current scan omits it)
        // decodes as current, never stale.
        assert!(!back.instances.stale);
        let mut view_json = serde_json::to_value(entry_view()).expect("serialize");
        view_json.as_object_mut().unwrap().remove("decision");
        let view: EntryViewDto =
            serde_json::from_value(view_json).expect("omitted binding decodes");
        assert!(view.decision.is_none());
    }

    #[test]
    fn state_dto_carries_scan_failure_and_config_error() {
        let mut state = state();
        state.instances = InstancesDto {
            present: None,
            stale: false,
            warning: Some("instance scan unavailable".to_string()),
        };
        state.config_view.config_error = Some("bad yaml".to_string());
        state.poll = None;
        state.snapshot.last_cycle_dispatch = None;
        let mut view = entry_view();
        view.ocr.grader = None;
        view.ocr.tree = None;
        view.ocr.findings[0].grade = freshcrab::worker::OcrGrade::Low;
        state.tool_metrics.rpmcrab = None;
        state.config_view.daily_sr_cap = None;
        state.config_view.max_review_actions_per_day = None;
        state.budget.degraded = Some("ledger save failed".to_string());
        assert_eq!(round_trip(&state), state);
        assert_eq!(round_trip(&view), view);
        // Stale is its own state: last-good data present, no
        // unavailable warning, and the flag rides the wire.
        state.instances = InstancesDto {
            present: Some(BTreeSet::from(["default".to_string()])),
            stale: true,
            warning: None,
        };
        let json = serde_json::to_value(&state).expect("serialize");
        assert_eq!(json["instances"]["stale"], true);
        assert_eq!(round_trip(&state), state);
        // An older daemon omits the audit trail: it decodes
        // as not served, never as an empty trail.
        let mut json = serde_json::to_value(&state).expect("serialize");
        json.as_object_mut().unwrap().remove("releaser_audit");
        let decoded: StateDto = serde_json::from_value(json).expect("decode");
        assert_eq!(decoded.releaser_audit, None);
    }

    #[test]
    fn poll_state_wire_form_omits_the_down_set() {
        // The down set is dispatch-internal; the published
        // counters never carry it across the wire.
        let mut poll = PollState::from_attempt(PollAttempt::succeeded(
            1_700_000_000,
            PollSummary {
                items: 1,
                polled_forges: 1,
                skipped_down: 1,
                ..PollSummary::default()
            },
        ));
        poll.record(PollAttempt::Failed {
            at: 1_700_000_600,
            reason: "forge poll failed",
        });
        let json = serde_json::to_value(&poll).expect("serialize");
        assert!(json.get("down").is_none());
        // Nested too: the retained counters carry no down set.
        assert!(json["last_success"].get("down").is_none());
        assert_eq!(json["latest"]["outcome"], "failed");
        assert_eq!(json["latest"]["at"], 1_700_000_600);
        assert_eq!(json["last_success"]["at"], 1_700_000_000);
        assert_eq!(json["last_success"]["items"], 1);
        let back: PollState = serde_json::from_value(json).expect("deserialize");
        assert_eq!(back, poll);
    }

    #[test]
    fn poll_state_skipped_without_success_and_unknown_outcome() {
        // A skipped attempt before any success: no retained
        // counters, the reason carried as-is.
        let poll = PollState::from_attempt(PollAttempt::Skipped {
            at: 1_700_000_000,
            reason: "kill switch on",
        });
        let json = serde_json::to_value(&poll).expect("serialize");
        assert_eq!(json["latest"]["outcome"], "skipped");
        assert_eq!(json["latest"]["reason"], "kill switch on");
        assert!(json["last_success"].is_null());
        assert_eq!(round_trip(&poll), poll);
        // An unknown outcome is refused, never read as skipped:
        // the shared wire type is exhaustive on deserialize.
        let mut bogus = json.clone();
        bogus["latest"]["outcome"] = serde_json::json!("bogus");
        assert!(serde_json::from_value::<PollState>(bogus).is_err());
    }

    #[test]
    fn priority_words_pin_every_spelling() {
        for (priority, word) in [
            (Priority::Security, "security"),
            (Priority::Hotfix, "hotfix"),
            (Priority::Routine, "routine"),
        ] {
            assert_eq!(
                serde_json::to_value(priority).expect("serialize"),
                serde_json::json!(word)
            );
            assert_eq!(round_trip(&priority), priority);
        }
    }

    #[test]
    fn comparison_current_round_trips_as_the_record() {
        let record: ComparisonRecord = serde_json::from_value(serde_json::json!({
            "version": 1, "instance": "default", "package": "tmux",
            "upstream": "3.6", "factory": "3.5a", "devel": "devel:tools",
            "branch": "home:scarabeus_iv:branches:tmux-3.6",
            "source_package": "tmux", "tree": "tree-1",
            "status": "available", "baseline": "a", "revision": "b",
            "patch": "--- a/tmux.spec\n+++ b/tmux.spec\n", "truncated": false
        }))
        .expect("comparison fixture");
        let view = ComparisonViewDto::Current(Box::new(record));
        let json = serde_json::to_value(&view).expect("serialize");
        assert_eq!(json["status"], "available");
        assert_eq!(json["package"], "tmux");
        assert_eq!(round_trip(&view), view);
        let unavailable: ComparisonViewDto = serde_json::from_value(serde_json::json!({
            "version": 1, "instance": "default", "package": "tmux",
            "upstream": "3.6", "factory": "3.5a", "devel": "devel:tools",
            "branch": "home:scarabeus_iv:branches:tmux-3.6",
            "source_package": "tmux", "tree": "tree-1",
            "status": "unavailable", "reason": "no devel snapshot"
        }))
        .expect("unavailable comparison fixture");
        assert!(matches!(unavailable, ComparisonViewDto::Current(_)));
        assert_eq!(round_trip(&unavailable), unavailable);
    }

    #[test]
    fn worker_log_page_round_trips() {
        let page = WorkerLogPageDto {
            run_id: "run-1".to_string(),
            source: "OpenCode".to_string(),
            events: vec![WorkerLogEventDto {
                seq: 1,
                time: 1_700_000_000,
                step: "build".to_string(),
                severity: "info".to_string(),
                message: "Worker reported step".to_string(),
            }],
            next: 1,
            gap: false,
            terminal: true,
            more: false,
            heartbeat: Some(1_700_000_100),
        };
        assert_eq!(round_trip(&page), page);
        let heartbeat_only = WorkerLogPageDto {
            source: "heartbeat only".to_string(),
            events: Vec::new(),
            gap: false,
            terminal: false,
            heartbeat: None,
            ..page
        };
        assert_eq!(round_trip(&heartbeat_only), heartbeat_only);
    }

    #[test]
    fn mutation_bodies_round_trip_and_omit_absent_optionals() {
        let priority = PriorityRequest {
            handle: "tmux".to_string(),
            priority: "security".to_string(),
        };
        assert_eq!(round_trip(&priority), priority);
        let priority_response = PriorityResponse {
            handle: "tmux".to_string(),
            priority: "security".to_string(),
            effective: "security".to_string(),
            next_cycle_within_secs: 600,
            warning: None,
        };
        let json = serde_json::to_value(&priority_response).expect("serialize");
        assert!(json.get("warning").is_none());
        assert_eq!(round_trip(&priority_response), priority_response);

        let decide = DecideRequest {
            package: "tmux".to_string(),
            instance: Some(String::new()),
            fingerprint: Some("fp".to_string()),
            decision_revision: None,
            decision: "approve".to_string(),
            decided_by: "tom".to_string(),
            review_event_id: None,
            snapshot_hash: None,
        };
        let json = serde_json::to_value(&decide).expect("serialize");
        assert!(json.get("review_event_id").is_none());
        assert!(json.get("snapshot_hash").is_none());
        assert_eq!(round_trip(&decide), decide);
        let decide_with_evidence = DecideRequest {
            review_event_id: Some("evt-1".to_string()),
            snapshot_hash: Some("hash-1".to_string()),
            ..decide.clone()
        };
        assert_eq!(round_trip(&decide_with_evidence), decide_with_evidence);
        let warned = PriorityResponse {
            warning: Some("no current item matches this handle".to_string()),
            ..priority_response.clone()
        };
        assert_eq!(round_trip(&warned), warned);
        let decide_response = DecideResponse {
            package: "tmux".to_string(),
            fingerprint: Some("fp".to_string()),
            decision_revision: None,
            decision: "approve".to_string(),
            decided_by: "tom".to_string(),
            outcome: "would-record".to_string(),
            recorded: false,
            dry_run: true,
            next_cycle_within_secs: 600,
        };
        assert_eq!(round_trip(&decide_response), decide_response);

        let review = ReviewDecideRequest {
            instance: "default".to_string(),
            reference: "obs:1234567".to_string(),
            decision: "approved".to_string(),
            decision_revision: None,
        };
        let json = serde_json::to_value(&review).expect("serialize");
        assert!(json.get("decision_revision").is_none());
        assert_eq!(round_trip(&review), review);
        // The form-bound shape the review endpoint accepts: the
        // optional binding must survive the DTO, not drop.
        let bound: ReviewDecideRequest = serde_json::from_value(serde_json::json!({
            "instance": "default",
            "reference": "obs:1234567",
            "decision": "approved",
            "decision_revision": "a".repeat(64),
        }))
        .expect("bound review decide");
        assert_eq!(
            bound.decision_revision.as_deref(),
            Some("a".repeat(64).as_str())
        );
        assert_eq!(round_trip(&bound), bound);
        assert_eq!(
            serde_json::to_value(&bound).expect("serialize")["decision_revision"],
            "a".repeat(64)
        );
        let review_response = ReviewDecideResponse {
            instance: "default".to_string(),
            reference: "obs:1234567".to_string(),
            decision: "approved".to_string(),
            outcome: "recorded".to_string(),
            recorded: true,
            dry_run: false,
            next_cycle_within_secs: 600,
        };
        assert_eq!(round_trip(&review_response), review_response);

        let update = UpdateCheckResponse {
            id: Some(7),
            status: "queued".to_string(),
        };
        assert_eq!(round_trip(&update), update);
        let refused = UpdateCheckResponse {
            id: None,
            status: "Blocked: package outside the configured scope".to_string(),
        };
        assert_eq!(
            serde_json::to_value(&refused).expect("serialize")["id"],
            serde_json::Value::Null
        );
        assert_eq!(round_trip(&refused), refused);
        let run_control = RunControlResponse { recorded: true };
        assert_eq!(round_trip(&run_control), run_control);
        let scope_view = ScopeViewDto {
            revision: "a".repeat(64),
            mode: "Explicit list".to_string(),
            packages: vec!["foo".to_string()],
            exclusions: Vec::new(),
            watch_all_packages: false,
            override_reasons: vec![ScopeOverrideReasonDto {
                package: "foo".to_string(),
                reasons: vec!["Skipped: pinned".to_string()],
            }],
            resolved_scope_packages: Some(1),
        };
        let preview = ScopePreviewDto {
            before: scope_view.clone(),
            after: scope_view,
            edit: ScopeEditDto::AddPackage("bar".to_string()),
            expands: true,
            impact: vec![
                ScopeImpactRowDto::Entry(ScopeEntryImpactRowDto {
                    package: "bar".to_string(),
                    instance: String::new(),
                    status: ScopeEntryStatusDto::Pending,
                    pending_filing: false,
                    before: "out of scope".to_string(),
                    after: "in scope".to_string(),
                }),
                ScopeImpactRowDto::Review(ScopeReviewImpactRowDto {
                    package: "foo".to_string(),
                    instance: "default".to_string(),
                    status: ReviewRecordStatusDto,
                    before: "in scope".to_string(),
                    after: "out of scope".to_string(),
                }),
            ],
            shared_candidates: BTreeSet::new(),
            confirmation: Some("b".repeat(64)),
        };
        assert_eq!(round_trip(&preview), preview);
        let unconfirmed = ScopePreviewDto {
            confirmation: None,
            ..preview
        };
        assert!(
            serde_json::to_value(&unconfirmed)
                .expect("serialize")
                .get("confirmation")
                .is_none()
        );
        assert_eq!(round_trip(&unconfirmed), unconfirmed);

        let error = ErrorDto {
            error: "bad request".to_string(),
            kind: None,
        };
        assert_eq!(
            serde_json::to_value(&error).expect("serialize"),
            serde_json::json!({"error": "bad request"})
        );
        assert_eq!(round_trip(&error), error);
        let stale = ErrorDto {
            error: "stale decision".to_string(),
            kind: Some(ApiErrorKindDto::StaleDecision),
        };
        assert_eq!(
            serde_json::to_value(&stale).expect("serialize"),
            serde_json::json!({"error": "stale decision", "kind": "stale_decision"})
        );
        assert_eq!(round_trip(&stale), stale);
    }
    #[test]
    fn untagged_discriminants_pin_their_wire_strings() {
        // The constant discriminants serialize as the exact
        // strings the wire has always carried and refuse any
        // other value, so they cannot drift from the untagged
        // variant they name.
        assert_eq!(
            serde_json::to_value(FactoryForwardStatusDto).unwrap(),
            serde_json::json!("Factory forward")
        );
        assert_eq!(
            serde_json::to_value(ReviewRecordStatusDto).unwrap(),
            serde_json::json!("Review record")
        );
        assert_eq!(
            serde_json::to_value(UpdaterKindDto).unwrap(),
            serde_json::json!("updater")
        );
        assert_eq!(
            serde_json::to_value(ReviewKindDto).unwrap(),
            serde_json::json!("review")
        );
        assert_eq!(
            serde_json::to_value(IncomingKindDto).unwrap(),
            serde_json::json!("incoming")
        );
        assert_eq!(
            serde_json::to_value(ScopeImpactKindDto::Known).unwrap(),
            serde_json::json!("known")
        );
        assert_eq!(
            serde_json::to_value(ScopeImpactKindDto::Potential).unwrap(),
            serde_json::json!("potential")
        );
        assert!(
            serde_json::from_value::<FactoryForwardStatusDto>(serde_json::json!("Review record"))
                .is_err()
        );
        assert!(serde_json::from_value::<UpdaterKindDto>(serde_json::json!("review")).is_err());
        assert!(serde_json::from_value::<ScopeImpactKindDto>(serde_json::json!("maybe")).is_err());
        // Every scope status (and each sibling discriminant)
        // agrees across serde, as_str and FromStr, and an
        // unknown value is preserved in the diagnostic instead
        // of collapsing to a bare refusal.
        macro_rules! pin_discriminant {
            ($ty:ty, $wire:literal) => {{
                assert_eq!(<$ty>::default().as_str(), $wire);
                assert_eq!(
                    serde_json::to_value(<$ty>::default()).unwrap(),
                    serde_json::json!($wire)
                );
                assert_eq!(
                    serde_json::from_value::<$ty>(serde_json::json!($wire)).unwrap(),
                    <$ty>::default()
                );
                assert_eq!($wire.parse::<$ty>().unwrap(), <$ty>::default());
                let unknown = "mystery-status".parse::<$ty>().unwrap_err();
                assert_eq!(unknown.expected, $wire);
                assert_eq!(unknown.got, "mystery-status");
                assert!(unknown.to_string().contains("mystery-status"));
                let error =
                    serde_json::from_value::<$ty>(serde_json::json!("mystery-status")).unwrap_err();
                assert!(error.to_string().contains("mystery-status"), "{error}");
            }};
        }
        pin_discriminant!(FactoryForwardStatusDto, "Factory forward");
        pin_discriminant!(ReviewRecordStatusDto, "Review record");
        pin_discriminant!(UpdaterKindDto, "updater");
        pin_discriminant!(ReviewKindDto, "review");
        pin_discriminant!(IncomingKindDto, "incoming");
        pin_discriminant!(UnavailableStatusDto, "unavailable");
        for (kind, wire) in [
            (ScopeImpactKindDto::Known, "known"),
            (ScopeImpactKindDto::Potential, "potential"),
        ] {
            assert_eq!(kind.as_str(), wire);
            assert_eq!(wire.parse::<ScopeImpactKindDto>().unwrap(), kind);
            assert_eq!(
                serde_json::from_value::<ScopeImpactKindDto>(serde_json::json!(wire)).unwrap(),
                kind
            );
        }
        let unknown = "maybe".parse::<ScopeImpactKindDto>().unwrap_err();
        assert_eq!(unknown.got, "maybe");
        assert_eq!(unknown.expected, "known|potential");
        // A forward impact row whose discriminant drifted
        // matches no variant: it must not fall through to the
        // review row and drop the forward fields.
        let forward = serde_json::json!({
            "package": "bar", "instance": "default",
            "status": "Factory forward", "before": "in scope",
            "after": "out of scope", "last_destination": "bar",
            "impact_kind": "known", "verdict_destination": "bar",
            "testing_destination": null, "before_mode": "Explicit list",
            "after_mode": "Explicit list", "before_unrestricted": false,
            "after_unrestricted": true, "before_shared": true,
            "after_shared": false, "before_candidates": ["bar"],
            "after_candidates": []
        });
        assert!(matches!(
            serde_json::from_value::<ScopeImpactRowDto>(forward.clone()).unwrap(),
            ScopeImpactRowDto::Forward(row)
                if row.impact_kind == ScopeImpactKindDto::Known
        ));
        let mut drifted = forward.clone();
        drifted["impact_kind"] = serde_json::json!("maybe");
        assert!(serde_json::from_value::<ScopeImpactRowDto>(drifted).is_err());
        let mut drifted = forward;
        drifted["status"] = serde_json::json!("Review record");
        assert!(serde_json::from_value::<ScopeImpactRowDto>(drifted).is_err());
        // An entry row's status is the queue-entry vocabulary,
        // never another arm's discriminant or an unknown word:
        // either would make the untagged arms ambiguous.
        for status in ["Factory forward", "Review record", "mystery"] {
            let entry = serde_json::json!({
                "package": "foo", "instance": "default",
                "status": status, "pending_filing": false,
                "before": "in scope", "after": "out of scope"
            });
            assert!(
                serde_json::from_value::<ScopeImpactRowDto>(entry).is_err(),
                "{status}"
            );
        }
        for (status, wire) in [
            (ScopeEntryStatusDto::Pending, "pending"),
            (ScopeEntryStatusDto::InProgress, "in_progress"),
            (ScopeEntryStatusDto::Done, "done"),
            (ScopeEntryStatusDto::Blocked, "blocked"),
            (ScopeEntryStatusDto::Escalated, "escalated"),
            (ScopeEntryStatusDto::Cancelled, "cancelled"),
        ] {
            assert_eq!(status.as_str(), wire);
            assert_eq!(wire.parse::<ScopeEntryStatusDto>().unwrap(), status);
            assert_eq!(
                serde_json::to_value(status).unwrap(),
                serde_json::json!(wire)
            );
            assert_eq!(
                serde_json::from_value::<ScopeEntryStatusDto>(serde_json::json!(wire)).unwrap(),
                status
            );
            let entry = serde_json::json!({
                "package": "foo", "instance": "default",
                "status": wire, "pending_filing": false,
                "before": "in scope", "after": "out of scope"
            });
            assert!(matches!(
                serde_json::from_value::<ScopeImpactRowDto>(entry).unwrap(),
                ScopeImpactRowDto::Entry(row) if row.status == status
            ));
        }
        // An unknown entry status is preserved verbatim in
        // the FromStr diagnostic, so the scope refusal can
        // name the store value that needs fixing.
        let unknown = "mystery-status".parse::<ScopeEntryStatusDto>().unwrap_err();
        assert_eq!(unknown.got, "mystery-status");
        assert_eq!(
            unknown.expected,
            "pending|in_progress|done|blocked|escalated|cancelled"
        );
        assert!(unknown.to_string().contains("mystery-status"));
        // The comparison missing arm likewise: exact wire
        // shape, drifted status or extra fields refuse.
        let missing = serde_json::json!({
            "status": "unavailable", "reason": "none recorded"
        });
        assert!(matches!(
            serde_json::from_value::<ComparisonViewDto>(missing.clone()).unwrap(),
            ComparisonViewDto::Missing(row) if row.reason == "none recorded"
        ));
        let mut drifted = missing.clone();
        drifted["status"] = serde_json::json!("available");
        assert!(serde_json::from_value::<ComparisonViewDto>(drifted).is_err());
        let mut drifted = missing;
        drifted["package"] = serde_json::json!("foo");
        assert!(serde_json::from_value::<ComparisonViewDto>(drifted).is_err());
    }
}
