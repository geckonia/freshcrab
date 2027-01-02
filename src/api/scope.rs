use super::*;
use crate::api_dto::{
    FactoryForwardStatusDto, ReviewRecordStatusDto, ScopeApplyRequest, ScopeEditDto,
    ScopeEntryImpactRowDto, ScopeEntryStatusDto, ScopeForwardImpactRowDto, ScopeImpactKindDto,
    ScopeImpactRowDto, ScopeOverrideReasonDto, ScopePreviewDto, ScopePreviewRequest,
    ScopeReviewImpactRowDto, ScopeViewDto,
};
use crate::config::{
    load_config_text, replace_config, strip_comment, valid_bare_package_name,
    valid_exclusion_entry, valid_package_entry,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;

fn fingerprint(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
}

/// One scope impact computation: the public rows, the
/// private work identities they confirm, and the graduation
/// hash.
type Impact = (Vec<ScopeImpactRowDto>, Vec<Value>, [u8; 32]);

// Hash the JSON value forms: the confirmation binds the same
// bytes it bound when the preview and the persisted impact
// rows were hand-built objects, so a preview issued before a
// restart (or an upgrade) still applies after it.
fn confirmation_id(
    preview: &ScopePreviewDto,
    identities: Vec<Value>,
    graduations: [u8; 32],
    persisted: Impact,
) -> String {
    let mut preview_value = serde_json::to_value(preview).expect("scope preview serializes");
    // The resolved scope size is display-only sweep evidence,
    // not part of the confirmed edit: it never binds the
    // confirmation, so a sweep landing between preview and
    // apply cannot stale the confirmation.
    for side in ["before", "after"] {
        if let Some(view) = preview_value.get_mut(side).and_then(Value::as_object_mut) {
            view.remove("resolved_scope_packages");
        }
    }
    let (persisted_rows, persisted_identities, persisted_graduations) = persisted;
    let persisted_rows =
        serde_json::to_value(&persisted_rows).expect("persisted impact serializes");
    fingerprint(
        &serde_json::to_vec(&(
            &preview_value,
            identities,
            graduations,
            (persisted_rows, persisted_identities, persisted_graduations),
        ))
        .expect("JSON values"),
    )
}

fn mode(config: &Config) -> &'static str {
    if !config.packages.is_empty() {
        "Explicit list"
    } else if config.watch_all_packages {
        "All Factory"
    } else {
        "Maintained only"
    }
}

fn override_reasons(rule: &crate::config::PackageOverride) -> ScopeOverrideReasonDto {
    let mut reasons = Vec::new();
    if let Some(reason) = &rule.skip {
        reasons.push(format!("Skipped: {reason}"));
    } else {
        if rule.track.is_some() {
            reasons.push("Tracks a selected upstream stream".into());
        }
        if let Some(pin) = &rule.pin {
            reasons.push(format!("Maximum version: {pin}"));
        }
        if let Some(partner) = &rule.lockstep_with {
            reasons.push(format!("Updates only with {partner}"));
        }
        if !rule.source_binaries_allow.is_empty() {
            reasons.push(format!(
                "Source binaries allowed: {}",
                rule.source_binaries_allow.join(", ")
            ));
        }
        if !rule.soname_removal_allow.is_empty() {
            reasons.push(format!(
                "Soname removals allowed: {}",
                rule.soname_removal_allow.join(", ")
            ));
        }
    }
    ScopeOverrideReasonDto {
        package: rule.package.clone(),
        reasons,
    }
}

fn view(config: &Config, text: &str, resolved_scope_packages: Option<usize>) -> ScopeViewDto {
    ScopeViewDto {
        revision: fingerprint(text.as_bytes()),
        mode: mode(config).to_string(),
        packages: config.packages.clone(),
        exclusions: config.exclusions.clone(),
        watch_all_packages: config.watch_all_packages,
        override_reasons: config
            .package_overrides
            .iter()
            .map(override_reasons)
            .collect(),
        resolved_scope_packages,
    }
}

// Edit only the selected block, retaining comments even on a removed row.
// Compare the entire validated result with the intended change before writing.
fn edited(text: &str, before: &Config, edit: &ScopeEditDto) -> Option<(String, Config, bool)> {
    let mut expected = before.clone();
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let key = match edit {
        ScopeEditDto::AddPackage(_) | ScopeEditDto::RemovePackage(_) => "packages",
        ScopeEditDto::AddExclusion(_) | ScopeEditDto::RemoveExclusion(_) => "exclusions",
        ScopeEditDto::WatchAllPackages(_) => "watch_all_packages",
    };
    let header = lines.iter().position(|line| {
        strip_comment(line)
            .split_once(':')
            .is_some_and(|(k, _)| k.trim_end() == key)
    });
    let expands = match edit {
        ScopeEditDto::WatchAllPackages(enable) => {
            if *enable == before.watch_all_packages {
                return None;
            }
            expected.watch_all_packages = *enable;
            let mut line = format!("{key}: {enable}");
            if let Some(i) = header {
                line.push_str(&lines[i][strip_comment(&lines[i]).len()..]);
                lines[i] = line;
            } else {
                lines.push(line);
            }
            *enable
        }
        ScopeEditDto::AddPackage(name)
        | ScopeEditDto::RemovePackage(name)
        | ScopeEditDto::AddExclusion(name)
        | ScopeEditDto::RemoveExclusion(name) => {
            // The entry judge is config load's, per list: a
            // qualified package entry (`devel:foo/foo`) config
            // accepts edits here too, and an exclusion is a
            // bare package name or a single bug component /
            // product name (`SUSE Studio`), never a qualified
            // entry the package and bug paths cannot match.
            let valid_entry = if key == "packages" {
                valid_package_entry(name)
            } else {
                valid_exclusion_entry(name)
            };
            if !valid_entry {
                return None;
            }
            let list = if key == "packages" {
                &mut expected.packages
            } else {
                &mut expected.exclusions
            };
            let start = header.map(|i| i + 1).unwrap_or_else(|| {
                lines.push(format!("{key}:"));
                lines.len()
            });
            let rows: Vec<_> = (start..lines.len())
                .filter(|&i| !strip_comment(&lines[i]).trim().is_empty())
                .take_while(|&i| lines[i].trim_start().starts_with("- "))
                .collect();
            if rows.len() != list.len() {
                return None;
            }
            if matches!(
                edit,
                ScopeEditDto::AddPackage(_) | ScopeEditDto::AddExclusion(_)
            ) {
                if list.contains(name) {
                    return None;
                }
                let indent = rows
                    .first()
                    .map_or("  ", |&i| lines[i].split_once('-').unwrap().0);
                let row = format!("{indent}- '{}'", name.replace('\'', "''"));
                lines.insert(rows.last().map_or(start, |i| i + 1), row);
                list.push(name.clone());
                key == "packages" && (!before.watch_all_packages || !before.packages.is_empty())
            } else {
                let index = list.iter().position(|p| p == name)?;
                list.remove(index);
                if list.contains(name) {
                    return None;
                }
                let i = rows[index];
                let suffix = lines[i][strip_comment(&lines[i]).len()..].to_string();
                if suffix.trim().is_empty() {
                    lines.remove(i);
                } else {
                    lines[i] = suffix;
                }
                key == "exclusions" || list.is_empty()
            }
        }
    };
    let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut updated = lines.join(newline);
    if text.ends_with('\n') || text.is_empty() {
        updated.push_str(newline);
    }
    let after = load_config_text(&updated).ok()?;
    (after == expected).then_some((updated, after, expands))
}

fn eligibility(
    queue: &Queue,
    config: &Config,
    scope: &crate::queue::PreparedEntryScope,
    entry: &QueueEntry,
) -> &'static str {
    if !scope.watches(queue, entry, crate::queue::EntryMembership::Unbounded, None) {
        "out of scope"
    } else if config.packages.is_empty() && !config.watch_all_packages {
        "requires maintainer check"
    } else {
        "in scope"
    }
}

struct ForwardScope<'a> {
    config: &'a Config,
    packages: HashSet<&'a str>,
    exclusions: HashSet<&'a str>,
    explicit: BTreeSet<&'a str>,
    by_repository: BTreeSet<&'a str>,
}

#[derive(Default, PartialEq)]
struct Candidates<'a> {
    shared: bool,
    names: BTreeSet<&'a str>,
}

impl<'a> ForwardScope<'a> {
    fn new(config: &'a Config, other: &'a Config) -> Self {
        let packages: HashSet<_> = config.packages.iter().map(String::as_str).collect();
        let exclusions: HashSet<_> = config.exclusions.iter().map(String::as_str).collect();
        // Alias candidates are bare package names: a spaced
        // bug-component exclusion in the other scope names no
        // OBS package alias.
        let allowed = |name: &&str| valid_bare_package_name(name) && !exclusions.contains(*name);
        let explicit: BTreeSet<_> = packages.iter().copied().filter(allowed).collect();
        // A repository can admit an alias mentioned only in the other scope's exclusions.
        let mut by_repository = explicit.clone();
        by_repository.extend(other.exclusions.iter().map(String::as_str).filter(allowed));
        Self {
            config,
            packages,
            exclusions,
            explicit,
            by_repository,
        }
    }

    // One edit leaves all but the changed selector common to both scopes.
    fn split_shared(&mut self, other: &mut Self) -> BTreeSet<&'a str> {
        let shared: BTreeSet<_> = self
            .explicit
            .intersection(&other.explicit)
            .copied()
            .collect();
        for scope in [self, other] {
            scope.explicit.retain(|name| !shared.contains(name));
            scope.by_repository.retain(|name| !shared.contains(name));
        }
        shared
    }

    fn candidates<'b>(
        &'b self,
        target: &str,
        destinations: impl Iterator<Item = &'b str>,
        shared: &BTreeSet<&str>,
    ) -> (Candidates<'b>, bool, bool) {
        let source = crate::ident::last_segment_package(target);
        if source.is_empty() || self.exclusions.contains(source) {
            return (Candidates::default(), false, false);
        }
        let repository = self.packages.is_empty() || self.packages.contains(target);
        let mut names = if repository {
            self.by_repository.clone()
        } else {
            self.explicit.clone()
        };
        let mut in_scope = false;
        for name in destinations {
            if valid_bare_package_name(name)
                && !self.exclusions.contains(name)
                && (repository || self.packages.contains(name))
            {
                if !shared.contains(name) {
                    names.insert(name);
                }
                in_scope = true;
            }
        }
        (
            Candidates {
                shared: !shared.is_empty(),
                names,
            },
            in_scope,
            repository,
        )
    }
}

/// An impacted entry whose status is outside the entry
/// vocabulary: the cause a scope refusal names, so the
/// operator can find and fix the store entry instead of
/// guessing at a bare unavailable.
struct UnknownEntryStatus {
    package: String,
    instance: String,
    status: String,
}

// Pair each public row with the private work identity it confirms.
// `Err` when an impacted entry carries a status outside the
// entry vocabulary: the preview fails closed instead of
// dropping the row (and its identity) from the confirmation.
fn impact(
    queue: &Queue,
    old_scope: &ForwardScope,
    new_scope: &ForwardScope,
    shared: &BTreeSet<&str>,
) -> Result<Impact, UnknownEntryStatus> {
    let (before, after) = (old_scope.config, new_scope.config);
    let reviews = crate::queue::ReviewIndex::prepare(queue);
    // Entry scopes prepared once: eligibility asks per entry.
    let before_scope = crate::queue::PreparedEntryScope::new(before).with_queue(queue);
    let after_scope = crate::queue::PreparedEntryScope::new(after).with_queue(queue);
    let mut entries = Vec::new();
    for entry in queue.entries() {
        if entry.status == "done" && entry.pending_filing.is_none() {
            continue;
        }
        let (old, new) = if let crate::queue::EntryScope::Repository(target, record) =
            queue.entry_scope_indexed(entry, Some(&reviews))
            && record.backend == "obs"
        {
            // Preview the selector delta without treating the devel basename as a binding.
            let [old, new] = [old_scope, new_scope].map(|scope| {
                let (names, _, repository) = scope.candidates(target, std::iter::empty(), shared);
                let status = if repository
                    && scope.config.packages.is_empty()
                    && !scope.config.watch_all_packages
                {
                    "requires maintainer and OBS checks"
                } else if repository || names.shared || !names.names.is_empty() {
                    "requires OBS mapping check"
                } else {
                    "out of scope"
                };
                (status, names, repository)
            });
            if old == new {
                continue;
            }
            (old.0, new.0)
        } else {
            let old = eligibility(queue, before, &before_scope, entry);
            let new = eligibility(queue, after, &after_scope, entry);
            if old == new {
                continue;
            }
            (old, new)
        };
        let filing = entry.pending_filing.as_ref().map(|f| {
            json!([
                f.tree,
                f.kind,
                f.source_project,
                f.source_packages,
                f.target_project,
                f.target_releaseproject,
                f.gitea_owner,
                f.gitea_repo,
                f.gitea_head,
                f.gitea_base
            ])
        });
        let claim = entry.lock.as_ref().map(|lock| {
            let run = entry
                .events
                .iter()
                .rev()
                .find(|event| event.event == "claimed" && event.agent == lock.locked_by)
                .and_then(|event| event.next.as_deref());
            (&lock.locked_by, &lock.locked_at, run)
        });
        let status = entry
            .status
            .parse::<ScopeEntryStatusDto>()
            .map_err(|unknown| UnknownEntryStatus {
                package: entry.package.clone(),
                instance: entry.instance.clone(),
                status: unknown.got,
            })?;
        entries.push((
            ScopeImpactRowDto::Entry(ScopeEntryImpactRowDto {
                package: entry.package.clone(),
                instance: entry.instance.clone(),
                status,
                pending_filing: entry.pending_filing.is_some(),
                before: old.to_string(),
                after: new.to_string(),
            }),
            json!([
                entry.factory_version,
                entry.upstream_version,
                entry.target,
                entry.kind,
                entry.source,
                entry.fix_work_origin,
                entry.created_at,
                entry.testing,
                entry.testing_graduated,
                entry.graduation_decision,
                entry.handoff_decision,
                entry.ocr_waiver_decision,
                entry.spawn_record.as_ref().map(|spawn| &spawn.run_id),
                claim,
                filing,
                entry.status,
                entry.attempts,
                entry.sr_id,
                entry.filed_at,
                entry.action_intent,
                entry.escalation_reason,
                entry.handoff.as_ref().map(|h| &h.fingerprint),
                entry.handoff.as_ref().map(|h| &h.decision_revision),
                entry.cancellation.as_ref().map(|c| {
                    json!([
                        c.run_id,
                        c.generation,
                        c.phase,
                        c.requested_at,
                        c.updated_at
                    ])
                }),
            ]),
        ));
    }
    let mut forward_targets = HashSet::new();
    let mut shared_instances = HashSet::new();
    let mut unrestricted_before = HashSet::new();
    let mut unrestricted_after = HashSet::new();
    let forwards = queue.reviews().iter().filter_map(|record| {
        let (project, package) = crate::submitter::forward_source_any_status(record)?;
        let target = format!("{project}/{package}");
        let verdict = record.forward_factory_package.as_deref();
        let testing = record.testing_factory_package.as_deref();
        let destinations = [verdict, testing];
        let last = match (verdict, testing) {
            (Some(a), Some(b)) if a != b => None,
            _ => verdict.or(testing),
        };
        let [old, new] = [old_scope, new_scope].map(|scope| {
            let config = scope.config;
            let (candidates, in_scope, repository) = scope.candidates(
                &target,
                destinations
                    .into_iter()
                    .flatten()
                    .chain((verdict.is_none() && testing.is_none()).then_some(package)),
                shared,
            );
            // Repository matches admit unlisted aliases, subject to later maintainer checks.
            let status = if repository && config.packages.is_empty() && !config.watch_all_packages {
                "requires maintainer and OBS checks"
            } else if in_scope {
                "requires OBS mapping check"
            } else if repository || candidates.shared || !candidates.names.is_empty() {
                "requires renamed package check"
            } else {
                "out of scope"
            };
            (
                status,
                candidates,
                repository,
                repository.then(|| mode(config)),
            )
        });
        (old != new).then(|| {
            // The filing alias is resolved at runtime; its entries can be unlabeled.
            for instance in [record.instance.as_str(), ""] {
                if old.2 {
                    unrestricted_before.insert(instance);
                }
                if new.2 {
                    unrestricted_after.insert(instance);
                }
                if old.1.shared || new.1.shared {
                    shared_instances.insert(instance);
                }
                for name in old
                    .1
                    .names
                    .union(&new.1.names)
                    .copied()
                    .chain(destinations.into_iter().flatten())
                    .chain(record.forward_package())
                {
                    forward_targets.insert((instance, name));
                }
            }
            let known = destinations.into_iter().flatten().any(|name| {
                if shared.contains(name) {
                    old.1.shared != new.1.shared
                } else {
                    old.1.names.contains(name) != new.1.names.contains(name)
                }
            });
            let row = ScopeImpactRowDto::Forward(ScopeForwardImpactRowDto {
                package: package.to_string(),
                instance: record.instance.clone(),
                status: FactoryForwardStatusDto,
                before: old.0.to_string(),
                after: new.0.to_string(),
                last_destination: last.map(str::to_string),
                impact_kind: if known {
                    ScopeImpactKindDto::Known
                } else {
                    ScopeImpactKindDto::Potential
                },
                verdict_destination: verdict.map(str::to_string),
                testing_destination: testing.map(str::to_string),
                before_mode: mode(before).to_string(),
                after_mode: mode(after).to_string(),
                before_unrestricted: old.2,
                after_unrestricted: new.2,
                before_shared: old.1.shared,
                after_shared: new.1.shared,
                before_candidates: old.1.names.iter().map(|name| name.to_string()).collect(),
                after_candidates: new.1.names.iter().map(|name| name.to_string()).collect(),
            });
            let identity = json!([
                record.instance_url,
                record.reference,
                record.binding,
                record.head,
                record
                    .lock
                    .as_ref()
                    .map(|lock| (&lock.locked_by, &lock.locked_at)),
                record.forward_fingerprint(),
                record.testing_held,
                record.testing_hold_refused,
                record.testing_mapping_hold,
                record.testing_review_decision,
                record.testing_refusals_by_destination,
                record.testing_review_approved(),
                record.testing_review_declined(),
                record.status,
                record.verdict,
                record.verdict_role,
                record.action,
                record.tier,
                record.cooldown_until,
                record.submitter_retry_after,
                record.human_decision,
                record.escalation_revision,
                record.self_filed,
                record.hotfix,
                record.attempts
            ]);
            (row, identity)
        })
    });
    // Acting scopes prepared once: eligibility asks per record.
    let before_action =
        crate::review_queue::PreparedReviewActionScope::new(before, queue.entries());
    let after_action = crate::review_queue::PreparedReviewActionScope::new(after, queue.entries());
    let reviews = queue.reviews().iter().filter_map(|record| {
        // Own-change forwards surface above; contributor records
        // surface here when acting eligibility changes.
        if crate::submitter::forward_source_any_status(record).is_some() {
            return None;
        }
        // The judged targets derive once: both eligibility
        // sides and the row label read the same parse. A
        // present but unreadable snapshot judges out of
        // scope on both sides, so it shows no change.
        let judged = crate::review_queue::record_judged_targets(record);
        let old = before_action.in_scope_judged(record, judged.as_ref());
        let new = after_action.in_scope_judged(record, judged.as_ref());
        if old == new {
            return None;
        }
        let (targets, _) = judged?;
        // The row names the first judged target's package,
        // from the one derivation the acting scope judges:
        // per-action snapshot targets, else the binding or
        // snapshot target, else the reference or retained
        // ingest target. A bare tracker target (the Jira
        // project key, the Redmine project name) has no
        // last segment, so the target itself names the row;
        // a record naming no target at all (the broad
        // opt-in toggling an unbound repository record)
        // names its reference instead of an empty package.
        let target = targets.first().map(String::as_str).unwrap_or_default();
        let package = crate::ident::last_segment_package(target);
        let package = if !package.is_empty() {
            package
        } else if !target.is_empty() && !target.contains('/') {
            target
        } else {
            record.reference.as_str()
        };
        let row = ScopeImpactRowDto::Review(ScopeReviewImpactRowDto {
            package: package.to_string(),
            instance: record.instance.clone(),
            status: ReviewRecordStatusDto,
            before: if old { "in scope" } else { "out of scope" }.to_string(),
            after: if new { "in scope" } else { "out of scope" }.to_string(),
        });
        let identity = json!([
            record.instance_url,
            record.reference,
            record.binding,
            record.ingest_target,
            record.head,
            record.status,
            record.verdict,
            record.verdict_role,
            record.action,
            record.tier,
            record.cooldown_until,
            record.attempts,
            record.escalation_revision,
            record
                .lock
                .as_ref()
                .map(|lock| (&lock.locked_by, &lock.locked_at)),
            // The judged targets themselves: a snapshot
            // retargeted to another project naming the same
            // package stales the confirmation even when the
            // row label and eligibility stand.
            targets,
        ]);
        Some((row, identity))
    });
    let (rows, identities) = entries.into_iter().chain(forwards).chain(reviews).unzip();
    // Unknown aliases can inherit graduation. Hash each destination once across all forwards.
    let mut graduations = Sha256::new();
    for entry in queue.entries() {
        let instance = entry.instance.as_str();
        let name = entry.package.as_str();
        if forward_targets.contains(&(instance, name))
            || (shared_instances.contains(instance) && shared.contains(name))
            || (unrestricted_before.contains(instance) && !old_scope.exclusions.contains(name))
            || (unrestricted_after.contains(instance) && !new_scope.exclusions.contains(name))
        {
            graduations.update(
                serde_json::to_vec(&(
                    instance,
                    name,
                    entry.testing_graduated,
                    &entry.graduation_decision,
                ))
                .expect("graduation identity"),
            );
        }
    }
    Ok((rows, identities, graduations.finalize().into()))
}

fn stale() -> Response {
    conflict("Config or queue changed. Reload and preview again.")
}

fn conflict(message: &str) -> Response {
    Response {
        status: 409,
        reason: "Conflict",
        content_type: "application/json",
        body: Response::json_error_body(message),
        allow: None,
    }
}

fn unavailable() -> Response {
    Response::service_unavailable(
        true,
        "Check config validity, writer lock and write permissions, then reload.",
    )
}

/// A store-controlled value named in a refusal: sanitized
/// for the log and bounded, so a crafted entry cannot forge
/// a log line or flood the response through its package,
/// instance, or status.
fn bounded_for_refusal(value: &str) -> String {
    sanitize_for_log(value).chars().take(128).collect()
}

/// The refusal for an impacted entry with an unknown status:
/// names the entry and the status (sanitized, in the log and
/// the response alike) instead of the bare unavailable.
fn unknown_status_refusal(unknown: UnknownEntryStatus) -> Response {
    let message = format!(
        "Scope change refused: entry {} ({}) has unknown status `{}`; fix the queue store entry status, then reload.",
        bounded_for_refusal(&unknown.package),
        bounded_for_refusal(&unknown.instance),
        bounded_for_refusal(&unknown.status),
    );
    audit_detail(message.clone());
    Response::service_unavailable(true, &message)
}

/// The configured config for the disk queue's notifier and
/// trust, like every other handler passes. The authoritative
/// config read still happens under the guards in `change`;
/// this read only wires the disk fork, and an unreadable
/// config answers unavailable there either way — until then
/// the fork fails closed with notify human, never a
/// defaulted agent notifier.
fn configured_config(path: &Path) -> Config {
    read(path)
        .ok()
        .and_then(|text| load_config_text(&text).ok())
        .unwrap_or_else(|| {
            let mut config = Config::default();
            config.trust.notify = crate::config::TrustMode::Human;
            config
        })
}

fn read(path: &Path) -> Result<String, Response> {
    crate::config::read_editable_config(path).map_err(|_| unavailable())
}

fn change(
    request: &HttpRequest,
    path: &Path,
    queue: &Mutex<Queue>,
    queue_path: &str,
    published: &ArcSwap<PublishedState>,
    replaced: &mut bool,
) -> Result<Response, Response> {
    let applying = request.path == "/api/scope/apply";
    // Serde derives accept positional arrays for structs; the
    // wire shape is an object, nested proposal included.
    let object_shaped = request.body.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{')
        && (!applying
            || serde_json::from_slice::<Value>(&request.body)
                .ok()
                .is_some_and(|body| {
                    body.get("proposal")
                        .is_some_and(|proposal| proposal.is_object())
                }));
    if !object_shaped {
        return Err(Response::bad_request(true));
    }
    let (proposal, confirmation) = if applying {
        let body: ScopeApplyRequest =
            parse_mutation_body(&request.body).ok_or_else(|| Response::bad_request(true))?;
        (
            body.proposal,
            Some((body.confirmation, body.confirm_expansion)),
        )
    } else {
        (
            parse_mutation_body::<ScopePreviewRequest>(&request.body)
                .ok_or_else(|| Response::bad_request(true))?,
            None,
        )
    };
    let ScopePreviewRequest { revision, edit } = proposal;
    // Queue saves take the mutex before the writer guard. Keep
    // both through rename when the live queue is free; during a
    // cycle the merged view comes from the coordinated disk
    // queue instead of refusing for the cycle's whole length.
    // The config replacement still holds the writer guards
    // through the rename, and the running cycle finishes on
    // the config it started with: the new scope applies from
    // the next cycle.
    // The disk fork follows the daemon store's namespace
    // (the published snapshot names it): the impact preview
    // reads the same fork the daemon writes, while the config
    // replacement itself stays an explicit live edit.
    let daemon_dry = DryRun::new(
        published
            .load()
            .snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.shadow),
    );
    let queue = operator_queue(queue, queue_path, &configured_config(path), &daemon_dry)?;
    let _queue_guard = applying
        .then(|| crate::atomic::guard_lock(Path::new(queue.path())))
        .transpose()
        .map_err(|_| unavailable())?;
    let _config_guard = applying
        .then(|| crate::atomic::guard_lock(path))
        .transpose()
        .map_err(|_| unavailable())?;
    let text = read(path)?;
    if fingerprint(text.as_bytes()) != revision {
        return Err(stale());
    }
    let before = load_config_text(&text).map_err(|_| unavailable())?;
    let (updated, after, expands) =
        edited(&text, &before, &edit).ok_or_else(|| Response::bad_request(true))?;
    let disk = crate::queue::StatusQueue::open(queue.path()).map_err(|_| unavailable())?;
    let mut old = ForwardScope::new(&before, &after);
    let mut new = ForwardScope::new(&after, &before);
    let shared = old.split_shared(&mut new);
    let persisted = impact(&disk, &old, &new, &shared).map_err(unknown_status_refusal)?;
    // During a cycle the disk queue predates the daemon's
    // in-memory work: seed the merged view from the published
    // snapshot so the confirmation binds the impact on entries
    // and records the cycle created or moved, not only the rows
    // already on disk.
    let snapshot = published.load().snapshot.clone();
    let merged = match (&snapshot, queue.is_live()) {
        (Some(snapshot), false) => queue
            .merged_scope_view_from_snapshot(&snapshot.entries, &snapshot.reviews, &disk)
            .map_err(|_| unavailable())?,
        _ => queue.merged_scope_view(&disk).map_err(|_| unavailable())?,
    };
    let (rows, identities, graduations) =
        impact(&merged, &old, &new, &shared).map_err(unknown_status_refusal)?;
    let mut preview = ScopePreviewDto {
        before: view(
            &before,
            &text,
            published
                .load()
                .coverage
                .as_ref()
                .and_then(|coverage| coverage.scope_packages),
        ),
        // The edited scope resolves on the next sweep: unknown
        // until then, never the previous scope size.
        after: view(&after, &updated, None),
        edit,
        expands,
        impact: rows,
        shared_candidates: shared.iter().map(|name| name.to_string()).collect(),
        confirmation: None,
    };
    let id = confirmation_id(&preview, identities, graduations, persisted);
    if let Some((provided, confirmed)) = confirmation {
        if provided != id || (expands && !confirmed) {
            return Err(stale());
        }
        replace_config(path, &text, &updated).map_err(|e| {
            if e.kind() == std::io::ErrorKind::InvalidData {
                stale()
            } else {
                unavailable()
            }
        })?;
        // A failed readback cannot undo the rename. Audit
        // only the final verified outcome: replacement and
        // successful verification are distinct entries, and
        // a failed verification never leaves a success line.
        *replaced = true;
        let detail = format!(
            "scope {} -> {:?}: {}",
            revision,
            preview.after.revision,
            serde_json::to_string(&preview.edit).expect("scope edit serializes")
        );
        #[cfg(test)]
        let read = tests::READBACK.take().unwrap_or(read);
        let stored = match read(path) {
            Ok(stored) => stored,
            Err(_) => {
                crate::api::audit_detail(format!(
                    "{detail} replaced but not verified (readback failed)"
                ));
                return Err(Response::service_unavailable(
                    true,
                    "The config file was replaced, but the current scope could not be verified.",
                ));
            }
        };
        if stored != updated || load_config_text(&stored).ok().as_ref() != Some(&after) {
            crate::api::audit_detail(format!(
                "{detail} replaced but not verified (contents changed before verification)"
            ));
            return Err(conflict(
                "The config file was replaced, but its contents changed before verification.",
            ));
        }
        crate::api::audit_detail(format!("{detail} replaced and verified"));
        Ok(Response::json(&preview.after))
    } else {
        preview.confirmation = Some(id);
        Ok(Response::json(&preview))
    }
}

pub(super) fn handles(path: &str) -> bool {
    crate::api::SCOPE_ROUTES.contains(&path)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle(
    request: &HttpRequest,
    path: &str,
    queue: &Mutex<Queue>,
    queue_path: &str,
    published: &ArcSwap<PublishedState>,
    remote: Option<SocketAddr>,
    replaced: &mut bool,
    scope_protocol: bool,
    mutation_token: Option<&str>,
) -> Response {
    let response = handle_inner(
        request,
        path,
        queue,
        queue_path,
        published,
        remote,
        replaced,
        scope_protocol,
        mutation_token,
    );
    // One combined audit entry per scope POST: peer and
    // final status, carrying any deferred detail (the
    // verified/unverified replacement, an unknown-status
    // refusal, a queue-lock refusal). Reads keep the
    // connection layer's refusal-only line.
    if request.method == "POST" && crate::api::audit_request_armed() {
        crate::api::audit_log_outcome(
            format!(
                "freshcrab-api: {} from {}: {}",
                sanitize_for_log(&request.path),
                remote.map_or_else(|| "unknown".to_string(), |addr| addr.to_string()),
                response.status
            ),
            response.status,
        );
    }
    response
}

#[allow(clippy::too_many_arguments)]
fn handle_inner(
    request: &HttpRequest,
    path: &str,
    queue: &Mutex<Queue>,
    queue_path: &str,
    published: &ArcSwap<PublishedState>,
    remote: Option<SocketAddr>,
    replaced: &mut bool,
    scope_protocol: bool,
    mutation_token: Option<&str>,
) -> Response {
    let path = Path::new(path);
    // Scope is loopback-only: a loopback peer with no
    // credential, or the UI attesting its validated loopback
    // caller with the server-side token plus the protocol
    // header. Topology and credential refusals outrank the
    // protocol-header advice, which cannot fix either.
    if let Some(refusal) = loopback_only_attestation_refusal(
        crate::api::attested_peer(request, remote),
        request.authorization.as_deref(),
        mutation_token,
        scope_protocol,
        SCOPE_PROTOCOL_MESSAGE,
        if request.path == "/api/scope" {
            request.method == "GET"
        } else {
            request.method == "POST"
        },
    ) {
        return refusal;
    }
    if request.path == "/api/scope" {
        if request.method != "GET" {
            return Response::method_not_allowed(true);
        }
        if has_duplicate_query_keys(&request.query) {
            return Response::bad_request(true);
        }
        return match read(path) {
            Ok(text) => match load_config_text(&text) {
                Ok(config) => Response::json(&view(
                    &config,
                    &text,
                    published
                        .load()
                        .coverage
                        .as_ref()
                        .and_then(|coverage| coverage.scope_packages),
                )),
                Err(_) => unavailable(),
            },
            Err(error) => error,
        };
    }
    if request.method != "POST" {
        return Response::method_not_allowed_post(true);
    }
    // Method advice first, protocol second (the worker-
    // control order): a legacy UI proxy forwards JSON from
    // a loopback peer but cannot send the protocol header,
    // so name the upgrade, not the topology rule already
    // satisfied — but only once the method is right.
    if !scope_protocol {
        return Response::forbidden_message(true, SCOPE_PROTOCOL_MESSAGE);
    }
    if !is_json_content_type(request.content_type.as_deref()) {
        Response::unsupported_media_type(true)
    } else {
        change(request, path, queue, queue_path, published, replaced).unwrap_or_else(|error| error)
    }
}

#[cfg(test)]
mod tests;
