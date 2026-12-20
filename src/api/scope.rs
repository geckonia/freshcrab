use super::*;
use crate::config::{load_config_text, replace_config, strip_comment};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Edit {
    AddPackage(String),
    RemovePackage(String),
    AddExclusion(String),
    RemoveExclusion(String),
    WatchAllPackages(bool),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proposal {
    revision: String,
    edit: Edit,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Apply {
    proposal: Proposal,
    confirmation: String,
    confirm_expansion: bool,
}

fn fingerprint(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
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

fn override_reasons(rule: &crate::config::PackageOverride) -> Value {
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
    }
    json!({"package":rule.package, "reasons":reasons})
}

fn view(config: &Config, text: &str) -> Value {
    json!({
        "revision": fingerprint(text.as_bytes()), "mode": mode(config),
        "packages": config.packages, "exclusions": config.exclusions,
        "watch_all_packages": config.watch_all_packages,
        "override_reasons": config.package_overrides.iter().map(override_reasons).collect::<Vec<_>>(),
    })
}

// Edit only the selected block, retaining comments even on a removed row.
// Compare the entire validated result with the intended change before writing.
fn edited(text: &str, before: &Config, edit: &Edit) -> Option<(String, Config, bool)> {
    let mut expected = before.clone();
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let key = match edit {
        Edit::AddPackage(_) | Edit::RemovePackage(_) => "packages",
        Edit::AddExclusion(_) | Edit::RemoveExclusion(_) => "exclusions",
        Edit::WatchAllPackages(_) => "watch_all_packages",
    };
    let header = lines.iter().position(|line| {
        strip_comment(line)
            .split_once(':')
            .is_some_and(|(k, _)| k.trim_end() == key)
    });
    let expands = match edit {
        Edit::WatchAllPackages(enable) => {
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
        Edit::AddPackage(name)
        | Edit::RemovePackage(name)
        | Edit::AddExclusion(name)
        | Edit::RemoveExclusion(name) => {
            if !geectl::obs_name::valid_obs_name(name) {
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
            if matches!(edit, Edit::AddPackage(_) | Edit::AddExclusion(_)) {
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

fn eligibility(queue: &Queue, config: &Config, entry: &QueueEntry) -> &'static str {
    if !queue.watches_entry(config, entry, None) {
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
        let allowed =
            |name: &&str| !name.is_empty() && !name.contains('/') && !exclusions.contains(*name);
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
            if !name.is_empty()
                && !name.contains('/')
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

// Pair each public row with the private work identity it confirms.
fn impact(
    queue: &Queue,
    old_scope: &ForwardScope,
    new_scope: &ForwardScope,
    shared: &BTreeSet<&str>,
) -> (Vec<Value>, Vec<Value>, [u8; 32]) {
    let (before, after) = (old_scope.config, new_scope.config);
    let entries = queue.entries().iter().filter_map(|entry| {
        if entry.status == "done" && entry.pending_filing.is_none() {
            return None;
        }
        let (old, new) = if let crate::queue::EntryScope::Repository(target, record) =
            queue.entry_scope(entry)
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
                return None;
            }
            (old.0, new.0)
        } else {
            let old = eligibility(queue, before, entry);
            let new = eligibility(queue, after, entry);
            if old == new {
                return None;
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
        Some((
            json!({"package":entry.package, "instance":entry.instance, "status":entry.status,
                "pending_filing":entry.pending_filing.is_some(), "before":old, "after":new}),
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
        ))
    });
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
            let row = json!({"package":package, "instance":record.instance,
            "status":"Factory forward", "before":old.0, "after":new.0,
            "last_destination":last, "impact_kind":if known {"known"} else {"potential"},
            "verdict_destination":verdict, "testing_destination":testing,
            "before_mode":mode(before), "after_mode":mode(after),
            "before_unrestricted":old.2, "after_unrestricted":new.2,
                "before_shared":old.1.shared, "after_shared":new.1.shared,
                "before_candidates":old.1.names, "after_candidates":new.1.names});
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
                record.self_filed,
                record.hotfix,
                record.attempts
            ]);
            (row, identity)
        })
    });
    let reviews = queue.reviews().iter().filter_map(|record| {
        // Own-change forwards surface above; contributor records
        // surface here when acting eligibility changes.
        if crate::submitter::forward_source_any_status(record).is_some() {
            return None;
        }
        let old = crate::review_queue::review_action_in_scope(before, queue.entries(), record);
        let new = crate::review_queue::review_action_in_scope(after, queue.entries(), record);
        if old == new {
            return None;
        }
        let target = record
            .binding
            .as_ref()
            .map(|binding| binding.target_repository.as_str())
            .unwrap_or_default();
        let package = crate::ident::last_segment_package(target);
        let row = json!({"package":package, "instance":record.instance,
            "status":"Review record",
            "before":if old {"in scope"} else {"out of scope"},
            "after":if new {"in scope"} else {"out of scope"}});
        let identity = json!([
            record.instance_url,
            record.reference,
            record.binding,
            record.head,
            record.status,
            record.verdict,
            record.verdict_role,
            record.action,
            record.tier,
            record.cooldown_until,
            record.attempts,
            record
                .lock
                .as_ref()
                .map(|lock| (&lock.locked_by, &lock.locked_at)),
        ]);
        Some((row, identity))
    });
    let (rows, identities) = entries.chain(forwards).chain(reviews).unzip();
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
    (rows, identities, graduations.finalize().into())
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
    }
}

fn unavailable() -> Response {
    Response::service_unavailable(
        true,
        "Check config validity, writer lock and write permissions, then reload.",
    )
}

fn read(path: &Path) -> Result<String, Response> {
    crate::config::read_editable_config(path).map_err(|_| unavailable())
}

fn change(
    request: &HttpRequest,
    path: &Path,
    queue: &Mutex<Queue>,
    replaced: &mut bool,
) -> Result<Response, Response> {
    let applying = request.path == "/api/scope/apply";
    // Serde derives accept positional arrays for structs; the
    // wire shape is an object, nested proposal included.
    let object_shaped = request.body.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{')
        && (!applying
            || serde_json::from_slice::<Value>(&request.body)
                .ok()
                .and_then(|body| body.get("proposal").cloned())
                .is_some_and(|proposal| proposal.is_object()));
    if !object_shaped {
        return Err(Response::bad_request(true));
    }
    let (proposal, confirmation) = if applying {
        let body: Apply =
            parse_mutation_body(&request.body).ok_or_else(|| Response::bad_request(true))?;
        (
            body.proposal,
            Some((body.confirmation, body.confirm_expansion)),
        )
    } else {
        (
            parse_mutation_body(&request.body).ok_or_else(|| Response::bad_request(true))?,
            None,
        )
    };
    // Queue saves take the mutex before the writer guard. Keep both through rename.
    let queue = lock_queue_or_503(queue, "scope")?;
    let _queue_guard = applying
        .then(|| crate::atomic::guard_lock(Path::new(queue.path())))
        .transpose()
        .map_err(|_| unavailable())?;
    let _config_guard = applying
        .then(|| crate::atomic::guard_lock(path))
        .transpose()
        .map_err(|_| unavailable())?;
    let text = read(path)?;
    if fingerprint(text.as_bytes()) != proposal.revision {
        return Err(stale());
    }
    let before = load_config_text(&text).map_err(|_| unavailable())?;
    let (updated, after, expands) =
        edited(&text, &before, &proposal.edit).ok_or_else(|| Response::bad_request(true))?;
    let disk = crate::queue::StatusQueue::open(queue.path()).map_err(|_| unavailable())?;
    let mut old = ForwardScope::new(&before, &after);
    let mut new = ForwardScope::new(&after, &before);
    let shared = old.split_shared(&mut new);
    let persisted = impact(&disk, &old, &new, &shared);
    let merged = queue.merged_scope_view(&disk).map_err(|_| unavailable())?;
    let (rows, identities, graduations) = impact(&merged, &old, &new, &shared);
    let mut preview = json!({
        "before":view(&before,&text), "after":view(&after,&updated), "edit":proposal.edit,
        "expands":expands, "impact":rows, "shared_candidates":shared
    });
    let id = fingerprint(
        &serde_json::to_vec(&(&preview, identities, graduations, persisted)).expect("JSON values"),
    );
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
        // A failed readback cannot undo the rename.
        *replaced = true;
        eprintln!(
            "freshcrab-api: scope {} -> {}: {}",
            proposal.revision, preview["after"]["revision"], preview["edit"]
        );
        #[cfg(test)]
        let read = tests::READBACK.take().unwrap_or(read);
        let stored = read(path).map_err(|_| {
            Response::service_unavailable(
                true,
                "The config file was replaced, but the current scope could not be verified.",
            )
        })?;
        if stored != updated || load_config_text(&stored).ok().as_ref() != Some(&after) {
            return Err(conflict(
                "The config file was replaced, but its contents changed before verification.",
            ));
        }
        Ok(Response::json(&preview["after"]))
    } else {
        preview["confirmation"] = json!(id);
        Ok(Response::json(&preview))
    }
}

pub(super) fn handles(path: &str) -> bool {
    matches!(
        path,
        "/api/scope" | "/api/scope/preview" | "/api/scope/apply"
    )
}

pub(super) fn handle(
    request: &HttpRequest,
    path: &str,
    queue: &Mutex<Queue>,
    remote: Option<SocketAddr>,
    replaced: &mut bool,
    scope_protocol: bool,
) -> Response {
    let path = Path::new(path);
    // Scope is loopback-only: no bearer token opens it, and a
    // presented header fails closed rather than being
    // laundered by a loopback proxy hop. Topology and
    // credential refusals outrank the protocol-header
    // advice, which cannot fix either.
    if let Some(refusal) = Response::loopback_only_refusal(remote, request.authorization.as_deref())
    {
        return refusal;
    }
    // A legacy UI proxy forwards JSON from a loopback peer
    // but cannot send the protocol header: name the
    // upgrade, not the topology rule already satisfied.
    if request.method == "POST" && !scope_protocol {
        return Response::forbidden_message(true, SCOPE_PROTOCOL_MESSAGE);
    }
    if request.path == "/api/scope" {
        if request.method != "GET" {
            return Response::method_not_allowed(true);
        }
        return match read(path) {
            Ok(text) => match load_config_text(&text) {
                Ok(config) => Response::json(&view(&config, &text)),
                Err(_) => unavailable(),
            },
            Err(error) => error,
        };
    }
    if request.method != "POST" {
        return Response::method_not_allowed_post(true);
    }
    if !is_json_content_type(request.content_type.as_deref()) {
        Response::unsupported_media_type(true)
    } else {
        change(request, path, queue, replaced).unwrap_or_else(|error| error)
    }
}

#[cfg(test)]
mod tests;
