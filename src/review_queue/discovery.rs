use super::*;

/// Map a geectl search answer to its summaries, failing closed on
/// a skipped read-back: the global Gitea search reports an item
/// whose detail read failed as not-found in `skipped_items` instead
/// of failing the search, and a failed read-back does not prove the
/// item closed — a listed unknown whose read-back 404s would
/// otherwise retire as closed on a poll that never observed it (the
/// leg reports Known on the empty summaries and the merge retires
/// every stored record the poll did not see). A skipped item errors
/// the search, so the leg reads UNKNOWN and the poll retires
/// nothing; the next complete empty search retires it. A genuinely
/// deleted pull request is terminalized by the pipeline's record
/// re-check, never by this search's absence.
pub(crate) fn search_summaries(
    result: PullRequestSearchResult,
) -> Result<Vec<PullRequestSummary>, GeectlError> {
    if result.skipped_items.is_empty() {
        return Ok(result.summaries);
    }
    let shown: Vec<String> = result
        .skipped_items
        .iter()
        .take(3)
        .map(|item| format!("{}: {}", item.reference, item.error))
        .collect();
    let mut detail = shown.join(", ");
    if result.skipped_items.len() > 3 {
        detail.push_str(&format!(" (and {} more)", result.skipped_items.len() - 3));
    }
    // A read-back skipped on a refusal keeps its refusal kind
    // (the one classification, `crate::error::geectl_refusal`):
    // classification never depends on the error text carrying a
    // marker phrase, an auth rejection is noted for the breaker
    // at the site, and a rate limit stops the caller's sequence
    // instead of reading as a generic server error it polls
    // past.
    let refusal_kind = result
        .skipped_items
        .iter()
        .filter(|item| {
            crate::error::geectl_refusal(&GeectlError::new(item.kind, item.error.clone())).is_some()
        })
        .map(|item| item.kind)
        .min_by_key(|kind| match kind {
            ErrorKind::AuthFailed => 0,
            ErrorKind::RateLimited => 1,
            _ => 2,
        });
    if let Some(kind) = refusal_kind {
        let error = GeectlError::new(
            kind,
            format!(
                "pull-request search skipped {} item(s) on a failed read-back ({detail})",
                result.skipped_items.len()
            ),
        );
        crate::error::note_geectl_auth_rejection(&error);
        return Err(error);
    }
    Err(GeectlError::new(
        ErrorKind::ServerError,
        format!(
            "pull-request search skipped {} item(s) on a failed read-back ({detail}): the answer is incomplete, so a poll over it cannot prove an absent item closed",
            result.skipped_items.len()
        ),
    ))
}

impl<'a> PullRequestSource for SshPullRequestClient<'a> {
    fn search(&self, query: &PullRequestSearch) -> Result<Vec<PullRequestSummary>, GeectlError> {
        crate::error::guarded_geectl(|| {
            search_summaries(PullRequestClient::search(self.inner(), query)?)
        })
    }

    fn search_with_reviewer_groups(
        &self,
        query: &PullRequestSearch,
        reviewer_groups: &[String],
    ) -> Result<Vec<PullRequestSummary>, GeectlError> {
        crate::error::guarded_geectl(|| {
            search_summaries(PullRequestClient::search_with_reviewer_groups(
                self.inner(),
                query,
                reviewer_groups,
            )?)
        })
    }

    fn show(&self, reference: &PullRequestRef) -> Result<PullRequest, GeectlError> {
        crate::error::guarded_geectl(|| PullRequestClient::show(self.inner(), reference))
    }

    fn diff(&self, reference: &PullRequestRef) -> Result<String, GeectlError> {
        crate::error::guarded_geectl(|| PullRequestClient::diff(self.inner(), reference, false))
    }

    fn build_results(&self, project: &str, package: &str) -> Result<BuildResults, GeectlError> {
        crate::error::guarded_geectl(|| {
            let obs = self.obs().ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    "build results need the OBS arm: this client has no OBS backend",
                )
            })?;
            obs.results(
                project,
                &ResultsQuery {
                    package: Some(package.to_string()),
                    multibuild: true,
                    ..ResultsQuery::default()
                },
            )
        })
    }

    fn maintainers(&self, project: &str, package: &str) -> Result<Vec<NamedRole>, GeectlError> {
        crate::error::guarded_geectl(|| {
            let obs = self.obs().ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    "maintainers need the OBS arm: this client has no OBS backend",
                )
            })?;
            obs.maintainers(project, package)
        })
    }

    fn project_maintainers(&self, project: &str) -> Result<Vec<NamedRole>, GeectlError> {
        crate::error::guarded_geectl(|| {
            let obs = self.obs().ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    "project maintainers need the OBS arm: this client has no OBS backend",
                )
            })?;
            obs.project_maintainers(project)
        })
    }

    fn maintainership(&self, owner: &str, repo: &str) -> Result<Maintainership, GeectlError> {
        crate::error::guarded_geectl(|| {
            let gitea = self.gitea().ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    "maintainership needs the Gitea arm: this client has no Gitea backend",
                )
            })?;
            gitea.maintainership(owner, repo)
        })
    }

    fn comment(
        &self,
        reference: &PullRequestRef,
        body: &str,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<Option<ReviewComment>, GeectlError> {
        crate::error::guarded_geectl(|| {
            // Plain comment: no parent thread, no diff anchor.
            PullRequestClient::comment(self.inner(), reference, body, None, None, dry_run)
        })
    }

    fn comments(&self, reference: &PullRequestRef) -> Result<Vec<ReviewComment>, GeectlError> {
        crate::error::guarded_geectl(|| PullRequestClient::comments(self.inner(), reference))
    }

    fn request_changes(
        &self,
        reference: &PullRequestRef,
        message: Option<&str>,
        commit: Option<&str>,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<Option<ReviewOpinion>, GeectlError> {
        crate::error::guarded_geectl(|| {
            PullRequestClient::request_changes(
                self.inner(),
                reference,
                None,
                message,
                commit,
                dry_run,
            )
        })
    }

    fn obs_request(&self, id: u64) -> Result<Request, GeectlError> {
        crate::error::guarded_geectl(|| {
            let obs = self.obs().ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    "the raw OBS request needs the OBS arm: this client has no OBS backend",
                )
            })?;
            obs.show_request(&id.to_string())
        })
    }

    fn action_diffs(
        &self,
        reference: &PullRequestRef,
    ) -> Result<Vec<PullRequestActionDiff>, GeectlError> {
        crate::error::guarded_geectl(|| PullRequestClient::action_diffs(self.inner(), reference))
    }

    fn list_files(
        &self,
        project: &str,
        package: &str,
        rev: Option<&str>,
    ) -> Result<DirectoryListing, GeectlError> {
        crate::error::guarded_geectl(|| {
            let obs = self.obs().ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    "list files needs the OBS arm: this client has no OBS backend",
                )
            })?;
            let spec = rev.map(RevisionSpec::parse).transpose()?;
            obs.list_files(project, package, spec.as_ref(), false)
        })
    }

    fn source_file_capped(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<&str>,
        max_bytes: usize,
    ) -> Result<String, GeectlError> {
        crate::error::guarded_geectl(|| {
            let obs = self.obs().ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    "source file needs the OBS arm: this client has no OBS backend",
                )
            })?;
            let spec = rev.map(RevisionSpec::parse).transpose()?;
            obs.cat_capped(project, package, file, spec, max_bytes)
        })
    }

    fn source_file_bytes_capped(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<&str>,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError> {
        crate::error::guarded_geectl(|| {
            let obs = self.obs().ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    "source file bytes needs the OBS arm: this client has no OBS backend",
                )
            })?;
            let spec = rev.map(RevisionSpec::parse).transpose()?;
            obs.cat_bytes_capped(project, package, file, spec, max_bytes)
        })
    }

    fn expand_link(
        &self,
        project: &str,
        package: &str,
        rev: Option<&str>,
    ) -> Result<ExpandedLink, GeectlError> {
        crate::error::guarded_geectl(|| {
            let obs = self.obs().ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    "expand link needs the OBS arm: this client has no OBS backend",
                )
            })?;
            let spec = rev.map(RevisionSpec::parse).transpose()?;
            obs.expand_link(project, package, spec.as_ref())
        })
    }

    fn whoami(&self) -> Result<GiteaUser, GeectlError> {
        crate::error::guarded_geectl(|| {
            let gitea = self.gitea().ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    "the Gitea token owner needs the Gitea arm: this client has no Gitea backend",
                )
            })?;
            gitea.whoami()
        })
    }

    fn is_team_member(&self, team_id: i64, login: &str) -> Result<bool, GeectlError> {
        crate::error::guarded_geectl(|| {
            let gitea = self.gitea().ok_or_else(|| {
                GeectlError::new(
                ErrorKind::InvalidInput,
                "the team membership read needs the Gitea arm: this client has no Gitea backend",
            )
            })?;
            match gitea.team_member_get(team_id, login) {
                Ok(_) => Ok(true),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
                Err(e) => Err(e),
            }
        })
    }

    fn group_members(&self, group: &str) -> Result<Vec<String>, GeectlError> {
        crate::error::guarded_geectl(|| {
            let obs = self.obs().ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    "the group membership read needs the OBS arm: this client has no OBS backend",
                )
            })?;
            obs.group_members(group)
        })
    }

    fn group_list(&self) -> Result<Vec<String>, GeectlError> {
        crate::error::guarded_geectl(|| {
            let obs = self.obs().ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    "the group list read needs the OBS arm: this client has no OBS backend",
                )
            })?;
            obs.group_list()
        })
    }
}

/// The outcome of scanning one instance on one backend.
#[derive(Debug, Default)]
pub struct InstanceReport {
    pub alias: String,
    pub url: String,
    pub backend: String,
    /// Summaries the search returned, or records re-read by id
    /// (the bugwarden re-check arm runs no search).
    pub searched: usize,
    /// Summaries that passed the watch-scope filter.
    pub in_scope: usize,
    pub new_records: usize,
    pub updated_records: usize,
    pub terminal_marked: usize,
    /// Rows and stored records the scan could not resolve:
    /// a target that could not be read (a Gitea `show`
    /// failed, so scope could not be decided), a malformed,
    /// mismatched, or repeated summary, or a stored record
    /// whose re-check failed, mismatched, or could not be
    /// parsed. Skipped or left as is, fail-closed: the arm
    /// never reads as a clean complete scan over them.
    pub unresolved: usize,
    /// The search itself failed: no records from this arm.
    pub error: Option<String>,
    /// The arm was skipped before any search ran (a misconfigured
    /// credential set): the error names the skipped arm, not a
    /// search failure.
    pub skipped: bool,
}

/// The outcome of a discovery run across all instances.
#[derive(Debug, Default)]
pub struct DiscoveryReport {
    pub instances: Vec<InstanceReport>,
    pub unscannable: Vec<(String, String)>,
    pub discovered: usize,
    pub new_records: usize,
    pub updated_records: usize,
    pub terminal_marked: usize,
    pub unresolved: usize,
    /// Queued package names whose devel name could not be resolved
    /// against the filing instance this run: the review queue's
    /// admission set may have omitted their devel repository, so
    /// the caller merges these into the discovery record the gate
    /// reads, failing those packages closed.
    pub unresolved_devel_packages: Vec<String>,
}

/// Warn about an unreadable wait: names the location, the field,
/// and the value, plus the clear-backoff remedy when the wait is
/// addressable by package. With no package the warning names the
/// location and field only: no clear-backoff invocation can address
/// it, and the warning says so instead of promising a remedy that
/// does not exist. The wait still holds (fail-closed); this only
/// surfaces it. Every wait reader warns through here, so the
/// sentence lives in one place.
pub(crate) fn warn_unreadable_wait_for(
    location: &str,
    field: &str,
    value: Option<&str>,
    package: Option<&str>,
) {
    match package {
        Some(package) => eprintln!(
            "warning: {field} unreadable for {location}: {:?}; waiting (fail-closed), clear with freshcrab --live clear-backoff --package {package}",
            value.unwrap_or_default()
        ),
        None => eprintln!(
            "warning: {field} unreadable for {location}: {:?}; waiting (fail-closed); this record names no package, so clear-backoff cannot address it",
            value.unwrap_or_default()
        ),
    }
}

/// Warn about an unreadable wait on a review record: names the
/// record, the field, and the value, plus the clear-backoff remedy
/// when the record is addressable by package (its binding names a
/// target package). A record with no package binding — no binding
/// at all, or a project-only target — names the record and field
/// only: no clear-backoff invocation can address it, and the
/// warning says so instead of promising a remedy that does not
/// exist. The wait still holds (fail-closed); this only surfaces it.
pub(crate) fn warn_unreadable_wait(record: &ReviewRecord, field: &str, value: Option<&str>) {
    let package = record.binding.as_ref().and_then(|binding| {
        let package = package_of_target(record_forge(record), &binding.target_repository);
        if package.is_empty() {
            None
        } else {
            Some(package)
        }
    });
    warn_unreadable_wait_for(&record.location(), field, value, package);
}

/// The record's forge for identity reads: an unparsable backend
/// reads as OBS — the strict one-slash rule, never a guessed
/// nested split (the self-grade compare fails the same way: an
/// unparsed backend fails toward exact, never toward folding).
pub(crate) fn record_forge(record: &ReviewRecord) -> ForgeKind {
    forge_of_backend(&record.backend)
}

/// True when the target is a maintenance request: the OBS target
/// project carries `:Update` or `:Maintenance` as a full segment
/// (`openSUSE:Leap:15.6:Update`, `openSUSE:Maintenance:1234`).
/// A segment that merely starts with those words
/// (`home:alice:UpdateTools`) is not a maintenance request.
/// Maintenance requests follow other rules and are never queue
/// items.
pub(crate) fn is_maintenance_target(repository: &str) -> bool {
    let project = repository.split('/').next().unwrap_or(repository);
    project
        .split(':')
        .any(|segment| segment == "Update" || segment == "Maintenance")
}

/// True when the target is a Leap pool pull request: the Gitea
/// target branch starts with `pool/`. Pool PRs follow other rules.
pub(crate) fn is_pool_target(branch: &Option<String>) -> bool {
    branch.as_deref().is_some_and(|b| b.starts_with("pool/"))
}

/// The OBS instance filings go to: the credentials-bearing instance
/// whose URL matches the filing URL, else the credentials-bearing
/// instance aliased `default`. The reviewer-discovery scope
/// (`queued_package_set` in pipeline.rs) resolves its devel names
/// against this same instance: resolving here against any other
/// instance — the default when the filing URL names a staging
/// instance, or the first credentialed instance when the default
/// carries none — would admit submissions from the wrong server
/// into the review queue while the pipeline scopes against the
/// filing one. No wider fallback: any credentials-bearing instance
/// could be a different OBS, and resolving devel names against the
/// wrong one scopes the run against the wrong instance.
pub(crate) fn filing_obs_instance<'a>(
    scan: &'a InstanceScan,
    filing_url: &str,
) -> Option<&'a Instance> {
    scan.instances
        .iter()
        .find(|instance| {
            instance.obs_credentials.is_some()
                && same_api_url(&instance.url, filing_url).unwrap_or(false)
        })
        .or_else(|| {
            scan.instances
                .iter()
                .find(|instance| instance.alias == "default" && instance.obs_credentials.is_some())
        })
}

/// The qualified repositories every queued package's submissions
/// target: `openSUSE:Factory/<package>` for each pending or
/// in-progress entry, plus the devel repository
/// `<devel project>/<devel package>` resolved against the filing
/// instance (see `filing_obs_instance`) — the same instance the
/// reviewer-discovery scope resolves against, so both paths admit
/// the same submissions. The review queue admits these alongside
/// `config.watched_repository` (see `in_scope`), so a contributor
/// submission to a queued package's target or devel repository is
/// recorded even when the configured packages list does not name
/// it — the reviewer-filtered legs never list those shapes, so
/// without this the gate could file over them. Returns the set
/// plus the queued names whose devel name could not be resolved:
/// a failed read leaves the package's devel repository unnamed,
/// so the gate must fail that package closed (see
/// `ReviewerDiscoveryRecord::unresolved_devel_packages`) instead
/// of running with a set that silently omits it. A package with
/// no devel project contributes only its Factory repository and
/// is not unresolved (there is no devel name to miss), and a
/// package with no filing OBS client contributes only its Factory
/// repository and is listed as unresolved. A failed client build
/// likewise lists every package unresolved. An empty queue
/// returns an empty set and no unresolved names.
pub(crate) fn queued_repositories(
    http: &dyn geectl::http::HttpClient,
    scan: &InstanceScan,
    queue: &Queue,
    filing_url: &str,
) -> (BTreeSet<String>, Vec<String>) {
    let mut repositories: BTreeSet<String> = BTreeSet::new();
    let packages: BTreeSet<String> = queue
        .entries()
        .iter()
        .filter(|entry| entry.status == "pending" || entry.status == "in_progress")
        .map(|entry| entry.package.clone())
        .collect();
    for package in &packages {
        repositories.insert(format!("{FACTORY_PROJECT}/{package}"));
    }
    if packages.is_empty() {
        return (repositories, Vec::new());
    }
    let mut unresolved: Vec<String> = Vec::new();
    let Some(instance) = filing_obs_instance(scan, filing_url) else {
        unresolved.extend(packages.iter().cloned());
        return (repositories, unresolved);
    };
    let clients = instance_clients(http, instance);
    let Some(obs) = clients.obs else {
        unresolved.extend(packages.iter().cloned());
        return (repositories, unresolved);
    };
    for package in &packages {
        if crate::error::auth_rejection_noted() {
            unresolved.push(package.clone());
            continue;
        }
        match obs.devel_project(FACTORY_PROJECT, package) {
            Ok(Some(record)) => {
                repositories.insert(format!("{}/{}", record.project, record.package));
            }
            Ok(None) => {}
            Err(error) => {
                eprintln!(
                    "review queue: devel name for {} could not be resolved: {error}; the gate fails that package closed",
                    strip_newlines(package)
                );
                unresolved.push(package.clone());
            }
        }
    }
    (repositories, unresolved)
}

/// The own filings, prepared once per arm: reference
/// identities grouped by the instance URL each filing was
/// filed to, so no summary row or record re-scans and
/// re-folds every filing. A filing matches only on the
/// instance it was filed to (`same_api_url` against the
/// scanned instance's URL — the arm URL for scope checks,
/// the record's own instance URL for signal reads).
pub struct OwnFilingIdentities {
    pub(crate) by_filing_url: Vec<(String, BTreeSet<String>)>,
}

impl OwnFilingIdentities {
    pub fn prepare(own_filings: &[OwnFiling]) -> Self {
        let mut by_filing_url: Vec<(String, BTreeSet<String>)> = Vec::new();
        for filing in own_filings {
            let (filing_url, reference) = match filing {
                OwnFiling::Obs { filing_url, id } => (filing_url, PullRequestRef::Obs(*id)),
                OwnFiling::Gitea {
                    instance_url,
                    owner,
                    repo,
                    number,
                } => (
                    instance_url,
                    PullRequestRef::Gitea {
                        owner: owner.clone(),
                        repo: repo.clone(),
                        number: *number,
                    },
                ),
            };
            let identity = identity_reference(&reference.to_string());
            match by_filing_url.iter_mut().find(|(url, _)| url == filing_url) {
                Some((_, identities)) => {
                    identities.insert(identity);
                }
                None => by_filing_url.push((filing_url.clone(), BTreeSet::from([identity]))),
            }
        }
        Self { by_filing_url }
    }

    pub(crate) fn matches(&self, reference: &PullRequestRef, instance_url: &str) -> bool {
        let identity = identity_reference(&reference.to_string());
        self.by_filing_url.iter().any(|(filing_url, identities)| {
            identities.contains(&identity)
                && same_api_url(filing_url, instance_url).unwrap_or(false)
        })
    }
}

/// Every forge's watch scope, prepared once for a stage that
/// asks per row.
pub(crate) fn prepared_scopes(
    config: &Config,
) -> std::collections::HashMap<ForgeKind, PreparedWatchScope> {
    ForgeKind::ALL
        .into_iter()
        .map(|forge| (forge, config.prepare_scope(forge)))
        .collect()
}

/// True when a submission is in the watch scope: its target
/// repository is watched (qualified: the whole `project/package`
/// or `owner/repo`, never a bare package name), or it is bound
/// work — a pending or in-progress queue entry binding the
/// target's package under an empty `packages` list or a bare
/// package selector, the same predicate ingest admission and
/// the acting stage read (`admits_bound_target`), so a target
/// outside the queued Factory/devel pair that ingest admitted
/// never retires here — or it targets a queued package's
/// Factory target or devel repository (`queued_repositories`),
/// or it is one of freshcrab's own filings (by filing
/// instance and filing id). The maintenance and pool
/// exclusions always win, and the bound-work leg preserves
/// the package exclusions. `instance_url` is the URL of the
/// instance being scanned: an own filing matches only on the
/// instance it was filed to.
pub(crate) fn in_scope(
    target_repository: &str,
    target_branch: &Option<String>,
    reference: &PullRequestRef,
    action_scope: &PreparedReviewActionScope,
    own_filings: &OwnFilingIdentities,
    instance_url: &str,
    queued_repositories: &BTreeSet<String>,
) -> bool {
    if is_pool_target(target_branch) {
        return false;
    }
    if is_maintenance_target(target_repository) {
        return false;
    }
    let forge = match reference {
        PullRequestRef::Obs(_) => ForgeKind::Obs,
        PullRequestRef::Gitea { .. } => ForgeKind::Gitea,
    };
    if action_scope.scopes[&forge]
        .admits_bound_target(target_repository, &action_scope.active_packages[&forge])
    {
        return true;
    }
    if queued_repositories.contains(target_repository) {
        return true;
    }
    if own_filings.matches(reference, instance_url) {
        return true;
    }
    false
}

/// One OBS action's discovery endpoints: source repository,
/// source revision, target repository. Every action variant
/// names a target; only submit-like actions name a source
/// package. A submit naming no target project has no endpoint.
pub(crate) fn obs_action_discovery_endpoints(
    action: &RequestAction,
) -> Option<(String, Option<String>, String)> {
    let repository = |project: &str, package: Option<&str>| match package {
        Some(package) => format!("{project}/{package}"),
        None => project.to_string(),
    };
    match action {
        RequestAction::Submit { .. } => {
            let (source_project, source_package, source_rev, target_project, target_package) =
                obs_action_endpoints(action).ok()?;
            Some((
                format!("{source_project}/{source_package}"),
                source_rev,
                format!("{target_project}/{target_package}"),
            ))
        }
        RequestAction::Delete {
            target_project,
            target_package,
            ..
        }
        | RequestAction::AddRole {
            target_project,
            target_package,
            ..
        }
        | RequestAction::SetBugowner {
            target_project,
            target_package,
            ..
        } => Some((
            String::new(),
            None,
            repository(target_project, target_package.as_deref()),
        )),
        RequestAction::ChangeDevel {
            source_project,
            source_package,
            target_project,
            target_package,
        } => Some((
            format!("{source_project}/{source_package}"),
            None,
            format!("{target_project}/{target_package}"),
        )),
        RequestAction::MaintenanceIncident {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            ..
        }
        | RequestAction::MaintenanceRelease {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            ..
        }
        | RequestAction::Release {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            ..
        } => Some((
            repository(source_project, source_package.as_deref()),
            source_rev.clone(),
            repository(target_project, target_package.as_deref()),
        )),
    }
}

/// One OBS action's target repository, for the
/// reviewer-discovery classifier judging every action.
pub(crate) fn obs_action_target_repository(action: &RequestAction) -> Option<String> {
    obs_action_discovery_endpoints(action).map(|(_, _, target)| target)
}

/// The first action endpoint of a multi-action OBS request
/// that is in watch scope, read from the raw request: the
/// summary and unified `show` views carry only the first
/// action's endpoints, so discovery judged on those alone
/// misses a request whose first action targets an excluded
/// or maintenance package but a later action a watched one.
/// Exclusion and maintenance are judged per action through
/// `in_scope`; watched if any action is watched. `Ok(None)`
/// when no action is in scope; a failed or mismatched raw
/// read is an error, never a silent scope drop.
// The scope inputs ride flat, like `in_scope`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn obs_watched_action_endpoints(
    source: &dyn PullRequestSource,
    id: u64,
    reference: &PullRequestRef,
    action_scope: &PreparedReviewActionScope,
    own_filings: &OwnFilingIdentities,
    instance_url: &str,
    queued_repositories: &BTreeSet<String>,
) -> Result<Option<(String, Option<String>, String)>, GeectlError> {
    let request = source.obs_request(id)?;
    if request.id != id {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("obs_request answered request {} for obs:{id}", request.id),
        ));
    }
    Ok(request
        .actions
        .iter()
        .filter_map(obs_action_discovery_endpoints)
        .find(|(_, _, target_repository)| {
            in_scope(
                target_repository,
                &None,
                reference,
                action_scope,
                own_filings,
                instance_url,
                queued_repositories,
            )
        }))
}

/// The target and number a record's reference itself
/// names: `github:owner/repo#7`, `gitea:owner/repo#7`,
/// `gitlab:group/sub/project!7`, and `jira:FACTORY-7`, whose
/// key names its project — the target `jira_projects`
/// judges. Ingest builds the reference from the polled
/// target, so it names the target before any binding or
/// snapshot exists. OBS, Bugzilla, and Redmine references
/// name no target; their records carry the polled target
/// in `ingest_target` instead.
pub(crate) fn reference_target_number(record: &ReviewRecord) -> Option<(String, u64)> {
    if record.backend == "jira" {
        // `<PROJECT>-<digits>`: the project key is
        // alphanumeric and starts with a letter, like the
        // browse-link parse; anything else names no target
        // and fails closed, never a guessed project.
        let key = record.reference.strip_prefix("jira:")?;
        let (project, number) = key.split_once('-')?;
        if project.is_empty()
            || !project
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic())
            || !project.chars().all(|c| c.is_ascii_alphanumeric())
        {
            return None;
        }
        let number: u64 = number.parse().ok()?;
        return (number != 0).then(|| (project.to_string(), number));
    }
    let (prefix, separator) = match record.backend.as_str() {
        "github" => ("github:", '#'),
        "gitea" => ("gitea:", '#'),
        "gitlab" => ("gitlab:", '!'),
        _ => return None,
    };
    let rest = record.reference.strip_prefix(prefix)?;
    let (target, number) = rest.rsplit_once(separator)?;
    if target.is_empty() {
        return None;
    }
    let number: u64 = number.parse().ok()?;
    (number != 0).then(|| (target.to_string(), number))
}

/// The targets acting scope judges for `record`, in judged
/// order, with the snapshot's target branch: every per-action
/// target the snapshot bound (a multi-action request is in
/// scope when any action is watched, judged per action —
/// never on the first action alone), else the binding or
/// snapshot target, else the target the reference or the
/// retained ingest target names. The stored binding is stale
/// evidence beside a fresh snapshot's per-action bindings: a
/// request retargeted all-excluded must not admit on the
/// binding it was discovered under, so the binding leg serves
/// only a record with no per-action bindings. Pre-binding,
/// daemon ingest records carry no binding or snapshot (tracker
/// records never gain either) and the binding is first written
/// by the refresh this scope gates, so the reference target
/// (GitHub/GitLab/Gitea/Jira) or the retained ingest target
/// (OBS/Bugzilla/Redmine) is judged instead — without it
/// tracker eligibility would fall through to the OBS broad
/// flag instead of its own project/exclusion rule. The scope
/// preview labels and confirms the same targets, so the row
/// a human confirms is the work the acting stage judges.
///
/// `None` when a snapshot is present but unreadable: the
/// per-action targets and branch it bound are unknown, and
/// absence is the only shape the binding, reference, or
/// retained ingest target may stand in for. A caller judging
/// eligibility fails closed on `None` — never on the stale
/// binding alone, and never through the broad opt-in's
/// empty-target admission.
pub(crate) fn record_judged_targets(
    record: &ReviewRecord,
) -> Option<(Vec<String>, Option<String>)> {
    // The snapshot parses once: the target fallback and
    // the target branch read the same parse. A parse
    // failure is not absence.
    let snapshot = match &record.signal_snapshot {
        None => None,
        Some(stored) => Some(serde_json::from_value::<SignalSnapshot>(stored.clone()).ok()?),
    };
    Some(judged_targets(record, snapshot))
}

/// The judged-target derivation over an already-parsed
/// snapshot (`None` for a record carrying none): per-action
/// targets, else binding or snapshot target, else reference
/// or retained ingest target.
fn judged_targets(
    record: &ReviewRecord,
    snapshot: Option<SignalSnapshot>,
) -> (Vec<String>, Option<String>) {
    let mut targets: Vec<String> = Vec::new();
    if let Some(snapshot) = &snapshot {
        for binding in &snapshot.action_diffs {
            if !binding.target_repository.is_empty()
                && !targets.contains(&binding.target_repository)
            {
                targets.push(binding.target_repository.clone());
            }
        }
    }
    if targets.is_empty() {
        let owned = record
            .binding
            .as_ref()
            .map(|binding| binding.target_repository.clone())
            .filter(|target| !target.is_empty())
            .or_else(|| {
                snapshot
                    .as_ref()
                    .map(|snapshot| snapshot.target_repository.clone())
                    .filter(|target| !target.is_empty())
            })
            .unwrap_or_default();
        if !owned.is_empty() {
            targets.push(owned);
        } else if let Some((target, _)) = reference_target_number(record) {
            targets.push(target);
        } else if !record.ingest_target.is_empty() {
            targets.push(record.ingest_target.clone());
        }
    }
    let target_branch = snapshot.and_then(|snapshot| snapshot.target_branch);
    (targets, target_branch)
}

/// The acting-stage scope prepared for per-record questions:
/// every forge's watch scope and the active queue entries'
/// packages fold once here, so a stage asking once per record
/// reads set membership instead of re-scanning the configured
/// lists and the queue entries per record. A stage prepares
/// once from the entries it starts with and reads
/// [`PreparedReviewActionScope::in_scope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreparedReviewActionScope {
    pub(crate) scopes: std::collections::HashMap<ForgeKind, PreparedWatchScope>,
    /// GitHub involvement by configuration, per host: the
    /// shared preparation the routed-entry scope reads too.
    pub(crate) github_scope: crate::config::PreparedGitHubScope,
    /// Packages a pending or in-progress entry binds, per
    /// forge identity rule: a bare package selector admits
    /// only with such an entry.
    pub(crate) active_packages: std::collections::HashMap<ForgeKind, IdentityMembership>,
}

impl PreparedReviewActionScope {
    pub(crate) fn new(config: &Config, entries: &[QueueEntry]) -> Self {
        Self {
            scopes: ForgeKind::ALL
                .into_iter()
                .map(|forge| (forge, config.prepare_scope(forge)))
                .collect(),
            github_scope: crate::config::PreparedGitHubScope::new(config),
            active_packages: ForgeKind::ALL
                .into_iter()
                .map(|forge| {
                    (
                        forge,
                        IdentityMembership::prepare(
                            forge,
                            entries
                                .iter()
                                .filter(|entry| {
                                    matches!(entry.status.as_str(), "pending" | "in_progress")
                                })
                                .map(|entry| entry.package.as_str()),
                        ),
                    )
                })
                .collect(),
        }
    }

    /// Whether an acting stage (classify, verdict recording,
    /// handover dispatch, fix routing, comment/accept arms)
    /// may act on `record` under the current scope. Discovery
    /// and refresh keep the wider `in_scope` visibility for
    /// the gate; acting rechecks here, so narrowing the scope
    /// stops actions on records that only the queued-repository
    /// or own-filing bypass kept visible. A bare package
    /// selector admits only with a pending or in-progress
    /// queue entry binding that package; exclusions always win.
    pub(crate) fn in_scope(&self, record: &ReviewRecord) -> bool {
        self.in_scope_judged(record, record_judged_targets(record).as_ref())
    }

    /// Whether classification may surface `record`: in
    /// scope, or carrying a present but unreadable snapshot
    /// whose stale evidence — binding, reference, retained
    /// ingest target, or the broad opt-in's empty-target
    /// admission — would have admitted it. Classification
    /// escalates an unreadable snapshot to a human instead
    /// of dropping it, and that surfacing is the only use:
    /// acting eligibility and the scope preview read
    /// [`PreparedReviewActionScope::in_scope`], where the
    /// unreadable snapshot is out of scope. An excluded or
    /// unwatched record surfaces nothing.
    pub(crate) fn in_scope_for_classification(&self, record: &ReviewRecord) -> bool {
        match record_judged_targets(record) {
            Some(judged) => self.in_scope_judged(record, Some(&judged)),
            None => {
                let fallback = judged_targets(record, None);
                self.in_scope_judged(record, Some(&fallback))
            }
        }
    }

    /// [`PreparedReviewActionScope::in_scope`] over judged
    /// targets the caller already derived, so a caller
    /// asking both sides of a scope change parses the
    /// snapshot once and labels from the same derivation.
    /// `None` — a present but unreadable snapshot — is out
    /// of scope under every scope shape, broad opt-in
    /// included.
    pub(crate) fn in_scope_judged(
        &self,
        record: &ReviewRecord,
        judged: Option<&(Vec<String>, Option<String>)>,
    ) -> bool {
        let Some((targets, target_branch)) = judged else {
            return false;
        };
        if targets.is_empty() {
            // No target to check against exclusions. The
            // explicit broad opt-in watches every Factory
            // repository, so it admits a repository record
            // whose target is not yet bound; it never admits
            // a tracker record naming no project/component
            // (its own rule cannot be judged) or a record
            // whose backend is unknown. The involvement
            // scope fails closed for every backend: a record
            // with no readable target names no involvement.
            return matches!(
                record.backend.as_str(),
                "obs" | "github" | "gitea" | "gitlab"
            ) && self.scopes[&ForgeKind::Obs].broad();
        }
        if is_pool_target(target_branch) {
            return false;
        }
        targets.iter().any(|target| {
            let target = target.as_str();
            if is_maintenance_target(target) {
                return false;
            }
            match record.backend.as_str() {
                "bugwarden" => return self.scopes[&ForgeKind::Bugwarden].watched_bug(target),
                "jira" => return self.scopes[&ForgeKind::Jira].admits_target(target),
                "redmine" => return self.scopes[&ForgeKind::Redmine].admits_target(target),
                _ => {}
            }
            let package = crate::ident::last_segment_package(target);
            // Admission reads the record forge's identity rule:
            // GitHub/Gitea/GitLab fold, OBS exact, an unparsable
            // backend exact like OBS.
            let forge = forge_of_backend(&record.backend);
            let scope = &self.scopes[&forge];
            if package.is_empty() || !scope.repository_target_admissible(target) {
                return false;
            }
            // GitHub involvement is configuration: a repo
            // configured on the record's own host, or any repo
            // under a queue org configured on that host, admits
            // beside the package list. A host with no
            // configured list admits nothing here, and a
            // record naming no host matches no list.
            if forge == ForgeKind::GitHub
                && self
                    .github_scope
                    .admits(&record.instance, &record.instance_url, target)
            {
                return true;
            }
            // The shared bound-work predicate ingest admission
            // reads: broad, a qualified entry, or a pending or
            // in-progress entry binding the package under the
            // involvement scope or a bare package selector.
            scope.admits_bound_target(target, &self.active_packages[&forge])
        })
    }
}

/// A discovered submission, with its endpoints resolved: the OBS
/// summary carries them; a Gitea global-search summary does not, so
/// the endpoints come from a `show`.
pub(crate) struct DiscoveredItem {
    pub(crate) reference: PullRequestRef,
    pub(crate) title: String,
    pub(crate) author: String,
    pub(crate) source_repository: String,
    pub(crate) source_commit: Option<String>,
    pub(crate) target_repository: String,
    pub(crate) target_commit: Option<String>,
}

/// The searches one discovery arm runs: the global search,
/// OBS searches scoped to exact target pairs in bounded
/// batches, or one Gitea search per repo. An empty target
/// or repo list runs no search at all (known records and
/// own filings still re-check by id). The Gitea arm stays
/// per-repo, never one target-scoped search: a failing
/// repo search keeps the repos that answered, and one
/// combined search would lose that partial isolation —
/// the OBS batches keep the same isolation between
/// batches.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DiscoverySearchPlan {
    Global,
    Targets(Vec<(String, String)>),
    PerRepo(Vec<(String, String)>),
}

/// The plan derives from what the arm can admit
/// (`in_scope`): only the explicit broad opt-in (an empty
/// `packages` list with `watch_all_packages: true`) watches
/// everything, so only it searches globally; a qualified
/// watch list scopes the OBS arm to the exact
/// `project/package` pairs it and the queued repositories
/// name (a contributor submission to a queued package's
/// Factory target or devel repository admits, so those
/// pairs scope the search too) and the Gitea arm to its
/// `owner/repo` entries (an OBS-shaped `project/package`
/// entry, colon and all, scopes no Gitea search); a bare
/// package list — and the involvement scope, an empty list
/// without the opt-in — admits nothing by name, so the
/// Gitea arm searches nothing and the OBS arm searches only
/// the queued repositories' pairs. An excluded package's
/// qualified entries scope no search; a queued repository
/// naming it still scopes its pair, and `in_scope` admits
/// it through the queued check.
pub(crate) fn discovery_search_plan(
    backend: PullRequestBackend,
    config: &Config,
    queued_repositories: &BTreeSet<String>,
) -> DiscoverySearchPlan {
    if config.packages.is_empty() && config.watch_all_packages {
        return DiscoverySearchPlan::Global;
    }
    // Only entries that can admit on the arm scope a search
    // (`Config::qualified_entries_for`, the derivation the
    // registry poll scope reads): an excluded package scopes
    // no search under the arm's identity rule, and a nested
    // GitLab path names no OBS target.
    let forge = match backend {
        PullRequestBackend::Obs => ForgeKind::Obs,
        PullRequestBackend::Gitea => ForgeKind::Gitea,
    };
    let qualified: Vec<&str> = config.qualified_entries_for(forge);
    match backend {
        PullRequestBackend::Obs => DiscoverySearchPlan::Targets(crate::ident::obs_search_targets(
            qualified
                .into_iter()
                .chain(queued_repositories.iter().map(String::as_str)),
        )),
        PullRequestBackend::Gitea => {
            DiscoverySearchPlan::PerRepo(crate::ident::gitea_search_repos(qualified))
        }
    }
}

/// The open-submission searches a plan runs on `backend`:
/// the global search, one target-scoped search per bounded
/// batch, or one search per repo; an empty target or repo
/// list is no search.
pub(crate) fn discovery_search_queries(
    backend: PullRequestBackend,
    plan: DiscoverySearchPlan,
) -> Vec<PullRequestSearch> {
    let query = |repo, targets| PullRequestSearch {
        backend: Some(backend),
        states: vec![PullRequestStatus::Open],
        repo,
        targets,
        ..PullRequestSearch::default()
    };
    match plan {
        DiscoverySearchPlan::Global => vec![query(None, Vec::new())],
        DiscoverySearchPlan::Targets(targets) => crate::ident::obs_search_target_batches(targets)
            .into_iter()
            .map(|batch| query(None, batch))
            .collect(),
        DiscoverySearchPlan::PerRepo(repos) => repos
            .into_iter()
            .map(|repo| query(Some(repo), Vec::new()))
            .collect(),
    }
}

/// Scan one instance on one backend: search open submissions,
/// resolve each result's target, filter to the watch scope, upsert
/// the records, and re-check the records this search did not
/// return. Returns the per-instance report.
// The function takes its inputs flat; the queued-repositories set
// pushes this one past clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub fn discover_on(
    source: &dyn PullRequestSource,
    backend: PullRequestBackend,
    instance: &Instance,
    config: &Config,
    own_filings: &[OwnFiling],
    queue: &mut ReviewQueue,
    dry_run: &DryRun,
    queued_repositories: &BTreeSet<String>,
    queued_scope_complete: bool,
) -> InstanceReport {
    discover_on_inner(
        source,
        backend,
        instance,
        config,
        own_filings,
        queue,
        dry_run,
        queued_repositories,
        queued_scope_complete,
    )
}

/// The duplicate diagnostic: a repeat that is dropped — against
/// a copy already kept, or by a silent disposition (scope,
/// closed detail) after every earlier copy was dropped — counts
/// unresolved, and this warning is what explains that count.
pub(crate) fn warn_duplicate_summary_skipped(handle: &str, instance_alias: &str) {
    eprintln!("warning: duplicate summary {handle} on {instance_alias}; skipping the repeat");
}

/// Whether two references name the same pull request: Gitea
/// owner/repo folds case, OBS id is exact, mixed arms never
/// match. The detail-mismatch checks read it, so a detail
/// answering in the server's case is the listed row, not a
/// different pull request.
pub(crate) fn same_reference(a: &PullRequestRef, b: &PullRequestRef) -> bool {
    match (a, b) {
        (PullRequestRef::Obs(x), PullRequestRef::Obs(y)) => x == y,
        (
            PullRequestRef::Gitea {
                owner: ao,
                repo: ar,
                number: an,
            },
            PullRequestRef::Gitea {
                owner: bo,
                repo: br,
                number: bn,
            },
        ) => {
            identity_equal(ForgeKind::Gitea, ao, bo)
                && identity_equal(ForgeKind::Gitea, ar, br)
                && an == bn
        }
        _ => false,
    }
}

/// The body of `discover_on`: the credential reference comes
/// from the instance's descriptor, resolved with its
/// credential at enumeration.
// The function takes its inputs flat, past clippy's argument
// count.
#[allow(clippy::too_many_arguments)]
pub(crate) fn discover_on_inner(
    source: &dyn PullRequestSource,
    backend: PullRequestBackend,
    instance: &Instance,
    config: &Config,
    own_filings: &[OwnFiling],
    queue: &mut ReviewQueue,
    _dry_run: &DryRun,
    queued_repositories: &BTreeSet<String>,
    // False when a queued package's devel lookup failed and
    // its devel repository is missing from the set: scope
    // membership is then uncertain, and retirement of a
    // still-open out-of-scope record defers to a run whose
    // scope data is complete.
    queued_scope_complete: bool,
) -> InstanceReport {
    let instance_alias = &instance.alias;
    let own_filing_identities = OwnFilingIdentities::prepare(own_filings);
    // The acting scope, prepared once: admission and
    // retirement read its bound-work predicate, the same
    // reading ingest and acting use.
    let action_scope = PreparedReviewActionScope::new(config, queue.store.entries());
    // The credential source every record this arm creates
    // carries: backend, instance, and descriptor are invariant
    // per arm, so it is computed once, not per summary or
    // re-check reference.
    let credential_ref = credential_ref_for(
        backend.as_str(),
        instance_alias,
        match backend {
            PullRequestBackend::Obs => instance.obs_descriptor.as_ref(),
            PullRequestBackend::Gitea => instance.gitea_descriptor.as_ref(),
        },
        &crate::sources::env_token_set,
    );
    let mut report = InstanceReport {
        alias: instance_alias.to_string(),
        backend: backend.as_str().to_string(),
        ..InstanceReport::default()
    };
    // The search is scoped to what this arm can admit (see
    // `discovery_search_plan`): a global search has no bounded
    // result set — the live Gitea arm fails `search_too_broad`
    // every cycle — and a bare package list admits nothing on
    // either arm. A failed search never strands the records
    // already known: the re-check below still runs by id, so a
    // declined record terminal-marks while the search error
    // stands in the report. A refusal is the exception, read
    // through the one classification
    // (`crate::error::geectl_refusal`: auth — geectl folds
    // forbidden into it — rate-limit, not-configured): the arm
    // stops there, the credential is never re-presented for
    // the next search, the detail reads, or the re-check
    // reads, and the answered-but-unread summaries and known
    // records count unresolved instead. The units collect
    // through `BatchedSummaries`: a request targeting pairs
    // in different batches is listed by each batch, and that
    // cross-unit repeat is expected overlap, never the
    // duplicate row the dedup below counts unresolved.
    let mut summaries = BatchedSummaries::new();
    let mut arm_refused = false;
    for query in discovery_search_queries(
        backend,
        discovery_search_plan(backend, config, queued_repositories),
    ) {
        if crate::error::auth_rejection_noted() {
            break;
        }
        match source.search(&query) {
            Ok(found) => summaries.extend_unit(found),
            Err(e) => {
                if crate::error::geectl_refusal(&e).is_some() {
                    arm_refused = true;
                }
                if report.error.is_none() {
                    report.error = Some(e.to_string());
                }
                if arm_refused {
                    break;
                }
            }
        }
    }
    let summaries = summaries.into_summaries();
    report.searched = summaries.len();
    // Seen is not in-scope. `seen` holds every resolved
    // identity the search listed (folded, like the dedup
    // key), in scope or not, so the re-check below can tell
    // listed records from omitted ones. The shared RowDedup
    // rule decides the repeats one search listed: a repeat
    // counts unresolved and drops only when a copy was already
    // retained in scope (marked kept at upsert), so a copy the
    // arm/status, detail, or scope filters dropped never
    // poisons a valid later copy.
    let mut seen: HashSet<String> = HashSet::new();
    let mut dedup: RowDedup<String> = RowDedup::new();
    // Refs the search returned but that are out of scope: they are
    // not upserted, but they are still live refs, so the re-check
    // below still asks the server about them — a ref that later
    // merges or declines is marked terminal instead of staying open
    // forever because it stopped being in scope. A later
    // in-scope copy retained removes the identity again: the
    // fresh record is not re-checked as out of scope.
    let mut out_of_scope_seen: HashSet<String> = HashSet::new();
    for (index, summary) in summaries.iter().enumerate() {
        if arm_refused {
            // A refusal stopped the arm (search, or an earlier
            // detail read): the detail reads would present the
            // credential again, so the already-listed summaries
            // count unresolved and no show runs — the arm-level
            // stop the re-check below keeps, stated here so it
            // holds whatever source served the search.
            report.unresolved += summaries.len() - index;
            break;
        }
        if crate::error::auth_rejection_noted() {
            // The summaries past the break are unseen: count
            // them unresolved so the arm never reads as a clean
            // complete scan. Their records stay for the re-check
            // below, whose reads the auth guard refuses.
            report.unresolved += summaries.len() - index;
            break;
        }
        let handle = summary.reference.to_string();
        // The dedup key is the reference identity, like the
        // registry poll: a case-variant Gitea reference is
        // the same identity, and `seen`/`out_of_scope_seen`
        // key on it.
        let identity = identity_reference(&handle);
        let mut repeat_truncates = false;
        let verdict = dedup.observe(&identity, &mut repeat_truncates);
        let duplicate = repeat_truncates;
        if duplicate {
            // The repeat counts unresolved either way: the raw
            // list no longer proves complete enumeration. The
            // skipping warning fires when the repeat is actually
            // dropped — here against a kept copy, or below when
            // a silent disposition (scope, closed detail) drops
            // it; malformed, mismatch, and read-failure drops
            // warn for themselves. A repeat retained after every
            // earlier copy was dropped is not skipped and gets
            // no warning.
            report.unresolved += 1;
            if verdict == RowVerdict::DropKeptRepeat {
                warn_duplicate_summary_skipped(&handle, instance_alias);
                continue;
            }
        }
        // The search asked for open rows on this backend: a
        // summary from the other arm or carrying a non-open
        // status is malformed for this scan. It never upserts a
        // record under this backend, and it is not seen, so a
        // stored record for it still re-checks against fresh
        // server state below.
        let forge = match backend {
            PullRequestBackend::Obs => ForgeKind::Obs,
            PullRequestBackend::Gitea => ForgeKind::Gitea,
        };
        if !summary_is_open_on_arm(summary, forge) {
            // One row counts unresolved once: a repeat already
            // counted above does not count again for also being
            // malformed.
            if !duplicate {
                report.unresolved += 1;
            }
            eprintln!(
                "warning: summary {handle} on {instance_alias} is not an open {} row; skipping",
                backend.as_str()
            );
            continue;
        }
        // Resolve the endpoints. The OBS summary carries them; the
        // Gitea global search does not, so read the PR. Scope
        // is decided on the borrowed fields before any field
        // is cloned into a DiscoveredItem: none of a rejected
        // row's summary/detail fields are cloned into an item
        // nobody keeps. `admit` records the identity seen
        // (listed and resolved, in scope or not) and whether
        // it stands out of scope for the re-check below.
        let mut admit = |reference: &PullRequestRef,
                         target_repository: &str,
                         target_branch: &Option<String>|
         -> bool {
            seen.insert(identity.clone());
            if in_scope(
                target_repository,
                target_branch,
                reference,
                &action_scope,
                &own_filing_identities,
                &instance.url,
                queued_repositories,
            ) {
                out_of_scope_seen.remove(&identity);
                true
            } else {
                out_of_scope_seen.insert(identity.clone());
                false
            }
        };
        let item = match backend {
            PullRequestBackend::Obs => {
                if admit(
                    &summary.reference,
                    &summary.target.repository,
                    &summary.target.branch,
                ) {
                    DiscoveredItem {
                        reference: summary.reference.clone(),
                        title: summary.title.clone(),
                        author: summary.author.clone(),
                        source_repository: summary.source.repository.clone(),
                        source_commit: summary.source.commit.clone(),
                        target_repository: summary.target.repository.clone(),
                        target_commit: summary.target.commit.clone(),
                    }
                } else if summary.action_count > 1 {
                    // The summary carries only the first
                    // action's endpoints: a multi-action
                    // request whose first action is excluded
                    // or maintenance may still carry a later
                    // watched action. Read the raw request and
                    // judge every action; the binding names
                    // the watched one. A failed read is
                    // unresolved, never a silent scope drop.
                    let PullRequestRef::Obs(id) = summary.reference else {
                        continue;
                    };
                    match obs_watched_action_endpoints(
                        source,
                        id,
                        &summary.reference,
                        &action_scope,
                        &own_filing_identities,
                        &instance.url,
                        queued_repositories,
                    ) {
                        Ok(Some((source_repository, source_commit, target_repository))) => {
                            if !admit(&summary.reference, &target_repository, &None) {
                                continue;
                            }
                            DiscoveredItem {
                                reference: summary.reference.clone(),
                                title: summary.title.clone(),
                                author: summary.author.clone(),
                                source_repository,
                                source_commit,
                                target_repository,
                                target_commit: None,
                            }
                        }
                        Ok(None) => {
                            if duplicate {
                                warn_duplicate_summary_skipped(&handle, instance_alias);
                            }
                            continue;
                        }
                        Err(e) => {
                            crate::error::note_geectl_auth_rejection(&e);
                            if crate::error::geectl_refusal(&e).is_some() {
                                arm_refused = true;
                            }
                            if !duplicate {
                                report.unresolved += 1;
                            }
                            eprintln!(
                                "warning: cannot read {} actions on {}: {e}; skipping (scope undecidable)",
                                summary.reference, instance_alias
                            );
                            continue;
                        }
                    }
                } else {
                    // Scope drops are silent; a repeat dropped
                    // here still counts unresolved, so the
                    // duplicate warning stands for it.
                    if duplicate {
                        warn_duplicate_summary_skipped(&handle, instance_alias);
                    }
                    continue;
                }
            }
            PullRequestBackend::Gitea => match source.show(&summary.reference) {
                Ok(pr) if !same_reference(&pr.reference, &summary.reference) => {
                    // The detail answered a different pull
                    // request: its endpoints prove nothing about
                    // the listed row, so the row is unresolved,
                    // never upserted on the wrong item. One row
                    // counts once: a repeat already counted
                    // above does not count again here.
                    if !duplicate {
                        report.unresolved += 1;
                    }
                    eprintln!(
                        "warning: detail reference mismatch on {instance_alias}: listed {}, detail {}; skipping",
                        summary.reference, pr.reference
                    );
                    continue;
                }
                Ok(pr) if pr.status != PullRequestStatus::Open => {
                    // Listed open, closed on the fresher detail:
                    // not upserted and not seen, so a stored
                    // record re-checks below and terminal-marks
                    // on the fresh state. The drop is silent; a
                    // repeat dropped here still counts
                    // unresolved, so the duplicate warning
                    // stands for it.
                    if duplicate {
                        warn_duplicate_summary_skipped(&handle, instance_alias);
                    }
                    continue;
                }
                Ok(pr) => {
                    if !admit(&pr.reference, &pr.target.repository, &pr.target.branch) {
                        // Scope drops are silent, as on the OBS
                        // arm above.
                        if duplicate {
                            warn_duplicate_summary_skipped(&handle, instance_alias);
                        }
                        continue;
                    }
                    // The detail is owned: move its fields
                    // instead of cloning them.
                    DiscoveredItem {
                        reference: pr.reference,
                        title: pr.title,
                        author: pr.author,
                        source_repository: pr.source.repository,
                        source_commit: pr.source.commit,
                        target_repository: pr.target.repository,
                        target_commit: pr.target.commit,
                    }
                }
                Err(e) => {
                    crate::error::note_geectl_auth_rejection(&e);
                    if crate::error::geectl_refusal(&e).is_some() {
                        arm_refused = true;
                    }
                    // The target cannot be read, so scope cannot be
                    // decided: skip the item, fail-closed, and say
                    // so. One row counts once, as above.
                    if !duplicate {
                        report.unresolved += 1;
                    }
                    eprintln!(
                        "warning: cannot read {} on {}: {e}; skipping (scope undecidable)",
                        summary.reference, instance_alias
                    );
                    continue;
                }
            },
        };
        // Retained in scope: only now is the identity kept, so
        // a later repeat drops against this copy.
        dedup.mark_kept(identity);
        report.in_scope += 1;
        let mut record = ReviewRecord::new(
            &item.reference.to_string(),
            instance_alias,
            backend.as_str(),
            &item.title,
            &item.author,
            Some(ReviewBinding {
                source_repository: item.source_repository,
                source_commit: item.source_commit,
                target_repository: item.target_repository,
                target_commit: item.target_commit,
            }),
        );
        record.instance_url = instance.url.clone();
        record.credential_ref = credential_ref.clone();
        record.ingest_target = record
            .binding
            .as_ref()
            .map(|binding| binding.target_repository.clone())
            .unwrap_or_default();
        if queue.upsert(record) {
            report.new_records += 1;
        } else {
            report.updated_records += 1;
        }
    }
    // Re-check the records this search did not return, plus the
    // records it returned out of scope: a record whose ref left the
    // server (merged, declined, superseded, deleted) is marked
    // terminal from the server state, never deleted locally. A
    // failed re-check leaves the record as it is — a failed read
    // never marks anything terminal. A still-open ref that is out
    // of scope retires the same way: the scope no longer covers
    // it, so it leaves the open queue instead of stranding there
    // (the rescope path for records a wider scope admitted);
    // its title and binding are not rewritten, and a later
    // widening to a qualified entry (or the broad opt-in)
    // re-discovers it through the search — a bare package
    // selector or queued work alone runs no search listing it.
    // A human-decided or escalated record never retires on
    // scope alone — the human surface keeps it until the ref
    // closes.
    let mut recheck: Vec<String> = queue
        .entries()
        .iter()
        .filter(|r| {
            if r.instance.as_str() != instance_alias
                || r.backend != backend.as_str()
                || r.status == "terminal"
            {
                return false;
            }
            // `seen`/`out_of_scope_seen` key on the reference
            // identity; read the stored reference the same way.
            let identity = identity_reference(&r.reference);
            let (listed, out_of_scope) = (
                seen.contains(&identity),
                out_of_scope_seen.contains(&identity),
            );
            !listed || out_of_scope
        })
        .map(|r| r.reference.clone())
        .collect();
    // The append dedup reads prepared identity sets: the
    // re-check list and the terminal records on this arm,
    // folded once — never re-folded per filing.
    let mut recheck_identities: HashSet<String> =
        recheck.iter().map(|r| identity_reference(r)).collect();
    let terminal_identities: HashSet<String> = queue
        .entries()
        .iter()
        .filter(|r| {
            r.instance.as_str() == instance_alias
                && r.backend == backend.as_str()
                && r.status == "terminal"
        })
        .map(|r| identity_reference(&r.reference))
        .collect();
    // Own filings the search did not list re-check by id too:
    // their ids are known exactly, so a scoped (or skipped, or
    // failed) search never needs a global listing to discover
    // them, and a filing with no record yet is created here.
    for filing in own_filings {
        let reference = match (backend, filing) {
            (PullRequestBackend::Obs, OwnFiling::Obs { id, .. }) => PullRequestRef::Obs(*id),
            (
                PullRequestBackend::Gitea,
                OwnFiling::Gitea {
                    owner,
                    repo,
                    number,
                    ..
                },
            ) => PullRequestRef::Gitea {
                owner: owner.clone(),
                repo: repo.clone(),
                number: *number,
            },
            _ => continue,
        };
        if !own_filing_identities.matches(&reference, &instance.url) {
            continue;
        }
        let handle = reference.to_string();
        let identity = identity_reference(&handle);
        // The dedup and terminal checks read the stored
        // reference identity the way `seen` does: a record
        // stored under the server's case is the same filing
        // this append would re-check under the stored
        // `sr_id` case, and a terminal one must not re-show
        // every cycle because the cases differ.
        if seen.contains(&identity) || recheck_identities.contains(&identity) {
            continue;
        }
        if terminal_identities.contains(&identity) {
            continue;
        }
        recheck_identities.insert(identity);
        recheck.push(handle);
    }
    let recheck_len = recheck.len();
    if arm_refused {
        // A refusal stopped the arm: the re-check reads would
        // present the credential again, so they do not run and
        // every known record counts unresolved.
        report.unresolved += recheck_len;
        return report;
    }
    for (index, reference) in recheck.into_iter().enumerate() {
        if arm_refused || crate::error::auth_rejection_noted() {
            // The references past the break are unverified:
            // count them unresolved so the arm never reads as a
            // clean complete scan, the same rule the summary
            // loop applies to its unvisited tail.
            report.unresolved += recheck_len - index;
            break;
        }
        let parsed: PullRequestRef = match reference.parse() {
            Ok(parsed) => parsed,
            Err(e) => {
                // Unverifiable stored record: counts unresolved,
                // like the bugwarden re-check, so the arm never
                // reads complete over it.
                report.unresolved += 1;
                eprintln!(
                    "warning: cannot parse stored review ref {reference:?} on {instance_alias}: {e}; leaving it as is"
                );
                continue;
            }
        };
        match source.show(&parsed) {
            Ok(pr) if !same_reference(&pr.reference, &parsed) => {
                // The detail answered a different request: its
                // status proves nothing about the stored record,
                // which stays exactly as it is and counts
                // unresolved — completeness is unproven for it,
                // like a failed re-check read.
                report.unresolved += 1;
                eprintln!(
                    "warning: detail reference mismatch re-checking {reference} on {instance_alias}: detail {}; leaving it as is",
                    pr.reference
                );
            }
            Ok(pr) => {
                if pr.status == PullRequestStatus::Open {
                    // Still open. Refresh it in place only when it
                    // is in scope — an out-of-scope ref (whether
                    // the search returned it or omitted it) is left
                    // untouched; only its terminal state is tracked.
                    let mut source_repository = pr.source.repository.clone();
                    let mut source_commit = pr.source.commit.clone();
                    let mut target_repository = pr.target.repository.clone();
                    let mut target_commit = pr.target.commit.clone();
                    if !in_scope(
                        &pr.target.repository,
                        &pr.target.branch,
                        &pr.reference,
                        &action_scope,
                        &own_filing_identities,
                        &instance.url,
                        queued_repositories,
                    ) {
                        // The unified view carries only the
                        // first action's endpoints, like the
                        // discovery summary: a multi-action
                        // request is still in scope when a
                        // later action is watched, and the
                        // refreshed binding names that action.
                        let rescued = if pr.action_count > 1 {
                            match &pr.reference {
                                PullRequestRef::Obs(id) => {
                                    match obs_watched_action_endpoints(
                                        source,
                                        *id,
                                        &pr.reference,
                                        &action_scope,
                                        &own_filing_identities,
                                        &instance.url,
                                        queued_repositories,
                                    ) {
                                        Ok(endpoints) => endpoints,
                                        Err(e) => {
                                            crate::error::note_geectl_auth_rejection(&e);
                                            if crate::error::geectl_refusal(&e).is_some() {
                                                arm_refused = true;
                                            }
                                            report.unresolved += 1;
                                            eprintln!(
                                                "warning: cannot read {} actions on {}: {e}; leaving it as is",
                                                pr.reference, instance_alias
                                            );
                                            continue;
                                        }
                                    }
                                }
                                _ => None,
                            }
                        } else {
                            None
                        };
                        match rescued {
                            Some((source, commit, target)) => {
                                source_repository = source;
                                source_commit = commit;
                                target_repository = target;
                                target_commit = None;
                            }
                            None => {
                                // Still open, out of scope: retire
                                // the record so a narrowed scope
                                // actually rescopes the queue.
                                // Human-decided and escalated
                                // records stay for the human.
                                let stored = queue.record(instance_alias, &reference);
                                let human_held = stored.is_some_and(|record| {
                                    record.human_decision.is_some()
                                        || record.escalation_reason.is_some()
                                });
                                if !human_held && !queued_scope_complete {
                                    // Partial scope data: the
                                    // record may be admitted
                                    // solely through a queued
                                    // package's unresolved devel
                                    // repository. Defer the
                                    // retirement; it counts
                                    // unresolved, never terminal
                                    // on a transient read failure.
                                    report.unresolved += 1;
                                    eprintln!(
                                        "discover: {reference} on {instance_alias} targets {}, outside the known watch scope, but queued scope data is incomplete: retirement deferred",
                                        strip_newlines(&pr.target.repository)
                                    );
                                } else if !human_held
                                    && queue.mark_terminal(instance_alias, &reference)
                                {
                                    report.terminal_marked += 1;
                                    eprintln!(
                                        "discover: {reference} on {instance_alias} targets {}, outside the watch scope: marked terminal",
                                        strip_newlines(&pr.target.repository)
                                    );
                                }
                                continue;
                            }
                        }
                    }
                    let mut record = ReviewRecord::new(
                        &pr.reference.to_string(),
                        instance_alias,
                        backend.as_str(),
                        &pr.title,
                        &pr.author,
                        Some(ReviewBinding {
                            source_repository,
                            source_commit,
                            target_repository,
                            target_commit,
                        }),
                    );
                    record.instance_url = instance.url.clone();
                    record.credential_ref = credential_ref.clone();
                    record.ingest_target = record
                        .binding
                        .as_ref()
                        .map(|binding| binding.target_repository.clone())
                        .unwrap_or_default();
                    if queue.upsert(record) {
                        // A record the re-check created (an own
                        // filing no search listed) counts as
                        // discovered, like a search-listed one.
                        report.in_scope += 1;
                        report.new_records += 1;
                    } else {
                        report.updated_records += 1;
                    }
                } else if queue.mark_terminal(instance_alias, &reference) {
                    // Merged, declined, or otherwise no longer open:
                    // mark terminal, keeping the stored title and
                    // binding (the same as the NotFound arm below).
                    report.terminal_marked += 1;
                } else {
                    // No record yet (an own filing no search
                    // listed): store the terminal record, or the
                    // filing re-shows every cycle forever — the
                    // append dedup only settles on a terminal
                    // record. Counts as discovered and terminal.
                    let mut record = ReviewRecord::new(
                        &pr.reference.to_string(),
                        instance_alias,
                        backend.as_str(),
                        &pr.title,
                        &pr.author,
                        Some(ReviewBinding {
                            source_repository: pr.source.repository.clone(),
                            source_commit: pr.source.commit.clone(),
                            target_repository: pr.target.repository.clone(),
                            target_commit: pr.target.commit.clone(),
                        }),
                    );
                    record.status = "terminal".to_string();
                    record.instance_url = instance.url.clone();
                    record.credential_ref = credential_ref.clone();
                    record.ingest_target = pr.target.repository.clone();
                    if queue.upsert(record) {
                        report.new_records += 1;
                    }
                    report.terminal_marked += 1;
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                // The ref left the server: mark terminal, keeping
                // the stored title and binding (the server no
                // longer serves them).
                if queue.mark_terminal(instance_alias, &reference) {
                    report.terminal_marked += 1;
                } else {
                    // No record yet (an own filing no search
                    // listed, now gone): store a bare terminal
                    // record so the filing settles instead of
                    // re-showing every cycle.
                    let mut record = ReviewRecord::new(
                        &reference,
                        instance_alias,
                        backend.as_str(),
                        "",
                        "",
                        None,
                    );
                    record.status = "terminal".to_string();
                    record.instance_url = instance.url.clone();
                    record.credential_ref = credential_ref.clone();
                    if queue.upsert(record) {
                        report.new_records += 1;
                    }
                    report.terminal_marked += 1;
                }
            }
            Err(e) => {
                crate::error::note_geectl_auth_rejection(&e);
                if crate::error::geectl_refusal(&e).is_some() {
                    arm_refused = true;
                }
                report.unresolved += 1;
                eprintln!(
                    "warning: cannot re-check {reference} on {instance_alias}: {e}; leaving it as is"
                );
            }
        }
    }
    report
}

/// Re-check the Bugzilla records the poll no longer lists, by id:
/// the retirement leg the sweep cannot run. The sweep retires a bug
/// only when its poll ran completely; a truncated poll (over the
/// poll limit, or a page cap) never sweeps, so a closed or
/// reassigned bug would sit open until the set shrinks below the
/// limit. This arm reads each open bug record directly through the
/// Bugzilla by-id read and retires it on fresh server state —
/// closed, reassigned away from every watched assignee, or out of
/// the watch scope — and refreshes the Bugzilla status of a bug
/// still open. It never retires on a failed read (a failed read
/// counts unresolved and leaves the record as it is), and it never
/// touches a human-decided record (a human decision is final, the
/// same defense in depth as the sweep) or a record already
/// terminal (the poll upsert re-opens one the server lists again).
/// An escalated record never retires on reassignment or scope
/// alone — the human surface keeps it until the bug closes or
/// leaves the server, as in the OBS/Gitea re-check and sweep.
/// Out-of-quicksearch alone does not retire here (the by-id
/// read cannot tell); that stays with the sweep on complete
/// polls. The split is stated in `docs/review-queue.md` (Scope
/// retirement). An unseen bug reads 404, so it retires like
/// any other absence.
/// Returns `None` when bugwarden is not configured: the arm does
/// not run, and there is no report to fold in. The queue is saved
/// after the re-check (DryRun-guarded); on a failed save the
/// pending notifications are discarded and the error is returned,
/// like the arms driver.
pub(crate) fn discover_bugwarden(
    http: &dyn crate::http::HttpClient,
    config: &Config,
    queue: &mut ReviewQueue,
    dry_run: &DryRun,
    api_key: Option<String>,
) -> Result<Option<InstanceReport>, ReviewQueueError> {
    use crate::sources::bugwarden::{BUGZILLA_HOST, BugwardenSource, is_open_status};
    let mut report = InstanceReport {
        alias: BUGZILLA_HOST.to_string(),
        url: format!("https://{BUGZILLA_HOST}"),
        backend: "bugwarden".to_string(),
        ..InstanceReport::default()
    };
    if config.bugzilla_search.trim().is_empty() || config.bugzilla_assignees.is_empty() {
        return Ok(None);
    }
    let source = BugwardenSource::new(
        http,
        &config.bugzilla_search,
        &config.bugzilla_assignees,
        api_key,
    );
    // The records to re-check: open bug records on this host. The
    // list is collected up front: the re-check mutates the queue
    // as it goes, and iterating the live entries would borrow
    // against those mutations.
    let recheck: Vec<(String, String, bool)> = queue
        .entries()
        .iter()
        .filter(|r| {
            r.backend == "bugwarden"
                && r.instance == BUGZILLA_HOST
                && r.status != "terminal"
                && r.human_decision.is_none()
        })
        .map(|r| {
            (
                r.instance.clone(),
                r.reference.clone(),
                r.escalation_reason.is_some(),
            )
        })
        .collect();
    // Assignees and bug scope prepared once: the re-check
    // asks per bug, never re-scanning the configured lists.
    let assignees: std::collections::HashSet<String> = config
        .bugzilla_assignees
        .iter()
        .map(|email| email.to_ascii_lowercase())
        .collect();
    let bug_scope = config.prepare_scope(ForgeKind::Bugwarden);
    report.searched = recheck.len();
    let recheck_len = recheck.len();
    let mut arm_refused = false;
    for (index, (instance, reference, escalated)) in recheck.into_iter().enumerate() {
        if arm_refused || crate::error::auth_rejection_noted() {
            // The bugs past the break are unverified: count
            // them unresolved, like the OBS/Gitea stored
            // re-check, so the arm never reads complete over
            // records it did not verify.
            report.unresolved += recheck_len - index;
            break;
        }
        let id = match ForgeKind::Bugwarden
            .strip_handle_prefix(&reference)
            .and_then(|text| text.parse::<u64>().ok())
        {
            Some(id) => id,
            None => {
                report.unresolved += 1;
                eprintln!(
                    "warning: cannot parse stored bug ref {reference:?} on {instance}: no bug id; leaving it as is"
                );
                continue;
            }
        };
        match source.fetch_bug(id) {
            Ok(None) => {
                // The bug left the server: mark terminal, keeping
                // the stored title and status (the server no longer
                // serves them).
                if queue.mark_terminal(&instance, &reference) {
                    report.terminal_marked += 1;
                    eprintln!("discover: {reference} on {instance} is gone: marked terminal");
                }
            }
            Ok(Some(bug)) => {
                // The target is built the way the poll builds it:
                // a bug with no product names no target, so the
                // poll cannot key it and reports truncated — the
                // re-check leaves it open too instead of retiring
                // it on an undecidable target.
                let target = match (bug.product.as_str(), bug.component.as_str()) {
                    ("", _) => String::new(),
                    (product, "") => product.to_string(),
                    (product, component) => format!("{product}/{component}"),
                };
                if target.is_empty() {
                    report.unresolved += 1;
                    eprintln!(
                        "warning: bug {id} on {instance} names no product; leaving its record as is"
                    );
                    continue;
                }
                if !is_open_status(&bug.status) {
                    if queue.mark_terminal(&instance, &reference) {
                        report.terminal_marked += 1;
                        eprintln!(
                            "discover: {reference} on {instance} is {}: marked terminal",
                            bug.status
                        );
                    }
                } else if !assignees.contains(&bug.assigned_to.to_ascii_lowercase()) {
                    // Reassignment is scope, not closure: an
                    // escalated record stays for the human.
                    if !escalated && queue.mark_terminal(&instance, &reference) {
                        report.terminal_marked += 1;
                        eprintln!(
                            "discover: {reference} on {instance} is assigned to {}, outside the watched assignees: marked terminal",
                            bug.assigned_to
                        );
                    }
                } else if !bug_scope.watched_bug(&target) {
                    // Exclusion is scope, not closure: an
                    // escalated record stays for the human.
                    if !escalated && queue.mark_terminal(&instance, &reference) {
                        report.terminal_marked += 1;
                        eprintln!(
                            "discover: {reference} on {instance} targets {target}, outside the watch scope: marked terminal"
                        );
                    }
                } else {
                    // Still open, still watched: refresh the
                    // Bugzilla status, like the poll carries it.
                    // The upsert refreshes only the server-derived
                    // status (and the check stamps): the stored
                    // record rides through unchanged, so the title,
                    // author, binding, and classification never move.
                    report.in_scope += 1;
                    if let Some(stored) = queue.record(&instance, &reference)
                        && stored.bugzilla_status != bug.status
                    {
                        let mut refreshed = stored.clone();
                        refreshed.bugzilla_status = bug.status.clone();
                        queue.upsert(refreshed);
                        report.updated_records += 1;
                    }
                }
            }
            Err(e) => {
                // The one refusal classification: a forbidden or
                // rate-limited bug read stops the arm like an
                // auth rejection, so the API key is never
                // presented for the remaining bugs (they count
                // unresolved at the loop head). The breaker
                // notes typed only: a keyed auth rejection or
                // forbidden; a public read's plain failure (its
                // text may carry a bare 401 status) presented
                // no credential and must not trip the breaker
                // by text re-classification.
                if e.refusal().is_some() {
                    arm_refused = true;
                }
                if matches!(
                    e,
                    crate::sources::SourceError::AuthRejected(_)
                        | crate::sources::SourceError::Forbidden(_)
                ) {
                    crate::error::note_auth_rejection(e.to_string());
                }
                report.unresolved += 1;
                eprintln!(
                    "warning: cannot re-check {reference} on {instance}: {e}; leaving it as is"
                );
            }
        }
    }
    queue.save_and_flush(dry_run)?;
    Ok(Some(report))
}

/// Run discovery across all configured instances: enumerate, search
/// each scannable instance on each backend it has credentials for,
/// filter to the watch scope, upsert records, re-check records the
/// searches did not return, and save the review queue
/// (DryRun-guarded). After the instance arms, the Bugzilla re-check
/// retires bug records the poll no longer lists (see
/// [`discover_bugwarden`]). Report-only: no posts, no review-state
/// changes, no filings. A failed search on one instance is recorded
/// on that instance and the run continues with the rest; a failure
/// to enumerate instances or to open/save the queue is returned to
/// the caller (main logs it and continues — the review queue is
/// sidecar state and must not break the update pipeline).
pub fn discover(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    forge_http: &dyn crate::http::HttpClient,
    queue: &mut Queue,
    dry_run: &DryRun,
    filing_url: &str,
) -> Result<DiscoveryReport, ReviewQueueError> {
    // A bare package name scopes nothing in the review queue:
    // scope needs a qualified `project/package` (OBS) or
    // `owner/repo` (Gitea/GitHub). Warn once when the
    // configured packages carry no qualified entry, instead
    // of silently watching nothing; the same derivation
    // banners in the UI (`Config::watch_scope_warning`).
    if let Some(warning) = config.watch_scope_warning() {
        eprintln!("warning: {warning}");
    }
    let scan = enumerate_instances()
        .map_err(|e| ReviewQueueError::new(format!("cannot enumerate geectl instances: {e}")))?;
    let (queued, unresolved_devel_packages) = queued_repositories(http, &scan, queue, filing_url);
    let mut queue = ReviewQueue::new(queue);
    let mut report = discover_with_scan(
        config,
        own_filings,
        http,
        forge_http,
        &mut queue,
        dry_run,
        scan,
        &queued,
        unresolved_devel_packages.is_empty(),
        crate::sources::env_token(crate::sources::bugwarden::API_KEY_ENV),
    )?;
    report.unresolved_devel_packages = unresolved_devel_packages;
    Ok(report)
}

/// Run discovery over an already-enumerated scan, so tests drive
/// the per-arm report construction (including skipped arms) without
/// touching the real geectl config or environment. The queue is
/// opened by the caller, before enumeration, so the lock is held
/// and the error precedence match `discover`'s original order.
/// A per-arm report: the fields discovery and refresh share, so
/// one driver runs the instance/arm loop for both.
pub(crate) trait ArmReport: Default {
    /// A report for an arm that could not run: the client build
    /// failed, or the arm was skipped (a misconfigured credential
    /// set). `error` names the failure; `skipped` marks the arm
    /// skipped before any work ran.
    fn failed(alias: String, url: String, backend: String, error: String, skipped: bool) -> Self;
    /// The API base the arm ran against (set by the driver after
    /// the per-arm work returns, which does not know it).
    fn set_url(&mut self, url: String);
    /// The arm's error, when it failed or was skipped.
    fn error(&self) -> Option<&str>;
}

impl ArmReport for InstanceReport {
    fn failed(alias: String, url: String, backend: String, error: String, skipped: bool) -> Self {
        InstanceReport {
            alias,
            url,
            backend,
            error: Some(error),
            skipped,
            ..InstanceReport::default()
        }
    }

    fn set_url(&mut self, url: String) {
        self.url = url;
    }

    fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

impl ArmReport for SignalInstanceReport {
    fn failed(alias: String, url: String, backend: String, error: String, skipped: bool) -> Self {
        SignalInstanceReport {
            alias,
            url,
            backend,
            error: Some(error),
            skipped,
            ..SignalInstanceReport::default()
        }
    }

    fn set_url(&mut self, url: String) {
        self.url = url;
    }

    fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

/// The summary a driver run produces: the per-arm reports plus
/// the per-arm totals.
pub(crate) trait ArmSummary<R: ArmReport>: Default {
    fn set_unscannable(&mut self, unscannable: Vec<(String, String)>);
    fn push_instance(&mut self, report: R);
    fn accumulate(&mut self, report: &R);
}

impl ArmSummary<InstanceReport> for DiscoveryReport {
    fn set_unscannable(&mut self, unscannable: Vec<(String, String)>) {
        self.unscannable = unscannable;
    }

    fn push_instance(&mut self, report: InstanceReport) {
        self.instances.push(report);
    }

    fn accumulate(&mut self, report: &InstanceReport) {
        self.discovered += report.in_scope;
        self.new_records += report.new_records;
        self.updated_records += report.updated_records;
        self.terminal_marked += report.terminal_marked;
        self.unresolved += report.unresolved;
    }
}

impl ArmSummary<SignalInstanceReport> for SignalReport {
    fn set_unscannable(&mut self, unscannable: Vec<(String, String)>) {
        self.unscannable = unscannable;
    }

    fn push_instance(&mut self, report: SignalInstanceReport) {
        self.instances.push(report);
    }

    fn accumulate(&mut self, report: &SignalInstanceReport) {
        self.refreshed += report.refreshed;
        self.failed += report.failed;
        self.skipped_out_of_scope += report.skipped_out_of_scope;
    }
}

/// Generate the `ArmReport` and `ArmSummary` impls for one review
/// stage: the per-arm `failed`/`set_url` pair and the summary's
/// `set_unscannable`/`push_instance` pair are identical for every
/// stage, and `accumulate` sums the listed counters — the same
/// names on both sides — plus the one renamed counter, the
/// summary's `skipped` from the instance's `skipped_other`. One
/// macro serves all four stages; only the type names and the
/// counter list vary. The field list is the accumulation: a
/// counter added to an instance report belongs here, or the
/// summary silently under-counts it.
macro_rules! review_stage_reports {
    ($summary:ident, $instance:ident, $($field:ident),* $(,)?) => {
        impl ArmReport for $instance {
            fn failed(
                alias: String,
                url: String,
                backend: String,
                error: String,
                skipped: bool,
            ) -> Self {
                $instance {
                    alias,
                    url,
                    backend,
                    error: Some(error),
                    skipped,
                    ..$instance::default()
                }
            }

            fn set_url(&mut self, url: String) {
                self.url = url;
            }

            fn error(&self) -> Option<&str> {
                self.error.as_deref()
            }
        }

        impl ArmSummary<$instance> for $summary {
            fn set_unscannable(&mut self, unscannable: Vec<(String, String)>) {
                self.unscannable = unscannable;
            }

            fn push_instance(&mut self, report: $instance) {
                self.instances.push(report);
            }

            fn accumulate(&mut self, report: &$instance) {
                $(self.$field += report.$field;)*
                self.skipped += report.skipped_other;
            }
        }
    };
}

/// The per-arm clients for one instance: the OBS
/// and Gitea clients from whatever arms have credentials,
/// mirroring `run_arms`. An arm without credentials yields None —
/// its leg reads UNKNOWN from the search error, never "nothing
/// pending". A client that fails to build logs loudly and yields
/// None, so the caller still sees the other arm. A struct, not a
/// 4-tuple: two trailing `Option<String>` errors invite reading one
/// as the other (an OBS error taken for a Gitea one).
pub(crate) struct InstanceClients<'a> {
    /// The OBS client, when the instance carries OBS credentials
    /// and the client built.
    pub obs: Option<SshObsClient<'a>>,
    /// The Gitea client, when the instance carries Gitea
    /// credentials and the client built.
    pub gitea: Option<GiteaClient<'a>>,
    /// The OBS client build error, when credentials were present
    /// but no client could be built.
    pub obs_error: Option<String>,
    /// The Gitea client build error, when credentials were present
    /// but no client could be built.
    pub gitea_error: Option<String>,
}

/// Build the forge client for one arm through the shared
/// instance-arm builder (`instances::build_arm_client`, the
/// same construction the daemon poll and watch health read):
/// only the missing-credentials adaptation differs here —
/// `Ok(None)` means the instance carries no credentials for
/// the arm, and its leg reads UNKNOWN from the search error,
/// never "nothing pending". Err means credentials were
/// present but the client failed to build. This function
/// logs nothing; failure handling differs at the call site.
pub(crate) fn build_arm_client<'a>(
    http: &'a dyn geectl::http::HttpClient,
    instance: &Instance,
    backend: PullRequestBackend,
) -> Result<Option<ArmClient<'a>>, String> {
    let forge = match backend {
        PullRequestBackend::Obs => ForgeKind::Obs,
        PullRequestBackend::Gitea => ForgeKind::Gitea,
    };
    match super::instances::build_arm_client(instance, forge, http) {
        Ok(client) => Ok(Some(client)),
        Err(ArmBuildError::MissingCredentials) => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

/// Build the OBS and Gitea clients for an instance. A client that
/// fails to build is None, and the build error is returned alongside
/// (not just logged): the status view warns in the view itself when
/// credentials are present but no client could be built, so a bad
/// instance URL never renders as a bare `0 row(s)` with no warning.
/// Both arms build through the shared instance-arm builder,
/// so this construction cannot drift from the daemon poll
/// or watch health.
pub(crate) fn instance_clients<'a>(
    http: &'a dyn geectl::http::HttpClient,
    instance: &Instance,
) -> InstanceClients<'a> {
    let mut clients = InstanceClients {
        obs: None,
        gitea: None,
        obs_error: None,
        gitea_error: None,
    };
    for backend in [PullRequestBackend::Obs, PullRequestBackend::Gitea] {
        match build_arm_client(http, instance, backend) {
            Ok(Some(ArmClient::Obs(obs))) => clients.obs = Some(obs),
            Ok(Some(ArmClient::Gitea(gitea))) => clients.gitea = Some(gitea),
            Ok(None) => {}
            Err(e) => {
                eprintln!(
                    "instance {}: {} client failed: {}",
                    strip_newlines(&instance.alias),
                    backend.as_str(),
                    strip_newlines(&e)
                );
                match backend {
                    PullRequestBackend::Obs => clients.obs_error = Some(e),
                    PullRequestBackend::Gitea => clients.gitea_error = Some(e),
                }
            }
        }
    }
    clients
}

/// Run one per-arm function over every instance arm: build the
/// client for the arm (or record the arm skipped/failed), run the
/// work, and fold the per-arm report into the summary. Shared by
/// discovery and signal refresh so the instance/arm loop lives in
/// one place.
pub(crate) fn run_arms<R, S>(
    http: &dyn geectl::http::HttpClient,
    scan: InstanceScan,
    config: &Config,
    own_filings: &[OwnFiling],
    queue: &mut ReviewQueue,
    dry_run: &DryRun,
    work: impl Fn(
        &dyn PullRequestSource,
        PullRequestBackend,
        &Instance,
        &Config,
        &[OwnFiling],
        &mut ReviewQueue,
        &DryRun,
    ) -> R,
) -> Result<S, ReviewQueueError>
where
    R: ArmReport,
    S: ArmSummary<R>,
{
    let InstanceScan {
        instances,
        unscannable,
    } = scan;
    let mut summary = S::default();
    // The arm reports carry the naming pair only; the scan's
    // identity fields stay with the scan's own consumers.
    summary.set_unscannable(
        unscannable
            .into_iter()
            .map(|entry| (entry.alias, entry.reason))
            .collect(),
    );
    for instance in &instances {
        for backend in [PullRequestBackend::Obs, PullRequestBackend::Gitea] {
            if crate::error::auth_rejection_noted() {
                break;
            }
            let credential_error = match backend {
                PullRequestBackend::Obs => instance.obs_error.clone(),
                PullRequestBackend::Gitea => instance.gitea_error.clone(),
            };
            let mut instance_report = match build_arm_client(http, instance, backend) {
                Ok(Some(ArmClient::Obs(obs))) => {
                    let client = SshPullRequestClient::new(Some(&obs), None);
                    work(
                        &client,
                        backend,
                        instance,
                        config,
                        own_filings,
                        queue,
                        dry_run,
                    )
                }
                Ok(Some(ArmClient::Gitea(gitea))) => {
                    let client = SshPullRequestClient::new(None, Some(&gitea));
                    work(
                        &client,
                        backend,
                        instance,
                        config,
                        own_filings,
                        queue,
                        dry_run,
                    )
                }
                Ok(None) => {
                    // No credentials for this arm. A real
                    // misconfiguration is named in the report so the
                    // skipped arm is never silent; the expected
                    // "never forwarded" refusal carries no error and
                    // stays silent.
                    if let Some(error) = credential_error {
                        summary.push_instance(R::failed(
                            instance.alias.clone(),
                            instance.url.clone(),
                            backend.as_str().to_string(),
                            error,
                            true,
                        ));
                    }
                    continue;
                }
                Err(e) => R::failed(
                    instance.alias.clone(),
                    instance.url.clone(),
                    backend.as_str().to_string(),
                    e,
                    false,
                ),
            };
            instance_report.set_url(instance.url.clone());
            if let Some(error) = instance_report.error() {
                crate::error::note_possible_auth_rejection(error);
            }
            summary.accumulate(&instance_report);
            summary.push_instance(instance_report);
        }
    }
    queue.save_and_flush(dry_run)?;
    Ok(summary)
}

/// After the instance arms, the Bugzilla re-check retires bug
/// records the poll no longer lists, and its report folds into
/// the summary (see [`discover_bugwarden`]).
#[allow(clippy::too_many_arguments)]
pub(crate) fn discover_with_scan(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    forge_http: &dyn crate::http::HttpClient,
    queue: &mut ReviewQueue,
    dry_run: &DryRun,
    scan: InstanceScan,
    queued_repositories: &BTreeSet<String>,
    queued_scope_complete: bool,
    api_key: Option<String>,
) -> Result<DiscoveryReport, ReviewQueueError> {
    let mut summary: DiscoveryReport = run_arms(
        http,
        scan,
        config,
        own_filings,
        queue,
        dry_run,
        |source, backend, instance, config, own_filings, queue, dry_run| {
            discover_on(
                source,
                backend,
                instance,
                config,
                own_filings,
                queue,
                dry_run,
                queued_repositories,
                queued_scope_complete,
            )
        },
    )?;
    // The Bugzilla re-check runs after the OBS/Gitea arms: it
    // retires bug records the poll no longer lists, on a fresh
    // by-id read, even when the poll truncated and the sweep never
    // ran. An unconfigured bugwarden runs no arm and folds in no
    // report.
    if let Some(bugwarden) = discover_bugwarden(forge_http, config, queue, dry_run, api_key)? {
        summary.accumulate(&bugwarden);
        summary.push_instance(bugwarden);
    }
    Ok(summary)
}

/// The outcome of a signal-refresh run across all instances.
#[derive(Debug, Default)]
pub struct SignalReport {
    pub instances: Vec<SignalInstanceReport>,
    pub unscannable: Vec<(String, String)>,
    /// Records whose snapshot was refreshed (including ones whose
    /// reads failed and were recorded as unknown).
    pub refreshed: usize,
    /// Records whose snapshot carries a failed read.
    pub failed: usize,
    /// Records whose fresh snapshot is out of scope (a retargeted
    /// submission): not stored.
    pub skipped_out_of_scope: usize,
    /// Queued package names whose devel name could not be resolved
    /// against the filing instance this run: the refresh scope may
    /// have skipped their records, so their snapshots stay stale
    /// and classification treats them as unproven. The discovery
    /// record of the same run already fails these packages closed
    /// on the same resolution, so this is surfaced, not re-gated.
    pub unresolved_devel_packages: Vec<String>,
}

/// The outcome of refreshing one instance on one backend.
#[derive(Debug, Default)]
pub struct SignalInstanceReport {
    pub alias: String,
    pub url: String,
    pub backend: String,
    pub refreshed: usize,
    pub failed: usize,
    /// Records whose fresh snapshot is out of scope (a retargeted
    /// submission): not stored, so the record keeps its last
    /// in-scope signals.
    pub skipped_out_of_scope: usize,
    /// The refresh itself failed (no records refreshed on this arm).
    pub error: Option<String>,
    /// The arm was skipped before any refresh ran (a misconfigured
    /// credential set).
    pub skipped: bool,
}

/// Read the signal snapshot for one record through `source`.
/// Never fails the run: every failed read is recorded as `unknown`
/// with the failure named in `read_errors`, so the item goes to the
/// human tier instead of being silently skipped. The
/// snapshot is the record's state at read time; a re-run re-reads
/// it. `freshness` is the per-run token (see `refresh_signals`):
/// every snapshot this read returns carries it, including unknown
/// ones, so classification can tell a snapshot this run read from
/// one an earlier run left behind.
/// The maintainer logins for a package's roles, groups expanded
/// to their members by the shared query (`expand_maintainer_logins`,
/// the same expansion `user_maintains_package` runs): a
/// group-member author is a maintainer here, not unknown. None on
/// a failed group read, the reason joining the read errors —
/// membership can only be proven, never disproven, so a failed
/// expansion reads unknown, never "not a maintainer". The group
/// list comes from the arm's shared directory, read once on first
/// need. The group members come from the arm's shared membership
/// cache, read once per group per run.
pub(crate) fn maintainer_logins(
    source: &dyn PullRequestSource,
    directory: &mut GroupDirectory<'_>,
    roles: Vec<NamedRole>,
    read_errors: &mut Vec<String>,
    memberships: &GroupMembershipCache,
) -> Option<BTreeSet<String>> {
    let groups = match directory.get() {
        Ok(groups) => groups,
        Err(reason) => {
            crate::error::note_possible_auth_rejection(reason);
            read_errors.push(reason.clone());
            return None;
        }
    };
    match expand_maintainer_logins(roles, groups, |group| {
        if crate::error::auth_rejection_noted() {
            return Err(crate::error::auth_guard_error());
        }
        memberships
            .members(source, group)
            .map(|members| members.into_iter().collect())
    }) {
        Ok(logins) => Some(logins),
        Err(e) => {
            crate::error::note_geectl_auth_rejection(&e);
            read_errors.push(format!("maintainer group expansion: {e}"));
            None
        }
    }
}

pub fn read_signals(
    source: &dyn PullRequestSource,
    record: &ReviewRecord,
    config: &Config,
    own_filings: &OwnFilingIdentities,
    freshness: &str,
    directory: &mut GroupDirectory<'_>,
    memberships: &GroupMembershipCache,
) -> SignalSnapshot {
    read_signals_prepared(
        source,
        record,
        &prepared_scopes(config),
        &config.downgrade_overrides,
        own_filings,
        freshness,
        directory,
        memberships,
    )
}

/// `read_signals` on watch scopes prepared once for the
/// refresh loop: the exclusion check asks per record, never
/// re-scanning the configured exclusions. The prepared
/// scopes and overrides ride flat, like the other drivers
/// here.
#[allow(clippy::too_many_arguments)]
pub(crate) fn read_signals_prepared(
    source: &dyn PullRequestSource,
    record: &ReviewRecord,
    scopes: &std::collections::HashMap<ForgeKind, PreparedWatchScope>,
    downgrade_overrides: &[DowngradeOverride],
    own_filings: &OwnFilingIdentities,
    freshness: &str,
    directory: &mut GroupDirectory<'_>,
    memberships: &GroupMembershipCache,
) -> SignalSnapshot {
    let reference: PullRequestRef = match record.reference.parse() {
        Ok(reference) => reference,
        Err(e) => {
            let mut snapshot = SignalSnapshot::unknown(vec![format!(
                "show: cannot parse stored review ref {:?}: {e}",
                record.reference
            )]);
            snapshot.freshness = freshness.to_string();
            return snapshot;
        }
    };
    let pr = match source.show(&reference) {
        Ok(pr) if !same_reference(&pr.reference, &reference) => {
            let mut snapshot = SignalSnapshot::unknown(vec![format!(
                "show: answer names {:?}, not the stored review ref {:?}",
                pr.reference, reference
            )]);
            snapshot.freshness = freshness.to_string();
            return snapshot;
        }
        Ok(pr) => pr,
        Err(e) => {
            crate::error::note_geectl_auth_rejection(&e);
            let mut snapshot = SignalSnapshot::unknown(vec![format!("show: {e}")]);
            snapshot.freshness = freshness.to_string();
            return snapshot;
        }
    };
    let mut read_errors: Vec<String> = Vec::new();

    // The unified pull-request view reads only the first action:
    // a request whose first action is a clean submit can hide a
    // second add_role, delete, or other-target action. Read the
    // raw request and fail closed unless every action is a
    // submit — anything else is unknown, never classified from
    // the first action's endpoints. A multi-action all-submit
    // request additionally reads geectl's per-action diffs and
    // binds every action to its exact target revision and
    // diff; a request whose diffs cannot bind every action
    // escalates whole the same way. The signals below then
    // aggregate over every action, never the first alone.
    // The raw OBS request, kept when it carries only submit
    // actions: the stamp-key inputs are captured from it
    // below, after the other signals are read.
    let mut obs_request: Option<Request> = None;
    let mut action_count = 1usize;
    let mut action_targets: Vec<String> = Vec::new();
    let mut diff_bindings: Vec<ActionDiffBinding> = Vec::new();
    let mut action_cve_ids: Vec<String> = Vec::new();
    if let PullRequestRef::Obs(id) = &reference {
        let action_error = match source.obs_request(*id) {
            Ok(request) => {
                action_targets = request
                    .actions
                    .iter()
                    .filter_map(obs_action_target_repository)
                    .collect();
                let types: Vec<&str> = request
                    .actions
                    .iter()
                    .map(|action| action.type_name())
                    .collect();
                if request.actions.is_empty() || types.iter().any(|t| *t != "submit") {
                    Some(format!(
                        "request carries {} action(s) ({}); only submit actions are supported",
                        request.actions.len(),
                        types.join(", ")
                    ))
                } else if request.actions.len() == 1 {
                    obs_request = Some(request);
                    None
                } else {
                    match source.action_diffs(&reference) {
                        Ok(diffs) => match action_diff_bindings(&request, &diffs) {
                            Ok((bindings, cves)) => {
                                action_count = request.actions.len();
                                diff_bindings = bindings;
                                action_cve_ids = cves;
                                obs_request = Some(request);
                                None
                            }
                            Err(reason) => Some(format!("action_diffs: {reason}")),
                        },
                        Err(e) => {
                            crate::error::note_geectl_auth_rejection(&e);
                            Some(format!("action_diffs: {e}"))
                        }
                    }
                }
            }
            Err(e) => {
                crate::error::note_geectl_auth_rejection(&e);
                Some(format!("obs_request: {e}"))
            }
        };
        if let Some(reason) = action_error {
            let mut snapshot = SignalSnapshot::unknown(vec![reason]);
            snapshot.freshness = freshness.to_string();
            snapshot.target_repository = pr.target.repository.clone();
            snapshot.target_branch = pr.target.branch.clone();
            // Preserve every action target through the
            // unknown snapshot: the gate must still candidate
            // this record for a later action's package.
            snapshot.action_count = action_targets.len().max(1);
            snapshot.action_targets = action_targets;
            return snapshot;
        }
    }

    let review = review_state(&pr);
    if let Some(reason) = &review.reason {
        read_errors.push(format!("review: {reason}"));
    }

    let diff = match source.diff(&reference) {
        Ok(text) => parse_diff(&text),
        Err(e) => {
            crate::error::note_geectl_auth_rejection(&e);
            read_errors.push(format!("diff: {e}"));
            DiffSignal::unknown(Some(e.to_string()))
        }
    };
    // CVE ids named by the title and description as well as the diff.
    // The diff list is already capped, but the title and description
    // each add up to MAX_CVE_IDS more: cap the combined list too.
    let mut cve_ids = diff.cve_ids.clone();
    let mut seen_cves: HashSet<String> = cve_ids.iter().cloned().collect();
    for found in cve_ids_in(&pr.title)
        .into_iter()
        .chain(cve_ids_in(&pr.description))
        .chain(action_cve_ids)
    {
        if cve_ids.len() >= MAX_CVE_IDS {
            break;
        }
        if seen_cves.insert(found.clone()) {
            cve_ids.push(found);
        }
    }
    cve_ids.sort();

    // A rejection noted by the diff read stops the snapshot:
    // build, maintainer, listing and validator reads would
    // present the same credential again within the record.
    // Their signals stay unknown with the guard as the reason.
    let build = match record.backend.as_str() {
        "obs" if crate::error::auth_rejection_noted() => {
            BuildSignal::unknown(Some(crate::error::auth_guard_error().to_string()))
        }
        "obs" => match &obs_request {
            Some(request) if request.actions.len() > 1 => {
                // Every action's build, worst-of: a failed or
                // unread later action must not hide behind the
                // first action's green.
                let signals = request
                    .actions
                    .iter()
                    .map(|action| match obs_action_endpoints(action) {
                        Ok((sp, spkg, _, tp, tpkg)) => {
                            let mut action_pr = pr.clone();
                            action_pr.source.repository = format!("{sp}/{spkg}");
                            action_pr.target.repository = format!("{tp}/{tpkg}");
                            build_signal(source, &action_pr)
                        }
                        Err(reason) => BuildSignal::unknown(Some(reason.to_string())),
                    })
                    .collect();
                aggregate_build_signals(signals)
            }
            _ => build_signal(source, &pr),
        },
        _ => BuildSignal::unknown(Some("Gitea pull requests are not built".to_string())),
    };
    // A failed OBS build read is named; the Gitea "not built" is
    // expected, not a failed read, so it is not counted as one.
    if record.backend == "obs" {
        if let Some(reason) = &build.reason {
            read_errors.push(format!("build: {reason}"));
        }
        if let Some(target_reason) = &build.target_reason {
            read_errors.push(format!("target_build: {target_reason}"));
        }
    }

    // An own filing is one freshcrab filed on this instance: the
    // filing identity AND the filing instance must match. The same
    // number on another OBS instance is another request entirely,
    // and a Gitea number without its repo and instance is not an
    // identity at all.
    let is_own = own_filings.matches(&reference, &record.instance_url);
    // The author maintains the target package when their login is
    // among its maintainers (OBS arm, via geectl's
    // `SshObsClient::maintainers`), groups expanded to their members
    // by the shared query (`maintainer_logins`, the same expansion
    // `user_maintains_package` runs): a group-member author reads
    // as a maintainer here too. Membership can only be proven,
    // never disproven: the list flattens persons and groups with
    // no discriminator, so an author matching no expanded login
    // reads as unknown, not as a non-maintainer. An empty list
    // proves no maintainer in the package/project ancestry the
    // owner search walks. Gitea has no such read here.
    // Every action's target, for a multi-action request: the
    // author maintains the submission only when they maintain
    // every target package; one proven non-maintainer target
    // reads false, anything unproven reads unknown.
    let target_repositories: Vec<String> = if diff_bindings.is_empty() {
        vec![pr.target.repository.clone()]
    } else {
        diff_bindings
            .iter()
            .map(|binding| binding.target_repository.clone())
            .collect()
    };
    let is_package_maintainer = match record.backend.as_str() {
        "obs" if crate::error::auth_rejection_noted() => {
            read_errors.push(format!("maintainers: {}", crate::error::auth_guard_error()));
            None
        }
        "obs" => {
            let mut verdicts: Vec<Option<bool>> = Vec::new();
            for repository in &target_repositories {
                if crate::error::auth_rejection_noted() {
                    verdicts.push(None);
                    continue;
                }
                verdicts.push(match split_repository(ForgeKind::Obs, repository) {
                    Some((target_project, target_package)) => {
                        match source.maintainers(target_project, target_package) {
                            Ok(maintainers) => {
                                if maintainers.is_empty() {
                                    Some(false)
                                } else {
                                    match maintainer_logins(
                                        source,
                                        directory,
                                        maintainers,
                                        &mut read_errors,
                                        memberships,
                                    ) {
                                        Some(logins) => {
                                            if logins.contains(pr.author.as_str()) {
                                                Some(true)
                                            } else {
                                                None
                                            }
                                        }
                                        None => None,
                                    }
                                }
                            }
                            Err(e) => {
                                crate::error::note_geectl_auth_rejection(&e);
                                read_errors.push(format!("maintainers: {e}"));
                                None
                            }
                        }
                    }
                    None => None,
                });
            }
            if verdicts.iter().all(|v| *v == Some(true)) {
                Some(true)
            } else if verdicts.contains(&Some(false)) {
                Some(false)
            } else {
                None
            }
        }
        _ => None,
    };
    let author = AuthorSignal {
        author: pr.author.clone(),
        is_own_filing: Some(is_own),
        is_package_maintainer,
        first_time_submitter: None,
    };

    // The package signal names the bound action — the watched
    // action discovery bound — else the first in-scope action,
    // so a multi-action request admitted on a later watched
    // action does not read as an earlier unwatched one;
    // exclusion itself is judged per action below.
    let chosen_target = record
        .binding
        .as_ref()
        .map(|binding| &binding.target_repository)
        .filter(|target| target_repositories.contains(target))
        .cloned()
        .or_else(|| {
            target_repositories
                .iter()
                .find(|repository| {
                    !is_maintenance_target(repository)
                        && scopes[&record_forge(record)].repository_in_scope(
                            repository,
                            Some(package_of_target(record_forge(record), repository)),
                        )
                })
                .cloned()
        })
        .or_else(|| {
            target_repositories
                .iter()
                .find(|repository| {
                    !is_maintenance_target(repository)
                        && !scopes[&record_forge(record)]
                            .excludes_name(package_of_target(record_forge(record), repository))
                })
                .cloned()
        })
        .unwrap_or_else(|| pr.target.repository.clone());
    let package_name = package_of_target(record_forge(record), &chosen_target);
    let package = PackageSignal {
        package: package_name.to_string(),
        // The exclusion match admission and the search plan
        // read (`Config::excludes_name`): folded on a folding
        // forge, exact on OBS, so the snapshot never records
        // not-excluded for a record admission excluded.
        // Excluded only when every action is excluded: one
        // watched action beside an excluded one is in scope,
        // judged per action like discovery admission.
        is_excluded: Some(target_repositories.iter().all(|repository| {
            scopes[&record_forge(record)]
                .excludes_name(package_of_target(record_forge(record), repository))
        })),
        is_core: None,
        is_security: Some(!cve_ids.is_empty()),
        cve_ids,
    };

    let server = ServerSignal {
        status: pr.status.as_str().to_string(),
        draft: pr.draft,
        mergeable: pr.mergeable,
    };

    // The OBS stamp-key inputs this refresh holds, or None
    // when they cannot be held exactly (see
    // `capture_obs_stamp_inputs`): a Gitea record, a link source
    // or target, a listing without a srcmd5 or a file without an
    // md5, or a failed listing read. Absent inputs defer the
    // record at the router, never a faked re-derivation.
    //
    // The source and target listings are each read once, here:
    // the stamp capture and the validator run grade the same
    // listings, so a move between the two reads can never leave
    // the stamp holding T1 while the validator grades T2.
    // One endpoint set and one listing pair per action, in
    // server order. A single-action request keeps the exact
    // reads it always made; a multi-action request reads
    // every action's source and target.
    let action_endpoints: Vec<Result<SubmitEndpoints, &'static str>> = obs_request
        .as_ref()
        .map(|request| {
            request
                .actions
                .iter()
                .map(obs_action_endpoints)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let submit_endpoints = action_endpoints.first().cloned();
    let read_listing = |project: &str, package: &str, rev: Option<&str>| {
        if crate::error::auth_rejection_noted() {
            Err(crate::error::auth_guard_error())
        } else {
            let listing = source.list_files(project, package, rev);
            if let Err(e) = &listing {
                crate::error::note_geectl_auth_rejection(e);
            }
            listing
        }
    };
    // Sequential, never parallel presentations: a rejection
    // on one listing must not let the next present the same
    // credential.
    let action_listings: Vec<(
        Result<DirectoryListing, GeectlError>,
        Result<DirectoryListing, GeectlError>,
    )> = action_endpoints
        .iter()
        .filter_map(|endpoints| endpoints.as_ref().ok())
        .map(
            |(source_project, source_package, source_rev, target_project, target_package)| {
                let source_listing =
                    read_listing(source_project, source_package, source_rev.as_deref());
                let target_listing = read_listing(target_project, target_package, None);
                (source_listing, target_listing)
            },
        )
        .collect();
    let submit_listings = action_listings.first();
    // Stamp inputs are a single-submit surface: a
    // multi-action request holds none, so the router defers
    // it rather than routing on a first-action key.
    let stamp_inputs = match (&obs_request, submit_listings) {
        (Some(request), Some((source_listing, target_listing))) if request.actions.len() == 1 => {
            capture_obs_stamp_inputs(source_listing, target_listing, request)
        }
        _ => None,
    };

    // The validator registry run over the submission's file sets
    // (leaf 3): an OBS record with a single submit action reads
    // the source at the reviewed rev and the target at current
    // and carries the run's signal; a Gitea record carries
    // `not-applicable` — no validator run exists for it, so it
    // matches no validator rule. A record that never reached the
    // single-submit check never ran, and stays `unknown` by the
    // default arm.
    let validator = match (&reference, &obs_request, submit_listings) {
        (PullRequestRef::Obs(_), Some(_), Some(_)) if crate::error::auth_rejection_noted() => {
            ValidatorSignal::unknown(Some(crate::error::auth_guard_error().to_string()))
        }
        (PullRequestRef::Obs(_), Some(request), Some(_)) if request.actions.len() > 1 => {
            // Every action graded, worst-of: an error or an
            // ungraded later action must not hide behind the
            // first action's clean run.
            if action_listings.len() != request.actions.len() {
                ValidatorSignal::unknown(Some(
                    "a multi-action request carries an action with no readable endpoints"
                        .to_string(),
                ))
            } else {
                let signals = request
                    .actions
                    .iter()
                    .zip(action_listings.iter())
                    .map(|(action, (source_listing, target_listing))| {
                        let mut single = request.clone();
                        single.actions = vec![action.clone()];
                        single.action_diffs = Vec::new();
                        read_validator_signal(
                            source,
                            &single,
                            source_listing,
                            target_listing,
                            downgrade_overrides,
                            &mut read_errors,
                        )
                    })
                    .collect();
                aggregate_validator_signals(signals)
            }
        }
        (PullRequestRef::Obs(_), Some(request), Some((source_listing, target_listing))) => {
            read_validator_signal(
                source,
                request,
                source_listing,
                target_listing,
                downgrade_overrides,
                &mut read_errors,
            )
        }
        (PullRequestRef::Obs(_), Some(_), None) => {
            // No endpoints, so no listings were read: the reason
            // is the one the endpoint derivation gave — a
            // multi-action or non-submit request is not a
            // targetless submit. The fallback never fires: the
            // request is present in this arm, so the endpoints
            // were derived, and the listings are `None` only
            // when that derivation errored — the error is always
            // present. It names the targetless case as the
            // defensive value.
            let reason = submit_endpoints
                .as_ref()
                .and_then(|endpoints| endpoints.as_ref().err().copied())
                .unwrap_or(NO_TARGET_PROJECT);
            ValidatorSignal::unknown(Some(reason.to_string()))
        }
        (PullRequestRef::Gitea { .. }, _, _) => ValidatorSignal::not_applicable(),
        _ => ValidatorSignal::default(),
    };

    SignalSnapshot {
        read_at: now_iso(),
        freshness: freshness.to_string(),
        target_repository: if diff_bindings.is_empty() {
            pr.target.repository.clone()
        } else {
            chosen_target
        },
        target_branch: pr.target.branch.clone(),
        build,
        review,
        diff,
        author,
        package,
        server,
        validator,
        read_errors,
        stamp_inputs,
        action_count,
        action_diffs: diff_bindings,
        action_targets,
    }
}

/// Refresh the signal snapshots for every non-terminal record, on
/// every run: read the signals for each record through the
/// per-instance client, record the snapshot on the record, and
/// save the review queue (DryRun-guarded). Report-only: no posts,
/// no review-state changes, no filings. A failed read on one
/// record is recorded as `unknown` on that record and the run
/// continues with the rest; a failure to enumerate instances or to
/// open/save the queue is returned to the caller (main logs it and
/// continues — the review queue is sidecar state and must not
/// break the update pipeline).
/// The per-run freshness token: unique to this run (process id
/// plus the nanosecond clock), so a snapshot a run read carries
/// the token of its own run and classification can tell it from a
/// snapshot an earlier run left behind. One token per run, shared
/// by the refresh and the classification of that run.
pub fn freshness_token() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("run-{}-{nanos}", std::process::id())
}

#[allow(clippy::too_many_arguments)]
pub fn refresh_signals(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut Queue,
    dry_run: &DryRun,
    freshness: &str,
    now: u64,
    filing_url: &str,
) -> Result<SignalReport, ReviewQueueError> {
    let scan = enumerate_instances()
        .map_err(|e| ReviewQueueError::new(format!("cannot enumerate geectl instances: {e}")))?;
    let (queued, unresolved_devel_packages) = queued_repositories(http, &scan, queue, filing_url);
    let mut queue = ReviewQueue::new(queue);
    let mut report = refresh_with_scan(
        config,
        own_filings,
        http,
        &mut queue,
        dry_run,
        scan,
        &queued,
        freshness,
        now,
    )?;
    report.unresolved_devel_packages = unresolved_devel_packages;
    Ok(report)
}

/// Run the refresh over an already-enumerated scan, so tests drive
/// the per-arm report construction without touching the real geectl
/// config or environment.
//
// The arm drivers take their inputs flat, like the other drivers
// here; the clock pushes this one past clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub(crate) fn refresh_with_scan(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut ReviewQueue,
    dry_run: &DryRun,
    scan: InstanceScan,
    queued_repositories: &BTreeSet<String>,
    freshness: &str,
    now: u64,
) -> Result<SignalReport, ReviewQueueError> {
    run_arms(
        http,
        scan,
        config,
        own_filings,
        queue,
        dry_run,
        |source, backend, instance, config, own_filings, queue, dry_run| {
            refresh_on(
                source,
                backend,
                instance,
                config,
                own_filings,
                freshness,
                queue,
                dry_run,
                now,
                queued_repositories,
            )
        },
    )
}

/// Refresh the snapshots for the non-terminal records on one
/// instance arm. Terminal records are skipped: their refs left the
/// server, so there is nothing to read. A failed read is recorded
/// as `unknown` on the record (never green) and counted, and the
/// refresh continues with the next record. A fresh snapshot whose
/// target is out of scope (the submission retargeted) is not
/// stored: the record keeps its last in-scope signals, except the
/// held stamp inputs, which are blanked so the router cannot route
/// fix work on them — a retargeted submission never carries fresh
/// signals for a target the queue no longer watches, and its stale
/// inputs never route fix work. A server-confirmed own filing
/// starts the 24h self-filed cooldown (`record_self_filed`): the
/// reviewer does not act on its own submissions for a day. Once
/// only — re-arming on every refresh would make the cooldown
/// never expire — and only on a snapshot that actually refreshed,
/// so a failed read never arms anything.
//
// The arm drivers take their inputs flat, like the other drivers
// here; the freshness token and the budget push this one past
// clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub(crate) fn refresh_on(
    source: &dyn PullRequestSource,
    backend: PullRequestBackend,
    instance: &Instance,
    config: &Config,
    own_filings: &[OwnFiling],
    freshness: &str,
    queue: &mut ReviewQueue,
    dry_run: &DryRun,
    now: u64,
    queued_repositories: &BTreeSet<String>,
) -> SignalInstanceReport {
    let instance_alias = &instance.alias;
    let own_filing_identities = OwnFilingIdentities::prepare(own_filings);
    // The acting scope, prepared once: the refresh scope
    // check reads its bound-work predicate, so a bound-work
    // record discovery kept still refreshes its snapshot.
    let action_scope = PreparedReviewActionScope::new(config, queue.store.entries());
    let mut report = SignalInstanceReport {
        alias: instance_alias.to_string(),
        backend: backend.as_str().to_string(),
        ..SignalInstanceReport::default()
    };
    let targets: Vec<ReviewRecord> = queue
        .entries()
        .iter()
        .filter(|r| {
            r.instance == *instance_alias && r.backend == backend.as_str() && r.status != "terminal"
        })
        .cloned()
        .collect();
    // The group directory, read once on first need and shared by
    // every signal read on the arm, instead of re-read per record.
    let mut directory = GroupDirectory::new(source);
    // The group memberships, read once per group per run and shared
    // by every signal read on the arm, like the group directory.
    let memberships = GroupMembershipCache::new();
    for mut record in targets {
        if crate::error::auth_rejection_noted() {
            break;
        }
        // A legacy record carries no instance URL: stamp the
        // arm's URL on the owned record so the own-filing check
        // reads it, instead of misclassifying own filings as
        // third-party until discovery re-saves the record.
        if record.instance_url.is_empty() {
            record.instance_url = instance.url.clone();
        }
        let snapshot = read_signals_prepared(
            source,
            &record,
            &action_scope.scopes,
            &config.downgrade_overrides,
            &own_filing_identities,
            freshness,
            &mut directory,
            &memberships,
        );
        if !snapshot.target_repository.is_empty()
            && let Ok(reference) = record.reference.parse::<PullRequestRef>()
            && !std::iter::once(&snapshot.target_repository)
                .chain(
                    snapshot
                        .action_diffs
                        .iter()
                        .map(|binding| &binding.target_repository),
                )
                // The stored binding is stale beside fresh
                // per-action bindings (see the acting scope):
                // it only proves scope when the snapshot bound
                // no actions, as on an unknown multi-action
                // snapshot discovered on a later watched action.
                .chain(
                    record
                        .binding
                        .iter()
                        .filter(|_| snapshot.action_diffs.is_empty())
                        .map(|binding| &binding.target_repository),
                )
                .any(|target| {
                    in_scope(
                        target,
                        &snapshot.target_branch,
                        &reference,
                        &action_scope,
                        &own_filing_identities,
                        &instance.url,
                        queued_repositories,
                    )
                })
        {
            report.skipped_out_of_scope += 1;
            // The record retargeted out of scope: its last
            // in-scope held stamp inputs no longer describe
            // watched content, so blank them — otherwise the
            // router would re-derive the recorded key from
            // stale inputs and route fix work for a
            // submission the queue no longer watches. The
            // other stored signals stay: the fresh snapshot
            // is never stored for an out-of-scope target.
            if let Some(stored) = record
                .signal_snapshot
                .as_ref()
                .and_then(|value| serde_json::from_value::<SignalSnapshot>(value.clone()).ok())
                .filter(|snapshot| snapshot.stamp_inputs.is_some())
            {
                let mut blanked = stored;
                blanked.stamp_inputs = None;
                if let Ok(json) = serde_json::to_value(&blanked) {
                    queue.set_signal_snapshot(instance_alias, &record.reference, json);
                }
            }
            continue;
        }
        for read_error in &snapshot.read_errors {
            crate::error::note_possible_auth_rejection(read_error);
        }
        let failed = !snapshot.read_errors.is_empty();
        let json = match serde_json::to_value(&snapshot) {
            Ok(json) => json,
            Err(e) => {
                eprintln!(
                    "warning: cannot serialize signal snapshot for {} on {instance_alias}: {e}; leaving it as is",
                    record.reference
                );
                report.failed += 1;
                continue;
            }
        };
        if queue.set_signal_snapshot(instance_alias, &record.reference, json) {
            report.refreshed += 1;
            if failed {
                report.failed += 1;
            }
            // A server-confirmed own filing starts the 24h
            // self-filed cooldown, once only: without the guard a
            // re-arm on every refresh would make the cooldown
            // never expire. The snapshot read is the authority —
            // a failed own-filing read leaves `is_own_filing`
            // unknown, never `true` — so a failed read arms
            // nothing, and an out-of-scope snapshot never reaches
            // here at all.
            if snapshot.author.is_own_filing == Some(true) && !record.self_filed {
                // Detection only: the filing exists on the server,
                // so the cooldown starts — but the recorded
                // forward verdict is not spent, so it stays.
                queue.record_self_filed_detected(instance_alias, &record.reference, now, dry_run);
            }
        }
    }
    report
}

/// The outcome of a reconcile pass over the parked records.
#[derive(Debug, Default)]
pub struct ReconcileReport {
    pub instances: Vec<ReconcileInstanceReport>,
    pub unscannable: Vec<(String, String)>,
    /// Parked records whose follow-up write the re-read proved
    /// landed: the action is recorded and the intent cleared.
    pub landed: usize,
    /// Parked records whose follow-up write the re-read proved
    /// absent: the intent is cleared and the record requeues.
    pub requeued: usize,
    /// Parked records the re-read could not prove landed or
    /// absent: they stay parked for a human.
    pub inconclusive: usize,
    /// Parked records skipped because the forge answered nothing
    /// (a connection-level read failure): not a park, retried
    /// next cycle.
    pub skipped_down: usize,
    /// Records whose outcome was planned in dry-run, not applied.
    pub planned: usize,
}

/// The outcome of reconciling one instance on one backend.
#[derive(Debug, Default)]
pub struct ReconcileInstanceReport {
    pub alias: String,
    pub url: String,
    pub backend: String,
    pub landed: usize,
    pub requeued: usize,
    pub inconclusive: usize,
    pub skipped_down: usize,
    pub planned: usize,
    /// The reconcile itself failed (no records reconciled on this arm).
    pub error: Option<String>,
    /// The arm was skipped before any reconcile ran (a misconfigured
    /// credential set).
    pub skipped: bool,
}

impl ArmReport for ReconcileInstanceReport {
    fn failed(alias: String, url: String, backend: String, error: String, skipped: bool) -> Self {
        ReconcileInstanceReport {
            alias,
            url,
            backend,
            error: Some(error),
            skipped,
            ..ReconcileInstanceReport::default()
        }
    }

    fn set_url(&mut self, url: String) {
        self.url = url;
    }

    fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

impl ArmSummary<ReconcileInstanceReport> for ReconcileReport {
    fn set_unscannable(&mut self, unscannable: Vec<(String, String)>) {
        self.unscannable = unscannable;
    }

    fn push_instance(&mut self, report: ReconcileInstanceReport) {
        self.instances.push(report);
    }

    fn accumulate(&mut self, report: &ReconcileInstanceReport) {
        self.landed += report.landed;
        self.requeued += report.requeued;
        self.inconclusive += report.inconclusive;
        self.skipped_down += report.skipped_down;
        self.planned += report.planned;
    }
}

/// Reconcile the parked records whose follow-up intent is
/// unreconciled: a daemon-cycle pass over parked
/// records whose forge is readable, re-reading the server for the
/// intent's refs and applying the three outcomes. The pass only
/// reads; it writes nothing to the forge. Landed records the
/// action and clears the intent; provably absent clears the intent
/// and requeues; inconclusive stays parked. A forge that answers
/// nothing skips the item until it returns (a down-forge skip,
/// not a park). The pass reconciles review-side parks only.
/// The pass runs in the cycle before dispatch, after the acting
/// review stages, so a requeued record re-classifies next cycle.
pub fn reconcile_parked(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut Queue,
    dry_run: &DryRun,
) -> Result<ReconcileReport, ReviewQueueError> {
    // The pass continues the follow-up stage: it runs only when
    // that stage is ready — stage off or `report_only` skips it,
    // a misordered stage errors — so it never records reviewer
    // actions while the stage it continues is suppressed.
    if !review_stage_ready(config, ReviewStage::FollowUp)? {
        return Ok(ReconcileReport::default());
    }
    let mut queue = ReviewQueue::new(queue);
    let scan = enumerate_instances()
        .map_err(|e| ReviewQueueError::new(format!("cannot enumerate geectl instances: {e}")))?;
    reconcile_with_scan(config, own_filings, http, &mut queue, dry_run, scan)
}

/// Run the reconcile pass over an already-enumerated scan, so tests
/// drive the per-arm report construction without touching the real
/// geectl config or environment.
pub(crate) fn reconcile_with_scan(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut ReviewQueue,
    dry_run: &DryRun,
    scan: InstanceScan,
) -> Result<ReconcileReport, ReviewQueueError> {
    run_arms(
        http,
        scan,
        config,
        own_filings,
        queue,
        dry_run,
        |source, backend, instance, config, own_filings, queue, dry_run| {
            reconcile_on(
                source,
                backend,
                instance,
                config,
                own_filings,
                queue,
                dry_run,
            )
        },
    )
}
