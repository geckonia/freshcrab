use super::*;

/// Validate the `priority_overrides` value at config load: every
/// entry is `handle:priority` (see `PriorityOverride`) — the
/// priority word after the LAST colon, so a review ref carrying
/// colons (`obs:123`, `gitea:owner/repo#1`) still parses. The
/// handle must be non-empty with no whitespace; the word must be
/// `security` | `hotfix` | `routine`. Duplicate handles are
/// dropped, first-seen wins (like `forges`).
pub(crate) fn validate_priority_overrides(
    overrides: Vec<String>,
) -> Result<Vec<PriorityOverride>, ConfigError> {
    let mut entries: Vec<PriorityOverride> = Vec::new();
    // Seen handle identities: first-seen wins, decided by set
    // membership instead of re-folding every kept handle.
    let mut seen: HashSet<String> = HashSet::new();
    for entry in &overrides {
        let (handle, word) = match entry.rsplit_once(':') {
            Some((handle, word)) => (handle, word),
            None => {
                return Err(ConfigError(format!(
                    "invalid priority_overrides entry {shown:?}: expected 'handle:priority'",
                    shown = shown_config_label(entry)
                )));
            }
        };
        if !valid_override_handle(handle) {
            return Err(ConfigError(format!(
                "invalid priority_overrides entry {shown:?}: the handle must be non-empty with no whitespace",
                shown = shown_config_label(entry)
            )));
        }
        let Some(priority) = Priority::parse(word) else {
            return Err(ConfigError(format!(
                "invalid priority_overrides entry {shown:?}: expected a priority of security, hotfix, or routine",
                shown = shown_config_label(entry)
            )));
        };
        let override_entry = PriorityOverride {
            handle: handle.to_string(),
            priority,
        };
        if seen.insert(identity_reference(&override_entry.handle)) {
            entries.push(override_entry);
        }
    }
    Ok(entries)
}

/// Validate the `downgrade_overrides` value at config load:
/// every entry is
/// `package@target-project filed-evr over target-evr by who -- reason`
/// (see `DowngradeOverride`). Every field is required and the
/// reason must be non-empty: an override without its audit
/// record is a config error, never a silent allow. Both EVRs
/// must spell a judgeable EVR and the filed one must actually
/// be older than the target — an entry naming no downgrade is
/// stale or typo'd and fails load instead of sitting armed
/// or silently never applying. A duplicate entry (same
/// package, target, and EVR pair) fails the same way.
pub(crate) fn validate_downgrade_overrides(
    overrides: Vec<String>,
) -> Result<Vec<DowngradeOverride>, ConfigError> {
    let mut entries: Vec<DowngradeOverride> = Vec::new();
    for entry in &overrides {
        let shown_entry = shown_config_label(entry);
        let invalid = |why: &str| {
            ConfigError(format!(
                "invalid downgrade_overrides entry {shown_entry:?}: {why}; expected 'package@target-project filed-evr over target-evr by who -- reason'"
            ))
        };
        let (head, reason) = entry
            .split_once(" -- ")
            .ok_or_else(|| invalid("the reason after ' -- ' is required"))?;
        let reason = reason.trim();
        if reason.is_empty() {
            return Err(invalid("the reason must be non-empty"));
        }
        let fields: Vec<&str> = head.split_whitespace().collect();
        let [binding, filed_evr, over, target_evr, by, decided_by] = fields.as_slice() else {
            return Err(invalid("expected exactly six fields before ' -- '"));
        };
        if *over != "over" || *by != "by" {
            return Err(invalid("expected 'filed-evr over target-evr by who'"));
        }
        let (package, target_project) = binding
            .rsplit_once('@')
            .ok_or_else(|| invalid("expected 'package@target-project'"))?;
        if !valid_obs_name(package) {
            return Err(invalid("the package must be a valid OBS package name"));
        }
        if target_project.is_empty() || !target_project.split(':').all(valid_obs_name) {
            return Err(invalid("the target project is not a project name"));
        }
        if decided_by.is_empty()
            || !decided_by
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        {
            return Err(invalid("the decider must be a plain handle"));
        }
        let filed = parse_override_evr(filed_evr)
            .ok_or_else(|| invalid("the filed EVR must spell [epoch:]version[-release]"))?;
        let target = parse_override_evr(target_evr)
            .ok_or_else(|| invalid("the target EVR must spell [epoch:]version[-release]"))?;
        // A downgrade, or the epoch-bump sibling: EVR newer by
        // epoch while the version goes backwards. The
        // full-EVR judgement passes the sibling, so its entry
        // authorizes nothing; it still loads, so a decision
        // recorded before that judgement landed does not
        // break config load on upgrade. Anything else names
        // no refusal and fails load.
        let version_lower = crate::version::compare_versions(&filed.version, &target.version)
            == std::cmp::Ordering::Less;
        if filed.compare(&target) != Some(std::cmp::Ordering::Less) && !version_lower {
            return Err(invalid(
                "the filed EVR is not older than the target EVR, so the entry names no downgrade",
            ));
        }
        let override_entry = DowngradeOverride {
            package: package.to_string(),
            target_project: target_project.to_string(),
            filed_evr: filed.to_string(),
            target_evr: target.to_string(),
            decided_by: decided_by.to_string(),
            reason: reason.to_string(),
        };
        if entries.iter().any(|other: &DowngradeOverride| {
            other.package == override_entry.package
                && other.target_project == override_entry.target_project
                && other.filed_evr == override_entry.filed_evr
                && other.target_evr == override_entry.target_evr
        }) {
            return Err(invalid("duplicate entry for the same downgrade"));
        }
        entries.push(override_entry);
    }
    Ok(entries)
}

/// One EVR spelling from a `downgrade_overrides` entry, read
/// through the spec EVR reader so the stored spelling
/// is its canonical spelling: `[epoch:]version[-release]`. The
/// release may be concrete, the build-counter placeholder,
/// any malformed spelling verbatim (it decides nothing when
/// epoch or version already decides), ambiguous — spelled
/// `version-?` — or absent, spelled plain `version`. A
/// literal all-`?` release carries one extra `?` in the
/// entry (`version-??` is a literal `Release: ?`), so the
/// ambiguous and literal spellings never collide. A leading
/// `0:` epoch canonicalizes
/// away. `None` for anything else — the entry then fails
/// config load.
pub(crate) fn parse_override_evr(spelling: &str) -> Option<crate::version::SpecEvr> {
    // Epoch only when the prefix is digits: a malformed
    // release may carry ':' itself (`%(echo:1)`). Version
    // carries no '-', so the first '-' splits the release,
    // which may carry '-' too (`%(echo-1)`).
    let (epoch, rest) = match spelling.split_once(':') {
        Some((epoch, rest)) if !epoch.is_empty() && epoch.chars().all(|c| c.is_ascii_digit()) => {
            (Some(epoch), rest)
        }
        _ => (None, spelling),
    };
    let (version, release) = match rest.split_once('-') {
        Some((version, release)) => (version, Some(release)),
        None => (rest, None),
    };
    if let Some(release) = release
        && !release.is_empty()
        && release.chars().all(|c| c == '?')
    {
        // An ambiguous release spells `version-?`
        // and an absent one as plain `version`: distinct
        // spellings, distinct entries. Two or more `?` is the
        // escaped literal all-`?` release, one `?` shorter.
        let mut evr = parse_override_evr(&match epoch {
            Some(epoch) => format!("{epoch}:{version}"),
            None => version.to_string(),
        })?;
        evr.release = if release.len() == 1 {
            crate::version::SpecRelease::Ambiguous
        } else {
            crate::version::SpecRelease::Malformed("?".repeat(release.len() - 1))
        };
        return Some(evr);
    }
    let mut spec = String::from("Name: override\n");
    if let Some(epoch) = epoch {
        spec.push_str(&format!("Epoch: {epoch}\n"));
    }
    spec.push_str(&format!("Version: {version}\n"));
    if let Some(release) = release {
        spec.push_str(&format!("Release: {release}\n"));
    }
    let evr = crate::version::parse_spec_evr(&spec).ok()?;
    if matches!(evr.release, crate::version::SpecRelease::Ambiguous) {
        return None;
    }
    // The round trip must reproduce the canonical spelling
    // (leading-zero epoch dropped): a version the reader
    // rewrites is not a spelling a judgement will ever print,
    // so the entry could never match and must not load.
    let canonical = match epoch {
        Some(epoch) => {
            let epoch = epoch.trim_start_matches('0');
            if epoch.is_empty() {
                rest.to_string()
            } else {
                format!("{epoch}:{rest}")
            }
        }
        None => spelling.to_string(),
    };
    (evr.to_string() == canonical).then_some(evr)
}

/// The known keys of one `package_overrides:` entry.
pub(crate) const OVERRIDE_KEYS: &[&str] = &[
    "track",
    "pin",
    "lockstep_with",
    "skip",
    "source_binaries_allow",
    "soname_removal_allow",
];

/// The known keys of a `track:` map. `subdirectory` is known
/// but unsupported — `parse_track` rejects it outright, so a
/// config asking for it fails loudly instead of loading as if
/// the field did not exist.
pub(crate) const TRACK_KEYS: &[&str] = &[
    "registry",
    "forge",
    "repo",
    "tag_prefix",
    "tag_regex",
    "subdirectory",
];

/// The collectors a `track registry:` may name, exactly as
/// `Collector::name` reports them. Repology, Anitya and
/// Distrowatch run for every package. PyPI, npm and crates.io
/// normally run only when the spec's `Source0:` names one, but a
/// package whose `Source0:` is a local service-generated tarball
/// — a `_service` tar_scm package — names no registry in the
/// spec, so the track is how the operator names the registry
/// that supplies its candidate; the watcher then runs that
/// collector by package name. A track naming a different
/// registry than `Source0:` routes around it.
pub(crate) const TRACK_REGISTRIES: &[&str] =
    &["repology", "anitya", "pypi", "npm", "crates", "distrowatch"];

/// Validate the `package_overrides` section at config load: one
/// override per package, each a mapping of the known override
/// keys (see `PackageOverride`). Unknown override or track keys
/// fail; a `track` field the watcher cannot honour
/// (`subdirectory`) fails with its own message, never silently.
/// `lockstep_with` is checked in a second pass, once every
/// override is known: the partner must be a valid package name,
/// not the package itself, not excluded, not skipped, and — when
/// `packages` names the watch list — a member of it. The
/// overridden package itself gets the same membership check in
/// that pass, so a typo'd override name fails load instead of
/// silently never applying. With an empty `packages` list the
/// load cannot know the Factory list, so any valid name passes
/// and a partner with no surviving entry in the sweep notes at runtime.
pub(crate) fn validate_package_overrides(
    map: &yaml_serde::Mapping,
    packages: &[String],
    exclusions: &[String],
) -> Result<Vec<PackageOverride>, ConfigError> {
    let Some(section) = map.get("package_overrides") else {
        return Ok(Vec::new());
    };
    if matches!(section, yaml_serde::Value::Null) {
        return Ok(Vec::new());
    }
    let yaml_serde::Value::Mapping(section) = section else {
        return Err(ConfigError(
            "package_overrides: expected a section".to_string(),
        ));
    };
    let mut overrides: Vec<PackageOverride> = Vec::new();
    for (key, value) in section {
        let package = key_as_str(key);
        if !valid_bare_package_name(&package) {
            return Err(ConfigError(format!(
                "package_overrides {shown:?}: expected a valid OBS package name",
                shown = shown_config_label(&package)
            )));
        }
        let shown_package = shown_config_label(&package);
        let yaml_serde::Value::Mapping(override_map) = value else {
            return Err(ConfigError(format!(
                "package_overrides {shown_package}: expected an override mapping"
            )));
        };
        check_unknown_keys(
            override_map,
            OVERRIDE_KEYS,
            &format!("package_overrides {shown_package}"),
            &[],
        )?;
        let track = parse_track(&package, override_map.get("track"))?;
        let pin = match override_map.get("pin") {
            None => None,
            Some(value) => Some(require_pin(&package, value)?),
        };
        let lockstep_with = match override_map.get("lockstep_with") {
            None => None,
            Some(yaml_serde::Value::String(s)) => {
                let partner = s.trim();
                if !valid_bare_package_name(partner) {
                    return Err(ConfigError(format!(
                        "package_overrides {shown_package} lockstep_with: expected a valid OBS package name, got {shown:?}",
                        shown = shown_config_label(s)
                    )));
                }
                Some(partner.to_string())
            }
            Some(_) => {
                return Err(ConfigError(format!(
                    "package_overrides {shown_package} lockstep_with: expected a string"
                )));
            }
        };
        if let Some(partner) = &lockstep_with
            && partner == &package
        {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} lockstep_with: a package cannot lockstep with itself"
            )));
        }
        let skip = match override_map.get("skip") {
            None => None,
            Some(yaml_serde::Value::String(s)) => {
                let reason = s.trim();
                if reason.is_empty() {
                    return Err(ConfigError(format!(
                        "package_overrides {shown_package} skip: the reason must be non-empty"
                    )));
                }
                Some(reason.to_string())
            }
            Some(_) => {
                return Err(ConfigError(format!(
                    "package_overrides {shown_package} skip: expected a string"
                )));
            }
        };
        let source_binaries_allow =
            require_source_binaries_allow(&package, override_map.get("source_binaries_allow"))?;
        let soname_removal_allow =
            require_soname_removal_allow(&package, override_map.get("soname_removal_allow"))?;
        if track.is_none()
            && pin.is_none()
            && lockstep_with.is_none()
            && skip.is_none()
            && source_binaries_allow.is_empty()
            && soname_removal_allow.is_empty()
        {
            return Err(ConfigError(format!(
                "package_overrides {shown_package}: the override names no field (pin, track, lockstep_with, skip, source_binaries_allow, or soname_removal_allow)"
            )));
        }
        overrides.push(PackageOverride {
            package,
            track,
            pin,
            lockstep_with,
            skip,
            source_binaries_allow,
            soname_removal_allow,
        });
    }
    // Membership prepared once: the checks below ask per
    // override, never re-scanning the configured lists.
    let excluded: HashSet<&str> = exclusions.iter().map(String::as_str).collect();
    let watched: HashSet<&str> = packages.iter().map(String::as_str).collect();
    let skipped: HashSet<&str> = overrides
        .iter()
        .filter(|other| other.skip.is_some())
        .map(|other| other.package.as_str())
        .collect();
    for entry in &overrides {
        // The overridden package itself must not be excluded: an
        // excluded package never yields a candidate (watched() is
        // false for exclusions), so the override would load fine
        // and silently never apply — the same failure mode the
        // lockstep-partner check below rejects.
        if excluded.contains(entry.package.as_str()) {
            return Err(ConfigError(format!(
                "package_overrides {}: package is excluded and can never yield a candidate",
                shown_config_label(&entry.package)
            )));
        }
        // The overridden package itself must be watched when the
        // list names one: a typo'd name (say `ffmpeg4:` for
        // `ffmpeg-4:`) would otherwise load fine and silently
        // never apply, leaving the package queued or bumped as if
        // unprotected. Same rule as the lockstep partner below.
        if !packages.is_empty() && !watched.contains(entry.package.as_str()) {
            return Err(ConfigError(format!(
                "package_overrides {}: package is not a watched package",
                shown_config_label(&entry.package)
            )));
        }
        let Some(partner) = &entry.lockstep_with else {
            continue;
        };
        if excluded.contains(partner.as_str()) {
            return Err(ConfigError(format!(
                "package_overrides {} lockstep_with: partner {shown_partner:?} is excluded and can never yield a candidate",
                shown_config_label(&entry.package),
                shown_partner = shown_config_label(partner)
            )));
        }
        if skipped.contains(partner.as_str()) {
            return Err(ConfigError(format!(
                "package_overrides {} lockstep_with: partner {shown_partner:?} is skipped and can never yield a candidate",
                shown_config_label(&entry.package),
                shown_partner = shown_config_label(partner)
            )));
        }
        if !packages.is_empty() && !watched.contains(partner.as_str()) {
            return Err(ConfigError(format!(
                "package_overrides {} lockstep_with: partner {shown_partner:?} is not a watched package",
                shown_config_label(&entry.package),
                shown_partner = shown_config_label(partner)
            )));
        }
    }
    Ok(overrides)
}

/// The `pin:` value: a version string. A bare `4.7` parses as a
/// YAML float, not a string, so a number is accepted too and read
/// via its Display — a pin is a version, and quoting every `x.y`
/// pin would be a footgun. The spelling is lost at parse time for
/// trailing-zero decimals (a bare `4.70` reads as `4.7`), so quote
/// pins like that. Anything else errors.
pub(crate) fn require_pin(package: &str, value: &yaml_serde::Value) -> Result<String, ConfigError> {
    let raw = match value {
        yaml_serde::Value::String(s) => s.clone(),
        yaml_serde::Value::Number(n) => n.to_string(),
        _ => {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} pin: expected a string",
                shown_package = shown_config_label(package)
            )));
        }
    };
    let pin = raw.trim();
    if pin.is_empty() || pin.contains(char::is_whitespace) {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} pin: expected a non-empty version with no whitespace, got {shown:?}",
            shown_package = shown_config_label(package),
            shown = shown_config_label(&raw)
        )));
    }
    Ok(pin.to_string())
}

/// The `source_binaries_allow:` value: the exact source file
/// names the daemon `source-binaries` gate leg allows for this
/// package. Exact names only — no globs, no paths — so the
/// exemption stays auditable and a typo fails load instead of
/// silently exempting nothing (or everything): a name is
/// non-empty, carries no path separator, newline, control
/// character, or glob metacharacter, and no duplicate name
/// loads. An empty list names no file and fails too. A dead
/// entry fails load as well: listing metadata the scan never
/// judges, the service-generated `_service:<service>:<file>`
/// form (the leg matches the plain name), and any name that
/// is not a prebuilt binary artifact the scan judges.
pub(crate) fn require_source_binaries_allow(
    package: &str,
    value: Option<&yaml_serde::Value>,
) -> Result<Vec<String>, ConfigError> {
    let shown_package = shown_config_label(package);
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let yaml_serde::Value::Sequence(items) = value else {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} source_binaries_allow: expected a list of exact file names"
        )));
    };
    if items.is_empty() {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} source_binaries_allow: the list must name at least one file"
        )));
    }
    let mut names: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        let yaml_serde::Value::String(name) = item else {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} source_binaries_allow: expected a string file name"
            )));
        };
        let shown_name = shown_config_label(name);
        if name.trim() != name
            || name.is_empty()
            || name == "."
            || name == ".."
            || name.chars().any(|ch| {
                ch == '/' || ch == '\\' || ch.is_control() || matches!(ch, '*' | '?' | '[' | ']')
            })
        {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} source_binaries_allow: {shown_name:?} is not an exact file name (no paths, globs, or surrounding whitespace)"
            )));
        }
        if name.starts_with("_service:") {
            // Recommend the plain name only when it would pass
            // this same validation: a generated metadata or
            // non-artifact name (`_service:...:_link`) is a dead
            // entry either way, so the fix is removal, not
            // listing a name the next check rejects.
            let hint = match generated_plain_name(name) {
                Some(plain)
                    if listing_metadata(plain).is_none()
                        && is_prebuilt_binary_artifact(plain)
                        && plain.trim() == plain
                        && !plain.chars().any(|ch| {
                            ch == '/'
                                || ch == '\\'
                                || ch.is_control()
                                || matches!(ch, '*' | '?' | '[' | ']')
                        }) =>
                {
                    format!("list the plain file name {:?} instead", shown_config_label(plain))
                }
                Some(_) => {
                    "the plain name it generates is listing metadata or not a prebuilt binary artifact the scan judges; remove the entry".to_string()
                }
                None => {
                    "remove it, or list the plain artifact file name it generates".to_string()
                }
            };
            return Err(ConfigError(format!(
                "package_overrides {shown_package} source_binaries_allow: {shown_name:?} is the service-generated form; {hint}"
            )));
        }
        if listing_metadata(name).is_some() {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} source_binaries_allow: {shown_name:?} is listing metadata the source-binaries scan never judges; remove it"
            )));
        }
        if !is_prebuilt_binary_artifact(name) {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} source_binaries_allow: {shown_name:?} is not a prebuilt binary artifact name the source-binaries scan judges; it would exempt nothing"
            )));
        }
        if names.contains(name) {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} source_binaries_allow: duplicate file name {shown_name:?}"
            )));
        }
        names.push(name.clone());
    }
    Ok(names)
}

/// The `soname_removal_allow:` value: the exact sonames the
/// daemon `soname-abi` gate leg allows this package to stop
/// providing. Exact names only — qualifiers as judged, no
/// globs — so the exemption stays auditable and a typo fails
/// load instead of silently exempting nothing (or
/// everything): every entry must be a soname the leg judges
/// ([`crate::gates::judged_soname`], the grammar the surface
/// read uses), so a bare devel symlink name, a path, or a
/// glob is a dead entry and fails load, as do duplicates
/// and an empty list.
pub(crate) fn require_soname_removal_allow(
    package: &str,
    value: Option<&yaml_serde::Value>,
) -> Result<Vec<String>, ConfigError> {
    let shown_package = shown_config_label(package);
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let yaml_serde::Value::Sequence(items) = value else {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} soname_removal_allow: expected a list of exact soname names"
        )));
    };
    if items.is_empty() {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} soname_removal_allow: the list must name at least one soname"
        )));
    }
    let mut names: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        let yaml_serde::Value::String(name) = item else {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} soname_removal_allow: expected a string soname name"
            )));
        };
        let shown_name = shown_config_label(name);
        if crate::gates::judged_soname(name).as_deref() != Some(name.as_str()) {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} soname_removal_allow: {shown_name:?} is not an exact judged soname name (qualifiers as recorded, no paths, globs, or surrounding whitespace); it would exempt nothing"
            )));
        }
        if names.contains(name) {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} soname_removal_allow: duplicate soname name {shown_name:?}"
            )));
        }
        names.push(name.clone());
    }
    Ok(names)
}

/// Validate one `track:` map (see `Track`): unknown sub-keys
/// fail; `registry` must name a collector, `forge` only
/// `github`, `forge` and `repo` need each other, `tag_prefix`
/// and `tag_regex` are alternatives, and `subdirectory` is
/// rejected outright — no collector reads subdirectory versions,
/// so accepting it would silently ignore the operator's intent.
/// An empty map names no stream and fails too.
pub(crate) fn parse_track(
    package: &str,
    value: Option<&yaml_serde::Value>,
) -> Result<Option<Track>, ConfigError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let shown_package = shown_config_label(package);
    let yaml_serde::Value::Mapping(track) = value else {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} track: expected a mapping"
        )));
    };
    check_unknown_keys(
        track,
        TRACK_KEYS,
        &format!("package_overrides {shown_package} track"),
        &[],
    )?;
    // Unsupported first: the config asks for something the
    // watcher cannot honour, whatever else the track says.
    if track.get("subdirectory").is_some() {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} track subdirectory: not supported by the watcher — no collector reads subdirectory versions"
        )));
    }
    let string_field = |name: &str| -> Result<Option<String>, ConfigError> {
        match track.get(name) {
            None => Ok(None),
            Some(yaml_serde::Value::String(s)) => {
                let value = s.trim();
                if value.is_empty() {
                    return Err(ConfigError(format!(
                        "package_overrides {shown_package} track {name}: must be non-empty"
                    )));
                }
                Ok(Some(value.to_string()))
            }
            Some(_) => Err(ConfigError(format!(
                "package_overrides {shown_package} track {name}: expected a string"
            ))),
        }
    };
    let registry = string_field("registry")?;
    if let Some(registry) = &registry
        && !TRACK_REGISTRIES.contains(&registry.as_str())
    {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} track registry: unknown collector {shown:?} (expected repology, anitya, pypi, npm, crates, or distrowatch)",
            shown = shown_config_label(registry)
        )));
    }
    let forge = string_field("forge")?;
    if let Some(forge) = &forge
        && forge != "github"
    {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} track forge: unknown forge {shown:?} (track forge supports github only; a GitLab checker comes from the spec URL)",
            shown = shown_config_label(forge)
        )));
    }
    let repo = string_field("repo")?;
    if let Some(repo) = &repo
        && !is_owner_repo(repo)
    {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} track repo: expected owner/repo, got {shown:?}",
            shown = shown_config_label(repo)
        )));
    }
    match (&forge, &repo) {
        (Some(_), None) => {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} track forge: a forge needs a repo (owner/repo)"
            )));
        }
        (None, Some(_)) => {
            return Err(ConfigError(format!(
                "package_overrides {shown_package} track repo: a repo needs a forge"
            )));
        }
        _ => {}
    }
    let tag_prefix = string_field("tag_prefix")?;
    let tag_regex = string_field("tag_regex")?;
    if let Some(pattern) = &tag_regex
        && regex::Regex::new(pattern).is_err()
    {
        // The regex error echoes the pattern (snippet and
        // caret), so it never rides along: the redacted
        // pattern and the field name are the diagnostic.
        return Err(ConfigError(format!(
            "package_overrides {shown_package} track tag_regex: invalid regex {shown:?}",
            shown = shown_config_line(pattern)
        )));
    }
    if tag_prefix.is_some() && tag_regex.is_some() {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} track: tag_prefix and tag_regex are alternatives, set one"
        )));
    }
    if registry.is_none()
        && forge.is_none()
        && repo.is_none()
        && tag_prefix.is_none()
        && tag_regex.is_none()
    {
        return Err(ConfigError(format!(
            "package_overrides {shown_package} track: the track names no field (registry, forge, tag_prefix, or tag_regex)"
        )));
    }
    Ok(Some(Track {
        registry,
        forge,
        repo,
        tag_prefix,
        tag_regex,
    }))
}

/// The one handle rule for priority overrides: non-empty with no
/// whitespace. The validator (`validate_priority_overrides`), the
/// upsert matcher (`override_line_handle`), and
/// `set_priority_override` all read it here, so a handle the matcher
/// would accept but the validator rejects (or the reverse) cannot
/// arise.
pub fn valid_override_handle(handle: &str) -> bool {
    !handle.is_empty() && !handle.contains(char::is_whitespace)
}

/// Upsert one priority override into config file text, preserving
/// every other line: replace the entry for `handle` when the
/// `priority_overrides:` list already has one, append a line to
/// the list when it does not, or append the whole list at the end
/// of the file when the key is absent. The result is validated by
/// the caller with `load_config_text` — this function only moves
/// text, it never decides validity. A list item for another handle
/// is never touched. The entry for the handle is found by parsing
/// each list line (see `override_line_handle`), so a hand-written
/// item at any indentation is replaced in place (keeping its
/// indent), a handle that merely prefixes another
/// (`gitea` vs `gitea:owner/repo#1`) is never confused with it,
/// and any later duplicates for the handle are dropped. A trailing
/// comment on the replaced entry is kept.
/// The handle an override list line names, if the line is an
/// override entry: the indent and `- ` stripped, the comment
/// stripped, split on the last colon, the trailing word a
/// priority. Anything else — another handle (including one that
/// has this handle as a colon-prefix), a malformed line — names
/// no handle. The handle rule is the shared one (see
/// `valid_override_handle`): a whitespace handle names nothing.
pub(crate) fn override_line_handle(line: &str) -> Option<&str> {
    let item = strip_comment(line).trim_start().strip_prefix("- ")?;
    let item = unquote(item.trim());
    let (handle, word) = item.rsplit_once(':')?;
    if !valid_override_handle(handle) || Priority::parse(word).is_none() {
        return None;
    }
    Some(handle)
}

/// Strip one pair of matching surrounding quotes, mirroring YAML
/// quoting: `"vim:routine"` and `'vim:routine'` both name
/// `vim:routine`. A lone quote, or mismatched quotes, is left alone.
pub(crate) fn unquote(item: &str) -> &str {
    if item.len() >= 2
        && ((item.starts_with('"') && item.ends_with('"'))
            || (item.starts_with('\'') && item.ends_with('\'')))
    {
        &item[1..item.len() - 1]
    } else {
        item
    }
}

pub fn upsert_priority_override(text: &str, handle: &str, priority: Priority) -> String {
    let entry = format!("  - {handle}:{}", priority.as_str());
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    // The list header, if the key is present at the top level:
    // a 0-indent line whose comment-stripped form splits on the
    // first `:` into key `priority_overrides` with an empty
    // remainder — exactly how the loader parses a key, so a space
    // before the colon still matches and an indented occurrence
    // (an `observer:` subkey) never does.
    let header = lines.iter().position(|l| {
        !l.starts_with(' ')
            && !l.starts_with('\t')
            && match strip_comment(l).split_once(':') {
                Some((key, rest)) => key.trim() == "priority_overrides" && rest.trim().is_empty(),
                None => false,
            }
    });
    let Some(header) = header else {
        // No list: append it at the end of the file.
        if !lines.is_empty() {
            lines.push(String::new());
        }
        lines.push("priority_overrides:".to_string());
        lines.push(entry);
        return join_config_lines(&lines);
    };
    // The list runs from the header to the next top-level key or
    // the end of the file. A list item is a line whose trimmed
    // form starts with `- `, at any indentation — the loader
    // accepts 0-indent items too, so the end must not stop at one.
    // The loader strips comments first, so a comment-only line is
    // skipped, not a key: judge the stripped line.
    let mut end = lines.len();
    for (i, line) in lines.iter().enumerate().skip(header + 1) {
        let stripped = strip_comment(line);
        let trimmed = stripped.trim_start();
        let indented = line.starts_with(' ') || line.starts_with('\t');
        if !indented && !trimmed.is_empty() && !trimmed.starts_with("- ") {
            end = i;
            break;
        }
    }
    // Replace the entry for this handle, if one is already listed.
    // The handle is parsed out of the line (see
    // `override_line_handle`): a prefix match would mistake
    // `gitea:owner/repo#1` for `gitea`. Any later duplicates for
    // the handle are dropped with the replace.
    // The entry for the handle, under the identity fold: a
    // folding-forge entry spelled in another case is the
    // same override, replaced in place, never duplicated
    // behind the first match the lookup would keep reading.
    let handle_identity = identity_reference(handle);
    let names_handle = |line: &str| {
        override_line_handle(line).is_some_and(|found| identity_reference(found) == handle_identity)
    };
    if let Some(i) = lines[header + 1..end]
        .iter()
        .position(|l| names_handle(l))
        .map(|p| header + 1 + p)
    {
        let indent_len = lines[i].len() - lines[i].trim_start().len();
        // A trailing comment on the replaced entry is kept: the
        // part of the line after what `strip_comment` returns.
        let stripped_len = strip_comment(&lines[i]).len();
        let comment = &lines[i][stripped_len..];
        lines[i] = format!(
            "{}{}{}",
            &lines[i][..indent_len],
            entry.trim_start(),
            comment
        );
        let mut j = i + 1;
        while j < end {
            if names_handle(&lines[j]) {
                lines.remove(j);
                end -= 1;
            } else {
                j += 1;
            }
        }
        return join_config_lines(&lines);
    }
    lines.insert(end, entry);
    join_config_lines(&lines)
}

/// Store one priority override in the config file at `path`: read,
/// upsert, validate, read back, atomic write — the one sequence the
/// CLI (`freshcrab prioritize`) and the future web handler share, so
/// a `POST /api/priority` stores exactly what the CLI stores. The
/// handle rule is the shared one (see `valid_override_handle`); the
/// write is refused when the result would not validate or would not
/// read back at the stored priority. Returns the stored priority.
pub fn set_priority_override(
    path: &std::path::Path,
    handle: &str,
    priority: Priority,
) -> Result<Priority, ConfigError> {
    if !valid_override_handle(handle) {
        return Err(ConfigError(format!(
            "invalid handle {shown:?}: must be non-empty with no whitespace",
            shown = shown_config_label(handle)
        )));
    }
    // Read before the guard: a missing config (including a
    // non-UTF-8 name APFS cannot hold) reports as unreadable,
    // not as a guard-lock failure on a derived sidecar name.
    // The authoritative text is re-read under the guard.
    read_editable_config(path)
        .map_err(|e| ConfigError(format!("cannot read config file {path:?}: {e}")))?;
    let _guard = crate::atomic::guard_lock(path).map_err(ConfigError)?;
    let text = read_editable_config(path)
        .map_err(|e| ConfigError(format!("cannot read config file {path:?}: {e}")))?;
    load_config_text(&text)?;
    let updated = upsert_priority_override(&text, handle, priority);
    let config = load_config_text(&updated)
        .map_err(|e| ConfigError(format!("prioritize would leave the config invalid: {e}")))?;
    if config.priority_override(handle) != Some(priority) {
        return Err(ConfigError(format!(
            "prioritize would leave {shown} at another priority: refusing to write",
            shown = shown_config_label(handle)
        )));
    }
    replace_config(path, &text, &updated)
        .map_err(|e| ConfigError(format!("cannot write config file {path:?}: {e}")))?;
    Ok(priority)
}

/// Upsert the top-level `releaser_mode:` line in config file
/// text, preserving every other line except an existing
/// nested `trust.releaser`, which it synchronizes to the
/// same mode, and a trailing comment on the replaced line;
/// append the key when absent. Text
/// only: the caller validates the result with
/// `load_config_text`, exactly like
/// [`upsert_priority_override`]. An indented occurrence (a
/// subkey of another section) never matches.
pub fn upsert_releaser_mode(text: &str, mode: ReleaserMode) -> String {
    let entry = format!("releaser_mode: {}", mode.label());
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let found = lines.iter().position(|line| {
        !line.starts_with(' ')
            && !line.starts_with('\t')
            && match strip_comment(line).split_once(':') {
                Some((key, _)) => key.trim() == "releaser_mode",
                None => false,
            }
    });
    match found {
        Some(i) => {
            let stripped_len = strip_comment(&lines[i]).len();
            let comment = lines[i][stripped_len..].to_string();
            lines[i] = format!("{entry}{comment}");
        }
        None => {
            if !lines.is_empty() {
                lines.push(String::new());
            }
            lines.push(entry);
        }
    }
    // A `trust:` section naming the releaser surface moves
    // with it, so the switch never leaves the two spellings
    // disagreeing (which the load refuses).
    let mut in_trust = false;
    for line in &mut lines {
        // A blank or comment-only line carries no key: the
        // loader still reads the indented keys after it as
        // nested, so it must not reset the section.
        if strip_comment(line).trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            in_trust = match strip_comment(line).split_once(':') {
                Some((key, value)) => key.trim() == "trust" && value.trim().is_empty(),
                None => false,
            };
            continue;
        }
        if in_trust
            && let Some((key, _)) = strip_comment(line).split_once(':')
            && key.trim() == "releaser"
        {
            let indent_len = line.len() - line.trim_start().len();
            let indent = line[..indent_len].to_string();
            let stripped_len = strip_comment(line).len();
            let comment = line[stripped_len..].to_string();
            *line = format!(
                "{indent}releaser: {}{comment}",
                TrustMode::from_releaser(mode).label()
            );
        }
    }
    join_config_lines(&lines)
}

/// Store the releaser mode in the config file at `path`:
/// read, upsert, validate, read back, atomic write — the
/// [`set_priority_override`] sequence, so the role-switch
/// endpoint persists exactly what a hand edit would, and a
/// config that does not validate (before or after the
/// upsert) refuses without touching the file. Returns the
/// stored mode.
pub fn set_releaser_mode(
    path: &std::path::Path,
    mode: ReleaserMode,
) -> Result<ReleaserMode, ConfigError> {
    read_editable_config(path)
        .map_err(|e| ConfigError(format!("cannot read config file {path:?}: {e}")))?;
    let _guard = crate::atomic::guard_lock(path).map_err(ConfigError)?;
    let text = read_editable_config(path)
        .map_err(|e| ConfigError(format!("cannot read config file {path:?}: {e}")))?;
    load_config_text(&text)?;
    let updated = upsert_releaser_mode(&text, mode);
    let config = load_config_text(&updated)
        .map_err(|e| ConfigError(format!("role switch would leave the config invalid: {e}")))?;
    if config.releaser_mode != mode {
        return Err(ConfigError(
            "role switch would leave the releaser at another mode: refusing to write".to_string(),
        ));
    }
    replace_config(path, &text, &updated)
        .map_err(|e| ConfigError(format!("cannot write config file {path:?}: {e}")))?;
    Ok(mode)
}

pub(crate) fn open_config_file(
    path: &std::path::Path,
    write: bool,
    follow: bool,
) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(libc::O_NONBLOCK | if follow { 0 } else { libc::O_NOFOLLOW })
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
}

pub(crate) fn read_editable_config(path: &std::path::Path) -> std::io::Result<String> {
    std::io::read_to_string(open_config_file(path, false, false)?)
}

/// Pure check of the Darwin `kauth_filesec` word buffer.
///
/// The native external form is a header of eleven u32 words
/// -- magic, owner GUID, group GUID, entry count, ACL flags
/// -- then six words per entry. Reading the count and flags
/// words directly is what keeps unknown or future flag bits
/// fail-closed: the documented flagset API only reports
/// flags it knows. Kept free of FFI so the malformed-buffer
/// branches are testable on every platform.
#[cfg(any(target_os = "macos", test))]
pub(super) mod kauth_filesec {
    // <sys/acl.h> caps an extended ACL at 128 entries.
    pub(super) const ACL_MAX_ENTRIES: usize = 128;
    pub(super) const HEADER_WORDS: usize = 11;
    pub(super) const ENTRY_WORDS: usize = 6;
    const KAUTH_FILESEC_MAGIC: u32 = 0x012c_c16d;
    const ENTRY_COUNT_WORD: usize = 9;
    const ACL_FLAGS_WORD: usize = 10;

    pub(super) fn invalid(message: &str) -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::InvalidData, message.to_string())
    }

    /// Whether the buffer carries no entries and no ACL-level
    /// flags. Any malformed form -- truncated, bad magic, or
    /// a length inconsistent with the entry count -- is an
    /// error so the caller refuses rather than guessing.
    pub(crate) fn is_empty(words: &[u32]) -> std::io::Result<bool> {
        if words.len() < HEADER_WORDS {
            return Err(invalid("native ACL buffer is truncated"));
        }
        if words[0] != KAUTH_FILESEC_MAGIC {
            return Err(invalid("native ACL magic is invalid"));
        }
        let entries = usize::try_from(words[ENTRY_COUNT_WORD])
            .map_err(|_| invalid("native ACL entry count is invalid"))?;
        if entries > ACL_MAX_ENTRIES || words.len() != HEADER_WORDS + entries * ENTRY_WORDS {
            return Err(invalid("native ACL entry count is out of bounds"));
        }
        Ok(entries == 0 && words[ACL_FLAGS_WORD] == 0)
    }
}

/// Darwin extended-ACL probe on an open descriptor.
///
/// The `libc` crate carries no `acl_*` bindings, so the four
/// libSystem calls are declared here. This module is the
/// crate's only `unsafe` allow: everything else stays under
/// the crate-wide `unsafe_code = "deny"` lint, and a
/// regression test pins the allow to this one module.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod macos_acl {
    use super::kauth_filesec::{ACL_MAX_ENTRIES, ENTRY_WORDS, HEADER_WORDS, invalid};
    use std::ffi::{c_int, c_void};
    use std::os::fd::{AsRawFd, BorrowedFd};
    use std::ptr::NonNull;

    // <sys/acl.h>: the only ACL type Darwin supports.
    const ACL_TYPE_EXTENDED: c_int = 0x100;

    unsafe extern "C" {
        fn acl_get_fd_np(fd: c_int, acl_type: c_int) -> *mut c_void;
        fn acl_size(acl: *mut c_void) -> isize;
        fn acl_copy_ext_native(buf: *mut c_void, acl: *mut c_void, size: isize) -> isize;
        fn acl_free(object: *mut c_void) -> c_int;
    }

    /// Owned `acl_t`; freed exactly once on drop.
    struct Acl(NonNull<c_void>);

    impl Drop for Acl {
        fn drop(&mut self) {
            // SAFETY: the pointer came from `acl_get_fd_np`
            // and this drop is its only release.
            let _ = unsafe { acl_free(self.0.as_ptr()) };
        }
    }

    /// Whether the descriptor carries no extended ACL: no
    /// entries and no ACL-level flags. A vnode without an
    /// ACL reports `ENOENT` and reads as empty; every other
    /// failure, and any malformed native form, is an error
    /// so the caller refuses rather than guessing.
    pub(super) fn is_empty(descriptor: BorrowedFd<'_>) -> std::io::Result<bool> {
        // SAFETY: `BorrowedFd` keeps the descriptor valid
        // for the call; the result is null or an owned ACL.
        let pointer = unsafe { acl_get_fd_np(descriptor.as_raw_fd(), ACL_TYPE_EXTENDED) };
        let Some(acl) = NonNull::new(pointer).map(Acl) else {
            let error = std::io::Error::last_os_error();
            // libSystem reports ENOENT for a vnode with no ACL.
            return if error.kind() == std::io::ErrorKind::NotFound {
                Ok(true)
            } else {
                Err(error)
            };
        };
        // SAFETY: `acl` owns a live ACL for both calls.
        let native_size = unsafe { acl_size(acl.0.as_ptr()) };
        if native_size < 0 {
            // `acl_size` reports -1 with errno set; keep the
            // native diagnostic instead of a synthetic error.
            return Err(std::io::Error::last_os_error());
        }
        let byte_count =
            usize::try_from(native_size).map_err(|_| invalid("native ACL size is invalid"))?;
        let word = std::mem::size_of::<u32>();
        if byte_count < HEADER_WORDS * word
            || byte_count > (HEADER_WORDS + ACL_MAX_ENTRIES * ENTRY_WORDS) * word
            || !byte_count.is_multiple_of(word)
        {
            return Err(invalid("native ACL size is out of bounds"));
        }
        // A u32 buffer gives the alignment `kauth_filesec`
        // requires at exactly the reported byte count.
        let mut words = vec![0_u32; byte_count / word];
        // SAFETY: `words` is writable for `byte_count` bytes
        // and `acl` stays alive through the copy.
        let copied = unsafe {
            acl_copy_ext_native(
                words.as_mut_ptr().cast::<c_void>(),
                acl.0.as_ptr(),
                native_size,
            )
        };
        if copied != native_size {
            return Err(if copied < 0 {
                std::io::Error::last_os_error()
            } else {
                invalid("native ACL copy returned a partial value")
            });
        }
        super::kauth_filesec::is_empty(&words)
    }
}

// Mode bits encode the mask, not the owning group's access, on extended ACLs.
pub(crate) fn require_plain_permissions(file: &fs::File) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    let plain = macos_acl::is_empty(std::os::fd::AsFd::as_fd(file))?;
    #[cfg(not(target_os = "macos"))]
    let plain = match rustix::fs::fgetxattr_query(file, "system.posix_acl_access") {
        Err(rustix::io::Errno::NODATA) => true,
        Err(e) => return Err(e.into()),
        Ok(_) => false,
    };
    if !plain {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "config replacement cannot preserve extended ACLs",
        ));
    }
    Ok(())
}

/// Extended attributes of an open file, excluding the POSIX
/// ACL attributes `require_plain_permissions` already refuses.
pub(crate) fn extended_attributes(file: &fs::File) -> std::io::Result<Vec<(String, Vec<u8>)>> {
    let size = rustix::fs::flistxattr_query(file)?;
    let mut names = vec![0u8; size];
    let len = rustix::fs::flistxattr(file, &mut names[..])?;
    names.truncate(len);
    let mut attributes = Vec::new();
    for name in names.split(|byte| *byte == 0).filter(|n| !n.is_empty()) {
        let name = String::from_utf8_lossy(name).into_owned();
        if name == "system.posix_acl_access" || name == "system.posix_acl_default" {
            continue;
        }
        let size = rustix::fs::fgetxattr_query(file, &name)?;
        let mut value = vec![0u8; size];
        let len = rustix::fs::fgetxattr(file, &name, &mut value[..])?;
        value.truncate(len);
        attributes.push((name, value));
    }
    attributes.sort();
    Ok(attributes)
}

/// Caller holds guard_lock from before reading `original` through replacement.
pub(crate) fn replace_config(
    path: &std::path::Path,
    original: &str,
    updated: &str,
) -> std::io::Result<()> {
    replace_config_with(path, original, updated, |tmp, path| {
        crate::atomic::rename_tmp_file(tmp, path).map(|_| ())
    })
}

pub(crate) fn replace_config_with(
    path: &std::path::Path,
    original: &str,
    updated: &str,
    persist: impl FnOnce(&std::path::Path, &std::path::Path) -> Result<(), String>,
) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::MetadataExt;
    // Rename alone would allow replacing a read-only file in a writable directory.
    let source = open_config_file(path, true, false)?;
    let meta = source.metadata()?;
    if meta.permissions().readonly() || meta.nlink() != 1 {
        return Err(ErrorKind::PermissionDenied.into());
    }
    require_plain_permissions(&source)?;
    let (tmp, file) = crate::atomic::write_private_tmp_file(path, updated).map_err(Error::other)?;
    let check = || {
        let fresh = file.metadata()?;
        if (fresh.uid(), fresh.gid()) != (meta.uid(), meta.gid()) {
            return Err(ErrorKind::PermissionDenied.into());
        }
        // A directory default ACL can also grant unintended access on chmod.
        require_plain_permissions(&file)?;
        file.set_permissions(meta.permissions())?;
        file.sync_all()?;
        let current = open_config_file(path, false, false)?;
        require_plain_permissions(&current)?;
        // The rename drops any extended attribute or MAC label
        // the replacement does not carry; refuse instead of
        // silently losing it, as with extended ACLs.
        if extended_attributes(&current)? != extended_attributes(&file)? {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "config replacement cannot preserve extended attributes",
            ));
        }
        let identity = |m: &fs::Metadata| (m.dev(), m.ino(), m.mode(), m.nlink(), m.uid(), m.gid());
        if identity(&current.metadata()?) != identity(&meta)
            || std::io::read_to_string(current)? != original
        {
            return Err(Error::new(ErrorKind::InvalidData, "config changed"));
        }
        Ok(())
    };
    if let Err(e) = check() {
        if let (Ok(checked), Ok(named)) = (file.metadata(), fs::symlink_metadata(&tmp))
            && (named.dev(), named.ino()) == (checked.dev(), checked.ino())
        {
            let _ = fs::remove_file(tmp);
        }
        return Err(e);
    }
    persist_checked_config(&file, &tmp, path, meta.mode(), persist)
}

pub(crate) fn persist_checked_config(
    file: &fs::File,
    tmp: &std::path::Path,
    path: &std::path::Path,
    expected_mode: u32,
    persist: impl FnOnce(&std::path::Path, &std::path::Path) -> Result<(), String>,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    // The guard serializes our writers, but rename still resolves a pathname.
    let checked = file.metadata()?;
    let named = fs::symlink_metadata(tmp)?;
    if (named.dev(), named.ino()) != (checked.dev(), checked.ino()) {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    // chmod can succeed while silently dropping setgid.
    if named.nlink() != 1 || named.mode() & 0o7777 != expected_mode & 0o7777 {
        let _ = fs::remove_file(tmp);
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    persist(tmp, path).map_err(std::io::Error::other)
}

/// Join config lines back into file text. The output always
/// ends with a trailing newline (when non-empty).
pub(crate) fn join_config_lines(lines: &[String]) -> String {
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

/// Validate the `home_project` value at config load (fail early, not
/// at filing time): empty means "derive it from the acting OBS login";
/// otherwise it must be exactly `home:<name>` where `<name>` is a valid
/// OBS name with no colon. A stray `:` (e.g. `home:foo:bar`) or a
/// missing name would only fail at the OBS API, after the update was
/// built. A whitespace-only value is treated as unset.
pub(crate) fn validate_home_project(raw: String) -> Result<String, ConfigError> {
    let Some(trimmed) = trimmed_nonempty(&raw) else {
        return Ok(String::new());
    };
    let Some(name) = trimmed.strip_prefix("home:") else {
        return Err(ConfigError(format!(
            "invalid home_project {shown:?}: expected \"home:<username>\" (or empty to derive it from the acting OBS login)",
            shown = shown_config_label(&raw)
        )));
    };
    if !valid_bare_package_name(name) {
        return Err(ConfigError(format!(
            "invalid home_project {shown:?}: expected \"home:<username>\" with a valid OBS username",
            shown = shown_config_label(&raw)
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate the `maintenance_gitea_host` value at config load: the
/// geectl alias of the pool host, or empty (unset). A non-empty
/// value with whitespace can never match an instance alias, so it
/// fails the config.
pub(crate) fn validate_maintenance_gitea_host(raw: String) -> Result<String, ConfigError> {
    let Some(trimmed) = trimmed_nonempty(&raw) else {
        return Ok(String::new());
    };
    if !no_whitespace(trimmed) {
        return Err(ConfigError(format!(
            "invalid maintenance_gitea_host {:?}: expected a geectl alias with no whitespace (or empty to leave the pool host unnamed)",
            shown_config_label(&raw)
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate the `packages` value at config load: every entry must
/// be a valid OBS package name, or a qualified repository. A dot
/// segment (`.` or `..`) would otherwise reach the collectors
/// verbatim and request a different resource than the one named (a
/// front end normalizes a dot segment away even when percent-encoded).
pub(crate) fn validate_packages(packages: Vec<String>) -> Result<Vec<String>, ConfigError> {
    validate_string_list(
        packages,
        "packages",
        "a valid OBS package name or a qualified repository (project/package, or a nested path)",
        false,
        false,
        valid_package_entry,
    )
}

/// A `packages` entry is a bare package name, or a qualified
/// repository: `project/package` (OBS), `owner/repo` (Gitea,
/// GitHub), or a nested GitLab path (`group/subgroup/project`).
/// The bare arm reads the bare-name judge, so a project-shaped
/// entry (`devel:foo`) is refused: it is neither form and
/// matches nothing the watch reads. The qualified leaf reads
/// the same bare-name judge — it is a package/repository name,
/// never a project-shaped one (`devel:foo/devel:bar` names no
/// package) — while the prefix reads the project judge: one
/// segment may carry colons (`devel:foo/foo`), a nested prefix
/// is a GitLab group path and each segment is a bare name. The
/// qualified form is what `watched_repository` matches
/// against, so rejecting it here would break narrowing the
/// watch to one repository.
pub(crate) fn valid_package_entry(entry: &str) -> bool {
    if valid_bare_package_name(entry) {
        return true;
    }
    let Some((prefix, leaf)) = entry.rsplit_once('/') else {
        return false;
    };
    valid_bare_package_name(leaf)
        && if prefix.contains('/') {
            prefix.split('/').all(valid_bare_package_name)
        } else {
            valid_project_name(prefix)
        }
}

/// True when `name` is an OBS project name: colon-separated
/// bare-name parts (`devel:languages:python`, `openSUSE:Leap:15.6`).
/// `valid_obs_name` alone also accepts a punctuation-only name
/// (`---`) and an empty colon part (`devel:`, `devel::foo`),
/// which name no project. The one project judge the qualified
/// `packages` prefix and the hygiene project lists share.
pub(crate) fn valid_project_name(name: &str) -> bool {
    name.split(':').all(valid_bare_package_name)
}

/// True when `name` is an `exclusions` entry: a bare package
/// name, or a single bug component / product-only name, whose
/// words are bare names separated by single spaces, a word
/// optionally parenthesised (`openSUSE Tumbleweed`,
/// `SUSE Studio`, `KDE Workspace (Plasma)`). Exclusions are
/// read against all three, so the judge admits all three.
/// A qualified entry (`foo/bar`) or a project-shaped one
/// (`foo:bar`) is refused even though the Redmine whole-name
/// match and a colon-bearing component could spell one: the
/// list is shared, and a slash/colon entry reads as the
/// qualified package exclusion the package and bug paths
/// never match — admitting it would restore the silent
/// never-excludes entry for those paths. A Redmine project
/// name containing `/` and a component name outside this
/// grammar therefore cannot be excluded through this list.
pub(crate) fn valid_exclusion_entry(name: &str) -> bool {
    name.split(' ').all(|word| {
        // A parenthesised word carries exactly one balanced pair
        // (`(Plasma)`); an unbalanced or doubled paren names no
        // component and is refused, not trimmed into one.
        let inner = match word.strip_prefix('(') {
            Some(rest) => match rest.strip_suffix(')') {
                Some(inner) => inner,
                None => return false,
            },
            None if word.contains(')') => return false,
            None => word,
        };
        valid_bare_package_name(inner)
    })
}

/// True when `name` is a bare package name: a valid OBS name
/// with no colon and at least one ASCII alphanumeric.
/// `valid_obs_name` alone also accepts a project-shaped name
/// (`devel:foo`) and punctuation-only names (`---`, `...`),
/// which can never match the bare package name the package
/// overrides and the build-cycle allowlist are read against,
/// nor name a qualified entry's leaf — such an entry would
/// load and silently never apply. The one bare-name judge the
/// scope-entry judges above are built from.
pub fn valid_bare_package_name(name: &str) -> bool {
    !name.contains(':')
        && name.bytes().any(|byte| byte.is_ascii_alphanumeric())
        && valid_obs_name(name)
}

/// Validate the `exclusions` value at config load: every entry
/// must be a bare package name or a single bug component /
/// product-only name (`valid_exclusion_entry`, which states
/// why qualified and project-shaped entries are refused).
pub(crate) fn validate_exclusions(exclusions: Vec<String>) -> Result<Vec<String>, ConfigError> {
    validate_string_list(
        exclusions,
        "exclusions",
        "a bare package name or a single bug component/product name (no project or repository qualifier)",
        false,
        false,
        valid_exclusion_entry,
    )
}

/// Validate the `hygiene_projects` value at config load: every
/// entry must be a valid OBS project name (colons allowed:
/// `devel:languages:python`). The list is the exclusion list for
/// the auto-populated sweep; an empty list excludes
/// nothing.
pub(crate) fn validate_hygiene_projects(projects: Vec<String>) -> Result<Vec<String>, ConfigError> {
    validate_string_list(
        projects,
        "hygiene_projects",
        "a valid OBS project name",
        false,
        false,
        valid_project_name,
    )
}

/// Validate the `build_cycle_allowlist` value at config load:
/// one entry per intentional build cycle the `build-cycle`
/// gate leg may let close, each entry the cycle's member
/// package names comma-separated (`- gcc, glibc`; a single
/// name is a self-cycle). Members are stored sorted. Every
/// member must be an exact OBS package name — no globs, paths
/// or project forms — and dead entries fail the load, the
/// `source_binaries_allow` discipline: a duplicate member, a
/// duplicate entry, and an entry contained in another (it
/// exempts nothing the larger entry does not, under the
/// leg's subset semantics) are config errors, never silent
/// no-ops. Whether a named cycle exists in a target graph is
/// not load-time evidence; an entry naming packages no graph
/// carries simply never matches.
pub fn validate_build_cycle_allowlist(
    entries: Vec<String>,
) -> Result<Vec<Vec<String>>, ConfigError> {
    let mut allowlist: Vec<Vec<String>> = Vec::with_capacity(entries.len());
    for entry in &entries {
        // The entry echoes member by member through the label
        // redactor: plain package names name themselves, a
        // credential pasted as a member never rides along.
        let shown_entry = entry
            .split(',')
            .map(|member| shown_config_label(member.trim()))
            .collect::<Vec<_>>()
            .join(", ");
        let mut members: Vec<String> = Vec::new();
        for member in entry.split(',') {
            let member = member.trim();
            if !valid_bare_package_name(member) {
                return Err(ConfigError(format!(
                    "invalid build_cycle_allowlist entry {shown_entry:?}: {shown_member:?} is not an exact package name",
                    shown_member = shown_config_label(member)
                )));
            }
            if members.iter().any(|seen| seen == member) {
                return Err(ConfigError(format!(
                    "invalid build_cycle_allowlist entry {shown_entry:?}: duplicate member {shown_member:?}",
                    shown_member = shown_config_label(member)
                )));
            }
            members.push(member.to_string());
        }
        members.sort();
        if allowlist.contains(&members) {
            return Err(ConfigError(format!(
                "invalid build_cycle_allowlist entry {shown_entry:?}: duplicate entry"
            )));
        }
        allowlist.push(members);
    }
    for (index, entry) in allowlist.iter().enumerate() {
        if allowlist.iter().enumerate().any(|(other, larger)| {
            other != index
                && entry.len() < larger.len()
                && entry.iter().all(|member| larger.contains(member))
        }) {
            return Err(ConfigError(format!(
                "invalid build_cycle_allowlist entry {:?}: contained in another entry, it would exempt nothing",
                entry
                    .iter()
                    .map(|member| shown_config_label(member))
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
    }
    Ok(allowlist)
}

/// The observer section's subkeys.
pub(crate) const OBSERVER_KEYS: &[&str] = &[
    "token_cap",
    "money_cap_micros",
    "budget_file",
    "prices",
    "action_unit_model",
    "action_unit_estimate_input_tokens",
    "action_unit_estimate_output_tokens",
    "batch_per_package_estimate_input_tokens",
    "batch_per_package_estimate_output_tokens",
];

pub(crate) const PLANNER_KEYS: &[&str] = &["poll_interval_seconds"];

/// Parse a decimal USD amount (e.g. `1.25`) into micro-dollars
/// (1,250,000): exact fixed-point, no floats. Up to 6 fractional
/// digits; anything else is rejected.
pub(crate) fn parse_decimal_micros(raw: &str) -> Result<u64, ConfigError> {
    let (whole, frac) = match raw.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (raw, None),
    };
    if whole.is_empty() || !whole.chars().all(|c| c.is_ascii_digit()) {
        return Err(ConfigError(format!(
            "invalid decimal amount {shown:?}",
            shown = shown_config_line(raw)
        )));
    }
    let mut micros: u64 = whole
        .parse::<u64>()
        .map_err(|_| {
            ConfigError(format!(
                "invalid decimal amount {shown:?}",
                shown = shown_config_line(raw)
            ))
        })?
        .checked_mul(MICROS_PER_MILLION)
        .ok_or_else(|| {
            ConfigError(format!(
                "decimal amount {shown:?} is too large",
                shown = shown_config_line(raw)
            ))
        })?;
    if let Some(frac) = frac {
        if frac.is_empty() || frac.len() > 6 || !frac.chars().all(|c| c.is_ascii_digit()) {
            return Err(ConfigError(format!(
                "invalid decimal amount {shown:?}",
                shown = shown_config_line(raw)
            )));
        }
        let mut digits = frac.to_string();
        while digits.len() < 6 {
            digits.push('0');
        }
        let frac_micros: u64 = digits.parse().map_err(|_| {
            ConfigError(format!(
                "invalid decimal amount {shown:?}",
                shown = shown_config_line(raw)
            ))
        })?;
        micros = micros.checked_add(frac_micros).ok_or_else(|| {
            ConfigError(format!(
                "decimal amount {shown:?} is too large",
                shown = shown_config_line(raw)
            ))
        })?;
    }
    Ok(micros)
}

/// Whether `name` is a usable model name: no whitespace, `:`, or
/// `=`. The one character rule the three model-name checks read —
/// `parse_model_price`, the observer `action_unit_model`, and the
/// agent `model`. Empty is the caller's decision: the price entry
/// and the agent model reject it, the observer model allows it.
pub(crate) fn valid_model_name(name: &str) -> bool {
    !name.contains(char::is_whitespace) && !name.contains(':') && !name.contains('=')
}

/// Parse one `model=input:output` price entry: decimal USD per
/// 1M tokens, input then output, into micro-dollars.
pub(crate) fn parse_model_price(raw: &str) -> Result<(String, ModelPrice), ConfigError> {
    let (model, prices) = raw.split_once('=').ok_or_else(|| {
        ConfigError(format!(
            "invalid observer price {shown:?}: expected \"model=input:output\"",
            shown = shown_config_line(raw)
        ))
    })?;
    if model.is_empty() || !valid_model_name(model) {
        return Err(ConfigError(format!(
            "invalid observer price model {shown:?}",
            shown = shown_config_label(model)
        )));
    }
    let (input, output) = prices.split_once(':').ok_or_else(|| {
        ConfigError(format!(
            "invalid observer price {shown:?}: expected \"model=input:output\"",
            shown = shown_config_line(raw)
        ))
    })?;
    Ok((
        model.to_string(),
        ModelPrice {
            input_per_million_micros: parse_decimal_micros(input)?,
            output_per_million_micros: parse_decimal_micros(output)?,
        },
    ))
}

/// Validate the `observer:` section into `ObserverSettings`.
/// Absent means unlimited (the default). A zero cap means
/// unlimited too; a cap must be a non-negative integer, and
/// prices must be `model=input:output` decimals.
pub(crate) fn require_observer(map: &yaml_serde::Mapping) -> Result<ObserverSettings, ConfigError> {
    let Some(section) = map.get("observer") else {
        return Ok(ObserverSettings::default());
    };
    if matches!(section, yaml_serde::Value::Null) {
        return Ok(ObserverSettings::default());
    }
    let yaml_serde::Value::Mapping(section) = section else {
        return Err(ConfigError("observer: expected a section".to_string()));
    };
    check_unknown_keys(section, OBSERVER_KEYS, "observer", &[])?;
    let cap = |name: &str| -> Result<Option<u64>, ConfigError> {
        match section.get(name) {
            None => Ok(None),
            Some(yaml_serde::Value::Number(n)) => {
                let Some(n) = n.as_i64() else {
                    return Err(ConfigError(format!("{name}: expected an integer")));
                };
                if n < 0 {
                    return Err(ConfigError(format!("{name}: must be >= 0, got {n}")));
                }
                Ok(if n == 0 { None } else { Some(n as u64) })
            }
            Some(_) => Err(ConfigError(format!("{name}: expected an integer"))),
        }
    };
    let token_cap = cap("token_cap")?;
    let money_cap_micros = cap("money_cap_micros")?;
    let budget_file = require_section_string(section, "budget_file", "observer")?;
    let mut model_prices = BTreeMap::new();
    if let Some(prices) = section.get("prices") {
        // `prices:` with no entries is an empty price list (a Null
        // here can only come from a genuinely empty `prices:`, since
        // the pre-scan rejects an explicit `prices: null`).
        if let yaml_serde::Value::Sequence(entries) = prices {
            for entry in entries {
                let yaml_serde::Value::String(entry) = entry else {
                    return Err(ConfigError(
                        "observer prices: list entries must be strings".to_string(),
                    ));
                };
                let (model, price) = parse_model_price(entry)?;
                if model_prices.insert(model.clone(), price).is_some() {
                    return Err(ConfigError(format!(
                        "observer prices: duplicate model {shown:?}",
                        shown = shown_config_label(&model)
                    )));
                }
            }
        } else if !matches!(prices, yaml_serde::Value::Null) {
            return Err(ConfigError("observer prices: expected a list".to_string()));
        }
    }
    let action_unit_model = require_section_string(section, "action_unit_model", "observer")?;
    if !action_unit_model.is_empty() && !valid_model_name(&action_unit_model) {
        return Err(ConfigError(format!(
            "observer action_unit_model: invalid model {shown:?}",
            shown = shown_config_label(&action_unit_model)
        )));
    }
    let count = |name: &str| -> Result<u64, ConfigError> {
        match section.get(name) {
            None => Ok(0),
            Some(yaml_serde::Value::Number(n)) => {
                let Some(n) = n.as_i64() else {
                    return Err(ConfigError(format!("{name}: expected an integer")));
                };
                if n < 0 {
                    return Err(ConfigError(format!("{name}: must be >= 0, got {n}")));
                }
                Ok(n as u64)
            }
            Some(_) => Err(ConfigError(format!("{name}: expected an integer"))),
        }
    };
    let action_unit_estimate_input_tokens = count("action_unit_estimate_input_tokens")?;
    let action_unit_estimate_output_tokens = count("action_unit_estimate_output_tokens")?;
    let batch_per_package_estimate_input_tokens = count("batch_per_package_estimate_input_tokens")?;
    let batch_per_package_estimate_output_tokens =
        count("batch_per_package_estimate_output_tokens")?;
    // A nonzero estimate needs a priced model, or the spend
    // cannot be accounted: fail at load, not mid-batch when the
    // dispatcher takes the first reservation.
    if action_unit_estimate_input_tokens
        + action_unit_estimate_output_tokens
        + batch_per_package_estimate_input_tokens
        + batch_per_package_estimate_output_tokens
        > 0
    {
        if action_unit_model.is_empty() {
            return Err(ConfigError(
                "observer action_unit_model: a nonzero action-unit estimate needs a model"
                    .to_string(),
            ));
        }
        if !model_prices.contains_key(&action_unit_model) {
            return Err(ConfigError(format!(
                "observer action_unit_model: no price configured for model {shown:?}",
                shown = shown_config_label(&action_unit_model)
            )));
        }
    }
    Ok(ObserverSettings {
        token_cap,
        money_cap_micros,
        model_prices,
        budget_file,
        action_unit_model,
        action_unit_estimate_input_tokens,
        action_unit_estimate_output_tokens,
        batch_per_package_estimate_input_tokens,
        batch_per_package_estimate_output_tokens,
    })
}

/// Validate the `planner:` section at config load: only
/// `poll_interval_seconds` is known, and it must be a positive
/// integer (a zero interval would spin the poll loop with no
/// pause). Absent (or an empty section) means the default.
pub(crate) fn require_planner(map: &yaml_serde::Mapping) -> Result<PlannerSettings, ConfigError> {
    let Some(section) = map.get("planner") else {
        return Ok(PlannerSettings::default());
    };
    if matches!(section, yaml_serde::Value::Null) {
        return Ok(PlannerSettings::default());
    }
    let yaml_serde::Value::Mapping(section) = section else {
        return Err(ConfigError("planner: expected a section".to_string()));
    };
    check_unknown_keys(section, PLANNER_KEYS, "planner", &[])?;
    let poll_interval_seconds = require_section_int(
        section,
        "poll_interval_seconds",
        "",
        PlannerSettings::default().poll_interval_seconds as i64,
        1,
        i64::MAX,
    )? as u64;
    Ok(PlannerSettings {
        poll_interval_seconds,
    })
}

/// The `trust:` section's subkeys.
pub(crate) const TRUST_KEYS: &[&str] = &[
    "updater",
    "review",
    "releaser",
    "notify",
    "incoming",
    "decide",
    "unknown",
    "mutations",
];

/// Validate the `trust:` section. Absent (or empty) is the
/// default surface modes. Returns the settings and the
/// explicitly named releaser mode, if any, so the caller
/// can reconcile it with `releaser_mode`. An unknown
/// surface or value fails the load; `agent` for the
/// escalate-only incoming poll or the human-only decide
/// surface fails with the reason.
pub(crate) fn require_trust(
    map: &yaml_serde::Mapping,
) -> Result<(TrustSettings, Option<TrustMode>), ConfigError> {
    let mut trust = TrustSettings::default();
    let Some(section) = map.get("trust") else {
        return Ok((trust, None));
    };
    if matches!(section, yaml_serde::Value::Null) {
        return Ok((trust, None));
    }
    let yaml_serde::Value::Mapping(section) = section else {
        return Err(ConfigError("trust: expected a section".to_string()));
    };
    check_unknown_keys(section, TRUST_KEYS, "trust", &[])?;
    let mut releaser = None;
    for name in TRUST_KEYS {
        if section.get(name).is_none() {
            continue;
        }
        let value = require_section_string(section, name, "trust")?;
        let mode = TrustMode::parse(&value)
            .map_err(|detail| ConfigError(format!("trust {name}: {detail}")))?;
        if mode == TrustMode::Agent && matches!(*name, "incoming" | "decide") {
            let why = if *name == "incoming" {
                "the incoming poll is escalate-only"
            } else {
                "decisions are human-only"
            };
            return Err(ConfigError(format!(
                "trust {name}: agent is not available: {why}"
            )));
        }
        match *name {
            "updater" => trust.updater = mode,
            "review" => trust.review = mode,
            "releaser" => {
                trust.releaser = mode;
                releaser = Some(mode);
            }
            "notify" => trust.notify = mode,
            "incoming" => trust.incoming = mode,
            "decide" => trust.decide = mode,
            "unknown" => trust.unknown = mode,
            "mutations" => trust.mutations = mode,
            _ => unreachable!("TRUST_KEYS"),
        }
    }
    Ok((trust, releaser))
}

/// The `agent:` section's subkeys.
pub(crate) const AGENT_KEYS: &[&str] = &[
    "command",
    "model",
    "container_image",
    "workdir_root",
    "max_run_secs",
    "backend",
    "agent",
    "grader_prefix",
    "muse_claim_window_secs",
    "external_claim_window_secs",
    "egress_allowlist",
];

/// Validate the `agent:` section into `AgentSettings`. Absent or
/// empty means no live executor (`None`). A present section requires
/// a container image (the daemon cleans specs in that image's
/// isolated spec-cleaner container; no worker variant cleans), plus
/// model and workdir root except for handover backends (`muse`,
/// `external`), where those two are optional; `auto` requires them
/// for its opencode fallback. The model needs a price entry in
/// `observer:` prices and cannot contain whitespace, `:` or `=`.
/// `command` defaults to `opencode`; image/workdir are trimmed
/// before required checks; `max_run_secs` defaults to 6 hours,
/// claim windows to 20 minutes, all >= 1. `egress_allowlist`
/// (`*.suffix` matches one label; redirect targets need own
/// entries) is required non-empty for `opencode`/`auto` and for a
/// handover backend whose model, image and workdir configure the
/// opencode fallback, so the fallback cannot silently vanish.
/// `backend` defaults to `opencode`; `external` requires a
/// `grader_prefix` without whitespace or `:`. A container backend's
/// command must be opencode (path ending in `opencode` included).
pub(crate) fn require_agent(
    map: &yaml_serde::Mapping,
    observer: &ObserverSettings,
) -> Result<Option<AgentSettings>, ConfigError> {
    let model_prices = &observer.model_prices;
    let Some(section) = map.get("agent") else {
        return Ok(None);
    };
    if matches!(section, yaml_serde::Value::Null) {
        return Ok(None);
    }
    let yaml_serde::Value::Mapping(section) = section else {
        return Err(ConfigError("agent: expected a section".to_string()));
    };
    check_unknown_keys(section, AGENT_KEYS, "agent", &[])?;
    // Blank (whitespace-only) reads as empty, like `ui_bind`: a
    // blank command means the default, not a command of spaces
    // the spawner would fail on late.
    let command = require_section_string(section, "command", "agent")?;
    let command = command.trim().to_string();
    let command = if command.is_empty() {
        DEFAULT_AGENT_COMMAND.to_string()
    } else {
        command
    };
    let backend = match require_section_string(section, "backend", "agent")?.as_str() {
        "" => AgentBackend::Opencode,
        "opencode" => AgentBackend::Opencode,
        "muse" => AgentBackend::Muse,
        "external" => AgentBackend::External,
        "auto" => AgentBackend::Auto,
        other => {
            return Err(ConfigError(format!(
                "agent backend: unknown backend {shown:?} (opencode | muse | external | auto)",
                shown = shown_config_label(other)
            )));
        }
    };
    // The opencode agent name: blank reads as
    // absent, like a blank command reads as the default — the
    // flag is omitted and the default agent runs.
    let agent = require_section_string(section, "agent", "agent")?;
    let agent = agent.trim().to_string();
    let agent = if agent.is_empty() {
        None
    } else {
        if agent.contains(char::is_whitespace) {
            return Err(ConfigError(format!(
                "agent agent: invalid agent {shown:?}",
                shown = shown_config_label(&agent)
            )));
        }
        Some(agent)
    };
    // The opencode path needs a priced model, a container image,
    // and a workdir root. A handover backend needs no priced
    // model or workdir root; both still need the container
    // image (the daemon cleans specs in that image's isolated
    // spec-cleaner container; no worker variant cleans).
    let model = require_section_string(section, "model", "agent")?;
    // Trimmed before the required checks below: a whitespace-only
    // image or workdir is blank and rejected at load, instead of
    // failing late in the spawner.
    let container_image = require_section_string(section, "container_image", "agent")?
        .trim()
        .to_string();
    let workdir_root = require_section_string(section, "workdir_root", "agent")?
        .trim()
        .to_string();
    if !backend.is_handover() {
        if model.is_empty() {
            return Err(ConfigError(
                "agent model: required when the agent: section is present".to_string(),
            ));
        }
        if !valid_model_name(&model) {
            return Err(ConfigError(format!(
                "agent model: invalid model {shown:?}",
                shown = shown_config_label(&model)
            )));
        }
        if !model_prices.contains_key(&model) {
            return Err(ConfigError(format!(
                "agent model: no price configured for model {shown:?}",
                shown = shown_config_label(&model)
            )));
        }
        if container_image.is_empty() {
            return Err(ConfigError(
                "agent container_image: required when the agent: section is present".to_string(),
            ));
        }
        if workdir_root.is_empty() {
            return Err(ConfigError(
                "agent workdir_root: required when the agent: section is present".to_string(),
            ));
        }
    }
    if backend.is_handover() && container_image.is_empty() {
        return Err(ConfigError(format!(
            "agent container_image: required when backend is {} (the daemon cleans specs with that image's spec-cleaner in an isolated container; no worker variant cleans)",
            backend.as_str()
        )));
    }
    // The external backend's grader identity: the review
    // agent the verdict sidecar must name. Required when the
    // backend is `external` — without it the daemon could not
    // tell the watcher which grader to expect, and collect
    // would have nothing to bind the sidecar to. A prefix
    // containing whitespace or `:` cannot render as
    // `{prefix}:{run_id}`, so it fails at load like a bad
    // model name. Other backends ignore it.
    let grader_prefix = require_section_string(section, "grader_prefix", "agent")?;
    let grader_prefix = grader_prefix.trim().to_string();
    let grader_prefix = if backend == AgentBackend::External {
        if grader_prefix.is_empty() {
            return Err(ConfigError(
                "agent grader_prefix: required when backend is external".to_string(),
            ));
        }
        if grader_prefix.contains(char::is_whitespace) || grader_prefix.contains(':') {
            return Err(ConfigError(format!(
                "agent grader_prefix: invalid grader prefix {shown:?}",
                shown = shown_config_label(&grader_prefix)
            )));
        }
        Some(grader_prefix)
    } else if grader_prefix.is_empty() {
        None
    } else {
        Some(grader_prefix)
    };
    let max_run_secs = require_section_int(
        section,
        "max_run_secs",
        "agent",
        DEFAULT_AGENT_MAX_RUN_SECS as i64,
        1,
        i64::MAX,
    )? as u64;
    let muse_claim_window_secs = require_section_int(
        section,
        "muse_claim_window_secs",
        "agent",
        DEFAULT_CLAIM_WINDOW_SECS as i64,
        1,
        i64::MAX,
    )? as u64;
    let external_claim_window_secs = require_section_int(
        section,
        "external_claim_window_secs",
        "agent",
        DEFAULT_CLAIM_WINDOW_SECS as i64,
        1,
        i64::MAX,
    )? as u64;
    // The egress allowlist parses on every backend, so a bad
    // entry fails at load even where the list is ignored; the
    // container-bearing backends require it non-empty, because
    // the worker and daemon-grader containers have no network
    // and the daemon proxy is their only egress. A handover
    // backend whose model,
    // image, and workdir would otherwise configure the
    // opencode fallback requires it too: without a list the
    // fallback is unavailable, and that loss is explicit at
    // load instead of surfacing as a dry-run refusal during a
    // watcher outage. A handover-only section (no fallback
    // fields, partial fields, or a model shape that never
    // selected the fallback) needs no list.
    let egress_entries = require_list(section, "egress_allowlist")
        .map_err(|e| ConfigError(e.0.replacen("egress_allowlist", "agent egress_allowlist", 1)))?;
    let egress_allowlist = crate::worker_egress::parse_allowlist(&egress_entries)
        .map_err(|e| ConfigError(format!("agent egress_allowlist: {e}")))?;
    if egress_allowlist.is_empty() {
        if backend.container_bearing() {
            return Err(ConfigError(
                "agent egress_allowlist: required when backend is opencode or auto (the worker and daemon-grader containers have no network; list the model provider and upstream hosts they may reach)"
                    .to_string(),
            ));
        }
        if backend.is_handover()
            && opencode_fields_configured(&model, &container_image, &workdir_root)
        {
            return Err(ConfigError(format!(
                "agent egress_allowlist: required when backend is {} and model, container_image, and workdir_root configure the opencode fallback (the worker and daemon-grader containers have no network; list the model provider and upstream hosts they may reach, or remove the fallback fields for a handover-only setup)",
                backend.as_str()
            )));
        }
    }
    let settings = AgentSettings {
        command,
        model,
        container_image,
        workdir_root,
        max_run_secs,
        backend,
        agent,
        grader_prefix,
        muse_claim_window_secs,
        external_claim_window_secs,
        egress_allowlist,
    };
    // A configured daemon grader reserves and meters a
    // nonzero estimate at the agent model's price, whatever
    // the worker backend: a handover backend with the
    // opencode container fields set grades with that model,
    // so an unpriced model fails at load instead of denying
    // every fresh grade at collect time. Both estimates zero
    // reserves and records nothing and needs no grader price
    // (`check_grader` still enforces budget eligibility, but
    // prices nothing), so no grader price is required then;
    // the opencode/auto backend price requirement above stands
    // either way.
    // A container backend (`opencode`/`auto`) requires the
    // daemon grader for live filing, and the grader drives
    // the opencode CLI on the configured command: a wrapper
    // command would load and then select the unavailable
    // grader on every fresh grade, discovered one completed
    // job at a time. Refuse it at load, naming the command
    // shape that grades. A handover backend keeps its own
    // command (`muse`, an external watcher); its grader
    // simply stays unconfigured unless the command is
    // opencode.
    if settings.backend.container_bearing() && !settings.grader_configured() {
        return Err(ConfigError(format!(
            "agent command: {:?} cannot run the daemon grader a {} backend requires (the grader drives the opencode CLI; name the opencode command itself, a path ending in opencode included, not a wrapper)",
            settings.command,
            settings.backend.as_str()
        )));
    }
    let estimate_nonzero = observer.action_unit_estimate_input_tokens > 0
        || observer.action_unit_estimate_output_tokens > 0;
    if settings.grader_configured()
        && estimate_nonzero
        && !model_prices.contains_key(&settings.model)
    {
        return Err(ConfigError(format!(
            "agent model: no price configured for daemon grader model {:?}",
            settings.model
        )));
    }
    Ok(Some(settings))
}

/// One configured forge: the forge name and the instance label
/// the queue handle keys on. The label is the part after `:` in
/// the config entry (`obs:api.opensuse.org`), or the forge name
/// when the entry names no instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeEntry {
    /// The forge name, e.g. `obs`.
    pub forge: String,
    /// The instance label, e.g. `api.opensuse.org`.
    pub instance: String,
}

impl ForgeEntry {
    /// The forge this entry names, parsed the one way the
    /// registry parses it: an unparsable name names no forge
    /// (the config loader rejects it; a directly built entry
    /// is skipped the same way everywhere). Every
    /// configured-forge check reads this, never the raw
    /// string, so status, discovery, and the poll cannot
    /// disagree about what is configured.
    pub fn kind(&self) -> Option<ForgeKind> {
        self.forge.parse().ok()
    }
}

/// Validate a string list at config load: every entry judged
/// by `valid`, stored trimmed when `trim` (a padded entry never
/// matches what the poll compares against) or verbatim when
/// not, duplicates dropped first-seen when `dedup`. The error
/// names `label` and the `expected` shape; the shown entry is
/// redacted. The one list-validator loop the assignee/project/
/// repo/package/exclusion lists share — each keeps its own
/// judge, label and storage policy as parameters.
pub(crate) fn validate_string_list(
    entries: Vec<String>,
    label: &str,
    expected: &str,
    trim: bool,
    dedup: bool,
    valid: impl Fn(&str) -> bool,
) -> Result<Vec<String>, ConfigError> {
    let mut out: Vec<String> = Vec::new();
    for entry in &entries {
        let judged = if trim { entry.trim() } else { entry.as_str() };
        if !valid(judged) {
            return Err(ConfigError(format!(
                "invalid {label} entry {shown:?}: expected {expected}",
                shown = shown_config_label(entry),
                label = label,
                expected = expected
            )));
        }
        let stored = judged.to_string();
        if !dedup || !out.contains(&stored) {
            out.push(stored);
        }
    }
    Ok(out)
}

/// Validate the `bugzilla_assignees` value at config load: every
/// entry is an assignee email the bugwarden poll selects for.
/// An entry that is not an email address can never
/// match a Bugzilla `assigned_to`, so it fails here, not as a
/// poll that silently selects nothing. Entries are trimmed — a
/// padded address never matches either — and a bare `@`, an
/// empty entry, or an entry with more than one `@` (`a@b@c`,
/// `a@@b`) is rejected the same way: the poll matches with
/// `eq_ignore_ascii_case`, so a double-`@` entry would poll
/// silently-empty instead of failing here.
pub(crate) fn validate_bugzilla_assignees(
    assignees: Vec<String>,
) -> Result<Vec<String>, ConfigError> {
    validate_string_list(
        assignees,
        "bugzilla_assignees",
        "an email address",
        true,
        false,
        is_email_like,
    )
}

/// The longest JQL the Jira source may execute, in bytes: the
/// base fragment plus the invariant clauses.
/// The bound is on the wire size, not the character count — the
/// executed query travels as a URL query parameter, so a multi-byte
/// character costs its UTF-8 bytes. The bound is fail-closed at
/// config load: a selection that would build a longer query is a
/// config error, not a poll that fails every cycle. 4096 stays far
/// above any real selection — a base fragment plus full project
/// and assignee lists — while keeping the GET form inside
/// practical URL limits.
pub const MAX_JIRA_BUILT_JQL_BYTES: usize = 4096;

/// A JQL string literal: double-quoted, with backslash and double
/// quote escaped (the JQL escaping rules). Assignees render through
/// this so an accountId can never break out of the `IN (...)`
/// list — a comma would split the list, a paren would break the
/// containment. Load-time validation rejects those characters
/// outright (see `validate_jira_assignees`); the quoting is the
/// second half, so a value cannot break out of the quoted literal
/// even for a caller that bypasses validation — only `"` and `\`
/// can terminate a double-quoted JQL literal, and both are escaped
/// here. Control characters are escaped too — `\t`, `\n`, `\r` in
/// their short forms, any other control character as `\uXXXX`
/// (JQL's valid escape forms) — so a raw control character never
/// reaches the wire: Jira rejects one inside a quoted literal.
pub(crate) fn jql_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => {
                // JQL's remaining valid escape form for a control
                // character with no short form.
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The JQL the Jira source executes for this config: the base
/// fragment, parenthesised so an operator `OR`
/// cannot escape the appended clauses, plus the invariant clauses
/// the source owns (project scope, open rule, assignee rule). A
/// clause with nothing to select is omitted, not rendered empty:
/// `()` and `IN ()` are not valid JQL. Assignees render as quoted
/// JQL string literals (`jql_quote`), so a value can never split
/// the `IN` list. This is the single definition of the built
/// shape: the load-time length bound checks this string, and the
/// poll executes it.
pub(crate) fn build_jira_jql(base: &str, projects: &[String], assignees: &[String]) -> String {
    let mut clauses = Vec::new();
    if !base.is_empty() {
        clauses.push(format!("({base})"));
    }
    if !projects.is_empty() {
        clauses.push(format!("project IN ({})", projects.join(", ")));
    }
    clauses.push("statusCategory != Done".to_string());
    if !assignees.is_empty() {
        let quoted: Vec<String> = assignees.iter().map(|a| jql_quote(a)).collect();
        clauses.push(format!("assignee IN ({})", quoted.join(", ")));
    }
    clauses.join(" AND ")
}

/// Validate the `jira_search` value at config load: the base JQL
/// fragment, trimmed. A whitespace-only base is empty, not
/// configured — the poll gates on `is_empty()`, so a blank base
/// must not count as one. Trimming is safe: JQL ignores
/// surrounding whitespace. The builder wraps the base in parens,
/// so an unbalanced paren would break out of that containment and
/// widen the query (`X) OR (Y` turns the appended clauses into one
/// arm of the `OR`): parens must balance outside string literals,
/// and a string literal must close. The scan is quote-aware — a
/// paren inside `'...'` or `"..."` is literal, and a backslash
/// escapes the next character — so a fragment like
/// `summary ~ "foo ("` still loads. A backslash outside a
/// string literal is rejected: JQL allows a backslash escape only
/// inside a quoted string, so a bare or trailing backslash would
/// fail at Jira poll time.
pub(crate) fn validate_jira_search(raw: String) -> Result<String, ConfigError> {
    let trimmed = raw.trim();
    let mut depth: i32 = 0;
    let mut string: Option<char> = None;
    let mut escaped = false;
    for c in trimmed.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match string {
            Some(q) => {
                if c == '\\' {
                    escaped = true;
                } else if c == q {
                    string = None;
                }
            }
            None => match c {
                '\\' => {
                    return Err(ConfigError(format!(
                        "invalid jira_search {shown:?}: backslash outside a string literal in the base JQL fragment — JQL allows a backslash escape only inside a quoted string, so a bare backslash fails at Jira poll time",
                        shown = shown_config_line(&raw)
                    )));
                }
                '\'' | '"' => string = Some(c),
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth < 0 {
                        return Err(ConfigError(format!(
                            "invalid jira_search {shown:?}: unbalanced ')' in the base JQL fragment — the builder wraps the base in parens, so an unbalanced paren breaks out of that containment",
                            shown = shown_config_line(&raw)
                        )));
                    }
                }
                _ => {}
            },
        }
    }
    if let Some(q) = string {
        return Err(ConfigError(format!(
            "invalid jira_search {shown:?}: unterminated {q} string in the base JQL fragment",
            q = q,
            shown = shown_config_line(&raw)
        )));
    }
    if depth != 0 {
        return Err(ConfigError(format!(
            "invalid jira_search {shown:?}: unbalanced '(' in the base JQL fragment — the builder wraps the base in parens, so an unbalanced paren breaks out of that containment",
            shown = shown_config_line(&raw)
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate the `jira_assignees` value at config load: every entry
/// is a Jira accountId the Jira poll selects for. An entry
/// that is not an accountId — empty, whitespace, an email address,
/// or carrying a JQL metacharacter — can never match a JQL assignee,
/// so it fails here, not as a poll that silently selects nothing.
/// A comma would split the `IN` list, parens would break the base
/// containment, and a quote or backslash would break out of the
/// quoted literal the builder renders; a colon stays allowed, since
/// accountIds carry one (`557058:<uuid>`). Entries are trimmed —
/// a padded accountId never matches either. This mirrors
/// `validate_bugzilla_assignees` with the Jira shape: the
/// accountId has no `@`, and no email form is accepted.
pub(crate) fn validate_jira_assignees(assignees: Vec<String>) -> Result<Vec<String>, ConfigError> {
    validate_string_list(
        assignees,
        "jira_assignees",
        "a Jira accountId (no whitespace, no '@', and no JQL metacharacters — ',', '(', ')', quotes, or backslash)",
        true,
        false,
        |trimmed| {
            let has_metachar = trimmed
                .chars()
                .any(|c| c.is_control() || matches!(c, ',' | '(' | ')' | '"' | '\'' | '\\'));
            !trimmed.is_empty() && no_whitespace(trimmed) && !trimmed.contains('@') && !has_metachar
        },
    )
}

/// Validate the `jira_projects` value at config load: every entry
/// is a Jira project key the Jira poll selects for. A key
/// is at least two characters, starts with an uppercase letter,
/// and contains only uppercase letters and digits
/// (`[A-Z][A-Z0-9]+`) — the Jira Cloud key shape; a shorter,
/// digit-leading, lowercase, or punctuated key can never match a
/// JQL `project IN`, so it fails here, not as a poll that
/// silently selects nothing. Entries are trimmed.
pub(crate) fn validate_jira_projects(projects: Vec<String>) -> Result<Vec<String>, ConfigError> {
    validate_string_list(
        projects,
        "jira_projects",
        "a Jira project key ([A-Z][A-Z0-9]+)",
        true,
        false,
        is_project_key,
    )
}

/// Validate the `jira_base_url` value at config load: the Jira
/// Cloud instance base URL, or empty (unset). A non-empty value
/// must be an `https` URL with a bare host — no path, query,
/// fragment, userinfo, port, backslash, %-encoding, or whitespace
/// — so the stored value is always join-ready for the
/// search path appended to it. The scheme
/// check is case-insensitive (RFC 3986); `http://` is rejected
/// explicitly with its own message, like the `forges` check — the
/// loader never upgrades it to https. A trailing slash is stripped.
pub(crate) fn validate_jira_base_url(raw: String) -> Result<String, ConfigError> {
    validate_bare_https_base(&raw, "jira_base_url", "Jira")
}

/// Validate a bare-https instance base URL (`jira_base_url` /
/// `redmine_base_url`): empty is unset; a non-empty value must
/// be an `https` URL with a bare host — no path, query,
/// fragment, userinfo, port, backslash, %-encoding, or
/// whitespace — so the stored value is join-ready for the path
/// appended to it. `http://` is rejected with its own message;
/// the loader never upgrades it. A trailing slash is stripped
/// by `validate_https_base`. `label` names the config key,
/// `instance` the unnamed-instance wording.
pub(crate) fn validate_bare_https_base(
    raw: &str,
    label: &str,
    instance: &str,
) -> Result<String, ConfigError> {
    let shown = shown_config_line(raw);
    let base = validate_https_base(raw).map_err(|error| {
        let detail = match error {
            HttpsBaseError::HttpRejected => {
                "expected an https:// URL (http:// is not accepted)".to_string()
            }
            HttpsBaseError::NotHttps => format!(
                "expected an https:// URL (or empty to leave the {instance} instance unnamed)",
                instance = instance
            ),
            HttpsBaseError::NotBareHost => "expected an https:// URL with a bare host (no path, query, fragment, userinfo, port, backslash, %-encoding, or whitespace)".to_string(),
        };
        ConfigError(format!(
            "invalid {label} {shown:?}: {detail}",
            label = label
        ))
    })?;
    // Stricter than a generic https base: a bare host only — no
    // userinfo, port, backslash, or %-encoding. The shared
    // helper allows those (a forge host may carry a port), so
    // they are rejected here, with the same message.
    let host = base.strip_prefix("https://").unwrap_or(&base);
    if host.chars().any(|c| matches!(c, '@' | ':' | '\\' | '%')) {
        return Err(ConfigError(format!(
            "invalid {label} {shown:?}: expected an https:// URL with a bare host (no path, query, fragment, userinfo, port, backslash, %-encoding, or whitespace)",
            label = label
        )));
    }
    Ok(base)
}

/// Validate the `redmine_assignees` value at config load: every
/// entry is a Redmine user id the Redmine poll selects for, as a
/// quoted decimal string (the list loader takes strings only).
/// An entry that is not a positive integer — a login, an email,
/// zero — can never match an `assigned_to_id`, so it fails here,
/// not as a poll that silently selects nothing. Entries are
/// trimmed and duplicates dropped, first-seen wins: a doubled id
/// would poll the same leg twice.
pub(crate) fn validate_redmine_assignees(assignees: Vec<String>) -> Result<Vec<u64>, ConfigError> {
    let mut entries: Vec<u64> = Vec::new();
    for assignee in &assignees {
        let trimmed = assignee.trim();
        let parsed = trimmed.parse::<u64>().ok().filter(|id| *id > 0);
        let Some(id) = parsed else {
            return Err(ConfigError(format!(
                "invalid redmine_assignees entry {shown:?}: expected a Redmine user id (a quoted positive integer)",
                shown = shown_config_label(assignee)
            )));
        };
        if !entries.contains(&id) {
            entries.push(id);
        }
    }
    Ok(entries)
}

/// Validate the `redmine_base_url` value at config load: the
/// Redmine instance base URL, or empty (unset). A non-empty
/// value must be an `https` URL with a bare host — no path,
/// query, fragment, userinfo, port, backslash, %-encoding, or
/// whitespace — so the stored value is always join-ready for
/// the issue-list path appended to it. The scheme check is
/// case-insensitive (RFC 3986); `http://` is rejected
/// explicitly with its own message — the loader never upgrades
/// it to https, and the API key never travels over plain http.
/// A trailing slash is stripped.
pub(crate) fn validate_redmine_base_url(raw: String) -> Result<String, ConfigError> {
    validate_bare_https_base(&raw, "redmine_base_url", "Redmine")
}

/// Check the built Jira JQL against `MAX_JIRA_BUILT_JQL_BYTES`
/// at config load: the executed query stays
/// short — base plus the short invariant clauses — and a bound breach is
/// a config error, not a poll that fails every cycle.
pub(crate) fn validate_jira_built_jql_len(
    base: &str,
    projects: &[String],
    assignees: &[String],
) -> Result<(), ConfigError> {
    let built = build_jira_jql(base, projects, assignees);
    if built.len() > MAX_JIRA_BUILT_JQL_BYTES {
        return Err(ConfigError(format!(
            "invalid Jira selection: the built JQL is {} bytes, over the {} limit — shorten the base fragment (jira_search) or the project/assignee lists",
            built.len(),
            MAX_JIRA_BUILT_JQL_BYTES
        )));
    }
    Ok(())
}

/// Validate a `github_repos` value at config load (`shown_key`
/// names the key being validated, already redacted by the caller
/// when its host suffix may not echo, so a per-host failure
/// names its key): every entry is an `owner/repo` spelling the GitHub source polls. An
/// entry that is not `owner/repo` can never match a pull request
/// target, so it fails here, not as a poll that silently selects
/// nothing. Entries are trimmed, and duplicates are dropped,
/// first-seen wins (like `forges`).
pub(crate) fn validate_github_repos(
    shown_key: &str,
    repos: Vec<String>,
) -> Result<Vec<String>, ConfigError> {
    validate_string_list(repos, shown_key, "owner/repo", true, true, is_owner_repo)
}

/// Validate a `github_queue_orgs` value (`shown_key` as in
/// [`validate_github_repos`]): every entry is one bare owner
/// name the queue search names with `org:`/`user:`.
pub(crate) fn validate_github_queue_orgs(
    shown_key: &str,
    orgs: Vec<String>,
) -> Result<Vec<String>, ConfigError> {
    validate_string_list(orgs, shown_key, "owner name", true, true, |org| {
        !org.is_empty()
            && org.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !org.starts_with('-')
            && !org.ends_with('-')
    })
}

/// Validate the per-host `github_repos_<HOST>` keys.
pub(crate) fn validate_github_repos_by_host(
    map: &yaml_serde::Mapping,
    forges: &[ForgeEntry],
) -> Result<BTreeMap<String, Vec<String>>, ConfigError> {
    validate_github_list_by_host(map, forges, "github_repos", validate_github_repos)
}

/// Validate the per-host `github_queue_orgs_<HOST>` keys.
pub(crate) fn validate_github_queue_orgs_by_host(
    map: &yaml_serde::Mapping,
    forges: &[ForgeEntry],
) -> Result<BTreeMap<String, Vec<String>>, ConfigError> {
    validate_github_list_by_host(map, forges, "github_queue_orgs", validate_github_queue_orgs)
}

/// Validate the per-host `github_queue_repos_<HOST>` keys.
pub(crate) fn validate_github_queue_repos_by_host(
    map: &yaml_serde::Mapping,
    forges: &[ForgeEntry],
) -> Result<BTreeMap<String, Vec<String>>, ConfigError> {
    validate_github_list_by_host(map, forges, "github_queue_repos", validate_github_repos)
}

/// Validate one family's per-host `<prefix>_<HOST>` keys:
/// one key per configured non-default GitHub host, the host
/// spelled as the per-host token variables spell it. The
/// default host reads the base key, never a suffixed one; a
/// key for an unconfigured host, or two hosts spelling to
/// one key, fails here instead of silently polling nothing
/// (or the wrong host). Each list validates as the base
/// list does.
fn validate_github_list_by_host(
    map: &yaml_serde::Mapping,
    forges: &[ForgeEntry],
    prefix: &str,
    validate: fn(&str, Vec<String>) -> Result<Vec<String>, ConfigError>,
) -> Result<BTreeMap<String, Vec<String>>, ConfigError> {
    let mut expected: BTreeMap<String, String> = BTreeMap::new();
    for entry in forges {
        if entry.kind() != Some(ForgeKind::GitHub) {
            continue;
        }
        let host = ForgeKind::GitHub.normalize_host(&entry.instance);
        if host == crate::sources::github::DEFAULT_HOST {
            continue;
        }
        let key = format!("{prefix}_{}", crate::sources::host_suffix(&host));
        if let Some(first) = expected.insert(key.clone(), host.clone()) {
            // One host spelled twice is not a collision;
            // only different hosts spelling to one key fail.
            if first != host {
                let (shown_first, shown_host, shown_key) =
                    shown_host_collision(&first, &host, &key, prefix);
                return Err(ConfigError(format!(
                    "hosts {shown_first:?} and {shown_host:?} spell the same {prefix} key {shown_key:?}"
                )));
            }
        }
    }
    let default_key = format!(
        "{prefix}_{}",
        crate::sources::host_suffix(crate::sources::github::DEFAULT_HOST)
    );
    if map.get(default_key.as_str()).is_some() {
        return Err(ConfigError(format!(
            "key {shown:?} is unused: the default host reads {prefix}, never a suffixed key",
            shown = shown_config_label(&default_key)
        )));
    }
    let suffixed = format!("{prefix}_");
    let mut by_host = BTreeMap::new();
    for key in map.keys().map(key_as_str) {
        if !key.starts_with(&suffixed) {
            continue;
        }
        let Some(host) = expected.get(&key) else {
            return Err(ConfigError(format!(
                "key {shown:?} names no configured GitHub host; add a github:<host> forges entry or drop the key",
                // The suffix is arbitrary operator text:
                // only the known prefix rides.
                shown = format!("{prefix}_<redacted>")
            )));
        };
        let shown_key = if shown_config_label(host).contains("<redacted>") {
            format!("{prefix}_<redacted>")
        } else {
            key.clone()
        };
        let entries = validate(&shown_key, require_list_shown(map, &key, &shown_key)?)?;
        by_host.insert(host.clone(), entries);
    }
    Ok(by_host)
}

/// Validate the `forges` value at config load: every entry must
/// name a forge kind the source registry knows (`ForgeKind`'s
/// parser is the one spelling table), with an optional
/// `:instance` label after the name. Only `obs`, `gitea`,
/// `github`, and `gitlab` take an instance; the label must
/// be non-empty with no colon or whitespace, and a bare host (no
/// userinfo, path, or backslash). Duplicate entries
/// (same forge, same instance) are dropped, first-seen order kept.
/// `github` and `gitlab` take one host per entry, and any number of
/// entries: each host polls with its own token, so a second host
/// loads. An unknown name fails here, not at the first poll cycle.
pub(crate) fn validate_forges(forges: Vec<String>) -> Result<Vec<ForgeEntry>, ConfigError> {
    let mut entries = Vec::new();
    for forge in &forges {
        let shown = shown_config_line(forge);
        let (name, instance) = match forge.split_once(':') {
            Some((name, instance)) => (name, Some(instance)),
            None => (forge.as_str(), None),
        };
        // The parser is the one spelling table: a newly
        // supported forge kind validates here without a
        // second list drifting behind it.
        let kind: ForgeKind = name.parse().map_err(|_| {
            ConfigError(format!(
                "invalid forges entry {shown:?}: expected one of {}",
                ForgeKind::ALL.map(|kind| kind.as_str()).join(", ")
            ))
        })?;
        // An `http://` label is rejected explicitly, with its own
        // message: the normalizer never upgrades it to https, and
        // the colon check below would otherwise reject it with a
        // misleading message about colons.
        if matches!(kind, ForgeKind::GitHub | ForgeKind::GitLab)
            && instance.is_some_and(|label| label.to_ascii_lowercase().starts_with("http://"))
        {
            return Err(ConfigError(format!(
                "invalid forges entry {shown:?}: http:// labels are not accepted; use the bare host (https only)"
            )));
        }
        let instance = match instance {
            Some(label) => {
                if label.is_empty() || label.contains(':') || label.contains(char::is_whitespace) {
                    return Err(ConfigError(format!(
                        "invalid forges entry {shown:?}: the instance after ':' must be non-empty with no colon or whitespace"
                    )));
                }
                if !matches!(
                    kind,
                    ForgeKind::Obs | ForgeKind::Gitea | ForgeKind::GitHub | ForgeKind::GitLab
                ) {
                    return Err(ConfigError(format!(
                        "invalid forges entry {shown:?}: only obs, gitea, github and gitlab entries take an instance label"
                    )));
                }
                // A label is a bare host: userinfo or a path in it
                // would build a base that polls the wrong host — a
                // `user@` label sends the bearer token to the host
                // after the `@`, and a `/` or `\` builds a path
                // under a host the label only pretends to name.
                // The normalizer's own tolerance (a trailing slash,
                // the API suffix) is already folded in, so the
                // check reads the normalized host, not the raw
                // label.
                let normalized = kind.normalize_host(label);
                let bare = normalized.trim_end_matches('/');
                if bare.contains('@') || bare.contains('/') || bare.contains('\\') {
                    return Err(ConfigError(format!(
                        "invalid forges entry {shown:?}: the instance after ':' must be a bare host (no userinfo, path, or backslash)"
                    )));
                }
                label.to_string()
            }
            None => name.to_string(),
        };
        let entry = ForgeEntry {
            forge: name.to_string(),
            instance,
        };
        if !entries.contains(&entry) {
            entries.push(entry);
        }
    }
    // Two hosts of one forge spelling to one host-suffix
    // credential key are a collision: `ghe.example.com` and
    // `ghe-example.com` both read `GITHUB_TOKEN_GHE_EXAMPLE_COM`,
    // so one host's token would be presented to the other.
    // Reject at load, like the `github_repos_<HOST>` key
    // collision. The default host reads the plain variable and
    // cannot collide with a suffixed one.
    for (kind, base, default_host) in [
        (
            ForgeKind::GitHub,
            crate::sources::github::TOKEN_ENV,
            crate::sources::github::DEFAULT_HOST,
        ),
        (
            ForgeKind::GitLab,
            crate::sources::gitlab::TOKEN_ENV,
            crate::sources::gitlab::DEFAULT_HOST,
        ),
    ] {
        let mut seen: BTreeMap<String, String> = BTreeMap::new();
        for entry in &entries {
            if entry.kind() != Some(kind) {
                continue;
            }
            let host = kind.normalize_host(&entry.instance);
            if host == default_host {
                continue;
            }
            let var = crate::sources::token_var_for_host(base, default_host, &host);
            if let Some(first) = seen.insert(var.clone(), host.clone())
                && first != host
            {
                let (shown_first, shown_host, shown_var) =
                    shown_host_collision(&first, &host, &var, base);
                return Err(ConfigError(format!(
                    "hosts {shown_first:?} and {shown_host:?} spell the same credential variable {shown_var:?}"
                )));
            }
        }
    }
    Ok(entries)
}

/// The mode boundary: the most restrictive mode the process has run
/// in, as a ratchet. Reloads move only toward safe: `dry_run`,
/// `report_only`, `kill_switch` and `testing` may turn on, not off;
/// review stages may turn off, not on; releaser mode only toward
/// disabled. Seeded from startup config with startup overrides
/// substituted; every clamped reload ratchets for the process
/// lifetime. Leaving a safe mode takes a restart; a config edit
/// alone never flips a running daemon live. Exception: the audited
/// loopback releaser switch persists the mode and moves the
/// boundary in one locked step, and a pre-switch snapshot is
/// discarded by generation check so a pending reload cannot undo
/// it. Target list and Leap scope (`leap_cves`, and `packages` when
/// a startup target is Leap) are held likewise: a reload changing
/// them, or excluding a listed Leap package, is refused. The state
/// namespace is fixed at startup, so a dry-on reload stops filing
/// at once while the shadow preview persists only after restart.
#[derive(Debug, Clone)]
pub struct ModeBoundary {
    pub(crate) dry_run_override: Option<bool>,
    pub(crate) testing_override: Option<bool>,
    pub(crate) dry_run: bool,
    pub(crate) report_only: bool,
    pub(crate) kill_switch: bool,
    pub(crate) testing: bool,
    pub(crate) review_comment_stage: bool,
    pub(crate) review_request_changes_stage: bool,
    pub(crate) review_accept_stage: bool,
    pub(crate) review_follow_up_stage: bool,
    pub(crate) releaser_mode: ReleaserMode,
    /// The trust surfaces, ratcheted toward human like the
    /// releaser mode; `trust.releaser` mirrors it.
    pub(crate) trust: TrustSettings,
    /// Bumped by every successful operator releaser-mode
    /// switch. A reload snapshot carries the generation it
    /// was read under; a mismatch at clamp time means the
    /// snapshot predates a switch and its releaser mode is
    /// stale, however safe it looks.
    pub(crate) releaser_switch_generation: u64,
    /// The startup target list: a reload naming other targets
    /// is refused (see the boundary doc).
    pub(crate) targets: Vec<Target>,
    /// The startup Leap CVE list: a reload naming other CVEs is
    /// refused (see the boundary doc).
    pub(crate) leap_cves: Vec<LeapCve>,
    /// The startup package list, held only when a startup
    /// target is Leap (see the boundary doc).
    pub(crate) leap_packages: Option<Vec<String>>,
    /// The refused set last logged, shared by every holder:
    /// a refusal logs once per distinct set process-wide,
    /// not once per holder or per reload. Seeded with the
    /// startup override mismatch, which is the operator's
    /// deliberate choice, not a refused flip.
    pub(crate) refused_logged: Vec<&'static str>,
}

impl ModeBoundary {
    /// Seed the boundary from the startup config and the
    /// startup dry-run/testing overrides (CLI flag > env var,
    /// fixed for the run): the effective startup mode is the
    /// boundary.
    pub fn new(
        startup: &Config,
        dry_run_override: Option<bool>,
        testing_override: Option<bool>,
    ) -> Self {
        let mut boundary = ModeBoundary {
            dry_run_override,
            testing_override,
            dry_run: dry_run_override.unwrap_or(startup.dry_run),
            report_only: startup.report_only,
            kill_switch: startup.kill_switch,
            testing: testing_override.unwrap_or(startup.testing),
            review_comment_stage: startup.review_comment_stage,
            review_request_changes_stage: startup.review_request_changes_stage,
            review_accept_stage: startup.review_accept_stage,
            review_follow_up_stage: startup.review_follow_up_stage,
            releaser_mode: startup.releaser_mode,
            trust: startup.trust,
            releaser_switch_generation: 0,
            targets: startup.targets.clone(),
            leap_cves: startup.leap_cves.clone(),
            leap_packages: startup
                .targets
                .iter()
                .any(Target::is_leap)
                .then(|| startup.packages.clone()),
            refused_logged: Vec::new(),
        };
        // A startup override that disagrees with the file is
        // the deliberate choice, not a refused reload flip:
        // pre-log that set so the first reload holding the
        // same mismatch stays quiet.
        let mut startup = startup.clone();
        boundary.refused_logged = boundary.enforce(&mut startup);
        boundary
    }

    /// Record a refused set; true when it differs from the
    /// last logged set and is non-empty, so the caller logs
    /// it once. Only a fresh load (`fresh_load`) re-arms on
    /// an empty set: enforcing an already-clamped cached
    /// config refuses nothing, and letting that clear the
    /// tracker would re-log the same refusal on the next
    /// fresh load, once per cycle.
    pub(crate) fn note_refused(&mut self, refused: &[&'static str], fresh_load: bool) -> bool {
        if refused.is_empty() && !fresh_load {
            return false;
        }
        if refused == self.refused_logged {
            return false;
        }
        self.refused_logged = refused.to_vec();
        !refused.is_empty()
    }

    /// The gate this boundary resolves to: the ratcheted
    /// safe-mode flags as one `LiveGate`, testing included.
    /// The shared broker state publishes it, so a flip the
    /// API or daemon reload observes binds running brokers.
    pub fn gate(&self) -> crate::live_gate::LiveGate {
        use crate::live_gate::LiveGate;
        if self.kill_switch {
            LiveGate::KillSwitch
        } else if self.dry_run {
            LiveGate::DryRun
        } else if self.report_only {
            LiveGate::ReportOnly
        } else if self.testing {
            LiveGate::Testing
        } else {
            LiveGate::Live
        }
    }

    /// Hold `config` to the boundary without ratcheting:
    /// every away-from-safe field is forced back to the
    /// boundary value. Returns the names of the fields that
    /// were refused, in a stable order, so the caller can log
    /// the refusal. Serving a cached config goes through
    /// this too, so a boundary another holder ratcheted binds
    /// a config loaded before the ratchet.
    pub fn enforce(&self, config: &mut Config) -> Vec<&'static str> {
        let mut refused = Vec::new();
        let mut toward_on = |name: &'static str, boundary_on: bool, field: &mut bool| {
            if boundary_on && !*field {
                *field = true;
                refused.push(name);
            }
        };
        toward_on("dry_run", self.dry_run, &mut config.dry_run);
        toward_on("report_only", self.report_only, &mut config.report_only);
        toward_on("kill_switch", self.kill_switch, &mut config.kill_switch);
        toward_on("testing", self.testing, &mut config.testing);
        let mut toward_off = |name: &'static str, boundary_on: bool, field: &mut bool| {
            if !boundary_on && *field {
                *field = false;
                refused.push(name);
            }
        };
        toward_off(
            "review_comment_stage",
            self.review_comment_stage,
            &mut config.review_comment_stage,
        );
        toward_off(
            "review_request_changes_stage",
            self.review_request_changes_stage,
            &mut config.review_request_changes_stage,
        );
        toward_off(
            "review_accept_stage",
            self.review_accept_stage,
            &mut config.review_accept_stage,
        );
        toward_off(
            "review_follow_up_stage",
            self.review_follow_up_stage,
            &mut config.review_follow_up_stage,
        );
        // The releaser mode ratchets toward disabled: a
        // reload naming a more permissive mode than the
        // boundary holds is refused and the boundary mode
        // stands, so dry-run cannot be enabled — and live
        // cannot be smuggled past the load refusal — by a
        // file edit alone.
        if config.releaser_mode.rank() > self.releaser_mode.rank() {
            config.releaser_mode = self.releaser_mode;
            refused.push("releaser_mode");
        }
        // Trust surfaces ratchet toward human the same way;
        // the releaser surface mirrors the mode above.
        macro_rules! trust_clamp {
            ($name:literal, $field:ident) => {
                if config.trust.$field.rank() > self.trust.$field.rank() {
                    config.trust.$field = self.trust.$field;
                    refused.push($name);
                }
            };
        }
        trust_clamp!("trust.updater", updater);
        trust_clamp!("trust.review", review);
        trust_clamp!("trust.notify", notify);
        trust_clamp!("trust.incoming", incoming);
        trust_clamp!("trust.decide", decide);
        trust_clamp!("trust.unknown", unknown);
        trust_clamp!("trust.mutations", mutations);
        config.trust.releaser = TrustMode::from_releaser(config.releaser_mode);
        if config.targets != self.targets {
            config.targets = self.targets.clone();
            refused.push("targets");
        }
        if config.leap_cves != self.leap_cves {
            config.leap_cves = self.leap_cves.clone();
            refused.push("leap_cves");
        }
        if let Some(packages) = &self.leap_packages
            && config.packages != *packages
        {
            config.packages = packages.clone();
            refused.push("packages");
        }
        if self.leap_packages.is_some() {
            let before = config.exclusions.len();
            config
                .exclusions
                .retain(|package| !self.leap_cves.iter().any(|entry| &entry.package == package));
            if config.exclusions.len() != before {
                refused.push("exclusions");
            }
        }
        refused
    }

    /// Clamp a reloaded config to the boundary and ratchet
    /// the boundary toward the clamped result: a toward-safe
    /// flip in the reload becomes the new boundary. The
    /// dry-run/testing ratchet reads the effective mode, so a
    /// startup override pins its side — a `--live` daemon
    /// stays live when the file flips `dry_run` on and off,
    /// and a `--no-testing` daemon never ratchets into
    /// testing from the file.
    pub fn clamp_reload(&mut self, reloaded: &mut Config) -> Vec<&'static str> {
        let refused = self.enforce(reloaded);
        self.dry_run = self.dry_run_override.unwrap_or(reloaded.dry_run);
        self.report_only |= reloaded.report_only;
        self.kill_switch |= reloaded.kill_switch;
        self.testing = self.testing_override.unwrap_or(reloaded.testing);
        self.review_comment_stage &= reloaded.review_comment_stage;
        self.review_request_changes_stage &= reloaded.review_request_changes_stage;
        self.review_accept_stage &= reloaded.review_accept_stage;
        self.review_follow_up_stage &= reloaded.review_follow_up_stage;
        self.releaser_mode = self.releaser_mode.safer(reloaded.releaser_mode);
        self.trust = self.trust.safer(reloaded.trust);
        self.trust.releaser = TrustMode::from_releaser(self.releaser_mode);
        refused
    }
}

/// The one mode boundary shared by the daemon loop and the
/// API server thread: a safe window either side observes on
/// reload ratchets the boundary for both, so the API never
/// serves live after the daemon has seen safe (or the
/// reverse), however the file flips between a cycle and a
/// request. Cloning shares the same ratchet.
#[derive(Debug, Clone)]
pub struct SharedModeBoundary(std::sync::Arc<std::sync::Mutex<ModeBoundary>>);

impl SharedModeBoundary {
    /// The boundary's current gate; a poisoned boundary
    /// resolves to the kill switch, never toward live.
    pub fn gate(&self) -> crate::live_gate::LiveGate {
        self.0
            .lock()
            .map(|boundary| boundary.gate())
            .unwrap_or(crate::live_gate::LiveGate::KillSwitch)
    }

    /// Publish the boundary restriction — gate and trust
    /// surfaces read under one lock — to the shared
    /// broker state, tighten-only. Every config-reload
    /// path publishes through here, so a safe flip of
    /// either kind binds the running cycle and no reload
    /// path can publish the gate and forget the trust.
    pub fn publish_restriction(&self, broker_state: &crate::worker_broker::BrokerState) {
        let (gate, trust) = self
            .0
            .lock()
            .map(|boundary| (boundary.gate(), boundary.trust))
            .unwrap_or((
                crate::live_gate::LiveGate::KillSwitch,
                TrustSettings::all_human(),
            ));
        broker_state.tighten(gate, trust);
    }

    /// Whether a background writer may write into the
    /// startup namespace (`namespace_shadow` is that
    /// namespace's fork) under the boundary's current
    /// gate: dry over shadow and live/report-only/testing
    /// over live may write; dry over live, live over
    /// shadow, and the kill switch over either pause.
    /// Namespace-aware, so a flip the API reload ratchets
    /// binds the next background attempt at once instead
    /// of at the next daemon cycle.
    pub fn allows_namespace_writes(&self, namespace_shadow: bool) -> bool {
        use crate::live_gate::LiveGate;
        match self.gate() {
            LiveGate::KillSwitch => false,
            LiveGate::DryRun => namespace_shadow,
            LiveGate::ReportOnly | LiveGate::Testing | LiveGate::Live => !namespace_shadow,
        }
    }

    /// Seed the shared boundary from the startup config and
    /// the startup dry-run/testing overrides.
    pub fn new(
        startup: &Config,
        dry_run_override: Option<bool>,
        testing_override: Option<bool>,
    ) -> Self {
        SharedModeBoundary(std::sync::Arc::new(std::sync::Mutex::new(
            ModeBoundary::new(startup, dry_run_override, testing_override),
        )))
    }

    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, ModeBoundary> {
        // A poisoned boundary still holds the ratchet; serving
        // the last boundary beats dropping it.
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Clamp a reloaded config and ratchet the shared
    /// boundary (see `ModeBoundary::clamp_reload`).
    /// `snapshot_generation` is the releaser switch
    /// generation captured before the snapshot was read:
    /// when a successful operator switch landed since, the
    /// snapshot's releaser mode predates it and is
    /// discarded for the boundary's current mode, so the
    /// pending clamp cannot ratchet the switch back toward
    /// disabled and strand it there. Every other field
    /// still reloads as read. A refused flip logs once per
    /// distinct refused set, whichever holder observes it
    /// first.
    pub fn clamp_reload(
        &self,
        snapshot_generation: u64,
        reloaded: &mut Config,
    ) -> Vec<&'static str> {
        // Decide the log line under the lock, print it after
        // dropping the guard: a blocked stderr (a full log
        // pipe) must not hold the shared boundary and stall
        // the other holder with it.
        let (refused, log_line) = {
            let mut boundary = self.lock();
            if snapshot_generation != boundary.releaser_switch_generation {
                reloaded.releaser_mode = boundary.releaser_mode;
            }
            let refused = boundary.clamp_reload(reloaded);
            let log_line = refused_log_line(&mut boundary, &refused, true);
            (refused, log_line)
        };
        if let Some(line) = log_line {
            eprintln!("{line}");
        }
        refused
    }

    /// Hold a config to the shared boundary without
    /// ratcheting (see `ModeBoundary::enforce`), logging a
    /// refused flip once per distinct refused set.
    pub fn enforce(&self, config: &mut Config) -> Vec<&'static str> {
        // As in `clamp_reload`: the decision is made under
        // the lock, the print happens after it is dropped.
        let (refused, log_line) = {
            let mut boundary = self.lock();
            let refused = boundary.enforce(config);
            let log_line = refused_log_line(&mut boundary, &refused, false);
            (refused, log_line)
        };
        if let Some(line) = log_line {
            eprintln!("{line}");
        }
        refused
    }
}

/// Why an operator releaser-mode switch refused. `Stale`
/// and `ConfirmRequired` refuse before anything persists;
/// `Persist` means the config write failed and the boundary
/// did not move.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaserModeSwitchError {
    /// The boundary no longer holds the mode the operator
    /// saw when deciding; re-read and decide again.
    Stale { current: ReleaserMode },
    /// Switching toward live needs the explicit confirm;
    /// toward safer never does.
    ConfirmRequired { current: ReleaserMode },
    /// The config persist failed and the boundary did not
    /// move; `current` is the mode that still holds, detail
    /// is for the audit log, never the wire.
    Persist {
        current: ReleaserMode,
        detail: String,
    },
}

impl SharedModeBoundary {
    /// The boundary's current releaser mode: the authority
    /// a switch binds its expected mode to, whatever a
    /// cached config still says.
    pub fn releaser_mode(&self) -> ReleaserMode {
        self.lock().releaser_mode
    }

    /// The current releaser switch generation: capture it
    /// before reading a config snapshot that will later be
    /// clamped, so `clamp_reload` can tell a snapshot that
    /// predates a successful switch from a fresh read.
    pub fn releaser_switch_generation(&self) -> u64 {
        self.lock().releaser_switch_generation
    }

    /// The audited operator releaser-mode switch: the only
    /// path that moves the boundary toward a less-safe
    /// releaser mode without a restart. The expected mode
    /// must still hold (a stale page refuses whole),
    /// switching toward live requires `confirm_live`,
    /// switching toward safer (or staying) never does, and
    /// `persist` — the config-file write — runs under the
    /// boundary lock before the boundary moves, so a reload
    /// cannot interleave a ratchet between the file landing
    /// and the boundary following it, and a failed persist
    /// leaves the boundary exactly where it was. A
    /// successful switch bumps the switch generation, so
    /// snapshots read before it cannot undo it at clamp
    /// time. Returns the previous mode for the audit line.
    /// A config file
    /// edit alone still cannot do any of this: the reload
    /// ratchet in `enforce`/`clamp_reload` is unchanged.
    pub fn operator_switch_releaser_mode(
        &self,
        expected: ReleaserMode,
        target: ReleaserMode,
        confirm_live: bool,
        persist: impl FnOnce() -> Result<(), String>,
    ) -> Result<ReleaserMode, ReleaserModeSwitchError> {
        let mut boundary = self.lock();
        let current = boundary.releaser_mode;
        if current != expected {
            return Err(ReleaserModeSwitchError::Stale { current });
        }
        if target == ReleaserMode::Live && target.rank() > current.rank() && !confirm_live {
            return Err(ReleaserModeSwitchError::ConfirmRequired { current });
        }
        persist().map_err(|detail| ReleaserModeSwitchError::Persist { current, detail })?;
        boundary.releaser_mode = target;
        boundary.trust.releaser = TrustMode::from_releaser(target);
        boundary.releaser_switch_generation = boundary.releaser_switch_generation.wrapping_add(1);
        Ok(current)
    }
}

/// The log line for a refused mode flip when its set is new
/// (see `ModeBoundary::note_refused`), or `None` when the
/// set was already logged. Deciding is separate from
/// printing so the caller prints after dropping the shared
/// boundary lock.
pub(crate) fn refused_log_line(
    boundary: &mut ModeBoundary,
    refused: &[&'static str],
    fresh_load: bool,
) -> Option<String> {
    boundary.note_refused(refused, fresh_load).then(|| {
        format!(
            "config reload refused to move away from safe mode ({}): \
             the effective mode holds until a restart",
            refused.join(", ")
        )
    })
}

impl Default for SharedModeBoundary {
    /// The default config's boundary, for callers with no
    /// startup config to seed from (tests).
    fn default() -> Self {
        SharedModeBoundary::new(&Config::default(), None, None)
    }
}

/// Load and validate the config file at `path`.
pub fn load_config(path: &str) -> Result<Config, ConfigError> {
    let text = open_config_file(std::path::Path::new(path), false, true)
        .and_then(std::io::read_to_string)
        .map_err(|e| ConfigError(format!("cannot read config file {path}: {e}")))?;
    let mut config = load_config_text(&text)?;
    config.path = path.to_string();
    Ok(config)
}

/// Load and validate config from a YAML string (used by the tests).
pub fn load_config_text(text: &str) -> Result<Config, ConfigError> {
    // A config with no real content (empty, or comments only) is
    // the default config; the parser would parse it as `Null`,
    // which is not a mapping, so the empty case is handled here.
    if !text
        .lines()
        .any(|line| !strip_comment(line).trim().is_empty())
    {
        return Ok(Config::default());
    }
    check_subset_syntax(text)?;
    let parsed: yaml_serde::Value = yaml_serde::from_str(text).map_err(|e| {
        // The parser message can echo config text (a key, an
        // anchor, a snippet), so only its location rides
        // along — the pre-pass already names the subset
        // shapes with line numbers.
        match e.location() {
            Some(location) => ConfigError(format!(
                "invalid config: YAML parse error at line {}, column {}",
                location.line(),
                location.column()
            )),
            None => ConfigError("invalid config: YAML parse error".to_string()),
        }
    })?;
    let yaml_serde::Value::Mapping(map) = parsed else {
        return Err(ConfigError(
            "config must be a mapping of key: value pairs".to_string(),
        ));
    };
    validate(&map)
}
