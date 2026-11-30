//! Load and validate freshcrab configuration.
//!
//! The config file is YAML, but only the documented subset is supported
//! (see `docs/runbook.md`): top-level `key: value` scalars (string,
//! integer, boolean) and top-level `key:` followed by `  - item` string
//! lists. The parser is strict: anything outside the
//! subset is rejected, so a bad config fails fast instead of being
//! silently misread. No YAML library is pulled in (standard library
//! only); the rest of the crate uses serde_json for JSON APIs.

use crate::collectors::valid_obs_name;
use crate::target::Target;
use std::collections::HashMap;
use std::fmt;
use std::fs;

/// Error raised when the configuration is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "config error: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

/// A parsed YAML scalar or string list (the only shapes the subset allows).
#[derive(Debug, Clone, PartialEq)]
enum Value {
    Str(String),
    Int(i64),
    Bool(bool),
    List(Vec<String>),
}

const KNOWN_KEYS: &[&str] = &[
    "packages",
    "exclusions",
    "targets",
    "concurrency",
    "daily_sr_cap",
    "kill_switch",
    "report_only",
    "dry_run",
    "home_project",
    "review_comment_stage",
    "review_request_changes_stage",
    "review_accept_stage",
    "hygiene_projects",
    "forges",
    "bugzilla_search",
    "cleanup_interval_hours",
    "cleanup_usage_items_threshold",
    "cleanup_usage_bytes_threshold",
];

/// Validated configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub packages: Vec<String>,
    pub exclusions: Vec<String>,
    /// Distributions to watch. Only Factory runs; a Leap
    /// target parses but the pipeline refuses to run it
    /// (see `docs/leap-and-cve.md` and `Target::is_implemented`).
    /// Default: `[Factory]`.
    pub targets: Vec<Target>,
    pub concurrency: u32,
    pub daily_sr_cap: u32,
    pub kill_switch: bool,
    /// Report-only mode: the watcher runs and the dispatcher does not.
    /// This gates ONLY the dispatcher — the watcher still enqueues, and
    /// in live mode the queue state file is still written (the queue is
    /// the watcher's staging state, not a filing). `dry_run` is the flag
    /// that prevents all writes. Default: true.
    pub report_only: bool,
    /// Dry-run mode: when true, nothing is written or filed; components
    /// print what they WOULD do. Default true (the watcher
    /// is report-only anyway). Overridable by `--dry-run` / `--live` and
    /// by the `FRESHCRAB_DRY_RUN` env var.
    pub dry_run: bool,
    /// The OBS home project the worker branches into (e.g.
    /// `home:scarabeus_iv`). Empty (the default) means "derive it from
    /// the OBS username" (`home:{OSC_USERNAME}`). The worker needs a
    /// branch project to build an SR payload; without it, live filing
    /// escalates and dry-run planning notes the gap.
    pub home_project: String,
    /// The review-queue stages (steps 5-7). Each stage is off by
    /// default and starts only on an explicit go-ahead: the
    /// comment-only stage first, then request-changes (which needs
    /// the comment stage on), then trivial-fix accept (which needs
    /// the request-changes stage on). The kill switch pauses every
    /// stage. Default: all false.
    pub review_comment_stage: bool,
    pub review_request_changes_stage: bool,
    pub review_accept_stage: bool,
    /// The OBS projects the hygiene sweeps run over (issue #22):
    /// own devel projects and home projects. Empty (the default)
    /// means the sweeps run over the home project only; pass
    /// `--project` to sweep a different project for one run.
    pub hygiene_projects: Vec<String>,
    /// The forges the daemon polls each cycle (`src/sources/`):
    /// any of `obs`, `gitea`, `bugwarden`, `github`, `gitlab`,
    /// `jira`. Empty (the default) polls no forge; a newly listed
    /// forge is picked up on the next poll cycle, no restart. An
    /// entry may carry the instance label after a colon —
    /// `obs:api.opensuse.org` — and the queue handle keys on it
    /// (`obs:api.opensuse.org:<id>`); a bare entry keys on the
    /// forge name. Only `obs` and `gitea` entries take an instance
    /// (they are the multi-instance forges); the others poll one
    /// fixed host or are inert, so an instance there is a config
    /// error. Duplicate entries (same forge, same instance) are
    /// dropped at load, so a doubled entry never double-polls.
    pub forges: Vec<ForgeEntry>,
    /// The Bugzilla search the bugwarden source polls
    /// (`quicksearch` text, e.g. a product/component query).
    /// Empty (the default) leaves the bugwarden source
    /// unconfigured: it reports NotConfigured and polls nothing.
    pub bugzilla_search: String,
    /// The cleanup timer interval in hours (`src/cleanup.rs`): the
    /// planner runs a cleanup when this long has passed since the
    /// last run. 0 (the default) disables the timer trigger; the
    /// threshold and manual triggers still work.
    pub cleanup_interval_hours: u32,
    /// The queue-store item count that trips the cleanup threshold
    /// trigger. 0 (the default) disables the item-count leg.
    pub cleanup_usage_items_threshold: u32,
    /// The queue-store file size in bytes that trips the cleanup
    /// threshold trigger. 0 (the default) disables the size leg.
    pub cleanup_usage_bytes_threshold: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            packages: Vec::new(),
            exclusions: Vec::new(),
            targets: vec![Target::Factory],
            concurrency: 3,
            daily_sr_cap: 10,
            kill_switch: false,
            report_only: true,
            dry_run: true,
            home_project: String::new(),
            review_comment_stage: false,
            review_request_changes_stage: false,
            review_accept_stage: false,
            hygiene_projects: Vec::new(),
            forges: Vec::new(),
            bugzilla_search: String::new(),
            cleanup_interval_hours: 0,
            cleanup_usage_items_threshold: 0,
            cleanup_usage_bytes_threshold: 0,
        }
    }
}

impl Config {
    /// True if the package is in scope: watched and not excluded.
    pub fn watched(&self, package: &str) -> bool {
        if self.exclusions.iter().any(|e| e == package) {
            return false;
        }
        if !self.packages.is_empty() {
            return self.packages.iter().any(|p| p == package);
        }
        true
    }

    /// True when a qualified target repository is in the review
    /// queue's watch scope: `project/package` on OBS,
    /// `owner/repo` on Gitea. The match is on the whole
    /// repository, never on the bare package name: a watched
    /// `foo` must not admit `attacker/foo` or `home:alice/foo`.
    /// A `packages` entry matches only when it names the full
    /// repository; the broad default (an empty `packages` list)
    /// watches everything except the exclusions, which are still
    /// matched on the bare package name.
    pub fn watched_repository(&self, repository: &str) -> bool {
        // A repository names a package only when it is exactly
        // `project/package` (OBS) or `owner/repo` (Gitea): a
        // leading slash names no project, and a second slash
        // names no package.
        let Some((project, package)) = repository.split_once('/') else {
            return false;
        };
        if project.is_empty() || package.is_empty() || package.contains('/') {
            return false;
        }
        if self.exclusions.iter().any(|e| e == package) {
            return false;
        }
        if self.packages.is_empty() {
            return true;
        }
        self.packages.iter().any(|p| p == repository)
    }
}

/// Strip a trailing comment (`# ...`) that is preceded by whitespace and
/// not inside quotes. Returns the line without the comment.
fn strip_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single
                && !in_double
                && (i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') =>
            {
                // A `#` at the start or after whitespace starts a comment.
                return line[..i].trim_end();
            }
            _ => {}
        }
        i += 1;
    }
    line
}

/// Parse a scalar value: boolean, integer, or (possibly quoted) string.
fn parse_scalar(raw: &str) -> Result<Value, ConfigError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(ConfigError("empty value".to_string()));
    }
    if raw == "true" {
        return Ok(Value::Bool(true));
    }
    if raw == "false" {
        return Ok(Value::Bool(false));
    }
    // Integers are plain digits with an optional `-`; a leading `+`
    // is rejected (Rust's parser accepts it, the config subset does
    // not — `+3` would otherwise parse as 3).
    if !raw.starts_with('+') {
        if let Ok(n) = raw.parse::<i64>() {
            return Ok(Value::Int(n));
        }
    }
    // Quoted string.
    if raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\'')))
    {
        return Ok(Value::Str(raw[1..raw.len() - 1].to_string()));
    }
    // Unquoted string: reject flow syntax and anything that looks like a
    // nested structure.
    if raw.contains('[') || raw.contains(']') || raw.contains('{') || raw.contains('}') {
        return Err(ConfigError(format!("unsupported value syntax: {raw}")));
    }
    Ok(Value::Str(raw.to_string()))
}

/// Parse the documented YAML subset into a key/value map.
fn parse_subset(text: &str) -> Result<HashMap<String, Value>, ConfigError> {
    let mut map: HashMap<String, Value> = HashMap::new();
    let mut current_list_key: Option<String> = None;

    for (lineno, raw_line) in text.lines().enumerate() {
        let lineno = lineno + 1;
        if raw_line.contains('\t') {
            return Err(ConfigError(format!(
                "line {lineno}: tabs are not allowed for indentation"
            )));
        }
        let line = strip_comment(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // A list item belongs to the most recent `key:` with no value.
        if let Some(stripped) = trimmed.strip_prefix("- ") {
            let key = current_list_key.clone().ok_or_else(|| {
                ConfigError(format!("line {lineno}: list item without a preceding key"))
            })?;
            let item = parse_scalar(stripped)
                .map_err(|e| ConfigError(format!("line {lineno}: {}", e.0)))?;
            match item {
                Value::Str(s) => {
                    if let Some(Value::List(list)) = map.get_mut(&key) {
                        list.push(s);
                    } else {
                        return Err(ConfigError(format!(
                            "line {lineno}: list item for non-list key {key}"
                        )));
                    }
                }
                _ => {
                    return Err(ConfigError(format!(
                        "line {lineno}: list entries must be strings"
                    )))
                }
            }
            continue;
        }
        if trimmed == "-" {
            return Err(ConfigError(format!("line {lineno}: empty list item")));
        }

        // A top-level key sits at column zero.
        if line.starts_with(' ') {
            return Err(ConfigError(format!(
                "line {lineno}: unexpected indentation (only list items may be indented)"
            )));
        }

        let (key, value) = match line.split_once(':') {
            Some((k, v)) => (k.trim().to_string(), v.trim().to_string()),
            None => {
                return Err(ConfigError(format!(
                    "line {lineno}: expected 'key: value', got {trimmed:?}"
                )))
            }
        };
        if key.is_empty() {
            return Err(ConfigError(format!("line {lineno}: empty key")));
        }
        if key.contains(' ') {
            return Err(ConfigError(format!("line {lineno}: invalid key {key:?}")));
        }
        if map.contains_key(&key) {
            return Err(ConfigError(format!("line {lineno}: duplicate key {key}")));
        }
        current_list_key = None;

        if value.is_empty() {
            // `key:` with no value starts a list.
            map.insert(key.clone(), Value::List(Vec::new()));
            current_list_key = Some(key);
        } else {
            let parsed =
                parse_scalar(&value).map_err(|e| ConfigError(format!("line {lineno}: {}", e.0)))?;
            map.insert(key, parsed);
        }
    }

    Ok(map)
}

fn require_list(map: &HashMap<String, Value>, name: &str) -> Result<Vec<String>, ConfigError> {
    match map.get(name) {
        None => Ok(Vec::new()),
        Some(Value::List(items)) => {
            for item in items {
                if item.is_empty() {
                    return Err(ConfigError(format!(
                        "{name}: entries must be non-empty strings"
                    )));
                }
            }
            Ok(items.clone())
        }
        Some(_) => Err(ConfigError(format!("{name}: expected a list"))),
    }
}

fn require_targets(map: &HashMap<String, Value>) -> Result<Vec<Target>, ConfigError> {
    match map.get("targets") {
        None => Ok(vec![Target::Factory]),
        Some(Value::List(items)) => {
            if items.is_empty() {
                return Err(ConfigError(
                    "targets: must list at least one target".to_string(),
                ));
            }
            let mut targets = Vec::new();
            for item in items {
                targets
                    .push(Target::parse(item).map_err(|e| ConfigError(format!("targets: {e}")))?);
            }
            Ok(targets)
        }
        Some(_) => Err(ConfigError("targets: expected a list".to_string())),
    }
}

fn require_int(map: &HashMap<String, Value>, name: &str, minimum: i64) -> Result<i64, ConfigError> {
    match map.get(name) {
        None => Ok(match name {
            "concurrency" => 3,
            "daily_sr_cap" => 10,
            _ => 0,
        }),
        Some(Value::Int(n)) => {
            if *n < minimum {
                return Err(ConfigError(format!(
                    "{name}: must be >= {minimum}, got {n}"
                )));
            }
            Ok(*n)
        }
        Some(_) => Err(ConfigError(format!("{name}: expected an integer"))),
    }
}

fn require_bool(
    map: &HashMap<String, Value>,
    name: &str,
    default: bool,
) -> Result<bool, ConfigError> {
    match map.get(name) {
        None => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(ConfigError(format!("{name}: expected a boolean"))),
    }
}

fn require_string(map: &HashMap<String, Value>, name: &str) -> Result<String, ConfigError> {
    match map.get(name) {
        None => Ok(String::new()),
        Some(Value::Str(s)) => Ok(s.clone()),
        Some(_) => Err(ConfigError(format!("{name}: expected a string"))),
    }
}

/// Validate a parsed map into a Config.
fn validate(map: HashMap<String, Value>) -> Result<Config, ConfigError> {
    let unknown: Vec<&str> = map
        .keys()
        .filter(|k| !KNOWN_KEYS.contains(&k.as_str()))
        .map(|k| k.as_str())
        .collect();
    if !unknown.is_empty() {
        return Err(ConfigError(format!(
            "unknown config keys: {}",
            unknown.join(", ")
        )));
    }

    Ok(Config {
        packages: require_list(&map, "packages")?,
        exclusions: require_list(&map, "exclusions")?,
        targets: require_targets(&map)?,
        concurrency: require_int(&map, "concurrency", 1)? as u32,
        daily_sr_cap: require_int(&map, "daily_sr_cap", 0)? as u32,
        kill_switch: require_bool(&map, "kill_switch", false)?,
        report_only: require_bool(&map, "report_only", true)?,
        dry_run: require_bool(&map, "dry_run", true)?,
        home_project: validate_home_project(require_string(&map, "home_project")?)?,
        review_comment_stage: require_bool(&map, "review_comment_stage", false)?,
        review_request_changes_stage: require_bool(&map, "review_request_changes_stage", false)?,
        review_accept_stage: require_bool(&map, "review_accept_stage", false)?,
        hygiene_projects: validate_hygiene_projects(require_list(&map, "hygiene_projects")?)?,
        forges: validate_forges(require_list(&map, "forges")?)?,
        bugzilla_search: require_string(&map, "bugzilla_search")?,
        cleanup_interval_hours: require_int(&map, "cleanup_interval_hours", 0)? as u32,
        cleanup_usage_items_threshold: require_int(&map, "cleanup_usage_items_threshold", 0)?
            as u32,
        cleanup_usage_bytes_threshold: require_int(&map, "cleanup_usage_bytes_threshold", 0)?
            as u64,
    })
}

/// Validate the `home_project` value at config load (fail early, not
/// at filing time): empty means "derive it from the OBS username";
/// otherwise it must be exactly `home:<name>` where `<name>` is a valid
/// OBS name with no colon. A stray `:` (e.g. `home:foo:bar`) or a
/// missing name would only fail at the OBS API, after the update was
/// built. A whitespace-only value is treated as unset.
fn validate_home_project(raw: String) -> Result<String, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let Some(name) = trimmed.strip_prefix("home:") else {
        return Err(ConfigError(format!(
            "invalid home_project {raw:?}: expected \"home:<username>\" (or empty to derive it from OSC_USERNAME)"
        )));
    };
    if name.is_empty() || name.contains(':') || !valid_obs_name(name) {
        return Err(ConfigError(format!(
            "invalid home_project {raw:?}: expected \"home:<username>\" with a valid OBS username"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate the `hygiene_projects` value at config load: every
/// entry must be a valid OBS project name (colons allowed:
/// `devel:languages:python`). An empty list means "the home project
/// only".
fn validate_hygiene_projects(projects: Vec<String>) -> Result<Vec<String>, ConfigError> {
    for project in &projects {
        if !valid_obs_name(project) {
            return Err(ConfigError(format!(
                "invalid hygiene_projects entry {project:?}: expected a valid OBS project name"
            )));
        }
    }
    Ok(projects)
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

/// Validate the `forges` value at config load: every entry must
/// name a forge the source registry knows (`src/sources/`):
/// `obs`, `gitea`, `bugwarden`, `github`, `gitlab`, `jira`, with
/// an optional `:instance` label after the name. Only `obs` and
/// `gitea` take an instance; the label must be non-empty with no
/// colon or whitespace. Duplicate entries (same forge, same
/// instance) are dropped, first-seen order kept. An unknown name
/// fails here, not at the first poll cycle.
fn validate_forges(forges: Vec<String>) -> Result<Vec<ForgeEntry>, ConfigError> {
    let mut entries = Vec::new();
    for forge in &forges {
        let (name, instance) = match forge.split_once(':') {
            Some((name, instance)) => (name, Some(instance)),
            None => (forge.as_str(), None),
        };
        if !matches!(
            name,
            "obs" | "gitea" | "bugwarden" | "github" | "gitlab" | "jira"
        ) {
            return Err(ConfigError(format!(
                "invalid forges entry {forge:?}: expected one of obs, gitea, bugwarden, github, gitlab, jira"
            )));
        }
        let instance = match instance {
            Some(label) => {
                if label.is_empty() || label.contains(':') || label.contains(char::is_whitespace) {
                    return Err(ConfigError(format!(
                        "invalid forges entry {forge:?}: the instance after ':' must be non-empty with no colon or whitespace"
                    )));
                }
                if !matches!(name, "obs" | "gitea") {
                    return Err(ConfigError(format!(
                        "invalid forges entry {forge:?}: only obs and gitea entries take an instance label"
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
    Ok(entries)
}

/// Load and validate the config file at `path`.
pub fn load_config(path: &str) -> Result<Config, ConfigError> {
    let text = fs::read_to_string(path)
        .map_err(|e| ConfigError(format!("cannot read config file {path}: {e}")))?;
    load_config_text(&text)
}

/// Load and validate config from a YAML string (used by the tests).
pub fn load_config_text(text: &str) -> Result<Config, ConfigError> {
    let map = parse_subset(text)?;
    validate(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_config_uses_defaults() {
        let cfg = load_config_text("").unwrap();
        assert_eq!(cfg, Config::default());
    }

    #[test]
    fn full_config() {
        let cfg = load_config_text("packages: [foo]\n");
        // Inline flow lists are NOT in the subset.
        assert!(cfg.is_err());
        let cfg = load_config_text(
            "packages:\n  - foo\n  - bar\nexclusions:\n  - gcc\n  - qemu\nconcurrency: 5\ndaily_sr_cap: 20\nkill_switch: true\nreport_only: false\n",
        )
        .unwrap();
        assert_eq!(cfg.packages, vec!["foo", "bar"]);
        assert_eq!(cfg.exclusions, vec!["gcc", "qemu"]);
        assert_eq!(cfg.concurrency, 5);
        assert_eq!(cfg.daily_sr_cap, 20);
        assert!(cfg.kill_switch);
        assert!(!cfg.report_only);
    }

    #[test]
    fn targets_default_is_factory() {
        let cfg = load_config_text("").unwrap();
        assert_eq!(cfg.targets, vec![Target::Factory]);
    }

    #[test]
    fn targets_parse() {
        let cfg = load_config_text("targets:\n  - factory\n").unwrap();
        assert_eq!(cfg.targets, vec![Target::Factory]);

        // A Leap target parses — it is present in the config shape but
        // planned; the pipeline refuses to run it (see
        // Target::is_implemented and docs/leap-and-cve.md).
        let cfg = load_config_text("targets:\n  - factory\n  - leap-16.0\n").unwrap();
        assert_eq!(
            cfg.targets,
            vec![
                Target::Factory,
                Target::Leap {
                    version: "16.0".to_string()
                }
            ]
        );
        assert!(!cfg.targets[1].is_implemented());
    }

    #[test]
    fn targets_rejected() {
        assert!(load_config_text("targets: factory\n").is_err());
        assert!(load_config_text("targets:\n").is_err());
        assert!(load_config_text("targets:\n  - sles\n").is_err());
    }

    #[test]
    fn unknown_key_rejected() {
        assert!(load_config_text("bogus_key: 1\n").is_err());
    }

    #[test]
    fn packages_must_be_a_list() {
        assert!(load_config_text("packages: foo\n").is_err());
    }

    #[test]
    fn concurrency_must_be_positive_int() {
        assert!(load_config_text("concurrency: 0\n").is_err());
        assert!(load_config_text("concurrency: -1\n").is_err());
        assert!(load_config_text("concurrency: three\n").is_err());
        assert!(load_config_text("concurrency: true\n").is_err());
        // A leading `+` fails the config-integer check (Rust's parser would
        // accept it; the subset rejects it).
        assert!(load_config_text("concurrency: +3\n").is_err());
    }

    #[test]
    fn daily_sr_cap_must_be_non_negative_int() {
        assert!(load_config_text("daily_sr_cap: -1\n").is_err());
        let cfg = load_config_text("daily_sr_cap: 0\n").unwrap();
        assert_eq!(cfg.daily_sr_cap, 0);
    }

    #[test]
    fn kill_switch_must_be_bool() {
        assert!(load_config_text("kill_switch: yes\n").is_err());
    }

    #[test]
    fn review_stages_default_off() {
        let cfg = load_config_text("").unwrap();
        assert!(!cfg.review_comment_stage);
        assert!(!cfg.review_request_changes_stage);
        assert!(!cfg.review_accept_stage);
        let cfg = load_config_text(
            "review_comment_stage: true\nreview_request_changes_stage: true\nreview_accept_stage: true\n",
        )
        .unwrap();
        assert!(cfg.review_comment_stage);
        assert!(cfg.review_request_changes_stage);
        assert!(cfg.review_accept_stage);
        assert!(load_config_text("review_comment_stage: yes\n").is_err());
    }

    #[test]
    fn comments_and_blank_lines_ignored() {
        let cfg =
            load_config_text("# a comment\n\npackages:\n  - foo # trailing comment\n").unwrap();
        assert_eq!(cfg.packages, vec!["foo"]);
    }

    #[test]
    fn tabs_rejected() {
        assert!(load_config_text("packages:\n\t- foo\n").is_err());
    }

    #[test]
    fn duplicate_key_rejected() {
        assert!(load_config_text("concurrency: 3\nconcurrency: 4\n").is_err());
    }

    #[test]
    fn watched() {
        let cfg = load_config_text("exclusions:\n  - gcc\n").unwrap();
        assert!(cfg.watched("foo"));
        assert!(!cfg.watched("gcc"));

        let cfg = load_config_text("packages:\n  - foo\n  - bar\nexclusions:\n  - bar\n").unwrap();
        assert!(cfg.watched("foo"));
        assert!(!cfg.watched("bar"));
        assert!(!cfg.watched("baz"));

        // Exclusion beats the package list.
        let cfg = load_config_text("packages:\n  - gcc\nexclusions:\n  - gcc\n").unwrap();
        assert!(!cfg.watched("gcc"));
    }

    #[test]
    fn watched_repository() {
        // An empty watch list is the broad default: any
        // repository that names a package is in scope.
        let cfg = load_config_text("exclusions:\n  - gcc\n").unwrap();
        assert!(cfg.watched_repository("devel:foo/foo"));
        assert!(cfg.watched_repository("home:alice/foo"));
        assert!(!cfg.watched_repository("devel:gcc/gcc"));
        // A project-only target names no package.
        assert!(!cfg.watched_repository("openSUSE:Factory"));
        // A leading slash names no project, and a second slash
        // names no package.
        assert!(!cfg.watched_repository("/foo"));
        assert!(!cfg.watched_repository("a/b/c"));

        // A non-empty watch list matches qualified repositories
        // only: the same basename in another project is out.
        let cfg = load_config_text("packages:\n  - devel:foo/foo\nexclusions:\n  - gcc\n").unwrap();
        assert!(cfg.watched_repository("devel:foo/foo"));
        assert!(!cfg.watched_repository("home:alice/foo"));
        assert!(!cfg.watched_repository("devel:bar/bar"));
        // A bare entry matches no repository.
        let cfg = load_config_text("packages:\n  - foo\n").unwrap();
        assert!(!cfg.watched_repository("devel:foo/foo"));
    }

    #[test]
    fn repo_config_loads() {
        // The repo config.yaml lives next to the crate root; the test
        // runs with the crate root as the working directory.
        let cfg = load_config("config.yaml").unwrap();
        assert!(cfg.packages.is_empty());
        assert!(cfg.exclusions.contains(&"gcc".to_string()));
        assert!(cfg.exclusions.contains(&"qemu".to_string()));
        assert!(cfg.exclusions.contains(&"kernel".to_string()));
        assert_eq!(cfg.targets, vec![Target::Factory]);
        assert!(cfg.report_only);
        assert!(!cfg.kill_switch);
    }

    #[test]
    fn forge_keys_default_off() {
        let cfg = load_config_text("").unwrap();
        assert!(cfg.forges.is_empty());
        assert_eq!(cfg.bugzilla_search, "");
        assert_eq!(cfg.cleanup_interval_hours, 0);
        assert_eq!(cfg.cleanup_usage_items_threshold, 0);
        assert_eq!(cfg.cleanup_usage_bytes_threshold, 0);
    }

    #[test]
    fn forge_keys_parse() {
        let cfg = load_config_text(
            "forges:\n  - obs\n  - gitea\n  - bugwarden\n  - github\n  - gitlab\n  - jira\nbugzilla_search: product:openSUSE Tumbleweed\ncleanup_interval_hours: 168\ncleanup_usage_items_threshold: 5000\ncleanup_usage_bytes_threshold: 104857600\n",
        )
        .unwrap();
        assert_eq!(
            cfg.forges,
            vec![
                ForgeEntry {
                    forge: "obs".to_string(),
                    instance: "obs".to_string(),
                },
                ForgeEntry {
                    forge: "gitea".to_string(),
                    instance: "gitea".to_string(),
                },
                ForgeEntry {
                    forge: "bugwarden".to_string(),
                    instance: "bugwarden".to_string(),
                },
                ForgeEntry {
                    forge: "github".to_string(),
                    instance: "github".to_string(),
                },
                ForgeEntry {
                    forge: "gitlab".to_string(),
                    instance: "gitlab".to_string(),
                },
                ForgeEntry {
                    forge: "jira".to_string(),
                    instance: "jira".to_string(),
                },
            ]
        );
        assert_eq!(cfg.bugzilla_search, "product:openSUSE Tumbleweed");
        assert_eq!(cfg.cleanup_interval_hours, 168);
        assert_eq!(cfg.cleanup_usage_items_threshold, 5000);
        assert_eq!(cfg.cleanup_usage_bytes_threshold, 104857600);
    }

    #[test]
    fn forge_keys_rejected() {
        assert!(load_config_text("forges:\n  - bitbucket\n").is_err());
        assert!(load_config_text("forges: obs\n").is_err());
        assert!(load_config_text("bugzilla_search: 42\n").is_err());
        assert!(load_config_text("cleanup_interval_hours: -1\n").is_err());
        assert!(load_config_text("cleanup_usage_items_threshold: -1\n").is_err());
        assert!(load_config_text("cleanup_usage_bytes_threshold: -1\n").is_err());
        assert!(load_config_text("cleanup_interval_hours: three\n").is_err());
    }

    #[test]
    fn forge_instances_parse_and_duplicates_drop() {
        // An entry may carry the instance after a colon, and the
        // queue handle keys on it.
        let cfg =
            load_config_text("forges:\n  - obs:api.opensuse.org\n  - gitea:src.opensuse.org\n")
                .unwrap();
        assert_eq!(
            cfg.forges,
            vec![
                ForgeEntry {
                    forge: "obs".to_string(),
                    instance: "api.opensuse.org".to_string(),
                },
                ForgeEntry {
                    forge: "gitea".to_string(),
                    instance: "src.opensuse.org".to_string(),
                },
            ]
        );
        // A doubled entry polls once: duplicates drop at load.
        let cfg = load_config_text("forges:\n  - obs\n  - obs\n").unwrap();
        assert_eq!(cfg.forges.len(), 1);
        let cfg = load_config_text("forges:\n  - obs:api.opensuse.org\n  - obs:api.opensuse.org\n")
            .unwrap();
        assert_eq!(cfg.forges.len(), 1);
        // Two instances of one forge are two entries, not a duplicate.
        let cfg =
            load_config_text("forges:\n  - obs:api.opensuse.org\n  - obs:staging.opensuse.org\n")
                .unwrap();
        assert_eq!(cfg.forges.len(), 2);
        // A bad instance fails at load: empty, a second colon, or
        // whitespace; an instance on a forge that takes none does too.
        assert!(load_config_text("forges:\n  - obs:\n").is_err());
        assert!(load_config_text("forges:\n  - obs:a:b\n").is_err());
        assert!(load_config_text("forges:\n  - obs:a b\n").is_err());
        assert!(load_config_text("forges:\n  - bugwarden:x\n").is_err());
    }

    #[test]
    fn home_project_parses() {
        // Default: empty (derive from the OBS username).
        let cfg = load_config_text("").unwrap();
        assert_eq!(cfg.home_project, "");
        let cfg = load_config_text("home_project: home:scarabeus_iv\n").unwrap();
        assert_eq!(cfg.home_project, "home:scarabeus_iv");
        // Not a string: rejected.
        assert!(load_config_text("home_project: 42\n").is_err());
        // Whitespace-only (quoted) is treated as unset.
        assert_eq!(
            load_config_text("home_project: \"   \"\n")
                .unwrap()
                .home_project,
            ""
        );
        // Surrounding whitespace is trimmed.
        assert_eq!(
            load_config_text("home_project:   home:scarabeus_iv  \n")
                .unwrap()
                .home_project,
            "home:scarabeus_iv"
        );
        // A second colon, a missing name, a missing home: prefix, or a
        // name with a space all fail at config load, not at the API.
        assert!(load_config_text("home_project: home:foo:bar\n").is_err());
        assert!(load_config_text("home_project: home:\n").is_err());
        assert!(load_config_text("home_project: scarabeus_iv\n").is_err());
        assert!(load_config_text("home_project: home:foo bar\n").is_err());
    }
}
