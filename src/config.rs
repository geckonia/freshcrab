//! Load and validate freshcrab configuration.
//!
//! The config file is YAML, but only the documented subset is supported
//! (see `docs/runbook.md`): top-level `key: value` scalars (string,
//! integer, boolean) and top-level `key:` followed by `  - item` string
//! lists, plus the `observer:`, `planner:`, and `agent:` sections and the
//! `package_overrides:` section (one nested map per package, with a `track:`
//! map and `source_binaries_allow:` /
//! `soname_removal_allow:` lists inside it). The file is
//! parsed with noyalib; a lexical pre-pass (`check_subset_syntax`)
//! rejects the YAML the subset never allowed (inline flow syntax,
//! `0x`/`0o`/`0b` integers, leading-zero integers, YAML 1.1 booleans,
//! anchors, tags, block
//! scalars, document markers, quoted keys, indented lines outside a
//! section), so a bad config still fails fast instead of being
//! silently misread. noyalib 0.0.65 `ParserConfig::strict()`
//! plus the `DenyAnchors`/`DenyTags` policies reject only
//! anchors, custom tags and duplicate keys of the subset
//! shapes — flow syntax,
//! `0x`/leading-zero integers, YAML 1.1 booleans, core tags, block
//! scalars, document markers, quoted keys and `key:value` lines are
//! all still accepted —
//! so the pre-pass stays until upstream can reject the subset shapes.
//! The parsed tree is then validated by `validate` —
//! the domain rules (OBS names, forges, prices, priority overrides,
//! package overrides)
//! are unchanged. Quoted escapes follow YAML (double-quoted
//! escapes unescape and single-quoted `''` doubling unquotes),
//! and a bare `null` or float is not read as a string (it is
//! never a string in the subset). Shapes a lenient parser reads
//! as literal strings are rejected instead: non-decimal
//! integers (`0x10`), `+`-signed integers, YAML 1.1 booleans
//! (`True`) and unbalanced quotes. The booleans are rejected
//! even for string fields — the library reads them as
//! booleans, so quote one (`"True"`) to load it
//! as a string. An invalid non-decimal spelling (`0xZZ`) is not an
//! integer, so it still loads as a string.
//! A leading-zero integer (`010`) is refused by the pre-pass in
//! every position: YAML reads it as a string, and the subset
//! allows neither reading. Such values fail fast like any other
//! invalid value.

use crate::ident::{IdentityMembership, identity_reference, last_segment_package};
use crate::releaser::ReleaserMode;
use crate::sources::ForgeKind;
use crate::target::Target;
use crate::url::{
    HttpsBaseError, raw_authority, redact_label_for_error, redact_url_for_error,
    validate_https_base,
};
use crate::validate::{
    generated_plain_name, is_email_like, is_owner_repo, is_prebuilt_binary_artifact,
    is_project_key, listing_metadata, no_whitespace, trimmed_nonempty,
};
use geectl::obs_name::valid_obs_name;
use noyalib::compat::serde_yaml;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

use std::fmt;
use std::fs;
mod types;
mod validate;

pub use types::{
    AgentBackend, AgentSettings, Config, ConfigError, DEFAULT_AGENT_COMMAND,
    DEFAULT_AGENT_MAX_RUN_SECS, DEFAULT_API_BIND, DEFAULT_API_PORT,
};
pub use types::{
    DEFAULT_CLAIM_WINDOW_SECS, DEFAULT_CONCURRENCY, DEFAULT_MAX_ACCEPT_ACTIONS_PER_DAY,
    DEFAULT_MAX_ACCEPT_ACTIONS_PER_RUN, DEFAULT_MAX_COMMENT_ACTIONS_PER_DAY,
    DEFAULT_MAX_COMMENT_ACTIONS_PER_RUN, DEFAULT_MAX_FOLLOW_UP_ACTIONS_PER_DAY,
    DEFAULT_MAX_FOLLOW_UP_ACTIONS_PER_RUN,
};
pub use types::{
    DEFAULT_MAX_REQUEST_CHANGES_ACTIONS_PER_DAY, DEFAULT_MAX_REQUEST_CHANGES_ACTIONS_PER_RUN,
    DEFAULT_MAX_REVIEW_ACTIONS_PER_DAY, DEFAULT_MAX_REVIEW_ACTIONS_PER_RUN,
    DEFAULT_REVIEW_CANARY_SIZE, DEFAULT_UI_BIND, DEFAULT_UI_PORT, DowngradeOverride,
};
pub(crate) use types::{
    ForgeScope, check_subset_syntax, check_unknown_keys, key_as_str, opencode_fields_configured,
    require_list, require_list_shown, require_section_int, require_section_string,
    shown_host_collision, strip_comment, validate,
};
pub use types::{
    LeapCve, MICROS_PER_MILLION, ModelPrice, ObserverSettings, OperatingMode, PackageOverride,
    PlannerSettings, PreparedPriorityOverrides,
};
pub use types::{PreparedWatchScope, Priority, PriorityOverride, Track};
pub use validate::{
    ForgeEntry, MAX_JIRA_BUILT_JQL_BYTES, ModeBoundary, ReleaserModeSwitchError,
    SharedModeBoundary, load_config, load_config_text, set_priority_override, set_releaser_mode,
    upsert_priority_override, upsert_releaser_mode,
};
pub(crate) use validate::{
    build_jira_jql, read_editable_config, replace_config, require_agent, require_observer,
    require_planner, valid_exclusion_entry, valid_model_name, valid_package_entry,
    valid_project_name, validate_bugzilla_assignees, validate_downgrade_overrides,
    validate_exclusions, validate_forges, validate_github_repos, validate_github_repos_by_host,
    validate_home_project, validate_hygiene_projects, validate_jira_assignees,
    validate_jira_base_url, validate_jira_built_jql_len, validate_jira_projects,
    validate_jira_search, validate_maintenance_gitea_host, validate_package_overrides,
    validate_packages, validate_priority_overrides, validate_redmine_assignees,
    validate_redmine_base_url,
};
pub use validate::{
    valid_bare_package_name, valid_override_handle, validate_build_cycle_allowlist,
};

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use validate::{
    override_line_handle, persist_checked_config, refused_log_line, replace_config_with,
};
