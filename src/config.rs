//! Load and validate freshcrab configuration. Only the documented
//! YAML subset is supported (see `docs/runbook.md`): top-level
//! scalars and string lists, the `observer:`/`planner:`/`agent:`/`trust:`
//! sections, and `package_overrides:` nested maps. A lexical
//! pre-pass (`check_subset_syntax`) rejects shapes outside the
//! subset (flow syntax, non-decimal or leading-zero integers, YAML
//! 1.1 booleans, anchors, tags, block scalars, document markers,
//! quoted keys, stray indentation) so a bad config fails fast
//! instead of being silently misread; the parser's strict mode
//! alone accepts several of those, so the pre-pass stays. The
//! parsed tree is then validated by `validate`. Quoted escapes
//! follow YAML; a bare `null` or float is never a string; YAML 1.1
//! booleans are rejected even for string fields (quote `"True"` to
//! load it as a string), while an invalid spelling like `0xZZ`
//! still loads as a string. A leading-zero integer is refused in
//! every position.

use crate::ident::{IdentityMembership, identity_reference, last_segment_package};
use crate::releaser::ReleaserMode;
use crate::sources::ForgeKind;
use crate::target::Target;
use crate::url::{
    GITHUB_PER_HOST_KEY_PREFIXES, HttpsBaseError, per_host_key_prefix, raw_authority,
    redact_label_for_error, redact_url_for_error, validate_https_base,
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

pub(crate) use types::PreparedGitHubScope;
pub use types::{
    AgentBackend, AgentSettings, Config, ConfigError, DEFAULT_AGENT_COMMAND,
    DEFAULT_AGENT_MAX_RUN_SECS, DEFAULT_API_BIND, DEFAULT_API_PORT,
};
pub use types::{
    DEFAULT_CLAIM_WINDOW_SECS, DEFAULT_CONCURRENCY, DEFAULT_GIT_SNAPSHOT_MIN_AGE_DAYS,
    DEFAULT_MAX_ACCEPT_ACTIONS_PER_DAY, DEFAULT_MAX_ACCEPT_ACTIONS_PER_RUN,
    DEFAULT_MAX_COMMENT_ACTIONS_PER_DAY, DEFAULT_MAX_COMMENT_ACTIONS_PER_RUN,
    DEFAULT_MAX_FOLLOW_UP_ACTIONS_PER_DAY, DEFAULT_MAX_FOLLOW_UP_ACTIONS_PER_RUN,
};
pub use types::{
    DEFAULT_MAX_REQUEST_CHANGES_ACTIONS_PER_DAY, DEFAULT_MAX_REQUEST_CHANGES_ACTIONS_PER_RUN,
    DEFAULT_MAX_REVIEW_ACTIONS_PER_DAY, DEFAULT_MAX_REVIEW_ACTIONS_PER_RUN,
    DEFAULT_REVIEW_CANARY_SIZE, DEFAULT_UI_BIND, DEFAULT_UI_PORT, DowngradeOverride,
};
pub(crate) use types::{
    ForgeScope, check_subset_syntax, check_unknown_keys, key_as_str, opencode_fields_configured,
    require_list, require_list_shown, require_section_int, require_section_string,
    shown_config_label, shown_config_line, shown_host_collision, strip_comment, validate,
};
pub use types::{
    LeapCve, MICROS_PER_MILLION, ModelPrice, ObserverSettings, OperatingMode, PackageOverride,
    PlannerSettings, PreparedPriorityOverrides,
};
pub use types::{PreparedWatchScope, Priority, PriorityOverride, Track, TrustMode, TrustSettings};
pub use validate::{
    ForgeEntry, MAX_JIRA_BUILT_JQL_BYTES, ModeBoundary, ReleaserModeSwitchError,
    SharedModeBoundary, load_config, load_config_text, set_priority_override, set_releaser_mode,
    upsert_priority_override, upsert_releaser_mode,
};
pub(crate) use validate::{
    build_jira_jql, read_editable_config, replace_config, require_agent, require_observer,
    require_planner, require_trust, valid_exclusion_entry, valid_model_name, valid_package_entry,
    valid_project_name, validate_bugzilla_assignees, validate_downgrade_overrides,
    validate_exclusions, validate_forges, validate_github_queue_orgs,
    validate_github_queue_orgs_by_host, validate_github_queue_repos_by_host, validate_github_repos,
    validate_github_repos_by_host, validate_home_project, validate_hygiene_projects,
    validate_jira_assignees, validate_jira_base_url, validate_jira_built_jql_len,
    validate_jira_projects, validate_jira_search, validate_maintenance_gitea_host,
    validate_package_overrides, validate_packages, validate_priority_overrides,
    validate_redmine_assignees, validate_redmine_base_url,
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
