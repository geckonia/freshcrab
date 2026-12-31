//! The ruleset: the declarative `review_ruleset.json`
//! file shape, its load-time validation, the path resolution for
//! the file one run loads, and the evaluator that classifies one
//! signal snapshot into a tier and decided action. The parent
//! module owns the records the verdict is persisted on and the
//! classify pass that drives the evaluator; tests stay in the
//! parent.

use super::{ReviewQueueError, SignalSnapshot};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

/// The actions a ruleset rule can decide. `decline` is normalized
/// to `comment` by the evaluator: OBS decline is human-only, so
/// the queue comments in the ruleset cases instead of declining.
pub const RULESET_ACTIONS: &[&str] = &[
    "comment",
    "request-changes",
    "decline",
    "escalate-human",
    "hold",
    "accept-trivial",
];

/// The signal-snapshot paths a rule condition may name. A path
/// outside this set is a load error, never a silent never-match:
/// a typo'd path must refuse the run, not misclassify every item.
const RULESET_PATHS: &[&str] = &[
    "read_errors",
    "build.status",
    "build.target_status",
    "review.state",
    "diff.files",
    "diff.spec_changed",
    "diff.version_bump_only",
    "diff.patches_changed",
    "diff.new_files",
    "diff.changelog_changed",
    "diff.new_version",
    "diff.cve_ids",
    "diff.tarball_changed",
    "diff.truncated",
    "diff.trivial_only",
    "diff.text_checks",
    "author.is_own_filing",
    "author.is_package_maintainer",
    "author.first_time_submitter",
    "package.package",
    "package.is_excluded",
    "package.is_core",
    "package.is_security",
    "package.cve_ids",
    "server.status",
    "server.draft",
    "server.mergeable",
    "validator.status",
];

/// The condition operators. `eq` / `ne` compare a scalar;
/// `in` tests membership in an array of scalars; `contains`
/// is a string substring (or an array element, exact);
/// `contains_any` is a string substring against any of an array
/// of strings; `starts_with` is a string prefix;
/// `any_basename_in` matches when any file in an array has a
/// basename in the array of names; `any_ends_with` matches when
/// any string in an array ends with any of an array of suffixes;
/// `is_empty` / `is_non_empty` match an absent, null, empty
/// string, or empty array (and its negation).
const RULESET_OPS: &[&str] = &[
    "eq",
    "ne",
    "in",
    "contains",
    "contains_any",
    "starts_with",
    "any_basename_in",
    "any_ends_with",
    "is_empty",
    "is_non_empty",
];

/// One condition in a ruleset rule's signal pattern: all of a
/// rule's conditions must match for the rule to match. The fields
/// are private on purpose: a condition only ever reaches the
/// evaluator through `Ruleset::load_text`, which deserializes it
/// and validates it first, so a hand-built condition can never
/// reach the evaluator's `unreachable!` arms.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleCondition {
    path: String,
    op: String,
    /// The compared value. Absent for `is_empty` /
    /// `is_non_empty`; anything else is a load error.
    #[serde(default)]
    value: Option<serde_json::Value>,
}

/// One rule in the ruleset file: its signal pattern, its action,
/// the finding text, and — for human-tier rules — the exact
/// question for the human. The fields are private on
/// purpose: a rule only ever reaches the evaluator through
/// `Ruleset::load_text`, which deserializes it and validates it
/// first, so a hand-built rule can never reach the evaluator's
/// `unreachable!` arms.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesetRule {
    pub(super) name: String,
    #[serde(default)]
    when: Vec<RuleCondition>,
    action: String,
    message: String,
    #[serde(default)]
    question: Option<String>,
}

/// The ruleset file shape (`review_ruleset.json`): a version
/// plus the rules in evaluation order. Unknown fields are
/// rejected, like the config file's unknown keys: a typo'd field
/// must refuse the run, not be silently ignored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesetFile {
    pub version: String,
    pub rules: Vec<RulesetRule>,
}

/// The default ruleset file name: the `--review-ruleset`
/// default, resolved by [`resolve_review_ruleset_path`].
pub const DEFAULT_REVIEW_RULESET_PATH: &str = "review_ruleset.json";

/// Resolve the ruleset path one run loads. An explicit
/// `--review-ruleset` is used as given. The default resolves
/// to the working directory's `review_ruleset.json` when that
/// file exists, else to the file beside the config: a
/// deployment that mounts config and ruleset together (and
/// runs from a working directory without one) classifies
/// without restating the path. When neither exists the
/// working-directory default stands, so the load failure
/// names the path the operator must provide.
pub fn resolve_review_ruleset_path(
    ruleset_path: &str,
    explicit: bool,
    config_path: &str,
) -> String {
    resolve_review_ruleset_path_with(
        ruleset_path,
        explicit,
        config_path,
        Path::new(DEFAULT_REVIEW_RULESET_PATH).is_file(),
    )
}

pub(super) fn resolve_review_ruleset_path_with(
    ruleset_path: &str,
    explicit: bool,
    config_path: &str,
    cwd_ruleset_is_file: bool,
) -> String {
    if explicit || cwd_ruleset_is_file {
        return ruleset_path.to_string();
    }
    if let Some(dir) = Path::new(config_path).parent()
        && !dir.as_os_str().is_empty()
    {
        let beside_config = dir.join(DEFAULT_REVIEW_RULESET_PATH);
        if beside_config.is_file() {
            return beside_config.display().to_string();
        }
    }
    ruleset_path.to_string()
}

/// A loaded, validated ruleset.
#[derive(Debug, Clone, PartialEq)]
pub struct Ruleset {
    pub version: String,
    pub rules: Vec<RulesetRule>,
}

impl Ruleset {
    /// Load and validate the ruleset file at `path`. Any failure
    /// (missing file, invalid JSON, unknown field, unknown action,
    /// unknown path or operator, bad condition value) refuses the
    /// run: the caller gets the error and classifies nothing,
    /// never a default-allow fallback.
    pub fn load(path: &str) -> Result<Self, ReviewQueueError> {
        let text = fs::read_to_string(path)
            .map_err(|e| ReviewQueueError::new(format!("cannot read ruleset file {path}: {e}")))?;
        Self::load_text(&text)
    }

    /// Load and validate a ruleset from its JSON text (used by the
    /// tests; `load` is the file entry point).
    pub fn load_text(text: &str) -> Result<Self, ReviewQueueError> {
        let file: RulesetFile = serde_json::from_str(text)
            .map_err(|e| ReviewQueueError::new(format!("invalid ruleset file: {e}")))?;
        Self::validate(file)
    }

    /// Validate a parsed ruleset file: a non-empty version, unique
    /// non-empty rule names, non-empty messages, known actions,
    /// and well-formed conditions (known path and operator, a
    /// value of the shape the operator needs).
    fn validate(file: RulesetFile) -> Result<Self, ReviewQueueError> {
        if file.version.trim().is_empty() {
            return Err(ReviewQueueError::new(
                "invalid ruleset file: version must be a non-empty string".to_string(),
            ));
        }
        let mut names: HashSet<&str> = HashSet::new();
        for rule in &file.rules {
            if rule.name.trim().is_empty() {
                return Err(ReviewQueueError::new(
                    "invalid ruleset file: every rule needs a non-empty name".to_string(),
                ));
            }
            if !names.insert(rule.name.as_str()) {
                return Err(ReviewQueueError::new(format!(
                    "invalid ruleset file: duplicate rule name {:?}",
                    rule.name
                )));
            }
            if !RULESET_ACTIONS.contains(&rule.action.as_str()) {
                return Err(ReviewQueueError::new(format!(
                    "invalid ruleset file: rule {:?} has unknown action {:?} (expected one of {})",
                    rule.name,
                    rule.action,
                    RULESET_ACTIONS.join(", ")
                )));
            }
            if rule.message.trim().is_empty() {
                return Err(ReviewQueueError::new(format!(
                    "invalid ruleset file: rule {:?} needs a non-empty message",
                    rule.name
                )));
            }
            for condition in &rule.when {
                Self::validate_condition(&rule.name, condition)?;
            }
        }
        Ok(Ruleset {
            version: file.version,
            rules: file.rules,
        })
    }

    /// Validate one condition: a known path, a known operator,
    /// and a value of the shape the operator needs (absent for
    /// `is_empty` / `is_non_empty`, a scalar for `eq` / `ne`, a
    /// non-empty string for `contains` / `starts_with`, a
    /// non-empty array of strings for the rest).
    fn validate_condition(rule: &str, condition: &RuleCondition) -> Result<(), ReviewQueueError> {
        let invalid = |what: &str| {
            ReviewQueueError::new(format!(
                "invalid ruleset file: rule {rule:?} condition {:?} {}: {what}",
                condition.path, condition.op
            ))
        };
        if !RULESET_PATHS.contains(&condition.path.as_str()) {
            return Err(invalid(&format!(
                "unknown signal path (expected one of {})",
                RULESET_PATHS.join(", ")
            )));
        }
        if !RULESET_OPS.contains(&condition.op.as_str()) {
            return Err(invalid(&format!(
                "unknown operator (expected one of {})",
                RULESET_OPS.join(", ")
            )));
        }
        match condition.op.as_str() {
            "is_empty" | "is_non_empty" => {
                if condition.value.is_some() {
                    return Err(invalid("takes no value"));
                }
            }
            "eq" | "ne" => match &condition.value {
                Some(value) if value.is_string() || value.is_boolean() || value.is_number() => {}
                _ => return Err(invalid("needs a string, boolean, or number value")),
            },
            "contains" | "starts_with" => match &condition.value {
                Some(serde_json::Value::String(s)) if !s.is_empty() => {}
                _ => return Err(invalid("needs a non-empty string value")),
            },
            "in" => match &condition.value {
                Some(serde_json::Value::Array(items))
                    if !items.is_empty()
                        && items.iter().all(|item| {
                            item.is_boolean()
                                || item.is_number()
                                || item.as_str().is_some_and(|s| !s.is_empty())
                        }) => {}
                _ => {
                    return Err(invalid(
                        "needs a non-empty array of scalars (strings must be non-empty)",
                    ));
                }
            },
            "contains_any" | "any_basename_in" | "any_ends_with" => match &condition.value {
                Some(serde_json::Value::Array(items))
                    if !items.is_empty()
                        && items
                            .iter()
                            .all(|item| item.as_str().is_some_and(|s| !s.is_empty())) => {}
                _ => {
                    return Err(invalid("needs a non-empty array of non-empty strings"));
                }
            },
            _ => unreachable!("operator validated above"),
        }
        Ok(())
    }
}

/// The evaluator's verdict for one record: the tier, the decided
/// action, the matching rule (None when no rule matched), the
/// finding text, and — for human-tier verdicts — the exact
/// question for the human.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    pub tier: String,
    pub action: String,
    pub rule: Option<String>,
    pub reason: String,
    pub question: Option<String>,
}

/// Classify one signal snapshot against the ruleset, in file
/// order: the first matching rule wins. No rule matching means
/// the human tier (fail-closed). A `decline` rule is normalized
/// to `comment`: OBS decline is human-only, so the queue comments
/// in the ruleset cases instead of declining.
pub fn classify(ruleset: &Ruleset, snapshot: &SignalSnapshot) -> Classification {
    let json = match serde_json::to_value(snapshot) {
        Ok(json) => json,
        Err(_) => {
            // The snapshot is freshcrab's own serialization, so
            // this is unreachable in practice; fail closed to the
            // human tier rather than guessing a verdict.
            return Classification {
                tier: "human".to_string(),
                action: "escalate-human".to_string(),
                rule: None,
                reason: "The signal snapshot cannot be read; fail-closed to the human tier."
                    .to_string(),
                question: Some(
                    "The signal snapshot cannot be read — what does the server actually say for this submission?"
                        .to_string(),
                ),
            };
        }
    };
    for rule in &ruleset.rules {
        if rule
            .when
            .iter()
            .all(|condition| condition_matches(condition, &json))
        {
            let verdict = classification_for(rule);
            // A multi-action request auto-acts only as
            // comment or request-changes, and only with a
            // per-action diff binding for every action: an
            // accept-trivial verdict, or a snapshot whose
            // bindings do not cover its actions, escalates
            // whole instead of acting on the first action.
            if snapshot.action_count > 1
                && verdict.tier == "auto"
                && (verdict.action == "accept-trivial"
                    || snapshot.action_diffs.len() != snapshot.action_count)
            {
                return Classification {
                    tier: "human".to_string(),
                    action: "escalate-human".to_string(),
                    rule: None,
                    reason: format!(
                        "A multi-action request ({} actions) auto-acts only as comment or request-changes with a per-action diff binding for every action; escalating whole.",
                        snapshot.action_count
                    ),
                    question: Some(
                        "This request carries several actions — should a human review the whole request?"
                            .to_string(),
                    ),
                };
            }
            return verdict;
        }
    }
    Classification {
        tier: "human".to_string(),
        action: "escalate-human".to_string(),
        rule: None,
        reason: "No ruleset rule covers this item; fail-closed to the human tier.".to_string(),
        question: Some("No ruleset rule covers this item — what should happen to it?".to_string()),
    }
}

/// The verdict for one matching rule: the tier follows the
/// action (`comment` / `request-changes` / `accept-trivial` are
/// auto; `hold` is mid; `escalate-human` is human).
fn classification_for(rule: &RulesetRule) -> Classification {
    match rule.action.as_str() {
        "comment" | "request-changes" | "accept-trivial" => Classification {
            tier: "auto".to_string(),
            action: rule.action.clone(),
            rule: Some(rule.name.clone()),
            reason: rule.message.clone(),
            question: rule.question.clone(),
        },
        "hold" => Classification {
            tier: "mid".to_string(),
            action: "hold".to_string(),
            rule: Some(rule.name.clone()),
            reason: rule.message.clone(),
            question: rule.question.clone(),
        },
        "decline" => Classification {
            tier: "auto".to_string(),
            action: "comment".to_string(),
            rule: Some(rule.name.clone()),
            reason: format!(
                "{} (Rule {:?} says decline; OBS decline is human-only, so the queue comments instead.)",
                rule.message, rule.name
            ),
            question: rule.question.clone(),
        },
        "escalate-human" => Classification {
            tier: "human".to_string(),
            action: "escalate-human".to_string(),
            rule: Some(rule.name.clone()),
            reason: rule.message.clone(),
            question: rule.question.clone(),
        },
        _ => unreachable!("rule actions are validated at load"),
    }
}

/// True when one condition matches the snapshot (as JSON): the
/// condition's path resolves into the snapshot, and the operator
/// holds. A null or missing value matches only `is_empty`
/// (absence is empty); every other operator needs a real value.
fn condition_matches(condition: &RuleCondition, snapshot: &serde_json::Value) -> bool {
    let resolved = snapshot_value(snapshot, &condition.path);
    match condition.op.as_str() {
        "is_empty" => is_empty_value(resolved),
        "is_non_empty" => !is_empty_value(resolved),
        "eq" => {
            matches!(resolved, Some(value) if !value.is_null() && Some(value) == condition.value.as_ref())
        }
        "ne" => {
            matches!(resolved, Some(value) if !value.is_null() && Some(value) != condition.value.as_ref())
        }
        "in" => match (resolved, &condition.value) {
            (Some(value), Some(serde_json::Value::Array(items)))
                if !value.is_null() && !value.is_array() && !value.is_object() =>
            {
                items.iter().any(|item| item == value)
            }
            _ => false,
        },
        "contains" => match (resolved, &condition.value) {
            (
                Some(serde_json::Value::String(haystack)),
                Some(serde_json::Value::String(needle)),
            ) => haystack.contains(needle.as_str()),
            (Some(serde_json::Value::Array(items)), Some(needle)) => {
                items.iter().any(|item| item == needle)
            }
            _ => false,
        },
        "contains_any" => match (resolved, &condition.value) {
            (
                Some(serde_json::Value::String(haystack)),
                Some(serde_json::Value::Array(needles)),
            ) => needles.iter().any(|needle| {
                needle
                    .as_str()
                    .is_some_and(|needle| haystack.contains(needle))
            }),
            _ => false,
        },
        "starts_with" => match (resolved, &condition.value) {
            (
                Some(serde_json::Value::String(haystack)),
                Some(serde_json::Value::String(prefix)),
            ) => haystack.starts_with(prefix.as_str()),
            _ => false,
        },
        "any_basename_in" => match (resolved, &condition.value) {
            (Some(serde_json::Value::Array(files)), Some(serde_json::Value::Array(names))) => {
                files.iter().any(|file| {
                    file.as_str().is_some_and(|file| {
                        let basename = file.rsplit('/').next().unwrap_or(file);
                        names
                            .iter()
                            .any(|name| name.as_str().is_some_and(|name| name == basename))
                    })
                })
            }
            _ => false,
        },
        "any_ends_with" => match (resolved, &condition.value) {
            (Some(serde_json::Value::Array(items)), Some(serde_json::Value::Array(suffixes))) => {
                items.iter().any(|item| {
                    item.as_str().is_some_and(|item| {
                        suffixes.iter().any(|suffix| {
                            suffix.as_str().is_some_and(|suffix| item.ends_with(suffix))
                        })
                    })
                })
            }
            _ => false,
        },
        _ => unreachable!("operators are validated at load"),
    }
}

/// True for an absent, null, empty-string, or empty-array value.
fn is_empty_value(value: Option<&serde_json::Value>) -> bool {
    match value {
        None => true,
        Some(serde_json::Value::Null) => true,
        Some(serde_json::Value::String(s)) => s.is_empty(),
        Some(serde_json::Value::Array(items)) => items.is_empty(),
        Some(_) => false,
    }
}

/// Resolve a dotted path (`build.status`, `read_errors`) into the
/// snapshot JSON. None when any step is missing.
fn snapshot_value<'a>(
    snapshot: &'a serde_json::Value,
    path: &str,
) -> Option<&'a serde_json::Value> {
    let mut current = snapshot;
    for part in path.split('.') {
        current = current.get(part)?;
    }
    Some(current)
}
