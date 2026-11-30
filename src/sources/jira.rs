//! The Jira source: registered, inert.
//!
//! The source interface is built — the registry knows Jira, the
//! poll report names it, and the queue key shape is fixed
//! (`jira:<instance>:<key>`, see [`crate::sources::jira_handle`])
//! — but plusky's Jira client is not up yet, so the source stays
//! inert until his client lands. No Jira client is invented here: a
//! hand-rolled client would be forge logic freshcrab must not own
//! for a forge it does not yet know how to reach, and it would
//! guess at the instance, the auth, and the issue shape. When the
//! client lands, this type gains a client field and `poll` reads
//! through it; until then it reports NotConfigured with the reason
//! why.

use crate::sources::{
    ForgeDescription, ForgeKind, ForgeSource, PollPage, PollScope, SourceError, SourceHealth,
};

/// The Jira source. Inert until plusky's Jira client lands.
pub struct JiraSource {
    /// The configured instance label, as the registry passes it.
    instance: String,
}

impl JiraSource {
    /// The inert Jira source for the default (`jira`) instance.
    pub fn new() -> Self {
        Self::with_instance("jira")
    }

    /// The inert Jira source for `instance`, the configured
    /// instance label — the same shape GitHub and GitLab use with
    /// `InertSource::with_instance`.
    pub fn with_instance(instance: &str) -> Self {
        JiraSource {
            instance: instance.to_string(),
        }
    }

    /// Why the source polls nothing.
    fn reason() -> String {
        "plusky's Jira client is not up yet; the Jira source stays inert until it lands".to_string()
    }
}

impl Default for JiraSource {
    fn default() -> Self {
        Self::new()
    }
}

impl ForgeSource for JiraSource {
    fn kind(&self) -> ForgeKind {
        ForgeKind::Jira
    }

    fn describe(&self) -> ForgeDescription {
        ForgeDescription {
            kind: ForgeKind::Jira,
            instance: self.instance.clone(),
            label: "jira (not configured)".to_string(),
        }
    }

    fn health(&self) -> SourceHealth {
        SourceHealth::NotConfigured {
            reason: Self::reason(),
        }
    }

    fn poll(&self, _scope: &PollScope) -> Result<PollPage, SourceError> {
        Err(SourceError::NotConfigured(Self::reason()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jira_stays_inert() {
        let source = JiraSource::new();
        assert_eq!(source.kind(), ForgeKind::Jira);
        assert_eq!(source.describe().instance, "jira");
        assert!(matches!(
            source.health(),
            SourceHealth::NotConfigured { .. }
        ));
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::NotConfigured(_)));
        assert!(err.to_string().contains("Jira client"));
    }

    #[test]
    fn jira_describe_carries_the_configured_instance() {
        // The configured instance flows through, like GitHub and
        // GitLab with `InertSource::with_instance` — it is not
        // hardcoded to "jira".
        let source = JiraSource::with_instance("jira.example.com");
        assert_eq!(source.describe().instance, "jira.example.com");
    }
}
