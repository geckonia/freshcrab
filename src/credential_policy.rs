//! The OBS credential policy: SSH Signature only, with a
//! proven acting identity.
//!
//! Geectl resolves OBS credentials by precedence — Signature,
//! then Bearer, then Basic — for its interactive users.
//! Freshcrab is an unattended daemon and worker spawner: it
//! never presents a password or an API key to OBS, and never
//! forwards one to a worker. A password presentation risks
//! the account lockout a rejected Basic pair can trip, an
//! API key carries no acting login to bind filings, branch
//! placement, and adoption checks to, and both are bearer
//! secrets a worker could replay anywhere. The Signature
//! form carries the acting username and signs a challenge:
//! no reusable secret crosses the wire, and the identity
//! every downstream check judges is the credential's own.
//!
//! The policy is enforced at the client construction seam:
//! [`SshObsClient`] is the only OBS client type freshcrab's
//! presenting surfaces accept, and its constructors refuse
//! every form but a Signature credential with a non-blank
//! username, so no caller can present a refused form by
//! resolving around a policy boundary or by handing a raw
//! geectl client to a presenting entry point. The resolution
//! boundaries (instance enumeration, the daemon and CLI
//! default clients, the worker broker's scoped client — the
//! daemon-side execution path for worker OBS operations;
//! workers receive no OBS credential) still refuse first, so
//! a refused form is named where it resolves and never
//! forwarded. Geectl's unified pull-request client is
//! wrapped the same way: [`SshPullRequestClient`] is the
//! only unified client type freshcrab's presenting surfaces
//! accept, and its OBS arm can only be a proven
//! [`SshObsClient`] (or a raw client judged once by
//! [`SshPullRequestClient::from_raw`]). The Gitea arm
//! is unaffected: a Gitea token is that API's credential
//! form, and its acting identity is proven by `whoami` at
//! use. The anonymous public read presents no credential
//! and is likewise unaffected.

use geectl::auth::{CredentialForm, Credentials, ResolvedCredential};
use geectl::error::{ErrorKind, GeectlError};
use geectl::gitea::GiteaClient;
use geectl::obs::ObsClient;
use geectl::pull_request::{
    MaintenanceTarget, PullRequestClient, PullRequestSearch, PullRequestSearchResult, Submitted,
};

/// Why `credentials` must not be presented to OBS, or `None`
/// when they may: only a Signature credential with a
/// non-blank username passes. `Credentials::None` is the
/// absent case the caller already fails closed on, so it
/// refuses here too — a caller that treats `None` as
/// presentable anonymous access is exactly the fail-open
/// this policy exists to close.
pub fn obs_credential_refusal(credentials: &Credentials) -> Option<String> {
    match credentials {
        Credentials::Signature { username, .. } if !username.trim().is_empty() => None,
        Credentials::Signature { .. } => Some(
            "OBS Signature credential carries no username: the acting identity \
             cannot be proven, so nothing is presented; set GEECTL_OBS_USERNAME \
             (or the alias form) to the login the SSH key is registered to"
                .to_string(),
        ),
        Credentials::Basic { .. } => Some(refusal("a username/password Basic pair")),
        Credentials::Bearer { .. } => Some(refusal("a Bearer API key")),
        Credentials::SshKey { .. } => Some(refusal("a bare SSH key with no username")),
        Credentials::None => Some(refusal("no credential")),
    }
}

/// Why the credential `descriptor` describes must not be
/// presented or forwarded, or `None` when it may: only the
/// Signature form passes. The descriptor carries no username
/// value, so the username leg is judged on the credential
/// itself ([`obs_credential_refusal`]) where one is resolved.
pub fn obs_descriptor_refusal(descriptor: &ResolvedCredential) -> Option<String> {
    match descriptor.winning_form() {
        CredentialForm::ObsSignature => None,
        CredentialForm::ObsBasic => Some(refusal("a username/password Basic pair")),
        CredentialForm::ObsBearer => Some(refusal("a Bearer API key")),
        form => Some(refusal(&format!("a {} credential", form.as_str()))),
    }
}

fn refusal(form: &str) -> String {
    format!(
        "OBS credentials resolve to {form}, which freshcrab refuses: OBS \
         authentication is SSH-only — configure GEECTL_OBS_USERNAME with \
         GEECTL_OBS_SSH_KEY (or the alias forms) and unset the password and \
         API-key variables; the refused credential was not presented"
    )
}

/// The SSH-only OBS client: geectl's `ObsClient` behind the
/// credential-policy gate. Every freshcrab surface that
/// presents an OBS credential takes this type, never the raw
/// geectl client, so the gate cannot be bypassed by
/// constructing a client around a resolution boundary — a
/// Basic pair, a Bearer key, a bare SSH key, a blank-username
/// Signature, and no credential all refuse at construction,
/// before anything is presented. Deref exposes geectl's
/// presenting methods on the proven Signature credential;
/// the crate-private `as_obs` hands the inner client to
/// the in-crate geectl surfaces that take it directly,
/// which guard the presentation themselves.
pub struct SshObsClient<'a> {
    inner: ObsClient<'a>,
}

impl<'a> SshObsClient<'a> {
    /// Wrap a geectl client, refusing a refused credential
    /// form. The client is dropped unpresented on refusal.
    pub fn new(inner: ObsClient<'a>) -> Result<Self, GeectlError> {
        require_signature_obs(&inner)?;
        Ok(SshObsClient { inner })
    }

    /// Build the client for `base` from `credentials`,
    /// refusing a refused form. Geectl construction runs
    /// first, so a form geectl itself refuses (no credential,
    /// a bare SSH key) keeps geectl's `MissingCredentials`
    /// refusal; a form geectl would present (Basic, Bearer,
    /// blank-username Signature) refuses here on policy.
    pub fn with_base_and_credentials(
        http: &'a dyn geectl::http::HttpClient,
        base: &str,
        credentials: Credentials,
    ) -> Result<Self, GeectlError> {
        Self::new(ObsClient::with_base_and_credentials(
            http,
            base,
            credentials,
        )?)
    }

    /// Build the client for the production API base from
    /// `credentials`: [`Self::with_base_and_credentials`] on
    /// geectl's default base.
    pub fn with_credentials(
        http: &'a dyn geectl::http::HttpClient,
        credentials: Credentials,
    ) -> Result<Self, GeectlError> {
        Self::new(ObsClient::with_credentials(http, credentials)?)
    }

    /// Inject the Gitea credential for the Factory
    /// devel-packages index read, as geectl's client does:
    /// the OBS credential is already proven, and the injected
    /// token is the Gitea arm's own form, presented only to
    /// the Gitea index host geectl scopes it to.
    pub fn with_gitea_credentials(self, credentials: Credentials) -> Result<Self, GeectlError> {
        Ok(SshObsClient {
            inner: self.inner.with_gitea_credentials(credentials)?,
        })
    }

    /// The inner geectl client, for geectl surfaces that take
    /// it directly. Its credential is the proven Signature
    /// form, so presenting through it cannot break the
    /// credential policy, but it bypasses the auth guard, so
    /// it stays crate-private like
    /// [`SshPullRequestClient::inner`]: only in-crate call
    /// sites that guard the presentation may take it.
    pub(crate) fn as_obs(&self) -> &ObsClient<'a> {
        &self.inner
    }
}

impl<'a> std::ops::Deref for SshObsClient<'a> {
    type Target = ObsClient<'a>;

    fn deref(&self) -> &ObsClient<'a> {
        &self.inner
    }
}

/// The SSH-only unified pull-request client: geectl's
/// `PullRequestClient` behind the credential-policy gate.
/// The OBS arm can only be a proven [`SshObsClient`], so no
/// presenting method over this type re-judges the credential
/// form, and the presenting methods freshcrab calls directly
/// (`search_result`, `submit_maintenance`) run under the
/// auth guard: a credential already rejected this cycle is
/// refused without presenting, and an `AuthFailed` answer is
/// noted at the site. There is no `Deref` to the raw client:
/// presenting through it would bypass both gates.
pub struct SshPullRequestClient<'a> {
    inner: PullRequestClient<'a>,
}

impl<'a> SshPullRequestClient<'a> {
    /// Build from the proven OBS arm and the Gitea arm.
    /// Either arm may be absent; a unified call that needs
    /// the absent arm refuses inside geectl.
    pub fn new(obs: Option<&'a SshObsClient<'a>>, gitea: Option<&'a GiteaClient<'a>>) -> Self {
        SshPullRequestClient {
            inner: PullRequestClient::new(obs.map(|obs| obs.as_obs()), gitea),
        }
    }

    /// Wrap a raw geectl client, refusing a refused OBS
    /// credential form. The client is dropped unpresented
    /// on refusal.
    pub fn from_raw(inner: PullRequestClient<'a>) -> Result<Self, GeectlError> {
        require_signature_pull_request(&inner)?;
        Ok(SshPullRequestClient { inner })
    }

    /// The inner geectl client, for the `PullRequestSource`
    /// implementation that presents through it under the
    /// auth guard. Crate-private: handing it out would
    /// reopen the unguarded presenting path.
    pub(crate) fn inner(&self) -> &PullRequestClient<'a> {
        &self.inner
    }

    /// The OBS arm, when present. Its credential is the
    /// proven Signature form. Crate-private like
    /// [`Self::inner`]: presenting through the raw arm would
    /// bypass the auth guard.
    pub(crate) fn obs(&self) -> Option<&ObsClient<'a>> {
        self.inner.obs()
    }

    /// The Gitea arm, when present. Crate-private like
    /// [`Self::inner`]: presenting through the raw arm would
    /// bypass the auth guard.
    pub(crate) fn gitea(&self) -> Option<&GiteaClient<'a>> {
        self.inner.gitea()
    }

    /// Search through geectl's unified client under the
    /// auth guard, returning the full result (summaries,
    /// skipped arms, skipped items) for the callers that
    /// judge completeness themselves.
    pub fn search_result(
        &self,
        query: &PullRequestSearch,
    ) -> Result<PullRequestSearchResult, GeectlError> {
        crate::error::guarded_geectl(|| self.inner.search(query))
    }

    /// File a maintenance submission through geectl's
    /// unified client under the auth guard.
    pub fn submit_maintenance(
        &self,
        target: &MaintenanceTarget,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<Option<Submitted>, GeectlError> {
        crate::error::guarded_geectl(|| self.inner.submit_maintenance(target, dry_run))
    }
}

/// Refuse a raw geectl OBS client whose credential the
/// policy refuses: the shared presentation gate for the
/// surfaces that still see the raw type (wrapping it in
/// [`SshObsClient`] or [`SshPullRequestClient`]). Only a
/// Signature credential with a non-blank username passes;
/// the refusal names the form, never the secret.
pub fn require_signature_obs(obs: &ObsClient) -> Result<(), GeectlError> {
    match obs_credential_refusal(obs.credentials()) {
        None => Ok(()),
        Some(refusal) => Err(GeectlError::new(ErrorKind::ConfigError, refusal)),
    }
}

/// Refuse a unified pull-request client whose OBS arm
/// carries a refused credential form. A client with no OBS
/// arm passes: its Gitea arm presents that API's own token
/// form, which the OBS policy does not judge. A mixed client
/// is judged on its OBS arm, because a unified call may
/// present it.
pub fn require_signature_pull_request(client: &PullRequestClient) -> Result<(), GeectlError> {
    match client.obs() {
        Some(obs) => require_signature_obs(obs),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use geectl::auth::SignatureKey;

    #[test]
    fn only_signature_with_a_username_passes() {
        assert_eq!(
            obs_credential_refusal(&Credentials::Signature {
                username: "alice".to_string(),
                key: SignatureKey::File("id_ed25519".into()),
            }),
            None
        );
        for credentials in [
            Credentials::Signature {
                username: "  ".to_string(),
                key: SignatureKey::File("id_ed25519".into()),
            },
            Credentials::Basic {
                username: "alice".to_string(),
                password: "secret".to_string(),
            },
            Credentials::Bearer {
                token: "token".to_string(),
            },
            Credentials::SshKey {
                path: "id_ed25519".into(),
            },
            Credentials::None,
        ] {
            let refusal = obs_credential_refusal(&credentials)
                .unwrap_or_else(|| panic!("{credentials:?} must refuse"));
            assert!(
                refusal.contains("SSH") || refusal.contains("username"),
                "{refusal}"
            );
            assert!(!refusal.contains("  "), "{refusal}");
            assert!(!refusal.contains("secret"), "{refusal}");
            assert!(!refusal.contains("token"), "{refusal}");
        }
    }

    #[test]
    fn ssh_obs_client_construction_refuses_refused_forms() {
        // The construction seam: every presenting surface
        // takes SshObsClient, so a refused form refuses here,
        // before anything is presented, with no secret echoed.
        // Geectl's own refusal kinds survive for the forms
        // geectl refuses itself.
        let http = crate::http::FakeHttpClient::new();
        for credentials in [
            Credentials::Basic {
                username: "alice".to_string(),
                password: "probe-secret".to_string(),
            },
            Credentials::Bearer {
                token: "probe-secret".to_string(),
            },
            Credentials::Signature {
                username: "  ".to_string(),
                key: SignatureKey::File("id_ed25519".into()),
            },
        ] {
            let err = match SshObsClient::with_base_and_credentials(
                &http,
                "https://api.opensuse.org",
                credentials,
            ) {
                Ok(_) => panic!("refused form built a client"),
                Err(err) => err,
            };
            assert_eq!(err.kind(), ErrorKind::ConfigError);
            assert!(err.to_string().contains("SSH"), "{err}");
            assert!(!err.to_string().contains("probe-secret"), "{err}");
        }
        for credentials in [
            Credentials::None,
            Credentials::SshKey {
                path: "id_ed25519".into(),
            },
        ] {
            let err = match SshObsClient::with_credentials(&http, credentials) {
                Ok(_) => panic!("client built without usable credentials"),
                Err(err) => err,
            };
            assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        }
        assert!(http.gets().is_empty());
        assert!(http.authed_gets().is_empty());
        assert!(http.bearer_gets().is_empty());
        // A Signature credential with a username builds, and
        // wrapping a raw geectl client judges it the same way.
        let client = SshObsClient::with_credentials(
            &http,
            Credentials::Signature {
                username: "alice".to_string(),
                key: SignatureKey::File("id_ed25519".into()),
            },
        )
        .unwrap();
        assert_eq!(client.credentials().username(), Some("alice"));
        assert_eq!(client.as_obs().credentials().username(), Some("alice"));
        let raw = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "alice".to_string(),
                password: "probe-secret".to_string(),
            },
        )
        .unwrap();
        let err = match SshObsClient::new(raw) {
            Ok(_) => panic!("raw Basic client wrapped"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("SSH"), "{err}");
        assert!(!err.to_string().contains("probe-secret"), "{err}");
    }

    #[test]
    fn pull_request_gate_judges_the_obs_arm_only() {
        // The unified client wraps once: a raw client with a
        // refused OBS arm refuses at `from_raw`, before any
        // presenting method can run. A Gitea-only client
        // passes (its token is that API's own form); a mixed
        // client with a refused OBS arm refuses.
        let http = crate::http::FakeHttpClient::new();
        for credentials in [
            Credentials::Basic {
                username: "alice".to_string(),
                password: "probe-secret".to_string(),
            },
            Credentials::Bearer {
                token: "probe-secret".to_string(),
            },
            Credentials::Signature {
                username: "  ".to_string(),
                key: SignatureKey::File("id_ed25519".into()),
            },
        ] {
            let obs = ObsClient::with_credentials(&http, credentials).unwrap();
            let client = PullRequestClient::new(Some(&obs), None);
            let err = match SshPullRequestClient::from_raw(client) {
                Ok(_) => panic!("refused OBS arm wrapped"),
                Err(err) => err,
            };
            assert_eq!(err.kind(), ErrorKind::ConfigError);
            assert!(err.to_string().contains("SSH"), "{err}");
            assert!(!err.to_string().contains("probe-secret"), "{err}");
        }
        let gitea = geectl::gitea::GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "probe-secret".to_string(),
            },
        )
        .unwrap();
        let client = SshPullRequestClient::new(None, Some(&gitea));
        assert!(client.obs().is_none());
        assert!(client.gitea().is_some());
        let obs = SshObsClient::with_credentials(
            &http,
            Credentials::Signature {
                username: "alice".to_string(),
                key: SignatureKey::File("id_ed25519".into()),
            },
        )
        .unwrap();
        let client = SshPullRequestClient::new(Some(&obs), Some(&gitea));
        assert_eq!(
            client.obs().unwrap().credentials().username(),
            Some("alice")
        );
        assert!(http.gets().is_empty());
        assert!(http.authed_gets().is_empty());
        assert!(http.bearer_gets().is_empty());
    }

    #[test]
    fn descriptor_refusal_passes_only_the_signature_form() {
        // The descriptor leg of the policy: a resolved form
        // other than Signature refuses before it is presented
        // or forwarded, whatever surface resolved it.
        fn descriptor(form: CredentialForm) -> ResolvedCredential {
            let signature = form == CredentialForm::ObsSignature;
            let source_var = match form {
                CredentialForm::ObsSignature => "GEECTL_OBS_SSH_KEY",
                CredentialForm::ObsBasic => "GEECTL_OBS_PASSWORD",
                CredentialForm::ObsBearer => "GEECTL_OBS_APIKEY",
                _ => "GEECTL_GITEA_TOKEN",
            };
            let username_var = matches!(
                form,
                CredentialForm::ObsSignature | CredentialForm::ObsBasic
            )
            .then_some(serde_json::json!(
                {"name": "GEECTL_OBS_USERNAME", "origin": "caller-supplied"}
            ));
            serde_json::from_value(serde_json::json!({
                "version": 1,
                "effective_scope": "plain",
                "winning_form": form.as_str(),
                "source_var": {"name": source_var, "origin": "caller-supplied"},
                "username_var": username_var,
                "file_path": signature.then_some("/home/alice/.ssh/id_ed25519.pub"),
                "key_fingerprint": null,
                "key_kind": signature.then_some("public-key-file"),
            }))
            .unwrap()
        }
        assert_eq!(
            obs_descriptor_refusal(&descriptor(CredentialForm::ObsSignature)),
            None
        );
        for (form, named) in [
            (CredentialForm::ObsBasic, "username/password Basic pair"),
            (CredentialForm::ObsBearer, "Bearer"),
            (CredentialForm::GiteaBearer, "gitea"),
        ] {
            let refusal = obs_descriptor_refusal(&descriptor(form))
                .unwrap_or_else(|| panic!("{form:?} descriptor must refuse"));
            // The refusal names the refused form itself, not
            // just the policy: a deleted match arm falling
            // through to the catch-all would name it
            // differently.
            assert!(refusal.contains("SSH"), "{refusal}");
            assert!(refusal.contains(named), "{refusal}");
        }
    }
}
