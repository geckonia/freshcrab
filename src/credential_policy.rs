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
//! The policy is enforced at each resolution boundary —
//! instance enumeration, the daemon and CLI default clients,
//! and the worker broker's scoped client (the daemon-side
//! execution path for worker OBS operations; workers receive
//! no OBS credential) — and again at the hygiene presentation
//! gate (sweeps, maintained-project discovery, maintainer
//! lookups), through the two refusal helpers here, so no
//! caller can present a refused form by resolving around
//! another caller. The
//! Gitea arm is unaffected: a Gitea token is that API's
//! credential form, and its acting identity is proven by
//! `whoami` at use.

use geectl::auth::{CredentialForm, Credentials, ResolvedCredential};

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
}
