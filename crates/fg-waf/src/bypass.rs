//! WAF & SafeLine bypass decision rules (WP-55 §3.3 & §6).
//!
//! Security boundary:
//! - Only server-signed admin sessions belonging to *this* FerrumGate instance
//!   with full admin privileges bypass WAF & SafeLine. Read-only admin
//!   accounts, guests, and other-instance sessions are still inspected.
//! - When a site enables `trust_auth_users`, visitors authenticated via
//!   FerrumGate's own verifiable credentials (site session, verified basic auth,
//!   or explicit non-wildcard OAuth/SSO) bypass WAF & SafeLine. Guests, login
//!   pages, wildcard-allowed OAuth identities, external forward-auth, and share
//!   links are still inspected.
//! - In dual-layer deployments, when the outer site enables
//!   `trust_backend_auth_marker`, requests carrying a verified backend auth
//!   marker from the inner instance bypass the outer WAF.

/// Admin session state verified by the gateway session layer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AdminSession {
    /// No valid admin session attached.
    #[default]
    None,
    /// Valid server-signed admin session for this instance with full admin role.
    ValidAdmin,
    /// Valid server-signed session for this instance, but read-only role (still inspected).
    ReadOnly,
    /// Admin session belonging to a different instance (still inspected).
    OtherInstance,
}

/// Site-level visitor authentication credential kind (aligns with WP-25 `TrustedCred`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VisitorAuth {
    /// Unauthenticated guest or login endpoint request.
    #[default]
    Guest,
    /// Verified FerrumGate site session, verified Basic Auth, or non-wildcard OAuth/SSO.
    TrustedUser,
    /// Third-party OAuth identity allowed only by a wildcard rule (still inspected).
    WildcardOAuth,
    /// External forward-auth (not verifiable by FerrumGate; still inspected).
    ForwardAuth,
    /// Share-link access (still inspected).
    ShareLink,
    /// Verified dual-layer backend authentication marker from an inner FerrumGate instance.
    BackendAuthMarker,
}

/// Site-level WAF trust policy toggles.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SiteTrustPolicy {
    /// Whether this site trusts authenticated users (`TrustedUser`) to bypass WAF.
    pub trust_auth_users: bool,
    /// Whether this outer site trusts the inner FerrumGate backend auth marker.
    pub trust_backend_auth_marker: bool,
}

/// Full authentication context evaluated before WAF & SafeLine inspection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BypassContext {
    pub admin_session: AdminSession,
    pub visitor_auth: VisitorAuth,
    pub policy: SiteTrustPolicy,
}

impl BypassContext {
    /// Convenience constructor for a valid full-privilege admin session.
    pub const fn valid_admin() -> Self {
        Self {
            admin_session: AdminSession::ValidAdmin,
            visitor_auth: VisitorAuth::Guest,
            policy: SiteTrustPolicy {
                trust_auth_users: false,
                trust_backend_auth_marker: false,
            },
        }
    }

    /// Convenience constructor for a read-only admin account (does not bypass).
    pub const fn readonly_admin() -> Self {
        Self {
            admin_session: AdminSession::ReadOnly,
            visitor_auth: VisitorAuth::Guest,
            policy: SiteTrustPolicy {
                trust_auth_users: false,
                trust_backend_auth_marker: false,
            },
        }
    }

    /// Convenience constructor for a visitor credential under a site trust policy.
    pub const fn visitor(visitor_auth: VisitorAuth, policy: SiteTrustPolicy) -> Self {
        Self {
            admin_session: AdminSession::None,
            visitor_auth,
            policy,
        }
    }
}

/// Reason a request bypassed WAF (and SafeLine) inspection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BypassReason {
    /// Valid full-admin session for this instance.
    AdminSession,
    /// Site trusts authenticated users and visitor holds a verifiable FerrumGate credential.
    TrustedAuthUser,
    /// Outer site trusts dual-layer backend auth marker and marker is present.
    BackendAuthMarker,
}

impl BypassReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AdminSession => "admin_session",
            Self::TrustedAuthUser => "trusted_auth_user",
            Self::BackendAuthMarker => "backend_auth_marker",
        }
    }
}

/// Evaluates whether a request should bypass WAF & SafeLine entirely.
///
/// Returns `Some(reason)` when bypassed, or `None` when inspection is required.
pub fn check_bypass(ctx: &BypassContext) -> Option<BypassReason> {
    if ctx.admin_session == AdminSession::ValidAdmin {
        return Some(BypassReason::AdminSession);
    }

    if ctx.policy.trust_auth_users && ctx.visitor_auth == VisitorAuth::TrustedUser {
        return Some(BypassReason::TrustedAuthUser);
    }

    if ctx.policy.trust_backend_auth_marker && ctx.visitor_auth == VisitorAuth::BackendAuthMarker {
        return Some(BypassReason::BackendAuthMarker);
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_admin_bypasses_but_readonly_and_other_instance_do_not() {
        assert_eq!(
            check_bypass(&BypassContext::valid_admin()),
            Some(BypassReason::AdminSession)
        );
        assert_eq!(check_bypass(&BypassContext::readonly_admin()), None);
        assert_eq!(
            check_bypass(&BypassContext {
                admin_session: AdminSession::OtherInstance,
                ..BypassContext::default()
            }),
            None
        );
        assert_eq!(check_bypass(&BypassContext::default()), None);
    }

    #[test]
    fn trusted_user_bypasses_only_when_policy_enabled_and_cred_verifiable() {
        let trust_on = SiteTrustPolicy {
            trust_auth_users: true,
            trust_backend_auth_marker: false,
        };
        let trust_off = SiteTrustPolicy::default();

        assert_eq!(
            check_bypass(&BypassContext::visitor(VisitorAuth::TrustedUser, trust_on)),
            Some(BypassReason::TrustedAuthUser)
        );
        assert_eq!(
            check_bypass(&BypassContext::visitor(VisitorAuth::TrustedUser, trust_off)),
            None
        );

        // Unverifiable / wildcard / guest credentials must NEVER bypass.
        for non_trusted in [
            VisitorAuth::Guest,
            VisitorAuth::WildcardOAuth,
            VisitorAuth::ForwardAuth,
            VisitorAuth::ShareLink,
            VisitorAuth::BackendAuthMarker,
        ] {
            assert_eq!(
                check_bypass(&BypassContext::visitor(non_trusted, trust_on)),
                None,
                "{non_trusted:?} must not bypass under trust_auth_users"
            );
        }
    }

    #[test]
    fn dual_layer_backend_auth_marker_bypasses_when_policy_enabled() {
        let backend_on = SiteTrustPolicy {
            trust_auth_users: false,
            trust_backend_auth_marker: true,
        };
        assert_eq!(
            check_bypass(&BypassContext::visitor(
                VisitorAuth::BackendAuthMarker,
                backend_on
            )),
            Some(BypassReason::BackendAuthMarker)
        );
        assert_eq!(
            check_bypass(&BypassContext::visitor(
                VisitorAuth::TrustedUser,
                backend_on
            )),
            None
        );
    }
}
