//! Policy YAML validator: deserializes raw YAML then validates into typed structs.

use std::collections::HashMap;

use crate::{
    document::{
        ActionOnExceed, ActiveHours, ApprovalPolicy, BudgetPolicy, CredentialAction, CredentialBrokeragePosture,
        DataPolicy, EgressPosture, LeaseDomain, LeaseGrant, LeaseScope, NetworkPolicy, PolicyDocument, SchedulePolicy,
        ToolCapability, ToolPolicy,
    },
    error::{ValidationError, ValidationWarning},
    raw::{
        GovernancePolicyEnvelope, RawAuthorityPolicy, RawBudgetPolicy, RawCredentialsPolicy, RawDataPolicy,
        RawEgressPolicy, RawLeaseGrant, RawLeaseScope, RawPolicyDocument, RawSchedulePolicy,
    },
    scope::PolicyScope,
};

/// Result of a successful parse+validate pass.
#[derive(Debug)]
pub struct PolicyValidatorOutput {
    /// The fully-validated policy document.
    pub document: PolicyDocument,
    /// Non-fatal warnings (unknown keys, etc.).
    pub warnings: Vec<ValidationWarning>,
}

/// Parses and validates a policy YAML document.
pub struct PolicyValidator;

impl PolicyValidator {
    /// Parse `yaml_str`, validate every section, and return a typed
    /// [`PolicyDocument`] together with any [`ValidationWarning`]s.
    ///
    /// Returns `Err` with accumulated [`ValidationError`]s when at least one
    /// hard constraint is violated, or when the YAML cannot be parsed.
    pub fn from_yaml(yaml_str: &str) -> Result<PolicyValidatorOutput, Vec<ValidationError>> {
        // Step 1 — try envelope format first (apiVersion/kind/metadata/spec)
        let (raw, metadata) = Self::parse_yaml(yaml_str)?;

        let mut errors: Vec<ValidationError> = Vec::new();
        let mut warnings: Vec<ValidationWarning> = Vec::new();

        // Step 2 — collect top-level unknown keys.
        //
        // AAASM-3351: a top-level `rules:` key signals a rule-list /
        // `GovernancePolicy`-style schema that the section-based engine does
        // NOT honor. Previously this was treated as an unknown key (warning
        // only), so the document validated into an empty allow-all policy —
        // a fail-OPEN on a misformatted/legacy policy. Fail closed instead:
        // refuse to load the document rather than silently allowing
        // everything. (Full multi-schema support is a follow-up.)
        //
        // AAASM-4191: extend fail-closed to ALL unknown top-level keys, not
        // just `rules`. A typo'd section key (e.g. `capabilties` instead of
        // `capabilities`) was silently dropped, allowing restrictions to
        // vanish without any error. Now every unknown top-level key is a
        // hard validation error — consistent with the product's fail-closed
        // posture everywhere else.
        //
        // AAASM-4330: the same silent-drop existed one level DOWN — a typo
        // INSIDE an enforced section (e.g. `capabilities.dney` for `deny`) was
        // only warned about, so the restriction still vanished and the policy
        // loaded fail-open. Each section validator now calls
        // `reject_unknown_keys`, mirroring this top-level rule for nested keys.
        for key in raw.unknown.keys() {
            if key == "rules" {
                errors.push(ValidationError::new(
                    "rules",
                    "unsupported rule-list policy schema (top-level 'rules:'); the gateway uses a \
                     section-based schema (network/schedule/budget/data/tools/capabilities) and \
                     refuses to load this document to avoid an allow-all fallback",
                ));
            } else {
                errors.push(ValidationError::new(
                    key,
                    format!(
                        "unknown top-level key '{}'; valid keys are: version, scope, network, \
                         schedule, budget, data, tools, capabilities, filesystem, syscalls, \
                         authority, egress, credentials, approval_timeout_secs, approval",
                        key
                    ),
                ));
            }
        }

        // Step 3 — validate each section
        //
        // Presence of these two is read before the sections are consumed: their
        // validated forms (`Vec`/enum) cannot say whether the key was written.
        let declares_authority = raw.authority.as_ref().is_some_and(RawAuthorityPolicy::constrains);
        let declares_egress = raw.egress.as_ref().is_some_and(RawEgressPolicy::constrains);
        let declares_credentials = raw.credentials.as_ref().is_some_and(RawCredentialsPolicy::constrains);
        let network = Self::validate_network(raw.network, &mut errors);
        // AAASM-6343: an empty `schedule:`/`budget:`/`data:` validates into a
        // `Some` section that restricts nothing. Read what each states before
        // the raw form is consumed, so the check below counts only sections
        // that say something.
        let declares_schedule = raw.schedule.as_ref().is_some_and(RawSchedulePolicy::constrains);
        let declares_budget = raw.budget.as_ref().is_some_and(RawBudgetPolicy::constrains);
        let declares_data = raw.data.as_ref().is_some_and(RawDataPolicy::constrains);
        let schedule = Self::validate_schedule(raw.schedule, &mut errors);
        let budget = Self::validate_budget(raw.budget, &mut errors);
        let data = Self::validate_data(raw.data, &mut errors);
        let tools = Self::validate_tools(raw.tools, &mut errors);
        let capabilities = Self::validate_capabilities(raw.capabilities, &mut errors, &mut warnings);
        let filesystem = Self::validate_filesystem(raw.filesystem, &mut errors);
        let syscall_allowlist = Self::validate_syscalls(raw.syscalls, &mut errors);
        let leases = Self::validate_authority(raw.authority, &mut errors);
        let egress = Self::validate_egress(raw.egress, &mut errors);
        let credentials = Self::validate_credentials(raw.credentials, &mut errors);
        let approval_policy = Self::validate_approval_policy(raw.approval, &mut errors);

        let approval_timeout_secs = match raw.approval_timeout_secs {
            Some(0) => {
                errors.push(ValidationError::new("approval_timeout_secs", "must be greater than 0"));
                300
            }
            Some(v) => v,
            None => 300,
        };

        // AAASM-6338: a document that parses but declares no enforcement
        // section (`version: 1`, `scope: global`, `spec: {}`, a bare-null
        // `network:`, a tagged `!foo {}`) would load as a fully permissive
        // policy: the open-by-omission case AAASM-6337 closed only for the
        // literally blank document. Modelled on
        // `aa_security::policy::PolicyDocument::from_yaml` (AAASM-4020) but not
        // identical to it: a key that is *present* counts, even when empty
        // (`network: {}` is an empty allowlist, i.e. deny-all), but `tools: {}`
        // and a `filesystem:` that states neither verb say nothing. This check
        // also counts schedule/budget/data/authority/egress, which aa_security
        // does not, but only when they state something (AAASM-6343): a bare
        // `budget: {}` is a no-op, not a policy. `approval`, `approval_timeout_secs`,
        // `version`, `scope` and `metadata` tune or describe a policy; none
        // constrains an action. Only checked when everything else is valid so
        // the operator sees real errors first.
        if errors.is_empty()
            && network.is_none()
            && !declares_schedule
            && !declares_budget
            && !declares_data
            && tools.is_empty()
            && capabilities.is_none()
            && filesystem.is_none()
            && syscall_allowlist.is_none()
            && !declares_authority
            && !declares_egress
            && !declares_credentials
        {
            errors.push(ValidationError::new(
                "(document)",
                "policy declares no enforcement section \
                 (network/schedule/budget/data/tools/capabilities/filesystem/syscalls/authority/egress/credentials); \
                 it would be fully permissive",
            ));
        }

        if !errors.is_empty() {
            return Err(errors);
        }

        let (meta_name, meta_version) = match metadata {
            Some(m) => (m.name, m.version),
            None => (None, None),
        };

        Ok(PolicyValidatorOutput {
            document: PolicyDocument {
                name: meta_name,
                policy_version: meta_version,
                version: raw.version,
                scope: raw.scope.unwrap_or(PolicyScope::Global),
                network,
                schedule,
                budget,
                data,
                approval_timeout_secs,
                approval_policy,
                tools,
                capabilities,
                filesystem,
                syscall_allowlist,
                leases,
                egress,
                credentials,
            },
            warnings,
        })
    }

    /// Parse YAML string, detecting envelope vs flat format.
    ///
    /// Returns the parsed `RawPolicyDocument` and optional metadata extracted
    /// from the envelope wrapper.
    fn parse_yaml(
        yaml_str: &str,
    ) -> Result<(RawPolicyDocument, Option<crate::raw::RawMetadata>), Vec<ValidationError>> {
        let make_parse_error = |e: serde_yaml::Error| {
            let line = e.location().map(|l| l.line() as u32);
            let mut err = ValidationError::new("(document)", format!("YAML parse error: {}", e));
            if let Some(l) = line {
                err = err.with_line(l);
            }
            vec![err]
        };

        // AAASM-6337: reject a blank document before it can deserialize into an
        // all-`None` (fully permissive) policy. A bare `null`/`~` already fails
        // the struct parse below with its own error, so this runs only on
        // documents that would otherwise succeed. Mirrors
        // `aa_security::policy::PolicyDocument::from_yaml` (AAASM-3997) so the
        // two entry points cannot disagree about what an empty policy means.
        if let Ok(value) = serde_yaml::from_str::<serde_yaml::Value>(yaml_str) {
            let blank = match &value {
                serde_yaml::Value::Null => true,
                serde_yaml::Value::Mapping(map) => map.is_empty(),
                _ => false,
            };
            if blank && serde_yaml::from_str::<RawPolicyDocument>(yaml_str).is_ok() {
                return Err(vec![ValidationError::new(
                    "(document)",
                    "empty or null policy document is not permitted (would be fully permissive)",
                )]);
            }
        }

        // Try envelope format: if it has a `spec` key, treat it as wrapped.
        if let Ok(envelope) = serde_yaml::from_str::<GovernancePolicyEnvelope>(yaml_str) {
            if let Some(spec_value) = envelope.spec {
                let raw: RawPolicyDocument = serde_yaml::from_value(spec_value).map_err(make_parse_error)?;
                // AAASM-6344: only apiVersion/kind/metadata/spec are read from
                // an envelope. A section written beside `spec:` (a common
                // mis-indent) was dropped silently, taking its denial with it.
                if !envelope.unknown.is_empty() {
                    let mut keys: Vec<&String> = envelope.unknown.keys().collect();
                    keys.sort();
                    return Err(keys
                        .into_iter()
                        .map(|k| {
                            ValidationError::new(
                                k.as_str(),
                                format!(
                                    "top-level key `{k}` sits beside `spec:` and would be ignored; \
                                     move it under `spec:` or remove it"
                                ),
                            )
                        })
                        .collect());
                }
                return Ok((raw, envelope.metadata));
            }
        }

        // Fall back to flat format (no envelope).
        let raw: RawPolicyDocument = serde_yaml::from_str(yaml_str).map_err(make_parse_error)?;
        Ok((raw, None))
    }

    // ── Section validators ──────────────────────────────────────────────────

    fn validate_network(
        raw: Option<crate::raw::RawNetworkPolicy>,
        errors: &mut Vec<ValidationError>,
    ) -> Option<NetworkPolicy> {
        let raw = raw?;

        reject_unknown_keys("network", &raw.unknown, errors);

        let allowlist = raw.allowlist.unwrap_or_default();
        for (i, entry) in allowlist.iter().enumerate() {
            if entry.trim().is_empty() {
                errors.push(ValidationError::new(
                    format!("network.allowlist[{}]", i),
                    "allowlist entry must not be empty",
                ));
            }
        }

        Some(NetworkPolicy { allowlist })
    }

    fn validate_schedule(
        raw: Option<crate::raw::RawSchedulePolicy>,
        errors: &mut Vec<ValidationError>,
    ) -> Option<SchedulePolicy> {
        let raw = raw?;

        reject_unknown_keys("schedule", &raw.unknown, errors);

        let active_hours = raw.active_hours.and_then(|ah| Self::validate_active_hours(ah, errors));

        Some(SchedulePolicy { active_hours })
    }

    fn validate_active_hours(
        raw: crate::raw::RawActiveHours,
        errors: &mut Vec<ValidationError>,
    ) -> Option<ActiveHours> {
        reject_unknown_keys("schedule.active_hours", &raw.unknown, errors);

        let start = match raw.start {
            Some(s) => {
                if !is_hhmm(&s) {
                    errors.push(ValidationError::new(
                        "schedule.active_hours.start",
                        "must be in HH:MM 24-hour format",
                    ));
                    return None;
                }
                s
            }
            None => {
                errors.push(ValidationError::new(
                    "schedule.active_hours.start",
                    "required when active_hours is present",
                ));
                return None;
            }
        };

        let end = match raw.end {
            Some(e) => {
                if !is_hhmm(&e) {
                    errors.push(ValidationError::new(
                        "schedule.active_hours.end",
                        "must be in HH:MM 24-hour format",
                    ));
                    return None;
                }
                e
            }
            None => {
                errors.push(ValidationError::new(
                    "schedule.active_hours.end",
                    "required when active_hours is present",
                ));
                return None;
            }
        };

        if start >= end {
            errors.push(ValidationError::new(
                "schedule.active_hours",
                "start must be earlier than end",
            ));
            return None;
        }

        let timezone = match raw.timezone {
            Some(tz) => tz,
            None => {
                errors.push(ValidationError::new(
                    "schedule.active_hours.timezone",
                    "required when active_hours is present",
                ));
                return None;
            }
        };

        // AAASM-3133: reject an unparseable IANA timezone at load time. The
        // engine fails closed on a bad tz at evaluation, but catching it here
        // gives the operator an immediate, actionable error instead of a policy
        // that silently denies every action once deployed.
        if timezone.parse::<chrono_tz::Tz>().is_err() {
            errors.push(ValidationError::new(
                "schedule.active_hours.timezone",
                "must be a valid IANA timezone (e.g. America/New_York)",
            ));
            return None;
        }

        Some(ActiveHours { start, end, timezone })
    }

    fn validate_budget(
        raw: Option<crate::raw::RawBudgetPolicy>,
        errors: &mut Vec<ValidationError>,
    ) -> Option<BudgetPolicy> {
        let raw = raw?;

        reject_unknown_keys("budget", &raw.unknown, errors);

        validate_budget_limit_pair(
            raw.daily_limit_usd,
            raw.monthly_limit_usd,
            "budget.daily_limit_usd",
            "budget.monthly_limit_usd",
            errors,
        );

        // AAASM-5087 — Per-team limits use the same validation rules as the
        // global limits: positive, and monthly >= daily.
        validate_budget_limit_pair(
            raw.team_daily_limit_usd,
            raw.team_monthly_limit_usd,
            "budget.team_daily_limit_usd",
            "budget.team_monthly_limit_usd",
            errors,
        );

        // AAASM-2022 — Per-org limits use the same validation rules as the
        // global limits: positive, and monthly >= daily.
        validate_budget_limit_pair(
            raw.org_daily_limit_usd,
            raw.org_monthly_limit_usd,
            "budget.org_daily_limit_usd",
            "budget.org_monthly_limit_usd",
            errors,
        );

        // Validate timezone string if provided
        if let Some(tz_str) = &raw.timezone {
            if tz_str.parse::<chrono_tz::Tz>().is_err() {
                errors.push(ValidationError::new(
                    "budget.timezone",
                    format!("'{}' is not a valid IANA timezone name", tz_str),
                ));
            }
        }

        // Validate action_on_exceed if provided
        let action_on_exceed = match raw.action_on_exceed.as_deref() {
            Some("deny") | None => ActionOnExceed::Deny,
            Some("suspend") => ActionOnExceed::Suspend,
            Some(other) => {
                errors.push(ValidationError::new(
                    "budget.action_on_exceed",
                    format!("must be 'deny' or 'suspend', got '{}'", other),
                ));
                ActionOnExceed::Deny
            }
        };

        // Validate sub-day window if provided (AAASM-1600). Parses
        // humantime strings; rejects zero-or-negative or unparseable values.
        let window = match raw.window.as_deref() {
            None => None,
            Some(s) => match crate::duration::parse_duration(s) {
                Ok(d) if d.is_zero() => {
                    errors.push(ValidationError::new(
                        "budget.window",
                        "must be a positive duration (e.g. '5s', '30m', '1h')",
                    ));
                    None
                }
                Ok(d) => Some(d),
                Err(e) => {
                    errors.push(ValidationError::new(
                        "budget.window",
                        format!("'{s}' is not a valid humantime duration: {e}"),
                    ));
                    None
                }
            },
        };

        Some(BudgetPolicy {
            daily_limit_usd: raw.daily_limit_usd,
            monthly_limit_usd: raw.monthly_limit_usd,
            team_daily_limit_usd: raw.team_daily_limit_usd,
            team_monthly_limit_usd: raw.team_monthly_limit_usd,
            org_daily_limit_usd: raw.org_daily_limit_usd,
            org_monthly_limit_usd: raw.org_monthly_limit_usd,
            timezone: raw.timezone,
            action_on_exceed,
            window,
        })
    }

    fn validate_data(raw: Option<crate::raw::RawDataPolicy>, errors: &mut Vec<ValidationError>) -> Option<DataPolicy> {
        let raw = raw?;

        reject_unknown_keys("data", &raw.unknown, errors);

        let patterns = raw.sensitive_patterns.unwrap_or_default();
        for (i, pattern) in patterns.iter().enumerate() {
            if regex::Regex::new(pattern).is_err() {
                errors.push(ValidationError::new(
                    format!("data.sensitive_patterns[{}]", i),
                    format!("invalid regex: {}", pattern),
                ));
            }
        }

        let credential_action = match raw.credential_action.as_deref() {
            None | Some("redact_only") => CredentialAction::RedactOnly,
            Some("block") => CredentialAction::Block,
            Some("alert_only") => CredentialAction::AlertOnly,
            // AAASM-3137: safe alerting mode — alert AND redact on forward.
            Some("alert_and_redact") => CredentialAction::AlertAndRedact,
            Some(other) => {
                errors.push(ValidationError::new(
                    "data.credential_action",
                    format!(
                        "must be 'block', 'redact_only', 'alert_only', or 'alert_and_redact', got '{}'",
                        other
                    ),
                ));
                CredentialAction::RedactOnly
            }
        };

        // AAASM-5354. The tags are carried through verbatim and **not**
        // checked against a catalogue here, deliberately: which recognizer
        // packs a build contains is a property of the detection layer, and
        // this crate is a leaf that does not — and must not — depend on it.
        //
        // An unrecognised tag is therefore rejected where the catalogue lives,
        // by `aa_gateway::engine::detection::resolve_locale_packs`, which fails
        // closed: the action is denied, naming the tag. That is louder than a
        // load-time rejection would be, and the alternative is worse — a
        // detector an operator asked for silently not running.
        let locale_packs = raw.locale_packs.unwrap_or_default();

        Some(DataPolicy {
            sensitive_patterns: patterns,
            credential_action,
            locale_packs,
        })
    }

    fn validate_capabilities(
        raw: Option<crate::raw::RawCapabilitySet>,
        errors: &mut Vec<ValidationError>,
        warnings: &mut Vec<ValidationWarning>,
    ) -> Option<aa_core::CapabilitySet> {
        let raw = raw?;

        reject_unknown_keys("capabilities", &raw.unknown, errors);

        let mut allow = std::collections::BTreeSet::new();
        for (i, s) in raw.allow.unwrap_or_default().iter().enumerate() {
            match s.parse::<aa_core::Capability>() {
                Ok(cap) => {
                    // AAASM-4099: warn loudly when a capability has no governance
                    // action routing to it — the allow/deny would be silently inert.
                    if !cap.is_enforceable() {
                        warnings.push(ValidationWarning::inert_capability(
                            format!("capabilities.allow[{}]", i),
                            &cap,
                        ));
                    }
                    allow.insert(cap);
                }
                Err(msg) => errors.push(ValidationError::new(format!("capabilities.allow[{}]", i), msg)),
            }
        }

        let mut deny = std::collections::BTreeSet::new();
        for (i, s) in raw.deny.unwrap_or_default().iter().enumerate() {
            match s.parse::<aa_core::Capability>() {
                Ok(cap) => {
                    // AAASM-4099: a declared deny on an unenforceable capability
                    // is the dangerous case — the operator believes they blocked
                    // it. Surface it loudly.
                    if !cap.is_enforceable() {
                        warnings.push(ValidationWarning::inert_capability(
                            format!("capabilities.deny[{}]", i),
                            &cap,
                        ));
                    }
                    deny.insert(cap);
                }
                Err(msg) => errors.push(ValidationError::new(format!("capabilities.deny[{}]", i), msg)),
            }
        }

        // A non-empty allow-list at this scope is itself a restriction; record it
        // so a later disjoint cascade merge cannot silently drop it (AAASM-4154).
        let allow_restricted = !allow.is_empty();
        Some(aa_core::CapabilitySet {
            allow,
            deny,
            allow_restricted,
        })
    }

    /// Validate the `filesystem:` path-scope section (AAASM-5751).
    ///
    /// Returns `None` when the section is absent **or** when it names neither
    /// verb: in both cases the operator said nothing about paths, and the
    /// lowering must be able to report that distinctly from a scope that
    /// permits nothing. A verb key that is present but carries no `allow:`
    /// list is *not* that case — it is an in-force scope permitting nothing,
    /// which is the most restrictive posture available here.
    fn validate_filesystem(
        raw: Option<crate::raw::RawFilesystemPolicy>,
        errors: &mut Vec<ValidationError>,
    ) -> Option<aa_security::policy::FilesystemPolicy> {
        let raw = raw?;

        reject_unknown_keys("filesystem", &raw.unknown, errors);

        let node = aa_security::policy::FilesystemPolicy {
            read: Self::validate_path_scope(raw.read, "filesystem.read", errors),
            write: Self::validate_path_scope(raw.write, "filesystem.write", errors),
        };
        node.is_stated().then_some(node)
    }

    /// Validate the `syscalls:` allowlist section (AAASM-5753).
    ///
    /// Returns `None` only when the section is absent — the operator said
    /// nothing about syscalls, and the `aa-isolation` lowering reports that
    /// distinctly from an allowlist permitting nothing. A `syscalls:` key
    /// written with no `allow:` under it is **not** that case: it yields
    /// `Some` with an empty set, an in-force restriction permitting no call.
    ///
    /// Unlike [`validate_filesystem`](Self::validate_filesystem), there is no
    /// "stated neither verb" normalization to apply, because this section has
    /// a single list rather than a pair of independently-authored verbs.
    ///
    /// An unrecognised name is a hard error rather than a dropped entry. The
    /// vocabulary is a closed 15-name set, so a typo has no reading under
    /// which the author meant something admissible — and dropping it would
    /// silently shrink the allowlist toward a posture the operator did not
    /// write. This is the AAASM-4330 fail-closed rule applied per entry, and
    /// it matches what `aa_security::policy::PolicyDocument::from_yaml` does
    /// with the same input.
    fn validate_syscalls(
        raw: Option<crate::raw::RawSyscallAllowlist>,
        errors: &mut Vec<ValidationError>,
    ) -> Option<aa_security::policy::SyscallAllowlist> {
        let raw = raw?;

        reject_unknown_keys("syscalls", &raw.unknown, errors);

        let entries = raw.allow.unwrap_or_default();
        let mut accepted: Vec<String> = Vec::with_capacity(entries.len());
        for (i, entry) in entries.iter().enumerate() {
            match aa_security::policy::SyscallAllowlist::from_names([entry]) {
                Ok(_) => accepted.push(entry.clone()),
                Err(reason) => errors.push(ValidationError::new(format!("syscalls.allow[{i}]"), reason)),
            }
        }
        // Each accepted entry was already validated individually above, so
        // this cannot fail. The fallback is the *empty* allowlist rather than a
        // panic or a permissive default: empty permits nothing, so a
        // hypothetical future divergence between the per-entry and whole-list
        // checks narrows this allowlist rather than widening it.
        Some(aa_security::policy::SyscallAllowlist::from_names(&accepted).unwrap_or_default())
    }

    /// Validate the `authority:` section's `leases:` list (AAASM-6275).
    ///
    /// Returns an empty `Vec` both when the section is absent and when
    /// `leases:` is present but empty. Unlike
    /// [`validate_filesystem`](Self::validate_filesystem) and
    /// [`validate_syscalls`](Self::validate_syscalls), there is no tri-state
    /// "stated but empty" reading to preserve here — see
    /// [`crate::document::PolicyDocument::leases`]'s own doc comment: a lease
    /// list is purely additive, so an authority section that grants nothing
    /// is indistinguishable in effect from one that was never written, and
    /// there is no restriction to lose by collapsing the two.
    fn validate_authority(raw: Option<RawAuthorityPolicy>, errors: &mut Vec<ValidationError>) -> Vec<LeaseGrant> {
        let Some(raw) = raw else { return Vec::new() };

        reject_unknown_keys("authority", &raw.unknown, errors);

        let entries = raw.leases.unwrap_or_default();
        let mut leases = Vec::with_capacity(entries.len());
        for (i, entry) in entries.into_iter().enumerate() {
            if let Some(grant) = Self::validate_lease_grant(entry, i, errors) {
                leases.push(grant);
            }
        }
        leases
    }

    /// Validate one `authority.leases[i]` entry into a [`LeaseGrant`].
    ///
    /// `domain`, `scope` and `reason` are required — none of the three has a
    /// safe default on a *grant* (see [`LeaseScope::Whole`]'s doc comment for
    /// why `scope` specifically cannot default), so a missing one is a hard
    /// error rather than a silently narrowed or widened lease, matching the
    /// AAASM-4330 fail-closed rule applied to a restriction node. An entry
    /// that fails validation contributes no [`LeaseGrant`] — harmless, since
    /// a non-empty `errors` already fails the whole document, exactly as
    /// `validate_tools` and `validate_capabilities` behave on a bad entry.
    fn validate_lease_grant(raw: RawLeaseGrant, index: usize, errors: &mut Vec<ValidationError>) -> Option<LeaseGrant> {
        let field = |suffix: &str| format!("authority.leases[{index}].{suffix}");
        reject_unknown_keys(&format!("authority.leases[{index}]"), &raw.unknown, errors);

        let domain = match raw.domain.as_deref() {
            None => {
                errors.push(ValidationError::new(field("domain"), "is required"));
                None
            }
            Some(name) => match LeaseDomain::parse(name) {
                Some(d) => Some(d),
                None => {
                    errors.push(ValidationError::new(
                        field("domain"),
                        format!(
                            "unrecognised lease domain '{name}'; valid domains are: filesystem_read, \
                             filesystem_write, network_egress, name_resolution, syscall, process_creation, \
                             ipc, credential, resource, workspace_transaction"
                        ),
                    ));
                    None
                }
            },
        };

        let scope = match raw.scope {
            None => {
                errors.push(ValidationError::new(
                    field("scope"),
                    "is required; write the literal string \"whole\" or a non-empty list of selector strings",
                ));
                None
            }
            Some(RawLeaseScope::Whole(word)) => {
                if word == "whole" {
                    Some(LeaseScope::Whole)
                } else {
                    errors.push(ValidationError::new(
                        field("scope"),
                        format!("unrecognised scope '{word}'; the only accepted string is \"whole\""),
                    ));
                    None
                }
            }
            Some(RawLeaseScope::Selectors(selectors)) => {
                if selectors.is_empty() {
                    errors.push(ValidationError::new(
                        field("scope"),
                        "selector list must not be empty; write \"whole\" to grant the whole domain instead",
                    ));
                    None
                } else {
                    Some(LeaseScope::Selectors(selectors))
                }
            }
        };

        if raw.ttl_seconds == Some(0) {
            errors.push(ValidationError::new(field("ttl_seconds"), "must be greater than 0"));
        }
        if raw.max_count == Some(0) {
            errors.push(ValidationError::new(field("max_count"), "must be greater than 0"));
        }

        let reason = match raw.reason.as_deref() {
            Some(r) if !r.trim().is_empty() => Some(r.to_string()),
            _ => {
                errors.push(ValidationError::new(
                    field("reason"),
                    "is required and must not be empty",
                ));
                None
            }
        };

        let (domain, scope, reason) = match (domain, scope, reason) {
            (Some(domain), Some(scope), Some(reason)) => (domain, scope, reason),
            _ => return None,
        };

        Some(LeaseGrant {
            domain,
            scope,
            max_count: raw.max_count.filter(|&n| n > 0),
            ttl_seconds: raw.ttl_seconds.filter(|&n| n > 0),
            delegable: raw.delegable.unwrap_or(false),
            issuer: raw.issuer,
            policy_rule: raw.policy_rule,
            approval_ref: raw.approval_ref,
            reason,
        })
    }

    /// Validate the `egress:` section into an [`EgressPosture`] (AAASM-6278).
    ///
    /// Returns [`EgressPosture::NotRequired`] when the section is absent —
    /// the same rc.7-compatible default
    /// `aa_isolation::egress::EgressContract::not_required()` carries.
    /// Unlike [`validate_authority`](Self::validate_authority), an `egress:`
    /// section that is *present* but omits `posture:` is a hard error rather
    /// than falling back to the same default: writing the section at all is
    /// a deliberate act, and a stated-but-empty section reading as "nothing
    /// changed" would be the AAASM-4330 fail-closed rule's own silent-widening
    /// hazard applied to a required-posture node.
    fn validate_egress(raw: Option<RawEgressPolicy>, errors: &mut Vec<ValidationError>) -> EgressPosture {
        let Some(raw) = raw else {
            return EgressPosture::NotRequired;
        };

        reject_unknown_keys("egress", &raw.unknown, errors);

        match raw.posture.as_deref() {
            None => {
                errors.push(ValidationError::new(
                    "egress.posture",
                    "is required when an `egress:` section is present; write \"not_required\" or \
                     \"broker_required\"",
                ));
                EgressPosture::NotRequired
            }
            Some(word) => match EgressPosture::parse(word) {
                Some(posture) => posture,
                None => {
                    errors.push(ValidationError::new(
                        "egress.posture",
                        format!(
                            "unrecognised egress posture '{word}'; valid postures are: not_required, \
                             broker_required"
                        ),
                    ));
                    EgressPosture::NotRequired
                }
            },
        }
    }

    /// Validate the `credentials:` section into a
    /// [`CredentialBrokeragePosture`] (AAASM-6347).
    ///
    /// Same shape as [`validate_egress`](Self::validate_egress): absent reads
    /// as `NotRequired`, while a present section must state `posture:` and
    /// may state nothing else. Stray keys (`raw_fallback`, ceilings, ...) are
    /// rejected so no authored key can silently soften the requirement.
    fn validate_credentials(
        raw: Option<RawCredentialsPolicy>,
        errors: &mut Vec<ValidationError>,
    ) -> CredentialBrokeragePosture {
        let Some(raw) = raw else {
            return CredentialBrokeragePosture::NotRequired;
        };

        reject_unknown_keys("credentials", &raw.unknown, errors);

        match raw.posture.as_deref() {
            None => {
                errors.push(ValidationError::new(
                    "credentials.posture",
                    "is required when a `credentials:` section is present; write \"not_required\" or \
                     \"broker_required\"",
                ));
                CredentialBrokeragePosture::NotRequired
            }
            Some(word) => match CredentialBrokeragePosture::parse(word) {
                Some(posture) => posture,
                None => {
                    errors.push(ValidationError::new(
                        "credentials.posture",
                        format!(
                            "unrecognised credentials posture '{word}'; valid postures are: not_required, \
                             broker_required"
                        ),
                    ));
                    CredentialBrokeragePosture::NotRequired
                }
            },
        }
    }

    /// Validate one `filesystem.<verb>` node into a canonical
    /// [`aa_security::policy::PathScope`].
    ///
    /// A malformed prefix is a hard error rather than a dropped entry: every
    /// rejection [`aa_security::policy::PathScopeError`] makes has a reading
    /// under which the authored prefix permits strictly more than it looks like
    /// it permits, so quietly discarding one would widen the scope the operator
    /// wrote. This is the AAASM-4330 fail-closed rule applied per entry.
    fn validate_path_scope(
        raw: Option<crate::raw::RawPathScope>,
        node: &str,
        errors: &mut Vec<ValidationError>,
    ) -> Option<aa_security::policy::PathScope> {
        let raw = raw?;

        reject_unknown_keys(node, &raw.unknown, errors);

        let entries = raw.allow.unwrap_or_default();
        let mut accepted: Vec<String> = Vec::with_capacity(entries.len());
        for (i, entry) in entries.iter().enumerate() {
            match aa_security::policy::PathScope::from_paths([entry]) {
                Ok(_) => accepted.push(entry.clone()),
                Err(reason) => errors.push(ValidationError::new(format!("{node}.allow[{i}]"), reason.to_string())),
            }
        }
        // Every accepted entry already validated individually above, so this
        // cannot fail. The fallback is the *empty* scope rather than a panic
        // or a permissive default: empty permits nothing, so a hypothetical
        // future divergence between the per-entry and whole-list checks can
        // only ever narrow this scope, never widen it.
        Some(aa_security::policy::PathScope::from_paths(&accepted).unwrap_or_default())
    }

    fn validate_tools(
        raw: Option<HashMap<String, crate::raw::RawToolPolicy>>,
        errors: &mut Vec<ValidationError>,
    ) -> HashMap<String, ToolPolicy> {
        let raw = match raw {
            Some(m) => m,
            None => return HashMap::new(),
        };

        let mut tools = HashMap::new();
        for (name, rt) in raw {
            reject_unknown_keys(&format!("tools.{}", name), &rt.unknown, errors);

            if let Some(expr) = &rt.requires_approval_if {
                if expr.trim().is_empty() {
                    errors.push(ValidationError::new(
                        format!("tools.{}.requires_approval_if", name),
                        "CEL expression must not be empty",
                    ));
                } else if let Err(msg) = super::expr::validate_governance_levels(expr) {
                    errors.push(ValidationError::new(
                        format!("tools.{}.requires_approval_if", name),
                        msg,
                    ));
                } else if let Err(e) = super::expr::validate_variables(expr) {
                    errors.push(ValidationError::new(
                        format!("tools.{}.requires_approval_if", name),
                        e.to_string(),
                    ));
                }
            }

            let capabilities = rt
                .capabilities
                .as_deref()
                .and_then(|words| Self::validate_tool_capabilities(&name, words, errors));

            tools.insert(
                name,
                ToolPolicy {
                    // AAASM-3134: a tool entry that omits `allow` defaults to
                    // DENY, not allow. A policy typo (e.g. `alow: true`) or a
                    // half-written rule previously failed permissive — the tool
                    // was allowed by default — which is the opposite of what a
                    // governance control should do. Fail closed: an explicit
                    // `allow: true` is required to permit a listed tool.
                    allow: rt.allow.unwrap_or(false),
                    limit_per_hour: rt.limit_per_hour,
                    requires_approval_if: rt.requires_approval_if,
                    capabilities,
                },
            );
        }
        tools
    }

    /// Validate one `tools.<name>.capabilities` declaration (AAASM-6259).
    ///
    /// Returns `None` both when the field is absent (the caller never gets
    /// here) and when any rule fails; a failing entry contributes nothing
    /// because the non-empty `errors` already fails the whole document.
    ///
    /// `process_creation` and `syscall` deliberately pass: they are real
    /// domains a tool may genuinely need, and it is the later governed-mode
    /// decision — not authoring — that refuses them. `resource` and
    /// `workspace_transaction` are launch-boundary authority, not something a
    /// single tool call exercises, so declaring them per tool is meaningless
    /// and is rejected rather than silently accepted as a no-op.
    fn validate_tool_capabilities(
        tool: &str,
        words: &[String],
        errors: &mut Vec<ValidationError>,
    ) -> Option<Vec<ToolCapability>> {
        let field = format!("tools.{tool}.capabilities");
        let before = errors.len();

        // Declarations are looked up by exact tool name only. A wildcard entry
        // carrying one would make every tool "declared" by the one line, which
        // defeats the point of an explicit per-tool declaration.
        if tool == "*" {
            errors.push(ValidationError::new(
                field.clone(),
                "capabilities cannot be declared under the \"*\" tool key; declarations are matched by exact \
                 tool name, and a wildcard would make every tool declared",
            ));
        }

        if words.is_empty() {
            errors.push(ValidationError::new(
                field.clone(),
                "must not be empty; list the capability words the tool needs, or [none] if it needs no lease",
            ));
            return None;
        }

        let mut parsed: Vec<ToolCapability> = Vec::with_capacity(words.len());
        for word in words {
            match ToolCapability::parse(word) {
                None => errors.push(ValidationError::new(
                    field.clone(),
                    format!(
                        "unrecognised capability '{word}'; valid words are: filesystem_read, filesystem_write, \
                         network_egress, name_resolution, syscall, process_creation, ipc, credential, none"
                    ),
                )),
                Some(ToolCapability::Domain(d @ (LeaseDomain::Resource | LeaseDomain::WorkspaceTransaction))) => {
                    errors.push(ValidationError::new(
                        field.clone(),
                        format!(
                            "'{}' is launch-boundary authority, not per-call authority, and cannot be declared \
                             on a tool",
                            d.as_str()
                        ),
                    ));
                }
                Some(cap) if parsed.contains(&cap) => errors.push(ValidationError::new(
                    field.clone(),
                    format!("duplicate capability '{word}'"),
                )),
                Some(cap) => parsed.push(cap),
            }
        }

        if parsed.contains(&ToolCapability::NoAuthority) && parsed.len() > 1 {
            errors.push(ValidationError::new(
                field,
                "'none' declares that the tool needs no lease and cannot be combined with other capabilities",
            ));
        }

        (errors.len() == before).then_some(parsed)
    }

    fn validate_approval_policy(
        raw: Option<crate::raw::RawApprovalPolicy>,
        errors: &mut Vec<ValidationError>,
    ) -> Option<ApprovalPolicy> {
        let raw = raw?;

        reject_unknown_keys("approval", &raw.unknown, errors);

        Some(ApprovalPolicy {
            timeout_seconds: raw.timeout_seconds,
            escalation_role: raw.escalation_role,
        })
    }
}

/// AAASM-4330: reject an unknown key inside an enforced policy section as a hard
/// validation error (fail-closed), mirroring the top-level AAASM-4191 rule.
///
/// Every raw section struct captures stray keys via `#[serde(flatten)] unknown`.
/// Previously these only produced a warning (and `budget`/`data` dropped them
/// with no diagnostic at all), so a nested typo — e.g. `dney` for `deny` under
/// `capabilities` — silently discarded the intended restriction while the policy
/// still loaded: a fail-OPEN. Promoting to an error means both the CLI `validate`
/// and the engine `load_from_file` refuse the document rather than enforce a
/// weaker policy than the author wrote. `section` is the dotted path prefix of
/// the enclosing section (e.g. `"capabilities"`, `"tools.bash"`).
fn reject_unknown_keys(section: &str, unknown: &HashMap<String, serde_yaml::Value>, errors: &mut Vec<ValidationError>) {
    for key in unknown.keys() {
        errors.push(ValidationError::new(
            format!("{section}.{key}"),
            format!(
                "unknown key '{key}' in the '{section}' policy section; a typo here would \
                 silently drop the intended restriction, so the document is rejected rather \
                 than loaded fail-open"
            ),
        ));
    }
}

/// Validate a daily/monthly budget limit pair: each must be positive when
/// present, and `monthly` must be >= `daily`. `daily_field` / `monthly_field`
/// are the dotted field paths used in [`ValidationError`] messages.
fn validate_budget_limit_pair(
    daily: Option<f64>,
    monthly: Option<f64>,
    daily_field: &'static str,
    monthly_field: &'static str,
    errors: &mut Vec<ValidationError>,
) {
    if let Some(limit) = daily {
        check_budget_limit(limit, daily_field, errors);
    }
    if let Some(limit) = monthly {
        check_budget_limit(limit, monthly_field, errors);
        if let Some(daily) = daily {
            if limit < daily {
                // Cross-message references the daily field by its leaf name.
                let daily_leaf = daily_field.rsplit('.').next().unwrap_or(daily_field);
                errors.push(ValidationError::new(monthly_field, format!("must be >= {daily_leaf}")));
            }
        }
    }
}

/// A budget cap must be a finite number greater than zero.
///
/// `limit <= 0.0` alone is not enough: YAML `.nan` / `.inf` deserialize into
/// `f64` fine, and every comparison against NaN is false, so a NaN cap would
/// pass that check and then never trip at enforcement time (AAASM-6336). An
/// infinite cap is equally "no cap" under a field that claims to be one.
fn check_budget_limit(limit: f64, field: &'static str, errors: &mut Vec<ValidationError>) {
    if !limit.is_finite() {
        errors.push(ValidationError::new(field, "must be a finite number"));
    } else if limit <= 0.0 {
        errors.push(ValidationError::new(field, "must be greater than 0"));
    }
}

/// Returns `true` if `s` matches `HH:MM` with valid 24-hour values.
fn is_hhmm(s: &str) -> bool {
    let parts: Vec<&str> = s.splitn(2, ':').collect();
    if parts.len() != 2 {
        return false;
    }
    match (parts[0].parse::<u8>(), parts[1].parse::<u8>()) {
        (Ok(h), Ok(m)) => h < 24 && m < 60 && parts[0].len() == 2 && parts[1].len() == 2,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Unknown key errors (AAASM-4191: fail-closed on unknown top-level keys) ─

    #[test]
    fn top_level_unknown_key_is_validation_error() {
        // AAASM-4191: unknown top-level keys must fail closed (error), not
        // silently vanish with a warning. A typo'd section (e.g. `capabilties`)
        // would otherwise drop the restriction entirely.
        let yaml = "risk_tier: high\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err(), "unknown top-level key must be rejected");
        let errs = result.unwrap_err();
        assert!(
            errs.iter().any(|e| e.field == "risk_tier"),
            "expected error on 'risk_tier' field, got: {:?}",
            errs,
        );
    }

    #[test]
    fn misspelled_capabilities_section_is_validation_error() {
        // AAASM-4191: a typo'd section key must not silently drop the restriction.
        let yaml = "capabilties:\n  deny:\n    - file_delete\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err(), "misspelled section key must be rejected");
        let errs = result.unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.field == "capabilties" && e.message.contains("unknown")),
            "expected error mentioning 'capabilties', got: {:?}",
            errs,
        );
    }

    #[test]
    fn rule_list_schema_is_a_validation_error_not_an_allow_all_warning() {
        // AAASM-3351: a rule-list / GovernancePolicy-style document (top-level
        // `rules:`) is not honored by the section-based engine. It must fail
        // closed with a hard validation error, NOT validate into an empty
        // allow-all policy with only a warning.
        let yaml = "rules:\n  - id: deny-all\n    action: deny\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err(), "rule-list schema must be rejected, not allow-all");
        let errs = result.unwrap_err();
        assert!(
            errs.iter().any(|e| e.field == "rules"),
            "expected a hard error on the 'rules' field, got: {:?}",
            errs,
        );
    }

    #[test]
    fn network_unknown_key_is_validation_error() {
        // AAASM-4330: an unknown key inside `network` must fail closed (error),
        // not warn — a typo like `blocklist` would otherwise silently drop the
        // author's intent while the policy still loads.
        let yaml = "network:\n  allowlist:\n    - api.openai.com\n  blocklist:\n    - \"*\"\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(errs.iter().any(|e| e.field == "network.blocklist"));
    }

    #[test]
    fn tool_unknown_key_is_validation_error() {
        // AAASM-4330: an unknown key inside a tool entry must fail closed.
        let yaml = "tools:\n  bash:\n    allow: true\n    constraint: read-only\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(errs.iter().any(|e| e.field == "tools.bash.constraint"));
    }

    // ── Network allowlist validation ────────────────────────────────────────

    #[test]
    fn network_empty_allowlist_entry_is_an_error() {
        let yaml = "network:\n  allowlist:\n    - \"\"\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err());
        let errs = result.unwrap_err();
        assert!(errs.iter().any(|e| e.field == "network.allowlist[0]"));
    }

    #[test]
    fn network_valid_allowlist_round_trips() {
        let yaml = "network:\n  allowlist:\n    - api.openai.com\n    - slack.com\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        let np = out.document.network.unwrap();
        assert_eq!(np.allowlist, vec!["api.openai.com", "slack.com"]);
    }

    // ── Tool validation ─────────────────────────────────────────────────────

    #[test]
    fn tool_empty_requires_approval_if_is_an_error() {
        let yaml = "tools:\n  bash:\n    allow: true\n    requires_approval_if: \"   \"\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err());
        let errs = result.unwrap_err();
        assert!(errs.iter().any(|e| e.field == "tools.bash.requires_approval_if"));
    }

    #[test]
    fn parser_rejects_unknown_governance_level() {
        // A condition referencing `L4` (or any non-L0..L3 level) must be
        // rejected at validation time with the spec-mandated message.
        let yaml = "tools:\n  bash:\n    allow: true\n    requires_approval_if: \"governance_level >= L4\"\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        let err = errs
            .iter()
            .find(|e| e.field == "tools.bash.requires_approval_if")
            .expect("validator should flag the unknown level on the requires_approval_if field");
        assert_eq!(
            err.message,
            "unknown governance level: L4; valid values: L0, L1, L2, L3"
        );
    }

    #[test]
    fn validator_accepts_all_known_governance_levels() {
        // Backward-compat sanity: valid L0..L3 conditions pass validation.
        for lvl in ["L0", "L1", "L2", "L3"] {
            let yaml =
                format!("tools:\n  bash:\n    allow: true\n    requires_approval_if: \"governance_level == {lvl}\"\n",);
            assert!(
                PolicyValidator::from_yaml(&yaml).is_ok(),
                "validator unexpectedly rejected condition with {lvl}",
            );
        }
    }

    #[test]
    fn tool_allow_defaults_to_false_when_absent() {
        // AAASM-3134: a tool entry without an explicit `allow` must fail closed
        // (deny), so a policy typo cannot silently permit a tool.
        let yaml = "tools:\n  bash:\n    limit_per_hour: 5\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        assert!(!out.document.tools["bash"].allow);
    }

    #[test]
    fn tool_allow_true_is_honoured_when_explicit() {
        let yaml = "tools:\n  bash:\n    allow: true\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        assert!(out.document.tools["bash"].allow);
    }

    #[test]
    fn tool_limit_per_hour_round_trips() {
        let yaml = "tools:\n  bash:\n    allow: true\n    limit_per_hour: 10\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        assert_eq!(out.document.tools["bash"].limit_per_hour, Some(10));
    }

    // ── Data sensitive_patterns validation ─────────────────────────────────

    #[test]
    fn data_invalid_regex_pattern_is_an_error() {
        let yaml = "data:\n  sensitive_patterns:\n    - \"[unclosed\"\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err());
        let errs = result.unwrap_err();
        assert!(errs.iter().any(|e| e.field == "data.sensitive_patterns[0]"));
    }

    #[test]
    fn data_valid_regex_patterns_round_trip() {
        let yaml = "data:\n  sensitive_patterns:\n    - \"sk-[a-zA-Z0-9]{48}\"\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        let dp = out.document.data.unwrap();
        assert_eq!(dp.sensitive_patterns.len(), 1);
    }

    // ── Data locale_packs validation (AAASM-5354) ──────────────────────────

    /// The default a policy that says nothing gets. Asserted explicitly because
    /// it is a security default, not an implementation detail: an empty list is
    /// what keeps the 22%-residual 統一編號 recognizer off the pre-action block
    /// path unless an operator asks for it.
    #[test]
    fn data_locale_packs_defaults_to_empty() {
        let yaml = "data:\n  sensitive_patterns:\n    - \"sk-[a-zA-Z0-9]{48}\"\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        assert!(out.document.data.unwrap().locale_packs.is_empty());
    }

    #[test]
    fn data_locale_packs_round_trip() {
        let yaml = "data:\n  locale_packs:\n    - \"zh-TW\"\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        assert_eq!(out.document.data.unwrap().locale_packs, vec!["zh-TW".to_string()]);
    }

    /// A tag this build has no pack for still *parses*. This crate carries the
    /// operator's request verbatim; it does not know the catalogue, so it must
    /// not decide the tag is wrong.
    ///
    /// Rejecting it is the detection layer's job, and it does — see
    /// `aa_gateway::engine::tests::an_unknown_locale_pack_denies_rather_than_scanning_without_it`,
    /// which asserts the action is denied rather than scanned without the pack.
    /// This test exists so that pairing is visible from here; without it, a
    /// reader of this file would reasonably conclude nothing checks the tag.
    #[test]
    fn an_unrecognised_locale_pack_tag_is_carried_through_not_rejected_here() {
        let yaml = "data:\n  locale_packs:\n    - \"ja-JP\"\n";
        let out = PolicyValidator::from_yaml(yaml).expect("the policy grammar is satisfied");
        assert_eq!(out.document.data.unwrap().locale_packs, vec!["ja-JP".to_string()]);
    }

    /// The `locale_packs` example in `docs/src/policy-reference.md` is pinned
    /// here rather than merely proofread: this test extracts the fenced YAML
    /// block from the doc's own source text and parses it through the real
    /// validator, so an editor who "fixes" the example into something that no
    /// longer round-trips to `["zh-TW"]` — a typo'd key, a broken indent, a
    /// stale tag — fails CI instead of shipping a doc an operator cannot copy.
    #[test]
    fn the_locale_packs_doc_example_round_trips_through_the_real_validator() {
        const DOC: &str = include_str!("../../docs/src/policy-reference.md");
        let anchor = "### `locale_packs` — locale-specific deterministic recognizers";
        let after_anchor = DOC
            .split_once(anchor)
            .expect("policy-reference.md must still carry the locale_packs section this test pins")
            .1;
        let fence_open = "```yaml\n";
        let after_open = after_anchor
            .split_once(fence_open)
            .expect("the locale_packs section must open a ```yaml fenced example")
            .1;
        let snippet = after_open
            .split_once("```")
            .expect("the locale_packs example's fence must close")
            .0;

        let out = PolicyValidator::from_yaml(snippet)
            .expect("the documented locale_packs example must parse as a valid policy");
        assert_eq!(
            out.document.data.unwrap().locale_packs,
            vec!["zh-TW".to_string()],
            "docs/src/policy-reference.md's locale_packs example no longer parses to [\"zh-TW\"]"
        );
    }

    #[test]
    fn data_credential_action_block_parses() {
        let yaml = "data:\n  credential_action: block\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        let dp = out.document.data.unwrap();
        assert_eq!(dp.credential_action, CredentialAction::Block);
    }

    #[test]
    fn data_credential_action_alert_only_parses() {
        let yaml = "data:\n  credential_action: alert_only\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        let dp = out.document.data.unwrap();
        assert_eq!(dp.credential_action, CredentialAction::AlertOnly);
    }

    #[test]
    fn data_credential_action_alert_and_redact_parses() {
        let yaml = "data:\n  credential_action: alert_and_redact\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        let dp = out.document.data.unwrap();
        assert_eq!(dp.credential_action, CredentialAction::AlertAndRedact);
    }

    #[test]
    fn data_credential_action_invalid_value_is_an_error() {
        let yaml = "data:\n  credential_action: not_a_real_mode\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err());
        let errs = result.unwrap_err();
        assert!(errs.iter().any(|e| e.field == "data.credential_action"));
    }

    // ── Budget validation ───────────────────────────────────────────────────

    #[test]
    fn budget_zero_daily_limit_is_an_error() {
        let yaml = "budget:\n  daily_limit_usd: 0.0\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err());
        let errs = result.unwrap_err();
        assert!(errs.iter().any(|e| e.field == "budget.daily_limit_usd"));
    }

    #[test]
    fn budget_negative_daily_limit_is_an_error() {
        let yaml = "budget:\n  daily_limit_usd: -1.0\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err());
        let errs = result.unwrap_err();
        assert!(errs.iter().any(|e| e.field == "budget.daily_limit_usd"));
    }

    #[test]
    fn budget_valid_daily_limit_round_trips() {
        let yaml = "budget:\n  daily_limit_usd: 50.0\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        let bp = out.document.budget.unwrap();
        assert_eq!(bp.daily_limit_usd, Some(50.0));
    }

    #[test]
    fn budget_timezone_valid_string_round_trips() {
        let yaml = "budget:\n  daily_limit_usd: 10.0\n  timezone: \"Asia/Tokyo\"\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        let bp = out.document.budget.unwrap();
        assert_eq!(bp.timezone, Some("Asia/Tokyo".to_string()));
    }

    #[test]
    fn budget_timezone_invalid_string_is_an_error() {
        let yaml = "budget:\n  daily_limit_usd: 10.0\n  timezone: \"Not/AValidZone\"\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err(), "expected validation error for invalid timezone");
        let errors = result.unwrap_err();
        assert!(
            errors.iter().any(|e| e.field == "budget.timezone"),
            "expected error mentioning budget.timezone, got: {:?}",
            errors
        );
    }

    // ── Monthly budget validation ─────────────────────────────────────────

    #[test]
    fn budget_valid_monthly_limit_round_trips() {
        let yaml = "budget:\n  monthly_limit_usd: 500.0\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        let bp = out.document.budget.unwrap();
        assert_eq!(bp.monthly_limit_usd, Some(500.0));
    }

    #[test]
    fn budget_negative_monthly_limit_is_an_error() {
        let yaml = "budget:\n  monthly_limit_usd: -10.0\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err());
        let errs = result.unwrap_err();
        assert!(errs.iter().any(|e| e.field == "budget.monthly_limit_usd"));
    }

    #[test]
    fn budget_zero_monthly_limit_is_an_error() {
        let yaml = "budget:\n  monthly_limit_usd: 0.0\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err());
        let errs = result.unwrap_err();
        assert!(errs.iter().any(|e| e.field == "budget.monthly_limit_usd"));
    }

    #[test]
    fn budget_monthly_less_than_daily_is_an_error() {
        let yaml = "budget:\n  daily_limit_usd: 100.0\n  monthly_limit_usd: 50.0\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err());
        let errs = result.unwrap_err();
        assert!(errs
            .iter()
            .any(|e| e.field == "budget.monthly_limit_usd" && e.message.contains(">= daily_limit_usd")));
    }

    #[test]
    fn budget_monthly_equal_to_daily_is_valid() {
        let yaml = "budget:\n  daily_limit_usd: 100.0\n  monthly_limit_usd: 100.0\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        let bp = out.document.budget.unwrap();
        assert_eq!(bp.monthly_limit_usd, Some(100.0));
        assert_eq!(bp.daily_limit_usd, Some(100.0));
    }

    #[test]
    fn budget_monthly_without_daily_is_valid() {
        let yaml = "budget:\n  monthly_limit_usd: 1000.0\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        let bp = out.document.budget.unwrap();
        assert_eq!(bp.monthly_limit_usd, Some(1000.0));
        assert!(bp.daily_limit_usd.is_none());
    }

    // ── action_on_exceed validation ────────────────────────────────────────

    #[test]
    fn budget_action_on_exceed_deny_round_trips() {
        let yaml = "budget:\n  daily_limit_usd: 50.0\n  action_on_exceed: deny\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        let bp = out.document.budget.unwrap();
        assert_eq!(bp.action_on_exceed, ActionOnExceed::Deny);
    }

    #[test]
    fn budget_action_on_exceed_suspend_round_trips() {
        let yaml = "budget:\n  daily_limit_usd: 50.0\n  action_on_exceed: suspend\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        let bp = out.document.budget.unwrap();
        assert_eq!(bp.action_on_exceed, ActionOnExceed::Suspend);
    }

    #[test]
    fn budget_action_on_exceed_invalid_value_is_an_error() {
        let yaml = "budget:\n  daily_limit_usd: 50.0\n  action_on_exceed: quarantine\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err());
        let errs = result.unwrap_err();
        assert!(errs.iter().any(|e| e.field == "budget.action_on_exceed"));
    }

    #[test]
    fn budget_action_on_exceed_absent_defaults_to_deny() {
        let yaml = "budget:\n  daily_limit_usd: 50.0\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        let bp = out.document.budget.unwrap();
        assert_eq!(bp.action_on_exceed, ActionOnExceed::Deny);
    }

    // ── Schedule active_hours validation ───────────────────────────────────

    #[test]
    fn schedule_invalid_start_format_is_an_error() {
        let yaml = "schedule:\n  active_hours:\n    start: \"9:00\"\n    end: \"18:00\"\n    timezone: \"UTC\"\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err());
        let errs = result.unwrap_err();
        assert!(errs.iter().any(|e| e.field == "schedule.active_hours.start"));
    }

    #[test]
    fn schedule_end_not_after_start_is_an_error() {
        let yaml = "schedule:\n  active_hours:\n    start: \"18:00\"\n    end: \"09:00\"\n    timezone: \"UTC\"\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err());
        let errs = result.unwrap_err();
        assert!(errs.iter().any(|e| e.field == "schedule.active_hours"));
    }

    #[test]
    fn schedule_valid_active_hours_round_trips() {
        let yaml =
            "schedule:\n  active_hours:\n    start: \"09:00\"\n    end: \"18:00\"\n    timezone: \"Asia/Taipei\"\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        let sp = out.document.schedule.unwrap();
        let ah = sp.active_hours.unwrap();
        assert_eq!(ah.start, "09:00");
        assert_eq!(ah.end, "18:00");
        assert_eq!(ah.timezone, "Asia/Taipei");
    }

    #[test]
    fn schedule_invalid_timezone_is_an_error() {
        // AAASM-3133: a bogus IANA timezone must be rejected at load time, not
        // silently accepted (and later fall back to UTC at evaluation).
        let yaml =
            "schedule:\n  active_hours:\n    start: \"09:00\"\n    end: \"18:00\"\n    timezone: \"Mars/Phobos\"\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err(), "invalid timezone must be a validation error");
    }

    // ── Capabilities validation ─────────────────────────────────────────────

    #[test]
    fn capabilities_valid_round_trips() {
        let yaml = "capabilities:\n  allow:\n    - file_read\n    - mcp_tool:bash\n  deny:\n    - terminal_exec\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        let caps = out.document.capabilities.as_ref().unwrap();
        assert!(caps.allow.contains(&aa_core::Capability::FileRead));
        assert!(caps.allow.contains(&aa_core::Capability::McpTool("bash".to_string())));
        assert!(caps.deny.contains(&aa_core::Capability::TerminalExec));
    }

    #[test]
    fn capabilities_absent_is_none() {
        // AAASM-6337: a blank document is rejected, so defaults are observed on
        // a document that declares one unrelated section.
        let yaml = "network:\n  allowlist: []\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        assert!(out.document.capabilities.is_none());
    }

    #[test]
    fn capabilities_unknown_string_is_validation_error() {
        let yaml = "capabilities:\n  allow:\n    - unknown_thing\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err());
        let errs = result.unwrap_err();
        assert!(errs.iter().any(|e| e.field == "capabilities.allow[0]"));
    }

    #[test]
    fn capabilities_mcp_tool_no_name_is_error() {
        let yaml = "capabilities:\n  allow:\n    - \"mcp_tool:\"\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err());
        let errs = result.unwrap_err();
        assert!(errs.iter().any(|e| e.field == "capabilities.allow[0]"));
    }

    #[test]
    fn capabilities_unknown_key_is_validation_error() {
        // AAASM-4330: an unknown key inside `capabilities` must fail closed.
        let yaml = "capabilities:\n  allow: []\n  extra_key: true\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(errs.iter().any(|e| e.field == "capabilities.extra_key"));
    }

    #[test]
    fn capabilities_inert_deny_parses_but_warns_loudly() {
        // AAASM-4099: network_inbound / agent_spawn / model:* have no governance
        // action, so a declared deny is silently inert. Loading must still
        // succeed (shipped strict.yaml relies on it) but MUST warn loudly.
        for cap in ["network_inbound", "agent_spawn", "model:gpt-4o"] {
            let yaml = format!("capabilities:\n  deny:\n    - {cap}\n");
            let out = PolicyValidator::from_yaml(&yaml)
                .unwrap_or_else(|e| panic!("inert cap {cap} must not be a hard error: {e:?}"));
            let warning = out
                .warnings
                .iter()
                .find(|w| w.field == "capabilities.deny[0]")
                .unwrap_or_else(|| panic!("expected inert-capability warning for {cap}"));
            assert!(
                warning.message.contains("NOT enforced") && warning.message.contains("inert"),
                "warning for {cap} must be loud about non-enforcement: {}",
                warning.message
            );
        }
    }

    #[test]
    fn capabilities_inert_allow_warns_loudly() {
        let yaml = "capabilities:\n  allow:\n    - agent_spawn\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        assert!(out
            .warnings
            .iter()
            .any(|w| w.field == "capabilities.allow[0]" && w.message.contains("NOT enforced")));
    }

    #[test]
    fn capabilities_enforceable_caps_produce_no_inert_warning() {
        let yaml = "capabilities:\n  deny:\n    - terminal_exec\n    - file_write\n    - network_outbound\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        assert!(
            !out.warnings.iter().any(|w| w.message.contains("NOT enforced")),
            "action-backed capabilities must not emit an inert warning"
        );
    }

    // ── Full-policy integration ─────────────────────────────────────────────

    #[test]
    fn full_policy_document_validates_successfully() {
        let yaml = r#"
version: "1.0"
network:
  allowlist:
    - api.openai.com
    - slack.com
schedule:
  active_hours:
    start: "09:00"
    end: "18:00"
    timezone: "Asia/Taipei"
budget:
  daily_limit_usd: 25.0
data:
  sensitive_patterns:
    - "sk-[a-zA-Z0-9]{48}"
tools:
  bash:
    allow: true
    limit_per_hour: 10
    requires_approval_if: "agent.depth > 1"
  file_write:
    allow: false
"#;
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        let doc = &out.document;

        assert_eq!(doc.version, Some("1.0".to_string()));

        let np = doc.network.as_ref().unwrap();
        assert_eq!(np.allowlist.len(), 2);

        let sp = doc.schedule.as_ref().unwrap();
        let ah = sp.active_hours.as_ref().unwrap();
        assert_eq!(ah.timezone, "Asia/Taipei");

        let bp = doc.budget.as_ref().unwrap();
        assert_eq!(bp.daily_limit_usd, Some(25.0));

        let dp = doc.data.as_ref().unwrap();
        assert_eq!(dp.sensitive_patterns.len(), 1);

        assert!(doc.tools["bash"].allow);
        assert_eq!(doc.tools["bash"].limit_per_hour, Some(10));
        assert!(!doc.tools["file_write"].allow);

        assert!(out.warnings.is_empty());
    }

    #[test]
    fn full_policy_with_multiple_errors_collects_all() {
        let yaml = r#"
network:
  allowlist:
    - ""
budget:
  daily_limit_usd: 0.0
data:
  sensitive_patterns:
    - "[bad"
"#;
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err());
        let errs = result.unwrap_err();
        assert!(errs.iter().any(|e| e.field == "network.allowlist[0]"));
        assert!(errs.iter().any(|e| e.field == "budget.daily_limit_usd"));
        assert!(errs.iter().any(|e| e.field == "data.sensitive_patterns[0]"));
    }

    // ── Malformed YAML ──────────────────────────────────────────────────────

    #[test]
    fn malformed_yaml_returns_parse_error() {
        let yaml = ":\n  bad: [unclosed\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err());
        let errs = result.unwrap_err();
        assert_eq!(errs[0].field, "(document)");
        assert!(errs[0].message.contains("YAML parse error"));
    }

    #[test]
    fn malformed_yaml_error_includes_line_number() {
        // serde_yaml reports location for parse errors when available.
        let yaml = "network:\n  allowlist:\n    - [unclosed\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err());
        let errs = result.unwrap_err();
        assert!(errs[0].line.is_some(), "expected line number in parse error");
    }

    #[test]
    fn minimal_declared_document_is_valid_with_no_errors() {
        // AAASM-6337: formerly `empty_document_is_valid_with_no_errors`. A blank
        // document is now rejected (see `blank_policy_documents_are_rejected_*`);
        // the smallest accepted document declares one section.
        let yaml = "network:\n  allowlist: []\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_ok());
        let out = result.unwrap();
        assert!(out.warnings.is_empty());
        assert!(out.document.schedule.is_none());
    }

    // ── Scope field (F92) ───────────────────────────────────────────────────

    #[test]
    fn scope_absent_defaults_to_global_for_backward_compatibility() {
        // AAASM-6337: a blank document is rejected, so defaults are observed on
        // a document that declares one unrelated section.
        let yaml = "network:\n  allowlist: []\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        assert_eq!(out.document.scope, PolicyScope::Global);
    }

    #[test]
    fn scope_team_field_round_trips_through_validator() {
        let yaml = "scope: team:platform\nnetwork:\n  allowlist: []\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        assert_eq!(out.document.scope, PolicyScope::Team("platform".to_owned()));
    }

    #[test]
    fn scope_org_field_round_trips_through_validator() {
        let yaml = "scope: org:acme\nnetwork:\n  allowlist: []\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        assert_eq!(out.document.scope, PolicyScope::Org("acme".to_owned()));
    }

    #[test]
    fn scope_global_field_is_accepted() {
        let yaml = "scope: global\nnetwork:\n  allowlist: []\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        assert_eq!(out.document.scope, PolicyScope::Global);
    }

    #[test]
    fn malformed_scope_field_is_rejected_at_parse_time() {
        let yaml = "scope: project:foo\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err(), "expected validation error for unknown scope kind");
        let errs = result.unwrap_err();
        assert!(
            errs.iter().any(|e| e.message.contains("invalid policy scope")),
            "expected error message mentioning invalid scope, got {:?}",
            errs,
        );
    }

    /// Parameterised coverage for every malformed-scope shape the validator
    /// must reject. Each row is `(quoted YAML scalar, substring expected in
    /// the diagnostic)`. The substring lets the test stay robust against
    /// minor wording changes in `PolicyParseError::Display`.
    #[test]
    fn every_malformed_scope_form_is_rejected_with_useful_diagnostic() {
        let cases: &[(&str, &str)] = &[
            // Empty quoted string — neither `global` nor `<kind>:<id>`.
            ("\"\"", "expected `global`"),
            // No colon and not `global`.
            ("acme", "expected `global`"),
            // Empty identifier after the colon.
            ("\"team:\"", "must not be empty"),
            // Empty identifier on the Tool variant (AAASM-1008 AC).
            ("\"tool:\"", "must not be empty"),
            // Unknown scope kind.
            ("project:foo", "unknown scope kind"),
            // Agent variant with a non-UUID identifier.
            ("agent:not-a-uuid", "valid UUID"),
        ];

        for (yaml_scalar, expected_substring) in cases {
            let yaml = format!("scope: {}\n", yaml_scalar);
            let result = PolicyValidator::from_yaml(&yaml);
            assert!(result.is_err(), "expected error for malformed scope {:?}", yaml_scalar,);
            let errs = result.unwrap_err();
            assert!(
                errs.iter().any(|e| e.message.contains(expected_substring)),
                "for scope {:?} expected diagnostic containing {:?}, got {:?}",
                yaml_scalar,
                expected_substring,
                errs,
            );
        }
    }

    // ── Approval timeout validation ──────────────────────────────────────────

    #[test]
    fn approval_timeout_valid_value_round_trips() {
        let yaml = "approval_timeout_secs: 600\nnetwork:\n  allowlist: []\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        assert_eq!(out.document.approval_timeout_secs, 600);
    }

    #[test]
    fn approval_timeout_absent_defaults_to_300() {
        // AAASM-6337: a blank document is rejected, so defaults are observed on
        // a document that declares one unrelated section.
        let yaml = "network:\n  allowlist: []\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        assert_eq!(out.document.approval_timeout_secs, 300);
    }

    #[test]
    fn approval_timeout_zero_is_an_error() {
        let yaml = "approval_timeout_secs: 0\n";
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err());
        let errs = result.unwrap_err();
        assert!(errs.iter().any(|e| e.field == "approval_timeout_secs"));
    }

    // ── Envelope vs flat format ────────────────────────────────────────────

    #[test]
    fn envelope_format_extracts_metadata_name_and_version() {
        let yaml = r#"
apiVersion: agent-assembly/v1
kind: Policy
metadata:
  name: my-policy
  version: "2.0.0"
spec:
  budget:
    daily_limit_usd: 10.0
"#;
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        assert_eq!(out.document.name, Some("my-policy".to_string()));
        assert_eq!(out.document.policy_version, Some("2.0.0".to_string()));
        assert_eq!(out.document.budget.unwrap().daily_limit_usd, Some(10.0));
    }

    // ── AAASM-6343: empty sections are not enforcement ──────────────────────

    #[test]
    fn a_document_of_only_empty_sections_is_refused() {
        for body in [
            "budget: {}\n",
            "schedule: {}\n",
            "data: {}\n",
            "authority: {}\n",
            "budget:\n  timezone: UTC\n  action_on_exceed: deny\n",
            "data:\n  sensitive_patterns: []\n  locale_packs: []\n",
            "budget: {}\nschedule: {}\ndata: {}\nauthority: {}\n",
            "authority:\n  leases: []\n",
            "egress:\n  posture: not_required\n",
        ] {
            let errs = PolicyValidator::from_yaml(body).expect_err(body);
            assert!(
                errs.iter().any(|e| e.message.contains("no enforcement section")),
                "{body:?} must be refused as declaring nothing, got {errs:?}"
            );
        }
    }

    #[test]
    fn a_section_that_states_something_still_counts() {
        // Positive control: each of these says something, so each loads.
        for body in [
            "budget:\n  daily_limit_usd: 1.0\n",
            "schedule:\n  active_hours:\n    start: \"09:00\"\n    end: \"17:00\"\n    timezone: UTC\n",
            "data:\n  credential_action: block\n",
            "data:\n  sensitive_patterns: [\"x\"]\n",
            "egress:\n  posture: broker_required\n",
            "credentials:\n  posture: broker_required\n",
        ] {
            PolicyValidator::from_yaml(body).unwrap_or_else(|e| panic!("{body:?} should load: {e:?}"));
        }
    }

    // ── AAASM-6344: sections beside `spec:` are not silently dropped ───────

    #[test]
    fn a_section_written_beside_spec_is_refused_not_dropped() {
        let yaml = r#"
apiVersion: agent-assembly/v1
kind: Policy
metadata:
  name: misindented
spec:
  tools:
    "*":
      allow: true
network:
  allowlist: []
capabilities:
  deny: [file_write]
"#;
        let errs = PolicyValidator::from_yaml(yaml).expect_err("siblings of spec must not be dropped");
        let fields: Vec<&str> = errs.iter().map(|e| e.field.as_str()).collect();
        assert_eq!(fields, ["capabilities", "network"], "{errs:?}");
        assert!(errs[0].message.contains("beside `spec:`"));
    }

    #[test]
    fn a_well_formed_envelope_still_loads() {
        // Negative control for the sibling check: apiVersion/kind/metadata/spec only.
        let yaml = "apiVersion: agent-assembly/v1\nkind: Policy\nmetadata:\n  name: ok\nspec:\n  tools:\n    \"*\":\n      allow: true\n";
        PolicyValidator::from_yaml(yaml).expect("well-formed envelope loads");
    }

    #[test]
    fn envelope_format_with_tools_parses_spec_correctly() {
        let yaml = r#"
apiVersion: agent-assembly/v1
kind: Policy
metadata:
  name: test-policy
  version: "1.0.0"
spec:
  tools:
    bash:
      allow: true
      limit_per_hour: 5
    file_write:
      allow: false
"#;
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        assert_eq!(out.document.name, Some("test-policy".to_string()));
        assert_eq!(out.document.tools.len(), 2);
        assert!(out.document.tools["bash"].allow);
        assert!(!out.document.tools["file_write"].allow);
    }

    #[test]
    fn flat_format_has_no_metadata() {
        let yaml = "budget:\n  daily_limit_usd: 25.0\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        assert!(out.document.name.is_none());
        assert!(out.document.policy_version.is_none());
        assert_eq!(out.document.budget.unwrap().daily_limit_usd, Some(25.0));
    }

    #[test]
    fn envelope_format_without_metadata_section() {
        let yaml = r#"
apiVersion: agent-assembly/v1
kind: Policy
spec:
  budget:
    daily_limit_usd: 5.0
"#;
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        assert!(out.document.name.is_none());
        assert!(out.document.policy_version.is_none());
        assert_eq!(out.document.budget.unwrap().daily_limit_usd, Some(5.0));
    }

    #[test]
    fn envelope_format_validation_errors_propagate() {
        let yaml = r#"
apiVersion: agent-assembly/v1
kind: Policy
metadata:
  name: bad-policy
spec:
  budget:
    daily_limit_usd: -1.0
"#;
        let result = PolicyValidator::from_yaml(yaml);
        assert!(result.is_err());
        let errs = result.unwrap_err();
        assert!(errs.iter().any(|e| e.field == "budget.daily_limit_usd"));
    }

    // ── approval policy validation ─────────────────────────────────────────────

    #[test]
    fn approval_policy_parses_timeout_and_role() {
        let yaml = r#"
apiVersion: agent-assembly/v1
kind: Policy
metadata:
  name: escalation-test
spec:
  scope: global
  network:
    allowlist: []
  approval:
    timeout_seconds: 600
    escalation_role: org-admin
"#;
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        let ap = out.document.approval_policy.expect("approval_policy must be Some");
        assert_eq!(ap.timeout_seconds, Some(600));
        assert_eq!(ap.escalation_role, Some("org-admin".to_string()));
    }

    #[test]
    fn approval_policy_absent_yields_none() {
        let out = PolicyValidator::from_yaml("version: \"1\"\nnetwork:\n  allowlist: []\n").unwrap();
        assert!(out.document.approval_policy.is_none());
    }

    #[test]
    fn approval_policy_unknown_key_is_validation_error() {
        let yaml = r#"
apiVersion: agent-assembly/v1
kind: Policy
metadata:
  name: warn-test
spec:
  scope: global
  approval:
    timeout_seconds: 300
    unknown_field: surprise
"#;
        // AAASM-4330: an unknown key inside `approval` must fail closed.
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(
            errs.iter().any(|e| e.field.contains("unknown_field")),
            "expected error for unknown approval field, got: {:?}",
            errs,
        );
    }

    // ── Schedule active_hours missing/unknown fields ────────────────────────

    #[test]
    fn schedule_unknown_key_is_validation_error() {
        // AAASM-4330: an unknown key inside `schedule` must fail closed.
        let yaml = "schedule:\n  surprise: 1\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(
            errs.iter().any(|e| e.field == "schedule.surprise"),
            "expected error for unknown schedule key, got: {:?}",
            errs,
        );
    }

    #[test]
    fn schedule_active_hours_unknown_key_is_validation_error() {
        // AAASM-4330: an unknown key inside `schedule.active_hours` must fail closed.
        let yaml = "schedule:\n  active_hours:\n    start: \"09:00\"\n    end: \"18:00\"\n    timezone: \"UTC\"\n    surprise: 1\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(
            errs.iter().any(|e| e.field == "schedule.active_hours.surprise"),
            "expected error for unknown active_hours key, got: {:?}",
            errs,
        );
    }

    #[test]
    fn schedule_missing_start_is_an_error() {
        let yaml = "schedule:\n  active_hours:\n    end: \"18:00\"\n    timezone: \"UTC\"\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(errs.iter().any(|e| e.field == "schedule.active_hours.start"));
    }

    #[test]
    fn schedule_invalid_end_format_is_an_error() {
        let yaml = "schedule:\n  active_hours:\n    start: \"09:00\"\n    end: \"6pm\"\n    timezone: \"UTC\"\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(errs.iter().any(|e| e.field == "schedule.active_hours.end"));
    }

    #[test]
    fn schedule_missing_end_is_an_error() {
        let yaml = "schedule:\n  active_hours:\n    start: \"09:00\"\n    timezone: \"UTC\"\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(errs.iter().any(|e| e.field == "schedule.active_hours.end"));
    }

    #[test]
    fn schedule_missing_timezone_is_an_error() {
        let yaml = "schedule:\n  active_hours:\n    start: \"09:00\"\n    end: \"18:00\"\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(errs.iter().any(|e| e.field == "schedule.active_hours.timezone"));
    }

    #[test]
    fn schedule_start_without_colon_is_rejected() {
        // is_hhmm must reject a value with no ':' separator (e.g. "0900").
        let yaml = "schedule:\n  active_hours:\n    start: \"0900\"\n    end: \"18:00\"\n    timezone: \"UTC\"\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(errs.iter().any(|e| e.field == "schedule.active_hours.start"));
    }

    #[test]
    fn schedule_start_with_non_numeric_components_is_rejected() {
        // is_hhmm must reject non-numeric HH/MM components (e.g. "ab:cd").
        let yaml = "schedule:\n  active_hours:\n    start: \"ab:cd\"\n    end: \"18:00\"\n    timezone: \"UTC\"\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(errs.iter().any(|e| e.field == "schedule.active_hours.start"));
    }

    // ── Budget sub-day window (AAASM-1600) ──────────────────────────────────

    #[test]
    fn budget_window_valid_humantime_round_trips() {
        let yaml = "budget:\n  daily_limit_usd: 10.0\n  window: \"30m\"\n";
        let out = PolicyValidator::from_yaml(yaml).unwrap();
        let bp = out.document.budget.unwrap();
        assert_eq!(bp.window, Some(std::time::Duration::from_secs(30 * 60)));
    }

    #[test]
    fn budget_window_zero_duration_is_an_error() {
        let yaml = "budget:\n  daily_limit_usd: 10.0\n  window: \"0s\"\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(
            errs.iter().any(|e| e.field == "budget.window"),
            "zero window must be rejected, got: {errs:?}"
        );
    }

    #[test]
    fn budget_window_unparseable_is_an_error() {
        let yaml = "budget:\n  daily_limit_usd: 10.0\n  window: \"not-a-duration\"\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(
            errs.iter().any(|e| e.field == "budget.window"),
            "unparseable window must be rejected, got: {errs:?}"
        );
    }

    // ── Capabilities deny-list validation ───────────────────────────────────

    #[test]
    fn capabilities_invalid_deny_entry_is_an_error() {
        let yaml = "capabilities:\n  deny:\n    - \"not::a::capability\"\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(
            errs.iter().any(|e| e.field == "capabilities.deny[0]"),
            "invalid deny capability must be rejected, got: {errs:?}"
        );
    }

    // ── Nested unknown-key fail-closed (AAASM-4330) ─────────────────────────
    //
    // Each case is a realistic single-letter typo of a real nested key. The
    // typo lands in `#[serde(flatten)] unknown`, so the intended restriction is
    // dropped. The validator must reject the document (fail-closed) rather than
    // load a weaker policy than the author wrote.

    #[test]
    fn nested_capabilities_deny_typo_is_rejected_not_dropped() {
        // `dney` instead of `deny` → the deny-list is empty → file_delete would
        // NOT be denied. Must be a hard error, not a silent fail-open.
        let yaml = "capabilities:\n  dney:\n    - file_delete\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(
            errs.iter().any(|e| e.field == "capabilities.dney"),
            "typo'd capabilities key must be rejected, got: {errs:?}"
        );
    }

    #[test]
    fn nested_tool_limit_typo_is_rejected() {
        // `limt_per_hour` instead of `limit_per_hour` → the rate limit vanishes.
        let yaml = "tools:\n  bash:\n    allow: true\n    limt_per_hour: 5\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(
            errs.iter().any(|e| e.field == "tools.bash.limt_per_hour"),
            "typo'd tool key must be rejected, got: {errs:?}"
        );
    }

    #[test]
    fn nested_network_allowlist_typo_is_rejected() {
        // `alowlist` instead of `allowlist` → egress restriction silently lost.
        let yaml = "network:\n  alowlist:\n    - api.openai.com\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(
            errs.iter().any(|e| e.field == "network.alowlist"),
            "typo'd network key must be rejected, got: {errs:?}"
        );
    }

    #[test]
    fn nested_approval_typo_is_rejected() {
        let yaml = "approval:\n  timeuot_seconds: 600\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(
            errs.iter().any(|e| e.field == "approval.timeuot_seconds"),
            "typo'd approval key must be rejected, got: {errs:?}"
        );
    }

    #[test]
    fn nested_budget_typo_is_rejected() {
        // `dayly_limit_usd` → the daily cap vanishes. Budget previously dropped
        // unknown keys with no diagnostic at all — now a hard error.
        let yaml = "budget:\n  dayly_limit_usd: 5.0\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(
            errs.iter().any(|e| e.field == "budget.dayly_limit_usd"),
            "typo'd budget key must be rejected, got: {errs:?}"
        );
    }

    #[test]
    fn nested_data_typo_is_rejected() {
        // `credential_actn` → the credential action reverts to the default,
        // silently weakening a `block` intent.
        let yaml = "data:\n  credential_actn: block\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(
            errs.iter().any(|e| e.field == "data.credential_actn"),
            "typo'd data key must be rejected, got: {errs:?}"
        );
    }

    #[test]
    fn nested_schedule_active_hours_typo_is_rejected() {
        let yaml = "schedule:\n  active_hours:\n    start: \"09:00\"\n    end: \"18:00\"\n    timezoen: \"UTC\"\n";
        let errs = PolicyValidator::from_yaml(yaml).unwrap_err();
        assert!(
            errs.iter().any(|e| e.field == "schedule.active_hours.timezoen"),
            "typo'd active_hours key must be rejected, got: {errs:?}"
        );
    }

    #[test]
    fn valid_policy_exercising_every_nested_key_still_loads() {
        // Over-rejection guard: a policy that spells every enforced nested key
        // correctly must still load cleanly (exit 0) with no warnings — the
        // fail-closed rule must not reject genuinely-valid documents.
        let yaml = r#"
version: "1.0"
scope: global
approval_timeout_secs: 300
network:
  allowlist:
    - api.openai.com
schedule:
  active_hours:
    start: "09:00"
    end: "18:00"
    timezone: "Asia/Taipei"
budget:
  daily_limit_usd: 25.0
  monthly_limit_usd: 400.0
  team_daily_limit_usd: 40.0
  team_monthly_limit_usd: 600.0
  org_daily_limit_usd: 50.0
  org_monthly_limit_usd: 800.0
  timezone: "UTC"
  action_on_exceed: deny
  window: "30m"
data:
  sensitive_patterns:
    - "sk-[a-zA-Z0-9]{48}"
  credential_action: block
capabilities:
  allow:
    - file_read
  deny:
    - terminal_exec
tools:
  bash:
    allow: true
    limit_per_hour: 10
    requires_approval_if: "agent.depth > 1"
approval:
  timeout_seconds: 600
  escalation_role: org-admin
"#;
        let out = PolicyValidator::from_yaml(yaml).unwrap_or_else(|e| panic!("valid policy must load, got: {e:?}"));
        assert!(
            out.warnings.is_empty(),
            "a fully-valid policy must produce no warnings, got: {:?}",
            out.warnings
        );
    }

    // AAASM-5087 — the team-tier calendar-month limit parses off `budget:` and
    // lands on the validated document so the engine can lift it into the tracker.
    #[test]
    fn team_monthly_limit_parses_into_budget_policy() {
        let yaml =
            "version: \"1.0\"\nscope: global\nbudget:\n  team_daily_limit_usd: 10.0\n  team_monthly_limit_usd: 250.0\n";
        let out = PolicyValidator::from_yaml(yaml).expect("valid policy must load");
        let budget = out.document.budget.expect("budget block present");
        assert_eq!(budget.team_daily_limit_usd, Some(10.0));
        assert_eq!(budget.team_monthly_limit_usd, Some(250.0));
    }

    // AAASM-5087 — team limits reuse the shared pair validation: a non-positive
    // value is rejected, and monthly must be >= daily (a mis-ordered pair must
    // fail closed rather than silently loosen the cap).
    #[test]
    fn team_monthly_below_daily_is_rejected() {
        let yaml =
            "version: \"1.0\"\nscope: global\nbudget:\n  team_daily_limit_usd: 100.0\n  team_monthly_limit_usd: 50.0\n";
        let errs = PolicyValidator::from_yaml(yaml).expect_err("monthly < daily must be rejected");
        assert!(
            errs.iter().any(|e| e.field == "budget.team_monthly_limit_usd"),
            "expected a team_monthly_limit_usd error, got: {errs:?}"
        );
    }

    #[test]
    fn team_daily_limit_must_be_positive() {
        let yaml = "version: \"1.0\"\nscope: global\nbudget:\n  team_daily_limit_usd: 0\n";
        let errs = PolicyValidator::from_yaml(yaml).expect_err("non-positive team limit must be rejected");
        assert!(
            errs.iter().any(|e| e.field == "budget.team_daily_limit_usd"),
            "expected a team_daily_limit_usd error, got: {errs:?}"
        );
    }

    // ── syscalls (AAASM-5753) ──────────────────────────────────────────────

    /// The gateway validator used to reject `syscalls:` as an unknown
    /// top-level key while `aa_security::policy::PolicyDocument::from_yaml`
    /// accepted it — two parsers of one on-disk contract disagreeing about
    /// whether an operator could author the node.
    #[test]
    fn a_syscalls_section_validates_into_the_canonical_allowlist() {
        use aa_security::policy::Syscall;

        let yaml = "syscalls:\n  allow:\n    - read\n    - write\n    - read\n";
        let out = PolicyValidator::from_yaml(yaml).expect("the gateway validator accepts `syscalls:`");
        let allow = out.document.syscall_allowlist.as_ref().expect("stated");
        // De-duplicated by the BTreeSet, order-stable by enum order.
        assert_eq!(allow.iter().collect::<Vec<_>>(), vec![Syscall::Read, Syscall::Write]);
        assert!(!allow.permits(Syscall::Openat));
    }

    /// The AAASM-4330 fail-closed rule, per entry: a name outside the closed
    /// 15-name vocabulary is an error rather than a dropped entry, so a typo
    /// cannot silently shrink the allowlist toward a posture nobody wrote.
    #[test]
    fn an_unknown_syscall_name_is_an_error_and_names_its_index() {
        let errs = PolicyValidator::from_yaml("syscalls:\n  allow:\n    - read\n    - ptrace\n")
            .expect_err("an unknown syscall name must be rejected");
        assert!(
            errs.iter().any(|e| e.field == "syscalls.allow[1]"),
            "expected the offending index to be named, got: {errs:?}"
        );
    }

    #[test]
    fn a_misspelled_syscalls_key_is_rejected_rather_than_dropped() {
        let errs =
            PolicyValidator::from_yaml("syscalls:\n  alow:\n    - read\n").expect_err("a nested typo must fail closed");
        assert!(
            errs.iter().any(|e| e.field.starts_with("syscalls")),
            "expected a syscalls error, got: {errs:?}"
        );
    }

    /// Absent and empty are two authored facts, decided here and preserved by
    /// `to_canonical`. Absent is the operator having said nothing; a
    /// `syscalls:` key with no `allow:` under it is a restriction in force
    /// that permits no call.
    #[test]
    fn an_absent_syscalls_section_is_not_an_empty_allowlist() {
        let absent = PolicyValidator::from_yaml("version: \"1.0\"\nnetwork:\n  allowlist: []\n").expect("valid");
        assert!(absent.document.syscall_allowlist.is_none());

        let empty = PolicyValidator::from_yaml("syscalls: {}\n").expect("valid");
        let node = empty
            .document
            .syscall_allowlist
            .as_ref()
            .expect("a stated empty allowlist is in force, not silence");
        assert!(node.permits_nothing());
        assert_ne!(absent.document.syscall_allowlist, empty.document.syscall_allowlist);
    }

    // ── AAASM-6275 — authority.leases ───────────────────────────────────────

    #[test]
    fn a_whole_scope_lease_round_trips_through_validation() {
        let yaml = "authority:\n  leases:\n    - domain: network_egress\n      scope: whole\n      reason: scoped egress for the build step\n";
        let out = PolicyValidator::from_yaml(yaml).expect("valid lease document");
        assert_eq!(out.document.leases.len(), 1);
        assert_eq!(out.document.leases[0].domain, LeaseDomain::NetworkEgress);
        assert_eq!(out.document.leases[0].scope, LeaseScope::Whole);
        assert_eq!(out.document.leases[0].reason, "scoped egress for the build step");
        assert!(!out.document.leases[0].delegable);
    }

    #[test]
    fn a_selector_scope_lease_round_trips_through_validation() {
        let yaml = "authority:\n  leases:\n    - domain: filesystem_write\n      scope:\n        - /workspace\n      max_count: 10\n      ttl_seconds: 3600\n      delegable: true\n      issuer: ops-team\n      reason: scoped write access\n";
        let out = PolicyValidator::from_yaml(yaml).expect("valid lease document");
        let lease = &out.document.leases[0];
        assert_eq!(lease.domain, LeaseDomain::FilesystemWrite);
        assert_eq!(lease.scope, LeaseScope::Selectors(vec!["/workspace".to_string()]));
        assert_eq!(lease.max_count, Some(10));
        assert_eq!(lease.ttl_seconds, Some(3600));
        assert!(lease.delegable);
        assert_eq!(lease.issuer.as_deref(), Some("ops-team"));
    }

    #[test]
    fn absent_authority_section_is_an_empty_lease_list() {
        let out = PolicyValidator::from_yaml("version: \"1.0\"\nnetwork:\n  allowlist: []\n").expect("valid");
        assert!(out.document.leases.is_empty());
    }

    #[test]
    fn empty_leases_list_is_also_an_empty_lease_list() {
        let out = PolicyValidator::from_yaml("network:\n  allowlist: []\nauthority:\n  leases: []\n").expect("valid");
        assert!(out.document.leases.is_empty());
    }

    #[test]
    fn a_lease_missing_domain_is_rejected() {
        let errs = PolicyValidator::from_yaml("authority:\n  leases:\n    - scope: whole\n      reason: r\n")
            .expect_err("a lease with no domain must be rejected");
        assert!(
            errs.iter().any(|e| e.field == "authority.leases[0].domain"),
            "expected a domain error, got: {errs:?}"
        );
    }

    #[test]
    fn a_lease_with_an_unrecognised_domain_is_rejected() {
        let errs = PolicyValidator::from_yaml(
            "authority:\n  leases:\n    - domain: filesystem_execute\n      scope: whole\n      reason: r\n",
        )
        .expect_err("an unknown lease domain must be rejected");
        assert!(errs.iter().any(|e| e.field == "authority.leases[0].domain"));
    }

    #[test]
    fn a_lease_missing_scope_is_rejected() {
        let errs = PolicyValidator::from_yaml("authority:\n  leases:\n    - domain: syscall\n      reason: r\n")
            .expect_err("a lease with no scope must be rejected");
        assert!(errs.iter().any(|e| e.field == "authority.leases[0].scope"));
    }

    #[test]
    fn a_lease_with_a_misspelled_whole_scope_is_rejected() {
        let errs = PolicyValidator::from_yaml(
            "authority:\n  leases:\n    - domain: syscall\n      scope: all\n      reason: r\n",
        )
        .expect_err("a misspelled scope string must be rejected");
        assert!(errs.iter().any(|e| e.field == "authority.leases[0].scope"));
    }

    #[test]
    fn a_lease_with_an_empty_selector_list_is_rejected() {
        let errs = PolicyValidator::from_yaml(
            "authority:\n  leases:\n    - domain: syscall\n      scope: []\n      reason: r\n",
        )
        .expect_err("an empty selector list must be rejected");
        assert!(errs.iter().any(|e| e.field == "authority.leases[0].scope"));
    }

    #[test]
    fn a_lease_missing_reason_is_rejected() {
        let errs = PolicyValidator::from_yaml("authority:\n  leases:\n    - domain: syscall\n      scope: whole\n")
            .expect_err("a lease with no reason must be rejected");
        assert!(errs.iter().any(|e| e.field == "authority.leases[0].reason"));
    }

    #[test]
    fn a_lease_with_zero_ttl_seconds_is_rejected() {
        let errs = PolicyValidator::from_yaml(
            "authority:\n  leases:\n    - domain: syscall\n      scope: whole\n      reason: r\n      ttl_seconds: 0\n",
        )
        .expect_err("a zero ttl must be rejected");
        assert!(errs.iter().any(|e| e.field == "authority.leases[0].ttl_seconds"));
    }

    #[test]
    fn a_lease_with_zero_max_count_is_rejected() {
        let errs = PolicyValidator::from_yaml(
            "authority:\n  leases:\n    - domain: syscall\n      scope: whole\n      reason: r\n      max_count: 0\n",
        )
        .expect_err("a zero max_count must be rejected");
        assert!(errs.iter().any(|e| e.field == "authority.leases[0].max_count"));
    }

    #[test]
    fn a_misspelled_authority_key_is_rejected_rather_than_dropped() {
        let errs =
            PolicyValidator::from_yaml("authority:\n  leasess: []\n").expect_err("a nested typo must fail closed");
        assert!(errs.iter().any(|e| e.field.starts_with("authority")));
    }

    #[test]
    fn a_misspelled_lease_entry_key_is_rejected_rather_than_dropped() {
        let errs = PolicyValidator::from_yaml(
            "authority:\n  leases:\n    - domain: syscall\n      scope: whole\n      raeson: r\n",
        )
        .expect_err("a nested typo inside a lease entry must fail closed");
        assert!(errs.iter().any(|e| e.field.starts_with("authority.leases[0]")));
    }

    #[test]
    fn an_unknown_top_level_key_lists_authority_as_valid() {
        let errs = PolicyValidator::from_yaml("risk_tier: high\n").expect_err("unknown key");
        assert!(errs.iter().any(|e| e.message.contains("authority")));
    }

    // ── AAASM-6278 — egress ─────────────────────────────────────────────────

    #[test]
    fn a_broker_required_posture_round_trips_through_validation() {
        let out = PolicyValidator::from_yaml("egress:\n  posture: broker_required\n").expect("valid egress document");
        assert_eq!(out.document.egress, EgressPosture::BrokerRequired);
    }

    #[test]
    fn a_not_required_posture_round_trips_through_validation() {
        let out = PolicyValidator::from_yaml("network:\n  allowlist: []\negress:\n  posture: not_required\n")
            .expect("valid egress document");
        assert_eq!(out.document.egress, EgressPosture::NotRequired);
    }

    #[test]
    fn absent_egress_section_is_not_required() {
        let out = PolicyValidator::from_yaml("version: \"1.0\"\nnetwork:\n  allowlist: []\n").expect("valid");
        assert_eq!(out.document.egress, EgressPosture::NotRequired);
    }

    #[test]
    fn an_egress_section_with_no_posture_is_rejected() {
        let errs = PolicyValidator::from_yaml("egress: {}\n").expect_err("a section with no posture must be rejected");
        assert!(errs.iter().any(|e| e.field == "egress.posture"));
    }

    #[test]
    fn an_egress_section_with_an_unrecognised_posture_is_rejected() {
        let errs = PolicyValidator::from_yaml("egress:\n  posture: broker_preferred\n")
            .expect_err("an unknown posture must be rejected");
        assert!(errs.iter().any(|e| e.field == "egress.posture"));
    }

    #[test]
    fn a_misspelled_egress_key_is_rejected_rather_than_dropped() {
        let errs = PolicyValidator::from_yaml("egress:\n  posturee: broker_required\n")
            .expect_err("a nested typo must fail closed");
        assert!(errs.iter().any(|e| e.field.starts_with("egress")));
    }

    #[test]
    fn an_unknown_top_level_key_lists_egress_as_valid() {
        let errs = PolicyValidator::from_yaml("risk_tier: high\n").expect_err("unknown key");
        assert!(errs.iter().any(|e| e.message.contains("egress")));
    }

    // ── Fail-closed budget numbers and blank documents (AAASM-6336/6337) ──

    /// Every f64 budget field the validator owns, so a new field cannot be
    /// added to the schema without this list being the thing that fails.
    const BUDGET_F64_FIELDS: [&str; 6] = [
        "daily_limit_usd",
        "monthly_limit_usd",
        "team_daily_limit_usd",
        "team_monthly_limit_usd",
        "org_daily_limit_usd",
        "org_monthly_limit_usd",
    ];

    #[test]
    fn every_budget_limit_field_accepts_a_finite_positive_value() {
        // Control for the rejection test below: the only variable is the value.
        for field in BUDGET_F64_FIELDS {
            let yaml = format!("budget:\n  {field}: 100.0\n");
            assert!(
                PolicyValidator::from_yaml(&yaml).is_ok(),
                "{field}: a finite positive limit must be accepted",
            );
        }
    }

    #[test]
    fn every_budget_limit_field_rejects_non_finite_zero_and_negative_values() {
        for field in BUDGET_F64_FIELDS {
            for bad in [".nan", ".NaN", ".inf", "-.inf", "0", "0.0", "-1", "-0.5"] {
                let yaml = format!("budget:\n  {field}: {bad}\n");
                let errs = PolicyValidator::from_yaml(&yaml).expect_err(&format!("{field}: {bad} must be rejected"));
                assert!(
                    errs.iter().any(|e| e.field == format!("budget.{field}")),
                    "{field}: {bad} must be reported on budget.{field}, got {errs:?}",
                );
            }
        }
    }

    #[test]
    fn blank_policy_documents_are_rejected_not_validated_into_allow_all() {
        // AAASM-6337: `aa_security::policy::PolicyDocument::from_yaml` already
        // rejects these (AAASM-3997); the validator must not disagree.
        for blank in ["", "{}", "# only a comment\n", "\n\n", "---\n", "{ }\n"] {
            let errs =
                PolicyValidator::from_yaml(blank).expect_err(&format!("blank document {blank:?} must be rejected"));
            assert!(
                errs.iter().any(|e| e.message.contains("empty or null policy document")),
                "{blank:?}: expected the AAASM-3997 message, got {errs:?}",
            );
        }
    }

    #[test]
    fn a_minimal_declared_policy_is_still_accepted_unlike_a_blank_one() {
        // Paired control: one declared section is the only difference.
        assert!(PolicyValidator::from_yaml("capabilities:\n  deny: [terminal_exec]\n").is_ok());
        assert!(PolicyValidator::from_yaml("network:\n  allowlist: []\n").is_ok());
    }

    // ── Documents that parse but declare no enforcement (AAASM-6338) ───────

    /// Documents that deserialize to an all-`None` policy. Each differs from an
    /// accepted control only in carrying no enforcement-bearing section.
    const NO_ENFORCEMENT_DOCS: [&str; 11] = [
        "version: 1\n",
        "version: \"1\"\n",
        "scope: global\n",
        "apiVersion: v1\nkind: GovernancePolicy\nmetadata:\n  name: x\nspec: {}\n",
        "apiVersion: v1\nkind: GovernancePolicy\nmetadata:\n  name: x\nspec:\n  scope: global\n",
        "network:\n",
        "budget:\n",
        "!foo {}\n",
        "tools: {}\n",
        "filesystem: {}\n",
        "credentials:\n  posture: not_required\n",
    ];

    #[test]
    fn documents_declaring_no_enforcement_section_are_rejected() {
        // Collect every offender so one run names the whole accepted class.
        let accepted: Vec<&str> = NO_ENFORCEMENT_DOCS
            .into_iter()
            .filter(|doc| match PolicyValidator::from_yaml(doc) {
                Ok(_) => true,
                Err(errs) => !errs.iter().any(|e| e.message.contains("no enforcement section")),
            })
            .collect();
        assert!(
            accepted.is_empty(),
            "documents with no enforcement section were not rejected as such: {accepted:?}",
        );
    }

    #[test]
    fn each_enforcement_bearing_section_alone_is_accepted_control() {
        // Control for the test above: one declared section is the only variable.
        for doc in [
            "version: \"1\"\nnetwork:\n  allowlist: []\n",
            "network: {}\n",
            "capabilities:\n  deny: [terminal_exec]\n",
            "tools:\n  t:\n    allow: true\n",
            "budget:\n  daily_limit_usd: 5.0\n",
            "syscalls:\n  allow: []\n",
            "filesystem:\n  read:\n    allow: []\n",
            "schedule:\n  active_hours:\n    start: \"09:00\"\n    end: \"17:00\"\n    timezone: UTC\n",
            "data:\n  sensitive_patterns: [\"sk-[A-Za-z0-9]{20,}\"]\n",
            "authority:\n  leases:\n    - domain: network_egress\n      scope: whole\n      reason: r\n",
            "egress:\n  posture: broker_required\n",
            "apiVersion: v1\nkind: GovernancePolicy\nmetadata:\n  name: x\nspec:\n  network:\n    allowlist: []\n",
        ] {
            PolicyValidator::from_yaml(doc).unwrap_or_else(|e| panic!("{doc:?} declares a section: {e:?}"));
        }
    }

    // ── AAASM-6347 — credentials ────────────────────────────────────────────

    #[test]
    fn a_broker_required_credentials_posture_round_trips_through_validation() {
        let out = PolicyValidator::from_yaml("credentials:\n  posture: broker_required\n").expect("valid");
        assert_eq!(out.document.credentials, CredentialBrokeragePosture::BrokerRequired);
        // It must not leak into the egress node.
        assert_eq!(out.document.egress, EgressPosture::NotRequired);
    }

    #[test]
    fn a_not_required_credentials_posture_round_trips_through_validation() {
        let out = PolicyValidator::from_yaml("credentials:\n  posture: not_required\nnetwork:\n  allowlist: []\n")
            .expect("valid");
        assert_eq!(out.document.credentials, CredentialBrokeragePosture::NotRequired);
    }

    #[test]
    fn absent_credentials_section_is_not_required() {
        let out = PolicyValidator::from_yaml("network:\n  allowlist: []\n").expect("valid");
        assert_eq!(out.document.credentials, CredentialBrokeragePosture::NotRequired);
    }

    #[test]
    fn a_not_required_credentials_posture_alone_is_refused_as_declaring_nothing() {
        // The default posture restricts nothing, exactly like `egress`.
        let errs = PolicyValidator::from_yaml("credentials:\n  posture: not_required\n").expect_err("no enforcement");
        assert!(errs.iter().any(|e| e.message.contains("no enforcement section")));
    }

    #[test]
    fn a_broker_required_credentials_posture_alone_is_an_enforcing_policy() {
        // Positive path: the posture is a supported way to author a policy,
        // not something that only validates when a sibling section rescues it.
        let out = PolicyValidator::from_yaml("credentials:\n  posture: broker_required\n").expect("enforcing");
        assert_eq!(out.document.credentials, CredentialBrokeragePosture::BrokerRequired);
    }

    #[test]
    fn a_credentials_section_with_no_posture_is_rejected() {
        let errs = PolicyValidator::from_yaml("credentials: {}\n").expect_err("missing posture");
        assert!(errs.iter().any(|e| e.field == "credentials.posture"));
    }

    #[test]
    fn a_credentials_section_with_an_unrecognised_posture_is_rejected() {
        for word in ["raw_fallback", "broker_preferred", "Broker_Required"] {
            let errs = PolicyValidator::from_yaml(&format!("credentials:\n  posture: {word}\n"))
                .expect_err("an unknown posture must be rejected");
            assert!(errs.iter().any(|e| e.field == "credentials.posture"), "{word}");
        }
    }

    #[test]
    fn unknown_credentials_keys_are_rejected_rather_than_dropped() {
        for key in ["raw_fallback", "required_mode", "ceilings", "posturee"] {
            let errs =
                PolicyValidator::from_yaml(&format!("credentials:\n  posture: broker_required\n  {key}: true\n"))
                    .expect_err("an unknown nested key must fail closed");
            assert!(errs.iter().any(|e| e.field.starts_with("credentials")), "{key}");
        }
    }

    #[test]
    fn an_unknown_top_level_key_lists_credentials_as_valid() {
        let errs = PolicyValidator::from_yaml("risk_tier: high\n").expect_err("unknown key");
        assert!(errs.iter().any(|e| e.message.contains("credentials")));
    }

    // ── AAASM-6259 — tools.<name>.capabilities ──────────────────────────────

    fn tool_caps_yaml(tool: &str, caps: &str) -> String {
        format!("tools:\n  {tool}:\n    allow: true\n    capabilities: {caps}\n")
    }

    fn tool_caps_errors(tool: &str, caps: &str) -> Vec<ValidationError> {
        PolicyValidator::from_yaml(&tool_caps_yaml(tool, caps)).expect_err("must be rejected")
    }

    #[test]
    fn the_spec_example_validates_and_carries_each_declaration() {
        let yaml = "tools:\n  web_search: { allow: true, capabilities: [network_egress, name_resolution] }\n  \
                    write_note: { allow: true, capabilities: [filesystem_write] }\n  \
                    calculator: { allow: true, capabilities: [none] }\n";
        let tools = PolicyValidator::from_yaml(yaml)
            .expect("spec example is valid")
            .document
            .tools;
        assert_eq!(
            tools["web_search"].capabilities,
            Some(vec![
                ToolCapability::Domain(LeaseDomain::NetworkEgress),
                ToolCapability::Domain(LeaseDomain::NameResolution)
            ])
        );
        assert_eq!(
            tools["write_note"].capabilities,
            Some(vec![ToolCapability::Domain(LeaseDomain::FilesystemWrite)])
        );
        assert_eq!(
            tools["calculator"].capabilities,
            Some(vec![ToolCapability::NoAuthority])
        );
    }

    #[test]
    fn an_absent_capabilities_field_is_undeclared_not_none() {
        let tools = PolicyValidator::from_yaml("tools:\n  bash:\n    allow: true\n")
            .expect("valid")
            .document
            .tools;
        assert_eq!(tools["bash"].capabilities, None);
    }

    #[test]
    fn process_creation_and_syscall_pass_the_validator() {
        let tools = PolicyValidator::from_yaml(&tool_caps_yaml("shell", "[process_creation, syscall]"))
            .expect("authoring is not where these are refused")
            .document
            .tools;
        assert_eq!(tools["shell"].capabilities.as_ref().map(Vec::len), Some(2));
    }

    #[test]
    fn every_non_launch_boundary_domain_is_accepted() {
        for word in [
            "filesystem_read",
            "filesystem_write",
            "network_egress",
            "name_resolution",
            "syscall",
            "process_creation",
            "ipc",
            "credential",
            "none",
        ] {
            PolicyValidator::from_yaml(&tool_caps_yaml("t", &format!("[{word}]")))
                .unwrap_or_else(|e| panic!("{word} must be accepted: {e:?}"));
        }
    }

    #[test]
    fn an_empty_capabilities_list_is_rejected() {
        let errs = tool_caps_errors("t", "[]");
        assert!(errs
            .iter()
            .any(|e| e.field == "tools.t.capabilities" && e.message.contains("empty")));
    }

    #[test]
    fn an_unknown_capability_word_is_rejected_naming_the_word() {
        for word in ["network", "Network_Egress", "filesystem_execute", "all", "*"] {
            let errs = tool_caps_errors("t", &format!("[\"{word}\"]"));
            assert!(
                errs.iter()
                    .any(|e| e.message.contains("unrecognised") && e.message.contains(word)),
                "{word}: {errs:?}"
            );
        }
    }

    #[test]
    fn a_duplicate_capability_is_rejected() {
        let errs = tool_caps_errors("t", "[network_egress, network_egress]");
        assert!(errs.iter().any(|e| e.message.contains("duplicate")));
        let errs = tool_caps_errors("t", "[none, none]");
        assert!(errs.iter().any(|e| e.message.contains("duplicate")));
    }

    #[test]
    fn none_mixed_with_any_other_word_is_rejected_in_either_order() {
        for caps in ["[none, ipc]", "[ipc, none]"] {
            let errs = tool_caps_errors("t", caps);
            assert!(errs.iter().any(|e| e.message.contains("cannot be combined")), "{caps}");
        }
    }

    #[test]
    fn launch_boundary_domains_are_rejected_even_alongside_valid_words() {
        for word in ["resource", "workspace_transaction"] {
            for caps in [format!("[{word}]"), format!("[ipc, {word}]")] {
                let errs = tool_caps_errors("t", &caps);
                assert!(
                    errs.iter()
                        .any(|e| e.message.contains("launch-boundary") && e.message.contains(word)),
                    "{caps}: {errs:?}"
                );
            }
        }
    }

    #[test]
    fn capabilities_under_the_wildcard_tool_key_are_rejected_even_when_the_words_are_valid() {
        let errs = tool_caps_errors("\"*\"", "[ipc]");
        assert!(errs
            .iter()
            .any(|e| e.field == "tools.*.capabilities" && e.message.contains("wildcard")));
        // The control: the same words on an exact name are accepted, so the
        // rejection above is about the key, not the words.
        PolicyValidator::from_yaml(&tool_caps_yaml("exact_tool", "[ipc]")).expect("exact name accepted");
    }

    #[test]
    fn a_wildcard_tool_entry_without_capabilities_is_still_valid() {
        PolicyValidator::from_yaml("tools:\n  \"*\":\n    allow: true\n").expect("plain wildcard unaffected");
    }

    #[test]
    fn a_non_list_capabilities_value_is_rejected() {
        for caps in ["none", "network_egress", "{a: b}", "[[ipc]]", "[1]"] {
            assert!(
                PolicyValidator::from_yaml(&tool_caps_yaml("t", caps)).is_err(),
                "{caps} must not be accepted as a capabilities declaration"
            );
        }
    }

    #[test]
    fn declaring_capabilities_does_not_create_a_lease() {
        let out = PolicyValidator::from_yaml(&tool_caps_yaml("t", "[network_egress]")).expect("valid");
        assert!(
            out.document.leases.is_empty(),
            "leases must stay independently authored"
        );
    }
}
