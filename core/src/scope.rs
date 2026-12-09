use crate::jsonutil::{go_pretty, go_string};
use crate::keys::{has_valid_approval, has_valid_buyer_approval, sign_approval};
use crate::model::{Approval, Scope};
use crate::prescreen::{prescreen, prescreen_skipped, record, render_decision};
use crate::store::*;
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy)]
pub struct VerifyPolicy<'a> {
    pub operator: Option<&'a VerifyingKey>,
    pub operator_id: &'a str,
    pub buyer: Option<&'a VerifyingKey>,
    pub buyer_id: &'a str,
    pub allow_unsigned: bool,
}

impl<'a> VerifyPolicy<'a> {
    pub fn require_buyer(&self) -> bool {
        self.buyer.is_some()
    }
}

#[derive(Debug, Clone)]
pub struct ChainRow {
    pub version: String,
    pub hash: String,
    pub approvals: Vec<Approval>,
}

pub fn validate_scope(scope: &Scope) -> Result<(), String> {
    if scope.outcome.trim().is_empty() {
        return Err("scope.outcome is required".to_string());
    }
    validate_bounded("scope.outcome", &scope.outcome, MAX_INTAKE_FIELD)?;
    if scope.in_scope.is_empty() {
        return Err("scope.in_scope needs at least one item".to_string());
    }
    if scope.acceptance_checks.is_empty() {
        return Err("scope.acceptance_checks needs at least one item".to_string());
    }
    if scope.acceptance_checks.len() > MAX_CHECKS {
        return Err(format!(
            "scope.acceptance_checks exceeds {} items",
            MAX_CHECKS
        ));
    }
    for item in scope.in_scope.iter().chain(scope.out_of_scope.iter()) {
        validate_bounded("scope item", item, MAX_SCOPE_ITEM)?;
    }
    for path in &scope.forbidden_paths {
        validate_bounded("forbidden path", path, MAX_SCOPE_ITEM)?;
    }
    let mut seen = std::collections::HashSet::new();
    for check in &scope.acceptance_checks {
        if check.id.trim().is_empty() || check.pass_condition.trim().is_empty() {
            return Err("every acceptance check needs id and pass_condition".to_string());
        }
        if !seen.insert(check.id.clone()) {
            return Err(format!("duplicate acceptance check id {}", check.id));
        }
    }
    if let Some(quote) = &scope.quote {
        validate_quote(quote)?;
    }
    Ok(())
}

/// Parse a plain decimal amount into integer cents. Rejects signs, exponents,
/// thousands separators and more than two decimal places, so the printed value
/// and the checked value can never disagree.
fn parse_money(label: &str, value: &str) -> Result<i64, String> {
    let text = value.trim();
    let bad = || format!("{} must be a plain decimal amount, got {:?}", label, value);
    if text.is_empty() {
        return Err(format!("{} is empty", label));
    }
    let (whole, frac) = match text.split_once('.') {
        Some((a, b)) => (a, b),
        None => (text, ""),
    };
    if whole.is_empty() || !whole.chars().all(|c| c.is_ascii_digit()) {
        return Err(bad());
    }
    if frac.len() > 2 || !frac.chars().all(|c| c.is_ascii_digit()) {
        return Err(bad());
    }
    let whole: i64 = whole
        .parse()
        .map_err(|_| format!("{} is too large", label))?;
    let frac: i64 = match frac.len() {
        0 => 0,
        1 => frac.parse::<i64>().unwrap_or(0) * 10,
        _ => frac.parse::<i64>().unwrap_or(0),
    };
    whole
        .checked_mul(100)
        .and_then(|c| c.checked_add(frac))
        .ok_or_else(|| format!("{} is too large", label))
}

/// Days as thousandths of a day, so `0.5` and `1.25` both round-trip exactly.
fn parse_days(label: &str, value: &str) -> Result<i64, String> {
    let text = value.trim();
    let bad = || format!("{} must be a plain decimal, got {:?}", label, value);
    if text.is_empty() {
        return Err(format!("{} is empty", label));
    }
    let (whole, frac) = match text.split_once('.') {
        Some((a, b)) => (a, b),
        None => (text, ""),
    };
    if whole.is_empty() || !whole.chars().all(|c| c.is_ascii_digit()) {
        return Err(bad());
    }
    if frac.len() > 3 || !frac.chars().all(|c| c.is_ascii_digit()) {
        return Err(bad());
    }
    let whole: i64 = whole
        .parse()
        .map_err(|_| format!("{} is too large", label))?;
    let mut frac_padded = frac.to_string();
    while frac_padded.len() < 3 {
        frac_padded.push('0');
    }
    let frac: i64 = if frac_padded.is_empty() {
        0
    } else {
        frac_padded.parse().unwrap_or(0)
    };
    let out = whole
        .checked_mul(1000)
        .and_then(|c| c.checked_add(frac))
        .ok_or_else(|| format!("{} is too large", label))?;
    if out <= 0 {
        return Err(format!("{} must be greater than zero", label));
    }
    Ok(out)
}

fn validate_quote(quote: &crate::model::Quote) -> Result<(), String> {
    if quote.currency.len() != 3 || !quote.currency.chars().all(|c| c.is_ascii_uppercase()) {
        return Err(format!(
            "quote.currency must be a 3-letter uppercase code, got {:?}",
            quote.currency
        ));
    }
    if quote.valid_until.len() != 10 || quote.valid_until.chars().nth(4) != Some('-') {
        return Err(format!(
            "quote.valid_until must be YYYY-MM-DD, got {:?}",
            quote.valid_until
        ));
    }
    if quote.line_items.is_empty() {
        return Err("quote.line_items needs at least one item".to_string());
    }
    if quote.line_items.len() > 40 {
        return Err("quote.line_items exceeds 40 items".to_string());
    }
    let mut sum: i64 = 0;
    for (index, item) in quote.line_items.iter().enumerate() {
        if item.item.trim().is_empty() {
            return Err(format!("quote.line_items[{}].item is empty", index));
        }
        validate_bounded("quote item", &item.item, MAX_SCOPE_ITEM)?;
        let days = parse_days(&format!("quote.line_items[{}].days", index), &item.days)?;
        let rate = parse_money(&format!("quote.line_items[{}].rate", index), &item.rate)?;
        let amount = parse_money(&format!("quote.line_items[{}].amount", index), &item.amount)?;
        // days/1000 * rate_cents, rounded, must match the stated amount.
        let expected = ((days as i128 * rate as i128) + 500) / 1000;
        let expected = i64::try_from(expected).map_err(|_| "quote amount is too large")?;
        if (expected - amount).abs() > 1 {
            return Err(format!(
                "quote.line_items[{}].amount is {} but days x rate is {} — fix one of them",
                index,
                render_cents(amount),
                render_cents(expected)
            ));
        }
        sum = sum
            .checked_add(amount)
            .ok_or_else(|| "quote total is too large".to_string())?;
    }
    let total = parse_money("quote.total", &quote.total)?;
    if total != sum {
        return Err(format!(
            "quote.total is {} but the line items sum to {} — fix one of them",
            render_cents(total),
            render_cents(sum)
        ));
    }
    Ok(())
}

fn render_cents(cents: i64) -> String {
    format!("{}.{:02}", cents / 100, (cents % 100).abs())
}

/// The quote is rendered into `brief.md`, which is the file that gets hashed
/// and handed to the buyer. That placement is deliberate: changing a rate
/// changes the hash, so a price cannot move without a new signature.
pub fn render_quote(quote: &crate::model::Quote) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "\n## Quote\n\nCurrency: {}\n\nValid until: {}\n\n",
        quote.currency, quote.valid_until
    ));
    out.push_str("| Item | Days | Rate | Amount |\n| --- | ---: | ---: | ---: |\n");
    for item in &quote.line_items {
        out.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            escape_cell(&item.item),
            item.days,
            item.rate,
            item.amount
        ));
    }
    out.push_str(&format!(
        "| **Total** | | | **{} {}** |\n",
        quote.total, quote.currency
    ));
    if !quote.not_included.is_empty() {
        out.push_str("\nNot included:\n");
        for item in &quote.not_included {
            out.push_str(&format!("- {}\n", item));
        }
    }
    if !quote.payment_terms.is_empty() {
        out.push_str(&format!("\nPayment terms: {}\n", quote.payment_terms));
    }
    out
}

fn escape_cell(value: &str) -> String {
    value.replace('|', "\\|").replace('\n', " ")
}

pub fn render_brief(scope: &Scope, version: &str, previous_hash: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!("# Scope {}\n\nVersion: {}\n", version, version));
    if !previous_hash.is_empty() {
        out.push_str(&format!("Previous scope hash: {}\n", previous_hash));
    }
    out.push_str(&format!("\n## Outcome\n\n{}\n", scope.outcome));
    out.push_str("\n## In scope\n");
    for item in &scope.in_scope {
        out.push_str(&format!("- {}\n", item));
    }
    out.push_str("\n## Out of scope\n");
    if scope.out_of_scope.is_empty() {
        out.push_str("- none\n");
    } else {
        for item in &scope.out_of_scope {
            out.push_str(&format!("- {}\n", item));
        }
    }
    if let Some(quote) = &scope.quote {
        out.push_str(&render_quote(quote));
    }
    out.push_str("\n## Acceptance checks\n");
    for id in scope.sorted_check_ids() {
        for check in &scope.acceptance_checks {
            if check.id != id {
                continue;
            }
            out.push_str(&format!("- {}: {}", id, check.pass_condition));
            if !check.command.is_empty() {
                out.push_str(&format!(" | command: {}", check.command));
            }
            if !check.evaluator.is_empty() {
                out.push_str(&format!(" | evaluator: {}", check.evaluator));
            }
            out.push('\n');
        }
    }
    out.push_str("\n## Forbidden paths\n");
    if scope.forbidden_paths.is_empty() {
        out.push_str("- none\n");
    } else {
        for path in &scope.forbidden_paths {
            out.push_str(&format!("- {}\n", path));
        }
    }
    out.push_str(&format!(
        "\n## Definition of done\n\n{}\n",
        scope.definition_of_done
    ));
    out
}

pub fn write_scope_version(
    dir: &Path,
    scope: &Scope,
    version: &str,
    previous_hash: &str,
) -> Result<String, String> {
    validate_scope(scope)?;
    fs::create_dir_all(dir.join("approvals")).map_err(|e| e.to_string())?;
    let acceptance = go_pretty(&scope.acceptance_checks).map_err(|e| e.to_string())?;
    let files: Vec<(&str, String)> = vec![
        ("brief.md", render_brief(scope, version, previous_hash)),
        ("acceptance.yaml", format!("{}\n", acceptance)),
        (
            "forbidden.paths",
            format!("{}\n", scope.forbidden_paths.join("\n")),
        ),
    ];
    for (name, data) in &files {
        write_atomic(&dir.join(name), data.as_bytes(), 0o644)?;
    }
    let names: Vec<&str> = files.iter().map(|(name, _)| *name).collect();
    write_sum_file(dir, &names)
}

/// `skip_prescreen` writes an explicit `skipped` decision instead of demanding
/// a `proceed` verdict. The prescreen is an authoring aid, not part of the
/// signed bytes; making it optional lets a first-time user sign a scope without
/// filling in research fields they may not have.
pub fn freeze_scope(root: &Path, slug: &str, skip_prescreen: bool) -> Result<String, String> {
    if skip_prescreen {
        let intake = read_intake(root, slug)?;
        let evidence = read_evidence(root, slug)?;
        let decision = prescreen_skipped();
        write_decision_record(root, slug, &record(slug, &intake, &evidence, &decision))?;
        write_atomic(
            &decision_path(root, slug),
            render_decision(slug, &intake, &evidence, &decision).as_bytes(),
            0o644,
        )?;
    }
    let decision = read_decision_record(root, slug)?;
    if decision.verdict != "proceed" && decision.verdict != "skipped" {
        return Err(format!(
            "cannot freeze scope: decision is {:?}, not proceed (use --no-prescreen to skip the prescreen)",
            decision.verdict
        ));
    }
    let scope = read_scope(root, slug)?;
    let dir = version_dir(root, slug, "v1")?;
    if exists(&dir.join("SHA256SUMS")) {
        return Err(
            "scope/v1 already frozen; use 'touchstone change' for a new version".to_string(),
        );
    }
    write_scope_version(&dir, &scope, "v1", "")
}

#[allow(clippy::too_many_arguments)]
pub fn approve_scope(
    root: &Path,
    slug: &str,
    version: &str,
    role: &str,
    name: &str,
    at: &str,
    expected_hash: &str,
    signing: Option<&SigningKey>,
    key_id: &str,
    allow_unsigned: bool,
) -> Result<Approval, String> {
    if role.trim().is_empty() || name.trim().is_empty() {
        return Err("role and name are required".to_string());
    }
    validate_bounded("role", role, 128)?;
    validate_bounded("name", name, 128)?;
    if signing.is_none() && !allow_unsigned {
        return Err("--key is required (or pass --allow-unsigned for a rehearsal)".to_string());
    }
    let dir = version_dir(root, slug, version)?;
    let current = verify_sum_file(&dir)?;
    if !expected_hash.is_empty() && expected_hash != current {
        return Err(format!(
            "approval hash {} does not match scope hash {}",
            expected_hash, current
        ));
    }
    let at = parse_approval_time(at)?;
    let mut approval = Approval {
        slug: slug.to_string(),
        version: version.to_string(),
        hash: current.clone(),
        role: role.to_string(),
        name: name.to_string(),
        at: at.clone(),
        approved: true,
        ..Approval::default()
    };
    if let Some(key) = signing {
        sign_approval(key, key_id, &mut approval)?;
    }
    let stamp = at.replace([':', '.'], "-");
    let filename = format!("{}-{}-{}.json", stamp, safe_token(role), safe_token(name));
    write_json(
        &approvals_dir(root, slug, version)?.join(filename),
        &approval,
    )?;
    Ok(approval)
}

/// The newest frozen version: `cr-NNN` if any change exists, otherwise `v1`.
/// Commands that sign or describe "the scope" default to this instead of `v1`,
/// because signing v1 after a change exists would silently approve stale scope.
pub fn latest_version(root: &Path, slug: &str) -> Result<String, String> {
    let base = engagement_dir(root, slug).join("changes");
    let entries = match fs::read_dir(&base) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok("v1".to_string()),
        Err(err) => return Err(err.to_string()),
    };
    let mut max = 0usize;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        if !entry.path().is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(rest) = name.strip_prefix("cr-") {
            if rest.len() >= 3 && rest.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(n) = rest.parse::<usize>() {
                    max = max.max(n);
                }
            }
        }
    }
    Ok(if max == 0 {
        "v1".to_string()
    } else {
        format!("cr-{:03}", max)
    })
}

fn next_change_version(root: &Path, slug: &str) -> Result<String, String> {
    let base = engagement_dir(root, slug).join("changes");
    let entries = match fs::read_dir(&base) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok("cr-001".to_string()),
        Err(err) => return Err(err.to_string()),
    };
    let mut max = 0usize;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        if !entry.path().is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(rest) = name.strip_prefix("cr-") {
            if rest.len() >= 3 && rest.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(n) = rest.parse::<usize>() {
                    max = max.max(n);
                }
            }
        }
    }
    Ok(format!("cr-{:03}", max + 1))
}

pub fn previous_hash_from(path: &Path) -> Result<String, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("Previous scope hash: ") {
            return Ok(v.trim().to_string());
        }
    }
    Err(format!(
        "{} has no Previous scope hash line",
        path.display()
    ))
}

pub fn change_scope(
    root: &Path,
    slug: &str,
    title: &str,
    reason: &str,
    policy: &VerifyPolicy<'_>,
) -> Result<String, String> {
    change_scope_with(root, slug, title, reason, policy, None)
}

pub fn change_scope_with(
    root: &Path,
    slug: &str,
    title: &str,
    reason: &str,
    policy: &VerifyPolicy<'_>,
    new_scope: Option<&Scope>,
) -> Result<String, String> {
    if policy.operator.is_none() && !policy.allow_unsigned {
        return Err(
            "change requires --pubkey; use --allow-unsigned only for a rehearsal".to_string(),
        );
    }
    check_scope(root, slug, policy)?;
    let chain = scope_chain(root, slug, policy)?;
    let old_hash = chain
        .last()
        .ok_or_else(|| "no approved scope chain found".to_string())?
        .hash
        .clone();
    let scope = match new_scope {
        Some(value) => {
            validate_scope(value)?;
            value.clone()
        }
        None => read_scope(root, slug)?,
    };
    let version = next_change_version(root, slug)?;
    let dir = version_dir(root, slug, &version)?;
    if exists(&dir.join("SHA256SUMS")) {
        return Err(format!("{} already exists", version));
    }
    let new_hash = write_scope_version(&dir, &scope, &version, &old_hash)?;
    // Only mutate the working scope after the immutable version is on disk, so a
    // failed change cannot leave scope.json describing work that was never frozen.
    if new_scope.is_some() {
        write_scope(root, slug, &scope)?;
    }
    let proposal = format!(
        "# {} {}\n\nTitle: {}\nReason: {}\n\nPrevious scope hash: {}\nNew scope hash: {}\n\n{} remains immutable. Approve this version before any build starts.\n",
        version.to_uppercase(),
        title,
        title,
        reason,
        old_hash,
        new_hash,
        "v1"
    );
    write_atomic(&dir.join("proposal.md"), proposal.as_bytes(), 0o644)?;
    Ok(format!("{} {}", version, new_hash))
}

pub fn check_scope(
    root: &Path,
    slug: &str,
    policy: &VerifyPolicy<'_>,
) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    if policy.operator.is_none() && !policy.allow_unsigned {
        return Err(
            "approval verification requires --pubkey; use --allow-unsigned only for a rehearsal"
                .to_string(),
        );
    }
    for path in [
        intake_path(root, slug),
        evidence_path(root, slug),
        decision_path(root, slug),
        decision_record_path(root, slug),
    ] {
        if !exists(&path) {
            return Err(format!("missing {}", path.display()));
        }
    }
    let intake = read_intake(root, slug)?;
    let evidence = read_evidence(root, slug)?;
    let stored = read_decision_record(root, slug)?;
    let expected = if stored.verdict == "skipped" {
        record(slug, &intake, &evidence, &prescreen_skipped())
    } else {
        record(slug, &intake, &evidence, &prescreen(&intake, &evidence))
    };
    let stored_json = go_string(&stored).map_err(|e| e.to_string())?;
    let expected_json = go_string(&expected).map_err(|e| e.to_string())?;
    if stored_json != expected_json {
        return Err(
            "decision.json does not match intake + evidence (tampered or stale)".to_string(),
        );
    }
    let md_verdict = read_decision(root, slug)?;
    if md_verdict != stored.verdict {
        return Err("decision.md verdict does not match decision.json".to_string());
    }
    match stored.verdict.as_str() {
        "proceed" => lines.push("decision: proceed (verified against inputs)".to_string()),
        "skipped" => {
            lines.push("decision: skipped (prescreen opt-out; verified against inputs)".to_string())
        }
        other => return Err(format!("decision is {:?}, not proceed", other)),
    }

    let v1_dir = version_dir(root, slug, "v1")?;
    let v1_hash = verify_sum_file(&v1_dir)?;
    let approvals = list_approvals(root, slug, "v1")?;
    let valid = approvals
        .iter()
        .filter(|a| {
            has_valid_approval(
                std::slice::from_ref(a),
                &v1_hash,
                policy.operator,
                policy.operator_id,
                policy.allow_unsigned,
            )
        })
        .count();
    if valid == 0 {
        return Err("v1 has no valid approval for its current hash".to_string());
    }
    lines.push(format!(
        "v1: hashes ok, {} valid approval(s), {}",
        valid, v1_hash
    ));
    if policy.require_buyer() {
        let buyer_valid = approvals
            .iter()
            .filter(|a| {
                has_valid_buyer_approval(
                    std::slice::from_ref(a),
                    &v1_hash,
                    policy.buyer,
                    policy.buyer_id,
                    policy.allow_unsigned,
                )
            })
            .count();
        if buyer_valid == 0 {
            return Err("v1 has no valid buyer co-signature for its current hash".to_string());
        }
        lines.push(format!(
            "v1: buyer co-signature verified, key {}",
            policy.buyer_id
        ));
    }

    let base = engagement_dir(root, slug).join("changes");
    let entries = match fs::read_dir(&base) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(lines),
        Err(err) => return Err(err.to_string()),
    };
    let mut changes: Vec<String> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().to_string();
        if entry.path().is_dir()
            && name
                .strip_prefix("cr-")
                .is_some_and(|r| r.len() >= 3 && r.bytes().all(|b| b.is_ascii_digit()))
        {
            changes.push(name);
        }
    }
    changes.sort();
    let mut parent = v1_hash;
    for change in changes {
        let dir = base.join(&change);
        let hash = verify_sum_file(&dir)?;
        for name in ["brief.md", "proposal.md"] {
            let prev = previous_hash_from(&dir.join(name))?;
            if prev != parent {
                return Err(format!(
                    "{}: {} links to {}, expected {}",
                    change, name, prev, parent
                ));
            }
        }
        let approvals = list_approvals(root, slug, &change)?;
        let valid = approvals
            .iter()
            .filter(|a| {
                has_valid_approval(
                    std::slice::from_ref(a),
                    &hash,
                    policy.operator,
                    policy.operator_id,
                    policy.allow_unsigned,
                )
            })
            .count();
        if valid == 0 {
            return Err(format!(
                "{} has no valid approval for its current hash",
                change
            ));
        }
        lines.push(format!(
            "{}: chain ok, {} valid approval(s), {}",
            change, valid, hash
        ));
        if policy.require_buyer() {
            let buyer_valid = approvals
                .iter()
                .filter(|a| {
                    has_valid_buyer_approval(
                        std::slice::from_ref(a),
                        &hash,
                        policy.buyer,
                        policy.buyer_id,
                        policy.allow_unsigned,
                    )
                })
                .count();
            if buyer_valid == 0 {
                return Err(format!("{} has no valid buyer co-signature", change));
            }
            lines.push(format!("{}: buyer co-signature verified", change));
        }
        parent = hash;
    }
    Ok(lines)
}

pub fn scope_chain(
    root: &Path,
    slug: &str,
    policy: &VerifyPolicy<'_>,
) -> Result<Vec<ChainRow>, String> {
    let mut rows = Vec::new();
    let v1_dir = version_dir(root, slug, "v1")?;
    let v1_hash = verify_sum_file(&v1_dir)?;
    let approvals = list_approvals(root, slug, "v1")?
        .into_iter()
        .filter(|a| {
            has_valid_approval(
                std::slice::from_ref(a),
                &v1_hash,
                policy.operator,
                policy.operator_id,
                policy.allow_unsigned,
            ) || has_valid_buyer_approval(
                std::slice::from_ref(a),
                &v1_hash,
                policy.buyer,
                policy.buyer_id,
                policy.allow_unsigned,
            )
        })
        .collect();
    rows.push(ChainRow {
        version: "v1".to_string(),
        hash: v1_hash,
        approvals,
    });
    let base = engagement_dir(root, slug).join("changes");
    let entries = match fs::read_dir(&base) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(rows),
        Err(err) => return Err(err.to_string()),
    };
    let mut changes: Vec<String> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().to_string();
        if entry.path().is_dir() && name.starts_with("cr-") {
            changes.push(name);
        }
    }
    changes.sort();
    for change in changes {
        let dir = base.join(&change);
        let hash = verify_sum_file(&dir)?;
        let approvals = list_approvals(root, slug, &change)?
            .into_iter()
            .filter(|a| {
                has_valid_approval(
                    std::slice::from_ref(a),
                    &hash,
                    policy.operator,
                    policy.operator_id,
                    policy.allow_unsigned,
                ) || has_valid_buyer_approval(
                    std::slice::from_ref(a),
                    &hash,
                    policy.buyer,
                    policy.buyer_id,
                    policy.allow_unsigned,
                )
            })
            .collect();
        rows.push(ChainRow {
            version: change,
            hash,
            approvals,
        });
    }
    Ok(rows)
}

pub fn buyer_signature_status(chain: &[ChainRow], policy: &VerifyPolicy<'_>) -> String {
    let Some(row) = chain.last() else {
        return "ABSENT (no verified chain)".to_string();
    };
    // Without a pinned buyer key nothing can be validated. Saying ABSENT here
    // would be a false statement about the chain, not a missing signature.
    if policy.buyer.is_none() && !policy.allow_unsigned {
        return format!("UNVERIFIED on {} (no --buyer-pubkey supplied)", row.version);
    }
    let ok = row.approvals.iter().any(|a| {
        has_valid_buyer_approval(
            std::slice::from_ref(a),
            &row.hash,
            policy.buyer,
            policy.buyer_id,
            policy.allow_unsigned,
        )
    });
    if ok {
        format!("PRESENT on {} (key {})", row.version, policy.buyer_id)
    } else {
        format!("ABSENT on {} (operator-signed only)", row.version)
    }
}

pub fn approved_hash(
    root: &Path,
    slug: &str,
    version: &str,
    policy: &VerifyPolicy<'_>,
) -> Result<String, String> {
    if policy.operator.is_none() && !policy.allow_unsigned {
        return Err(
            "command requires --pubkey; use --allow-unsigned only for a rehearsal".to_string(),
        );
    }
    let dir: PathBuf = version_dir(root, slug, version)?;
    let hash = verify_sum_file(&dir)?;
    let approvals = list_approvals(root, slug, version)?;
    if !has_valid_approval(
        &approvals,
        &hash,
        policy.operator,
        policy.operator_id,
        policy.allow_unsigned,
    ) {
        return Err(format!(
            "{} has no valid approval for its current hash",
            version
        ));
    }
    if policy.require_buyer()
        && !has_valid_buyer_approval(
            &approvals,
            &hash,
            policy.buyer,
            policy.buyer_id,
            policy.allow_unsigned,
        )
    {
        return Err(format!("{} has no valid buyer co-signature", version));
    }
    Ok(hash)
}
