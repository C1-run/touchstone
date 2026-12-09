#![allow(dead_code, unused_imports)]

use ed25519_dalek::{SigningKey, VerifyingKey};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use touchstone_core::jsonutil::hash_bytes;
use touchstone_core::keys::{keygen, load_private, load_public};
use touchstone_core::model::{AgentInput, Evidence, Intake, Scope};
use touchstone_core::prescreen::{prescreen, record};
use touchstone_core::scope::{
    approve_scope, buyer_signature_status, change_scope, change_scope_with, check_scope,
    freeze_scope, latest_version, scope_chain, validate_scope, VerifyPolicy,
};
use touchstone_core::store::*;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let n = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "touchstone-rs-test-{}-{}-{}",
            label,
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn good_intake(slug: &str) -> Intake {
    Intake {
        slug: slug.to_string(),
        buyer: "Acme Studios".to_string(),
        problem: "accepting AI-written code takes days of argument".to_string(),
        workaround: "manual PR review and chat summaries".to_string(),
        fatal_assumption: "reviewers will open a signed receipt".to_string(),
        outcome: "cut acceptance time from 3 days to 1 day".to_string(),
        confidence: 4,
        kill: false,
    }
}

fn good_evidence() -> Vec<Evidence> {
    vec![
        Evidence {
            claim: "agencies report acceptance disputes".to_string(),
            source: "pilot-notes.pdf".to_string(),
            date: "2026-12-01".to_string(),
            stance: "supports".to_string(),
            confidence: 2,
            kills_assumption: false,
        },
        Evidence {
            claim: "reviewers ignore unsigned CI logs".to_string(),
            source: "reviewer-interview.md".to_string(),
            date: "2026-12-02".to_string(),
            stance: "opposes".to_string(),
            confidence: 2,
            kills_assumption: false,
        },
    ]
}

fn good_scope() -> Scope {
    Scope {
        outcome: "cut acceptance time from 3 days to 1 day".to_string(),
        in_scope: vec!["scoped brief".to_string(), "acceptance checks".to_string()],
        out_of_scope: vec!["deployment".to_string(), "payments".to_string()],
        acceptance_checks: vec![touchstone_core::model::AcceptanceCheck {
            id: "AC-01".to_string(),
            pass_condition: "reviewer opens receipt".to_string(),
            command: String::new(),
            evaluator: "named approver".to_string(),
        }],
        forbidden_paths: vec![".env".to_string(), "secrets/*".to_string()],
        definition_of_done: "receipt verifies and reviewer signs off".to_string(),
        quote: None,
    }
}

fn good_quote() -> touchstone_core::model::Quote {
    touchstone_core::model::Quote {
        currency: "USD".to_string(),
        valid_until: "2026-12-23".to_string(),
        line_items: vec![
            touchstone_core::model::QuoteItem {
                item: "scoped brief".to_string(),
                days: "2".to_string(),
                rate: "450.00".to_string(),
                amount: "900.00".to_string(),
            },
            touchstone_core::model::QuoteItem {
                item: "acceptance checks".to_string(),
                days: "0.5".to_string(),
                rate: "450.00".to_string(),
                amount: "225.00".to_string(),
            },
        ],
        total: "1125.00".to_string(),
        payment_terms: "50% on signature, 50% on acceptance".to_string(),
        not_included: vec!["deployment".to_string()],
    }
}

type KeySet = (SigningKey, String, VerifyingKey, String);

fn test_key() -> KeySet {
    let dir = TempDir::new("key");
    let private = dir.path().join("operator.key");
    let public = keygen(&private).unwrap();
    let (signing, id) = load_private(&private).unwrap();
    let (verifying, pub_id) = load_public(&public).unwrap();
    // Keep the temp dir alive until keys are loaded, then intentionally leak it
    // so later tests can reuse the key material without path dependence.
    std::mem::forget(dir);
    (signing, id, verifying, pub_id)
}

fn setup() -> (TempDir, String) {
    let root = TempDir::new("engagement");
    let slug = "acme".to_string();
    fs::create_dir_all(engagement_dir(root.path(), &slug)).unwrap();
    write_intake(root.path(), &good_intake(&slug)).unwrap();
    for evidence in good_evidence() {
        append_evidence(root.path(), &slug, &evidence).unwrap();
    }
    let decision = prescreen(&good_intake(&slug), &good_evidence());
    let decision_record = record(&slug, &good_intake(&slug), &good_evidence(), &decision);
    assert_eq!(decision.verdict, "proceed");
    write_decision_record(root.path(), &slug, &decision_record).unwrap();
    write_atomic(
        &decision_path(root.path(), &slug),
        touchstone_core::prescreen::render_decision(
            &slug,
            &good_intake(&slug),
            &good_evidence(),
            &decision,
        )
        .as_bytes(),
        0o644,
    )
    .unwrap();
    write_scope(root.path(), &slug, &good_scope()).unwrap();
    (root, slug)
}

fn policy<'a>(
    operator: Option<&'a VerifyingKey>,
    operator_id: &'a str,
    buyer: Option<&'a VerifyingKey>,
    buyer_id: &'a str,
) -> VerifyPolicy<'a> {
    VerifyPolicy {
        operator,
        operator_id,
        buyer,
        buyer_id,
        allow_unsigned: false,
    }
}

fn approve_v1(root: &Path, slug: &str, key: &KeySet) -> String {
    let hash = freeze_scope(root, slug, false).unwrap();
    approve_scope(
        root,
        slug,
        "v1",
        "buyer-sponsor",
        "Jane Doe",
        "2026-12-08T10:00:00Z",
        &hash,
        Some(&key.0),
        &key.1,
        false,
    )
    .unwrap();
    hash
}

fn openspec_change(dir: &Path) {
    fs::create_dir_all(dir.join("specs/export")).unwrap();
    fs::write(
        dir.join("proposal.md"),
        "# Add XLSX export\n\nWhy: buyer wants a spreadsheet.\n",
    )
    .unwrap();
    fs::write(
        dir.join("specs/export/spec.md"),
        "## ADDED\n- export opens as xlsx\n",
    )
    .unwrap();
    fs::write(dir.join("design.md"), "draft design, still changing\n").unwrap();
    fs::write(dir.join("tasks.md"), "- [ ] write exporter\n").unwrap();
}

fn b64url(bytes: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        for i in 0..chunk.len() + 1 {
            out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

#[test]
fn buyer_page_embeds_a_verified_packet() {
    let (root, slug) = setup();
    let operator = test_key();
    approve_v1(root.path(), &slug, &operator);
    let request_path = root.path().join("request.json");
    touchstone_core::buyer::write_request(
        root.path(),
        &slug,
        "v1",
        &operator.0,
        &operator.1,
        &request_path,
    )
    .unwrap();
    let request = touchstone_core::buyer::load_request(&request_path).unwrap();
    let html = touchstone::page::render_page(&request).unwrap();

    let hash = verify_sum_file(&version_dir(root.path(), &slug, "v1").unwrap()).unwrap();
    assert!(html.contains(&hash), "page must show the scope hash");
    assert!(
        html.contains("TouchstoneBuyer"),
        "page must carry the signing script"
    );
    assert!(
        !html.contains("__TOUCHSTONE_REQUEST__") && !html.contains("__TOUCHSTONE_JS__"),
        "template placeholders must all be replaced"
    );
    // A packet whose signature does not verify must never become a page.
    let mut forged = request.clone();
    forged.payload.scope_hash = "0".repeat(64);
    assert!(touchstone::page::render_page(&forged).is_err());
}

#[test]
fn buyer_page_escapes_script_boundaries() {
    let (root, slug) = setup();
    let operator = test_key();
    // A scope that contains a script tag must not be able to break out of the
    // embedded JSON block.
    let mut scope = good_scope();
    scope
        .in_scope
        .push("</script><script>alert(1)</script>".to_string());
    write_scope(root.path(), &slug, &scope).unwrap();
    let hash = freeze_scope(root.path(), &slug, false).unwrap();
    approve_scope(
        root.path(),
        &slug,
        "v1",
        "buyer-sponsor",
        "Jane",
        "2026-12-08T10:00:00Z",
        &hash,
        Some(&operator.0),
        &operator.1,
        false,
    )
    .unwrap();
    let request_path = root.path().join("request.json");
    touchstone_core::buyer::write_request(
        root.path(),
        &slug,
        "v1",
        &operator.0,
        &operator.1,
        &request_path,
    )
    .unwrap();
    let request = touchstone_core::buyer::load_request(&request_path).unwrap();
    let html = touchstone::page::render_page(&request).unwrap();
    let block = html
        .split(r#"<script type="application/json" id="request-data">"#)
        .nth(1)
        .unwrap()
        .split("</script>")
        .next()
        .unwrap();
    assert!(
        !block.contains("<script"),
        "embedded JSON must not close the tag"
    );
    assert!(
        block.contains("\\u003c/script"),
        "angle brackets must be escaped"
    );
}
