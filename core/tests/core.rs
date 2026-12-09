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
fn prescreen_rules() {
    assert_eq!(
        prescreen(&good_intake("x"), &good_evidence()).verdict,
        "proceed"
    );
    let mut intake = good_intake("x");
    intake.problem.clear();
    assert_eq!(prescreen(&intake, &good_evidence()).verdict, "refine");
    let mut intake = good_intake("x");
    intake.kill = true;
    assert_eq!(prescreen(&intake, &good_evidence()).verdict, "stop");
    let mut evidence = good_evidence();
    evidence[0].kills_assumption = true;
    assert_eq!(prescreen(&good_intake("x"), &evidence).verdict, "stop");
    assert_eq!(
        prescreen(&good_intake("x"), &good_evidence()[..1]).verdict,
        "refine"
    );
}

#[test]
fn scope_freeze_deterministic() {
    let a = TempDir::new("hash-a");
    let b = TempDir::new("hash-b");
    let ha = touchstone_core::scope::write_scope_version(
        &a.path().join("scope/v1"),
        &good_scope(),
        "v1",
        "",
    )
    .unwrap();
    let hb = touchstone_core::scope::write_scope_version(
        &b.path().join("scope/v1"),
        &good_scope(),
        "v1",
        "",
    )
    .unwrap();
    assert_eq!(ha, hb);
    assert_eq!(ha.len(), 64);
}

#[test]
fn approve_and_check_detects_tamper() {
    let (root, slug) = setup();
    let key = test_key();
    approve_v1(root.path(), &slug, &key);
    let p = policy(Some(&key.2), &key.3, None, "");
    assert!(check_scope(root.path(), &slug, &p).is_ok());
    assert!(check_scope(root.path(), &slug, &policy(None, "", None, "")).is_err());
    let dir = version_dir(root.path(), &slug, "v1").unwrap();
    fs::write(dir.join("brief.md"), "tampered").unwrap();
    let err = check_scope(root.path(), &slug, &p).unwrap_err();
    assert!(err.contains("hash mismatch"), "{}", err);
}

#[test]
fn signature_pinning() {
    let (root, slug) = setup();
    let key = test_key();
    let other = test_key();
    approve_v1(root.path(), &slug, &key);
    let p = policy(Some(&other.2), &other.3, None, "");
    assert!(check_scope(root.path(), &slug, &p).is_err());
}

#[test]
fn decision_tamper() {
    let (root, slug) = setup();
    let key = test_key();
    approve_v1(root.path(), &slug, &key);
    let mut d = read_decision_record(root.path(), &slug).unwrap();
    d.inputs_hash = "0".repeat(64);
    write_decision_record(root.path(), &slug, &d).unwrap();
    let p = policy(Some(&key.2), &key.3, None, "");
    let err = check_scope(root.path(), &slug, &p).unwrap_err();
    assert!(err.contains("decision.json"), "{}", err);
}

#[test]
fn approval_signature_vector() {
    // Fixed in SPEC.md §10 so a third-party implementation can check its
    // canonical JSON and Ed25519 signing without this binary.
    let approval: touchstone_core::model::Approval = serde_json::from_str(
        r#"{"slug":"vector-01","version":"v1","hash":"656a91c5f5117239c2613741bc3fb8f71874dbc2531fdec89c635c1e5878613d","role":"operator","name":"Test Signer","at":"2026-12-09T00:00:00Z","approved":true,"key_id":"8a88e3dd7409f195","signature":"a1039ac1d1759a32f8899d3cdc0635cc9a1527690bc1608a77f2f5c674b461275a7f2a60414b90c17c2c6b9d78a3053d7865e0c554fb34ae825c3079ace5a906"}"#,
    )
    .unwrap();
    let raw = touchstone_core::jsonutil::hex_decode(
        "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c",
    )
    .unwrap();
    let bytes: [u8; 32] = raw.try_into().unwrap();
    let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes).unwrap();
    assert!(touchstone_core::keys::verify_approval(&key, "8a88e3dd7409f195", &approval).is_ok());

    let mut tampered = approval.clone();
    tampered.name = "Other Signer".to_string();
    assert!(touchstone_core::keys::verify_approval(&key, "8a88e3dd7409f195", &tampered).is_err());
}

#[test]
fn no_prescreen_freeze_is_explicit_and_verifiable() {
    // A first-time user who only wants to sign a scope should not have to fill
    // in buyer research fields. The opt-out must be visible in decision.json,
    // never laundered into a "proceed" verdict.
    let root = TempDir::new("no-prescreen");
    let slug = "acme".to_string();
    fs::create_dir_all(engagement_dir(root.path(), &slug)).unwrap();
    write_intake(
        root.path(),
        &Intake {
            slug: slug.clone(),
            ..Intake::default()
        },
    )
    .unwrap();
    write_atomic(&evidence_path(root.path(), &slug), b"", 0o644).unwrap();
    write_scope(root.path(), &slug, &good_scope()).unwrap();

    assert!(freeze_scope(root.path(), &slug, false).is_err());

    let key = test_key();
    let hash = freeze_scope(root.path(), &slug, true).unwrap();
    assert_eq!(
        read_decision_record(root.path(), &slug).unwrap().verdict,
        "skipped"
    );
    approve_scope(
        root.path(),
        &slug,
        "v1",
        "operator",
        "C1 operator",
        "2026-12-08T10:00:00Z",
        &hash,
        Some(&key.0),
        &key.1,
        false,
    )
    .unwrap();
    let p = policy(Some(&key.2), &key.3, None, "");
    let lines = check_scope(root.path(), &slug, &p).unwrap();
    assert!(lines.iter().any(|l| l.contains("decision: skipped")));
}

#[test]
fn skipped_decision_cannot_be_forged_into_proceed() {
    let root = TempDir::new("forged-skip");
    let slug = "acme".to_string();
    fs::create_dir_all(engagement_dir(root.path(), &slug)).unwrap();
    write_intake(
        root.path(),
        &Intake {
            slug: slug.clone(),
            ..Intake::default()
        },
    )
    .unwrap();
    write_atomic(&evidence_path(root.path(), &slug), b"", 0o644).unwrap();
    write_scope(root.path(), &slug, &good_scope()).unwrap();
    let key = test_key();
    let hash = freeze_scope(root.path(), &slug, true).unwrap();
    approve_scope(
        root.path(),
        &slug,
        "v1",
        "operator",
        "C1 operator",
        "2026-12-08T10:00:00Z",
        &hash,
        Some(&key.0),
        &key.1,
        false,
    )
    .unwrap();

    let mut d = read_decision_record(root.path(), &slug).unwrap();
    d.verdict = "proceed".to_string();
    write_decision_record(root.path(), &slug, &d).unwrap();
    let p = policy(Some(&key.2), &key.3, None, "");
    let err = check_scope(root.path(), &slug, &p).unwrap_err();
    assert!(err.contains("decision.json"), "{}", err);
}

#[test]
fn change_versioning_and_chain() {
    let (root, slug) = setup();
    let key = test_key();
    approve_v1(root.path(), &slug, &key);
    let p = policy(Some(&key.2), &key.3, None, "");
    let first = change_scope(
        root.path(),
        &slug,
        "Add offline mode",
        "buyer clarified",
        &p,
    )
    .unwrap();
    assert!(first.starts_with("cr-001 "));
    let hash = first.split_whitespace().nth(1).unwrap();
    approve_scope(
        root.path(),
        &slug,
        "cr-001",
        "buyer-sponsor",
        "Jane",
        "2026-12-08T11:00:00Z",
        hash,
        Some(&key.0),
        &key.1,
        false,
    )
    .unwrap();
    let second = change_scope(root.path(), &slug, "Add audit log", "owner requested", &p).unwrap();
    assert!(second.starts_with("cr-002 "));
    assert!(check_scope(root.path(), &slug, &p).is_err());
    let hash = second.split_whitespace().nth(1).unwrap();
    approve_scope(
        root.path(),
        &slug,
        "cr-002",
        "buyer-sponsor",
        "Jane",
        "2026-12-08T12:00:00Z",
        hash,
        Some(&key.0),
        &key.1,
        false,
    )
    .unwrap();
    assert!(check_scope(root.path(), &slug, &p).is_ok());
}

#[test]
fn chain_link_tamper() {
    let (root, slug) = setup();
    let key = test_key();
    approve_v1(root.path(), &slug, &key);
    let p = policy(Some(&key.2), &key.3, None, "");
    let out = change_scope(root.path(), &slug, "Clarify scope", "buyer clarified", &p).unwrap();
    let hash = out.split_whitespace().nth(1).unwrap();
    approve_scope(
        root.path(),
        &slug,
        "cr-001",
        "buyer-sponsor",
        "Jane",
        "2026-12-08T11:00:00Z",
        hash,
        Some(&key.0),
        &key.1,
        false,
    )
    .unwrap();
    let proposal = version_dir(root.path(), &slug, "cr-001")
        .unwrap()
        .join("proposal.md");
    let text = fs::read_to_string(&proposal).unwrap();
    fs::write(
        &proposal,
        text.replacen("Previous scope hash: ", "Previous scope hash: 0000", 1),
    )
    .unwrap();
    let err = check_scope(root.path(), &slug, &p).unwrap_err();
    assert!(err.contains("links to"), "{}", err);
}

#[test]
fn decision_inputs_hash_is_stable_bytes() {
    let intake = good_intake("x");
    let evidence = good_evidence();
    let a = touchstone_core::model::decision_inputs_hash(&intake, &evidence);
    let b = touchstone_core::model::decision_inputs_hash(&intake, &evidence);
    assert_eq!(a, b);
    let expected = format!(
        "{{\"intake\":{},\"evidence\":{}}}",
        touchstone_core::jsonutil::go_string(&intake).unwrap(),
        touchstone_core::jsonutil::go_string(&evidence).unwrap()
    );
    assert_eq!(a, hash_bytes(expected.as_bytes()));
}

#[test]
fn change_carries_new_scope_content() {
    let (root, slug) = setup();
    let key = test_key();
    approve_v1(root.path(), &slug, &key);
    let p = policy(Some(&key.2), &key.3, None, "");

    let mut widened = good_scope();
    widened.in_scope.push("xlsx export".to_string());
    let out = change_scope_with(
        root.path(),
        &slug,
        "Add XLSX export",
        "buyer asked for a spreadsheet",
        &p,
        Some(&widened),
    )
    .unwrap();
    assert!(out.starts_with("cr-001 "), "{}", out);
    let hash = out.split_whitespace().nth(1).unwrap().to_string();

    let dir = version_dir(root.path(), &slug, "cr-001").unwrap();
    let brief = fs::read_to_string(dir.join("brief.md")).unwrap();
    assert!(brief.contains("xlsx export"), "{}", brief);
    let v1 = version_dir(root.path(), &slug, "v1").unwrap();
    let v1_brief = fs::read_to_string(v1.join("brief.md")).unwrap();
    assert!(!v1_brief.contains("xlsx export"), "v1 must stay immutable");

    // The change is visible but unsigned until the buyer approves it.
    assert!(check_scope(root.path(), &slug, &p).is_err());
    approve_scope(
        root.path(),
        &slug,
        "cr-001",
        "buyer-sponsor",
        "Jane",
        "2026-12-08T11:00:00Z",
        &hash,
        Some(&key.0),
        &key.1,
        false,
    )
    .unwrap();
    assert!(check_scope(root.path(), &slug, &p).is_ok());

    let working = read_scope(root.path(), &slug).unwrap();
    assert!(working.in_scope.iter().any(|i| i == "xlsx export"));
}

#[test]
fn portable_buyer_packet_roundtrip() {
    let (root, slug) = setup();
    let operator = test_key();
    let buyer = test_key();
    approve_v1(root.path(), &slug, &operator);

    let request_path = root.path().join("buyer-request.json");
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
    assert_eq!(request.payload.scope_hash, {
        verify_sum_file(&version_dir(root.path(), &slug, "v1").unwrap()).unwrap()
    });

    // The buyer signs with their own key, never the operator's.
    let signed_path = root.path().join("buyer-approval.json");
    let approval = touchstone_core::buyer::sign_request(
        &request,
        &buyer.0,
        &buyer.1,
        "Real Buyer",
        "2026-12-08T12:00:00Z",
        &signed_path,
    )
    .unwrap();
    assert_eq!(approval.role, "buyer");

    let imported = touchstone_core::buyer::import_approval(
        root.path(),
        &slug,
        "v1",
        &approval,
        &buyer.2,
        &buyer.3,
    )
    .unwrap();
    assert!(imported.exists());

    let both = policy(Some(&operator.2), &operator.3, Some(&buyer.2), &buyer.3);
    assert!(check_scope(root.path(), &slug, &both).is_ok());
    let chain = scope_chain(root.path(), &slug, &both).unwrap();
    assert!(buyer_signature_status(&chain, &both).starts_with("PRESENT"));
}

#[test]
fn portable_packet_rejects_tampered_files() {
    let (root, slug) = setup();
    let operator = test_key();
    approve_v1(root.path(), &slug, &operator);
    let request_path = root.path().join("buyer-request.json");
    touchstone_core::buyer::write_request(
        root.path(),
        &slug,
        "v1",
        &operator.0,
        &operator.1,
        &request_path,
    )
    .unwrap();
    let mut request = touchstone_core::buyer::load_request(&request_path).unwrap();
    request
        .payload
        .files
        .brief_md
        .push_str("\n- also build a CRM\n");
    // Editing the payload breaks the operator signature before anything else.
    let err = touchstone_core::buyer::verify_request(&request).unwrap_err();
    assert!(err.contains("signature"), "{}", err);

    // Even a *validly re-signed* packet must fail if its file contents no longer
    // match the embedded SHA256SUMS: the buyer would otherwise sign a scope the
    // operator never froze.
    let mut forged = touchstone_core::buyer::load_request(&request_path).unwrap();
    forged
        .payload
        .files
        .brief_md
        .push_str("\n- also build a CRM\n");
    let bytes = touchstone_core::jsonutil::go_string(&forged.payload).unwrap();
    forged.signature = touchstone_core::keys::sign_bytes(&operator.0, bytes.as_bytes()).unwrap();
    let err = touchstone_core::buyer::verify_request(&forged).unwrap_err();
    assert!(err.contains("SHA256SUMS"), "{}", err);
}

#[test]
fn approval_time_in_the_future_is_rejected() {
    let err = parse_approval_time("2999-01-01T00:00:00Z").unwrap_err();
    assert!(err.contains("future"), "{}", err);

    let (root, slug) = setup();
    let key = test_key();
    let hash = freeze_scope(root.path(), &slug, false).unwrap();
    let err = approve_scope(
        root.path(),
        &slug,
        "v1",
        "buyer-sponsor",
        "Jane Doe",
        "2999-01-01T00:00:00Z",
        &hash,
        Some(&key.0),
        &key.1,
        false,
    )
    .unwrap_err();
    assert!(err.contains("future"), "{}", err);
}

#[test]
fn latest_version_tracks_changes() {
    let (root, slug) = setup();
    assert_eq!(latest_version(root.path(), &slug).unwrap(), "v1");
    let key = test_key();
    approve_v1(root.path(), &slug, &key);
    let p = policy(Some(&key.2), &key.3, None, "");
    change_scope(root.path(), &slug, "Add offline", "buyer asked", &p).unwrap();
    assert_eq!(latest_version(root.path(), &slug).unwrap(), "cr-001");
    let out = change_scope(root.path(), &slug, "Add audit", "owner asked", &p);
    // cr-001 is still unsigned, so a second change must be refused.
    assert!(out.is_err(), "unsigned change should block the next one");
}

#[test]
fn unknown_scope_fields_are_rejected_not_silently_dropped() {
    // Before this, a typo or an unsupported block was dropped on the floor and
    // the scope still froze cleanly, which is the worst possible failure for a
    // document whose only job is to record exactly what was agreed.
    let bad = r#"{
      "outcome": "ship it",
      "in_scope": ["a"],
      "out_of_scope": ["b"],
      "acceptance_checks": [{"id":"AC-01","pass_condition":"it works"}],
      "forbidden_paths": [],
      "definition_of_done": "done",
      "quotation": {"currency": "USD"}
    }"#;
    let err = serde_json::from_str::<Scope>(bad).unwrap_err().to_string();
    assert!(err.contains("unknown field"), "{}", err);

    let bad_check = r#"{
      "outcome": "ship it",
      "in_scope": ["a"],
      "out_of_scope": [],
      "acceptance_checks": [{"id":"AC-01","pass_condition":"it works","owner":"me"}],
      "forbidden_paths": [],
      "definition_of_done": "done"
    }"#;
    let err = serde_json::from_str::<Scope>(bad_check)
        .unwrap_err()
        .to_string();
    assert!(err.contains("unknown field"), "{}", err);
}

#[test]
fn quote_is_rendered_into_the_signed_brief() {
    let (root, slug) = setup();
    let mut scope = good_scope();
    scope.quote = Some(good_quote());
    write_scope(root.path(), &slug, &scope).unwrap();
    let hash = freeze_scope(root.path(), &slug, false).unwrap();

    let dir = version_dir(root.path(), &slug, "v1").unwrap();
    let brief = fs::read_to_string(dir.join("brief.md")).unwrap();
    assert!(brief.contains("## Quote"), "{}", brief);
    assert!(
        brief.contains("| scoped brief | 2 | 450.00 | 900.00 |"),
        "{}",
        brief
    );
    assert!(brief.contains("**1125.00 USD**"), "{}", brief);
    assert!(brief.contains("50% on signature"), "{}", brief);
    assert!(brief.contains("Not included:"), "{}", brief);

    // The price is inside the hash, so a signature covers the money too.
    assert_eq!(hash, verify_sum_file(&dir).unwrap());
}

#[test]
fn changing_the_price_changes_the_hash() {
    let (root_a, slug) = setup();
    let mut a = good_scope();
    a.quote = Some(good_quote());
    write_scope(root_a.path(), &slug, &a).unwrap();
    let hash_a = freeze_scope(root_a.path(), &slug, false).unwrap();

    let (root_b, slug_b) = setup();
    let mut b = good_scope();
    let mut quote = good_quote();
    quote.line_items[0].rate = "500.00".to_string();
    quote.line_items[0].amount = "1000.00".to_string();
    quote.total = "1225.00".to_string();
    b.quote = Some(quote);
    write_scope(root_b.path(), &slug_b, &b).unwrap();
    let hash_b = freeze_scope(root_b.path(), &slug_b, false).unwrap();

    assert_ne!(hash_a, hash_b, "a different price must not share a hash");
}

#[test]
fn quote_arithmetic_is_checked() {
    let (root, slug) = setup();
    let mut scope = good_scope();

    let mut wrong_amount = good_quote();
    wrong_amount.line_items[0].amount = "1000.00".to_string();
    wrong_amount.total = "1225.00".to_string();
    scope.quote = Some(wrong_amount);
    let err = validate_scope(&scope).unwrap_err();
    assert!(err.contains("days x rate"), "{}", err);

    let mut wrong_total = good_quote();
    wrong_total.total = "999.00".to_string();
    scope.quote = Some(wrong_total);
    let err = validate_scope(&scope).unwrap_err();
    assert!(err.contains("line items sum to"), "{}", err);

    let mut bad_currency = good_quote();
    bad_currency.currency = "usd".to_string();
    scope.quote = Some(bad_currency);
    let err = validate_scope(&scope).unwrap_err();
    assert!(err.contains("currency"), "{}", err);

    let mut float_noise = good_quote();
    float_noise.line_items[0].rate = "450.005".to_string();
    scope.quote = Some(float_noise);
    let err = validate_scope(&scope).unwrap_err();
    assert!(err.contains("plain decimal"), "{}", err);

    let _ = (root, slug);
}

#[test]
fn browser_jwk_private_key_is_accepted() {
    // The page downloads buyer.key as a JWK. Before this, handing that file to
    // buyer-sign failed with "missing field algorithm", so a buyer who signed in
    // a browser could not approve a later change with the CLI.
    let dir = TempDir::new("jwk");
    let key = test_key();
    let seed = key.0.to_bytes();
    let public = key.2.to_bytes();
    let path = dir.path().join("buyer.key");

    fs::write(
        &path,
        format!(
            r#"{{"kty":"OKP","crv":"Ed25519","alg":"Ed25519","d":"{}","x":"{}"}}"#,
            b64url(&seed),
            b64url(&public)
        ),
    )
    .unwrap();
    let (loaded, id) = load_private(&path).unwrap();
    assert_eq!(id, key.1, "the JWK must reproduce the same key id");
    assert_eq!(loaded.to_bytes(), seed);

    // A JWK whose x does not match d must be refused, not trusted.
    fs::write(
        &path,
        format!(
            r#"{{"kty":"OKP","crv":"Ed25519","d":"{}","x":"{}"}}"#,
            b64url(&seed),
            b64url(&test_key().2.to_bytes())
        ),
    )
    .unwrap();
    assert!(load_private(&path).is_err());

    // A non-Ed25519 JWK must be refused too.
    fs::write(
        &path,
        format!(
            r#"{{"kty":"OKP","crv":"X25519","d":"{}","x":"{}"}}"#,
            b64url(&seed),
            b64url(&public)
        ),
    )
    .unwrap();
    assert!(load_private(&path).is_err());
}
