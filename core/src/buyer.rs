use crate::jsonutil::{go_string, hash_bytes, hex_encode};
use crate::keys::{load_private, load_public, sign_bytes, verify_approval, verify_bytes};
use crate::model::{Approval, BuyerRequest, BuyerRequestFiles, BuyerRequestPayload};
use crate::scope::{check_scope, VerifyPolicy};
use crate::store::*;
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::fs;
use std::path::{Path, PathBuf};

fn files_from_version(dir: &Path) -> Result<BuyerRequestFiles, String> {
    let read = |name: &str| {
        fs::read_to_string(dir.join(name)).map_err(|e| format!("cannot read {}: {}", name, e))
    };
    Ok(BuyerRequestFiles {
        brief_md: read("brief.md")?,
        acceptance_yaml: read("acceptance.yaml")?,
        forbidden_paths: read("forbidden.paths")?,
        sha256sums: read("SHA256SUMS")?,
    })
}

fn recompute_scope_hash(files: &BuyerRequestFiles) -> Result<String, String> {
    let mut rows = vec![
        (
            hash_bytes(files.acceptance_yaml.as_bytes()),
            "acceptance.yaml",
        ),
        (hash_bytes(files.brief_md.as_bytes()), "brief.md"),
        (
            hash_bytes(files.forbidden_paths.as_bytes()),
            "forbidden.paths",
        ),
    ];
    rows.sort_by(|a, b| a.1.cmp(b.1));
    let mut text = String::new();
    for (hash, name) in rows {
        text.push_str(&format!("{}  {}\n", hash, name));
    }
    if text != files.sha256sums {
        return Err("buyer request files do not match SHA256SUMS".to_string());
    }
    Ok(hash_bytes(text.as_bytes()))
}

pub fn write_request(
    root: &Path,
    slug: &str,
    version: &str,
    signing: &SigningKey,
    key_id: &str,
    out: &Path,
) -> Result<(), String> {
    let policy = VerifyPolicy {
        operator: Some(&signing.verifying_key()),
        operator_id: key_id,
        buyer: None,
        buyer_id: "",
        allow_unsigned: false,
    };
    check_scope(root, slug, &policy)?;
    let dir = version_dir(root, slug, version)?;
    let scope_hash = verify_sum_file(&dir)?;
    let payload = BuyerRequestPayload {
        kind: "touchstone-buyer-request-v1".to_string(),
        slug: slug.to_string(),
        version: version.to_string(),
        scope_hash,
        operator_key_id: key_id.to_string(),
        operator_public: hex_encode(&signing.verifying_key().to_bytes()),
        files: files_from_version(&dir)?,
    };
    let bytes = go_string(&payload).map_err(|e| e.to_string())?;
    let signature = sign_bytes(signing, bytes.as_bytes())?;
    let request = BuyerRequest { payload, signature };
    write_json(out, &request)
}

pub fn verify_request(request: &BuyerRequest) -> Result<(VerifyingKey, String), String> {
    if request.payload.kind != "touchstone-buyer-request-v1" {
        return Err("unknown buyer request kind".to_string());
    }
    let (operator, operator_id) = load_public(&request.payload.operator_public)?;
    if operator_id != request.payload.operator_key_id {
        return Err("buyer request operator key id does not match public key".to_string());
    }
    let bytes = go_string(&request.payload).map_err(|e| e.to_string())?;
    verify_bytes(
        &operator,
        &operator_id,
        bytes.as_bytes(),
        &request.signature,
    )?;
    let computed = recompute_scope_hash(&request.payload.files)?;
    if computed != request.payload.scope_hash {
        return Err(format!(
            "buyer request scope hash {} does not match files {}",
            request.payload.scope_hash, computed
        ));
    }
    Ok((operator, operator_id))
}

pub fn sign_request(
    request: &BuyerRequest,
    signing: &SigningKey,
    key_id: &str,
    name: &str,
    at: &str,
    out: &Path,
) -> Result<Approval, String> {
    verify_request(request)?;
    if name.trim().is_empty() {
        return Err("buyer name is required".to_string());
    }
    validate_bounded("name", name, 128)?;
    let mut approval = Approval {
        slug: request.payload.slug.clone(),
        version: request.payload.version.clone(),
        hash: request.payload.scope_hash.clone(),
        role: "buyer".to_string(),
        name: name.to_string(),
        at: parse_approval_time(at)?,
        approved: true,
        key_id: key_id.to_string(),
        signature: String::new(),
    };
    crate::keys::sign_approval(signing, key_id, &mut approval)?;
    write_json(out, &approval)?;
    Ok(approval)
}

pub fn import_approval(
    root: &Path,
    slug: &str,
    version: &str,
    approval: &Approval,
    buyer: &VerifyingKey,
    buyer_id: &str,
) -> Result<PathBuf, String> {
    if approval.slug != slug || approval.version != version {
        return Err(format!(
            "approval is for {}/{}; expected {}/{}",
            approval.slug, approval.version, slug, version
        ));
    }
    if approval.role != "buyer" {
        return Err("imported approval must have role=buyer".to_string());
    }
    let dir = version_dir(root, slug, version)?;
    let current = verify_sum_file(&dir)?;
    if approval.hash != current {
        return Err(format!(
            "buyer approval hash {} does not match current scope hash {}",
            approval.hash, current
        ));
    }
    verify_approval(buyer, buyer_id, approval)?;
    let stamp = approval.at.replace([':', '.'], "-");
    let filename = format!(
        "{}-buyer-imported-{}.json",
        stamp,
        safe_token(&approval.name)
    );
    let path = approvals_dir(root, slug, version)?.join(filename);
    write_json(&path, approval)?;
    Ok(path)
}

pub fn load_request(path: &Path) -> Result<BuyerRequest, String> {
    read_json(path)
}

pub fn load_approval(path: &Path) -> Result<Approval, String> {
    let _ = load_private;
    read_json(path)
}

const PAGE_TEMPLATE: &str = include_str!("../assets/buyer-approve.html");
const PAGE_SCRIPT: &str = include_str!("../assets/buyer-sign.js");

/// Render a single self-contained HTML page that lets the buyer verify the
/// packet and sign it in a browser. The packet must already verify: shipping a
/// page built from an unverified packet would show the buyer a scope the
/// operator never signed.
pub fn render_page(request: &BuyerRequest) -> Result<String, String> {
    verify_request(request)?;
    let json = go_string(request).map_err(|e| e.to_string())?;
    // `<` never appears outside a JSON string here, so escaping it keeps the
    // JSON valid and makes a literal `</script>` impossible.
    let json = json.replace('<', "\\u003c");
    Ok(PAGE_TEMPLATE
        .replace("__TOUCHSTONE_REQUEST__", &json)
        .replace("__TOUCHSTONE_JS__", PAGE_SCRIPT))
}
