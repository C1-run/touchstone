use crate::jsonutil::{hex_decode, hex_encode};
use crate::model::{approval_payload, Approval, KeyPair, PublicKey};
use crate::store::{exists, read_json, write_json};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::fs::File;
use std::io::Read;
use std::path::Path;

fn key_id_for(bytes: &[u8]) -> String {
    let hex = hex_encode(bytes);
    if hex.len() < 16 {
        hex
    } else {
        hex[..16].to_string()
    }
}

pub fn keygen(out: &Path) -> Result<String, String> {
    let mut seed = [0u8; 32];
    let mut urandom = File::open("/dev/urandom").map_err(|e| e.to_string())?;
    urandom.read_exact(&mut seed).map_err(|e| e.to_string())?;
    let signing = SigningKey::from_bytes(&seed);
    let public = signing.verifying_key().to_bytes();
    let id = key_id_for(&public);
    let pair = KeyPair {
        algorithm: "ed25519".to_string(),
        key_id: id.clone(),
        public: hex_encode(&public),
        seed: hex_encode(&seed),
    };
    write_json(out, &pair)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    let public_key = PublicKey {
        algorithm: "ed25519".to_string(),
        key_id: id,
        public: pair.public.clone(),
    };
    let pub_path = PathBuf::from(format!("{}.pub", out.display()));
    write_json(&pub_path, &public_key)?;
    Ok(pub_path.to_string_lossy().to_string())
}

use std::path::PathBuf;

pub fn load_private(path: &Path) -> Result<(SigningKey, String), String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
    // The browser page exports its key as a JWK. Accepting it here means a buyer
    // who signed in a browser can also sign a later change with the CLI, instead
    // of being told their key is the wrong format.
    if text.contains("\"kty\"") {
        return load_private_jwk(&text);
    }
    let pair: KeyPair = serde_json::from_str(&text)
        .map_err(|e| format!("invalid private key {}: {}", path.display(), e))?;
    if pair.algorithm != "ed25519" {
        return Err("unsupported key algorithm".to_string());
    }
    let seed = hex_decode(&pair.seed)?;
    let seed_bytes: [u8; 32] = seed
        .try_into()
        .map_err(|_| "invalid ed25519 seed".to_string())?;
    let signing = SigningKey::from_bytes(&seed_bytes);
    let public = signing.verifying_key().to_bytes();
    if hex_encode(&public) != pair.public {
        return Err("private seed does not match stored public key".to_string());
    }
    let id = if pair.key_id.is_empty() {
        key_id_for(&public)
    } else {
        pair.key_id
    };
    Ok((signing, id))
}

/// base64url without padding, as used by JWK (`-` and `_` instead of `+` `/`).
fn base64url_decode(text: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for ch in text.chars() {
        let value = match ch {
            'A'..='Z' => ch as u32 - 'A' as u32,
            'a'..='z' => ch as u32 - 'a' as u32 + 26,
            '0'..='9' => ch as u32 - '0' as u32 + 52,
            '-' => 62,
            '_' => 63,
            '=' => continue,
            other => return Err(format!("invalid base64url character {:?}", other)),
        };
        buf = (buf << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

fn load_private_jwk(text: &str) -> Result<(SigningKey, String), String> {
    #[derive(serde::Deserialize)]
    struct Jwk {
        kty: String,
        crv: String,
        d: String,
        x: String,
    }
    let jwk: Jwk = serde_json::from_str(text).map_err(|e| format!("invalid JWK: {}", e))?;
    if jwk.kty != "OKP" || jwk.crv != "Ed25519" {
        return Err(format!(
            "JWK must be kty=OKP and crv=Ed25519, got {}/{}",
            jwk.kty, jwk.crv
        ));
    }
    let seed = base64url_decode(&jwk.d)?;
    let seed: [u8; 32] = seed
        .try_into()
        .map_err(|_| "JWK d is not 32 bytes".to_string())?;
    let signing = SigningKey::from_bytes(&seed);
    let public = signing.verifying_key().to_bytes();
    let stated = base64url_decode(&jwk.x)?;
    if stated != public.to_vec() {
        return Err("JWK x does not match the key derived from d".to_string());
    }
    Ok((signing, key_id_for(&public)))
}

pub fn load_public(value: &str) -> Result<(VerifyingKey, String), String> {
    if value.is_empty() {
        return Err("public key required".to_string());
    }
    let path = Path::new(value);
    if exists(path) {
        let key: PublicKey = read_json(path)?;
        if key.algorithm != "ed25519" {
            return Err("unsupported key algorithm".to_string());
        }
        let bytes = hex_decode(&key.public)?;
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "invalid ed25519 public key".to_string())?;
        let verifying = VerifyingKey::from_bytes(&array)
            .map_err(|_| "invalid ed25519 public key".to_string())?;
        let id = if key.key_id.is_empty() {
            key_id_for(&array)
        } else {
            key.key_id
        };
        return Ok((verifying, id));
    }
    let bytes = hex_decode(value.trim())?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "--pubkey must be a .pub file or 64-byte hex string".to_string())?;
    let verifying = VerifyingKey::from_bytes(&array)
        .map_err(|_| "--pubkey must be a .pub file or 64-byte hex string".to_string())?;
    Ok((verifying, key_id_for(&array)))
}

pub fn sign_bytes(signing: &SigningKey, bytes: &[u8]) -> Result<String, String> {
    let signature = signing.sign(bytes);
    Ok(hex_encode(&signature.to_bytes()))
}

pub fn verify_bytes(
    verifying: &VerifyingKey,
    pub_id: &str,
    bytes: &[u8],
    signature_hex: &str,
) -> Result<(), String> {
    if signature_hex.trim().is_empty() {
        return Err("signature is empty".to_string());
    }
    let bytes_sig = hex_decode(signature_hex)?;
    let array: [u8; 64] = bytes_sig
        .try_into()
        .map_err(|_| "invalid signature length".to_string())?;
    let signature = Signature::from_bytes(&array);
    verifying
        .verify(bytes, &signature)
        .map_err(|_| format!("signature does not verify for key {}", pub_id))
}

pub fn sign_approval(
    signing: &SigningKey,
    id: &str,
    approval: &mut Approval,
) -> Result<(), String> {
    approval.key_id = id.to_string();
    let payload = approval_payload(approval);
    let bytes = crate::jsonutil::go_string(&payload).map_err(|e| e.to_string())?;
    let signature = signing.sign(bytes.as_bytes());
    approval.signature = hex_encode(&signature.to_bytes());
    Ok(())
}

pub fn verify_approval(
    verifying: &VerifyingKey,
    pub_id: &str,
    approval: &Approval,
) -> Result<(), String> {
    if !approval.approved {
        return Err(format!(
            "approval for {} is not marked approved",
            approval.version
        ));
    }
    if approval.signature.is_empty() {
        return Err("approval is unsigned".to_string());
    }
    if !approval.key_id.is_empty() && approval.key_id != pub_id {
        return Err(format!(
            "approval key {} does not match pinned key {}",
            approval.key_id, pub_id
        ));
    }
    let bytes = hex_decode(&approval.signature)?;
    let array: [u8; 64] = bytes
        .try_into()
        .map_err(|_| "invalid approval signature".to_string())?;
    let signature = Signature::from_bytes(&array);
    let payload = approval_payload(approval);
    let payload_bytes = crate::jsonutil::go_string(&payload).map_err(|e| e.to_string())?;
    verifying
        .verify(payload_bytes.as_bytes(), &signature)
        .map_err(|_| "approval signature does not verify".to_string())
}

pub fn has_valid_approval(
    approvals: &[Approval],
    hash: &str,
    verifying: Option<&VerifyingKey>,
    pub_id: &str,
    allow_unsigned: bool,
) -> bool {
    approvals.iter().any(|a| {
        if a.hash != hash || !a.approved {
            return false;
        }
        match verifying {
            Some(key) => verify_approval(key, pub_id, a).is_ok(),
            None => allow_unsigned && a.signature.is_empty(),
        }
    })
}

/// The product change driven by the 100-buyer panel: an approval only counts as
/// buyer co-signature if it is explicitly role=buyer and signed by the pinned
/// buyer key. Operator signatures never satisfy this check.
pub fn has_valid_buyer_approval(
    approvals: &[Approval],
    hash: &str,
    buyer: Option<&VerifyingKey>,
    buyer_id: &str,
    allow_unsigned: bool,
) -> bool {
    approvals.iter().any(|a| {
        if a.hash != hash || !a.approved || a.role != "buyer" {
            return false;
        }
        match buyer {
            Some(key) => verify_approval(key, buyer_id, a).is_ok(),
            None => allow_unsigned && a.signature.is_empty(),
        }
    })
}
