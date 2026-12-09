use crate::jsonutil::{go_pretty, go_string, hash_bytes};
use crate::model::{Approval, DecisionRecord, Evidence, InputMode, Intake, Scope};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_INTAKE_FIELD: usize = 4096;
pub const MAX_EVIDENCE_CLAIM: usize = 2048;
pub const MAX_EVIDENCE_SOURCE: usize = 512;
pub const MAX_SCOPE_ITEM: usize = 1024;
pub const MAX_CHECKS: usize = 100;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn engagement_dir(root: &Path, slug: &str) -> PathBuf {
    root.join("touchstone").join(slug)
}

pub fn intake_path(root: &Path, slug: &str) -> PathBuf {
    engagement_dir(root, slug).join("intake.json")
}

pub fn evidence_path(root: &Path, slug: &str) -> PathBuf {
    engagement_dir(root, slug).join("evidence.jsonl")
}

pub fn decision_path(root: &Path, slug: &str) -> PathBuf {
    engagement_dir(root, slug).join("decision.md")
}

pub fn decision_record_path(root: &Path, slug: &str) -> PathBuf {
    engagement_dir(root, slug).join("decision.json")
}

pub fn input_mode_path(root: &Path, slug: &str) -> PathBuf {
    engagement_dir(root, slug).join("input-mode.json")
}

pub fn scope_draft_path(root: &Path, slug: &str) -> PathBuf {
    engagement_dir(root, slug).join("scope.json")
}

pub fn version_dir(root: &Path, slug: &str, version: &str) -> Result<PathBuf, String> {
    if !is_version(version) {
        return Err(format!("invalid version {:?} (use v1 or cr-002)", version));
    }
    if version == "v1" {
        Ok(engagement_dir(root, slug).join("scope").join("v1"))
    } else {
        Ok(engagement_dir(root, slug).join("changes").join(version))
    }
}

pub fn approvals_dir(root: &Path, slug: &str, version: &str) -> Result<PathBuf, String> {
    Ok(version_dir(root, slug, version)?.join("approvals"))
}

pub fn is_version(v: &str) -> bool {
    if v == "v1" {
        return true;
    }
    let Some(rest) = v.strip_prefix("cr-") else {
        return false;
    };
    rest.len() >= 3 && rest.bytes().all(|b| b.is_ascii_digit())
}

pub fn validate_slug(slug: &str) -> Result<(), String> {
    let bytes = slug.as_bytes();
    if bytes.len() < 2 || bytes.len() > 64 {
        return Err("slug must be 2-64 chars: lowercase letters, digits, or hyphens, starting with a letter or digit".to_string());
    }
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err("slug must be 2-64 chars: lowercase letters, digits, or hyphens, starting with a letter or digit".to_string());
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err("slug must be 2-64 chars: lowercase letters, digits, or hyphens, starting with a letter or digit".to_string());
    }
    Ok(())
}

pub fn validate_bounded(field: &str, value: &str, max: usize) -> Result<(), String> {
    if value.len() > max {
        Err(format!("{} exceeds {} bytes", field, max))
    } else {
        Ok(())
    }
}

pub fn exists(path: &Path) -> bool {
    path.exists()
}

fn temp_path(parent: &Path) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    parent.join(format!(
        ".touchstone-{}-{}-{}",
        std::process::id(),
        nanos,
        n
    ))
}

/// Atomic file write via temp-file + rename, matching the Go implementation.
pub fn write_atomic(path: &Path, data: &[u8], perm: u32) -> Result<(), String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let tmp = temp_path(parent);
    let write_result = (|| -> Result<(), String> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        file.write_all(data).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(perm))
                .map_err(|e| e.to_string())?;
        }
        fs::rename(&tmp, path).map_err(|e| e.to_string())?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_result
}

pub fn write_new(path: &Path, data: &[u8]) -> Result<(), String> {
    if exists(path) {
        return Err(format!("refusing to overwrite {}", path.display()));
    }
    write_atomic(path, data, 0o644)
}

pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let mut text = go_pretty(value).map_err(|e| e.to_string())?;
    text.push('\n');
    write_atomic(path, text.as_bytes(), 0o644)
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

pub fn json_line<T: Serialize>(value: &T) -> Result<String, String> {
    go_string(value).map_err(|e| e.to_string())
}

pub fn read_intake(root: &Path, slug: &str) -> Result<Intake, String> {
    read_json(&intake_path(root, slug))
}

pub fn write_intake(root: &Path, intake: &Intake) -> Result<(), String> {
    write_json(&intake_path(root, &intake.slug), intake)
}

pub fn read_evidence(root: &Path, slug: &str) -> Result<Vec<Evidence>, String> {
    let path = evidence_path(root, slug);
    let file = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.to_string()),
    };
    let mut out = Vec::new();
    for (index, line) in BufReader::new(file).lines().enumerate() {
        let line = line.map_err(|e| e.to_string())?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let evidence: Evidence = serde_json::from_str(trimmed)
            .map_err(|e| format!("evidence line {}: {}", index + 1, e))?;
        out.push(evidence);
    }
    Ok(out)
}

pub fn append_evidence(root: &Path, slug: &str, evidence: &Evidence) -> Result<(), String> {
    fs::create_dir_all(engagement_dir(root, slug)).map_err(|e| e.to_string())?;
    let line = json_line(evidence)?;
    let mut file = OpenOptions::new()
        .append(true)
        .create(true)
        .open(evidence_path(root, slug))
        .map_err(|e| e.to_string())?;
    writeln!(file, "{}", line).map_err(|e| e.to_string())
}

pub fn read_scope(root: &Path, slug: &str) -> Result<Scope, String> {
    read_json(&scope_draft_path(root, slug))
}

pub fn write_scope(root: &Path, slug: &str, scope: &Scope) -> Result<(), String> {
    write_json(&scope_draft_path(root, slug), scope)
}

pub fn read_input_mode(root: &Path, slug: &str) -> Result<InputMode, String> {
    let path = input_mode_path(root, slug);
    if !exists(&path) {
        return Ok(InputMode {
            slug: slug.to_string(),
            mode: "manual".to_string(),
            ..InputMode::default()
        });
    }
    read_json(&path)
}

pub fn write_input_mode(root: &Path, slug: &str, mode: &InputMode) -> Result<(), String> {
    write_json(&input_mode_path(root, slug), mode)
}

pub fn read_decision_record(root: &Path, slug: &str) -> Result<DecisionRecord, String> {
    read_json(&decision_record_path(root, slug))
}

pub fn write_decision_record(
    root: &Path,
    slug: &str,
    record: &DecisionRecord,
) -> Result<(), String> {
    write_json(&decision_record_path(root, slug), record)
}

pub fn read_decision(root: &Path, slug: &str) -> Result<String, String> {
    let text = fs::read_to_string(decision_path(root, slug)).map_err(|e| e.to_string())?;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("Verdict: ") {
            return Ok(v.trim().to_string());
        }
    }
    Err("decision.md has no Verdict: line".to_string())
}

pub fn hash_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    Ok(hash_bytes(&bytes))
}

pub fn write_sum_file(dir: &Path, files: &[&str]) -> Result<String, String> {
    let mut rows: Vec<(String, String)> = Vec::with_capacity(files.len());
    for name in files {
        rows.push((hash_file(&dir.join(name))?, (*name).to_string()));
    }
    rows.sort_by(|a, b| a.1.cmp(&b.1));
    let mut text = String::new();
    for (hash, name) in rows {
        text.push_str(&format!("{}  {}\n", hash, name));
    }
    write_atomic(&dir.join("SHA256SUMS"), text.as_bytes(), 0o644)?;
    Ok(hash_bytes(text.as_bytes()))
}

pub fn verify_sum_file(dir: &Path) -> Result<String, String> {
    let bytes = fs::read(dir.join("SHA256SUMS")).map_err(|e| e.to_string())?;
    let text = String::from_utf8(bytes.clone()).map_err(|e| e.to_string())?;
    for line in text.trim().lines() {
        if line.is_empty() {
            continue;
        }
        let Some((hash, name)) = line.split_once("  ") else {
            return Err(format!("bad SHA256SUMS line: {:?}", line));
        };
        let got = hash_file(&dir.join(name))?;
        if got != hash {
            return Err(format!("hash mismatch for {}", name));
        }
    }
    Ok(hash_bytes(&bytes))
}

pub fn list_approvals(root: &Path, slug: &str, version: &str) -> Result<Vec<Approval>, String> {
    let dir = approvals_dir(root, slug, version)?;
    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err.to_string()),
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if !path.is_file() || path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        out.push(read_json::<Approval>(&path)?);
    }
    out.sort_by(|a, b| a.at.cmp(&b.at).then(a.name.cmp(&b.name)));
    Ok(out)
}

pub fn safe_token(value: &str) -> String {
    let mut out = String::new();
    let mut dash = false;
    for ch in value.to_lowercase().chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            if dash && !out.is_empty() {
                out.push('-');
            }
            out.push(ch);
            dash = false;
        } else {
            dash = true;
        }
    }
    if out.is_empty() {
        "unnamed".to_string()
    } else {
        out
    }
}

fn is_leap_year(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

pub fn valid_date(value: &str) -> bool {
    if value.len() != 10 || value.as_bytes()[4] != b'-' || value.as_bytes()[7] != b'-' {
        return false;
    }
    let Ok(year) = value[0..4].parse::<i64>() else {
        return false;
    };
    let Ok(month) = value[5..7].parse::<i64>() else {
        return false;
    };
    let Ok(day) = value[8..10].parse::<i64>() else {
        return false;
    };
    (1..=12).contains(&month) && day >= 1 && day <= days_in_month(year, month)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn format_utc(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let rem = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year,
        month,
        day,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

pub fn now_rfc3339() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    format_utc(seconds)
}

fn parse_rfc3339(value: &str) -> Result<i64, String> {
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err("--at must be RFC3339 (e.g. 2026-12-08T10:00:00Z)".to_string());
    }
    let date_part = &value[0..10];
    if !valid_date(date_part) {
        return Err("--at must be RFC3339 (e.g. 2026-12-08T10:00:00Z)".to_string());
    }
    let year: i64 = value[0..4]
        .parse()
        .map_err(|_| "invalid year".to_string())?;
    let month: i64 = value[5..7]
        .parse()
        .map_err(|_| "invalid month".to_string())?;
    let day: i64 = value[8..10]
        .parse()
        .map_err(|_| "invalid day".to_string())?;
    let hour: i64 = value[11..13]
        .parse()
        .map_err(|_| "invalid hour".to_string())?;
    let minute: i64 = value[14..16]
        .parse()
        .map_err(|_| "invalid minute".to_string())?;
    let second: i64 = value[17..19]
        .parse()
        .map_err(|_| "invalid second".to_string())?;
    if hour > 23 || minute > 59 || second > 59 {
        return Err("--at must be RFC3339 (e.g. 2026-12-08T10:00:00Z)".to_string());
    }
    let mut idx = 19;
    if bytes.get(idx) == Some(&b'.') {
        idx += 1;
        let start = idx;
        while bytes.get(idx).is_some_and(|b| b.is_ascii_digit()) {
            idx += 1;
        }
        if idx == start {
            return Err("--at must be RFC3339 (e.g. 2026-12-08T10:00:00Z)".to_string());
        }
    }
    let offset_seconds = match bytes.get(idx) {
        Some(b'Z') if idx + 1 == bytes.len() => 0,
        Some(b'+') | Some(b'-') if idx + 6 == bytes.len() => {
            let sign = if bytes[idx] == b'+' { 1 } else { -1 };
            if bytes[idx + 3] != b':' {
                return Err("--at must be RFC3339 (e.g. 2026-12-08T10:00:00Z)".to_string());
            }
            let oh: i64 = value[idx + 1..idx + 3]
                .parse()
                .map_err(|_| "invalid offset".to_string())?;
            let om: i64 = value[idx + 4..idx + 6]
                .parse()
                .map_err(|_| "invalid offset".to_string())?;
            if oh > 23 || om > 59 {
                return Err("--at must be RFC3339 (e.g. 2026-12-08T10:00:00Z)".to_string());
            }
            sign * (oh * 3600 + om * 60)
        }
        _ => return Err("--at must be RFC3339 (e.g. 2026-12-08T10:00:00Z)".to_string()),
    };
    let days = days_from_civil(year, month, day);
    Ok(days * 86_400 + hour * 3600 + minute * 60 + second - offset_seconds)
}

pub fn parse_time_or_now(value: &str) -> Result<String, String> {
    if value.is_empty() {
        Ok(now_rfc3339())
    } else {
        Ok(format_utc(parse_rfc3339(value)?))
    }
}

pub fn parse_approval_time(value: &str) -> Result<String, String> {
    let out = parse_time_or_now(value)?;
    let seconds = parse_rfc3339(&out)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    if seconds > now + 60 {
        return Err("--at cannot be in the future".to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_validation() {
        assert!(validate_slug("acme").is_ok());
        assert!(validate_slug("panel-100").is_ok());
        assert!(validate_slug("A").is_err());
        assert!(validate_slug("-bad").is_err());
    }

    #[test]
    fn rfc3339_conversion() {
        assert_eq!(
            parse_time_or_now("2026-12-08T21:20:00+08:00").unwrap(),
            "2026-12-08T13:20:00Z"
        );
        assert_eq!(
            parse_time_or_now("2026-12-08T13:20:00Z").unwrap(),
            "2026-12-08T13:20:00Z"
        );
        assert!(parse_time_or_now("not-a-time").is_err());
    }

    #[test]
    fn date_validation() {
        assert!(valid_date("2026-12-08"));
        assert!(!valid_date("2026-02-30"));
    }
}
