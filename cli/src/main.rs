use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::from_str;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use touchstone_core::keys::{keygen, load_private, load_public};
#[allow(unused_imports)]
use touchstone_core::model::{AgentInput, Evidence, Intake};
use touchstone_core::scope::{
    approve_scope, change_scope_with, check_scope, freeze_scope, latest_version, VerifyPolicy,
};
use touchstone_core::store::*;

const USAGE_HEAD: &str = r#"touchstone — freeze a scope, sign it, let the buyer co-sign it

Usage:
"#;

const USAGE_OPEN_CMDS: &str = r#"  touchstone init <slug>                          create an engagement scaffold
  touchstone intake <slug> [flags]                set or print the intake frame
  touchstone evidence add <slug> [flags]          append a dated evidence item
  touchstone evidence list <slug>                 list evidence
  touchstone prescreen <slug>                     write decision.json (deterministic)
  touchstone scope init <slug>                    write scope.json from the intake outcome
  touchstone scope freeze <slug> [--no-prescreen]  freeze scope/v1 and print its hash
  touchstone keygen --out <path>                  create an Ed25519 keypair
  touchstone approve <slug> --key --role --name   sign an approval for the scope hash
  touchstone change <slug> --title --reason [--scope-file <path>]
                                                  create a new CR version
  touchstone buyer-request <slug> --key --out     create a portable buyer signing packet
  touchstone buyer-sign --request --key --name --out [--at <rfc3339>]
                                                  sign a buyer packet on the buyer's machine
  touchstone import-approval <slug> --file --pubkey
                                                  import a portable buyer approval
  touchstone buyer-page --request <path> --out <path>
                                                  write an offline page the buyer can sign in
  touchstone check <slug> --pubkey [--buyer-pubkey]
                                                  verify hashes, chain, signatures
"#;

const USAGE_TAIL: &str = r#"
Every command accepts --root <dir> (default "."). check requires a pinned public
key unless --allow-unsigned is explicitly passed for a rehearsal. --buyer-pubkey
enforces a real role=buyer co-signature. Touchstone does not run code, deploy,
or contact an LLM."#;

fn usage() -> String {
    let mut out = String::from(USAGE_HEAD);
    out.push_str(USAGE_OPEN_CMDS);
    out.push_str(USAGE_TAIL);
    out
}

#[derive(Debug, Default)]
struct Parsed {
    positional: Vec<String>,
    flags: HashMap<String, String>,
    bools: HashSet<String>,
}

fn parse(args: &[String], value_flags: &[&str], bool_flags: &[&str]) -> Result<Parsed, String> {
    let value_names: HashSet<&str> = value_flags.iter().copied().collect();
    let bool_names: HashSet<&str> = bool_flags.iter().copied().collect();
    let mut parsed = Parsed::default();
    let mut index = 0usize;
    while index < args.len() {
        let arg = &args[index];
        if !arg.starts_with("--") {
            parsed.positional.push(arg.clone());
            index += 1;
            continue;
        }
        let body = &arg[2..];
        let (name, inline_value) = match body.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (body, None),
        };
        if bool_names.contains(name) {
            let value = match inline_value {
                None => true,
                Some(v) => match v.as_str() {
                    "true" | "1" => true,
                    "false" | "0" | "" => false,
                    _ => return Err(format!("--{} expects a boolean", name)),
                },
            };
            if value {
                parsed.bools.insert(name.to_string());
            }
            index += 1;
            continue;
        }
        if !value_names.contains(name) {
            return Err(format!("unknown flag --{}", name));
        }
        let value = if let Some(v) = inline_value {
            v
        } else {
            index += 1;
            args.get(index)
                .ok_or_else(|| format!("--{} requires a value", name))?
                .clone()
        };
        parsed.flags.insert(name.to_string(), value);
        index += 1;
    }
    Ok(parsed)
}

fn flag<'a>(p: &'a Parsed, name: &str) -> Option<&'a str> {
    p.flags.get(name).map(|v| v.as_str())
}

fn bool_flag(p: &Parsed, name: &str) -> bool {
    p.bools.contains(name)
}

#[allow(dead_code)]
fn int_flag(p: &Parsed, name: &str, default: i32) -> Result<i32, String> {
    match flag(p, name) {
        None => Ok(default),
        Some(v) => v
            .parse::<i32>()
            .map_err(|_| format!("--{} must be an integer", name)),
    }
}

fn single_slug(p: &Parsed) -> Result<String, String> {
    if p.positional.len() != 1 {
        return Err("expected exactly one <slug>".to_string());
    }
    validate_slug(&p.positional[0])?;
    Ok(p.positional[0].clone())
}

fn root_path(p: &Parsed) -> PathBuf {
    PathBuf::from(flag(p, "root").unwrap_or("."))
}

struct LoadedKeys {
    operator: Option<VerifyingKey>,
    operator_id: String,
    buyer: Option<VerifyingKey>,
    buyer_id: String,
}

impl LoadedKeys {
    fn policy(&self, allow_unsigned: bool) -> VerifyPolicy<'_> {
        VerifyPolicy {
            operator: self.operator.as_ref(),
            operator_id: &self.operator_id,
            buyer: self.buyer.as_ref(),
            buyer_id: &self.buyer_id,
            allow_unsigned,
        }
    }
}

fn load_keys(p: &Parsed, allow_unsigned: bool) -> Result<LoadedKeys, String> {
    let (operator, operator_id) = match flag(p, "pubkey") {
        Some(value) => {
            let (key, id) = load_public(value)?;
            (Some(key), id)
        }
        None if allow_unsigned => (None, String::new()),
        None => {
            let (key, id) = load_public("")?;
            (Some(key), id)
        }
    };
    let (buyer, buyer_id) = match flag(p, "buyer-pubkey") {
        Some(value) => {
            let (key, id) = load_public(value)?;
            (Some(key), id)
        }
        None => (None, String::new()),
    };
    Ok(LoadedKeys {
        operator,
        operator_id,
        buyer,
        buyer_id,
    })
}

fn cmd_init(args: &[String]) -> Result<(), String> {
    let parsed = parse(args, &["root"], &[])?;
    let slug = single_slug(&parsed)?;
    let root = root_path(&parsed);
    let dir = engagement_dir(&root, &slug);
    if exists(&dir) {
        return Err(format!("{} already exists", dir.display()));
    }
    let intake = Intake {
        slug: slug.clone(),
        ..Intake::default()
    };
    write_intake(&root, &intake)?;
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    write_atomic(&evidence_path(&root, &slug), b"", 0o644)?;
    let notes = "# Engagement scaffold\n\n1. Edit intake.json.\n2. Add dated evidence with 'touchstone evidence add'.\n3. Run 'touchstone prescreen'.\n4. Run 'touchstone scope init', then edit scope.json.\n5. Freeze, approve, check, then handoff.\n\nNever put secrets or buyer source code here.\n";
    write_atomic(&dir.join("NOTES.md"), notes.as_bytes(), 0o644)
}

fn cmd_intake(args: &[String]) -> Result<(), String> {
    let parsed = parse(
        args,
        &[
            "root",
            "buyer",
            "problem",
            "workaround",
            "fatal-assumption",
            "outcome",
            "confidence",
        ],
        &["kill"],
    )?;
    let slug = single_slug(&parsed)?;
    let root = root_path(&parsed);
    let mut intake = read_intake(&root, &slug)?;
    if let Some(v) = flag(&parsed, "buyer") {
        intake.buyer = v.to_string();
    }
    if let Some(v) = flag(&parsed, "problem") {
        intake.problem = v.to_string();
    }
    if let Some(v) = flag(&parsed, "workaround") {
        intake.workaround = v.to_string();
    }
    if let Some(v) = flag(&parsed, "fatal-assumption") {
        intake.fatal_assumption = v.to_string();
    }
    if let Some(v) = flag(&parsed, "outcome") {
        intake.outcome = v.to_string();
    }
    intake.confidence = int_flag(&parsed, "confidence", intake.confidence)?;
    if bool_flag(&parsed, "kill") {
        intake.kill = true;
    }
    if !(0..=5).contains(&intake.confidence) {
        return Err("confidence must be 0-5".to_string());
    }
    for (name, value) in [
        ("buyer", &intake.buyer),
        ("problem", &intake.problem),
        ("workaround", &intake.workaround),
        ("fatal_assumption", &intake.fatal_assumption),
        ("outcome", &intake.outcome),
    ] {
        validate_bounded(name, value, MAX_INTAKE_FIELD)?;
    }
    let updated = parsed.flags.keys().any(|k| k != "root")
        || parsed
            .bools
            .iter()
            .any(|k| k != "kill" || bool_flag(&parsed, "kill"));
    if !updated {
        print!(
            "{}",
            fs::read_to_string(intake_path(&root, &slug)).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    write_intake(&root, &intake)
}

fn cmd_evidence(args: &[String]) -> Result<(), String> {
    let action = args
        .first()
        .ok_or_else(|| "usage: touchstone evidence add|list ...".to_string())?;
    match action.as_str() {
        "add" => {
            let parsed = parse(
                &args[1..],
                &["root", "claim", "source", "date", "stance", "confidence"],
                &["kills-assumption"],
            )?;
            let slug = single_slug(&parsed)?;
            let root = root_path(&parsed);
            let claim = flag(&parsed, "claim").unwrap_or("").to_string();
            let source = flag(&parsed, "source").unwrap_or("").to_string();
            let date = flag(&parsed, "date").unwrap_or("").to_string();
            let stance = flag(&parsed, "stance").unwrap_or("unknown").to_string();
            if claim.trim().is_empty() || source.trim().is_empty() {
                return Err("--claim and --source are required".to_string());
            }
            validate_bounded("claim", &claim, MAX_EVIDENCE_CLAIM)?;
            validate_bounded("source", &source, MAX_EVIDENCE_SOURCE)?;
            if !valid_date(&date) {
                return Err("--date must be YYYY-MM-DD".to_string());
            }
            if !matches!(stance.as_str(), "supports" | "opposes" | "unknown") {
                return Err("--stance must be supports, opposes, or unknown".to_string());
            }
            let confidence = int_flag(&parsed, "confidence", 0)?;
            if !(0..=3).contains(&confidence) {
                return Err("--confidence must be 0-3".to_string());
            }
            append_evidence(
                &root,
                &slug,
                &Evidence {
                    claim,
                    source,
                    date,
                    stance,
                    confidence,
                    kills_assumption: bool_flag(&parsed, "kills-assumption"),
                },
            )
        }
        "list" => {
            let parsed = parse(&args[1..], &["root"], &[])?;
            let slug = single_slug(&parsed)?;
            let root = root_path(&parsed);
            for evidence in read_evidence(&root, &slug)? {
                println!("{}", json_line(&evidence)?);
            }
            Ok(())
        }
        other => Err(format!("unknown evidence action {:?}", other)),
    }
}

fn cmd_prescreen(args: &[String]) -> Result<(), String> {
    let parsed = parse(args, &["root"], &[])?;
    let slug = single_slug(&parsed)?;
    let root = root_path(&parsed);
    let intake = read_intake(&root, &slug)?;
    let evidence = read_evidence(&root, &slug)?;
    let decision = touchstone_core::prescreen::prescreen(&intake, &evidence);
    let record = touchstone_core::prescreen::record(&slug, &intake, &evidence, &decision);
    write_decision_record(&root, &slug, &record)?;
    write_atomic(
        &decision_path(&root, &slug),
        touchstone_core::prescreen::render_decision(&slug, &intake, &evidence, &decision)
            .as_bytes(),
        0o644,
    )?;
    println!("{}", decision.verdict);
    for question in &decision.blocking_questions {
        println!("  - {}", question);
    }
    Ok(())
}

fn cmd_scope(args: &[String]) -> Result<(), String> {
    let action = args
        .first()
        .ok_or_else(|| "usage: touchstone scope init|freeze <slug>".to_string())?;
    match action.as_str() {
        "init" => {
            let parsed = parse(&args[1..], &["root"], &["force"])?;
            let slug = single_slug(&parsed)?;
            let root = root_path(&parsed);
            if exists(&scope_draft_path(&root, &slug)) && !bool_flag(&parsed, "force") {
                return Err("scope.json exists; use --force to overwrite".to_string());
            }
            let intake = read_intake(&root, &slug)?;
            write_scope(
                &root,
                &slug,
                &touchstone_core::model::Scope::empty(&intake.outcome),
            )
        }
        "freeze" => {
            let parsed = parse(&args[1..], &["root"], &["no-prescreen"])?;
            let slug = single_slug(&parsed)?;
            let root = root_path(&parsed);
            println!(
                "{}",
                freeze_scope(&root, &slug, bool_flag(&parsed, "no-prescreen"))?
            );
            Ok(())
        }
        other => Err(format!("unknown scope action {:?}", other)),
    }
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let parsed = parse(args, &["out"], &[])?;
    let out = flag(&parsed, "out").unwrap_or("").to_string();
    if out.trim().is_empty() {
        return Err("--out is required".to_string());
    }
    println!("{}", keygen(Path::new(&out))?);
    Ok(())
}

fn cmd_approve(args: &[String]) -> Result<(), String> {
    let parsed = parse(
        args,
        &["root", "key", "role", "name", "hash", "version", "at"],
        &["allow-unsigned"],
    )?;
    let slug = single_slug(&parsed)?;
    let root = root_path(&parsed);
    let allow_unsigned = bool_flag(&parsed, "allow-unsigned");
    let signing: Option<(SigningKey, String)> = match flag(&parsed, "key") {
        Some(path) => Some(load_private(Path::new(path))?),
        None if allow_unsigned => None,
        None => {
            return Err("--key is required (or pass --allow-unsigned for a rehearsal)".to_string())
        }
    };
    let version = match flag(&parsed, "version") {
        Some(v) => v.to_string(),
        None => latest_version(&root, &slug)?,
    };
    let approval = approve_scope(
        &root,
        &slug,
        &version,
        flag(&parsed, "role").unwrap_or(""),
        flag(&parsed, "name").unwrap_or(""),
        flag(&parsed, "at").unwrap_or(""),
        flag(&parsed, "hash").unwrap_or(""),
        signing.as_ref().map(|(k, _)| k),
        signing.as_ref().map(|(_, id)| id.as_str()).unwrap_or(""),
        allow_unsigned,
    )?;
    println!(
        "{} approved {} {}",
        approval.name, approval.version, approval.hash
    );
    Ok(())
}

fn cmd_buyer_request(args: &[String]) -> Result<(), String> {
    let parsed = parse(args, &["root", "key", "out", "version"], &[])?;
    let slug = single_slug(&parsed)?;
    let root = root_path(&parsed);
    let key_path = flag(&parsed, "key").ok_or("--key is required")?;
    let out = flag(&parsed, "out").ok_or("--out is required")?;
    let (signing, key_id) = load_private(Path::new(key_path))?;
    let version = match flag(&parsed, "version") {
        Some(v) => v.to_string(),
        None => latest_version(&root, &slug)?,
    };
    let path = Path::new(out);
    touchstone_core::buyer::write_request(&root, &slug, &version, &signing, &key_id, path)?;
    println!("{}", path.display());
    Ok(())
}

fn cmd_buyer_sign(args: &[String]) -> Result<(), String> {
    let parsed = parse(args, &["request", "key", "name", "at", "out"], &[])?;
    let request_path = flag(&parsed, "request").ok_or("--request is required")?;
    let key_path = flag(&parsed, "key").ok_or("--key is required")?;
    let name = flag(&parsed, "name").ok_or("--name is required")?;
    let out = flag(&parsed, "out").ok_or("--out is required")?;
    let at = flag(&parsed, "at").unwrap_or("");
    let request = touchstone_core::buyer::load_request(Path::new(request_path))?;
    let (signing, key_id) = load_private(Path::new(key_path))?;
    let approval = touchstone_core::buyer::sign_request(
        &request,
        &signing,
        &key_id,
        name,
        at,
        Path::new(out),
    )?;
    println!(
        "buyer approved {} {} {}",
        approval.version, approval.hash, key_id
    );
    Ok(())
}

fn cmd_import_approval(args: &[String]) -> Result<(), String> {
    let parsed = parse(args, &["root", "file", "pubkey", "version"], &[])?;
    let slug = single_slug(&parsed)?;
    let root = root_path(&parsed);
    let file = flag(&parsed, "file").ok_or("--file is required")?;
    let pubkey = flag(&parsed, "pubkey").ok_or("--pubkey is required")?;
    let approval = touchstone_core::buyer::load_approval(Path::new(file))?;
    let version = match flag(&parsed, "version") {
        Some(v) => v.to_string(),
        None => approval.version.clone(),
    };
    let (buyer, buyer_id) = load_public(pubkey)?;
    let path = touchstone_core::buyer::import_approval(
        &root, &slug, &version, &approval, &buyer, &buyer_id,
    )?;
    println!("{}", path.display());
    Ok(())
}

fn cmd_change(args: &[String]) -> Result<(), String> {
    let parsed = parse(
        args,
        &[
            "root",
            "title",
            "reason",
            "pubkey",
            "buyer-pubkey",
            "scope-file",
        ],
        &["allow-unsigned"],
    )?;
    let slug = single_slug(&parsed)?;
    let root = root_path(&parsed);
    let title = flag(&parsed, "title").unwrap_or("").to_string();
    let reason = flag(&parsed, "reason").unwrap_or("").to_string();
    if title.trim().is_empty() || reason.trim().is_empty() {
        return Err("--title and --reason are required".to_string());
    }
    let keys = load_keys(&parsed, bool_flag(&parsed, "allow-unsigned"))?;
    let policy = keys.policy(bool_flag(&parsed, "allow-unsigned"));
    // A change request with no new scope content would only differ from its
    // parent by the version label and the chain link. The title and reason live
    // in proposal.md, which is not hashed, so the buyer would be signing an
    // empty change. Refuse it at the tool boundary; the protocol itself does
    // not forbid such a version, but this CLI will not produce one.
    let path = flag(&parsed, "scope-file").ok_or_else(|| {
        "--scope-file is required: a change request must carry the new scope content".to_string()
    })?;
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let scope: touchstone_core::model::Scope =
        from_str(&text).map_err(|e| format!("invalid scope JSON: {}", e))?;
    let out = change_scope_with(&root, &slug, &title, &reason, &policy, Some(&scope))?;
    println!("{}", out);
    Ok(())
}

fn cmd_check(args: &[String]) -> Result<(), String> {
    let parsed = parse(
        args,
        &["root", "pubkey", "buyer-pubkey"],
        &["allow-unsigned"],
    )?;
    let slug = single_slug(&parsed)?;
    let root = root_path(&parsed);
    let keys = load_keys(&parsed, bool_flag(&parsed, "allow-unsigned"))?;
    let policy = keys.policy(bool_flag(&parsed, "allow-unsigned"));
    let lines = check_scope(&root, &slug, &policy)?;
    for line in &lines {
        println!("{}", line);
    }
    println!("PASS");
    Ok(())
}

fn cmd_buyer_page(args: &[String]) -> Result<(), String> {
    let parsed = parse(args, &["request", "out"], &[])?;
    let request_path = flag(&parsed, "request").ok_or("--request is required")?;
    let out = flag(&parsed, "out").ok_or("--out is required")?;
    let request = touchstone_core::buyer::load_request(Path::new(request_path))?;
    let html = touchstone::page::render_page(&request)?;
    write_atomic(Path::new(out), html.as_bytes(), 0o644)?;
    println!("{}", out);
    Ok(())
}

fn dispatch(args: &[String]) -> Result<(), String> {
    if args.is_empty() || matches!(args[0].as_str(), "help" | "-h" | "--help") {
        println!("{}", usage());
        return Ok(());
    }
    match args[0].as_str() {
        "init" => cmd_init(&args[1..]),
        "intake" => cmd_intake(&args[1..]),
        "evidence" => cmd_evidence(&args[1..]),
        "prescreen" => cmd_prescreen(&args[1..]),
        "scope" => cmd_scope(&args[1..]),
        "keygen" => cmd_keygen(&args[1..]),
        "approve" => cmd_approve(&args[1..]),
        "change" => cmd_change(&args[1..]),
        "buyer-request" => cmd_buyer_request(&args[1..]),
        "buyer-sign" => cmd_buyer_sign(&args[1..]),
        "import-approval" => cmd_import_approval(&args[1..]),
        "buyer-page" => cmd_buyer_page(&args[1..]),
        "check" => cmd_check(&args[1..]),
        other => Err(format!("unknown command {:?}", other)),
    }
}

fn main() {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let timing = raw.iter().any(|a| a == "--timing");
    let args: Vec<String> = raw.into_iter().filter(|a| a != "--timing").collect();
    let started = Instant::now();
    if let Err(err) = dispatch(&args) {
        eprintln!("touchstone: {}", err);
        std::process::exit(1);
    }
    if timing {
        eprintln!("elapsed {:.3} ms", started.elapsed().as_secs_f64() * 1000.0);
    }
}
