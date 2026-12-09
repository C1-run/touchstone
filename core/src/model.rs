use serde::{Deserialize, Serialize};

pub const DECISION_RULE_VERSION: &str = "touchstone-prescreen-v2";

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_empty_str(v: &str) -> bool {
    v.is_empty()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Intake {
    pub slug: String,
    pub buyer: String,
    pub problem: String,
    pub workaround: String,
    pub fatal_assumption: String,
    pub outcome: String,
    pub confidence: i32,
    pub kill: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Evidence {
    pub claim: String,
    pub source: String,
    pub date: String,
    pub stance: String,
    pub confidence: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub kills_assumption: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AcceptanceCheck {
    pub id: String,
    pub pass_condition: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub command: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub evaluator: String,
}

/// One priced line. Money is kept as decimal strings, never floats: a float in
/// a signed document cannot be re-serialised byte-identically across platforms,
/// so it would make the scope hash unstable.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct QuoteItem {
    pub item: String,
    pub days: String,
    pub rate: String,
    pub amount: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Quote {
    pub currency: String,
    pub valid_until: String,
    pub line_items: Vec<QuoteItem>,
    pub total: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub payment_terms: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_included: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub outcome: String,
    pub in_scope: Vec<String>,
    pub out_of_scope: Vec<String>,
    pub acceptance_checks: Vec<AcceptanceCheck>,
    pub forbidden_paths: Vec<String>,
    pub definition_of_done: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quote: Option<Quote>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Approval {
    pub slug: String,
    pub version: String,
    pub hash: String,
    pub role: String,
    pub name: String,
    pub at: String,
    pub approved: bool,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub key_id: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub signature: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyPair {
    pub algorithm: String,
    pub key_id: String,
    pub public: String,
    pub seed: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicKey {
    pub algorithm: String,
    pub key_id: String,
    pub public: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalPayload {
    pub slug: String,
    pub version: String,
    pub hash: String,
    pub role: String,
    pub name: String,
    pub at: String,
    pub approved: bool,
    pub key_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentInput {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub agent: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intake: Option<Intake>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub replace_evidence: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct InputMode {
    pub slug: String,
    pub mode: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub agent: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuyerRequestFiles {
    pub brief_md: String,
    pub acceptance_yaml: String,
    pub forbidden_paths: String,
    pub sha256sums: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuyerRequestPayload {
    pub kind: String,
    pub slug: String,
    pub version: String,
    pub scope_hash: String,
    pub operator_key_id: String,
    pub operator_public: String,
    pub files: BuyerRequestFiles,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuyerRequest {
    #[serde(flatten)]
    pub payload: BuyerRequestPayload,
    pub signature: String,
}

/// One file inside an OpenSpec change directory, captured verbatim so the
/// buyer can re-derive the hash without a copy of the repository.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OverlayFile {
    pub path: String,
    pub sha256: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OverlayRequestPayload {
    pub kind: String,
    pub root: String,
    pub operator_key_id: String,
    pub operator_public: String,
    pub files: Vec<OverlayFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OverlayRequest {
    #[serde(flatten)]
    pub payload: OverlayRequestPayload,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OverlayApproval {
    pub kind: String,
    pub root: String,
    pub name: String,
    pub at: String,
    pub key_id: String,
    pub signature: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecisionRecord {
    pub slug: String,
    pub rule_version: String,
    pub inputs_hash: String,
    pub verdict: String,
    pub scorecard: Vec<String>,
    pub blocking_questions: Vec<String>,
    pub revisit: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Decision {
    pub verdict: String,
    pub scorecard: Vec<String>,
    pub blocking_questions: Vec<String>,
    pub revisit: String,
}

impl Scope {
    pub fn sorted_check_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .acceptance_checks
            .iter()
            .map(|c| c.id.clone())
            .collect();
        ids.sort();
        ids
    }

    pub fn empty(outcome: &str) -> Self {
        Scope {
            outcome: outcome.to_string(),
            in_scope: Vec::new(),
            out_of_scope: Vec::new(),
            acceptance_checks: Vec::new(),
            forbidden_paths: Vec::new(),
            definition_of_done: String::new(),
            quote: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct DecisionBundle<'a> {
    intake: &'a Intake,
    evidence: &'a [Evidence],
}

impl DecisionRecord {
    pub fn new(slug: &str, intake: &Intake, evidence: &[Evidence], d: &Decision) -> Self {
        Self {
            slug: slug.to_string(),
            rule_version: DECISION_RULE_VERSION.to_string(),
            inputs_hash: decision_inputs_hash(intake, evidence),
            verdict: d.verdict.clone(),
            scorecard: d.scorecard.clone(),
            blocking_questions: d.blocking_questions.clone(),
            revisit: d.revisit.clone(),
        }
    }
}

pub fn decision_inputs_hash(intake: &Intake, evidence: &[Evidence]) -> String {
    let bundle = DecisionBundle { intake, evidence };
    match crate::jsonutil::go_string(&bundle) {
        Ok(s) => crate::jsonutil::hash_bytes(s.as_bytes()),
        Err(_) => String::new(),
    }
}

pub fn approval_payload(a: &Approval) -> ApprovalPayload {
    ApprovalPayload {
        slug: a.slug.clone(),
        version: a.version.clone(),
        hash: a.hash.clone(),
        role: a.role.clone(),
        name: a.name.clone(),
        at: a.at.clone(),
        approved: a.approved,
        key_id: a.key_id.clone(),
    }
}
