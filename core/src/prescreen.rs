use crate::model::{Decision, DecisionRecord, Evidence, Intake};

/// Rule-based Stage 01 prescreen. An LLM may draft the inputs, but it never
/// decides the verdict. Same inputs always produce the same output.
pub fn prescreen(intake: &Intake, evidence: &[Evidence]) -> Decision {
    let mut d = Decision {
        verdict: String::new(),
        scorecard: Vec::new(),
        blocking_questions: Vec::new(),
        revisit: "-".to_string(),
    };
    let checks = [
        ("buyer", intake.buyer.as_str()),
        ("problem", intake.problem.as_str()),
        ("workaround", intake.workaround.as_str()),
        ("fatal_assumption", intake.fatal_assumption.as_str()),
        ("outcome", intake.outcome.as_str()),
    ];
    let mut missing = Vec::new();
    for (label, value) in checks {
        if value.trim().is_empty() {
            d.scorecard.push(format!("{}: MISSING", label));
            missing.push(label);
        } else {
            d.scorecard.push(format!("{}: ok", label));
        }
    }
    let mut supporting = 0usize;
    let mut opposing = 0usize;
    let mut dated = 0usize;
    let mut kill_evidence = 0usize;
    for e in evidence {
        if !e.source.trim().is_empty() && !e.date.trim().is_empty() {
            dated += 1;
        }
        match e.stance.as_str() {
            "supports" => supporting += 1,
            "opposes" => opposing += 1,
            _ => {}
        }
        if e.kills_assumption {
            kill_evidence += 1;
        }
    }
    d.scorecard.push(format!(
        "evidence: {} total / {} dated / {} supporting / {} opposing",
        evidence.len(),
        dated,
        supporting,
        opposing
    ));
    d.scorecard
        .push(format!("confidence: {}/5", intake.confidence));

    if intake.kill {
        d.verdict = "stop".to_string();
        d.blocking_questions
            .push("Explicit kill flag set; keep the rationale and do not build.".to_string());
        d.revisit = "none".to_string();
        return d;
    }
    if kill_evidence > 0 {
        d.verdict = "stop".to_string();
        d.blocking_questions.push(
            "Evidence marked kills_assumption; the fatal assumption is invalidated.".to_string(),
        );
        d.revisit = "none".to_string();
        return d;
    }
    if !missing.is_empty() {
        d.verdict = "refine".to_string();
        for m in missing {
            d.blocking_questions
                .push(format!("Fill {} in intake.json.", m));
        }
        d.revisit = "intake".to_string();
        return d;
    }
    if evidence.len() < 2 || dated < 2 || supporting == 0 || opposing == 0 {
        d.verdict = "refine".to_string();
        d.blocking_questions.push(
            "Add at least two dated evidence items: one supporting and one opposing. Uncited assumptions are not facts.".to_string(),
        );
        d.revisit = "research".to_string();
        return d;
    }
    if intake.confidence < 3 {
        d.verdict = "refine".to_string();
        d.blocking_questions.push(
            "Confidence is below 3/5; state what would change your mind and rerun shape."
                .to_string(),
        );
        d.revisit = "shape".to_string();
        return d;
    }
    d.verdict = "proceed".to_string();
    d
}

/// Explicit opt-out used by `scope freeze --no-prescreen`. The verdict says
/// "skipped", never "proceed": a bypass must not be mistaken for a positive
/// screening result. `record()` still binds the intake and evidence bytes into
/// `decision.json`, so the opt-out cannot be forged without changing the record.
pub fn prescreen_skipped() -> Decision {
    Decision {
        verdict: "skipped".to_string(),
        scorecard: vec!["prescreen: skipped by explicit --no-prescreen".to_string()],
        blocking_questions: Vec::new(),
        revisit: "none".to_string(),
    }
}

pub fn render_decision(slug: &str, intake: &Intake, evidence: &[Evidence], d: &Decision) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# Touchstone decision\n\nSlug: {}\nVerdict: {}\nRevisit: {}\n\n",
        slug, d.verdict, d.revisit
    ));
    out.push_str("## Scorecard\n");
    for line in &d.scorecard {
        out.push_str(&format!("- {}\n", line));
    }
    out.push_str("\n## Blocking questions\n");
    if d.blocking_questions.is_empty() {
        out.push_str("- none\n");
    } else {
        for q in &d.blocking_questions {
            out.push_str(&format!("- {}\n", q));
        }
    }
    out.push_str("\n## Evidence\n");
    if evidence.is_empty() {
        out.push_str("- none\n");
    } else {
        for e in evidence {
            out.push_str(&format!(
                "- [{}] {} ({}, {})\n",
                e.stance, e.claim, e.source, e.date
            ));
        }
    }
    out.push_str("\nThis prescreen is not proof of demand or willingness to pay.\n");
    let _ = intake;
    out
}

pub fn record(slug: &str, intake: &Intake, evidence: &[Evidence], d: &Decision) -> DecisionRecord {
    DecisionRecord::new(slug, intake, evidence, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn intake() -> Intake {
        Intake {
            slug: "x".to_string(),
            buyer: "Acme".to_string(),
            problem: "pain".to_string(),
            workaround: "manual".to_string(),
            fatal_assumption: "reviewers will read".to_string(),
            outcome: "less time".to_string(),
            confidence: 4,
            kill: false,
        }
    }

    fn evidence() -> Vec<Evidence> {
        vec![
            Evidence {
                claim: "supports".to_string(),
                source: "a.md".to_string(),
                date: "2026-12-01".to_string(),
                stance: "supports".to_string(),
                confidence: 2,
                kills_assumption: false,
            },
            Evidence {
                claim: "opposes".to_string(),
                source: "b.md".to_string(),
                date: "2026-12-02".to_string(),
                stance: "opposes".to_string(),
                confidence: 2,
                kills_assumption: false,
            },
        ]
    }

    #[test]
    fn rules() {
        assert_eq!(prescreen(&intake(), &evidence()).verdict, "proceed");
        let mut i = intake();
        i.problem.clear();
        assert_eq!(prescreen(&i, &evidence()).verdict, "refine");
        let mut i = intake();
        i.kill = true;
        assert_eq!(prescreen(&i, &evidence()).verdict, "stop");
        let mut i = intake();
        i.confidence = 2;
        assert_eq!(prescreen(&i, &evidence()).verdict, "refine");
        assert_eq!(prescreen(&intake(), &evidence()[..1]).verdict, "refine");
    }
}
