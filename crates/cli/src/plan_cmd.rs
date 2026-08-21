//! `filterframe plan` — show the reasoning without acting on it.
//!
//! This exists because the question an operator asks during an incident is not
//! "what is announced" but "why". Reading a recorded policy-engine response and
//! printing the decision for every mitigation — with the config line that made
//! it — answers that offline, in review, and in CI, without a router anywhere
//! near it.
//!
//! It is also the acceptance test for the planner: the same pure function the
//! daemon uses, driven by a fixture.

use std::path::Path;

use filterframe_common::Config;
use filterframe_common::plan::{Plan, desired_state};
use filterframe_policy::wire::MitigationsPage;

/// Render a plan for the mitigations recorded in `fixture`.
pub fn run(cfg: &Config, fixture: &Path, json: bool) -> Result<(), String> {
    let raw = std::fs::read_to_string(fixture)
        .map_err(|e| format!("cannot read {}: {e}", fixture.display()))?;

    let page: MitigationsPage = serde_json::from_str(&raw)
        .map_err(|e| format!("{} is not a mitigations response: {e}", fixture.display()))?;

    // A fixture is a recording, so ages are computed against the timestamps it
    // carries rather than against now — otherwise a plan would read differently
    // every time the file got older, and `age` rules would be untestable.
    let now = page
        .mitigations
        .iter()
        .filter_map(|m| filterframe_policy::wire::parse_rfc3339(&m.created_at))
        .max()
        .unwrap_or(0);

    let mut mitigations = Vec::with_capacity(page.mitigations.len());
    for item in page.mitigations {
        mitigations.push(item.into_mitigation(now, 0).map_err(|e| e.to_string())?);
    }

    let plan = desired_state(cfg, &mitigations);

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&plan).map_err(|e| e.to_string())?
        );
    } else {
        render(&plan);
    }
    Ok(())
}

fn render(plan: &Plan) {
    println!("DECISIONS");
    if plan.decisions.is_empty() {
        println!("  (none — no live mitigations in this recording)");
    }
    for d in &plan.decisions {
        let tier = d.tier.map_or("none", |t| t.as_str());
        let rule = d.rule_line.map_or_else(
            || "no rule matched".to_string(),
            |l| format!("rule line {l}"),
        );
        match &d.unhandled {
            Some(u) => println!(
                "  {:<24} {:<8} {rule}  UNHANDLED: {u:?}",
                d.mitigation_id, tier
            ),
            None => println!("  {:<24} {:<8} {rule}", d.mitigation_id, tier),
        }
    }

    println!();
    println!("DESIRED ENGAGEMENTS");
    if plan.engagements.is_empty() {
        println!("  (none)");
    }
    for e in &plan.engagements {
        println!(
            "  {:<8} {:<20} demanded by {}",
            e.tier.as_str(),
            e.prefix.to_string(),
            e.demands.iter().cloned().collect::<Vec<_>>().join(", ")
        );
    }

    let unhandled = plan.unhandled().count();
    if unhandled > 0 {
        println!();
        println!(
            "{unhandled} mitigation(s) were decided but could not be acted on. \
             They are counted, not ignored."
        );
    }
}
