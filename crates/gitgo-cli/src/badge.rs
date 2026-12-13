//! Understated one-line summary badges for human-facing CLI and PR output.
//!
//! Opt out via `GITGO_NO_BADGE=1` or `NO_BADGE=1`. Machine-readable outputs
//! (`--json`, `--format=json`, `--format=sarif`) never call this module.

use gitgo_bump::report::Conclusion;
use gitgo_merge::train::{self, BranchResult, Outcome, TargetMove, TrainReport};

use crate::render::plural;

const PLAIN_PREFIX: &str = "Checked by gitgo — ";
const MARKDOWN_PREFIX: &str = "Checked by [GitGo](https://gitgo.dev) — ";

/// Returns `false` when `GITGO_NO_BADGE` or `NO_BADGE` opts out of badge lines.
pub(crate) fn enabled() -> bool {
    let gitgo_opt = std::env::var("GITGO_NO_BADGE").ok();
    let generic_opt = std::env::var("NO_BADGE").ok();
    enabled_from(gitgo_opt.as_deref(), generic_opt.as_deref())
}

fn is_falsy(raw: &str) -> bool {
    let v = raw.trim();
    v.is_empty() || v == "0" || v.eq_ignore_ascii_case("false") || v.eq_ignore_ascii_case("no")
}

/// Pure env-var evaluation helper for deterministic unit testing without
/// mutating process environment variables.
pub(crate) fn enabled_from(gitgo_no_badge: Option<&str>, no_badge: Option<&str>) -> bool {
    if let Some(val) = gitgo_no_badge.filter(|v| !v.trim().is_empty()) {
        return is_falsy(val);
    }
    if let Some(val) = no_badge.filter(|v| !v.trim().is_empty()) {
        return is_falsy(val);
    }
    true
}

pub(crate) fn plain(verdict: &str) -> String {
    format!("{PLAIN_PREFIX}{verdict}")
}

pub(crate) fn markdown(verdict: &str) -> String {
    format!("{MARKDOWN_PREFIX}{verdict}")
}

/// Returns `true` when `branch` was held because merging it would silently
/// overwrite or drop lines from the target branch.
pub(crate) fn is_overwritten_hold(branch: &BranchResult) -> bool {
    let reason = match &branch.outcome {
        Outcome::Held { reason } => reason.as_str(),
        Outcome::Skipped { reason } if reason.starts_with(train::STILL_HELD) => reason.as_str(),
        _ => return false,
    };
    let stripped = reason.strip_prefix(train::STILL_HELD).unwrap_or(reason);
    branch.dropped.as_ref().is_some_and(|d| !d.is_empty())
        || stripped.starts_with("drops ")
        || stripped.to_ascii_lowercase().contains("overwrit")
}

#[derive(Clone, Copy)]
enum LandMode {
    DryRun,
    DryRunParked,
    Parked,
    Merged,
}

#[derive(Clone, Copy)]
struct LandedVerdict {
    mode: LandMode,
    checks_run: usize,
    build_verified: bool,
    advisories_unchecked: bool,
    api_not_checked: bool,
}

fn landed_verdict(count_s: &str, ctx: LandedVerdict) -> String {
    // The check command passed, but a dependency check did not look up
    // advisories (offline or unchecked): say what ran and what did not.
    if ctx.build_verified && ctx.checks_run > 0 && ctx.advisories_unchecked {
        let what = match ctx.mode {
            LandMode::DryRun => "would merge",
            LandMode::DryRunParked => "would park",
            LandMode::Parked => "ready (parked)",
            LandMode::Merged => "merged",
        };
        let mut text =
            format!("{count_s} {what}, check command passed; dependency advisories not checked");
        if ctx.api_not_checked {
            text.push_str("; API impact not checked");
        }
        return text;
    }
    let mut text = match (ctx.mode, ctx.checks_run == 0, ctx.build_verified) {
        (LandMode::DryRun, true, _) => {
            format!("{count_s} would merge (unchecked — no check command ran)")
        }
        (LandMode::DryRunParked, true, _) => {
            format!("{count_s} would park (unchecked — no check command ran)")
        }
        (LandMode::Parked, true, _) => {
            format!("{count_s} ready (parked, unchecked — no check command ran)")
        }
        (LandMode::Merged, true, _) => {
            format!("{count_s} merged (unchecked — no check command ran)")
        }
        (LandMode::DryRun, false, true) => {
            format!("{count_s} would merge, verified, 0 regressions")
        }
        (LandMode::DryRunParked, false, true) => {
            format!("{count_s} would park, verified, 0 regressions")
        }
        (LandMode::Parked, false, true) => {
            format!("{count_s} ready (parked), verified, 0 regressions")
        }
        (LandMode::Merged, false, true) => format!("{count_s} verified, 0 regressions"),
        (LandMode::DryRun, false, false) => {
            format!("{count_s} would merge (static guards only — no build/test check ran)")
        }
        (LandMode::DryRunParked, false, false) => {
            format!("{count_s} would park (static guards only — no build/test check ran)")
        }
        (LandMode::Parked, false, false) => {
            format!("{count_s} ready (parked, static guards only — no build/test check ran)")
        }
        (LandMode::Merged, false, false) => {
            format!("{count_s} merged (static guards only — no build/test check ran)")
        }
    };
    if ctx.advisories_unchecked {
        text.push_str("; dependency advisories not checked");
    }
    if ctx.api_not_checked {
        text.push_str("; API impact not checked");
    }
    text
}

/// What a train run did not check, for a run that also held branches: the
/// landed branches still need the caveat. `None` when nothing was left out.
fn landed_caveat(
    checks_run: usize,
    build_verified: bool,
    advisories_unchecked: bool,
    api_not_checked: bool,
) -> Option<String> {
    let mut parts = Vec::new();
    if checks_run == 0 {
        parts.push("no check command ran");
    } else if !build_verified {
        parts.push("static guards only, no build/test check ran");
    }
    if advisories_unchecked {
        parts.push("advisories not checked");
    }
    if api_not_checked {
        parts.push("API impact not checked");
    }
    (!parts.is_empty()).then(|| parts.join(", "))
}

struct TrainCounts {
    overwritten: usize,
    other_held: usize,
    landed: usize,
    deferred: usize,
    api_deferred: usize,
    dirty_skipped: usize,
    advisories_unchecked: bool,
}

fn count_train_branches(branches: &[BranchResult]) -> TrainCounts {
    let mut counts = TrainCounts {
        overwritten: 0,
        other_held: 0,
        landed: 0,
        deferred: 0,
        api_deferred: 0,
        dirty_skipped: 0,
        advisories_unchecked: false,
    };
    for branch in branches {
        // A dependency check that ran offline, or not at all, looked up no
        // advisories for the lock file changes it saw.
        if matches!(
            branch.outcome,
            Outcome::Merged { .. } | Outcome::Ready { .. }
        ) && branch
            .problems
            .iter()
            .any(|problem| problem.code == "dependencies_unchecked")
        {
            counts.advisories_unchecked = true;
        }
        if is_overwritten_hold(branch) {
            counts.overwritten += 1;
            continue;
        }
        match &branch.outcome {
            Outcome::Merged { .. } | Outcome::Ready { .. } => counts.landed += 1,
            Outcome::Held { .. } => counts.other_held += 1,
            Outcome::Skipped { reason } if reason.starts_with(train::STILL_HELD) => {
                counts.other_held += 1;
            }
            Outcome::Skipped { reason }
                if reason.starts_with(train::DIRTY_WORKTREE)
                    || reason.starts_with(train::WORKTREE_UNINSPECTED) =>
            {
                counts.dirty_skipped += 1;
            }
            Outcome::Deferred { reason } if reason.starts_with(train::API_NOT_CHECKED) => {
                counts.api_deferred += 1;
            }
            Outcome::Deferred { .. } => counts.deferred += 1,
            Outcome::AlreadyMerged | Outcome::Skipped { .. } => {}
        }
    }
    counts
}

fn push_deferred_tail(parts: &mut Vec<String>, counts: &TrainCounts) {
    if counts.deferred > 0 {
        parts.push(format!("{} deferred", counts.deferred));
    }
    if counts.api_deferred > 0 {
        parts.push(format!("{} not checked (API impact)", counts.api_deferred));
    }
    if counts.dirty_skipped > 0 {
        parts.push(format!("{} dirty", counts.dirty_skipped));
    }
}

fn held_train_verdict(counts: &TrainCounts, ctx: LandedVerdict) -> String {
    let mut parts = Vec::new();
    if counts.overwritten > 0 {
        parts.push(format!(
            "{} blocked",
            plural(counts.overwritten, "overwritten fix", "overwritten fixes")
        ));
    }
    if counts.other_held > 0 {
        parts.push(format!(
            "{} held",
            plural(counts.other_held, "branch", "branches")
        ));
    }
    if counts.landed > 0 {
        let landed_label = plural(counts.landed, "branch", "branches");
        let phrase = match ctx.mode {
            LandMode::DryRun => format!("{landed_label} would merge"),
            LandMode::DryRunParked => format!("{landed_label} would park"),
            LandMode::Parked => format!("{landed_label} ready (parked)"),
            LandMode::Merged => format!("{landed_label} landed"),
        };
        // Held runs still say what the landed branches did not get checked for.
        if let Some(caveat) = landed_caveat(
            ctx.checks_run,
            ctx.build_verified,
            ctx.advisories_unchecked,
            ctx.api_not_checked,
        ) {
            parts.push(format!("{phrase} ({caveat})"));
        } else {
            parts.push(phrase);
        }
    }
    push_deferred_tail(&mut parts, counts);
    parts.join(", ")
}

/// Crisp one-line verdict for a merge train run.
pub(crate) fn train_verdict(report: &TrainReport) -> String {
    let counts = count_train_branches(&report.branches);
    let mode = match report.target_move {
        TargetMove::Moved { dry_run: true, .. } => LandMode::DryRun,
        TargetMove::Parked { dry_run: true, .. } => LandMode::DryRunParked,
        TargetMove::Parked { dry_run: false, .. } => LandMode::Parked,
        _ => LandMode::Merged,
    };
    let build_verified = report.build_verified
        && (report.build_checks_run > 0 || (report.analysis_runs == 0 && report.checks_run > 0));
    let ctx = LandedVerdict {
        mode,
        checks_run: report.checks_run,
        build_verified,
        advisories_unchecked: counts.advisories_unchecked,
        api_not_checked: report.api_not_checked.is_some(),
    };
    if counts.overwritten > 0 || counts.other_held > 0 {
        return held_train_verdict(&counts, ctx);
    }
    if counts.landed > 0 {
        let landed_label = plural(counts.landed, "branch", "branches");
        let mut parts = vec![landed_verdict(&landed_label, ctx)];
        push_deferred_tail(&mut parts, &counts);
        return parts.join(", ");
    }
    if matches!(report.target_move, TargetMove::TargetFailsCheck { .. }) {
        return "target branch failed check".to_owned();
    }
    let mut parts = Vec::new();
    push_deferred_tail(&mut parts, &counts);
    if !parts.is_empty() {
        return parts.join(", ");
    }
    "no branches to merge".to_owned()
}

pub(crate) fn train_line(report: &TrainReport) -> Option<String> {
    enabled().then(|| plain(&train_verdict(report)))
}

/// Crisp one-line verdict for `gitgo check` and `gitgo merge check`.
pub(crate) fn check_verdict(blocking: usize, warnings: usize) -> String {
    match (blocking, warnings) {
        (b, w) if b > 0 && w > 0 => format!(
            "{}, {}",
            plural(b, "blocking finding", "blocking findings"),
            plural(w, "warning", "warnings")
        ),
        (b, 0) if b > 0 => plural(b, "blocking finding", "blocking findings"),
        (0, w) if w > 0 => plural(w, "warning", "warnings"),
        _ => "all checks passed".to_owned(),
    }
}

pub(crate) fn check_line(blocking: usize, warnings: usize) -> Option<String> {
    enabled().then(|| plain(&check_verdict(blocking, warnings)))
}

/// Crisp one-line verdict for `gitgo bump --format=markdown`.
pub(crate) fn bump_verdict(breaking: usize, risky: usize, conclusion: Conclusion) -> String {
    if breaking > 0 {
        let b_text = plural(breaking, "breaking API change", "breaking API changes");
        return match (conclusion == Conclusion::Failure, risky > 0) {
            (true, true) => format!(
                "{b_text} blocked, {}",
                plural(risky, "risky change", "risky changes")
            ),
            (true, false) => format!("{b_text} blocked"),
            (false, true) => format!(
                "{b_text}, {} found",
                plural(risky, "risky change", "risky changes")
            ),
            (false, false) => format!("{b_text} found"),
        };
    }
    if risky > 0 {
        let r_text = plural(risky, "risky API change", "risky API changes");
        return if conclusion == Conclusion::Failure {
            format!("{r_text} blocked")
        } else {
            r_text
        };
    }
    if conclusion == Conclusion::Neutral {
        "API version change not checked".to_owned()
    } else {
        "no breaking changes".to_owned()
    }
}

pub(crate) fn bump_markdown_line(
    breaking: usize,
    risky: usize,
    conclusion: Conclusion,
) -> Option<String> {
    enabled().then(|| markdown(&bump_verdict(breaking, risky, conclusion)))
}

/// Understated single-line footer appended to `gitgo merge ship --pr` bodies.
pub(crate) fn ship_pr_footer(verified_branches: usize) -> String {
    format!(
        "\n---\n{}\n",
        markdown(&format!(
            "{} verified",
            plural(verified_branches, "branch", "branches")
        ))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use gitgo_merge::Oid;
    use gitgo_merge::drop::{DropReport, DroppedFile};

    fn oid(ch: char) -> Oid {
        let s: String = std::iter::repeat_n(ch, 40).collect();
        Oid::parse(&s).expect("valid oid")
    }

    fn branch(name: &str, outcome: Outcome, dropped: Option<DropReport>) -> BranchResult {
        BranchResult {
            branch: name.to_owned(),
            tip: oid('a'),
            outcome,
            problems: Vec::new(),
            dropped,
        }
    }

    fn report(branches: Vec<BranchResult>, target_move: TargetMove) -> TrainReport {
        TrainReport {
            target: "main".to_owned(),
            from: oid('1'),
            branches,
            target_move,
            checks_run: 1,
            build_checks_run: 1,
            analysis_runs: 0,
            build_verified: true,
            api_not_checked: None,
            detached_unmerged_worktrees: Vec::new(),
            capabilities: gitgo_merge::RepoCapabilities::default(),
            hydrated_objects: 0,
        }
    }

    #[test]
    fn opt_out_respects_gitgo_no_badge_and_no_badge() {
        assert!(enabled_from(None, None));
        assert!(enabled_from(Some(""), Some("")));
        assert!(enabled_from(Some("0"), None));
        assert!(enabled_from(Some("false"), None));
        assert!(enabled_from(None, Some("0")));
        assert!(!enabled_from(Some("1"), None));
        assert!(!enabled_from(Some("true"), None));
        assert!(!enabled_from(None, Some("1")));
        assert!(!enabled_from(None, Some("yes")));
        // Explicit `GITGO_NO_BADGE=0` overrides `NO_BADGE=1`.
        assert!(enabled_from(Some("0"), Some("1")));
    }

    #[test]
    fn check_verdict_handles_singular_plural_and_clean() {
        assert_eq!(
            plain(&check_verdict(0, 0)),
            "Checked by gitgo — all checks passed"
        );
        assert_eq!(
            plain(&check_verdict(1, 0)),
            "Checked by gitgo — 1 blocking finding"
        );
        assert_eq!(
            plain(&check_verdict(2, 0)),
            "Checked by gitgo — 2 blocking findings"
        );
        assert_eq!(plain(&check_verdict(0, 1)), "Checked by gitgo — 1 warning");
        assert_eq!(plain(&check_verdict(0, 3)), "Checked by gitgo — 3 warnings");
        assert_eq!(
            plain(&check_verdict(1, 1)),
            "Checked by gitgo — 1 blocking finding, 1 warning"
        );
        assert_eq!(
            plain(&check_verdict(2, 3)),
            "Checked by gitgo — 2 blocking findings, 3 warnings"
        );
    }

    #[test]
    fn bump_verdict_handles_singular_plural_and_conclusions() {
        assert_eq!(
            markdown(&bump_verdict(1, 0, Conclusion::Failure)),
            "Checked by [GitGo](https://gitgo.dev) — 1 breaking API change blocked"
        );
        assert_eq!(
            markdown(&bump_verdict(2, 0, Conclusion::Failure)),
            "Checked by [GitGo](https://gitgo.dev) — 2 breaking API changes blocked"
        );
        assert_eq!(
            markdown(&bump_verdict(2, 1, Conclusion::Failure)),
            "Checked by [GitGo](https://gitgo.dev) — 2 breaking API changes blocked, 1 risky change"
        );
        assert_eq!(
            markdown(&bump_verdict(1, 0, Conclusion::Success)),
            "Checked by [GitGo](https://gitgo.dev) — 1 breaking API change found"
        );
        assert_eq!(
            markdown(&bump_verdict(0, 1, Conclusion::Failure)),
            "Checked by [GitGo](https://gitgo.dev) — 1 risky API change blocked"
        );
        assert_eq!(
            markdown(&bump_verdict(0, 2, Conclusion::Success)),
            "Checked by [GitGo](https://gitgo.dev) — 2 risky API changes"
        );
        assert_eq!(
            markdown(&bump_verdict(0, 0, Conclusion::Neutral)),
            "Checked by [GitGo](https://gitgo.dev) — API version change not checked"
        );
        assert_eq!(
            markdown(&bump_verdict(0, 0, Conclusion::Success)),
            "Checked by [GitGo](https://gitgo.dev) — no breaking changes"
        );
    }

    #[test]
    fn train_verdict_detects_overwritten_fixes_and_mixed_runs() {
        let drop_rep = DropReport {
            files: vec![DroppedFile {
                path: "src/auth.rs".to_owned(),
                count: 3,
                sample: vec!["verify_token(req)?;".to_owned()],
                lines: Vec::new(),
            }],
            ..DropReport::default()
        };

        // 1 overwritten fix blocked via `dropped` + reason
        let single_drop = report(
            vec![branch(
                "feat/stale",
                Outcome::Held {
                    reason:
                        "drops 3 line(s) main has and the branch never removed itself: src/auth.rs"
                            .to_owned(),
                },
                Some(drop_rep.clone()),
            )],
            TargetMove::Unchanged,
        );
        assert_eq!(
            plain(&train_verdict(&single_drop)),
            "Checked by gitgo — 1 overwritten fix blocked"
        );

        // 1 overwritten fix blocked + 2 branches landed
        let mixed = report(
            vec![
                branch(
                    "feat/overwrite",
                    Outcome::Held {
                        reason: "drops 2 line(s) main has".to_owned(),
                    },
                    None,
                ),
                branch(
                    "feat/a",
                    Outcome::Merged {
                        commit: oid('2'),
                        fast_forward: false,
                    },
                    None,
                ),
                branch(
                    "feat/b",
                    Outcome::Merged {
                        commit: oid('3'),
                        fast_forward: false,
                    },
                    None,
                ),
            ],
            TargetMove::Moved {
                to: oid('3'),
                dry_run: false,
            },
        );
        assert_eq!(
            plain(&train_verdict(&mixed)),
            "Checked by gitgo — 1 overwritten fix blocked, 2 branches landed"
        );

        // 2 overwritten fixes (including prior `STILL_HELD` skipped branch)
        let two_drops = report(
            vec![
                branch(
                    "feat/one",
                    Outcome::Held {
                        reason: "overwrites earlier fix in src/lib.rs".to_owned(),
                    },
                    None,
                ),
                branch(
                    "feat/two",
                    Outcome::Skipped {
                        reason: format!("{}drops 4 line(s) main has", train::STILL_HELD),
                    },
                    Some(drop_rep),
                ),
            ],
            TargetMove::Unchanged,
        );
        assert_eq!(
            plain(&train_verdict(&two_drops)),
            "Checked by gitgo — 2 overwritten fixes blocked"
        );
    }

    #[test]
    fn train_verdict_distinguishes_other_holds_and_clean_runs() {
        // Non-overwritten hold (conflict) is NOT counted as an overwritten fix
        let conflict = report(
            vec![
                branch(
                    "feat/conflict",
                    Outcome::Held {
                        reason: "conflicts with main in src/lib.rs".to_owned(),
                    },
                    None,
                ),
                branch(
                    "feat/ok",
                    Outcome::Merged {
                        commit: oid('4'),
                        fast_forward: true,
                    },
                    None,
                ),
            ],
            TargetMove::Moved {
                to: oid('4'),
                dry_run: false,
            },
        );
        assert!(!is_overwritten_hold(&conflict.branches[0]));
        assert_eq!(
            plain(&train_verdict(&conflict)),
            "Checked by gitgo — 1 branch held, 1 branch landed"
        );

        // 3 clean verified branches
        let clean = report(
            vec![
                branch(
                    "feat/1",
                    Outcome::Merged {
                        commit: oid('2'),
                        fast_forward: false,
                    },
                    None,
                ),
                branch(
                    "feat/2",
                    Outcome::Merged {
                        commit: oid('3'),
                        fast_forward: false,
                    },
                    None,
                ),
                branch(
                    "feat/3",
                    Outcome::Merged {
                        commit: oid('4'),
                        fast_forward: false,
                    },
                    None,
                ),
            ],
            TargetMove::Moved {
                to: oid('4'),
                dry_run: false,
            },
        );
        assert_eq!(
            plain(&train_verdict(&clean)),
            "Checked by gitgo — 3 branches verified, 0 regressions"
        );
    }

    #[test]
    fn train_verdict_never_claims_verified_when_no_checks_ran_and_handles_modes() {
        let one_merged = || {
            vec![branch(
                "feat/1",
                Outcome::Merged {
                    commit: oid('2'),
                    fast_forward: false,
                },
                None,
            )]
        };

        let mut unchecked = report(
            one_merged(),
            TargetMove::Moved {
                to: oid('2'),
                dry_run: false,
            },
        );
        unchecked.checks_run = 0;
        let v = train_verdict(&unchecked);
        assert!(
            !v.contains("verified") && !v.contains("0 regressions"),
            "{v}"
        );
        assert_eq!(v, "1 branch merged (unchecked — no check command ran)");

        let mut dry_unchecked = report(
            vec![
                branch(
                    "feat/1",
                    Outcome::Merged {
                        commit: oid('2'),
                        fast_forward: false,
                    },
                    None,
                ),
                branch(
                    "feat/2",
                    Outcome::Deferred {
                        reason: "conflicts with feat/1".to_owned(),
                    },
                    None,
                ),
            ],
            TargetMove::Moved {
                to: oid('2'),
                dry_run: true,
            },
        );
        dry_unchecked.checks_run = 0;
        assert_eq!(
            train_verdict(&dry_unchecked),
            "1 branch would merge (unchecked — no check command ran), 1 deferred"
        );

        let dry_checked = report(
            one_merged(),
            TargetMove::Moved {
                to: oid('2'),
                dry_run: true,
            },
        );
        assert_eq!(
            train_verdict(&dry_checked),
            "1 branch would merge, verified, 0 regressions"
        );

        let mut parked_unchecked = report(
            one_merged(),
            TargetMove::Parked {
                parked: "refs/gitgo/train/main".to_owned(),
                to: oid('2'),
                why: "dirty worktree".to_owned(),
                dry_run: false,
            },
        );
        parked_unchecked.checks_run = 0;
        assert_eq!(
            train_verdict(&parked_unchecked),
            "1 branch ready (parked, unchecked — no check command ran)"
        );
    }

    #[test]
    fn train_verdict_says_advisories_not_checked_when_dependency_check_was_offline() {
        let mut merged = branch(
            "feat/lock",
            Outcome::Merged {
                commit: oid('2'),
                fast_forward: false,
            },
            None,
        );
        merged.problems.push(gitgo_merge::gate::Problem {
            severity: gitgo_merge::gate::Severity::Warn,
            code: "dependencies_unchecked".to_owned(),
            path: Some("pnpm-lock.yaml".to_owned()),
            detail: "offline mode did not check security advisories".to_owned(),
        });
        let r = report(
            vec![merged],
            TargetMove::Moved {
                to: oid('2'),
                dry_run: false,
            },
        );
        let v = train_verdict(&r);
        assert_eq!(
            v,
            "1 branch merged, check command passed; dependency advisories not checked"
        );
        assert!(
            !v.contains("verified") && !v.contains("0 regressions"),
            "{v}"
        );
    }

    #[test]
    fn train_verdict_keeps_the_caveat_when_a_held_run_also_lands_branches() {
        let mut landed = branch(
            "feat/lock-bump",
            Outcome::Merged {
                commit: oid('2'),
                fast_forward: false,
            },
            None,
        );
        landed.problems.push(gitgo_merge::gate::Problem {
            severity: gitgo_merge::gate::Severity::Warn,
            code: "dependencies_unchecked".to_owned(),
            path: Some("pnpm-lock.yaml".to_owned()),
            detail: "offline mode did not check security advisories".to_owned(),
        });
        let held = branch(
            "feat/usage-metering",
            Outcome::Held {
                reason: "removed API operation in use".to_owned(),
            },
            None,
        );
        let mut r = report(
            vec![held, landed],
            TargetMove::Moved {
                to: oid('2'),
                dry_run: true,
            },
        );
        // Build check ran, but advisories did not.
        assert_eq!(
            train_verdict(&r),
            "1 branch held, 1 branch would merge (advisories not checked)"
        );
        // No check command ran at all.
        r.checks_run = 0;
        let v = train_verdict(&r);
        assert_eq!(
            v,
            "1 branch held, 1 branch would merge (no check command ran, advisories not checked)"
        );
        assert!(
            !v.contains("verified") && !v.contains("0 regressions"),
            "{v}"
        );
        // Without any unchecked part the held run keeps its short form.
        let mut clean = report(
            vec![
                branch(
                    "feat/held",
                    Outcome::Held {
                        reason: "conflicts with main".to_owned(),
                    },
                    None,
                ),
                branch(
                    "feat/ok",
                    Outcome::Merged {
                        commit: oid('2'),
                        fast_forward: false,
                    },
                    None,
                ),
            ],
            TargetMove::Moved {
                to: oid('2'),
                dry_run: false,
            },
        );
        clean.checks_run = 1;
        assert_eq!(train_verdict(&clean), "1 branch held, 1 branch landed");
    }

    #[test]
    fn train_verdict_ignores_dependencies_unchecked_on_non_landed_branches() {
        let merged = branch(
            "feat/clean",
            Outcome::Merged {
                commit: oid('2'),
                fast_forward: false,
            },
            None,
        );
        let mut deferred = branch(
            "feat/lock-deferred",
            Outcome::Deferred {
                reason: "conflicts with feat/clean".to_owned(),
            },
            None,
        );
        deferred.problems.push(gitgo_merge::gate::Problem {
            severity: gitgo_merge::gate::Severity::Warn,
            code: "dependencies_unchecked".to_owned(),
            path: Some("pnpm-lock.yaml".to_owned()),
            detail: "offline mode did not check security advisories".to_owned(),
        });
        let r = report(
            vec![merged, deferred],
            TargetMove::Moved {
                to: oid('2'),
                dry_run: false,
            },
        );
        assert_eq!(
            train_verdict(&r),
            "1 branch verified, 0 regressions, 1 deferred"
        );
    }

    #[test]
    fn train_verdict_distinguishes_static_guards_only_from_build_verified() {
        let one_merged = || {
            vec![branch(
                "feat/1",
                Outcome::Merged {
                    commit: oid('2'),
                    fast_forward: false,
                },
                None,
            )]
        };

        // Static guards only (`checks_run > 0`, `build_verified == false`) must never
        // claim "verified, 0 regressions".
        let mut merged_static = report(
            one_merged(),
            TargetMove::Moved {
                to: oid('2'),
                dry_run: false,
            },
        );
        merged_static.build_verified = false;
        assert_eq!(
            train_verdict(&merged_static),
            "1 branch merged (static guards only — no build/test check ran)"
        );

        let mut dry_static = report(
            one_merged(),
            TargetMove::Moved {
                to: oid('2'),
                dry_run: true,
            },
        );
        dry_static.build_verified = false;
        assert_eq!(
            train_verdict(&dry_static),
            "1 branch would merge (static guards only — no build/test check ran)"
        );

        let mut parked_static = report(
            one_merged(),
            TargetMove::Parked {
                parked: "refs/gitgo/train/main".to_owned(),
                to: oid('2'),
                why: "dirty worktree".to_owned(),
                dry_run: false,
            },
        );
        parked_static.build_verified = false;
        assert_eq!(
            train_verdict(&parked_static),
            "1 branch ready (parked, static guards only — no build/test check ran)"
        );
    }

    #[test]
    fn train_verdict_keeps_advisories_unchecked_without_build_verification() {
        let mut merged = branch(
            "feat/lock",
            Outcome::Merged {
                commit: oid('2'),
                fast_forward: false,
            },
            None,
        );
        merged.problems.push(gitgo_merge::gate::Problem {
            severity: gitgo_merge::gate::Severity::Warn,
            code: "dependencies_unchecked".to_owned(),
            path: Some("pnpm-lock.yaml".to_owned()),
            detail: "offline mode did not check security advisories".to_owned(),
        });

        let mut no_checks = report(
            vec![merged.clone()],
            TargetMove::Moved {
                to: oid('2'),
                dry_run: false,
            },
        );
        no_checks.checks_run = 0;
        assert_eq!(
            train_verdict(&no_checks),
            "1 branch merged (unchecked — no check command ran); dependency advisories not checked"
        );

        let mut static_only = report(
            vec![merged],
            TargetMove::Moved {
                to: oid('2'),
                dry_run: true,
            },
        );
        static_only.build_verified = false;
        assert_eq!(
            train_verdict(&static_only),
            "1 branch would merge (static guards only — no build/test check ran); dependency advisories not checked"
        );
    }

    #[test]
    fn ship_pr_footer_handles_singular_and_plural() {
        assert_eq!(
            ship_pr_footer(1),
            "\n---\nChecked by [GitGo](https://gitgo.dev) — 1 branch verified\n"
        );
        assert_eq!(
            ship_pr_footer(3),
            "\n---\nChecked by [GitGo](https://gitgo.dev) — 3 branches verified\n"
        );
    }

    #[test]
    fn train_verdict_surfaces_api_not_checked_api_deferred_dirty_skipped_and_dry_run_parked() {
        let one_merged = || {
            vec![branch(
                "feat/1",
                Outcome::Merged {
                    commit: oid('2'),
                    fast_forward: false,
                },
                None,
            )]
        };

        let mut allowed = report(
            one_merged(),
            TargetMove::Moved {
                to: oid('2'),
                dry_run: false,
            },
        );
        allowed.api_not_checked = Some("no description for 23.2.0".to_owned());
        assert_eq!(
            train_verdict(&allowed),
            "1 branch verified, 0 regressions; API impact not checked"
        );

        let mut api_def = report(
            vec![branch(
                "feat/api",
                Outcome::Deferred {
                    reason: format!("{}no spec", train::API_NOT_CHECKED),
                },
                None,
            )],
            TargetMove::Unchanged,
        );
        api_def.checks_run = 1;
        api_def.build_checks_run = 0;
        api_def.analysis_runs = 1;
        api_def.build_verified = false;
        assert_eq!(train_verdict(&api_def), "1 not checked (API impact)");

        let mut dirty_only = report(
            vec![branch(
                "feat/zero",
                Outcome::Skipped {
                    reason: format!(
                        "{}../wt (0 staged, 2 modified, 0 untracked)",
                        train::DIRTY_WORKTREE
                    ),
                },
                None,
            )],
            TargetMove::Unchanged,
        );
        dirty_only.checks_run = 0;
        dirty_only.build_checks_run = 0;
        dirty_only.build_verified = false;
        assert_eq!(train_verdict(&dirty_only), "1 dirty");

        let dry_parked = report(
            one_merged(),
            TargetMove::Parked {
                parked: "refs/gitgo/train/main".to_owned(),
                to: oid('2'),
                why: "dirty target".to_owned(),
                dry_run: true,
            },
        );
        assert_eq!(
            train_verdict(&dry_parked),
            "1 branch would park, verified, 0 regressions"
        );
    }
}
