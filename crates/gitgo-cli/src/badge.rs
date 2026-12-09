//! Understated one-line summary badges for human-facing CLI and PR output.
//!
//! Opt out via `GITGO_NO_BADGE=1` or `NO_BADGE=1`. Machine-readable outputs
//! (`--json`, `--format=json`, `--format=sarif`) never call this module.

use std::fmt::Write as _;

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

/// Crisp one-line verdict for a merge train run.
pub(crate) fn train_verdict(report: &TrainReport) -> String {
    let mut overwritten = 0usize;
    let mut other_held = 0usize;
    let mut landed = 0usize;
    let mut deferred = 0usize;

    for branch in &report.branches {
        if is_overwritten_hold(branch) {
            overwritten += 1;
            continue;
        }
        match &branch.outcome {
            Outcome::Merged { .. } | Outcome::Ready { .. } => landed += 1,
            Outcome::Held { .. } => other_held += 1,
            Outcome::Skipped { reason } if reason.starts_with(train::STILL_HELD) => {
                other_held += 1;
            }
            Outcome::Deferred { .. } => deferred += 1,
            Outcome::AlreadyMerged | Outcome::Skipped { .. } => {}
        }
    }

    let dry_run = matches!(report.target_move, TargetMove::Moved { dry_run: true, .. });
    let parked = matches!(report.target_move, TargetMove::Parked { .. });
    let checked = report.checks_run > 0;
    let landed_phrase = |count: usize| {
        let count_s = plural(count, "branch", "branches");
        if dry_run {
            format!("{count_s} would merge")
        } else if parked {
            format!("{count_s} ready (parked)")
        } else {
            format!("{count_s} landed")
        }
    };

    if overwritten > 0 {
        let mut parts = vec![format!(
            "{} blocked",
            plural(overwritten, "overwritten fix", "overwritten fixes")
        )];
        if other_held > 0 {
            parts.push(format!("{} held", plural(other_held, "branch", "branches")));
        }
        if landed > 0 {
            parts.push(landed_phrase(landed));
        }
        if deferred > 0 {
            parts.push(format!("{deferred} deferred"));
        }
        return parts.join(", ");
    }
    if other_held > 0 {
        let mut parts = vec![format!("{} held", plural(other_held, "branch", "branches"))];
        if landed > 0 {
            parts.push(landed_phrase(landed));
        }
        if deferred > 0 {
            parts.push(format!("{deferred} deferred"));
        }
        return parts.join(", ");
    }
    if landed > 0 {
        let count_s = plural(landed, "branch", "branches");
        let mut text = match (dry_run, parked, checked) {
            (true, _, true) => format!("{count_s} would merge, verified, 0 regressions"),
            (true, _, false) => {
                format!("{count_s} would merge (unchecked — no check command ran)")
            }
            (false, true, true) => format!("{count_s} ready (parked), verified, 0 regressions"),
            (false, true, false) => {
                format!("{count_s} ready (parked, unchecked — no check command ran)")
            }
            (false, false, true) => format!("{count_s} verified, 0 regressions"),
            (false, false, false) => {
                format!("{count_s} merged (unchecked — no check command ran)")
            }
        };
        if deferred > 0 {
            let _ = write!(text, ", {deferred} deferred");
        }
        return text;
    }
    if matches!(report.target_move, TargetMove::TargetFailsCheck { .. }) {
        return "target branch failed check".to_owned();
    }
    if deferred > 0 {
        return format!("{deferred} deferred");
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
            },
        );
        parked_unchecked.checks_run = 0;
        assert_eq!(
            train_verdict(&parked_unchecked),
            "1 branch ready (parked, unchecked — no check command ran)"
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
}
