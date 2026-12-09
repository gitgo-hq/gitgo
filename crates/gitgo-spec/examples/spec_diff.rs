//! Diff two OpenAPI documents and print every classified change.
//!
//! ```text
//! cargo run -p gitgo-spec --example spec_diff -- old.json new.json
//! ```

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [old, new] = args.as_slice() else {
        eprintln!("usage: spec_diff <old.json|yaml> <new.json|yaml>");
        return ExitCode::from(2);
    };
    let read = |path: &str| std::fs::read(path).map_err(|e| format!("{path}: {e}"));
    let (old, new) = match (read(old), read(new)) {
        (Ok(o), Ok(n)) => (o, n),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let started = std::time::Instant::now();
    let diff = match gitgo_spec::diff(&old, &new) {
        Ok(diff) => diff,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let elapsed = started.elapsed();
    for change in &diff.changes {
        println!(
            "{:<8} {:<44} {}\n         {}",
            change.severity.as_str().to_uppercase(),
            change.rule_id(),
            change.location,
            change.message
        );
    }
    let s = diff.summary();
    println!(
        "\n{} → {}: {} breaking, {} risky, {} info across {} broken {} ({:.1?})",
        diff.from_version,
        diff.to_version,
        s.breaking,
        s.risky,
        s.info,
        s.operations_broken,
        if s.operations_broken == 1 {
            "operation"
        } else {
            "operations"
        },
        elapsed
    );
    if diff.has_breaking() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
