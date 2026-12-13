//! `gitgo`: keep parallel branches and coding agents shipping safely.
//!
//! * `gitgo scan [PATH] --from OLD --to NEW` diffs two API descriptions and
//!   reports every place in PATH the changes hit, as text, JSON or SARIF.
//! * `gitgo diff OLD NEW` prints the classified spec changes.
//! * `gitgo usages [PATH]` lists the vendor API usages the scanner finds.
//! * `gitgo bump --base REF` finds the vendor SDK and API version changes
//!   since REF (a pull request's base) and the code each one breaks.
//! * `gitgo merge` keeps many branches merging into one target: a branch
//!   map, a merge train, conflict-resolution jobs and work snapshots.
//! * `gitgo mcp` serves `scan`, `diff`, `usages` and the merge branch map to
//!   coding agents (Claude Code, Codex and other MCP clients) as Model Context
//!   Protocol tools on stdio.
//!
//! `gitgo scan --model anthropic|openai` also scans every other language
//! (Go, Ruby, Java, C#, PHP, Rust, Kotlin, Elixir and the rest, and files
//! whose language no table names) with a model, on the person's own key.
//! Without that flag nothing leaves the machine.
//!
//! Exit codes: 0 when nothing reaches `--fail-on`, 1 when something does,
//! 2 on a usage or I/O error (one line on stderr). With `--strict`, `scan`
//! and `usages` also exit 2 when a file could not be read, a source file
//! was skipped for a reason other than policy (dependency and hidden
//! directories, test files, links to files scanned anyway), or a file was
//! read with invalid bytes replaced (not scanned as written). `scan --model`
//! exits 2 when the model scan could not check every file it chose (the
//! provider was out of reach, refused the key or gave no usable answer), and
//! with `--strict` also when it stopped at its file or model-call limit.

mod auth;
mod badge;
mod bump;
mod check;
mod cli_common;
mod hooks;
mod merge;
mod model;
mod render;
mod replay;
mod runner;
mod setup;
mod ship;
mod tui;
mod watch;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::{Args, Parser, Subcommand, ValueEnum};
use gitgo_ast::{OperationIndex, ScanOptions, ScanReport, scan_repo};
use gitgo_core::{
    ApiUsage, ChangeKind, Impact, MatchConfidence, NullSink, SemanticChange, Severity, SpecDiff,
};
use gitgo_graphql::{GraphqlError, Schema};
use gitgo_spec::{DiffOptions, Document, SpecError, diff_documents, field_owner};

use cli_common::{exit_error, exit_findings, exit_ok};
pub(crate) use cli_common::{one_line, write_stdout};

const ROOT_AFTER_HELP: &str = "\
Quick start:
  gitgo check                      Run deterministic security, deps, and API checks
  gitgo check --full --offline     Audit the entire directory tree with zero network calls
  gitgo init                       Create .gitgo/config.toml and take an initial snapshot
  gitgo doctor                     Inspect git, snapshots, cloud auth, and agent MCP setup
  gitgo bump --base main           Find vendor SDK & API version changes since main
  gitgo usages                     List detected vendor API calls in the repository
  gitgo merge status               Show branch readiness, overlaps, and dirty worktrees
  gitgo ui                         Open the interactive terminal dashboard (or `--once` headless)
  gitgo mcp                        Start the MCP server on stdio for coding agents

Exit codes:
  0   Clean run / gate passed
  1   Findings reached --fail-on, gate refused, or status check not ready
  2   Usage error, I/O or git error, or incomplete --strict / model scan";

#[derive(Debug, Parser)]
#[command(
    name = "gitgo",
    version,
    about = "Self-maintaining APIs. Verified upgrade PRs before prod breaks — API impact scanner, deterministic security/dependency checks, local merge train, and MCP server.",
    after_help = ROOT_AFTER_HELP
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Unified deterministic security, secret, dependency, and external API check.
    ///
    /// With none of --security, --deps or --api, all three run. Network:
    /// --deps (so plain `gitgo check` too) sends package names and versions
    /// to api.osv.dev to look up advisories, unless --offline is set. No
    /// other option uses the network.
    Check(check::CheckArgs),
    /// Diff two API descriptions and report the code the changes affect.
    Scan(ScanArgs),
    /// Diff two API descriptions.
    Diff(DiffArgs),
    /// List the vendor API usages in a repository.
    Usages(UsagesArgs),
    /// Find the vendor SDK and API version changes since a commit and the
    /// code each one breaks.
    ///
    /// Reads `git` history at PATH. `--list-specs` prints the API
    /// descriptions to download into `--specs DIR`; the check itself never
    /// goes online.
    Bump(bump::BumpArgs),
    /// Keep many branches merging into one target without losing work:
    /// branch map, merge train, conflict-resolution jobs, work snapshots.
    #[command(after_help = merge::GUIDE)]
    Merge(merge::MergeArgs),
    /// Serve local checking/merging/scanning AND programmatic GitGo Cloud
    /// account tools, resources, and prompts to coding agents over MCP (stdio).
    ///
    /// Register it with an agent, e.g. `claude mcp add --scope user gitgo -- gitgo mcp`.
    /// Run `gitgo auth login` (or set `GITGO_API_KEY`) for full account access.
    /// `GITGO_MCP_TIMEOUT_SECS` limits one local run (default 300).
    Mcp,
    /// Connect, inspect, or disconnect GitGo Cloud account credentials used by `gitgo mcp`.
    Auth(auth::AuthArgs),
    /// Check local git, snapshots, and coding agent MCP registrations (read-only).
    Doctor(setup::DoctorArgs),
    /// Initialize `.gitgo/` in a repository, take an initial snapshot, and show
    /// agent MCP registration commands.
    Init(setup::InitArgs),
    /// Take GitGo agent jobs on this machine with your own coding CLI
    /// (Claude Code, Codex or Gemini CLI): `gitgo runner pair <code>`, then `gitgo runner`.
    Runner(runner::RunnerArgs),
    /// Install, inspect, or remove the GitGo git pre-commit hook.
    Hooks(hooks::HooksArgs),
    /// Watch a repository locally and run deterministic security/dependency checks on changes.
    Watch(watch::WatchArgs),
    /// Replay recorded HTTP interaction fixtures against an OpenAPI specification offline.
    Replay(replay::ReplayArgs),
    /// Open an interactive terminal dashboard for repository health, security,
    /// merge train, APIs, and agent setup (`--once` for headless snapshots).
    #[command(visible_aliases = ["tui", "dashboard"])]
    Ui(tui::UiArgs),
}

/// The lowest severity that makes the command exit 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FailOn {
    Breaking,
    Risky,
    Never,
}

impl FailOn {
    const fn threshold(self) -> Option<Severity> {
        match self {
            Self::Breaking => Some(Severity::Breaking),
            Self::Risky => Some(Severity::Risky),
            Self::Never => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ScanFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    Json,
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// Repository directory or single file to scan.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// The API description the code was written against: OpenAPI (JSON or
    /// YAML) or a GraphQL schema (SDL, or introspection JSON).
    #[arg(long, value_name = "OLD_SPEC")]
    from: PathBuf,
    /// The API description to move to, of the same kind.
    #[arg(long, value_name = "NEW_SPEC")]
    to: PathBuf,
    #[arg(long, value_enum, default_value_t = ScanFormat::Text)]
    format: ScanFormat,
    /// Shorthand for `--format json`.
    #[arg(long, conflicts_with = "format")]
    json: bool,
    /// Exit 1 when an impact is at or above this severity.
    #[arg(long, value_enum, default_value_t = FailOn::Breaking)]
    fail_on: FailOn,
    /// Also report impacts matched by field name only, on calls whose
    /// operation could not be resolved.
    #[arg(long)]
    include_heuristic: bool,
    #[command(flatten)]
    walk: WalkArgs,
    #[command(flatten)]
    model: ModelArgs,
}

#[derive(Debug, Args)]
struct ModelArgs {
    /// Also scan every language the syntax-tree scanner does not parse
    /// (TypeScript, JavaScript and Python are parsed) with a model, on your
    /// own key: `ANTHROPIC_API_KEY`, or `OPENAI_API_KEY` with `--model-id`
    /// or `OPENAI_MODEL` for any OpenAI-compatible API. Parts of the files
    /// that mention the API are sent to that provider; keys, certificates
    /// and `.env` files never are, and secrets in sent text are masked.
    #[arg(long, value_enum, value_name = "PROVIDER")]
    model: Option<model::Provider>,
    /// The model to use (default for Anthropic: claude-opus-5-5).
    #[arg(long, value_name = "ID", requires = "model")]
    model_id: Option<String>,
    /// Scanner settings: languages, globs, extra extensions, notes for the
    /// model and limits [default: PATH/.gitgo/scanner.toml].
    #[arg(long, value_name = "FILE", requires = "model")]
    scanner_config: Option<PathBuf>,
    /// Vendor name put on model-found usages [default: the first word of
    /// the API title].
    #[arg(long, requires = "model")]
    vendor: Option<String>,
}

#[derive(Debug, Args)]
struct WalkArgs {
    /// Scan test files (`*.test.ts`, `test_*.py`, `__tests__/`) too.
    #[arg(long)]
    include_tests: bool,
    /// Exit 2 when a file could not be read, a source file was skipped as
    /// too large, minified, generated, too deeply nested, in an unsupported
    /// format, or behind a link outside the root, or a file with invalid
    /// text bytes was read with replacement characters (applies to both
    /// `scan` and `usages`).
    #[arg(long)]
    strict: bool,
}

#[derive(Debug, Args)]
struct DiffArgs {
    /// The older API description: OpenAPI (JSON or YAML) or a GraphQL schema
    /// (SDL in a .graphql, .graphqls, .gql or .sdl file, or introspection JSON).
    old: PathBuf,
    /// The newer API description, of the same kind.
    new: PathBuf,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Shorthand for `--format json`.
    #[arg(long, conflicts_with = "format")]
    json: bool,
    /// Exit 1 when a change is at or above this severity.
    #[arg(long, value_enum, default_value_t = FailOn::Breaking)]
    fail_on: FailOn,
}

#[derive(Debug, Args)]
struct UsagesArgs {
    /// Repository directory or single file to scan.
    #[arg(default_value = ".")]
    path: PathBuf,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Shorthand for `--format json`.
    #[arg(long, conflicts_with = "format")]
    json: bool,
    #[command(flatten)]
    walk: WalkArgs,
}

#[derive(Debug, thiserror::Error)]
enum CliError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("{path}: {source}")]
    Spec { path: String, source: SpecError },
    #[error("{path}: {source}")]
    Graphql { path: String, source: GraphqlError },
    #[error(
        "{old} and {new} are not the same kind of API description (one is OpenAPI, the other GraphQL)"
    )]
    Mixed { old: String, new: String },
    #[error("{path} is larger than {limit} bytes; set GITGO_MAX_SPEC_BYTES to read it")]
    TooLarge { path: String, limit: u64 },
    #[error("cannot scan {path}: {source}")]
    Root {
        path: String,
        source: std::io::Error,
    },
    #[error("cannot write output: {0}")]
    Write(std::io::Error),
    #[error("{0}")]
    Git(String),
    #[error("cannot encode JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Scanner(#[from] gitgo_llmscan::ConfigError),
    #[error("{0}")]
    Model(String),
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            let _ignored = err.print();
            return exit_ok();
        }
        Err(err) if err.kind() == ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
            if std::env::args_os().len() > 1 {
                // A command without its subcommand (`gitgo hooks`): clap's
                // text is that command's own usage.
                eprint!("{}", err.render());
            } else {
                eprintln!(
                    "gitgo: a command is required (check, scan, diff, usages, bump, merge, ui, mcp, auth, doctor, init, runner, hooks, watch or replay); see `gitgo --help`"
                );
            }
            return exit_error();
        }
        Err(err) => {
            // clap's first paragraph, on one line: the error and its detail
            // (missing argument names, possible values) without the usage text.
            let rendered = err.render().to_string();
            let first = rendered.split("\n\n").next().unwrap_or("invalid arguments");
            eprintln!("gitgo: {}", one_line(first.trim_start_matches("error: ")));
            return exit_error();
        }
    };
    let result = match &cli.command {
        Command::Check(args) => check::run(args),
        Command::Scan(args) => scan(args),
        Command::Diff(args) => diff(args),
        Command::Usages(args) => usages(args),
        Command::Bump(args) => bump::bump(args),
        Command::Merge(args) => return merge::run(args),
        Command::Mcp => return mcp(),
        Command::Auth(args) => auth::run(args),
        Command::Doctor(args) => setup::doctor(args),
        Command::Init(args) => setup::init(args),
        Command::Runner(args) => return runner::run(args),
        Command::Hooks(args) => hooks::run(args),
        Command::Watch(args) => watch::run(args),
        Command::Replay(args) => replay::run(args),
        Command::Ui(args) => tui::run(args),
    };
    match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("gitgo: {}", one_line(&err.to_string()));
            exit_error()
        }
    }
}

/// Each tool call runs this same executable as a subprocess, so a crash or
/// a runaway scan never takes the server down.
fn mcp() -> ExitCode {
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(err) => {
            eprintln!("gitgo: cannot find the gitgo executable: {err}");
            return exit_error();
        }
    };
    match gitgo_mcp::serve_stdio(&gitgo_mcp::Subprocess::new(exe)) {
        Ok(()) => exit_ok(),
        Err(err) => {
            eprintln!("gitgo: {}", one_line(&err.to_string()));
            exit_error()
        }
    }
}

/// The largest API description read unless `GITGO_MAX_SPEC_BYTES` says
/// otherwise. Far above any published description, so it only stops input
/// that never ends (`/dev/zero`, a growing log) from filling memory.
const DEFAULT_MAX_SPEC_BYTES: u64 = 256 << 20;

fn max_spec_bytes() -> u64 {
    std::env::var("GITGO_MAX_SPEC_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_MAX_SPEC_BYTES)
}

/// An API description: an `OpenAPI` document or a GraphQL schema.
enum Api {
    OpenApi(Document),
    Graphql(Schema),
}

/// Read an API description. A GraphQL schema is told by its file name
/// (`.graphql`, `.graphqls`, `.gql`, `.sdl`) or by an introspection result
/// inside; anything else is read as `OpenAPI`.
fn read_api(path: &Path) -> Result<Api, CliError> {
    let (shown, bytes) = read_capped(path)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if gitgo_graphql::is_schema_file_name(name) || gitgo_graphql::is_introspection(&bytes) {
        return Schema::parse_bytes(&bytes)
            .map(Api::Graphql)
            .map_err(|source| CliError::Graphql {
                path: shown,
                source,
            });
    }
    Document::parse(&bytes)
        .map(Api::OpenApi)
        .map_err(|source| CliError::Spec {
            path: shown,
            source,
        })
}

/// Read an `OpenAPI` document (JSON or YAML).
fn read_spec(path: &Path) -> Result<Document, CliError> {
    let (shown, bytes) = read_capped(path)?;
    Document::parse(&bytes).map_err(|source| CliError::Spec {
        path: shown,
        source,
    })
}

/// The bytes of `path` (refused past [`max_spec_bytes`]), and the path as shown in errors.
fn read_capped(path: &Path) -> Result<(String, Vec<u8>), CliError> {
    use std::io::Read as _;
    let shown = path.display().to_string();
    let limit = max_spec_bytes();
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(limit.saturating_add(1)).read_to_end(&mut bytes))
        .map_err(|source| CliError::Read {
            path: shown.clone(),
            source,
        })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Err(CliError::TooLarge { path: shown, limit });
    }
    Ok((shown, bytes))
}

/// Two API descriptions, diffed.
struct Compared {
    diff: SpecDiff,
    /// The operations of both `OpenAPI` documents, when asked for.
    index: OperationIndex,
    /// The older schema, when the descriptions are GraphQL schemas: impacts
    /// are matched against it.
    graphql: Option<Schema>,
    /// The old and new `OpenAPI` documents.
    docs: Option<(Document, Document)>,
}

/// Name the object and field a change is to (`Order.customer_email was
/// removed`) instead of the description's JSON path. Run after matching:
/// the matcher merges changes by the differ's wording.
fn reword(docs: Option<&(Document, Document)>, change: &mut SemanticChange) {
    let Some((old, new)) = docs else {
        return;
    };
    // A removed field is only in the old description.
    let (first, second) = if change.kind == ChangeKind::PropertyRemoved {
        (old, new)
    } else {
        (new, old)
    };
    let owner =
        field_owner(first, &change.location).or_else(|| field_owner(second, &change.location));
    if let Some(message) = gitgo_bump::wording::object_message(change, owner) {
        change.message = message;
    }
}

/// Read and diff two descriptions; also index their operations when asked.
fn diff_specs(old_path: &Path, new_path: &Path, with_index: bool) -> Result<Compared, CliError> {
    match (read_api(old_path)?, read_api(new_path)?) {
        (Api::OpenApi(old), Api::OpenApi(new)) => {
            let diff = diff_documents(&old, &new, &DiffOptions::default()).map_err(|source| {
                CliError::Spec {
                    path: format!("{} -> {}", old_path.display(), new_path.display()),
                    source,
                }
            })?;
            let mut index = OperationIndex::new();
            if with_index {
                index.merge(OperationIndex::from_document(&old));
                index.merge(OperationIndex::from_document(&new));
            }
            Ok(Compared {
                diff,
                index,
                graphql: None,
                docs: Some((old, new)),
            })
        }
        (Api::Graphql(old), Api::Graphql(new)) => {
            // A schema has no version of its own: name each by its file.
            let name = |path: &Path| {
                path.file_name().map_or_else(
                    || path.display().to_string(),
                    |n| n.to_string_lossy().into_owned(),
                )
            };
            let options = gitgo_graphql::DiffOptions {
                from_version: name(old_path),
                to_version: name(new_path),
                ..gitgo_graphql::DiffOptions::default()
            };
            Ok(Compared {
                diff: gitgo_graphql::diff_schemas(&old, &new, &options),
                index: OperationIndex::new(),
                graphql: Some(old),
                docs: None,
            })
        }
        _ => Err(CliError::Mixed {
            old: old_path.display().to_string(),
            new: new_path.display().to_string(),
        }),
    }
}

fn check_root(path: &Path) -> Result<(), CliError> {
    std::fs::metadata(path)
        .map(|_| ())
        .map_err(|source| CliError::Root {
            path: path.display().to_string(),
            source,
        })
}

fn warn_file_errors(report: &ScanReport) {
    for error in &report.errors {
        let path = if error.path.is_empty() {
            String::new()
        } else {
            format!("{}: ", render::clean(&error.path))
        };
        eprintln!("gitgo: warning: {path}{}", one_line(&error.message));
    }
}

/// With `--strict`: one stderr line and exit 2 when the scan was incomplete.
/// When `count_lossy` is set, a file read with invalid bytes replaced
/// (`report.lossy`) counts as incomplete too, because its text was not matched
/// as written.
fn strict_failure(report: &ScanReport, strict: bool, count_lossy: bool) -> Option<ExitCode> {
    if !strict {
        return None;
    }
    let skipped = report
        .skipped
        .iter()
        .filter(|s| !s.reason.is_policy())
        .count();
    let unreadable = report.errors.len();
    let lossy = if count_lossy { report.lossy.len() } else { 0 };
    if skipped == 0 && unreadable == 0 && lossy == 0 {
        return None;
    }
    // A lossy file was read, just with invalid bytes replaced. It gets its own
    // wording so it is not reported as a file that could not be read.
    let lossy_note = (lossy > 0).then(|| {
        format!(
            "{} read with invalid bytes replaced",
            render::plural(lossy, "path was", "paths were"),
        )
    });
    match (unreadable + skipped > 0, lossy_note) {
        (true, Some(note)) => eprintln!(
            "gitgo: --strict: {} could not be read and {} skipped; {note}",
            render::plural(unreadable, "path", "paths"),
            render::plural(skipped, "source file was", "source files were"),
        ),
        (true, None) => eprintln!(
            "gitgo: --strict: {} could not be read and {} skipped",
            render::plural(unreadable, "path", "paths"),
            render::plural(skipped, "source file was", "source files were"),
        ),
        (false, Some(note)) => eprintln!("gitgo: --strict: {note}"),
        (false, None) => {}
    }
    Some(exit_error())
}

fn exit_code(worst: Option<Severity>, fail_on: FailOn) -> ExitCode {
    match (worst, fail_on.threshold()) {
        (Some(worst), Some(threshold)) if worst >= threshold => exit_findings(),
        _ => exit_ok(),
    }
}

fn scan(args: &ScanArgs) -> Result<ExitCode, CliError> {
    let Compared {
        mut diff,
        index,
        graphql,
        docs,
    } = diff_specs(&args.from, &args.to, true)?;
    // A change that only exists because one version's description is wrong
    // does not reach the code.
    let (from, to) = (diff.from_version.clone(), diff.to_version.clone());
    diff.changes
        .retain(|c| gitgo_bump::errata::erratum(c, &from, &to).is_none());
    check_root(&args.path)?;
    let options = ScanOptions {
        scan_id: "cli".to_owned(),
        // GraphQL changes are matched below, against the documents the
        // calls send, not by HTTP operation.
        diff: graphql.is_none().then(|| diff.clone()),
        index,
        include_heuristic: args.include_heuristic,
        include_tests: args.walk.include_tests,
        ..ScanOptions::default()
    };
    let mut report = scan_repo(&args.path, &options, &NullSink);
    if let Some(old) = &graphql {
        // Calls on a receiver known by name only are matched too under
        // --include-heuristic, as heuristic impacts.
        let unsure: &[ApiUsage] = if args.include_heuristic {
            &report.name_only
        } else {
            &[]
        };
        let usages: Vec<ApiUsage> = report.usages.iter().chain(unsure).cloned().collect();
        // The repository's documents decide how many impacts there are: a
        // few kilobytes against a type that gains many values make tens of
        // thousands. Past the cap the list is incomplete, and an incomplete
        // list is never printed as the full one.
        let matched = gitgo_graphql::match_impacts_bounded(old, &diff, &usages);
        if !matched.is_complete() {
            eprintln!("gitgo: {}", graphql_cut(&matched));
            return Ok(exit_error());
        }
        report.impacts = matched.impacts;
        if !unsure.is_empty() {
            let unsure_spans: std::collections::HashSet<&gitgo_core::Span> =
                unsure.iter().map(|u| &u.span).collect();
            for impact in &mut report.impacts {
                if unsure_spans.contains(&impact.usage.span) {
                    impact.confidence = MatchConfidence::Heuristic;
                }
            }
        }
    }
    let model_gap = if let Some(provider) = args.model.model {
        model_scan(args, provider, &diff, &mut report)?
    } else {
        model_scan_hint(args, &diff);
        None
    };
    for impact in &mut report.impacts {
        reword(docs.as_ref(), &mut impact.change);
    }
    warn_file_errors(&report);
    let format = if args.json {
        ScanFormat::Json
    } else {
        args.format
    };
    let output = match format {
        ScanFormat::Text => render::scan_text(&diff, &report),
        ScanFormat::Json => render::scan_json(&diff, &report)?,
        ScanFormat::Sarif => render::sarif(&args.path, &report)?,
    };
    write_stdout(&output)?;
    // The user asked for these files to be checked: a scan that could not
    // is never a pass. Its own limit counts like a skipped file.
    if let Some(gap) = model_gap.filter(|gap| !gap.limit_only || args.walk.strict) {
        eprintln!(
            "gitgo: the model scan could not check every file: {}",
            gap.reason
        );
        return Ok(exit_error());
    }
    if let Some(code) = strict_failure(&report, args.walk.strict, true) {
        return Ok(code);
    }
    let worst = report.impacts.iter().map(|i| i.change.severity).max();
    Ok(exit_code(worst, args.fail_on))
}

/// Why a GraphQL match stopped short, for one stderr line.
fn graphql_cut(matched: &gitgo_graphql::MatchedImpacts) -> String {
    let mut reason = Vec::new();
    if let Some(first) = matched.capped_files.first() {
        let more = match matched.capped_files.len() - 1 {
            0 => String::new(),
            n => format!(" (and {})", render::plural(n, "other file", "other files")),
        };
        reason.push(format!(
            "more than {} impacts in {}{more}",
            gitgo_graphql::MAX_FILE_IMPACTS,
            render::clean(first)
        ));
    }
    if matched.scan_capped {
        reason.push(format!(
            "more than {} impacts in all",
            gitgo_graphql::MAX_SCAN_IMPACTS
        ));
    }
    format!(
        "the GraphQL match stopped short ({}); nothing printed, because the list would be incomplete",
        reason.join("; ")
    )
}

/// Why a `--model` scan did not check every file it chose.
struct ModelGap {
    reason: String,
    /// Only the scan's own file or model-call limit stopped it.
    limit_only: bool,
}

impl ModelGap {
    fn of(found: &gitgo_llmscan::ModelScanReport) -> Option<Self> {
        if let Some(first) = found.errors.first() {
            let path = if first.path.is_empty() {
                String::new()
            } else {
                format!("{}: ", render::clean(&first.path))
            };
            let more = match found.errors.len() - 1 {
                0 => String::new(),
                n => format!(" (and {})", render::plural(n, "other file", "other files")),
            };
            return Some(Self {
                reason: format!("{path}{}{more}", one_line(&first.message)),
                limit_only: false,
            });
        }
        // Out of reach or cancelled leaves parts `Stopped`; the limit, `Budget`.
        found.stopped.clone().map(|reason| Self {
            reason,
            limit_only: !found
                .skipped
                .iter()
                .any(|s| s.reason == gitgo_llmscan::SkipReason::Stopped),
        })
    }
}

/// `--model`: scans the files the syntax-tree scan does not parse, adds what
/// the model found to `report` (its errors and early stop to
/// `report.errors`), and prints a summary on stderr. Returns why it could
/// not check every file, when it could not.
fn model_scan(
    args: &ScanArgs,
    provider: model::Provider,
    diff: &SpecDiff,
    report: &mut ScanReport,
) -> Result<Option<ModelGap>, CliError> {
    let client = model::CurlModel::from_env(provider, args.model.model_id.as_deref())
        .map_err(CliError::Model)?;
    let config = scanner_config(args)?;
    let vendor = model_vendor(args, diff);
    let scan = gitgo_llmscan::ModelScan {
        vendor: &vendor,
        diff,
        config: &config.model,
        include_heuristic: args.include_heuristic,
        cancel: None,
    };
    let found = model::block_on(gitgo_llmscan::scan_repo(&args.path, &scan, &client))?;
    // Files the model read in full are no longer skipped, nor are the
    // hidden directories (`.github`) it read files in.
    report.skipped.retain(|s| {
        if s.reason.is_directory() {
            let dir = format!("{}/", s.path);
            !found.read.iter().any(|r| r.starts_with(&dir))
        } else {
            !found.read.contains(&s.path)
        }
    });
    report.files_skipped = report
        .skipped
        .iter()
        .filter(|s| !s.reason.is_directory())
        .count() as u64;
    report.files_scanned += found.read.len() as u64;
    // A site the syntax-tree scan reported already (`parsed_languages`) is
    // kept once, as that scan found it.
    let fresh: Vec<Impact> = found
        .impacts()
        .into_iter()
        .filter(|m| {
            !report.impacts.iter().any(|a| {
                a.usage.span.file == m.usage.span.file
                    && a.change == m.change
                    && a.usage.span.start.line <= m.usage.span.end.line
                    && m.usage.span.start.line <= a.usage.span.end.line
            })
        })
        .collect();
    report.impacts.extend(fresh);
    report.impacts.sort_by(|a, b| {
        (&a.usage.span.file, a.usage.span.start.line)
            .cmp(&(&b.usage.span.file, b.usage.span.start.line))
    });
    // Printed with the other errors, and SARIF tool notifications.
    report
        .errors
        .extend(found.errors.iter().map(|error| gitgo_ast::FileError {
            path: error.path.clone(),
            message: one_line(&error.message),
        }));
    if let Some(reason) = &found.stopped {
        report.errors.push(gitgo_ast::FileError {
            path: "model scan".to_owned(),
            message: format!("stopped early: {reason}"),
        });
    }
    let languages: Vec<String> = found
        .languages
        .iter()
        .map(|(name, files)| format!("{name} {files}"))
        .collect();
    eprintln!(
        "gitgo: model scan ({}): {} sent of {} considered{}; {}, {} model {}; {} input and {} output tokens",
        found.model.as_deref().unwrap_or(client.model()),
        render::plural(
            usize::try_from(found.files_sent).unwrap_or(usize::MAX),
            "file",
            "files"
        ),
        found.files_considered,
        if languages.is_empty() {
            String::new()
        } else {
            format!(" ({})", languages.join(", "))
        },
        render::plural(found.findings.len(), "impact", "impacts"),
        found.model_calls,
        if found.model_calls == 1 {
            "call"
        } else {
            "calls"
        },
        found.usage.input_tokens,
        found.usage.output_tokens,
    );
    Ok(ModelGap::of(&found))
}

fn scanner_config(args: &ScanArgs) -> Result<gitgo_llmscan::ScannerConfig, CliError> {
    let mut config = match &args.model.scanner_config {
        Some(path) => gitgo_llmscan::ScannerConfig::load(path)?,
        None if args.path.is_dir() => gitgo_llmscan::ScannerConfig::for_repo(&args.path)?,
        None => gitgo_llmscan::ScannerConfig::default(),
    };
    config.model.include_tests |= args.walk.include_tests;
    Ok(config)
}

fn model_vendor(args: &ScanArgs, diff: &SpecDiff) -> String {
    args.model
        .vendor
        .clone()
        .unwrap_or_else(|| gitgo_llmscan::vendor_from_title(diff.title.as_deref()))
}

/// Without `--model`: one stderr line when files in other languages mention
/// the API, saying how to scan them. Reads files on this machine only.
fn model_scan_hint(args: &ScanArgs, diff: &SpecDiff) {
    let Ok(config) = scanner_config(args) else {
        return;
    };
    if !config.model.enabled {
        return;
    }
    let vendor = model_vendor(args, diff);
    let scan = gitgo_llmscan::ModelScan {
        vendor: &vendor,
        diff,
        config: &config.model,
        include_heuristic: args.include_heuristic,
        cancel: None,
    };
    let Ok(selection) = gitgo_llmscan::select(&args.path, &scan) else {
        return;
    };
    if selection.sources.is_empty() {
        return;
    }
    let mut languages = std::collections::BTreeMap::<&str, usize>::new();
    for source in &selection.sources {
        *languages.entry(source.language.name()).or_default() += 1;
    }
    let mut counts: Vec<(&str, usize)> = languages.into_iter().collect();
    counts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let named: Vec<String> = counts
        .iter()
        .take(5)
        .map(|(name, n)| format!("{name} {n}"))
        .collect();
    eprintln!(
        "gitgo: {} in other languages ({}{}) {} this API; add --model anthropic or --model openai to scan {} with your own key",
        render::plural(selection.sources.len(), "file", "files"),
        named.join(", "),
        if counts.len() > 5 { ", ..." } else { "" },
        if selection.sources.len() == 1 {
            "mentions"
        } else {
            "mention"
        },
        if selection.sources.len() == 1 {
            "it"
        } else {
            "them"
        },
    );
}

fn diff(args: &DiffArgs) -> Result<ExitCode, CliError> {
    let Compared { mut diff, docs, .. } = diff_specs(&args.old, &args.new, false)?;
    for change in &mut diff.changes {
        reword(docs.as_ref(), change);
    }
    let format = if args.json { Format::Json } else { args.format };
    let output = match format {
        Format::Text => render::diff_text(&diff),
        Format::Json => render::diff_json(&diff)?,
    };
    write_stdout(&output)?;
    Ok(exit_code(diff.max_severity(), args.fail_on))
}

fn usages(args: &UsagesArgs) -> Result<ExitCode, CliError> {
    check_root(&args.path)?;
    let options = ScanOptions {
        scan_id: "cli".to_owned(),
        include_tests: args.walk.include_tests,
        ..ScanOptions::default()
    };
    let report = scan_repo(&args.path, &options, &NullSink);
    warn_file_errors(&report);
    let format = if args.json { Format::Json } else { args.format };
    let output = match format {
        Format::Text => render::usages_text(&report),
        Format::Json => render::usages_json(&report)?,
    };
    write_stdout(&output)?;
    Ok(strict_failure(&report, args.walk.strict, true).unwrap_or_else(exit_ok))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_failure_counts_lossy_files_for_scan_and_usages_parity() {
        let report = ScanReport {
            scan_id: "test".to_owned(),
            root: ".".to_owned(),
            files_scanned: 1,
            files_parsed: 1,
            files_skipped: 0,
            usages: Vec::new(),
            name_only: Vec::new(),
            impacts: Vec::new(),
            skipped: Vec::new(),
            lossy: vec!["src/latin.ts".to_owned()],
            errors: Vec::new(),
            elapsed_ms: 0,
        };
        assert_eq!(strict_failure(&report, false, true), None);
        assert_eq!(strict_failure(&report, true, false), None);
        assert_eq!(strict_failure(&report, true, true), Some(exit_error()));
    }
}
