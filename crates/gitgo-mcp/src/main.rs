//! `gitgo-mcp`: run the GitGo MCP server on stdio.
//!
//! The same server also ships inside the CLI as `gitgo mcp`. This binary is
//! for clients that want a dedicated command; it runs the `gitgo` found on
//! `PATH`, or the one `GITGO_BIN` names.

use std::process::ExitCode;

use gitgo_mcp::{Subprocess, serve_stdio};

const USAGE: &str = "gitgo-mcp: GitGo's Model Context Protocol server (JSON-RPC over stdio).

Exposes 28 tools (local checking, dependency & API inventory, merging, conflict resolution, shipping, API
scanning + full programmatic GitGo Cloud account control, 24/7 upstream trackers & vendor-upgrade PRs,
derived repo intelligence, and VCS-agnostic changeset gating), live resources, and workflow prompts.

Register it with a coding agent:
  claude mcp add --scope user gitgo -- gitgo mcp
  codex mcp add gitgo -- gitgo mcp

Connect your GitGo Cloud account (once, securely in keychain / 0600 config):
  gitgo auth login

Environment:
  GITGO_API_KEY           GitGo organisation API key (optional if `gitgo auth login` was run)
  GITGO_API_URL           GitGo API origin (default https://gitgo.dev)
  GITGO_BIN               gitgo executable to run (default: gitgo on PATH)
  GITGO_MCP_TIMEOUT_SECS  limit on one local gitgo run (default: 300)";

fn main() -> ExitCode {
    if let Some(arg) = std::env::args().nth(1) {
        let code = match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                ExitCode::SUCCESS
            }
            "-V" | "--version" => {
                println!("gitgo-mcp {}", env!("CARGO_PKG_VERSION"));
                ExitCode::SUCCESS
            }
            other => {
                eprintln!("gitgo-mcp: unexpected argument `{other}`; see `gitgo-mcp --help`");
                ExitCode::from(2)
            }
        };
        return code;
    }
    match serve_stdio(&Subprocess::from_env()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("gitgo-mcp: {err}");
            ExitCode::from(2)
        }
    }
}
