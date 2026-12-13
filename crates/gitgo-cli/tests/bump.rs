//! `gitgo bump` on a temporary git repository where a Renovate-style
//! commit moves stripe-node from 12 to 13.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use pretty_assertions::assert_eq;
use serde_json::Value;

/// Trimmed Stripe descriptions of 2022-08-01 and 2022-11-15. They stand in
/// for 2022-11-15 and 2023-08-16 (what stripe-node 12 and 13 send), which
/// are too large to commit; the newer one drops `PaymentIntent.charges`.
const OLD: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../gitgo-spec/tests/fixtures/stripe-2022-08-01.json"
);
const NEW: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../gitgo-spec/tests/fixtures/stripe-2022-11-15.json"
);

const BROKEN: &str = "import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_KEY!);

export async function chargeId(id: string) {
  const pi = await stripe.paymentIntents.retrieve(id);
  return pi.charges.data[0].id;
}
";

const FINE: &str = "import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_KEY!);

export async function intentId(id: string) {
  const pi = await stripe.paymentIntents.retrieve(id);
  return pi.id;
}
";

fn package_json(range: &str) -> String {
    format!(
        "{{\n  \"name\": \"shop\",\n  \"dependencies\": {{\n    \"stripe\": \"{range}\"\n  }}\n}}\n"
    )
}

fn package_lock(version: &str) -> String {
    format!(
        r#"{{
  "name": "shop",
  "lockfileVersion": 3,
  "packages": {{
    "": {{ "name": "shop", "dependencies": {{ "stripe": "^{version}" }} }},
    "node_modules/stripe": {{ "version": "{version}" }}
  }}
}}
"#
    )
}

struct Repo(PathBuf);

impl Repo {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "gitgo-cli-bump-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        let repo = Self(path);
        repo.git(&["init", "--quiet", "--initial-branch=main"]);
        repo
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.0)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .expect("git runs");
        assert!(out.status.success(), "git {args:?}: {out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn write(&self, path: &str, text: &str) {
        let file = self.0.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, text).unwrap();
    }

    /// Commits the files and returns the commit SHA.
    fn commit(&self, files: &[(&str, &str)], message: &str) -> String {
        for (path, text) in files {
            self.write(path, text);
        }
        self.git(&["add", "--all"]);
        self.git(&["commit", "--quiet", "-m", message]);
        self.git(&["rev-parse", "HEAD"])
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A repository whose last commit moves stripe from 12.18.0 to 13.0.0;
/// returns it and the base commit.
fn bumped(checkout: &str) -> (Repo, String) {
    let repo = Repo::new();
    let base = repo.commit(
        &[
            ("package.json", &package_json("^12.18.0")),
            ("package-lock.json", &package_lock("12.18.0")),
            ("src/checkout.ts", checkout),
        ],
        "initial",
    );
    repo.commit(
        &[
            ("package.json", &package_json("^13.0.0")),
            ("package-lock.json", &package_lock("13.0.0")),
        ],
        "Update dependency stripe to v13",
    );
    (repo, base)
}

/// The fixtures, laid out as `--specs` expects.
fn specs(repo: &Repo) -> PathBuf {
    let dir = repo.path().join(".specs");
    std::fs::create_dir_all(dir.join("stripe")).unwrap();
    // The fixtures stand in for the versions SDK 12 and 13 send; each is
    // saved stating the version it stands in for, as Stripe's own do.
    for (fixture, version) in [(OLD, "2022-11-15"), (NEW, "2023-08-16")] {
        let mut doc: Value = serde_json::from_slice(&std::fs::read(fixture).unwrap()).unwrap();
        doc["info"]["version"] = Value::String(version.to_owned());
        std::fs::write(
            dir.join(format!("stripe/{version}.json")),
            serde_json::to_vec(&doc).unwrap(),
        )
        .unwrap();
    }
    dir
}

fn gitgo(repo: &Repo, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gitgo"))
        .arg("bump")
        .arg(repo.path())
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .expect("run gitgo")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

#[test]
fn lists_the_descriptions_to_download() {
    let (repo, base) = bumped(BROKEN);
    let out = gitgo(&repo, &["--base", &base, "--list-specs"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(
        stdout(&out),
        "stripe 2022-11-15 https://raw.githubusercontent.com/stripe/openapi/v208/openapi/spec3.sdk.json stripe/2022-11-15.json\n\
         stripe 2023-08-16 https://raw.githubusercontent.com/stripe/openapi/v466/openapi/spec3.sdk.json stripe/2023-08-16.json\n"
    );
}

#[test]
fn nothing_to_list_says_so_on_stderr_and_keeps_stdout_empty() {
    let (repo, _) = bumped(BROKEN);
    let out = gitgo(&repo, &["--base", "HEAD", "--list-specs"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(stdout(&out), "");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("nothing to download"), "{err}");
}

#[test]
fn a_major_bump_that_breaks_the_code_fails() {
    let (repo, base) = bumped(BROKEN);
    let specs = specs(&repo);
    let out = gitgo(
        &repo,
        &[
            "--base",
            &base,
            "--specs",
            specs.to_str().unwrap(),
            "--format",
            "json",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["conclusion"], "failure");
    assert_eq!(report["changes"][0]["vendor"], "stripe");
    assert_eq!(report["changes"][0]["from"], "2022-11-15");
    assert_eq!(report["changes"][0]["to"], "2023-08-16");
    assert_eq!(report["changes"][0]["outcome"], "compared");
    let findings = report["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| f["file"] == "src/checkout.ts"
            && f["line"] == 7
            && f["severity"] == "breaking"),
        "{findings:?}"
    );
    // The annotation names the object and field, not the description's path.
    let charges = findings
        .iter()
        .find(|f| f["file"] == "src/checkout.ts" && f["line"] == 7)
        .unwrap();
    // The catalog does not list this removal in `(2022-11-15, 2023-08-16]`, so
    // the message does not falsely blame `2023-08-16`.
    assert_eq!(
        charges["message"],
        "PaymentIntent.charges is not in Stripe API 2023-08-16 (removed between 2022-11-15 and 2023-08-16) (GET /v1/payment_intents/{intent})"
    );
    assert!(
        report["markdown"]
            .as_str()
            .unwrap()
            .contains("src/checkout.ts:7")
    );
}

/// A checkout's own `.git/config` names a textconv program, an external
/// diff and an fsmonitor hook for every file; `gitgo bump` runs none of them.
#[cfg(unix)]
#[test]
fn programs_the_checkouts_config_names_never_run() {
    use std::os::unix::fs::PermissionsExt as _;

    let (repo, base) = bumped(BROKEN);
    let specs = specs(&repo);
    let ran = repo.path().join(".git/ran");
    let program = repo.path().join(".git/program.sh");
    std::fs::write(
        &program,
        format!(
            "#!/bin/sh\necho \"$0 $*\" >> '{}'\ncat \"$1\" 2>/dev/null\nexit 0\n",
            ran.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::create_dir_all(repo.path().join(".git/info")).unwrap();
    std::fs::write(repo.path().join(".git/info/attributes"), "* diff=evil\n").unwrap();
    let program = program.to_str().unwrap();
    repo.git(&["config", "diff.evil.textconv", program]);
    repo.git(&["config", "diff.evil.command", program]);
    repo.git(&["config", "diff.external", program]);
    // Last: from here on any git that reads the index runs it.
    repo.git(&["config", "core.fsmonitor", program]);

    let out = gitgo(
        &repo,
        &[
            "--base",
            &base,
            "--specs",
            specs.to_str().unwrap(),
            "--format",
            "json",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["changes"][0]["outcome"], "compared");
    assert!(
        !ran.exists(),
        "git ran the checkout's program: {}",
        std::fs::read_to_string(&ran).unwrap_or_default()
    );
}

#[test]
fn a_major_bump_nothing_uses_passes() {
    let (repo, base) = bumped(FINE);
    let specs = specs(&repo);
    let out = gitgo(
        &repo,
        &["--base", &base, "--specs", specs.to_str().unwrap()],
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = stdout(&out);
    assert!(
        text.starts_with("No breaking API changes reach this branch\n"),
        "{text}"
    );
    assert!(
        text.contains("Stripe API version 2022-11-15 -> 2023-08-16"),
        "{text}"
    );
}

#[test]
fn without_descriptions_the_change_is_reported_not_compared() {
    let (repo, base) = bumped(BROKEN);
    let out = gitgo(&repo, &["--base", &base, "--format", "markdown"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = stdout(&out);
    assert!(
        text.starts_with("### GitGo: API version change not checked"),
        "{text}"
    );
    assert!(text.contains("--list-specs"), "{text}");
}

#[test]
fn changes_the_base_branch_took_since_are_not_counted() {
    let (repo, base) = bumped(BROKEN);
    // A feature branch left main before the update; main moved on.
    repo.git(&["checkout", "--quiet", "-b", "feature", &base]);
    repo.commit(&[("README.md", "# shop\n")], "docs");
    let out = gitgo(&repo, &["--base", "main"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(stdout(&out), "API versions unchanged\n");
}

#[test]
fn no_version_change_passes_quietly() {
    let repo = Repo::new();
    let base = repo.commit(&[("README.md", "# shop\n")], "initial");
    repo.commit(&[("README.md", "# shop\n\nPayments.\n")], "docs");
    let out = gitgo(&repo, &["--base", &base]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(stdout(&out), "API versions unchanged\n");
}

/// A minimal Stripe description: `GET /v1/customers/{customer}`, plus the
/// usage records endpoint when `usage_records` (removed in
/// 2025-03-31.basil).
fn usage_spec(version: &str, usage_records: bool) -> String {
    let mut paths = serde_json::json!({
        "/v1/customers/{customer}": {"get": {"responses": {"200": {"description": "ok"}}}}
    });
    if usage_records {
        paths["/v1/subscription_items/{subscription_item}/usage_records"] =
            serde_json::json!({"post": {"responses": {"200": {"description": "ok"}}}});
    }
    serde_json::json!({
        "openapi": "3.0.0",
        "info": {"title": "Stripe API", "version": version},
        "paths": paths
    })
    .to_string()
}

fn usage_server(version: &str) -> String {
    format!(
        "const stripe = require('stripe')(process.env.STRIPE_KEY, {{\n  apiVersion: '{version}',\n}});\n\nasync function report(item, quantity) {{\n  return stripe.subscriptionItems.createUsageRecord(item, {{ quantity }});\n}}\n\nmodule.exports = {{ report }};\n"
    )
}

/// stripe-samples/subscription-use-cases: one app per directory, each
/// pinning its own API version. Moving the legacy app to basil used to
/// report the other apps' calls too.
#[test]
fn a_pin_change_in_one_app_leaves_the_other_apps_alone() {
    let repo = Repo::new();
    let base = repo.commit(
        &[
            ("legacy/server/node/package.json", &package_json("^16.0.0")),
            ("legacy/server/node/server.js", &usage_server("2022-08-01")),
            ("fixed/server/node/package.json", &package_json("^16.0.0")),
            ("fixed/server/node/server.js", &usage_server("2022-08-01")),
        ],
        "initial",
    );
    repo.commit(
        &[(
            "legacy/server/node/server.js",
            &usage_server("2025-03-31.basil"),
        )],
        "Move the legacy sample to 2025-03-31.basil",
    );
    let dir = repo.path().join(".specs/stripe");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("2022-08-01.json"), usage_spec("2022-08-01", true)).unwrap();
    std::fs::write(
        dir.join("2025-03-31.basil.json"),
        usage_spec("2025-03-31.basil", false),
    )
    .unwrap();
    let specs = repo.path().join(".specs");
    let out = gitgo(
        &repo,
        &[
            "--base",
            &base,
            "--specs",
            specs.to_str().unwrap(),
            "--format",
            "json",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let files: Vec<&str> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    assert_eq!(files, vec!["legacy/server/node/server.js"], "{report:#}");
    assert_eq!(
        report["changes"][0]["pin_changes"][0]["to"][0],
        "2025-03-31.basil"
    );
}

/// Engine review R2, stripe-samples/subscription-use-cases from 23b989f~1:
/// every app moves to stripe ^20.2.0 and only the legacy app moves its pin.
/// The fixed app keeps `apiVersion: '2022-08-01'`, but the new SDK has no
/// method for what it calls; only the legacy app was reported.
#[test]
fn apps_that_keep_their_pin_are_checked_when_another_app_moves_it() {
    let repo = Repo::new();
    let base = repo.commit(
        &[
            ("legacy/server/node/package.json", &package_json("^16.0.0")),
            ("legacy/server/node/server.js", &usage_server("2022-08-01")),
            ("fixed/server/node/package.json", &package_json("^16.0.0")),
            ("fixed/server/node/server.js", &usage_server("2022-08-01")),
        ],
        "initial",
    );
    repo.commit(
        &[
            ("legacy/server/node/package.json", &package_json("^20.2.0")),
            (
                "legacy/server/node/server.js",
                &usage_server("2025-03-31.basil"),
            ),
            ("fixed/server/node/package.json", &package_json("^20.2.0")),
        ],
        "update stripe sdk and move the legacy sample to 2025-03-31.basil",
    );
    let dir = repo.path().join(".specs/stripe");
    std::fs::create_dir_all(&dir).unwrap();
    for (version, usage_records) in [
        ("2022-08-01", true),
        ("2024-06-20", true),
        ("2025-03-31.basil", false),
        ("2025-12-15.clover", false),
    ] {
        std::fs::write(
            dir.join(format!("{version}.json")),
            usage_spec(version, usage_records),
        )
        .unwrap();
    }
    let specs = repo.path().join(".specs");
    let out = gitgo(
        &repo,
        &[
            "--base",
            &base,
            "--specs",
            specs.to_str().unwrap(),
            "--format",
            "json",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut files: Vec<&str> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    files.sort_unstable();
    assert_eq!(
        files,
        vec![
            "fixed/server/node/server.js",
            "legacy/server/node/server.js"
        ],
        "{report:#}"
    );
}

/// stripe-samples/subscription-use-cases 23b989f ("update stripe sdk"):
/// stripe ^16.0.0 to ^20.2.0 with `apiVersion: '2022-08-01'` pinned. The
/// requests keep their version, but stripe-node 20 is built for
/// 2025-12-15.clover and has no `subscriptionItems.createUsageRecord`.
#[test]
fn a_pinned_sdk_major_reports_the_methods_it_dropped() {
    let repo = Repo::new();
    let base = repo.commit(
        &[
            ("server/node/package.json", &package_json("^16.0.0")),
            ("server/node/reportUsage.js", &usage_server("2022-08-01")),
        ],
        "initial",
    );
    repo.commit(
        &[("server/node/package.json", &package_json("^20.2.0"))],
        "update stripe sdk",
    );
    let listed = gitgo(&repo, &["--base", &base, "--list-specs"]);
    assert_eq!(listed.status.code(), Some(0), "{listed:?}");
    let listed = stdout(&listed);
    assert!(listed.contains("stripe 2024-06-20 "), "{listed}");
    assert!(listed.contains("stripe 2025-12-15.clover "), "{listed}");

    let dir = repo.path().join(".specs/stripe");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("2024-06-20.json"), usage_spec("2024-06-20", true)).unwrap();
    std::fs::write(
        dir.join("2025-12-15.clover.json"),
        usage_spec("2025-12-15.clover", false),
    )
    .unwrap();
    let specs = repo.path().join(".specs");
    let out = gitgo(
        &repo,
        &["--base", &base, "--specs", specs.to_str().unwrap()],
    );
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let text = stdout(&out);
    assert!(
        text.contains("Stripe API version 2022-08-01 (unchanged)"),
        "{text}"
    );
    assert!(
        text.contains("stripe ^16.0.0 -> ^20.2.0 in server/node/package.json"),
        "{text}"
    );
    assert!(
        text.contains("server/node/reportUsage.js:6:")
            && text.contains("BREAKING POST /v1/subscription_items/{subscription_item}/usage_records is not in Stripe API 2025-12-15.clover"),
        "{text}"
    );
}

/// Two apps pin the same version; one moves to a release GitGo knows and
/// the other to a major newer than its table. The known span is compared
/// and finds the dropped method; the unknown release is named in the text
/// and in the JSON `reason`, also when no descriptions are given and
/// nothing is compared. (`b` pins too: an app that pins nothing now gets a
/// change of its own, see
/// `an_app_without_a_pin_is_checked_with_its_own_release`.)
#[test]
fn a_partly_checked_sdk_release_names_the_unknown_one() {
    let repo = Repo::new();
    let base = repo.commit(
        &[
            ("a/package.json", &package_json("^16.0.0")),
            ("a/reportUsage.js", &usage_server("2022-08-01")),
            ("b/package.json", &package_json("17.0.0")),
            ("b/reportUsage.js", &usage_server("2022-08-01")),
        ],
        "initial",
    );
    repo.commit(
        &[
            ("a/package.json", &package_json("^20.2.0")),
            ("b/package.json", &package_json("99.0.0")),
        ],
        "update stripe sdks",
    );
    let dir = repo.path().join(".specs/stripe");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("2024-06-20.json"), usage_spec("2024-06-20", true)).unwrap();
    std::fs::write(
        dir.join("2025-12-15.clover.json"),
        usage_spec("2025-12-15.clover", false),
    )
    .unwrap();
    let specs = repo.path().join(".specs");
    let specs = specs.to_str().unwrap();
    let unknown = "GitGo does not know which API version stripe 99.0.0 is built for, so it \
                   could not check which SDK methods this release change removes.";

    let out = gitgo(&repo, &["--base", &base, "--specs", specs]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let text = stdout(&out);
    assert!(
        text.contains("BREAKING POST /v1/subscription_items"),
        "{text}"
    );
    assert!(
        text.contains(&format!("  not compared: {unknown}\n")),
        "{text}"
    );

    let out = gitgo(
        &repo,
        &["--base", &base, "--specs", specs, "--format", "json"],
    );
    let json: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(json["changes"][0]["outcome"], "compared", "{json:#}");
    assert_eq!(json["changes"][0]["reason"], unknown, "{json:#}");

    // Without descriptions nothing is compared; the unknown release is
    // still named.
    let out = gitgo(&repo, &["--base", &base]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = stdout(&out);
    assert!(
        text.contains("  not compared: run with `--specs DIR`"),
        "{text}"
    );
    assert!(
        text.contains(&format!("  not compared: {unknown}\n")),
        "{text}"
    );
    let out = gitgo(&repo, &["--base", &base, "--format", "json"]);
    let json: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(json["changes"][0]["outcome"], "not_compared", "{json:#}");
    let reason = json["changes"][0]["reason"].as_str().unwrap();
    assert!(reason.starts_with("run with `--specs DIR`"), "{reason}");
    assert!(reason.ends_with(unknown), "{reason}");
}

/// `stripe.subscriptions.retrieve` reading `current_period_end` (removed
/// in 2025-03-31.basil), with a client made with `config` (`, {...}` or
/// nothing).
fn subscription_server(config: &str) -> String {
    format!(
        "import Stripe from 'stripe';\n\nconst stripe = new Stripe(process.env.STRIPE_KEY!{config});\n\nexport async function renews(id: string) {{\n  const subscription = await stripe.subscriptions.retrieve(id);\n  return subscription.current_period_end;\n}}\n"
    )
}

/// A repository with app `a`, which pins `2022-08-01`, and app `b`, which
/// pins nothing; the last commit moves stripe-node in both, `b` to
/// `b_release`. Both read `current_period_end`.
fn two_apps(b_release: &str) -> (Repo, String) {
    let repo = Repo::new();
    let base = repo.commit(
        &[
            ("a/package.json", &package_json("^16.0.0")),
            (
                "a/server.ts",
                &subscription_server(", { apiVersion: '2022-08-01' }"),
            ),
            ("b/package.json", &package_json("17.0.0")),
            ("b/server.ts", &subscription_server("")),
        ],
        "initial",
    );
    repo.commit(
        &[
            ("a/package.json", &package_json("^20.2.0")),
            ("b/package.json", &package_json(b_release)),
        ],
        "update stripe sdks",
    );
    let dir = repo.path().join(".specs/stripe");
    std::fs::create_dir_all(&dir).unwrap();
    for (version, period) in [
        ("2024-06-20", true),
        ("2024-09-30.acacia", true),
        ("2025-03-31.basil", false),
        ("2025-12-15.clover", false),
    ] {
        std::fs::write(
            dir.join(format!("{version}.json")),
            subscription_spec(version, false, period),
        )
        .unwrap();
    }
    (repo, base)
}

/// App `a` pins its version, app `b` pins none, and the pull request moves
/// stripe-node in both. `b`'s requests move from 2024-09-30.acacia to
/// 2025-03-31.basil with its own release, which removes the field it reads.
/// Only `a`'s pin was checked, so this passed.
#[test]
fn an_app_without_a_pin_is_checked_with_its_own_release() {
    let (repo, base) = two_apps("18.0.0");
    let listed = stdout(&gitgo(&repo, &["--base", &base, "--list-specs"]));
    for version in [
        "2024-06-20",
        "2024-09-30.acacia",
        "2025-03-31.basil",
        "2025-12-15.clover",
    ] {
        assert!(listed.contains(&format!("stripe {version} ")), "{listed}");
    }
    let specs = repo.path().join(".specs");
    let specs = specs.to_str().unwrap();

    let out = gitgo(&repo, &["--base", &base, "--specs", specs]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let text = stdout(&out);
    assert!(
        text.contains(
            "Stripe API version 2022-08-01 (unchanged)\n  stripe ^16.0.0 -> ^20.2.0 in a/package.json\n"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "Stripe API version 2024-09-30.acacia -> 2025-03-31.basil\n  stripe 17.0.0 -> 18.0.0 in b/package.json\n"
        ),
        "{text}"
    );
    assert!(
        text.contains("  b/server.ts:7:")
            && text.contains(
                "BREAKING Subscription.current_period_end was removed in Stripe API 2025-03-31.basil"
            ),
        "{text}"
    );
    assert!(!text.contains("a/server.ts:"), "a pins its version: {text}");
    assert!(!text.contains("without apiVersion"), "{text}");

    let out = gitgo(
        &repo,
        &["--base", &base, "--specs", specs, "--format", "json"],
    );
    let json: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(json["conclusion"], "failure", "{json:#}");
    let files: Vec<&str> = json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    assert_eq!(files, ["b/server.ts"], "{json:#}");
    let moved = &json["changes"][1];
    assert_eq!(moved["from"], "2024-09-30.acacia", "{json:#}");
    assert_eq!(moved["to"], "2025-03-31.basil", "{json:#}");
    assert_eq!(moved["breaking"], 1, "{json:#}");
}

/// The same, with `b` moving to a stripe-node major newer than GitGo's
/// table: which version `b`'s requests move to is not known. That is not a
/// pass, and the release is named on `b`'s change, not under `a`'s pin.
#[test]
fn an_app_without_a_pin_moving_to_an_unknown_major_is_not_checked() {
    let (repo, base) = two_apps("99.0.0");
    let specs = repo.path().join(".specs");
    let specs = specs.to_str().unwrap();
    let reason = "GitGo does not know which API version stripe 99.0.0 sends.";

    let out = gitgo(&repo, &["--base", &base, "--specs", specs]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = stdout(&out);
    assert!(
        text.starts_with("API version change not checked\n"),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "Stripe API version 2024-09-30.acacia -> unknown\n  stripe 17.0.0 -> 99.0.0 in b/package.json\n  not compared: {reason}\n"
        )),
        "{text}"
    );
    assert!(!text.contains("is built for"), "{text}");

    let out = gitgo(
        &repo,
        &["--base", &base, "--specs", specs, "--format", "json"],
    );
    let json: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(json["conclusion"], "neutral", "{json:#}");
    assert_eq!(json["changes"][0]["outcome"], "compared", "{json:#}");
    assert_eq!(json["changes"][0]["reason"], Value::Null, "{json:#}");
    assert_eq!(json["changes"][1]["outcome"], "not_compared", "{json:#}");
    assert_eq!(json["changes"][1]["reason"], reason, "{json:#}");
}

/// A stripe-node major newer than GitGo's table, under pinned code: which
/// API version the release is built for is not known, so neither is what it
/// dropped. That is not a pass.
#[test]
fn a_pinned_sdk_major_newer_than_the_table_is_not_checked() {
    let repo = Repo::new();
    let base = repo.commit(
        &[
            ("package.json", &package_json("17.7.0")),
            ("package-lock.json", &package_lock("17.7.0")),
            ("src/usage.js", &usage_server("2022-08-01")),
        ],
        "initial",
    );
    repo.commit(
        &[
            ("package.json", &package_json("99.0.0")),
            ("package-lock.json", &package_lock("99.0.0")),
        ],
        "stripe 99",
    );
    let specs = specs(&repo);
    let out = gitgo(
        &repo,
        &[
            "--base",
            &base,
            "--specs",
            specs.to_str().unwrap(),
            "--format",
            "json",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let json: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(json["conclusion"], "neutral", "{json:#}");
    assert_eq!(json["title"], "SDK release change not checked", "{json:#}");
    let text = stdout(&gitgo(&repo, &["--base", &base]));
    assert!(
        text.contains(
            "not compared: GitGo does not know which API version stripe 99.0.0 is built for"
        ),
        "{text}"
    );
}

/// A Stripe description of `GET /v1/subscriptions/{id}` whose
/// `cancel_at_period_end` is nullable (as 2025-03-31.basil's wrongly says)
/// or not, and that still has `current_period_end` when `period`.
fn subscription_spec(version: &str, nullable: bool, period: bool) -> String {
    let mut subscription = serde_json::json!({
        "type": "object",
        "required": ["id", "cancel_at_period_end"],
        "properties": {
            "id": {"type": "string"},
            "cancel_at_period_end": {"type": "boolean", "nullable": nullable}
        }
    });
    if period {
        subscription["properties"]["current_period_end"] = serde_json::json!({"type": "integer"});
    }
    serde_json::json!({
        "openapi": "3.0.0",
        "info": {"title": "Stripe API", "version": version},
        "paths": {"/v1/subscriptions/{subscription_exposed_id}": {"get": {"responses": {"200": {
            "description": "ok",
            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/subscription"}}}
        }}}}},
        "components": {"schemas": {"subscription": subscription}}
    })
    .to_string()
}

/// vercel/nextjs-subscription-payments moving to 2025-03-31.basil: its read
/// of `subscription.cancel_at_period_end` was reported as "can now be null"
/// because basil's description says so, though no other version does and
/// the API never changed. `current_period_end`, which basil did remove,
/// is still reported.
#[test]
fn a_known_error_in_a_vendor_description_is_not_reported() {
    let server = |version: &str| {
        format!(
            "import Stripe from 'stripe';\n\nconst stripe = new Stripe(process.env.STRIPE_KEY!, {{ apiVersion: '{version}' }});\n\nexport async function status(id: string) {{\n  const subscription = await stripe.subscriptions.retrieve(id);\n  return [subscription.cancel_at_period_end, subscription.current_period_end];\n}}\n"
        )
    };
    let repo = Repo::new();
    let base = repo.commit(
        &[
            ("package.json", &package_json("^14.25.0")),
            ("src/admin.ts", &server("2023-10-16")),
        ],
        "initial",
    );
    repo.commit(
        &[("src/admin.ts", &server("2025-03-31.basil"))],
        "Move to basil",
    );
    let dir = repo.path().join(".specs/stripe");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("2023-10-16.json"),
        subscription_spec("2023-10-16", false, true),
    )
    .unwrap();
    std::fs::write(
        dir.join("2025-03-31.basil.json"),
        subscription_spec("2025-03-31.basil", true, false),
    )
    .unwrap();
    let specs = repo.path().join(".specs");
    let out = gitgo(
        &repo,
        &[
            "--base",
            &base,
            "--specs",
            specs.to_str().unwrap(),
            "--format",
            "json",
        ],
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let messages: Vec<&str> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["message"].as_str().unwrap())
        .collect();
    assert_eq!(
        messages,
        [
            "Subscription.current_period_end was removed in Stripe API 2025-03-31.basil \
          (GET /v1/subscriptions/{subscription_exposed_id}; use subscription.items.data[0].current_period_end)"
        ],
        "{report:#}"
    );
}

/// boxyhq/saas-starter-kit: stripe 17.7.0 to 18.0.0, with 2022-11-15 pinned
/// only in a one-off script. The app's own client, `new Stripe(key)`, sends
/// the SDK's version, which moves from 2025-02-24.acacia to
/// 2025-03-31.basil. The check compares only the pinned version, so it must
/// say which clients it did not cover. A config held in a variable may set
/// the version, so that client is not named.
#[test]
fn clients_without_a_version_are_named_when_another_client_pins_one() {
    let repo = Repo::new();
    let base = repo.commit(
        &[
            ("package.json", &package_json("17.7.0")),
            (
                "sync-stripe.js",
                "const Stripe = require('stripe');\nconst stripe = new Stripe(process.env.KEY, {\n  apiVersion: '2022-11-15',\n});\nmodule.exports = stripe;\n",
            ),
            (
                "lib/stripe.ts",
                "import Stripe from 'stripe';\n\nexport const stripe = new Stripe(env.stripe.secretKey ?? '');\n",
            ),
            (
                "lib/typed.ts",
                "import Stripe from 'stripe';\n\nexport const typed = new Stripe(key(\"a\", \"b\"), { typescript: true });\n",
            ),
            (
                "lib/configured.ts",
                "import Stripe from 'stripe';\n\nexport const configured = new Stripe(key, config);\n",
            ),
        ],
        "initial",
    );
    repo.commit(&[("package.json", &package_json("18.0.0"))], "stripe 18");

    let out = gitgo(&repo, &["--base", &base]);
    let text = stdout(&out);
    assert!(
        text.contains("Stripe API version 2022-11-15 (unchanged)"),
        "{text}"
    );
    let line = |at: &str| {
        format!(
            "  {at} creates a client without apiVersion: its requests move from \
             2025-02-24.acacia to 2025-03-31.basil, which this check did not compare\n"
        )
    };
    assert!(text.contains(&line("lib/stripe.ts:3")), "{text}");
    assert!(text.contains(&line("lib/typed.ts:3")), "{text}");
    assert!(!text.contains("lib/configured.ts"), "{text}");
    assert!(!text.contains("sync-stripe.js:2 creates"), "{text}");

    let json = gitgo(&repo, &["--base", &base, "--format", "json"]);
    let stderr = String::from_utf8(json.stderr.clone()).unwrap();
    assert!(
        stderr.contains("gitgo: warning: lib/stripe.ts:3 creates a client without apiVersion"),
        "{stderr}"
    );
    let _: Value = serde_json::from_slice(&json.stdout).expect("json on stdout");
}

/// CI checks out one commit by default, so the pull request's base SHA is
/// often missing. The error names the flag and says how to get the commit,
/// and that advice works.
#[test]
fn a_base_the_shallow_checkout_lacks_says_how_to_fetch_it() {
    let (repo, base) = bumped(FINE);
    let clone = Repo::new();
    std::fs::remove_dir_all(clone.path()).unwrap();
    let url = format!("file://{}", repo.path().display());
    let out = Command::new("git")
        .args(["clone", "--quiet", "--depth=1", &url])
        .arg(clone.path())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .expect("git runs");
    assert!(out.status.success(), "{out:?}");

    let out = gitgo(&clone, &["--base", &base]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let err = String::from_utf8(out.stderr).unwrap();
    assert_eq!(
        err.trim(),
        format!(
            "gitgo: --base {base} is not a commit in this checkout. The checkout is shallow, \
             so it may lack that history: check out with fetch-depth: 0, or run \
             `git fetch --depth=1 origin {base}` first."
        )
    );

    clone.git(&["fetch", "--quiet", "--depth=1", "origin", &base]);
    let out = gitgo(&clone, &["--base", &base]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");

    // A full checkout gets no fetch advice; a revision expression gets no
    // fetch command.
    let out = gitgo(&repo, &["--base", "nope"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(
        String::from_utf8(out.stderr).unwrap().trim(),
        "gitgo: --base nope is not a commit in this checkout."
    );
    let out = gitgo(&clone, &["--base", "HEAD~3"]);
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("fetch-depth: 0."), "{err}");
    assert!(!err.contains("git fetch"), "{err}");
}

#[test]
fn a_head_other_than_the_checked_out_commit_is_refused() {
    let (repo, base) = bumped(BROKEN);
    let specs = specs(&repo);
    let specs = specs.to_str().unwrap();
    let bumped_sha = repo.git(&["rev-parse", "HEAD"]);
    let bumped_sha = bumped_sha.trim();

    // The base is checked out; --head names the upgrade. Reading the files on
    // disk would check the old tree and report nothing.
    repo.git(&["checkout", "--quiet", &base]);
    let out = gitgo(
        &repo,
        &["--base", &base, "--head", bumped_sha, "--specs", specs],
    );
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(
        String::from_utf8(out.stderr.clone()).unwrap().trim(),
        format!(
            "gitgo: --head {bumped_sha} is {}, but {} has {} checked out. The check reads \
             the checked-out files: check out {bumped_sha} first, or leave out --head.",
            &bumped_sha[..12],
            repo.path().display(),
            &base[..12],
        )
    );
    assert_eq!(stdout(&out), "");

    // Checked out, the same --head runs and finds the break; a name for the
    // checked-out commit is accepted too.
    repo.git(&["checkout", "--quiet", bumped_sha]);
    let out = gitgo(
        &repo,
        &["--base", &base, "--head", bumped_sha, "--specs", specs],
    );
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let out = gitgo(
        &repo,
        &["--base", &base, "--head", "HEAD", "--specs", specs],
    );
    assert_eq!(out.status.code(), Some(1), "{out:?}");
}

/// An OSC 52 clipboard write, a right-to-left override and a C1 CSI.
const NASTY: &str = "\u{1b}]52;c;cHduZWQ=\u{7}\u{202e}\u{9b}31m";

fn raw(text: &str) -> Vec<char> {
    text.chars()
        .filter(|&c| {
            (c.is_control() && c != '\n')
                || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .collect()
}

/// Text, markdown or a warning: a control or bidi character in a file name
/// or a description's version is printed escaped.
#[test]
fn text_output_escapes_terminal_control_and_bidi_characters() {
    let repo = Repo::new();
    let file = format!("src/x{NASTY}.ts");
    let base = repo.commit(
        &[
            ("package.json", &package_json("^12.18.0")),
            ("package-lock.json", &package_lock("12.18.0")),
            (&file, BROKEN),
        ],
        "initial",
    );
    repo.commit(
        &[
            ("package.json", &package_json("^13.0.0")),
            ("package-lock.json", &package_lock("13.0.0")),
        ],
        "Update dependency stripe to v13",
    );
    let specs = specs(&repo);
    let new = specs.join("stripe/2023-08-16.json");
    let mut doc: Value = serde_json::from_slice(&std::fs::read(&new).unwrap()).unwrap();
    doc["info"]["version"] = Value::String(format!("2023-08-16{NASTY}"));
    std::fs::write(&new, serde_json::to_vec(&doc).unwrap()).unwrap();
    let escaped = r"\x1b]52;c;cHduZWQ=\x07\u{202e}\u{9b}31m";
    for format in ["text", "markdown"] {
        let out = gitgo(
            &repo,
            &[
                "--base",
                &base,
                "--specs",
                specs.to_str().unwrap(),
                "--format",
                format,
            ],
        );
        let (stdout, stderr) = (stdout(&out), String::from_utf8_lossy(&out.stderr));
        assert_eq!(
            raw(&stdout),
            Vec::<char>::new(),
            "{format} stdout: {stdout:?}"
        );
        assert_eq!(
            raw(&stderr),
            Vec::<char>::new(),
            "{format} stderr: {stderr:?}"
        );
        assert!(
            format != "text" || stdout.contains(&format!("src/x{escaped}.ts:7")),
            "{format}: {stdout}"
        );
        assert!(
            stderr.contains(&format!(
                "describes Stripe API version 2023-08-16{escaped}, not"
            )),
            "{format}: {stderr}"
        );
    }
}

/// A description saved under another version's name (the oldest one at
/// hand, standing in for a version Stripe publishes none for) diffs the
/// wrong pair. What it finds is reported; finding nothing is not a pass.
#[test]
fn a_description_of_another_version_never_passes() {
    let (repo, base) = bumped(BROKEN);
    let specs = specs(&repo);
    let run = || {
        gitgo(
            &repo,
            &[
                "--base",
                &base,
                "--specs",
                specs.to_str().unwrap(),
                "--format",
                "json",
            ],
        )
    };
    // The 2022-08-01 fixture as 2022-11-15: the break is still found.
    std::fs::copy(OLD, specs.join("stripe/2022-11-15.json")).unwrap();
    let out = run();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["conclusion"], "failure", "{json:#}");
    assert_eq!(json["changes"][0]["outcome"], "compared", "{json:#}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("describes Stripe API version 2022-08-01, not 2022-11-15"),
        "{stderr}"
    );
    // The 2023-08-16 description as 2022-11-15: nothing differs, and that
    // used to pass.
    std::fs::copy(
        specs.join("stripe/2023-08-16.json"),
        specs.join("stripe/2022-11-15.json"),
    )
    .unwrap();
    let out = run();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["conclusion"], "neutral", "{json:#}");
    assert_eq!(json["changes"][0]["outcome"], "not_compared", "{json:#}");
    let reason = json["changes"][0]["reason"].as_str().unwrap();
    assert!(
        reason.contains("describes Stripe API version `2023-08-16`, not `2022-11-15`")
            && reason.contains("https://raw.githubusercontent.com/stripe/openapi/v208/"),
        "{reason}"
    );
    let text = gitgo(
        &repo,
        &["--base", &base, "--specs", specs.to_str().unwrap()],
    );
    let text = stdout(&text);
    assert!(
        text.starts_with("API version change not checked\n"),
        "{text}"
    );
}

/// More code files change a version line than the check reads, and more
/// manifests change than it reads. The ones left out are named as not
/// compared in every format, and the check is neutral, not a pass, with
/// exit code 0; they used to be skipped without a word under a pass.
#[test]
fn files_over_the_limits_are_reported_not_compared() {
    let repo = Repo::new();
    let code = |i: usize, v: &str| format!("// version {v}\nexport const n{i} = {i};\n");
    let manifest = |v: &str| format!("{{\"dependencies\": {{\"react\": \"^{v}\"}}}}\n");
    let mut base_files = Vec::new();
    let mut head_files = Vec::new();
    for i in 0..53 {
        base_files.push((format!("src/f{i:03}.ts"), code(i, "1")));
        head_files.push((format!("src/f{i:03}.ts"), code(i, "2")));
    }
    for i in 0..102 {
        base_files.push((format!("apps/a{i:03}/package.json"), manifest("17.0.0")));
        head_files.push((format!("apps/a{i:03}/package.json"), manifest("18.0.0")));
    }
    let commit = |files: &[(String, String)], message: &str| {
        let files: Vec<(&str, &str)> = files
            .iter()
            .map(|(p, t)| (p.as_str(), t.as_str()))
            .collect();
        repo.commit(&files, message)
    };
    let base = commit(&base_files, "initial");
    commit(&head_files, "many changes");

    let out = gitgo(&repo, &["--base", &base]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = stdout(&out);
    assert!(
        text.starts_with("Changed files over the limit not checked\n"),
        "{text}"
    );
    assert!(
        text.contains(
            "not compared: 3 code files over the limit of 50 code files that change a version \
             line; versions pinned in them were not read\n"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "not compared: 2 manifests and lockfiles over the limit of 100; SDK releases in them \
             were not read\n"
        ),
        "{text}"
    );

    let out = gitgo(&repo, &["--base", &base, "--format", "json"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["conclusion"], "neutral", "{report:#}");
    assert_eq!(report["not_compared_files"], 5, "{report:#}");
    assert_eq!(
        report["warnings"].as_array().map(Vec::len),
        Some(2),
        "{report:#}"
    );
    assert!(
        report["markdown"]
            .as_str()
            .unwrap()
            .starts_with("Not compared: 3 code files over the limit"),
        "{report:#}"
    );
}

/// Run from a subdirectory, `git diff` names files from the top of the
/// repository and the scans from the directory: the pinned version and the
/// dropped SDK method were lost and the check passed.
#[test]
fn a_check_run_from_a_subdirectory_reads_the_whole_repository() {
    let repo = Repo::new();
    let base = repo.commit(
        &[
            ("server/node/package.json", &package_json("^16.0.0")),
            ("server/node/reportUsage.js", &usage_server("2022-08-01")),
        ],
        "initial",
    );
    repo.commit(
        &[("server/node/package.json", &package_json("^20.2.0"))],
        "update stripe sdk",
    );
    let dir = repo.path().join(".specs/stripe");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("2024-06-20.json"), usage_spec("2024-06-20", true)).unwrap();
    std::fs::write(
        dir.join("2025-12-15.clover.json"),
        usage_spec("2025-12-15.clover", false),
    )
    .unwrap();
    let specs = repo.path().join(".specs");
    let out = Command::new(env!("CARGO_BIN_EXE_gitgo"))
        .args(["bump", "--base", &base, "--specs", specs.to_str().unwrap()])
        .current_dir(repo.path().join("server/node"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .expect("run gitgo");
    let text = stdout(&out);
    assert_eq!(out.status.code(), Some(1), "{out:?}\n{text}");
    assert!(
        text.contains("Stripe API version 2022-08-01 (unchanged)"),
        "{text}"
    );
    assert!(
        text.contains("server/node/reportUsage.js:6:")
            && text.contains("BREAKING POST /v1/subscription_items/{subscription_item}/usage_records is not in Stripe API 2025-12-15.clover"),
        "{text}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("checking the whole repository"), "{stderr}");
}

/// A client created without `apiVersion` under a new stripe-node release
/// moves with the release, which the check does not compare. That warning
/// went only to stderr: the JSON, the job summary and the App never had it.
#[test]
fn clients_without_a_version_reach_the_json_and_the_markdown() {
    let repo = Repo::new();
    let base = repo.commit(
        &[
            ("package.json", &package_json("17.7.0")),
            (
                "sync-stripe.js",
                "const Stripe = require('stripe');\nconst stripe = new Stripe(process.env.KEY, {\n  apiVersion: '2022-11-15',\n});\nmodule.exports = stripe;\n",
            ),
            (
                "lib/stripe.ts",
                "import Stripe from 'stripe';\n\nexport const stripe = new Stripe(env.stripe.secretKey ?? '');\n",
            ),
        ],
        "initial",
    );
    repo.commit(&[("package.json", &package_json("18.0.0"))], "stripe 18");
    let warning = "creates a client without apiVersion: its requests move from \
                   2025-02-24.acacia to 2025-03-31.basil, which this check did not compare";

    let out = gitgo(&repo, &["--base", &base, "--format", "json"]);
    let report: Value = serde_json::from_slice(&out.stdout).expect("json on stdout");
    assert_eq!(
        report["warnings"],
        serde_json::json!([format!("lib/stripe.ts:3 {warning}")]),
        "{report:#}"
    );
    let markdown = report["markdown"].as_str().unwrap();
    assert!(
        markdown.contains(&format!("`lib/stripe.ts:3` {warning}")),
        "{markdown}"
    );

    let out = gitgo(&repo, &["--base", &base, "--format", "markdown"]);
    let text = stdout(&out);
    assert!(
        text.contains(&format!("`lib/stripe.ts:3` {warning}")),
        "{text}"
    );
}

/// One app moves stripe ^16.0.0 to ^20.2.0 and its pin from 2024-06-20 to
/// 2025-03-31.basil in one pull request. Here the usage records endpoint is
/// still in basil and gone in 2025-12-15.clover, which stripe-node 20 is
/// built for: the SDK no longer has the method the code calls. Comparing
/// the two pins found nothing and the check passed.
#[test]
fn moving_the_pin_and_the_sdk_together_still_checks_the_sdk_methods() {
    let repo = Repo::new();
    let base = repo.commit(
        &[
            ("server/node/package.json", &package_json("^16.0.0")),
            ("server/node/reportUsage.js", &usage_server("2024-06-20")),
        ],
        "initial",
    );
    repo.commit(
        &[
            ("server/node/package.json", &package_json("^20.2.0")),
            (
                "server/node/reportUsage.js",
                &usage_server("2025-03-31.basil"),
            ),
        ],
        "stripe 20 and basil",
    );
    let dir = repo.path().join(".specs/stripe");
    std::fs::create_dir_all(&dir).unwrap();
    for (version, usage_records) in [
        ("2024-06-20", true),
        ("2025-03-31.basil", true),
        ("2025-12-15.clover", false),
    ] {
        std::fs::write(
            dir.join(format!("{version}.json")),
            usage_spec(version, usage_records),
        )
        .unwrap();
    }
    let specs = repo.path().join(".specs");
    let out = gitgo(
        &repo,
        &["--base", &base, "--specs", specs.to_str().unwrap()],
    );
    let text = stdout(&out);
    assert_eq!(out.status.code(), Some(1), "{out:?}\n{text}");
    assert!(
        text.contains("Stripe API version 2024-06-20 -> 2025-03-31.basil"),
        "{text}"
    );
    assert!(
        text.contains("server/node/reportUsage.js:6:")
            && text.contains("BREAKING POST /v1/subscription_items/{subscription_item}/usage_records is not in Stripe API 2025-12-15.clover"),
        "{text}"
    );
}

/// A minimal Stripe description where a subscription lists its discounts
/// as expandable ids, and 2026-02-25.clover drops `Discount.coupon`.
fn discount_spec(version: &str, coupon: bool) -> String {
    let mut discount = serde_json::json!({"type": "object", "required": ["id"], "properties": {
        "id": {"type": "string"}
    }});
    if coupon {
        discount["properties"]["coupon"] = serde_json::json!({"type": "object", "properties": {
            "id": {"type": "string"}
        }});
        discount["required"] = serde_json::json!(["id", "coupon"]);
    }
    serde_json::json!({
        "openapi": "3.0.0",
        "info": {"title": "Stripe API", "version": version},
        "paths": {"/v1/subscriptions/{subscription_exposed_id}": {"get": {
            "responses": {"200": {"description": "ok", "content": {"application/json": {
                "schema": {"$ref": "#/components/schemas/subscription"}
            }}}}
        }}},
        "components": {"schemas": {
            "subscription": {"type": "object", "required": ["id", "discounts"], "properties": {
                "id": {"type": "string"},
                "discounts": {"type": "array", "items": {
                    "anyOf": [{"maxLength": 5000, "type": "string"}, {"$ref": "#/components/schemas/discount"}],
                    "x-expansionResources": {"oneOf": [{"$ref": "#/components/schemas/discount"}]}
                }}
            }},
            "discount": discount
        }}
    })
    .to_string()
}

fn discount_server(version: &str) -> String {
    format!(
        "import Stripe from 'stripe';\n\nconst stripe = new Stripe(process.env.STRIPE_KEY!, {{ apiVersion: '{version}' }});\n\nexport async function coupons(id: string) {{\n  const sub = await stripe.subscriptions.retrieve(id, {{ expand: ['discounts'] }});\n  return sub.discounts.map((d) => (typeof d === 'string' ? null : d.coupon));\n}}\n\nexport async function ids(id: string) {{\n  const sub = await stripe.subscriptions.retrieve(id, {{ expand: ['discounts'] }});\n  return sub.discounts.map((d) => (typeof d === 'string' ? d : d.id));\n}}\n"
    )
}

/// langfuse (`stripeBillingService.ts`): reads of `discounts[].coupon` on a
/// subscription retrieved with `expand`. The field sits behind an
/// expandable id, so the change was never compared and the read was missed.
#[test]
fn reads_through_an_expanded_field_are_checked() {
    let repo = Repo::new();
    let base = repo.commit(
        &[
            ("package.json", &package_json("^18.5.0")),
            ("src/billing.ts", &discount_server("2025-08-27.basil")),
        ],
        "initial",
    );
    repo.commit(
        &[("src/billing.ts", &discount_server("2026-02-25.clover"))],
        "Move to 2026-02-25.clover",
    );
    let dir = repo.path().join(".specs/stripe");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("2025-08-27.basil.json"),
        discount_spec("2025-08-27.basil", true),
    )
    .unwrap();
    std::fs::write(
        dir.join("2026-02-25.clover.json"),
        discount_spec("2026-02-25.clover", false),
    )
    .unwrap();
    let specs = repo.path().join(".specs");
    let out = gitgo(
        &repo,
        &[
            "--base",
            &base,
            "--specs",
            specs.to_str().unwrap(),
            "--format",
            "json",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let found: Vec<(i64, &str)> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["line"].as_i64().unwrap(), f["message"].as_str().unwrap()))
        .collect();
    assert_eq!(
        found,
        vec![(
            7,
            "Discount.coupon was removed in Stripe API 2026-02-25.clover (GET /v1/subscriptions/{subscription_exposed_id}; use discount.source.coupon)"
        )],
        "{report:#}"
    );
}
