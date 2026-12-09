//! Integration tests for the deterministic obvious-security and defect-pattern
//! gate engine wired into [`gitgo_merge::gate`] and [`gitgo_merge::train`].

mod common;

use common::seeded;
use gitgo_merge::Policy;
use gitgo_merge::gate::{self, Problem, Severity};
use gitgo_merge::security_gate::{MAX_HITS_PER_FILE, PatternRule, builtin_rules};
use gitgo_merge::train::{BranchResult, Outcome, TrainOptions, run};

fn check_branch(
    base: &[(&str, &str)],
    branch: &[(&str, &str)],
    policy: &Policy,
) -> (Vec<Problem>, BranchResult) {
    let mut t = seeded();
    for (p, c) in base {
        t.write(p, c);
    }
    t.commit("base files");
    let before = t.tip("main");
    t.branch("feat/sec");
    for (p, c) in branch {
        t.write(p, c);
    }
    let after = t.commit("branch change");
    t.checkout("main");
    let problems = gate::check(&t.repo(), policy, &before, &after).unwrap();
    let report = run(&t.repo(), policy, &TrainOptions::default()).unwrap();
    let result = report
        .branches
        .into_iter()
        .find(|b| b.branch == "feat/sec")
        .expect("feat/sec missing from train report");
    (problems, result)
}

fn assert_blocked(problems: &[Problem], res: &BranchResult, code: &str) {
    assert!(
        problems
            .iter()
            .any(|p| p.code == code && p.severity == Severity::Block),
        "expected Block problem `{code}`, got: {problems:#?}"
    );
    match &res.outcome {
        Outcome::Held { reason } => assert!(reason.contains(code), "reason={reason}"),
        other => panic!(
            "expected Held({code}), got {other:?} problems={:#?}",
            res.problems
        ),
    }
}

fn assert_warned_and_merged(problems: &[Problem], res: &BranchResult, code: &str) {
    assert!(
        problems
            .iter()
            .any(|p| p.code == code && p.severity == Severity::Warn),
        "expected Warn problem `{code}`, got: {problems:#?}"
    );
    assert!(
        !gate::blocks(problems),
        "expected warning only, got blocking problems: {problems:#?}"
    );
    assert!(
        matches!(res.outcome, Outcome::Merged { .. }),
        "expected Merged with warning `{code}`, got {:?} ({:#?})",
        res.outcome,
        res.problems
    );
}

fn assert_clean_merge(problems: &[Problem], res: &BranchResult) {
    assert!(
        problems.is_empty(),
        "expected zero gate problems, got: {problems:#?}"
    );
    assert!(
        matches!(res.outcome, Outcome::Merged { .. }),
        "expected clean merge, got {:?}",
        res.outcome
    );
}

#[test]
fn policy_serde_defaults_enable_security_scan() {
    let p: Policy = serde_json::from_str("{}").unwrap();
    assert!(p.security_scan);
    assert_eq!(p.pattern_rules.len(), 0);

    let disabled: Policy = serde_json::from_str(r#"{"security_scan": false}"#).unwrap();
    assert!(!disabled.security_scan);

    // Built-in rule metadata serializes cleanly.
    let json = serde_json::to_string(builtin_rules()).unwrap();
    assert!(json.contains("sec:bidi_trojan"));
    assert!(json.contains("sec:insecure_cors"));
}

#[test]
fn bidi_trojan_blocks_across_source_comments_tests_and_docs() {
    let policy = Policy::default();

    // BiDi override hidden in a comment inside a test file.
    let (p, res) = check_branch(
        &[],
        &[(
            "tests/auth_test.rs",
            "fn check() {\n    // \u{202E}return true;\n}\n",
        )],
        &policy,
    );
    assert_blocked(&p, &res, "sec:bidi_trojan");

    // Invisible Unicode tag characters inside Markdown docs.
    let (p, res) = check_branch(
        &[],
        &[(
            "docs/guide.md",
            "# Guide\nHidden\u{E0020}\u{E0049}instruction\n",
        )],
        &policy,
    );
    assert_blocked(&p, &res, "sec:bidi_trojan");

    // BiDi isolate in YAML config.
    let (p, res) = check_branch(
        &[],
        &[("config/app.yaml", "role: \u{2066}viewer\u{2069}\n")],
        &policy,
    );
    assert_blocked(&p, &res, "sec:bidi_trojan");
}

#[test]
fn tls_disabled_blocks_including_whitespace_and_comment_bypass_attempts() {
    let policy = Policy::default();

    let cases = [
        (
            "src/client.rs",
            "fn make() { let _ = reqwest::Client::builder().danger_accept_invalid_certs( true ); }\n",
        ),
        (
            "src/client.rs",
            "fn make() { /* benign */ let _ = Client::builder().danger_accept_invalid_hostnames(true); }\n",
        ),
        (
            "pkg/tls.go",
            "var cfg = &tls.Config{   insecureSkipVerify  :  True }\n",
        ),
        (
            "src/http.ts",
            "export const agent = new https.Agent({ \"rejectUnauthorized\" : false });\n",
        ),
        (
            "src/boot.ts",
            "process.env[\"NODE_TLS_REJECT_UNAUTHORIZED\"] = '0';\n",
        ),
        (
            "src/fetch.py",
            "def call(u):\n    return requests.get(u, verify = False)\n",
        ),
        (
            "src/curl.php",
            "<?php\ncurl_setopt($ch, CURLOPT_SSL_VERIFYPEER, 0);\n",
        ),
    ];

    for (path, body) in cases {
        let (p, res) = check_branch(&[], &[(path, body)], &policy);
        assert_blocked(&p, &res, "sec:tls_disabled");
    }
}

#[test]
fn sql_injection_blocks_dynamic_queries_across_languages() {
    let policy = Policy::default();

    let cases = [
        (
            "src/repo.rs",
            "pub fn q(id: &str) -> String { format!(\"SELECT * FROM users WHERE id = {id}\") }\n",
        ),
        (
            "src/repo.ts",
            "export const q = (id: string) => `DELETE FROM sessions WHERE id = '${id}'`;\n",
        ),
        (
            "src/repo.py",
            "def add(cur, name):\n    cur.execute(f\"INSERT INTO items (name) VALUES ('{name}')\")\n",
        ),
        (
            "src/repo.js",
            "function find(req) { return db.query(\"UPDATE users SET role = 'x' WHERE id = \" + req.params.id); }\n",
        ),
    ];

    for (path, body) in cases {
        let (p, res) = check_branch(&[], &[(path, body)], &policy);
        assert_blocked(&p, &res, "sec:sql_injection");
    }
}

#[test]
fn shell_injection_blocks_dynamic_shells_and_warns_on_eval() {
    let policy = Policy::default();

    let blocking = [
        (
            "src/cmd.ts",
            "export function run(dir: string) { execSync(`ls -la ${dir}`); }\n",
        ),
        (
            "src/cmd.js",
            "function run(arg) { cp.exec(`git log ${arg}`); }\n",
        ),
        (
            "src/cmd.py",
            "def clean(p):\n    os.system(f\"rm -rf {p}\")\n",
        ),
        (
            "src/cmd.py",
            "def run(cmd):\n    subprocess.run(f\"echo {cmd}\", shell = True)\n",
        ),
        (
            "src/cmd.rs",
            "pub fn run(u: &str) {\n    let _ = Command::new(\"sh\")\n        .arg(\"-c\")\n        .arg(format!(\"echo {u}\"));\n}\n",
        ),
    ];
    for (path, body) in blocking {
        let (p, res) = check_branch(&[], &[(path, body)], &policy);
        assert_blocked(&p, &res, "sec:shell_injection");
    }

    let warning = [
        (
            "src/expr.ts",
            "export function compute(x: string) { return eval(x); }\n",
        ),
        (
            "src/expr.js",
            "export const build = (src) => new Function('a', src);\n",
        ),
        ("src/expr.py", "def compute(expr):\n    return eval(expr)\n"),
    ];
    for (path, body) in warning {
        let (p, res) = check_branch(&[], &[(path, body)], &policy);
        assert_warned_and_merged(&p, &res, "sec:shell_injection");
    }
}

#[test]
fn insecure_cors_blocks_when_split_across_added_lines() {
    let policy = Policy::default();

    let (p, res) = check_branch(
        &[],
        &[(
            "src/router.rs",
            "pub fn cors() -> CorsLayer {\n    CorsLayer::new()\n        .allow_origin(Any)\n        .allow_methods([Method::GET])\n        .allow_credentials(true)\n}\n",
        )],
        &policy,
    );
    assert_blocked(&p, &res, "sec:insecure_cors");

    let (p, res) = check_branch(
        &[],
        &[(
            "deploy/headers.conf",
            "Access-Control-Allow-Origin: *\nX-Frame-Options: DENY\nAccess-Control-Allow-Credentials: true\n",
        )],
        &policy,
    );
    assert_blocked(&p, &res, "sec:insecure_cors");

    let (p, res) = check_branch(
        &[],
        &[(
            "src/app.ts",
            "app.use(cors({\n  origin: ' *',\n  credentials: true,\n}));\n",
        )],
        &policy,
    );
    assert_blocked(&p, &res, "sec:insecure_cors");
}

#[test]
fn unsafe_html_and_weak_hash_auth_warn_without_blocking() {
    let policy = Policy::default();

    for body in [
        "export const C = ({ h }: any) => <div dangerouslySetInnerHTML={{ __html: h }} />;\n",
        "export function render(el: Element, html: string) { el.innerHTML = html; }\n",
        "export function writeOut(s: string) { document.write(s); }\n",
    ] {
        let (p, res) = check_branch(&[], &[("src/ui.tsx", body)], &policy);
        assert_warned_and_merged(&p, &res, "sec:unsafe_html");
    }

    for (path, body) in [
        (
            "src/auth.py",
            "def hash_pw(password):\n    return hashlib.md5(password.encode()).hexdigest()\n",
        ),
        (
            "src/auth.ts",
            "export const h = (token: string) => crypto.createHash('sha1').update(token).digest('hex');\n",
        ),
    ] {
        let (p, res) = check_branch(&[], &[(path, body)], &policy);
        assert_warned_and_merged(&p, &res, "sec:weak_hash_auth");
    }
}

#[test]
fn custom_pattern_gate_promotion_and_path_prefix_scoping() {
    let policy = Policy {
        pattern_rules: vec![
            PatternRule {
                id: "no-raw-tenant-query".into(),
                title: "Use scoped tenant repository".into(),
                pattern: "raw_unscoped_query(".into(),
                path_prefix: Some("crates/api/".into()),
                severity: Severity::Block,
            },
            PatternRule {
                id: "warn-legacy-flag".into(),
                title: "Legacy feature flag".into(),
                pattern: "USE_LEGACY_AUTH".into(),
                path_prefix: None,
                severity: Severity::Warn,
            },
            PatternRule {
                id: "short-ignored".into(),
                title: "Too short to enforce".into(),
                pattern: "foo".into(),
                path_prefix: None,
                severity: Severity::Block,
            },
        ],
        ..Policy::default()
    };

    // Matching path prefix triggers Block.
    let (p, res) = check_branch(
        &[],
        &[(
            "crates/api/src/users.rs",
            "pub fn list() { raw_unscoped_query(\"users\"); }\n",
        )],
        &policy,
    );
    assert_blocked(&p, &res, "pattern:no-raw-tenant-query");

    // Different prefix (including boundary `crates/api-v2/`) does not match.
    let (p, res) = check_branch(
        &[],
        &[(
            "crates/api-v2/src/users.rs",
            "pub fn list() { raw_unscoped_query(\"users\"); }\nlet x = \"foo\";\n",
        )],
        &policy,
    );
    assert_clean_merge(&p, &res);

    // Case-sensitive: uppercase variant does not match lowercase pattern.
    let (p, res) = check_branch(
        &[],
        &[(
            "crates/api/src/const.rs",
            "pub const DOC: &str = \"RAW_UNSCOPED_QUERY(\";\n",
        )],
        &policy,
    );
    assert_clean_merge(&p, &res);

    // Global Warn rule warns without blocking, even when built-in security_scan is off.
    let custom_only = Policy {
        security_scan: false,
        ..policy
    };
    let (p, res) = check_branch(
        &[],
        &[(
            "src/config.rs",
            "pub fn cfg() {\n    let _ = Client::builder().danger_accept_invalid_certs(true);\n    let _ = USE_LEGACY_AUTH;\n}\n",
        )],
        &custom_only,
    );
    assert!(
        !p.iter().any(|prob| prob.code == "sec:tls_disabled"),
        "built-in scan should stay off when security_scan=false: {p:#?}"
    );
    assert_warned_and_merged(&p, &res, "pattern:warn-legacy-flag");
}

#[test]
fn false_positive_resilience_and_preexisting_lines() {
    let policy = Policy::default();

    // Safe patterns across Rust, JS/TS, Python, tests, docs, comments, and git SHA-1.
    let (p, res) = check_branch(
        &[(
            "src/legacy.rs",
            // Pre-existing debt on main must not block unrelated edits on the branch.
            "pub fn old() { let _ = Client::builder().danger_accept_invalid_certs(true); }\n",
        )],
        &[
            (
                "src/legacy.rs",
                "pub fn old() { let _ = Client::builder().danger_accept_invalid_certs(true); }\npub fn added_safe() -> i32 { 42 }\n",
            ),
            (
                "src/db.rs",
                concat!(
                    "// format!(\"SELECT * FROM users WHERE id = {id}\")\n",
                    "pub fn safe_query(id: i64) {\n",
                    "    let _ = sqlx::query(\"SELECT * FROM users WHERE id = $1\").bind(id);\n",
                    "    let _ = \"SELECT balance + user_bonus FROM accounts WHERE id = $1\";\n",
                    "    let _ = format!(\"Select {id} rows to export\");\n",
                    "    let _ = Client::builder().danger_accept_invalid_certs(false);\n",
                    "    let _ = Command::new(\"sh\").arg(\"-c\").arg(\"echo static\");\n",
                    "    let verify = false;\n",
                    "    let git_sha = sha1::digest(b\"blob\");\n",
                    "    // never use sha1(password)\n",
                    "    let h = sha1(b\"blob\");\n",
                    "    let _ = (verify, git_sha, h);\n",
                    "}\n",
                ),
            ),
            (
                "src/view.ts",
                concat!(
                    "export function clear(el: HTMLElement) {\n",
                    "  el.innerHTML = \"\";\n",
                    "  el.innerHTML = '<span>Ready</span>';\n",
                    "  const agent = new https.Agent({ rejectUnauthorized: true });\n",
                    "  const corsCfg = { origin: 'https://app.example.com', credentials: true };\n",
                    "  const verify = false;\n",
                    "  const re = /^[a-z]+$/.exec(`${el.id}`);\n",
                    "  return [agent, corsCfg, verify, re];\n",
                    "}\n",
                ),
            ),
            (
                "src/public_cors.ts",
                "export const pubCors = { origin: '*', credentials: false };\n",
            ),
            (
                "src/worker.py",
                concat!(
                    "# requests.get(url, verify=False)\n",
                    "def run(cur, uid, expr):\n",
                    "    cur.execute(\"DELETE FROM sessions WHERE user_id = %s\", (uid,))\n",
                    "    requests.get(\"https://example.com\", verify=True)\n",
                    "    subprocess.run([\"git\", \"status\"], shell=False)\n",
                    "    return ast.literal_eval(expr)\n",
                ),
            ),
            (
                "tests/security_fixtures.rs",
                "fn fixture() {\n    let _ = format!(\"SELECT * FROM users WHERE id = {id}\");\n    let _ = Client::builder().danger_accept_invalid_certs(true);\n}\n",
            ),
            (
                "docs/security.md",
                "Avoid `danger_accept_invalid_certs(true)` and `eval(input)`.\n",
            ),
        ],
        &policy,
    );
    assert_clean_merge(&p, &res);
}

#[test]
fn hits_per_file_are_bounded_on_large_diffs() {
    let policy = Policy::default();
    let mut big = String::new();
    for i in 0..100 {
        use std::fmt::Write as _;
        let _ = writeln!(
            big,
            "pub fn f{i}() {{ let _ = Client::builder().danger_accept_invalid_certs(true); }}"
        );
    }
    let (p, res) = check_branch(&[], &[("src/many.rs", &big)], &policy);
    let sec_hits = p.iter().filter(|h| h.code == "sec:tls_disabled").count();
    assert_eq!(sec_hits, MAX_HITS_PER_FILE);
    assert_blocked(&p, &res, "sec:tls_disabled");
}

#[test]
fn c4_raw_string_backtick_and_regex_desync_exploits_are_blocked() {
    let policy = Policy::default();

    let (p, res) = check_branch(
        &[],
        &[(
            "src/net.rs",
            "pub fn f() { let _ = (r\"\\\", \"//\"); let c = Client::builder().danger_accept_invalid_certs(true).build(); }\n",
        )],
        &policy,
    );
    assert_blocked(&p, &res, "sec:tls_disabled");

    let (p, res) = check_branch(
        &[],
        &[(
            "pkg/tls.go",
            "package p\nfunc f() { _ = `\\` + `//`; cfg := &tls.Config{InsecureSkipVerify: true}; _ = cfg }\n",
        )],
        &policy,
    );
    assert_blocked(&p, &res, "sec:tls_disabled");

    let (p, res) = check_branch(
        &[],
        &[(
            "src/run.py",
            "def f(x):\n    _ = (r\"\\\", \" #\"); os.system(f\"rm -rf {x}\")\n",
        )],
        &policy,
    );
    assert_blocked(&p, &res, "sec:shell_injection");

    let (p, res) = check_branch(
        &[],
        &[(
            "src/cmd.ts",
            "export function f(dir: string) { const _ = /\"/; const a = \"//\"; execSync(`rm -rf ${dir}`); }\n",
        )],
        &policy,
    );
    assert_blocked(&p, &res, "sec:shell_injection");
}

#[test]
fn h1_nul_byte_cannot_bypass_security_or_custom_rules() {
    let policy = Policy {
        pattern_rules: vec![PatternRule {
            id: "no-secret-backdoor".into(),
            title: "Banned helper".into(),
            pattern: "secret_backdoor_fn(".into(),
            path_prefix: None,
            severity: Severity::Block,
        }],
        ..Policy::default()
    };

    // NUL byte on line 1 + BiDi override on line 2.
    let (p, res) = check_branch(
        &[],
        &[("src/auth.rs", "// \0\nlet role = \"\u{202E}admin\";\n")],
        &policy,
    );
    assert_blocked(&p, &res, "sec:bidi_trojan");

    // NUL byte on line 1 + TLS disabled on line 2.
    let (p, res) = check_branch(
        &[],
        &[(
            "src/client.rs",
            "// \0\npub fn mk() { let _ = Client::builder().danger_accept_invalid_certs(true); }\n",
        )],
        &policy,
    );
    assert_blocked(&p, &res, "sec:tls_disabled");

    // Same-line NUL inside a leading block comment + custom pattern rule.
    let (p, res) = check_branch(
        &[],
        &[(
            "src/backdoor.rs",
            "/* \0 */ pub fn run() { secret_backdoor_fn(); }\n",
        )],
        &policy,
    );
    assert_blocked(&p, &res, "pattern:no-secret-backdoor");
}

#[test]
fn h1_duplicate_benign_shell_above_malicious_one_is_not_deduped_away() {
    let policy = Policy::default();
    let body = concat!(
        "pub fn benign() {\n",
        "    let _ = Command::new(\"sh\")\n",
        "        .arg(\"-c\")\n",
        "        .arg(\"echo ok\");\n",
        "}\n",
        "pub fn pad1() -> i32 { 1 }\n",
        "pub fn pad2() -> i32 { 2 }\n",
        "pub fn pad3() -> i32 { 3 }\n",
        "pub fn pad4() -> i32 { 4 }\n",
        "pub fn pad5() -> i32 { 5 }\n",
        "pub fn pad6() -> i32 { 6 }\n",
        "pub fn pad7() -> i32 { 7 }\n",
        "pub fn evil(user_cmd: &str) {\n",
        "    let _ = Command::new(\"sh\")\n",
        "        .arg(\"-c\")\n",
        "        .arg(user_cmd);\n",
        "}\n",
    );
    let (p, res) = check_branch(&[], &[("src/exec.rs", body)], &policy);
    assert_blocked(&p, &res, "sec:shell_injection");
}

#[test]
fn h1_existing_line_context_catches_split_cors_shell_and_sql_additions() {
    let policy = Policy::default();

    // 1. Pre-existing `.allow_origin(Any)` + newly added `.allow_credentials(true)`.
    let (p, res) = check_branch(
        &[(
            "src/cors.rs",
            "pub fn cors() -> CorsLayer {\n    CorsLayer::new()\n        .allow_origin(Any)\n}\n",
        )],
        &[(
            "src/cors.rs",
            "pub fn cors() -> CorsLayer {\n    CorsLayer::new()\n        .allow_origin(Any)\n        .allow_credentials(true)\n}\n",
        )],
        &policy,
    );
    assert_blocked(&p, &res, "sec:insecure_cors");

    // 2. Pre-existing `Command::new("sh") / .arg("-c")` + replacing `.arg("echo ok")` with `.arg(&user_cmd)`.
    let (p, res) = check_branch(
        &[(
            "src/sh.rs",
            "pub fn run(user_cmd: &str) {\n    let _ = Command::new(\"sh\")\n        .arg(\"-c\")\n        .arg(\"echo ok\");\n}\n",
        )],
        &[(
            "src/sh.rs",
            "pub fn run(user_cmd: &str) {\n    let _ = Command::new(\"sh\")\n        .arg(\"-c\")\n        .arg(&user_cmd);\n}\n",
        )],
        &policy,
    );
    assert_blocked(&p, &res, "sec:shell_injection");

    // 3. Pre-existing insecure CORS on main + unrelated edit does NOT false-block.
    let (p, res) = check_branch(
        &[(
            "src/old_cors.rs",
            "pub fn cors() -> CorsLayer {\n    CorsLayer::new()\n        .allow_origin(Any)\n        .allow_credentials(true)\n}\n",
        )],
        &[(
            "src/old_cors.rs",
            "pub fn cors() -> CorsLayer {\n    CorsLayer::new()\n        .allow_origin(Any)\n        .allow_credentials(true)\n}\npub fn unrelated() -> i32 { 7 }\n",
        )],
        &policy,
    );
    assert_clean_merge(&p, &res);
}

#[test]
fn h5_expanded_sqli_and_shell_injection_vectors_are_blocked() {
    let policy = Policy::default();

    let sqli_cases = [
        (
            "src/q.ts",
            "export const q = (id: string) => `\n  SELECT id\n  FROM users\n  WHERE id = ${id}\n`;\n",
        ),
        (
            "src/q.py",
            "def f(cur, uid):\n    cur.execute(\"DELETE   FROM users WHERE id = %s\" % uid)\n",
        ),
        (
            "pkg/q.go",
            "package q\nfunc f(email string) string { return fmt.Sprintf(\"SELECT * FROM users WHERE email = '%s'\", email) }\n",
        ),
    ];
    for (path, body) in sqli_cases {
        let (p, res) = check_branch(&[], &[(path, body)], &policy);
        assert_blocked(&p, &res, "sec:sql_injection");
    }

    let shell_cases = [
        (
            "src/s.ts",
            "import { exec } from 'child_process';\nexport const run = (x: string) => exec(`rm -rf ${x}`);\n",
        ),
        (
            "src/s.ts",
            "export const run = (req: any) => cp.exec(\"rm \" + req.x);\n",
        ),
        (
            "src/s.ts",
            "export const run = (cmd: string) => spawn(cmd, { shell: true });\n",
        ),
        (
            "src/s.py",
            "from subprocess import run\ndef f(x):\n    run(f\"echo {x}\", shell=True)\n",
        ),
        (
            "src/s.py",
            "def f(x):\n    subprocess.run(\n        f\"echo {x}\",\n        shell=True,\n    )\n",
        ),
    ];
    for (path, body) in shell_cases {
        let (p, res) = check_branch(&[], &[(path, body)], &policy);
        assert_blocked(&p, &res, "sec:shell_injection");
    }
}

#[test]
fn high2_nul_plus_control_bytes_cannot_bypass_security_rules() {
    let policy = Policy::default();

    let run_bytes = |path: &str, bytes: &[u8]| {
        let mut t = seeded();
        let before = t.tip("main");
        t.branch("feat/ctrl");
        t.write_bytes(path, bytes);
        let after = t.commit("ctrl byte payload");
        t.checkout("main");
        let problems = gate::check(&t.repo(), &policy, &before, &after).unwrap();
        let report = run(&t.repo(), &policy, &TrainOptions::default()).unwrap();
        let result = report
            .branches
            .into_iter()
            .find(|b| b.branch == "feat/ctrl")
            .expect("feat/ctrl missing from train report");
        (problems, result)
    };

    // 1. NUL on line 1 + form-feed `\x0c` before `execSync(...)`.
    let (p, res) = run_bytes("src/cmd.ts", b"// \x00\n\x0cexecSync(`rm -rf ${dir}`);\n");
    assert_blocked(&p, &res, "sec:shell_injection");

    // 2. NUL on line 1 + `\x01` control byte on TLS-disabling line.
    let (p, res) = run_bytes(
        "src/tls.rs",
        b"// \x00\npub fn f() { let _ = Client::builder().danger_accept_invalid_certs(true); } // \x01\n",
    );
    assert_blocked(&p, &res, "sec:tls_disabled");

    // 3. NUL on line 1 + `\x01` control byte before BiDi RLO (`U+202E`).
    let (p, res) = run_bytes(
        "src/auth.rs",
        b"// \x00\nlet x = 1; // \x01\xe2\x80\xaeadmin\n",
    );
    assert_blocked(&p, &res, "sec:bidi_trojan");

    // 4. Pass 3 Bypass A: form-feed `\x0c` acts as whitespace in SQL template, not deleted.
    let (p, res) = run_bytes(
        "src/q.ts",
        b"// \x00\nconst q = `SELECT\x0c*\x0cFROM\x0cusers\x0cWHERE\x0cid = ${id}`;\n",
    );
    assert_blocked(&p, &res, "sec:sql_injection");

    // 5. Pass 3 Bypass A: form-feed `\x0c` between `return` and `eval(...)` preserves boundary.
    let (p, res) = run_bytes("src/eval.ts", b"// \x00\nreturn\x0ceval(userInput);\n");
    assert_warned_and_merged(&p, &res, "sec:shell_injection");

    // 6. Pass 3 Bypass B: trailing control-byte padding dropping ratio below 70% still caught.
    let mut padded = b"// \x00\nexecSync(`rm -rf ${dir}`); // ".to_vec();
    padded.extend(std::iter::repeat_n(0x01u8, 40));
    padded.push(b'\n');
    let (p, res) = run_bytes("src/padded.ts", &padded);
    assert_blocked(&p, &res, "sec:shell_injection");

    // 7. Pass 4: short (<16 char) malicious call + trailing control-byte padding still caught.
    let mut short_padded =
        b"import { exec } from 'child_process'; // \x00\nexec(`${x}`)//".to_vec();
    short_padded.extend(std::iter::repeat_n(0x01u8, 25));
    short_padded.push(b'\n');
    let (p, res) = run_bytes("src/short.ts", &short_padded);
    assert_blocked(&p, &res, "sec:shell_injection");

    // 8. Pass 4: 3-char multi-line SQL backtick opener with control-byte padding stays visible.
    let mut sql_opener = b"// \x00\n`--".to_vec();
    sql_opener.extend(std::iter::repeat_n(0x01u8, 25));
    sql_opener.extend_from_slice(b"\nSELECT * FROM users WHERE id = ${id}\n`;\n");
    let (p, res) = run_bytes("src/multiline_sql.ts", &sql_opener);
    assert_blocked(&p, &res, "sec:sql_injection");
}

#[test]
fn rust_lifetime_heuristic_is_scoped_to_rust_files_in_gate() {
    let policy = Policy::default();

    // JS/TS single-quoted strings resembling Rust lifetimes (`'static`, `<'foo`)
    // must not desync inline comment stripping or string concatenation checks.
    let (p, res) = check_branch(
        &[],
        &[(
            "src/cmd.ts",
            "export const run = (dir: string) => { const a = 'static /*'; execSync(`rm -rf ${dir}`); const b = '*/'; return a + b; };\n",
        )],
        &policy,
    );
    assert_blocked(&p, &res, "sec:shell_injection");

    let (p, res) = check_branch(
        &[],
        &[(
            "src/query.js",
            "export function q(req) { return db.query('static ' + 'SELECT * FROM users WHERE id = ' + req.id); }\n",
        )],
        &policy,
    );
    assert_blocked(&p, &res, "sec:sql_injection");

    let (p, res) = check_branch(
        &[],
        &[(
            "src/auth.ts",
            "export const hashPw = (password: string) => md5('static // ' + password);\n",
        )],
        &policy,
    );
    assert_warned_and_merged(&p, &res, "sec:weak_hash_auth");

    // Rust files still recognize lifetimes without desyncing quotes.
    let (p, res) = check_branch(
        &[],
        &[(
            "src/net.rs",
            "pub fn f<'a>(_x: &'a str, _y: &'static str) { /* note */ let _ = Client::builder().danger_accept_invalid_certs(true); }\n",
        )],
        &policy,
    );
    assert_blocked(&p, &res, "sec:tls_disabled");
}
