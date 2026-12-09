//! Throwaway repositories for the integration tests.

#![allow(dead_code, unreachable_pub)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use gitgo_merge::{Oid, Repo};

pub struct TestRepo {
    pub dir: PathBuf,
    /// Committer/author time for the next commit.
    pub clock: i64,
}

static N: AtomicU64 = AtomicU64::new(0);

impl TestRepo {
    pub fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-merge-test-{}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut r = Self {
            dir,
            clock: gitgo_merge::now() - 3 * 86_400,
        };
        r.git(&["init", "-q", "-b", "main"]);
        r
    }

    pub fn repo(&self) -> Repo {
        Repo::open(&self.dir).unwrap()
    }

    /// Runs git with a fixed identity and clock, no global config. Panics on
    /// failure.
    pub fn git(&mut self, args: &[&str]) -> String {
        let out = self.git_raw(args);
        assert!(
            out.status.success(),
            "git {args:?} failed: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    pub fn git_raw(&mut self, args: &[&str]) -> std::process::Output {
        self.clock += 60;
        let date = format!("@{} +0000", self.clock);
        Command::new("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=t@example.com",
                "-c",
                "commit.gpgSign=false",
            ])
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "init.defaultBranch=main",
            ])
            .args(args)
            .current_dir(&self.dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_DATE", &date)
            .env("GIT_COMMITTER_DATE", &date)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_EDITOR")
            .env_remove("GIT_SEQUENCE_EDITOR")
            .output()
            .unwrap()
    }

    pub fn write(&self, path: &str, content: &str) {
        self.write_bytes(path, content.as_bytes());
    }

    pub fn write_bytes(&self, path: &str, content: &[u8]) {
        let p = self.dir.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    }

    pub fn read(&self, path: &str) -> String {
        std::fs::read_to_string(self.dir.join(path)).unwrap()
    }

    pub fn rm(&mut self, path: &str) {
        self.git(&["rm", "-q", "-r", "--", path]);
    }

    /// Stages everything and commits; returns the commit.
    pub fn commit(&mut self, message: &str) -> Oid {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "--allow-empty", "-m", message]);
        Oid::parse(&self.git(&["rev-parse", "HEAD"])).unwrap()
    }

    pub fn checkout(&mut self, branch: &str) {
        self.git(&["checkout", "-q", branch]);
    }

    pub fn branch(&mut self, name: &str) {
        self.git(&["checkout", "-q", "-b", name]);
    }

    pub fn tip(&mut self, branch: &str) -> Oid {
        Oid::parse(&self.git(&["rev-parse", &format!("refs/heads/{branch}")])).unwrap()
    }

    /// The file at `path` in `rev`.
    pub fn show(&mut self, rev: &str, path: &str) -> String {
        self.git(&["show", &format!("{rev}:{path}")])
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TestRepo {
    fn drop(&mut self) {
        if std::env::var_os("GITGO_MERGE_KEEP").is_none() {
            let _ = std::fs::remove_dir_all(&self.dir);
            for ext in ["check", "wt", "home"] {
                let _ = std::fs::remove_dir_all(self.dir.with_extension(ext));
            }
        }
    }
}

/// A repository with `main` holding `base.txt` and `shared.txt`, and the
/// clock set so new commits are recent.
pub fn seeded() -> TestRepo {
    let mut t = TestRepo::new();
    t.write("base.txt", "one\ntwo\nthree\n");
    t.write(
        "shared.txt",
        "fn alpha() { println!(\"alpha function body\"); }\nfn beta() { println!(\"beta function body\"); }\nfn gamma() { println!(\"gamma function body\"); }\n",
    );
    t.commit("base");
    t
}
