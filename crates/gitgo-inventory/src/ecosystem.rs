//! Canonical package ecosystems, lockfile kinds, and package records.

use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// Most distinct packages returned for one repository.
pub const MAX_PACKAGES: usize = 5000;
/// Lockfiles larger than this are skipped.
pub const MAX_LOCKFILE_BYTES: usize = 20 << 20;

/// Canonical OSV-compatible package ecosystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Ecosystem {
    #[serde(rename = "npm")]
    Npm,
    #[serde(rename = "crates.io")]
    CratesIo,
    #[serde(rename = "PyPI")]
    PyPi,
    #[serde(rename = "Go")]
    Go,
    #[serde(rename = "RubyGems")]
    RubyGems,
    #[serde(rename = "Packagist")]
    Packagist,
    #[serde(rename = "Maven")]
    Maven,
}

impl Ecosystem {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::CratesIo => "crates.io",
            Self::PyPi => "PyPI",
            Self::Go => "Go",
            Self::RubyGems => "RubyGems",
            Self::Packagist => "Packagist",
            Self::Maven => "Maven",
        }
    }

    /// Normalize a package name as the ecosystem compares names: PEP 503 for
    /// `PyPI`, lowercase for Packagist, unchanged elsewhere.
    pub fn normalize(self, name: &str) -> String {
        match self {
            Self::PyPi => pep503(name),
            Self::Packagist => name.to_ascii_lowercase(),
            _ => name.to_owned(),
        }
    }
}

impl fmt::Display for Ecosystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `name` lowercased with runs of `-`, `_` and `.` turned into one `-`.
pub(crate) fn pep503(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut sep = false;
    for c in name.trim().chars() {
        if matches!(c, '-' | '_' | '.') {
            sep = true;
        } else {
            if sep && !out.is_empty() {
                out.push('-');
            }
            sep = false;
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

/// One installed package pinned in a lockfile or manifest.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct Package {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
    /// The lockfile it was read from.
    pub path: LockPath,
}

/// A lockfile's path, one allocation shared by every package read from it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LockPath(Arc<str>);

impl LockPath {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether `self` and `other` share one allocation.
    pub fn shares(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl std::ops::Deref for LockPath {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl From<&str> for LockPath {
    fn from(path: &str) -> Self {
        Self(path.into())
    }
}

impl From<String> for LockPath {
    fn from(path: String) -> Self {
        Self(path.into())
    }
}

impl PartialEq<str> for LockPath {
    fn eq(&self, other: &str) -> bool {
        &*self.0 == other
    }
}

impl PartialEq<String> for LockPath {
    fn eq(&self, other: &String) -> bool {
        *self.0 == **other
    }
}

impl fmt::Display for LockPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for LockPath {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

/// The lockfile formats parsed by [`crate::parse_lockfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LockfileKind {
    PackageLock,
    Yarn,
    Pnpm,
    Bun,
    Cargo,
    Requirements,
    Poetry,
    Uv,
    Pipfile,
    GoSum,
    GoWorkSum,
    Gemfile,
    Composer,
    PomXml,
    GradleLockfile,
}

impl LockfileKind {
    pub const fn ecosystem(self) -> Ecosystem {
        match self {
            Self::PackageLock | Self::Yarn | Self::Pnpm | Self::Bun => Ecosystem::Npm,
            Self::Cargo => Ecosystem::CratesIo,
            Self::Requirements | Self::Poetry | Self::Uv | Self::Pipfile => Ecosystem::PyPi,
            Self::GoSum | Self::GoWorkSum => Ecosystem::Go,
            Self::Gemfile => Ecosystem::RubyGems,
            Self::Composer => Ecosystem::Packagist,
            Self::PomXml | Self::GradleLockfile => Ecosystem::Maven,
        }
    }

    /// The manifest that declares direct dependencies, next to the lockfile.
    pub const fn manifest(self) -> Option<&'static str> {
        match self {
            Self::PackageLock | Self::Yarn | Self::Pnpm | Self::Bun => Some("package.json"),
            Self::Cargo => Some("Cargo.toml"),
            Self::Requirements => None,
            Self::Poetry | Self::Uv => Some("pyproject.toml"),
            Self::Pipfile => Some("Pipfile"),
            Self::GoSum => Some("go.mod"),
            Self::GoWorkSum => Some("go.work"),
            Self::Gemfile => Some("Gemfile"),
            Self::Composer => Some("composer.json"),
            Self::PomXml => Some("pom.xml"),
            Self::GradleLockfile => Some("build.gradle"),
        }
    }
}

/// The last component of a slash-separated path.
pub fn basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// What kind of lockfile `path` is, by its file name.
pub fn lockfile_kind(path: &str) -> Option<LockfileKind> {
    let name = basename(path);
    Some(match name {
        "package-lock.json" | "npm-shrinkwrap.json" => LockfileKind::PackageLock,
        "yarn.lock" => LockfileKind::Yarn,
        "pnpm-lock.yaml" => LockfileKind::Pnpm,
        "bun.lock" => LockfileKind::Bun,
        "Cargo.lock" => LockfileKind::Cargo,
        "poetry.lock" => LockfileKind::Poetry,
        "go.sum" => LockfileKind::GoSum,
        "go.work.sum" => LockfileKind::GoWorkSum,
        "Gemfile.lock" | "gems.locked" => LockfileKind::Gemfile,
        "composer.lock" => LockfileKind::Composer,
        "uv.lock" => LockfileKind::Uv,
        "Pipfile.lock" => LockfileKind::Pipfile,
        "pom.xml" => LockfileKind::PomXml,
        "gradle.lockfile" => LockfileKind::GradleLockfile,
        _ if is_requirements(path) => LockfileKind::Requirements,
        _ => return None,
    })
}

/// `requirements.txt`, `requirements-dev.txt`, `dev-requirements.txt`, and
/// any `.txt` file in a `requirements/` directory (`requirements/base.txt`).
pub(crate) fn is_requirements(path: &str) -> bool {
    let name = basename(path);
    let txt = std::path::Path::new(name)
        .extension()
        .is_some_and(|ext| ext == "txt");
    txt && (name.contains("requirements")
        || path.rsplit(['/', '\\']).nth(1) == Some("requirements"))
}

/// Manifests and lockfiles of ecosystems GitGo does not parse yet.
pub fn unread_manifest(path: &str) -> bool {
    let name = basename(path).to_ascii_lowercase();
    let pylock =
        name.starts_with("pylock.") && name.rsplit_once('.').is_some_and(|(_, ext)| ext == "toml");
    pylock
        || matches!(
            name.as_str(),
            "build.gradle"
                | "build.gradle.kts"
                | "packages.lock.json"
                | "bun.lockb"
                | "pdm.lock"
                | "package.resolved"
                | "mix.lock"
                | "pubspec.lock"
                | "conda-lock.yml"
                | "conda-lock.yaml"
                | "pnpm-lock.yml"
        )
}
