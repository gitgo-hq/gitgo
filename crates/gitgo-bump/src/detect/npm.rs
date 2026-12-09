//! npm manifests and lockfiles: `package.json`, `package-lock.json`
//! (lockfile versions 1 to 3), `pnpm-lock.yaml` (5 to 9) and `yarn.lock`
//! (classic and Berry). Only packages [`Sdk::for_package`] follows are kept.

use std::collections::{BTreeMap, BTreeSet};

use gitgo_spec::YamlValue as Yaml;
use serde_json::Value as Json;

use super::{Found, Versions};
use crate::vendor::{Ecosystem, Sdk};
use crate::version::SdkVersion;

const DEPENDENCY_SECTIONS: [&str; 3] = ["dependencies", "devDependencies", "optionalDependencies"];

fn tracked(name: &str) -> bool {
    Sdk::for_package(Ecosystem::Npm, name).is_some()
}

/// The one-based line where `key` is written as an object key
/// (`"key":`, `key:` or `'key':`).
fn key_line(text: &str, key: &str) -> Option<u32> {
    let quoted = [format!("\"{key}\""), format!("'{key}'"), key.to_owned()];
    text.lines()
        .position(|line| {
            let line = line.trim_start();
            quoted.iter().any(|q| {
                line.strip_prefix(q.as_str())
                    .is_some_and(|rest| rest.trim_start().starts_with(':'))
            })
        })
        .and_then(|i| u32::try_from(i + 1).ok())
}

/// The package an npm alias installs and the rest of it:
/// `npm:@acme/stripe-fork@^3` is `@acme/stripe-fork` and `^3`, `npm:stripe`
/// is `stripe` and nothing. `None` for anything else, a plain range included.
fn alias_target(spec: &str) -> Option<(&str, &str)> {
    let target = spec.trim().strip_prefix("npm:")?;
    let at = match target.strip_prefix('@') {
        Some(scoped) => scoped.find('@').map(|i| i + 1),
        None => target.find('@'),
    };
    let (name, rest) = match at {
        Some(at) => (&target[..at], &target[at + 1..]),
        None => (target, ""),
    };
    let first = name.strip_prefix('@').unwrap_or(name).chars().next()?;
    first.is_ascii_alphanumeric().then_some((name, rest))
}

/// Puts `raw` under `name`, unless an entry that is not an alias holds it.
/// Of two entries for one package, the one under its own name wins:
/// `"stripe": "^16"` over `"payments": "npm:stripe@^8"`. The line is looked
/// up only when the entry is kept: at most twice per tracked package, so a
/// file of many aliases of one package is not rescanned once per alias.
fn add(
    out: &mut Versions,
    aliases: &mut Vec<String>,
    name: &str,
    raw: &str,
    line: impl FnOnce() -> Option<u32>,
    alias: bool,
) {
    let held_by_alias = aliases.iter().any(|a| a == name);
    match out.entry(name.to_owned()) {
        std::collections::btree_map::Entry::Vacant(slot) => {
            slot.insert(Found {
                raw: raw.to_owned(),
                line: line(),
            });
            if alias {
                aliases.push(name.to_owned());
            }
        }
        std::collections::btree_map::Entry::Occupied(mut slot) => {
            if held_by_alias && !alias {
                slot.insert(Found {
                    raw: raw.to_owned(),
                    line: line(),
                });
                aliases.retain(|a| a != name);
            }
        }
    }
}

pub(super) fn package_json(text: &str) -> Result<Versions, String> {
    let doc: Json = serde_json::from_str(text).map_err(|e| format!("not valid JSON: {e}"))?;
    let mut out = Versions::new();
    let mut aliases = Vec::new();
    for section in DEPENDENCY_SECTIONS {
        let Some(deps) = doc.get(section).and_then(Json::as_object) else {
            continue;
        };
        for (key, range) in deps {
            let Some(range) = range.as_str() else {
                continue;
            };
            // `"stripe": "npm:@acme/stripe-fork@^3"` installs the fork.
            let (name, alias) = match alias_target(range) {
                Some((target, _)) => (target, true),
                None => (key.as_str(), false),
            };
            if tracked(name) {
                add(
                    &mut out,
                    &mut aliases,
                    name,
                    range,
                    || key_line(text, key),
                    alias,
                );
            }
        }
    }
    Ok(out)
}

pub(super) fn package_lock(text: &str) -> Result<Versions, String> {
    let doc: Json = serde_json::from_str(text).map_err(|e| format!("not valid JSON: {e}"))?;
    let mut out = Versions::new();
    let mut aliases = Vec::new();
    // Lockfile versions 2 and 3: `packages["node_modules/<name>"]`, top level
    // only. An alias names the package it installs: `"name": "stripe"`.
    if let Some(packages) = doc.get("packages").and_then(Json::as_object) {
        for (key, entry) in packages {
            let Some(installed_as) = key.strip_prefix("node_modules/") else {
                continue;
            };
            if installed_as.contains("/node_modules/") {
                continue;
            }
            let (name, alias) = match entry.get("name").and_then(Json::as_str) {
                Some(real) if real != installed_as => (real, true),
                _ => (installed_as, false),
            };
            if !tracked(name) {
                continue;
            }
            if let Some(version) = entry.get("version").and_then(Json::as_str) {
                add(
                    &mut out,
                    &mut aliases,
                    name,
                    version,
                    || key_line(text, key),
                    alias,
                );
            }
        }
    }
    // Lockfile version 1: `dependencies[<name>].version`; an alias's version
    // is `npm:<package>@<version>`.
    if out.is_empty()
        && let Some(deps) = doc.get("dependencies").and_then(Json::as_object)
    {
        for (key, entry) in deps {
            let Some(version) = entry.get("version").and_then(Json::as_str) else {
                continue;
            };
            let (name, version, alias) = match alias_target(version) {
                Some((target, version)) => (target, version, true),
                None => (key.as_str(), version, false),
            };
            if !tracked(name) {
                continue;
            }
            add(
                &mut out,
                &mut aliases,
                name,
                version,
                || key_line(text, key),
                alias,
            );
        }
    }
    Ok(out)
}

/// `16.2.0(react@18.2.0)` and `16.2.0_react@18.2.0` are 16.2.0.
fn pnpm_version(raw: &str) -> String {
    raw.split(['(', '_'])
        .next()
        .unwrap_or(raw)
        .trim()
        .to_owned()
}

fn yaml_str(value: &Yaml) -> Option<&str> {
    value.as_str()
}

/// The package and version a pnpm alias resolves to: `stripe@8.1.0`,
/// `'@acme/stripe-fork@3.1.0'` (lockfile 9), `/stripe@8.1.0` (6) or
/// `/@acme/stripe-fork/3.1.0` (5), peer suffixes included. `None` for a
/// plain version (`16.2.0(react@18.2.0)`), a link, a file or a git source.
fn pnpm_alias(version: &str) -> Option<(&str, &str)> {
    let version = version.trim();
    let (slashed, body) = match version.strip_prefix('/') {
        Some(body) => (true, body),
        None => (false, version),
    };
    let scope = if body.starts_with('@') {
        body.find('/')? + 1
    } else {
        0
    };
    let name_end = scope + body[scope..].find(['@', '/'])?;
    let (name, rest) = (&body[..name_end], &body[name_end + 1..]);
    let by_at = body.as_bytes()[name_end] == b'@';
    let plausible = !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && !name.contains(':')
        && rest.starts_with(|c: char| c.is_ascii_digit());
    (plausible && (by_at || slashed)).then_some((name, rest))
}

/// `{name: version}` (lockfile 5) or `{name: {specifier, version}}` (6 and 9).
/// An alias counts as the package it installs, after the root's own
/// entries for that package.
fn pnpm_deps(section: &Yaml, into: &mut Vec<(String, String)>) {
    let Some(map) = section.as_mapping() else {
        return;
    };
    let mut aliased = Vec::new();
    for (name, entry) in map {
        let Some(name) = yaml_str(name) else {
            continue;
        };
        let Some(version) = yaml_str(entry).or_else(|| entry.get("version").and_then(yaml_str))
        else {
            continue;
        };
        match pnpm_alias(version) {
            Some((target, version)) => {
                if tracked(target) {
                    aliased.push((target.to_owned(), pnpm_version(version)));
                }
            }
            None => {
                if tracked(name) {
                    into.push((name.to_owned(), pnpm_version(version)));
                }
            }
        }
    }
    into.extend(aliased);
}

pub(super) fn pnpm_lock(text: &str) -> Result<Versions, String> {
    // Aliases can expand a few kilobytes into gigabytes; gitgo-spec's reader
    // stops at a budget that grows with the text.
    let doc: Yaml = gitgo_spec::parse_yaml(text).map_err(|e| e.to_string())?;
    // Each project's packages: the root (top-level sections for a single
    // project, then the `.` importer) and every other workspace importer.
    let mut root = Vec::new();
    for section in DEPENDENCY_SECTIONS {
        if let Some(s) = doc.get(section) {
            pnpm_deps(s, &mut root);
        }
    }
    let mut projects = Vec::new();
    if let Some(importers) = doc.get("importers").and_then(Yaml::as_mapping) {
        for (importer, project) in importers {
            let mut deps = Vec::new();
            for section in DEPENDENCY_SECTIONS {
                if let Some(s) = project.get(section) {
                    pnpm_deps(s, &mut deps);
                }
            }
            if yaml_str(importer) == Some(".") {
                root.extend(deps);
            } else {
                projects.push(deps);
            }
        }
    }
    projects.push(root);
    // A project's first entry for a package is its own; an alias of it
    // comes after. Across projects every release counts.
    let mut installed: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for deps in projects {
        let mut seen = BTreeSet::new();
        for (name, version) in deps {
            if seen.insert(name.clone()) {
                installed.entry(name).or_default().insert(version);
            }
        }
    }
    // Lines are looked up once per package, after the loop.
    Ok(installed
        .into_iter()
        .map(|(name, versions)| {
            let found = releases(versions, |version| {
                super::line_of(text, &format!("{name}@{version}")).or_else(|| key_line(text, &name))
            });
            (name, found)
        })
        .collect())
}

/// One package's releases in a lockfile. One release is its version; more
/// than one (a workspace project on each) is a side that names no single
/// version ([`crate::resolve::several_releases`]), so a move between them
/// is not compared from a guess. The line is the highest release's.
fn releases(
    versions: impl IntoIterator<Item = String>,
    line: impl FnOnce(&str) -> Option<u32>,
) -> Found {
    let mut versions: Vec<String> = versions.into_iter().collect();
    versions.sort_by(|a, b| {
        SdkVersion::parse(a)
            .cmp(&SdkVersion::parse(b))
            .then_with(|| a.cmp(b))
    });
    versions.dedup();
    let line = versions.last().and_then(|v| line(v));
    let raw = match versions.as_slice() {
        [one] => one.clone(),
        several => crate::resolve::several_releases(several),
    };
    Found { raw, line }
}

/// The package name of a yarn descriptor: `stripe@^16.0.0`,
/// `@shopify/shopify-api@npm:^11.0.0`; for an alias, the package it
/// installs: `payments@npm:stripe@^8` is `stripe`.
fn descriptor_name(descriptor: &str) -> Option<&str> {
    let descriptor = descriptor.trim().trim_matches('"');
    let at = if let Some(scoped) = descriptor.strip_prefix('@') {
        scoped.find('@')? + 1
    } else {
        descriptor.find('@')?
    };
    let range = &descriptor[at + 1..];
    match alias_target(range) {
        Some((target, rest)) if !rest.is_empty() => Some(target),
        _ => Some(&descriptor[..at]),
    }
}

pub(super) fn yarn_lock(text: &str) -> Versions {
    // Every release of each package, with the line of its version.
    let mut installed: BTreeMap<String, BTreeMap<String, Option<u32>>> = BTreeMap::new();
    let mut current: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for (index, line) in text.lines().enumerate() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            current = line
                .trim_end()
                .trim_end_matches(':')
                .split(", ")
                .filter_map(descriptor_name)
                .filter(|n| tracked(n))
                .map(str::to_owned)
                .collect();
            continue;
        }
        if current.is_empty() {
            continue;
        }
        let trimmed = line.trim_start();
        // `version "16.2.0"` (classic) or `version: 16.2.0` (Berry).
        let Some(rest) = trimmed.strip_prefix("version") else {
            continue;
        };
        if !(rest.starts_with(' ') || rest.starts_with(':')) {
            continue;
        }
        let version = rest
            .trim_start_matches(':')
            .trim()
            .trim_matches('"')
            .to_owned();
        let line_no = u32::try_from(index + 1).ok();
        for name in &current {
            installed
                .entry(name.clone())
                .or_default()
                .entry(version.clone())
                .or_insert(line_no);
        }
        current.clear();
    }
    installed
        .into_iter()
        .map(|(name, lines)| {
            let found = releases(lines.keys().cloned(), |v| lines.get(v).copied().flatten());
            (name, found)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use pretty_assertions::assert_eq;

    use super::*;

    fn raw(v: &Versions, name: &str) -> Option<(String, Option<u32>)> {
        v.get(name).map(|f| (f.raw.clone(), f.line))
    }

    #[test]
    fn package_json_sections_and_lines() {
        let text = r#"{
  "name": "shop",
  "keywords": ["stripe"],
  "dependencies": {
    "react": "^18.0.0",
    "stripe": "^16.0.0"
  },
  "devDependencies": {
    "@shopify/shopify-api": "~11.2.0",
    "@shopify/polaris": "^13.0.0"
  }
}"#;
        let v = package_json(text).unwrap();
        assert_eq!(raw(&v, "stripe"), Some(("^16.0.0".into(), Some(6))));
        assert_eq!(
            raw(&v, "@shopify/shopify-api"),
            Some(("~11.2.0".into(), Some(9)))
        );
        assert_eq!(v.len(), 2);
    }

    #[test]
    fn package_lock_v3_top_level_only() {
        let text = r#"{
  "lockfileVersion": 3,
  "packages": {
    "": {"dependencies": {"stripe": "^16.0.0"}},
    "node_modules/stripe": {"version": "16.2.0"},
    "node_modules/other/node_modules/stripe": {"version": "8.0.0"}
  }
}"#;
        let v = package_lock(text).unwrap();
        assert_eq!(raw(&v, "stripe"), Some(("16.2.0".into(), Some(5))));
    }

    #[test]
    fn package_lock_v1() {
        let text = r#"{"lockfileVersion": 1, "dependencies": {"stripe": {"version": "10.17.0"}}}"#;
        assert_eq!(
            raw(&package_lock(text).unwrap(), "stripe").map(|r| r.0),
            Some("10.17.0".into())
        );
    }

    #[test]
    fn pnpm_v9_and_v5() {
        let v9 = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      stripe:\n        specifier: ^16.0.0\n        version: 16.2.0\n\npackages:\n\n  stripe@16.2.0:\n    resolution: {integrity: sha512-x}\n";
        assert_eq!(
            raw(&pnpm_lock(v9).unwrap(), "stripe"),
            Some(("16.2.0".into(), Some(13)))
        );
        let v5 = "lockfileVersion: 5.4\n\nspecifiers:\n  '@shopify/shopify-api': ^7.0.0\n\ndependencies:\n  '@shopify/shopify-api': 7.7.0_react@18.2.0\n";
        assert_eq!(
            raw(&pnpm_lock(v5).unwrap(), "@shopify/shopify-api").map(|r| r.0),
            Some("7.7.0".into())
        );
    }

    #[test]
    fn pnpm_lock_alias_bomb_is_refused() {
        // One anchored list aliased again and again: 360,000 values from 6 KB.
        // At lockfile size the same shape needs more memory than any machine has.
        let mut text = String::from("lockfileVersion: '9.0'\nbomb: &a [");
        text.push_str(&"xxxxxxxx,".repeat(600));
        text.push_str("]\nrefs: [");
        text.push_str(&"*a,".repeat(600));
        text.push_str("]\nimporters:\n  .:\n    dependencies:\n      stripe:\n        specifier: ^16.0.0\n        version: 16.2.0\n");
        let started = std::time::Instant::now();
        let result = pnpm_lock(&text);
        assert!(result.is_err(), "parsed: {result:?}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    /// Two workspace projects on two releases: both are listed, so a move
    /// between such sides is not read as one between the highest of each.
    #[test]
    fn pnpm_workspace_projects() {
        let text = "lockfileVersion: '6.0'\nimporters:\n  apps/a:\n    dependencies:\n      stripe:\n        specifier: ^15\n        version: 15.1.0\n  apps/b:\n    dependencies:\n      stripe:\n        specifier: ^16\n        version: 16.0.1(x@1)\n";
        assert_eq!(
            raw(&pnpm_lock(text).unwrap(), "stripe").map(|r| r.0),
            Some("15.1.0, 16.0.1".into())
        );
        // One release across projects is that release.
        let same = text.replace("16.0.1(x@1)", "15.1.0");
        assert_eq!(
            raw(&pnpm_lock(&same).unwrap(), "stripe").map(|r| r.0),
            Some("15.1.0".into())
        );
    }

    #[test]
    fn yarn_lists_every_release_installed() {
        let classic =
            "stripe@^16.0.0:\n  version \"16.2.0\"\n\nstripe@^18.0.0:\n  version \"18.1.0\"\n";
        assert_eq!(
            raw(&yarn_lock(classic), "stripe"),
            Some(("16.2.0, 18.1.0".into(), Some(5)))
        );
    }

    /// A fork's pull request can carry a manifest or lockfile of up to
    /// 8 MiB holding hundreds of thousands of aliases of one package. The
    /// line of each was looked up by rescanning the whole text, about 10^11
    /// line checks on a server thread that no cancel flag stops.
    #[test]
    fn many_aliases_of_one_package_are_read_in_linear_time() {
        const ALIASES: usize = 200_000;
        let mut manifest = String::from("{\n  \"dependencies\": {\n");
        let mut lock_v3 = String::from("{\n  \"lockfileVersion\": 3,\n  \"packages\": {\n");
        let mut lock_v1 = String::from("{\n  \"lockfileVersion\": 1,\n  \"dependencies\": {\n");
        for i in 0..ALIASES {
            let _ = writeln!(manifest, "    \"p{i}\": \"npm:stripe@^8.1.0\",");
            let _ = writeln!(
                lock_v3,
                "    \"node_modules/p{i}\": {{\"name\": \"stripe\", \"version\": \"8.1.0\"}},"
            );
            let _ = writeln!(
                lock_v1,
                "    \"p{i}\": {{\"version\": \"npm:stripe@8.1.0\"}},"
            );
        }
        manifest.push_str("    \"stripe\": \"^16.0.0\"\n  }\n}\n");
        lock_v3.push_str("    \"node_modules/stripe\": {\"version\": \"16.2.0\"}\n  }\n}\n");
        lock_v1.push_str("    \"stripe\": {\"version\": \"16.2.0\"}\n  }\n}\n");
        let last = Some(u32::try_from(ALIASES + 3).unwrap());

        let started = std::time::Instant::now();
        let v = package_json(&manifest).unwrap();
        assert_eq!(raw(&v, "stripe"), Some(("^16.0.0".into(), last)));
        let v = package_lock(&lock_v3).unwrap();
        let last = Some(u32::try_from(ALIASES + 4).unwrap());
        assert_eq!(raw(&v, "stripe"), Some(("16.2.0".into(), last)));
        let v = package_lock(&lock_v1).unwrap();
        assert_eq!(raw(&v, "stripe").map(|r| r.0), Some("16.2.0".into()));
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(30),
            "took {elapsed:?}"
        );
    }

    #[test]
    fn yarn_classic_and_berry() {
        let classic = "# yarn lockfile v1\n\n\nstripe@^16.0.0, stripe@^16.1.0:\n  version \"16.2.0\"\n  resolved \"https://registry.yarnpkg.com/stripe/-/stripe-16.2.0.tgz\"\n\n\"@shopify/shopify-api@^11.0.0\":\n  version \"11.4.1\"\n";
        let v = yarn_lock(classic);
        assert_eq!(raw(&v, "stripe"), Some(("16.2.0".into(), Some(5))));
        assert_eq!(
            raw(&v, "@shopify/shopify-api").map(|r| r.0),
            Some("11.4.1".into())
        );
        let berry = "__metadata:\n  version: 8\n\n\"stripe@npm:^17.0.0\":\n  version: 17.3.1\n  resolution: \"stripe@npm:17.3.1\"\n";
        assert_eq!(
            raw(&yarn_lock(berry), "stripe"),
            Some(("17.3.1".into(), Some(5)))
        );
    }

    /// `"stripe": "npm:@acme/stripe-fork@^3"` installs a fork under the
    /// name `stripe`; `"payments": "npm:stripe@^8.1.0"` installs Stripe under
    /// another name. The package tracked is the one installed.
    #[test]
    fn aliases_are_tracked_as_the_package_they_install() {
        let manifest = r#"{
  "dependencies": {
    "stripe": "npm:@acme/stripe-fork@^3",
    "payments": "npm:stripe@^8.1.0"
  }
}"#;
        let v = package_json(manifest).unwrap();
        assert_eq!(
            raw(&v, "stripe"),
            Some(("npm:stripe@^8.1.0".into(), Some(4)))
        );
        assert_eq!(v.len(), 1, "{v:?}");
        // A real `stripe` entry wins over an alias of it.
        let both = r#"{"dependencies": {"payments": "npm:stripe@^8.1.0", "stripe": "^16.0.0"}}"#;
        assert_eq!(
            raw(&package_json(both).unwrap(), "stripe").map(|r| r.0),
            Some("^16.0.0".into())
        );

        let lock_v3 = r#"{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/stripe": {"name": "@acme/stripe-fork", "version": "3.1.0"},
    "node_modules/payments": {"name": "stripe", "version": "8.1.0"}
  }
}"#;
        let v = package_lock(lock_v3).unwrap();
        assert_eq!(raw(&v, "stripe"), Some(("8.1.0".into(), Some(5))));
        assert_eq!(v.len(), 1, "{v:?}");
        let lock_v1 = r#"{"lockfileVersion": 1, "dependencies": {
  "stripe": {"version": "npm:@acme/stripe-fork@3.1.0"},
  "payments": {"version": "npm:stripe@8.1.0"}}}"#;
        let v = package_lock(lock_v1).unwrap();
        assert_eq!(raw(&v, "stripe").map(|r| r.0), Some("8.1.0".into()));
        assert_eq!(v.len(), 1, "{v:?}");

        let pnpm_v9 = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      stripe:\n        specifier: npm:@acme/stripe-fork@^3\n        version: '@acme/stripe-fork@3.1.0'\n      payments:\n        specifier: npm:stripe@^8.1.0\n        version: stripe@8.1.0\n";
        let v = pnpm_lock(pnpm_v9).unwrap();
        assert_eq!(raw(&v, "stripe").map(|r| r.0), Some("8.1.0".into()));
        assert_eq!(v.len(), 1, "{v:?}");
        let pnpm_v5 = "lockfileVersion: 5.4\ndependencies:\n  stripe: /@acme/stripe-fork/3.1.0\n  payments: /stripe/8.1.0_react@18.2.0\n";
        let v = pnpm_lock(pnpm_v5).unwrap();
        assert_eq!(raw(&v, "stripe").map(|r| r.0), Some("8.1.0".into()));
        assert_eq!(v.len(), 1, "{v:?}");

        let yarn = "\"stripe@npm:@acme/stripe-fork@^3\":\n  version \"3.1.0\"\n\n\"payments@npm:stripe@^8.1.0\":\n  version \"8.1.0\"\n";
        let v = yarn_lock(yarn);
        assert_eq!(raw(&v, "stripe").map(|r| r.0), Some("8.1.0".into()));
        assert_eq!(v.len(), 1, "{v:?}");
    }

    #[test]
    fn yarn_descriptors() {
        assert_eq!(descriptor_name("stripe@^16"), Some("stripe"));
        assert_eq!(
            descriptor_name("\"@shopify/shopify-api@npm:^11\""),
            Some("@shopify/shopify-api")
        );
        assert_eq!(descriptor_name("__metadata"), None);
    }
}
