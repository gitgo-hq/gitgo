//! Direct dependency manifest parsers (`Cargo.toml`, `package.json`,
//! `pyproject.toml`, `go.mod`, `Gemfile`, `composer.json`).

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ecosystem::{Ecosystem, basename, is_requirements};

/// One direct dependency declared in a manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectDep {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirement: Option<String>,
    pub direct: bool,
    pub dev: bool,
}

/// Summary of one manifest or lockfile for repo insights and inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSummary {
    pub path: String,
    pub ecosystem: Ecosystem,
    pub lockfile: bool,
    pub dependencies: Vec<DirectDep>,
}

/// Parse direct dependencies from a supported manifest file. Returns `None` if
/// `path` is not a recognized manifest.
pub fn parse_manifest(path: &str, content: &str) -> Option<ManifestSummary> {
    let name = basename(path);
    match name {
        "Cargo.toml" => Some(ManifestSummary {
            path: path.to_owned(),
            ecosystem: Ecosystem::CratesIo,
            lockfile: false,
            dependencies: parse_cargo_toml(content),
        }),
        "package.json" => Some(ManifestSummary {
            path: path.to_owned(),
            ecosystem: Ecosystem::Npm,
            lockfile: false,
            dependencies: parse_package_json(content),
        }),
        "pyproject.toml" => Some(ManifestSummary {
            path: path.to_owned(),
            ecosystem: Ecosystem::PyPi,
            lockfile: false,
            dependencies: parse_pyproject_toml(content),
        }),
        "go.mod" => Some(ManifestSummary {
            path: path.to_owned(),
            ecosystem: Ecosystem::Go,
            lockfile: false,
            dependencies: parse_go_mod(content),
        }),
        "composer.json" => Some(ManifestSummary {
            path: path.to_owned(),
            ecosystem: Ecosystem::Packagist,
            lockfile: false,
            dependencies: parse_composer_json(content),
        }),
        "Gemfile" => Some(ManifestSummary {
            path: path.to_owned(),
            ecosystem: Ecosystem::RubyGems,
            lockfile: false,
            dependencies: parse_gemfile(content),
        }),
        _ if is_requirements(path) => Some(ManifestSummary {
            path: path.to_owned(),
            ecosystem: Ecosystem::PyPi,
            lockfile: false,
            dependencies: parse_requirements_manifest(content),
        }),
        _ => None,
    }
}

fn parse_cargo_toml(content: &str) -> Vec<DirectDep> {
    let Ok(val) = toml::from_str::<toml::Value>(content) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut collect_table = |table: &toml::map::Map<String, toml::Value>, dev: bool| {
        for (name, spec) in table {
            let req = match spec {
                toml::Value::String(s) => Some(s.clone()),
                toml::Value::Table(t) => t
                    .get("version")
                    .and_then(toml::Value::as_str)
                    .map(str::to_owned),
                _ => None,
            };
            // Skip workspace-internal path-only crates with no version
            let is_path_only = spec
                .as_table()
                .is_some_and(|t| t.contains_key("path") && !t.contains_key("version"));
            if is_path_only {
                continue;
            }
            let pkg_name = spec
                .as_table()
                .and_then(|t| t.get("package"))
                .and_then(toml::Value::as_str)
                .unwrap_or(name);
            out.push(DirectDep {
                name: pkg_name.to_owned(),
                version: req.as_deref().and_then(clean_exact_version),
                requirement: req,
                direct: true,
                dev,
            });
        }
    };

    for (section, dev) in [
        ("dependencies", false),
        ("dev-dependencies", true),
        ("build-dependencies", true),
    ] {
        if let Some(t) = val.get(section).and_then(toml::Value::as_table) {
            collect_table(t, dev);
        }
    }
    if let Some(ws) = val
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        collect_table(ws, false);
    }
    if let Some(targets) = val.get("target").and_then(toml::Value::as_table) {
        for target_cfg in targets.values() {
            let Some(cfg_tbl) = target_cfg.as_table() else {
                continue;
            };
            for (section, dev) in [
                ("dependencies", false),
                ("dev-dependencies", true),
                ("build-dependencies", true),
            ] {
                if let Some(t) = cfg_tbl.get(section).and_then(toml::Value::as_table) {
                    collect_table(t, dev);
                }
            }
        }
    }
    out
}

fn parse_package_json(content: &str) -> Vec<DirectDep> {
    let Ok(val) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (section, dev) in [
        ("dependencies", false),
        ("peerDependencies", false),
        ("optionalDependencies", false),
        ("devDependencies", true),
    ] {
        if let Some(map) = val.get(section).and_then(Value::as_object) {
            for (name, v) in map {
                let req = v.as_str().map(str::to_owned);
                out.push(DirectDep {
                    name: name.clone(),
                    version: req.as_deref().and_then(clean_exact_version),
                    requirement: req,
                    direct: true,
                    dev,
                });
            }
        }
    }
    out
}

fn parse_pyproject_toml(content: &str) -> Vec<DirectDep> {
    let Ok(val) = toml::from_str::<toml::Value>(content) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(project) = val.get("project").and_then(toml::Value::as_table) {
        if let Some(arr) = project.get("dependencies").and_then(toml::Value::as_array) {
            collect_pep508_array(arr, false, &mut out);
        }
        if let Some(opt) = project
            .get("optional-dependencies")
            .and_then(toml::Value::as_table)
        {
            for (group, items) in opt {
                if let Some(arr) = items.as_array() {
                    let is_dev = matches!(
                        group.to_ascii_lowercase().as_str(),
                        "dev" | "test" | "tests" | "lint" | "docs" | "typing"
                    );
                    collect_pep508_array(arr, is_dev, &mut out);
                }
            }
        }
    }
    // PEP 735 `[dependency-groups]`
    if let Some(groups) = val.get("dependency-groups").and_then(toml::Value::as_table) {
        for items in groups.values() {
            if let Some(arr) = items.as_array() {
                collect_pep508_array(arr, true, &mut out);
            }
        }
    }
    if let Some(poetry) = val
        .get("tool")
        .and_then(|t| t.get("poetry"))
        .and_then(toml::Value::as_table)
    {
        for (section, dev) in [("dependencies", false), ("dev-dependencies", true)] {
            if let Some(t) = poetry.get(section).and_then(toml::Value::as_table) {
                collect_poetry_table(t, dev, &mut out);
            }
        }
        if let Some(groups) = poetry.get("group").and_then(toml::Value::as_table) {
            for (group_name, group_val) in groups {
                if let Some(t) = group_val
                    .get("dependencies")
                    .and_then(toml::Value::as_table)
                {
                    let dev = !group_name.eq_ignore_ascii_case("main");
                    collect_poetry_table(t, dev, &mut out);
                }
            }
        }
    }
    out
}

fn collect_pep508_array(arr: &[toml::Value], dev: bool, out: &mut Vec<DirectDep>) {
    for item in arr {
        if let Some(s) = item.as_str()
            && let Some(dep) = parse_pep508_dep(s, dev)
        {
            out.push(dep);
        }
    }
}

fn collect_poetry_table(
    table: &toml::map::Map<String, toml::Value>,
    dev: bool,
    out: &mut Vec<DirectDep>,
) {
    for (name, spec) in table {
        if name.eq_ignore_ascii_case("python") {
            continue;
        }
        let req = spec
            .as_str()
            .or_else(|| {
                spec.as_table()
                    .and_then(|tb| tb.get("version").and_then(toml::Value::as_str))
            })
            .map(str::to_owned);
        out.push(DirectDep {
            name: Ecosystem::PyPi.normalize(name),
            version: req.as_deref().and_then(clean_exact_version),
            requirement: req,
            direct: true,
            dev,
        });
    }
}

fn parse_requirements_manifest(content: &str) -> Vec<DirectDep> {
    let mut out = Vec::new();
    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or(raw).trim();
        if line.is_empty()
            || line.starts_with('-')
            || line.contains("://")
            || line.starts_with('.')
            || line.starts_with('/')
        {
            continue;
        }
        if let Some(dep) = parse_pep508_dep(line, false) {
            out.push(dep);
        }
    }
    out
}

fn parse_pep508_dep(spec: &str, dev: bool) -> Option<DirectDep> {
    let base = spec.split(';').next().unwrap_or(spec).trim();
    let end = base
        .find(['[', '=', '<', '>', '~', '!', ' ', '@'])
        .unwrap_or(base.len());
    let name = base[..end].trim();
    if name.is_empty() {
        return None;
    }
    let mut after = base[end..].trim();
    if after.starts_with('[') {
        after = after
            .find(']')
            .map_or("", |close| after[close + 1..].trim());
    }
    let requirement = (!after.is_empty()).then(|| after.to_owned());
    Some(DirectDep {
        name: Ecosystem::PyPi.normalize(name),
        version: requirement.as_deref().and_then(clean_exact_version),
        requirement,
        direct: true,
        dev,
    })
}

fn parse_go_mod(content: &str) -> Vec<DirectDep> {
    let mut out = Vec::new();
    let mut in_require = false;
    for raw in content.lines() {
        let line = raw.split("//").next().unwrap_or(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("require (") || line == "require(" {
            in_require = true;
            continue;
        }
        if in_require && line == ")" {
            in_require = false;
            continue;
        }
        let body = if in_require {
            line
        } else if let Some(rest) = line.strip_prefix("require ") {
            rest.trim()
        } else {
            continue;
        };
        let indirect = raw.contains("// indirect");
        let mut parts = body.split_whitespace();
        if let (Some(module), Some(ver)) = (parts.next(), parts.next()) {
            let clean = ver.strip_prefix('v').unwrap_or(ver).to_owned();
            out.push(DirectDep {
                name: module.to_owned(),
                version: Some(clean.clone()),
                requirement: Some(ver.to_owned()),
                direct: !indirect,
                dev: false,
            });
        }
    }
    out
}

fn parse_composer_json(content: &str) -> Vec<DirectDep> {
    let Ok(val) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (section, dev) in [("require", false), ("require-dev", true)] {
        if let Some(map) = val.get(section).and_then(Value::as_object) {
            for (name, v) in map {
                if name == "php" || name.starts_with("ext-") || name.starts_with("lib-") {
                    continue;
                }
                let req = v.as_str().map(str::to_owned);
                out.push(DirectDep {
                    name: Ecosystem::Packagist.normalize(name),
                    version: req.as_deref().and_then(clean_exact_version),
                    requirement: req,
                    direct: true,
                    dev,
                });
            }
        }
    }
    out
}

fn parse_gemfile(content: &str) -> Vec<DirectDep> {
    let mut out = Vec::new();
    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or(raw).trim();
        let Some(rest) = line.strip_prefix("gem ") else {
            continue;
        };
        let mut parts = rest.split(',');
        let Some(first) = parts.next() else {
            continue;
        };
        let name = first.trim().trim_matches(|c| c == '"' || c == '\'');
        if name.is_empty() {
            continue;
        }
        let req = parts
            .next()
            .map(|s| s.trim().trim_matches(|c| c == '"' || c == '\'').to_owned())
            .filter(|s| !s.is_empty() && !s.contains(':'));
        out.push(DirectDep {
            name: name.to_owned(),
            version: req.as_deref().and_then(clean_exact_version),
            requirement: req,
            direct: true,
            dev: false,
        });
    }
    out
}

/// The version a requirement starts at: `^22.1.0`, `~> 6.1` and `>= 1.2` read
/// as `22.1.0`, `6.1` and `1.2`. `None` for a range, a wildcard or an upper
/// bound alone: `< 3` allows every version below 3, so 3 is no version of it.
fn clean_exact_version(req: &str) -> Option<String> {
    let req = req.trim();
    if req.starts_with('<') || req.starts_with("=<") {
        return None;
    }
    let trimmed = req.trim_start_matches(['^', '~', '=', '>', 'v']).trim();
    if trimmed.starts_with(|c: char| c.is_ascii_digit()) && !trimmed.contains([' ', ',', '*', '|'])
    {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

/// Extract a strictly pinned exact version from a Python requirement specifier:
/// matches `==12.0.0`, `== 12.0.0`, or bare Poetry exact pins like `12.0.0`,
/// rejecting ranges (`>=`, `<=`, `~=`, `^`, `!=`, comma-separated clauses) and
/// wildcards (`==12.0.*`).
pub(crate) fn exact_pinned_version(req: &str) -> Option<String> {
    let trimmed = req.trim();
    let ver = if let Some(rest) = trimmed.strip_prefix("==") {
        if rest.starts_with('=') {
            return None;
        }
        rest.trim()
    } else if trimmed.starts_with(|c: char| c.is_ascii_digit()) {
        trimmed
    } else {
        return None;
    };
    if !ver.is_empty()
        && ver.starts_with(|c: char| c.is_ascii_digit())
        && !ver.contains("!=")
        && ver
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '!' | '+' | '-' | '_'))
    {
        Some(ver.to_owned())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_upper_bound_is_no_installed_version() {
        use super::clean_exact_version as v;
        assert_eq!(v("^22.1.0").as_deref(), Some("22.1.0"));
        assert_eq!(v("~> 6.1").as_deref(), Some("6.1"));
        assert_eq!(v(">= 1.2").as_deref(), Some("1.2"));
        assert_eq!(v("v1.2.3").as_deref(), Some("1.2.3"));
        for bound in ["<3", "< 16", "<= 2.0", "=<2.0", ">=1,<2", "*", "1.x || 2"] {
            assert_eq!(v(bound), None, "{bound}");
        }
    }

    use super::*;

    #[test]
    fn parses_cargo_and_package_json_manifests() {
        let cargo =
            "[workspace.dependencies]\nserde = \"1.0.229\"\nlocal = { path = \"crates/local\" }\n";
        let summary = parse_manifest("Cargo.toml", cargo).unwrap();
        assert_eq!(summary.ecosystem, Ecosystem::CratesIo);
        assert_eq!(summary.dependencies.len(), 1);
        assert_eq!(summary.dependencies[0].name, "serde");
        assert_eq!(summary.dependencies[0].version.as_deref(), Some("1.0.229"));

        let pkg = r#"{"dependencies":{"stripe":"^17.0.0"},"devDependencies":{"vitest":"2.1.0"}}"#;
        let summary = parse_manifest("package.json", pkg).unwrap();
        assert_eq!(summary.dependencies.len(), 2);
        assert!(
            summary
                .dependencies
                .iter()
                .any(|d| d.name == "stripe" && !d.dev)
        );
        assert!(
            summary
                .dependencies
                .iter()
                .any(|d| d.name == "vitest" && d.dev)
        );
    }

    #[test]
    fn parses_pyproject_exact_pins_and_extras() {
        let pyproject = r#"
[project]
name = "demo"
dependencies = [
    "stripe==12.0.0",
    "httpx[http2]==0.27.2",
    "pydantic>=2.0.0,<3.0.0",
    "boto3==1.35.*",
]

[tool.poetry.dependencies]
python = "^3.12"
openai = "1.55.0"
requests = "^2.32.0"
"#;
        let summary = parse_manifest("pyproject.toml", pyproject).unwrap();
        assert_eq!(summary.ecosystem, Ecosystem::PyPi);

        let dep = |name: &str| {
            summary
                .dependencies
                .iter()
                .find(|d| d.name == name)
                .unwrap()
        };
        assert_eq!(
            dep("stripe")
                .requirement
                .as_deref()
                .and_then(exact_pinned_version)
                .as_deref(),
            Some("12.0.0")
        );
        assert_eq!(
            dep("httpx")
                .requirement
                .as_deref()
                .and_then(exact_pinned_version)
                .as_deref(),
            Some("0.27.2")
        );
        assert_eq!(
            dep("pydantic")
                .requirement
                .as_deref()
                .and_then(exact_pinned_version),
            None
        );
        assert_eq!(
            dep("boto3")
                .requirement
                .as_deref()
                .and_then(exact_pinned_version),
            None
        );
        assert_eq!(
            dep("openai")
                .requirement
                .as_deref()
                .and_then(exact_pinned_version)
                .as_deref(),
            Some("1.55.0")
        );
        assert_eq!(
            dep("requests")
                .requirement
                .as_deref()
                .and_then(exact_pinned_version),
            None
        );
    }
}
