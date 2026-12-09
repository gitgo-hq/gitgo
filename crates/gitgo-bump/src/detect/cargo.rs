//! Cargo manifests and lockfiles: `Cargo.toml` and `Cargo.lock`.
//! Only packages [`Sdk::for_package`] follows are kept.

use std::collections::BTreeMap;

use super::{Found, Versions, line_of};
use crate::vendor::{Ecosystem, Sdk};
use crate::version::SdkVersion;

fn tracked(name: &str) -> bool {
    Sdk::for_package(Ecosystem::Cargo, name).is_some()
}

pub(super) fn cargo_toml(text: &str) -> Result<Versions, String> {
    let doc: toml::Value = toml::from_str(text).map_err(|e| format!("not valid TOML: {e}"))?;
    let mut out = Versions::new();

    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(table) = doc.get(section).and_then(toml::Value::as_table) {
            collect_dep_table(table, text, &mut out);
        }
    }
    if let Some(table) = doc
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        collect_dep_table(table, text, &mut out);
    }
    if let Some(targets) = doc.get("target").and_then(toml::Value::as_table) {
        for target_cfg in targets.values() {
            for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(table) = target_cfg.get(section).and_then(toml::Value::as_table) {
                    collect_dep_table(table, text, &mut out);
                }
            }
        }
    }
    Ok(out)
}

fn collect_dep_table(table: &toml::map::Map<String, toml::Value>, text: &str, out: &mut Versions) {
    for (key, value) in table {
        let pkg_name = value
            .as_table()
            .and_then(|t| t.get("package"))
            .and_then(toml::Value::as_str)
            .unwrap_or(key.as_str());
        if !tracked(pkg_name) {
            continue;
        }
        let version = match value {
            toml::Value::String(s) => Some(s.as_str()),
            toml::Value::Table(t) => t.get("version").and_then(toml::Value::as_str),
            _ => None,
        };
        let Some(raw) = version else {
            continue;
        };
        out.entry(pkg_name.to_owned()).or_insert_with(|| Found {
            raw: raw.to_owned(),
            line: line_of(text, key),
        });
    }
}

pub(super) fn cargo_lock(text: &str) -> Result<Versions, String> {
    let doc: toml::Value = toml::from_str(text).map_err(|e| format!("not valid TOML: {e}"))?;
    let mut collected: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let Some(packages) = doc.get("package").and_then(toml::Value::as_array) else {
        return Ok(Versions::new());
    };
    for pkg in packages {
        let Some(name) = pkg.get("name").and_then(toml::Value::as_str) else {
            continue;
        };
        if !tracked(name) {
            continue;
        }
        let Some(version) = pkg.get("version").and_then(toml::Value::as_str) else {
            continue;
        };
        collected
            .entry(name.to_owned())
            .or_default()
            .push(version.to_owned());
    }
    let mut out = Versions::new();
    for (name, mut versions) in collected {
        versions.sort_by(|a, b| {
            SdkVersion::parse(a)
                .cmp(&SdkVersion::parse(b))
                .then_with(|| a.cmp(b))
        });
        versions.dedup();
        let line = line_of(text, &format!("name = \"{name}\""));
        let raw = match versions.as_slice() {
            [one] => one.clone(),
            several => crate::resolve::several_releases(several),
        };
        out.insert(name, Found { raw, line });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cargo_toml_and_cargo_lock_stripe_sdks() {
        let manifest = r#"
[package]
name = "billing"
version = "0.1.0"

[dependencies]
async-stripe = { version = "0.34.0", features = ["runtime-tokio-hyper"] }
serde = "1.0"
"#;
        let found = cargo_toml(manifest).unwrap();
        assert_eq!(found["async-stripe"].raw, "0.34.0");
        assert!(!found.contains_key("serde"));

        let lock = r#"
version = 3

[[package]]
name = "async-stripe"
version = "0.39.1"

[[package]]
name = "serde"
version = "1.0.210"
"#;
        let locked = cargo_lock(lock).unwrap();
        assert_eq!(locked["async-stripe"].raw, "0.39.1");
        assert!(!locked.contains_key("serde"));
    }
}
