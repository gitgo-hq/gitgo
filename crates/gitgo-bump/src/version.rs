//! SDK release numbers and the lowest version a requirement allows.

use std::fmt;

use serde::Serialize;

/// `major.minor.patch` of an SDK release. Pre-release and build suffixes
/// are dropped: `17.0.0-beta.1` reads as `17.0.0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct SdkVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl SdkVersion {
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// An exact version: `16.2.0`, `v16.2.0`, `16.2`, `16`. Missing parts
    /// are zero. `None` for anything else, wildcards included.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let text = text.strip_prefix(['v', 'V']).unwrap_or(text);
        let core = text.split(['-', '+']).next().unwrap_or_default();
        let mut parts = core.split('.');
        let major = number(parts.next()?)?;
        let minor = parts.next().map_or(Some(0), number)?;
        let patch = parts.next().map_or(Some(0), number)?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self::new(major, minor, patch))
    }

    /// The lowest version a requirement allows, for manifests that state a
    /// range instead of a version: `^16.0.0`, `~16.1`, `>=7,<8`, `==9.1.0`,
    /// `16.x`, `npm:stripe@^16`, `>=7 || ^8`. `None` when nothing bounds it
    /// from below (`*`, `latest`, a URL, a git reference).
    pub fn floor_of(requirement: &str) -> Option<Self> {
        let requirement = requirement.trim();
        // npm aliases: `npm:stripe@^16.0.0`.
        let requirement = match requirement.strip_prefix("npm:") {
            Some(alias) => alias.rsplit_once('@').map_or(alias, |(_, range)| range),
            None => requirement,
        };
        glue_operators(requirement)
            .split("||")
            .flat_map(|alternative| alternative.split([',', ' ']))
            .filter_map(clause_floor)
            .min()
    }
}

impl fmt::Display for SdkVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// `>= 7, < 8` to `>=7, <8`, so splitting on spaces keeps each comparator
/// whole.
fn glue_operators(requirement: &str) -> String {
    let mut out = String::with_capacity(requirement.len());
    for c in requirement.chars() {
        let after_operator = out
            .chars()
            .last()
            .is_some_and(|p| matches!(p, '<' | '>' | '=' | '!' | '~' | '^'));
        if c.is_whitespace() && after_operator {
            continue;
        }
        out.push(c);
    }
    out
}

fn number(part: &str) -> Option<u32> {
    if part.is_empty() || part.len() > 9 || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse().ok()
}

/// The floor of one comparator: `<8` and `!=1.2` set none.
fn clause_floor(clause: &str) -> Option<SdkVersion> {
    let clause = clause.trim();
    if clause.is_empty() || clause.starts_with('<') || clause.starts_with("!=") {
        return None;
    }
    let bare = clause.trim_start_matches(['^', '~', '>', '=', 'v', 'V']);
    // `16.x`, `16.*`, `16.2.x`: the wildcard and everything after it is zero.
    let numeric: Vec<&str> = bare
        .split(['-', '+'])
        .next()
        .unwrap_or_default()
        .split('.')
        .take_while(|p| !matches!(*p, "x" | "X" | "*"))
        .collect();
    if numeric.is_empty() {
        return None;
    }
    SdkVersion::parse(&numeric.join("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_versions() {
        assert_eq!(SdkVersion::parse("16.2.0"), Some(SdkVersion::new(16, 2, 0)));
        assert_eq!(SdkVersion::parse("v11"), Some(SdkVersion::new(11, 0, 0)));
        assert_eq!(SdkVersion::parse("9.1"), Some(SdkVersion::new(9, 1, 0)));
        assert_eq!(
            SdkVersion::parse("17.0.0-beta.1"),
            Some(SdkVersion::new(17, 0, 0))
        );
        for bad in ["", "x", "^16.0.0", "16.x", "1.2.3.4", "latest", "16..0"] {
            assert_eq!(SdkVersion::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn requirement_floors() {
        let v = SdkVersion::new;
        assert_eq!(SdkVersion::floor_of("^16.0.0"), Some(v(16, 0, 0)));
        assert_eq!(SdkVersion::floor_of("~16.1"), Some(v(16, 1, 0)));
        assert_eq!(SdkVersion::floor_of(">=7,<8"), Some(v(7, 0, 0)));
        assert_eq!(SdkVersion::floor_of(">= 7.1, < 8"), Some(v(7, 1, 0)));
        assert_eq!(SdkVersion::floor_of("==9.1.0"), Some(v(9, 1, 0)));
        assert_eq!(SdkVersion::floor_of("16.x"), Some(v(16, 0, 0)));
        assert_eq!(SdkVersion::floor_of("npm:stripe@^16"), Some(v(16, 0, 0)));
        assert_eq!(SdkVersion::floor_of(">=8 || ^7.2"), Some(v(7, 2, 0)));
        for none in [
            "*",
            "latest",
            "<8",
            "< 8",
            "",
            "git+https://example.com/x.git",
        ] {
            assert_eq!(SdkVersion::floor_of(none), None, "{none}");
        }
    }
}
