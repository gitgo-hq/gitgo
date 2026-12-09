//! Path components as macOS and Windows file systems read them: the one
//! rule every name comparison in this crate uses (the gate, the snapshot,
//! `resolve`), so a spelling that one check folds cannot pass another.

use unicode_normalization::UnicodeNormalization as _;

/// A file name as a file system on macOS or Windows may read it: in lower
/// case (a letter that is an ASCII letter in another case, such as the
/// Kelvin sign, a long `ſ` or a dotless `ı`, as that letter; `ß` as `ss`),
/// in one Unicode form (`é` one code point or two, `ﬁ` as `fi`), without
/// the characters HFS+ ignores, without an NTFS stream
/// (`.git::$INDEX_ALLOCATION`) and without the trailing dots and spaces
/// Windows drops. The one rule every path comparison in this crate uses.
/// It folds more than any one disk does: two names it calls the same may
/// be one file somewhere, and that is what the checks need to know.
pub fn fold_name(name: &str) -> String {
    let kept: String = name.chars().filter(|ch| !hfs_ignorable(*ch)).collect();
    let mut folded = String::with_capacity(kept.len());
    for ch in kept.nfkc() {
        fold_char(ch, &mut folded);
    }
    let folded: String = folded.nfc().collect();
    let name = folded.split(':').next().unwrap_or_default();
    name.trim_end_matches(['.', ' ']).to_owned()
}

/// Code points HFS+ leaves out of a name: `.g\u{200c}it` is `.git` there.
fn hfs_ignorable(ch: char) -> bool {
    matches!(
        ch,
        '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{206a}'..='\u{206f}'
            | '\u{feff}'
    )
}

/// One character of [`fold_name`].
fn fold_char(ch: char, out: &mut String) {
    // `ß` upper-cases to `SS`: one `s` would make `straße` and `strase`
    // one name and keep `strasse` apart.
    if matches!(ch, '\u{df}' | '\u{1e9e}') {
        out.push_str("ss");
        return;
    }
    if let Some(a) = ch
        .to_lowercase()
        .chain(ch.to_uppercase())
        .find(char::is_ascii)
    {
        out.push(a.to_ascii_lowercase());
        return;
    }
    if ch == '\u{3c2}' {
        // A final sigma is a sigma.
        out.push('\u{3c3}');
        return;
    }
    out.extend(ch.to_lowercase());
}

/// `path` with each component [`fold_name`]d, `/`-separated (`\\` is a
/// separator on Windows, so it is one here too).
pub fn fold_path(path: &str) -> String {
    path.split(['/', '\\'])
        .map(fold_name)
        .collect::<Vec<_>>()
        .join("/")
}

/// The spellings a name rule judges `path` by: as written (lower-cased,
/// `\\` read as `/`) and as [`fold_path`] reads it. A rule that holds a
/// merge holds it when any spelling matches; a rule that lets something
/// through does so only when every spelling matches.
pub fn spellings(path: &str) -> [String; 2] {
    [path.to_lowercase().replace('\\', "/"), fold_path(path)]
}

/// Whether `a` and `b` can name one file on some file system.
pub fn same_on_disk(a: &str, b: &str) -> bool {
    fold_path(a) == fold_path(b)
}

/// Whether `name` (folded) is an NTFS 8.3 short name Windows can give the
/// file `.{long}`: up to six leading characters of `long`, `~` and a
/// number (`git~1`, `gi~1`, `gitmod~4`), or, once many names share a start,
/// two of them, four hex digits, `~` and a number (`gi7eba~1`). Any number,
/// not only the `~1` git checks: which one a file gets depends on what
/// the directory already holds.
pub fn short_name_of(name: &str, long: &str) -> bool {
    let Some((stem, n)) = name.split_once('~') else {
        return false;
    };
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let prefix = !stem.is_empty() && stem.len() <= 6 && long.starts_with(stem);
    let hashed = stem.len() == 6
        && stem.is_char_boundary(2)
        && long.starts_with(&stem[..2])
        && stem[2..].bytes().all(|b| b.is_ascii_hexdigit());
    prefix || hashed
}

/// Whether a path component is, to some file system, `.git`: any case
/// (Kelvin sign and long s included), HFS+ ignorable code points, trailing
/// dots or spaces, an NTFS stream (`.git::$INDEX_ALLOCATION`) or an NTFS
/// short name (`git~1`).
pub fn is_dot_git(component: &str) -> bool {
    let folded = fold_name(component);
    folded == ".git" || short_name_of(&folded, "git")
}

/// Whether a path component is, to some file system, `.jj` (Jujutsu's local
/// metadata directory): any case, HFS+ ignorable code points, trailing dots
/// or spaces, an NTFS stream (`.jj::$DATA`), or an NTFS short name (`jj~1`).
pub fn is_dot_jj(component: &str) -> bool {
    let folded = fold_name(component);
    folded == ".jj" || short_name_of(&folded, "jj")
}

/// Whether a path component is, to some file system, `.gitmodules`: as
/// [`is_dot_git`] reads `.git`, or an NTFS short name (`gitmod~1`).
pub fn is_dot_gitmodules(component: &str) -> bool {
    let folded = fold_name(component);
    folded == ".gitmodules" || short_name_of(&folded, "gitmodules")
}

/// Whether a path component has the shape of an NTFS 8.3 short name
/// (`HUSKY~1`, `LEFTHO~1.YML`): up to six characters, `~`, a number and
/// an extension of up to three. Windows gives one to every long name
/// (`.husky` is `HUSKY~1` too), so a file written under one lands in the
/// directory or file the long name holds.
pub fn is_short_name(component: &str) -> bool {
    let c = fold_name(component);
    let main = match c.rsplit_once('.') {
        Some((m, e)) if !m.is_empty() && e.chars().count() <= 3 => m,
        _ => c.as_str(),
    };
    main.split_once('~').is_some_and(|(stem, n)| {
        !stem.is_empty()
            && stem.chars().count() <= 6
            && !n.is_empty()
            && n.bytes().all(|b| b.is_ascii_digit())
    })
}

/// Whether any path component of `path` has the shape of an NTFS 8.3 short
/// name ([`is_short_name`]).
pub fn has_short_name_component(path: &str) -> bool {
    path.split(['/', '\\']).any(is_short_name)
}

#[cfg(test)]
mod tests {
    use super::{
        fold_name, fold_path, has_short_name_component, is_dot_git, is_dot_gitmodules,
        is_short_name, same_on_disk, spellings,
    };

    // One rule for every name: case (the Kelvin sign and the long s fold
    // to ASCII), Unicode form, HFS+ ignorable code points, NTFS streams and
    // the trailing dots and spaces Windows drops.
    #[test]
    fn one_fold_for_every_spelling() {
        for (a, b) in [
            (".hu\u{17f}ky", ".husky"),
            ("lefthoo\u{212a}-local.yml", "lefthook-local.yml"),
            (".gitattribute\u{17f}", ".gitattributes"),
            ("id_r\u{17f}a", "id_rsa"),
            ("\u{17f}ecrets.yaml", "secrets.yaml"),
            (".HUSKY", ".husky"),
            (".husky.", ".husky"),
            (".husky ", ".husky"),
            (".husky. . ", ".husky"),
            (".hus\u{200d}ky", ".husky"),
            (".hu\u{feff}sky", ".husky"),
            (".husky::$DATA", ".husky"),
            ("pre-commit:zone.identifier", "pre-commit"),
            ("caf\u{e9}", "cafe\u{301}"),
            ("CAF\u{c9}", "caf\u{e9}"),
            ("stra\u{df}e", "strasse"),
            ("\u{fb01}le", "file"),
        ] {
            assert_eq!(fold_name(a), fold_name(b), "{a:?} and {b:?}");
            assert!(same_on_disk(a, b), "{a:?} and {b:?}");
        }
        assert_ne!(fold_name("stra\u{df}e"), fold_name("strase"));
        assert_eq!(fold_path(".HU\u{17f}KY\\pre-commit"), ".husky/pre-commit");
        assert_eq!(
            spellings("Deploy\\ID_R\u{17f}A."),
            [
                "deploy/id_r\u{17f}a.".to_owned(),
                "deploy/id_rsa".to_owned()
            ]
        );
        for short in [
            "HUSKY~1",
            "husky~12",
            "GITHUB~1",
            "LEFTHO~1.YML",
            "gi7eba~1",
        ] {
            assert!(is_short_name(short), "{short}");
        }
        for long in [".husky", "notes~", "a~b", "release~candidate", "toolong7~1"] {
            assert!(!is_short_name(long), "{long}");
        }
        for multi in [
            "HUSKY~1/pre-commit",
            "sub/LEFTHO~1.YML",
            "a\\HUSKY~1\\hook",
            "deep/sub/GI7EBA~1/x",
        ] {
            assert!(has_short_name_component(multi), "{multi}");
        }
        for clean in ["src/main.rs", ".husky/pre-commit", "sub/notes~/file.txt"] {
            assert!(!has_short_name_component(clean), "{clean}");
        }
        for m in [
            ".gitmodules",
            ".GITMODULE\u{17f}",
            ".gitmodules.",
            "GITMOD~1",
        ] {
            assert!(is_dot_gitmodules(m), "{m}");
        }
        assert!(!is_dot_gitmodules(".gitmodules.bak"));
    }

    #[test]
    fn every_spelling_of_dot_git_is_dot_git() {
        for name in [
            ".git",
            ".GIT",
            ".git.",
            ".git ",
            ".git::$INDEX_ALLOCATION",
            "git~1",
            "GIT~2",
            ".g\u{200c}it",
            ".G\u{130}T",
            ".g\u{131}t",
        ] {
            assert!(is_dot_git(name), "{name:?}");
        }
        for name in [".github", "git", ".gitignore", "digit~1", ".gist"] {
            assert!(!is_dot_git(name), "{name:?}");
        }
        for name in [
            ".jj",
            ".JJ",
            ".jj.",
            ".jj ",
            ".j\u{200c}j",
            ".jj::$DATA",
            "JJ~1",
            "jj~2",
        ] {
            assert!(super::is_dot_jj(name), "{name:?}");
        }
        for name in ["jj", ".jjconfig", ".jjignore", "jjx~1", "src"] {
            assert!(!super::is_dot_jj(name), "{name:?}");
        }
    }
}
