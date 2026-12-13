//! Comments, by file type: what of a line is code. A target's line kept only
//! in a comment (`// enable_audit_logging(true);`, or after the code on the
//! same line) is not kept, and a comment's words rewrite nothing.

use std::collections::HashSet;

/// A file type's comment syntax.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent switches, set per file type"
)]
pub(crate) struct Syntax {
    /// Line comments: from the marker to the end of the line.
    line: &'static [&'static str],
    /// Block comments, open and close; they may span lines.
    block: &'static [(&'static str, &'static str)],
    /// `'` starts a string (not a Rust lifetime or a VB comment).
    single_quotes: bool,
    /// `'x'` and `'\''` are characters (Rust): a `'"'` opens no string.
    char_literals: bool,
    /// A `` ` `` string may run over lines (JS template literals, Go raw
    /// strings): a `/*` in a glob there opens no comment.
    multiline_backtick: bool,
    /// Line markers begin a comment only at the start of a line, after its
    /// indent (a type not known: `https://` is a URL, `--flag` and `#id` in
    /// a command are not comments; systemd units).
    start_only: bool,
    /// Indentation is code (Python, YAML): a line moved in or out of a
    /// block is another line.
    indented: bool,
    /// Spaces separate words (shells, Makefiles): `[ "$a"="b" ]` is not
    /// `[ "$a" = "b" ]`. Runs of spaces count as one; none is not one.
    word_spaces: bool,
    /// A spaced `>` or `<` outside a test is a redirect (shells,
    /// Makefiles, Dockerfiles): `> verify.log`, not a comparison.
    redirects: bool,
    /// Prose (Markdown, reStructuredText, a README): a spaced `>` or `<`
    /// is text (`Settings > Secrets > Actions`), not a comparison.
    prose: bool,
    /// `/.../` after an operator is a regular expression (JavaScript): a
    /// quote or backtick in it (``/[`*_]/g``) opens no string.
    regex_literals: bool,
    /// Blocks close with `end` (Ruby, Lua, Elixir, Julia): `if false` and
    /// `if false then` cover the indented lines under them.
    end_blocks: bool,
    /// Words that are `false` here besides `false` and `False`: `FALSE` in
    /// C (the Win32 and `GLib` macro) and R, `NO` in Objective-C. Elsewhere
    /// they may be a name (`NO = "no"`).
    falses: &'static [&'static str],
}

const C_BLOCK: &[(&str, &str)] = &[("/*", "*/")];
const HTML_BLOCK: &[(&str, &str)] = &[("<!--", "-->")];
/// HTML that templates fill in: Jinja, Django, Twig and Nunjucks `{# #}`
/// comments too.
const TEMPLATE_BLOCK: &[(&str, &str)] = &[
    ("<!--", "-->"),
    ("{#", "#}"),
    ("{% comment %}", "{% endcomment %}"),
];
/// Ruby's block comment: `=begin` opens one only at the start of a line.
const RUBY_BLOCK: &[(&str, &str)] = &[("=begin", "=end")];
/// Block openers that open only at the very start of a line.
const LINE_START: [&str; 1] = ["=begin"];
/// A docstring wrapped around code takes it out as surely as a comment.
const PY_BLOCK: &[(&str, &str)] = &[("\"\"\"", "\"\"\""), ("'''", "'''")];

/// The comment syntax of the file at `path`, by its extension or name; for
/// a type not known, every common marker.
#[allow(clippy::too_many_lines, reason = "one table of file types")]
pub(crate) fn syntax(path: &str) -> Syntax {
    let name = path.rsplit('/').next().unwrap_or(path);
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    let prose = is_prose(path);
    let s = |line, block, single_quotes| Syntax {
        line,
        block,
        single_quotes,
        char_literals: false,
        multiline_backtick: false,
        start_only: false,
        indented: false,
        word_spaces: false,
        redirects: false,
        prose,
        regex_literals: false,
        end_blocks: false,
        falses: &[],
    };
    if matches!(
        ext.as_str(),
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" | "go" | "vue" | "svelte"
    ) {
        let block: &'static [(&'static str, &'static str)] = if ext == "vue" || ext == "svelte" {
            &[("<!--", "-->"), ("/*", "*/")]
        } else {
            C_BLOCK
        };
        return Syntax {
            multiline_backtick: true,
            regex_literals: ext != "go",
            ..s(&["//"], block, true)
        };
    }
    match ext.as_str() {
        "rs" => Syntax {
            char_literals: true,
            ..s(&["//"], C_BLOCK, false)
        },
        "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" => Syntax {
            falses: &["FALSE"],
            ..s(&["//"], C_BLOCK, true)
        },
        "m" | "mm" => Syntax {
            falses: &["FALSE", "NO"],
            ..s(&["//"], C_BLOCK, true)
        },
        "java" | "swift" | "kt" | "kts" | "scala" | "cs" | "dart" | "proto" | "groovy"
        | "gradle" | "zig" | "jsonc" | "json5" | "scss" | "less" | "sol" => {
            s(&["//"], C_BLOCK, true)
        }
        "php" => s(&["//", "#"], C_BLOCK, true),
        "css" => s(&[], C_BLOCK, true),
        "py" | "pyi" => Syntax {
            indented: true,
            ..s(&["#"], PY_BLOCK, true)
        },
        // `run:` steps are shell, and `key:value` is not `key: value`.
        "yml" | "yaml" => Syntax {
            indented: true,
            word_spaces: true,
            ..s(&["#"], &[], true)
        },
        // `ExecStart=` is a command line.
        "service" | "socket" | "timer" | "mount" | "automount" | "target" | "path" | "slice"
        | "network" | "netdev" | "link" => Syntax {
            start_only: true,
            word_spaces: true,
            ..s(&["#", ";"], &[], false)
        },
        "sh" | "bash" | "zsh" | "fish" | "ksh" | "mk" | "cron" => Syntax {
            word_spaces: true,
            redirects: true,
            ..s(&["#"], &[], true)
        },
        // `=begin` … `=end` at the start of a line.
        "rb" | "rake" | "gemspec" => Syntax {
            end_blocks: true,
            ..s(&["#"], RUBY_BLOCK, true)
        },
        "ex" | "exs" | "cr" => Syntax {
            end_blocks: true,
            ..s(&["#"], &[], true)
        },
        "jl" => Syntax {
            end_blocks: true,
            ..s(&["#"], &[("#=", "=#")], true)
        },
        "r" => Syntax {
            falses: &["FALSE"],
            ..s(&["#"], &[], true)
        },
        "toml" | "pl" | "pm" | "tf" | "tfvars" | "hcl" | "cmake" | "nim" | "ps1" | "rego"
        | "conf" | "cfg" | "env" | "properties" | "gitignore" | "dockerignore" | "editorconfig"
        | "gitattributes" => s(&["#"], &[], true),
        "ini" | "npmrc" | "yarnrc" => s(&["#", ";"], &[], true),
        "sql" => s(&["--"], C_BLOCK, true),
        // `--[[ … ]]` wraps lines in a comment.
        "lua" => Syntax {
            end_blocks: true,
            ..s(
                &["--"],
                &[
                    ("--[[", "]]"),
                    ("--[=[", "]=]"),
                    ("--[==[", "]==]"),
                    ("--[===[", "]===]"),
                ],
                true,
            )
        },
        "hs" | "elm" | "ada" => s(&["--"], &[], true),
        "html" | "htm" | "xhtml" | "j2" | "jinja" | "jinja2" | "njk" | "twig" | "liquid"
        | "djhtml" => s(&[], TEMPLATE_BLOCK, false),
        // ERB and EJS: `<%# %>`.
        "erb" | "ejs" => s(&[], &[("<!--", "-->"), ("<%#", "%>")], false),
        // Razor: `@* *@`.
        "cshtml" | "razor" => s(
            &["//"],
            &[("<!--", "-->"), ("@*", "*@"), ("/*", "*/")],
            true,
        ),
        // Go templates: `{{/* */}}`.
        "gohtml" | "tmpl" => s(&[], &[("<!--", "-->"), ("{{/*", "*/}}")], false),
        // HEEx, LEEx, EEx: `<%!-- --%>`, `<%# %>`.
        "heex" | "leex" | "eex" => s(
            &[],
            &[("<!--", "-->"), ("<%!--", "--%>"), ("<%#", "%>")],
            false,
        ),
        // JSP: `<%-- --%>`.
        "jsp" | "jspx" => s(&[], &[("<!--", "-->"), ("<%--", "--%>")], false),
        "hbs" | "handlebars" | "mustache" => s(
            &[],
            &[("<!--", "-->"), ("{{!--", "--}}"), ("{{!", "}}")],
            false,
        ),
        "xml" | "svg" | "md" | "markdown" | "plist" | "astro" => s(&[], HTML_BLOCK, false),
        "vue" | "svelte" => s(&["//"], &[("<!--", "-->"), ("/*", "*/")], true),
        "tex" | "sty" | "erl" | "hrl" => s(&["%"], &[], false),
        "clj" | "cljs" | "edn" | "lisp" | "el" | "scm" | "asm" | "s" => s(&[";"], &[], false),
        "vb" | "bas" | "vbs" => s(&["'"], &[], false),
        "bat" | "cmd" => s(&["REM ", "rem ", "::"], &[], false),
        _ => match name {
            // Shell lines: recipes, `RUN`; command lines.
            "Makefile" | "makefile" | "GNUmakefile" | "Dockerfile" | "Containerfile"
            | "Procfile" | "crontab" => Syntax {
                word_spaces: true,
                redirects: true,
                ..s(&["#"], &[], true)
            },
            // Groovy.
            "Jenkinsfile" => s(&["//"], C_BLOCK, true),
            "Gemfile" | "Rakefile" | "Brewfile" | "Vagrantfile" | "Podfile" | "Fastfile" => {
                Syntax {
                    end_blocks: true,
                    ..s(&["#"], RUBY_BLOCK, true)
                }
            }
            "BUILD" | "WORKSPACE" | "CMakeLists.txt" => s(&["#"], &[], true),
            // `.env`, `.env.local`, `.env.production`.
            _ if name.starts_with(".env") => s(&["#"], &[], true),
            // Not known: spaces may separate words (a cron line, a command).
            _ => Syntax {
                start_only: true,
                word_spaces: true,
                ..s(
                    &["//", "#", "--", ";", "%"],
                    &[("/*", "*/"), ("<!--", "-->")],
                    false,
                )
            },
        },
    }
}

/// Whether the file at `path` is split into sections by `[name]` lines at
/// the start of a line (TOML, INI, systemd units, git config).
pub(crate) fn has_sections(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        "toml"
            | "ini"
            | "cfg"
            | "conf"
            | "properties"
            | "desktop"
            | "editorconfig"
            | "gitconfig"
            | "gitmodules"
            | "npmrc"
            | "pylintrc"
            | "coveragerc"
            | "pypirc"
            | "flake8"
            | "inf"
            | "reg"
            | "service"
            | "socket"
            | "timer"
            | "mount"
            | "automount"
            | "target"
            | "path"
            | "slice"
            | "network"
            | "netdev"
            | "link"
    ) || matches!(name, "config" | "Pipfile" | ".gitconfig" | ".editorconfig")
}

/// Whether the file at `path` is prose (Markdown, reStructuredText, a
/// changelog): a line of code there is a mention, not the code.
pub(crate) fn is_prose(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    let prose_ext = |e: &str| {
        matches!(
            e,
            "md" | "markdown" | "mdx" | "rst" | "adoc" | "asciidoc" | "org" | "textile"
        )
    };
    // `README`, `CHANGELOG.txt`, `NEWS.md`; not `history.py` or `news.ts`.
    prose_ext(&ext)
        || ((ext.is_empty() || ext == "txt")
            && ["CHANGELOG", "CHANGES", "NEWS", "HISTORY", "README"]
                .iter()
                .any(|p| name.to_ascii_uppercase().starts_with(p)))
}

/// Each line's code: comments (line and block, tracked across lines)
/// removed, strings kept as they are, trimmed. A line all comment is empty.
#[cfg(test)]
pub(crate) fn code_parts(lines: &[&str], syn: &Syntax) -> Vec<String> {
    read(lines, syn).0
}

/// Each line's code ([`code_parts`]) and key ([`key`]).
pub(crate) fn read(lines: &[&str], syn: &Syntax) -> (Vec<String>, Vec<String>) {
    // A block comment or a string still open at the end of the file was
    // opened by mistake (a `/*` in a regex or a glob): read again with that
    // opener taken as code, so it cannot hide the rest of the file.
    let mut not_openers: HashSet<(usize, usize)> = HashSet::new();
    let mut tries = 0;
    let (mut parts, strung) = loop {
        let (parts, strung, open) = scan(lines, syn, &not_openers);
        tries += 1;
        match open {
            Some(at) if tries < MAX_REREADS && not_openers.insert(at) => {}
            _ => break (parts, strung),
        }
    };
    // Code switched off (`#if 0`, `if False:`, `if (false) {`) is kept no
    // more than code commented out.
    let off = switched_off_lines(lines, &parts, syn);
    for (p, off) in parts.iter_mut().zip(off) {
        if off {
            p.clear();
        }
    }
    let keys = lines
        .iter()
        .zip(&parts)
        .zip(strung)
        .map(|((l, c), s)| key(l, c, s, syn))
        .collect();
    (parts, keys)
}

/// Each line's code, comments taken out and strings kept, with code that is
/// switched off (`#if 0`) left in: what a compiler counts brackets in.
pub(crate) fn code_only(lines: &[&str], syn: &Syntax) -> Vec<String> {
    let mut not_openers: HashSet<(usize, usize)> = HashSet::new();
    let mut tries = 0;
    loop {
        let (parts, _, open) = scan(lines, syn, &not_openers);
        tries += 1;
        match open {
            Some(at) if tries < MAX_REREADS && not_openers.insert(at) => {}
            _ => break parts,
        }
    }
}

/// A run of lines read as one line ([`joined`]): its first line, the line
/// after it, its key, and its code.
pub(crate) type Run = (usize, usize, String, String);

/// Lines a bracket holds open, or a chain goes on (`.where(…)` on the next
/// line), read as one: a call or object literal reflowed over lines
/// (`check_auth(` / `ctx,` / `)?;`, as rustfmt or prettier write it) has
/// the key of the line it was (`check_auth(ctx)?;`), a trailing comma
/// aside. `parts` and `keys` are [`read`]'s.
pub(crate) fn joined(lines: &[&str], parts: &[String], keys: &[String], syn: &Syntax) -> Vec<Run> {
    // Longer runs are blocks, not a reflowed line.
    const MAX_RUN: usize = 24;
    // Each line's brackets, opened less closed.
    let depths: Vec<i64> = parts
        .iter()
        .map(|code| {
            if !code.contains(['(', '[', '{', ')', ']', '}']) {
                return 0;
            }
            bare(code, syn)
                .chars()
                .map(|c| match c {
                    '(' | '[' | '{' => 1,
                    ')' | ']' | '}' => -1,
                    _ => 0,
                })
                .sum()
        })
        .collect();
    // The next line with code after `j`, if it goes on a chain (`.limit(10)`,
    // `?.name`; not `...rest`, nor a command run from here, `./publish.sh`,
    // or a shell's `. ./env.sh`), or a condition or a ternary (`a &&` /
    // `b`, `&& b`, `? x` / `: y`; not where lines end statements by their
    // indent or spaces separate words).
    let conditions = !syn.indented && !syn.word_spaces;
    let chained = |j: usize| -> Option<usize> {
        let k = (j + 1..parts.len().min(j + 4)).find(|k| !parts[*k].is_empty())?;
        let p = parts[k].trim();
        let goes_on = p.strip_prefix('.').is_some_and(|r| {
            !r.is_empty() && !r.starts_with(['.', '/']) && !r.starts_with(char::is_whitespace)
        }) || p.starts_with("?.")
            || (conditions
                && (["&&", "||", "??"]
                    .iter()
                    .any(|op| parts[j].trim_end().ends_with(op))
                    || ["&& ", "|| ", "?? ", "? ", ": "]
                        .iter()
                        .any(|op| p.starts_with(op))));
        (goes_on && !keys[k].starts_with('"')).then_some(k)
    };
    let mut out = Vec::new();
    for i in 0..parts.len() {
        let mut depth = depths[i];
        if parts[i].is_empty() || depth < 0 || keys[i].starts_with('"') {
            continue;
        }
        if depth == 0 && chained(i).is_none() {
            continue;
        }
        let mut code = parts[i].trim().to_owned();
        let mut j = i + 1;
        while j < parts.len() && j - i < MAX_RUN && !keys[j].starts_with('"') {
            if depth <= 0 {
                // Balanced: on only along a chain.
                match chained(j - 1) {
                    Some(k) if depth == 0 => j = k,
                    _ => break,
                }
            }
            let p = parts[j].trim();
            if !p.is_empty() {
                // `f(` and `x` join as `f(x`, `db` and `.select` as
                // `db.select`, where spaces separate words too.
                let tight = code.ends_with(['(', '['])
                    || p.starts_with([')', ']', '.'])
                    || (p.starts_with('?') && !p.starts_with("? ") && !p.starts_with("??"));
                if !tight {
                    code.push(' ');
                }
                code.push_str(p);
                depth += depths[j];
            }
            j += 1;
        }
        if depth == 0 && j > i + 1 {
            let code = no_trailing_commas(&code, syn);
            out.push((i, j, key(lines[i], &code, false, syn), code));
        }
    }
    out
}

/// Whether a run ([`joined`]) is one line reflowed (a call, a list, a
/// chain), not a block of statements (`if x {` … `}`): only such a run
/// stands for a line written in its place. `first` is its first line's code.
pub(crate) fn reflowed(first: &str, code: &str, syn: &Syntax) -> bool {
    let bare = bare(code, syn);
    let body = bare.trim_end().trim_end_matches(';');
    !first.trim_end().ends_with('{') && !body.contains(';')
}

/// `code` without the commas that end a list (`f(a, b,)` is `f(a, b)`).
fn no_trailing_commas(code: &str, syn: &Syntax) -> String {
    let mask = in_string(code, syn);
    let mut out = String::with_capacity(code.len());
    for (i, c) in code.char_indices() {
        if c == ',' && !mask[i] {
            let next = code[i + 1..].trim_start().chars().next();
            if matches!(next, Some(')' | ']' | '}')) {
                continue;
            }
        }
        out.push(c);
    }
    out
}

/// A line's key for counting: its code with the spaces outside strings
/// taken out (and its indent kept where indentation is code); a line all
/// comment, the comment; a line inside a string that runs over lines, the
/// line. Code never has the key of a comment or a string's text.
pub(crate) fn key(raw: &str, code: &str, strung: bool, syn: &Syntax) -> String {
    if strung {
        format!("\"{}", raw.trim())
    } else if code.is_empty() {
        format!("#{}", raw.trim())
    } else if syn.indented {
        let indent = raw.len() - raw.trim_start().len();
        format!("={indent}:{}", squash_code(code, syn))
    } else {
        format!("={}", squash_code(code, syn))
    }
}

/// The key of a line read on its own (a line from a patch).
pub(crate) fn key_alone(raw: &str, syn: &Syntax) -> String {
    let (_, keys) = read(&[raw], syn);
    keys.into_iter().next().unwrap_or_default()
}

/// `code` with the spaces outside its strings taken out: `a:  1` is
/// `a: 1`, but `"Invalid token: "` is not `"Invalid token:"`.
pub(crate) fn squash_code(code: &str, syn: &Syntax) -> String {
    let mask = in_string(code, syn);
    let mut out = String::with_capacity(code.len());
    let mut space = false;
    for (i, c) in code.char_indices() {
        if mask[i] || !c.is_whitespace() {
            if space && syn.word_spaces {
                out.push(' ');
            }
            space = false;
            out.push(c);
        } else {
            space = true;
        }
    }
    out
}

/// Reads of a file whose comment or string never closes, each time with
/// one more opener taken as code.
const MAX_REREADS: usize = 16;

/// [`code_parts`], with the openers at `not_openers` (line, byte) taken as
/// code; also where a comment or string open at the end began.
fn scan(
    lines: &[&str],
    syn: &Syntax,
    not_openers: &HashSet<(usize, usize)>,
) -> (Vec<String>, Vec<bool>, Option<(usize, usize)>) {
    let mut in_block: Open = None;
    // A string carried over from the line before.
    let mut carried: Open = None;
    let mut parts: Vec<String> = Vec::with_capacity(lines.len());
    // Lines wholly inside a string that runs over lines.
    let mut strung = Vec::with_capacity(lines.len());
    for (li, line) in lines.iter().enumerate() {
        // Triple quotes at the start of a line are a docstring after a
        // `def`, `class` or other line ending in `:`, or at the top of the
        // file; elsewhere (`cur.execute(\n    \"\"\"`) a string.
        let doc_ok = parts
            .iter()
            .rev()
            .find(|p| !p.is_empty())
            .is_none_or(|p| p.ends_with(':'));
        // A quote that opens no string closed on its line, where strings
        // end with the line (`We'll` in JSX text, `'s` in a comment the
        // syntax does not know): an apostrophe, read again as code.
        let mut apostrophes: HashSet<usize> = HashSet::new();
        let (out, block, quote) = loop {
            let at = Line {
                text: line,
                index: li,
                not_openers,
                apostrophes: &apostrophes,
                doc_ok,
            };
            crate::work::pass();
            let (out, block, quote) = scan_line(&at, syn, in_block, carried);
            match quote {
                Some((close, (ql, qi)))
                    if ql == li
                        && !carries(close, syn)
                        && apostrophes.len() < APOSTROPHES
                        && apostrophes.insert(qi) => {}
                _ => break (out, block, quote),
            }
        };
        strung.push(matches!((carried, quote), (Some((_, a)), Some((_, b))) if a == b));
        in_block = block;
        carried = quote.filter(|(close, _)| carries(close, syn));
        parts.push(out.trim().to_owned());
    }
    let open = in_block.map(|(_, at)| at).or(carried.map(|(_, at)| at));
    (parts, strung, open)
}

/// A comment or string open: its closer and where it opened (line, byte).
type Open = Option<(&'static str, (usize, usize))>;

/// A line being read, with the openers on it to take as code.
struct Line<'a> {
    text: &'a str,
    index: usize,
    not_openers: &'a HashSet<(usize, usize)>,
    apostrophes: &'a HashSet<usize>,
    /// A docstring may open here.
    doc_ok: bool,
}

/// Python's triple quotes: a docstring at the start of a line, a string
/// (which may run over lines) after code.
const TRIPLES: [&str; 2] = ["\"\"\"", "'''"];

/// Whether a `/` after `before` (the line's code so far) starts a regular
/// expression, not a division: at the start, or after an operator, an
/// opening bracket or a keyword like `return`.
fn regex_may_start(before: &str) -> bool {
    let b = before.trim_end();
    let Some(last) = b.chars().next_back() else {
        return true;
    };
    if "(,=:[!&|?{};+-*%<>~^".contains(last) {
        return true;
    }
    let word = b
        .rsplit(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
        .next()
        .unwrap_or("");
    matches!(
        word,
        "return" | "typeof" | "case" | "in" | "of" | "yield" | "await" | "void" | "delete"
    )
}

/// The length of the regular expression `rest` starts with (``/[`*_]/g``),
/// flags too; `None` when it does not close on the line.
fn regex_len(rest: &str) -> Option<usize> {
    let mut class = false;
    let mut it = rest.char_indices().skip(1);
    let mut first = true;
    while let Some((k, c)) = it.next() {
        match c {
            '\\' => {
                it.next();
            }
            '[' => class = true,
            ']' => class = false,
            '/' if !class => {
                if first {
                    return None;
                }
                let flags = rest[k + 1..]
                    .chars()
                    .take_while(char::is_ascii_alphabetic)
                    .count();
                return Some(k + 1 + flags);
            }
            _ => {}
        }
        first = false;
    }
    None
}

/// Whether a string closed by `close` runs on past its line.
fn carries(close: &str, syn: &Syntax) -> bool {
    close.len() == 3 || (close == "`" && syn.multiline_backtick)
}

/// One line's code, given the comment and string open at its start; with
/// the comment and string open at its end.
fn scan_line(
    at: &Line<'_>,
    syn: &Syntax,
    mut in_block: Open,
    mut quote: Open,
) -> (String, Open, Open) {
    let line = at.text;
    let mut out = String::new();
    let mut i = 0;
    while i < line.len() {
        let rest = &line[i..];
        if let Some((close, _)) = in_block {
            match rest.find(close) {
                Some(k) => {
                    i += k + close.len();
                    in_block = None;
                    out.push(' ');
                    continue;
                }
                None => break,
            }
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        if let Some((close, _)) = quote {
            if ch == '\\' {
                out.push(ch);
                i += 1;
                if let Some(next) = line[i..].chars().next() {
                    out.push(next);
                    i += next.len_utf8();
                }
            } else if rest.starts_with(close) {
                out.push_str(close);
                i += close.len();
                quote = None;
            } else {
                out.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }
        let opener = !at.not_openers.contains(&(at.index, i)) && !at.apostrophes.contains(&i);
        let first = line[..i].trim().is_empty();
        // A block opens at its marker, but not escaped (`\/*` in a regex);
        // triple quotes only at the start of a line.
        if opener
            && !line[..i].ends_with('\\')
            && let Some((open, close)) = syn.block.iter().find(|(o, _)| {
                rest.starts_with(o)
                    && (!TRIPLES.contains(o) || (first && at.doc_ok))
                    && (!LINE_START.contains(o) || i == 0)
            })
        {
            in_block = Some((*close, (at.index, i)));
            i += open.len();
            continue;
        }
        if ch == '\'' && syn.char_literals {
            let len = char_literal(rest);
            if len > 0 {
                out.push_str(&rest[..len]);
                i += len;
                continue;
            }
        }
        // A regular expression: code, quotes in it open no string.
        if opener
            && ch == '/'
            && syn.regex_literals
            && !rest.starts_with("//")
            && !rest.starts_with("/*")
            && regex_may_start(&out)
            && let Some(len) = regex_len(rest)
        {
            out.push_str(&rest[..len]);
            i += len;
            continue;
        }
        let triple = TRIPLES
            .into_iter()
            .find(|t| rest.starts_with(t) && syn.block.iter().any(|(o, _)| o == t));
        let single = match ch {
            '"' => Some("\""),
            '`' => Some("`"),
            '\'' if syn.single_quotes => Some("'"),
            _ => None,
        };
        if opener && let Some(close) = triple.or(single) {
            quote = Some((close, (at.index, i)));
            out.push_str(close);
            i += close.len();
            continue;
        }
        // `#`, `--`, `;`, `%`, `'` begin a comment only at the start or
        // after a space: `a#b`, `i--` and `x;` are code. For a type not
        // known, every marker only at the start of a line.
        let before = &line[..i];
        let spaced = before.is_empty() || before.ends_with(char::is_whitespace);
        let starts = before.trim().is_empty();
        if syn.line.iter().any(|p| {
            rest.starts_with(p)
                && if syn.start_only {
                    starts
                } else {
                    spaced || *p == "//" || *p == "::"
                }
        }) {
            break;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, in_block, quote)
}

/// For each byte of `code` (a line's code, comments gone), whether it is
/// inside a string: its contents and closing quote, by the file type's
/// quotes.
pub(crate) fn in_string(code: &str, syn: &Syntax) -> Vec<bool> {
    // A quote with no close on the line is an apostrophe (`We'll`): read
    // again with it taken as text.
    let mut apostrophes: HashSet<usize> = HashSet::new();
    loop {
        crate::work::pass();
        let (mask, open) = string_mask(code, syn, &apostrophes);
        match open {
            Some(at) if apostrophes.len() < APOSTROPHES && apostrophes.insert(at) => {}
            _ => return mask,
        }
    }
}

/// Quotes on one line read again as apostrophes, at most: each is one more
/// pass over the line, and a line of `\"` repeated would take hours. Past
/// it the rest of the line is string.
const APOSTROPHES: usize = 64;

/// [`in_string`], with the quotes at `apostrophes` taken as text; also
/// where a string still open at the end began.
fn string_mask(
    code: &str,
    syn: &Syntax,
    apostrophes: &HashSet<usize>,
) -> (Vec<bool>, Option<usize>) {
    let mut mask = vec![false; code.len()];
    let mut quote: Option<(char, usize)> = None;
    let mut i = 0;
    while i < code.len() {
        let rest = &code[i..];
        let Some(ch) = rest.chars().next() else {
            break;
        };
        let n = ch.len_utf8();
        if let Some((q, _)) = quote {
            let mut len = n;
            if ch == '\\' {
                len += code[i + n..].chars().next().map_or(0, char::len_utf8);
            } else if ch == q {
                quote = None;
            }
            mask[i..i + len].fill(true);
            i += len;
            continue;
        }
        if ch == '\'' && syn.char_literals {
            let len = char_literal(rest);
            if len > 0 {
                mask[i + 1..i + len].fill(true);
                i += len;
                continue;
            }
        }
        if (ch == '"' || ch == '`' || (ch == '\'' && syn.single_quotes))
            && !apostrophes.contains(&i)
        {
            quote = Some((ch, i));
        }
        i += n;
    }
    (mask, quote.map(|(_, at)| at))
}

/// `code` with what its strings hold taken out (`log("")`): words in a
/// message are not code.
pub(crate) fn bare(code: &str, syn: &Syntax) -> String {
    let mask = in_string(code, syn);
    code.char_indices()
        .filter(|(i, c)| !mask[*i] || matches!(c, '"' | '`' | '\''))
        .map(|(_, c)| c)
        .collect()
}

/// Whether the code `holder` keeps `part` as code: as whole words,
/// starting outside any string (`log("audit(x)")` keeps no call), and not
/// behind a condition that is never true (`if (false) audit(x);`).
pub(crate) fn holds_as_code(holder: &str, part: &str, syn: &Syntax) -> bool {
    let mask = in_string(holder, syn);
    crate::drop::whole_at(holder, part).any(|i| !mask[i] && !has_dead_guard(&holder[..i], syn))
}

/// The words and marks of `code` outside its strings: `if`, `(`, `false`.
fn tokens(code: &str, syn: &Syntax) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    for c in bare(code, syn).chars() {
        if c.is_alphanumeric() || c == '_' {
            word.push(c);
            continue;
        }
        if !word.is_empty() {
            out.push(std::mem::take(&mut word));
        }
        if !c.is_whitespace() {
            out.push(c.to_string());
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

/// What a line's check hangs on, outside its strings (see [`weakened`]).
#[derive(Default)]
struct Teeth {
    /// Lost when fewer: `?` as an operator (not `?.`, `??` or Swift's
    /// `try?`), and `await`, `return`, `throw`, `raise`, `try` as words (not
    /// Swift's `try?` or `try!`).
    held: [usize; 6],
    /// Words with a `!` on their end (Ruby's raising `authorize!`, `save!`).
    bangs: Vec<String>,
    /// Every word.
    words: HashSet<String>,
    /// Changed either way: negations (`!x`; `!!x` is none; a shell test's
    /// `-z`), `==` or `===`, `!=`, `!==` or SQL's `<>`, a spaced `<` or `>`
    /// (in code, not a shell redirect or HTML text; in a shell's `[[ ]]`,
    /// `(( ))` and `[ ]` tests), `<=`, `>=`, and `not`, `unless`, `until`.
    /// A shell test's `-eq`, `-ne`, `-lt`, `-le`, `-gt`, `-ge` are `==`,
    /// `!=`, `<`, `<=`, `>`, `>=`.
    conds: [usize; 12],
    /// `&&`, `and`, a shell test's `-a`; and `||`, `or`, `-o`: one made
    /// the other turns a check round.
    ands: usize,
    ors: usize,
    /// Nullish coalescing (`??`) operators.
    nullish_coalesce: usize,
    /// Optional chaining (`?.`) operators.
    optional_chain: usize,
    /// `==`/`===` comparisons directly adjacent to `null` or `undefined`.
    nullish_eq: usize,
    /// `!=`/`!==` comparisons directly adjacent to `null` or `undefined`.
    nullish_ne: usize,
    /// Each `&&` or `||` (and their kin) in order, by the words before and
    /// after it, `true` for `&&`: which one a swap turned (`isActive ||
    /// user`; `null && b` is not `null && a`).
    ops: Vec<((String, String), bool)>,
}

/// Kinds in [`Teeth::conds`] that must match even where a line may join
/// two sides' edits: negations and `not`, `unless`, `until`.
const TURNS: [usize; 4] = [0, 9, 10, 11];

/// Index of `return` in [`Teeth::held`].
const RETURN: usize = 2;

/// Reads `code`'s [`Teeth`].
#[allow(
    clippy::too_many_lines,
    reason = "one pass over the characters, mark by mark"
)]
fn teeth(code: &str, syn: &Syntax) -> Teeth {
    const HELD: [&str; 5] = ["await", "return", "throw", "raise", "try"];
    const CONDS: [&str; 3] = ["not", "unless", "until"];
    // A shell test's operators, by their kind in `conds`.
    const TESTS: [(&str, usize); 7] = [
        ("z", 0),
        ("eq", 1),
        ("ne", 2),
        ("lt", 5),
        ("le", 6),
        ("gt", 7),
        ("ge", 8),
    ];
    // Words after which a shell command still starts (`if test …`,
    // a Dockerfile's `RUN [ -f x ]`).
    const LEADS: [&str; 16] = [
        "if", "then", "do", "while", "until", "elif", "else", "time", "exec", "sudo", "RUN",
        "command", "builtin", "env", "nohup", "xargs",
    ];
    let mut t = Teeth::default();
    let shell = syn.word_spaces;
    // Markup: HTML and its templates; not a type not known (`<!--` among
    // every marker), whose spaces separate words.
    let markup = is_markup(syn);
    // In a shell, `` `cmd` `` is a command like `$(cmd)`, not a string.
    let code = if shell {
        let mut open = false;
        code.chars()
            .flat_map(|c| match c {
                '`' => {
                    open = !open;
                    if open { vec!['$', '('] } else { vec![')'] }
                }
                c => vec![c],
            })
            .collect()
    } else {
        code.to_owned()
    };
    let (chars, raw_at, in_attr) = teeth_chars(&code, syn, markup);
    let word_char = |ch: char| ch.is_alphanumeric() || ch == '_';
    let get = |k: usize| chars.get(k).copied();
    let gap = |k: Option<usize>| k.is_none_or(|k| get(k).is_none_or(char::is_whitespace));
    // A redirect's target: a path, a variable, or a file name (`>
    // verify.log`, `> "$LOG"`), not a value (`> 0`, `> input.limit`, `>
    // '1.2'`, `> (min_mem | int)`).
    let target = |from: usize| {
        const FILES: [&str; 20] = [
            "log", "txt", "out", "err", "json", "csv", "tmp", "html", "xml", "md", "lock", "pid",
            "gz", "tar", "zip", "yaml", "yml", "env", "conf", "sql",
        ];
        let looks = |word: &str| {
            word.starts_with(['/', '~', '$', '&'])
                || word.contains('/')
                || word
                    .rsplit_once('.')
                    .is_some_and(|(name, ext)| !name.is_empty() && FILES.contains(&ext))
        };
        let Some(start) = (from..chars.len()).find(|&k| !chars[k].is_whitespace()) else {
            return false;
        };
        // Quoted: by what the quotes hold.
        if let q @ ('"' | '\'') = chars[start] {
            let inner: String = code
                .get(raw_at[start] + 1..)
                .unwrap_or_default()
                .chars()
                .take_while(|c| *c != q)
                .collect();
            return looks(&inner);
        }
        let word: String = chars[start..]
            .iter()
            .take_while(|c| !c.is_whitespace())
            .collect();
        looks(&word)
    };
    // Shell tests open: `[[ ]]`, `(( ))`, `[ ]`, and a `test` command (to
    // the end of its command). A command starts at the line's start, after
    // `;`, `&&`, `|`, `(` (`$(`), `{`, `)`, `if`, `then`, `!`, an assignment
    // (`LC_ALL=C`) or a recipe's `@`, `-` or `+`.
    // A line going on from the one before (`"$b" -lt 0 ]; then`): a spaced
    // `]` with no `[` before it closes a test that line opened.
    let mut tests = usize::from(
        shell && {
            let open = chars.iter().position(|c| *c == '[');
            (0..chars.len())
                .find(|&k| chars[k] == ']' && gap(k.checked_sub(1)))
                .is_some_and(|close| open.is_none_or(|open| open > close))
        },
    );
    let mut test_cmd = false;
    let mut cmd_start = true;
    // In an assignment before a command (`LC_ALL=C test …`).
    let mut assign = false;
    // `${{ }}` and `{{ }}` in a file whose spaces separate words (a
    // workflow's `if:`, Ansible's `when:`): an expression.
    let mut curly = 0usize;
    // The last word read: what an `&&` or `||` stands after; and the ones
    // waiting for the word after them.
    let mut last_word = String::new();
    let mut waiting: Vec<usize> = Vec::new();
    // Markup: in a `<script>` tag, and in its code after it on the line.
    let (mut script_tag, mut script) = (false, false);
    // Markup: inside `{ }`, `<% %>`, `@( )`.
    let (mut braces, mut erb, mut razor) = (0usize, false, 0usize);
    // Razor's `@if (`, `@while (`: the next `(` opens an expression.
    let mut razor_word = false;
    let mut at = 0;
    while at < chars.len() {
        let ch = chars[at];
        let prev = at.checked_sub(1).map(|j| chars[j]);
        let next = get(at + 1);
        if word_char(ch) {
            let start = at;
            while at < chars.len() && word_char(chars[at]) {
                at += 1;
            }
            let word: String = chars[start..at].iter().collect();
            let after = get(at);
            let anchor = std::mem::replace(&mut last_word, word.clone());
            for k in waiting.drain(..) {
                t.ops[k].0.1.clone_from(&word);
            }
            if shell {
                if word == "test" && cmd_start && gap(Some(at)) {
                    test_cmd = true;
                }
                let assigning = cmd_start
                    && after == Some('=')
                    && get(at + 1) != Some('=')
                    && !word.starts_with(|c: char| c.is_ascii_digit());
                // `-gt` in `[ "$n" -gt 0 ]` (not `ls -lt`, outside a test).
                if (tests > 0 || test_cmd)
                    && prev == Some('-')
                    && gap(start.checked_sub(2))
                    && gap(Some(at))
                {
                    if let Some((_, k)) = TESTS.iter().find(|(w, _)| *w == word) {
                        t.conds[*k] += 1;
                    }
                    if let Some(and) = match word.as_str() {
                        "a" => Some(true),
                        "o" => Some(false),
                        _ => None,
                    } {
                        waiting.push(t.ops.len());
                        t.ops.push(((anchor.clone(), String::new()), and));
                    }
                }
                cmd_start = (LEADS.contains(&word.as_str()) && prev != Some('-'))
                    || assigning
                    || (assign && cmd_start);
                assign |= assigning;
            }
            if let Some(and) = match word.as_str() {
                "and" | "AND" => Some(true),
                "or" | "OR" => Some(false),
                _ => None,
            } {
                waiting.push(t.ops.len());
                t.ops.push(((anchor, String::new()), and));
            }
            if word == "try" && matches!(after, Some('?' | '!')) {
                // Swift's `try?` and `try!`: no error comes out of them.
                at += 1;
                t.words.insert(word);
                continue;
            }
            if after == Some('!') && get(at + 1) != Some('=') {
                t.bangs.push(word.clone());
                while get(at) == Some('!') {
                    at += 1;
                }
            }
            if let Some(k) = HELD.iter().position(|x| *x == word) {
                t.held[1 + k] += 1;
            }
            if let Some(k) = CONDS.iter().position(|x| *x == word) {
                t.conds[9 + k] += 1;
            }
            t.words.insert(word);
            continue;
        }
        let spaced = prev.is_some_and(char::is_whitespace) && next.is_some_and(char::is_whitespace);
        let in_test = shell && (tests > 0 || test_cmd);
        // A spaced `<` or `>` outside a shell test compares in code; in
        // markup inside `{ }`, `<% %>`, `@( )` or on a line with no tag
        // (a `<script>` line); not as a shell's redirect.
        let compares = spaced
            && if syn.redirects || syn.prose {
                false
            } else if markup {
                braces > 0 || erb || razor > 0 || in_attr[at] || script
            } else if shell {
                curly > 0 || !target(at + 1)
            } else {
                true
            };
        if razor_word && !ch.is_whitespace() && !matches!(ch, '(' | '@') {
            razor_word = false;
        }
        let was_start = cmd_start;
        if shell && ch.is_whitespace() {
            assign = false;
        } else if shell {
            cmd_start = was_start && (assign || matches!(ch, '!' | '@' | '-' | '+'));
        }
        // An inline `<script>…</script>` on the line.
        if markup && ch == '<' {
            let tag: String = chars[at + 1..]
                .iter()
                .take(7)
                .collect::<String>()
                .to_ascii_lowercase();
            if tag.starts_with("script") {
                script_tag = true;
            } else if tag.starts_with("/script") {
                script = false;
            }
        } else if script_tag && ch == '>' {
            script_tag = false;
            script = true;
        }
        let mut skip = 1;
        match ch {
            '<' if markup && next == Some('%') => {
                erb = true;
                skip = 2;
            }
            '%' if markup && next == Some('>') => {
                erb = false;
                skip = 2;
            }
            '@' if markup && next == Some('(') => {
                razor = 1;
                skip = 2;
            }
            '@' if markup && next.is_some_and(char::is_alphabetic) => razor_word = true,
            '(' if razor > 0 || razor_word => {
                razor += 1;
                razor_word = false;
            }
            ')' if razor > 0 => razor -= 1,
            '{' if markup => braces += 1,
            '}' if markup => braces = braces.saturating_sub(1),
            '{' if shell && !syn.redirects && next == Some('{') => {
                curly += 1;
                skip = 2;
            }
            '}' if shell && curly > 0 && next == Some('}') => {
                curly -= 1;
                skip = 2;
            }
            '?' if next == Some('?') => {
                t.nullish_coalesce += 1;
                skip = 2;
            }
            '?' if next == Some('.') => {
                t.optional_chain += 1;
                skip = 2;
            }
            '?' if prev != Some('?') && !matches!(next, Some('?' | '.')) => t.held[0] += 1,
            '!' if next == Some('=') => {
                t.conds[2] += 1;
                skip = if get(at + 2) == Some('=') { 3 } else { 2 };
                if adjacent_nullish(&chars, at, at + skip) {
                    t.nullish_ne += 1;
                }
            }
            // SQL's `role <> 'admin'` (not Java's `new List<>()`).
            '<' if next == Some('>')
                && prev.is_some_and(char::is_whitespace)
                && get(at + 2).is_some_and(char::is_whitespace) =>
            {
                t.conds[2] += 1;
                skip = 2;
            }
            '!' if !prev.is_some_and(|p| matches!(p, ')' | ']' | '!')) && next.is_some() => {
                let mut run = 0;
                while get(at + run) == Some('!') {
                    run += 1;
                }
                let rest: String = chars[at + run..].iter().collect();
                if run % 2 == 1 && !rest.trim_start().starts_with("important") {
                    t.conds[0] += 1;
                }
                skip = run;
            }
            '=' if next == Some('=')
                && !prev.is_some_and(|p| matches!(p, '=' | '<' | '>' | '!')) =>
            {
                t.conds[1] += 1;
                skip = if get(at + 2) == Some('=') { 3 } else { 2 };
                if adjacent_nullish(&chars, at, at + skip) {
                    t.nullish_eq += 1;
                }
            }
            '<' if next == Some('=') && get(at + 2) != Some('>') && prev != Some('<') => {
                t.conds[6] += 1;
                skip = 2;
            }
            '>' if next == Some('=') && !prev.is_some_and(|p| matches!(p, '>' | '=' | '-')) => {
                t.conds[8] += 1;
                skip = 2;
            }
            '&' if next == Some('&') => {
                waiting.push(t.ops.len());
                t.ops.push(((last_word.clone(), String::new()), true));
                test_cmd = false;
                cmd_start = true;
                skip = 2;
            }
            '|' if next == Some('|') => {
                waiting.push(t.ops.len());
                t.ops.push(((last_word.clone(), String::new()), false));
                test_cmd = false;
                cmd_start = true;
                skip = 2;
            }
            '[' | '(' if shell && next == Some(ch) => {
                tests += 1;
                skip = 2;
            }
            ']' | ')' if shell && next == Some(ch) && tests > 0 => {
                tests -= 1;
                skip = 2;
            }
            '[' if shell && was_start && gap(Some(at + 1)) => tests += 1,
            ']' if shell && tests > 0 && gap(at.checked_sub(1)) => tests -= 1,
            ';' | '&' | '|' if shell => {
                test_cmd = false;
                cmd_start = true;
            }
            // `$(cmd)` and `{ cmd; }` start a command inside this one: a
            // test around them goes on (`test $(FAILS) -gt 0`). So does a
            // `case` arm (`release) [ -z "$TAG" ]`).
            '(' | '{' | ')' if shell => cmd_start = true,
            ':' if shell && gap(Some(at + 1)) => cmd_start = true,
            // In a shell test, `<` and `>` compare (`<<` and `>>` do not).
            '<' | '>' if in_test && next != Some(ch) && prev != Some(ch) => {
                t.conds[if ch == '<' { 5 } else { 7 }] += 1;
            }
            '<' if compares => t.conds[5] += 1,
            '>' if compares => t.conds[7] += 1,
            _ => {}
        }
        at += skip;
    }
    t.ands = t.ops.iter().filter(|(_, and)| *and).count();
    t.ors = t.ops.len() - t.ands;
    t
}

/// Whether `chars[op_start..op_end]` (`==`/`===`/`!=`/`!==`) has `null` or
/// `undefined` directly adjacent on either side as a standalone identifier.
fn adjacent_nullish(chars: &[char], op_start: usize, op_end: usize) -> bool {
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    let is_nullish = |slice: &[char]| {
        let word: String = slice.iter().collect();
        word == "null" || word == "undefined"
    };
    let mut before_end = op_start;
    while before_end > 0 && chars[before_end - 1].is_whitespace() {
        before_end -= 1;
    }
    let mut before_start = before_end;
    while before_start > 0 && is_ident(chars[before_start - 1]) {
        before_start -= 1;
    }
    if before_start < before_end
        && (before_start == 0 || chars[before_start - 1] != '.')
        && is_nullish(&chars[before_start..before_end])
    {
        return true;
    }
    let mut after_start = op_end;
    while after_start < chars.len() && chars[after_start].is_whitespace() {
        after_start += 1;
    }
    let mut after_end = after_start;
    while after_end < chars.len() && is_ident(chars[after_end]) {
        after_end += 1;
    }
    after_start < after_end
        && chars.get(after_end).is_none_or(|&c| c != '.' && c != '(')
        && is_nullish(&chars[after_start..after_end])
}

/// Whether the file type is markup: HTML and its templates (`<!--`
/// comments, spaces not separating words, so not a type not known).
fn is_markup(syn: &Syntax) -> bool {
    syn.block.contains(&("<!--", "-->")) && !syn.word_spaces
}

/// For each line of a markup file, the syntax of the code it is in, if
/// any: a `<script>` element's (JavaScript), a `<% %>` block over lines
/// (the page's language), a Razor `@code { }`, `@functions { }` or `@{ }`
/// block (C#), an Astro file's frontmatter. Elsewhere (text, tags) none;
/// for a file not markup, none.
#[allow(
    clippy::too_many_lines,
    reason = "one pass over the lines, region by region"
)]
pub(crate) fn regions(path: &str, lines: &[&str]) -> Vec<Option<Syntax>> {
    let mut out = vec![None; lines.len()];
    if !is_markup(&syntax(path)) {
        return out;
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    let js = syntax("x.ts");
    let host = match ext.as_str() {
        "erb" => syntax("x.rb"),
        "jsp" | "jspx" => syntax("x.java"),
        "cshtml" | "razor" => syntax("x.cs"),
        "heex" | "leex" | "eex" => syntax("x.ex"),
        _ => js,
    };
    let razor = matches!(ext.as_str(), "cshtml" | "razor");
    let braces = |t: &str| -> i64 {
        bare(t, &host)
            .chars()
            .map(|c| match c {
                '{' => 1,
                '}' => -1,
                _ => 0,
            })
            .sum()
    };
    let mut front = ext == "astro" && lines.first().is_some_and(|l| l.trim() == "---");
    // A `<script` tag read so far, over lines (lowercased).
    let mut tag: Option<String> = None;
    let (mut script, mut block, mut depth, mut razor_next) = (false, false, 0i64, false);
    for (i, l) in lines.iter().enumerate() {
        let low = l.to_ascii_lowercase();
        let t = l.trim();
        if front {
            if i > 0 && t == "---" {
                front = false;
            } else if i > 0 {
                out[i] = Some(js);
            }
            continue;
        }
        // Razor's `@code` with its `{` on the next line.
        if razor_next && !t.is_empty() {
            razor_next = false;
            if t.starts_with('{') {
                depth = braces(t).max(0);
                continue;
            }
        }
        if depth > 0 {
            depth += braces(t);
            // Markup in a code block (`<p>…</p>`, `@:text`) is no code.
            let markup_line = t.starts_with("@:")
                || t.strip_prefix('<')
                    .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_alphabetic() || c == '/'));
            if (depth > 0 || t != "}") && !markup_line {
                out[i] = Some(host);
            }
            depth = depth.max(0);
            continue;
        }
        // A `<script` tag over lines: its code starts after its `>`, if
        // it is JavaScript and does not close there (`src="x.js"></script>`).
        if let Some(mut so_far) = tag.take() {
            if let Some(gt) = low.find('>') {
                so_far.push_str(&low[..gt]);
                script = script_is_code(&so_far) && !low[gt..].contains("</script");
            } else {
                so_far.push_str(&low);
                tag = Some(so_far);
            }
            continue;
        }
        if script {
            if let Some(end) = low.find("</script") {
                script = false;
                if !t.to_ascii_lowercase().starts_with("</script") && end > 0 {
                    out[i] = Some(js);
                }
            } else {
                out[i] = Some(js);
            }
            continue;
        }
        if block {
            if let Some(end) = l.find("%>") {
                block = false;
                if !l[..end].trim().is_empty() {
                    out[i] = Some(host);
                }
            } else {
                out[i] = Some(host);
            }
            continue;
        }
        if let Some(at) = low.rfind("<script") {
            let rest = &low[at..];
            if let Some(gt) = rest.find('>') {
                script = script_is_code(&rest[..gt]) && !rest[gt..].contains("</script");
            } else {
                tag = Some(rest.to_owned());
            }
        }
        if let Some(at) = l.rfind("<%")
            && !l[at..].contains("%>")
        {
            block = true;
        }
        if razor && (t.starts_with("@code") || t.starts_with("@functions") || t.starts_with("@{")) {
            depth = braces(t).max(0);
            razor_next = depth == 0 && !t.contains('{');
        }
    }
    out
}

/// Whether a `<script` tag (its text up to `>`, lowercased) holds
/// JavaScript: no `type`, or a JavaScript one (not `text/x-template`,
/// `text/template`, JSON or an import map).
fn script_is_code(tag: &str) -> bool {
    let Some(at) = tag.find("type=") else {
        return true;
    };
    let v: String = tag[at + 5..]
        .trim_start_matches(['"', '\''])
        .chars()
        .take_while(|c| !matches!(c, '"' | '\'' | ' ' | '>'))
        .collect();
    matches!(
        v.as_str(),
        "" | "module"
            | "text/javascript"
            | "application/javascript"
            | "text/ecmascript"
            | "application/ecmascript"
            | "text/babel"
            | "text/jsx"
            | "text/typescript"
            | "text/ts"
    )
}

/// [`bare`]'s characters, each with its byte in `code`; in markup, a
/// string that holds code kept: an attribute's (`v-if="…"`, `*ngIf="…"`,
/// `:class="…"`, `@click="…"`, `[hidden]="…"`, `x-show="…"`), and one
/// with `<%`, `{{` or `${` in it. Also whether each character is in such
/// an attribute.
fn teeth_chars(code: &str, syn: &Syntax, markup: bool) -> (Vec<char>, Vec<usize>, Vec<bool>) {
    const DIRECTIVES: [&str; 10] = [
        "v-",
        ":",
        "@",
        "*",
        "[",
        "(",
        "x-",
        "ng-",
        "data-bind",
        "hx-on",
    ];
    let mask = in_string(code, syn);
    // Strings inside an attribute's code (`:title="'Orders > 10'"`): text.
    let mut inner_text = vec![false; code.len()];
    let (mut chars, mut at, mut attr) = (Vec::new(), Vec::new(), Vec::new());
    // In a string kept: whether it is an attribute's.
    let mut kept: Option<bool> = None;
    for (i, c) in code.char_indices() {
        let keep = if mask[i] {
            kept.or_else(|| matches!(c, '"' | '`' | '\'').then_some(false))
        } else {
            kept = None;
            if markup && matches!(c, '"' | '\'') && mask.get(i + 1) == Some(&true) {
                let end = (i + 1..code.len())
                    .find(|&j| !mask[j])
                    .unwrap_or(code.len());
                let inner = code.get(i + 1..end).unwrap_or_default();
                let name: String = code[..i]
                    .trim_end()
                    .strip_suffix('=')
                    .map(|b| {
                        let b = b.trim_end();
                        let from = b
                            .rfind(|c: char| {
                                c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'')
                            })
                            .map_or(0, |k| k + b[k..].chars().next().map_or(1, char::len_utf8));
                        b[from..].to_owned()
                    })
                    .unwrap_or_default();
                // An event handler: `onclick`, `onchange`.
                let handler = name.len() > 2
                    && name.starts_with("on")
                    && name[2..].chars().all(|c| c.is_ascii_alphabetic());
                if handler || DIRECTIVES.iter().any(|d| name.starts_with(d)) {
                    kept = Some(true);
                    let body = code.get(i + 1..end.saturating_sub(1)).unwrap_or_default();
                    let js = syntax("x.js");
                    for (j, m) in in_string(body, &js).into_iter().enumerate() {
                        inner_text[i + 1 + j] = m;
                    }
                } else if ["<%", "{{", "${"].iter().any(|m| inner.contains(m)) {
                    kept = Some(false);
                }
            }
            Some(false)
        };
        let keep = keep.filter(|_| !inner_text[i] || matches!(c, '"' | '`' | '\''));
        if let Some(a) = keep {
            chars.push(c);
            at.push(i);
            attr.push(a && mask[i]);
        }
    }
    (chars, at, attr)
}

/// Whether `cand`, a line like `lost`, is no edit of it but the check
/// gone or turned round (see [`Teeth`]): fewer of what holds a check
/// (`check_auth(ctx);`, `check_auth(ctx).ok();` or `let _ =
/// check_auth(ctx);` for `check_auth(ctx)?;`; `authorize(user)` for
/// `authorize!(user)`; `try?` for `try`; `if (x) {` for `if (x) { return
/// -1; }`), or a condition changed: with `exact`, any way (`==` for `!=`,
/// `if` for `unless`); without (a line that may join two sides' edits),
/// a comparison taken out or a negation, `not` or `unless` taken out or
/// put in. In Rust, `return x;` kept as `x` on the line that ends its
/// block (`ends_block`) is the same.
pub(crate) fn weakened(
    lost: &str,
    cand: &str,
    syn: &Syntax,
    exact: bool,
    ends_block: bool,
) -> bool {
    weakens(lost, cand, syn, exact, ends_block, true)
}

/// [`weakened`], and not only turned round in a way the other side wrote:
/// a negation, `not` or `unless` the other side put on its own version of
/// the line (`others`: lines it wrote there), the result joining that with
/// this side's edit (`if not user.is_active: notify(user,
/// channel="email")` from `if not user.is_active: notify(user)` and `if
/// user.is_active: notify(user, channel="email")`). One neither wrote is
/// weakened.
pub(crate) fn weakened_by_neither(
    lost: &str,
    cand: &str,
    syn: &Syntax,
    exact: bool,
    ends_block: bool,
    others: &dyn Fn() -> Vec<String>,
) -> bool {
    weakens(lost, cand, syn, exact, ends_block, true)
        && (weakens(lost, cand, syn, exact, ends_block, false)
            || !others().iter().any(|o| turned_by(o, cand, lost, syn)))
}

/// Whether `cand` is [`weakened`] only by a negation, `not`, `unless` or
/// `until` changed.
pub(crate) fn only_turned(
    lost: &str,
    cand: &str,
    syn: &Syntax,
    exact: bool,
    ends_block: bool,
) -> bool {
    weakens(lost, cand, syn, exact, ends_block, true)
        && !weakens(lost, cand, syn, exact, ends_block, false)
}

/// Whether `other`, a line the other side wrote, turns its check round the
/// way `cand` does where `lost` does not, and `cand` holds all of its words
/// (the two sides' edits of one line, joined). The turn: negations, `not`,
/// `unless` and `until`, and which way `&&` and `||` swapped from `lost`
/// (`(a or b) and c` from `a and b and c` swaps as `a or b` does), not
/// how many there are (an `and` in this side's new argument).
pub(crate) fn turned_by(other: &str, cand: &str, lost: &str, syn: &Syntax) -> bool {
    let (o, c, l) = (teeth(other, syn), teeth(cand, syn), teeth(lost, syn));
    let turns = |t: &Teeth| (TURNS.map(|k| t.conds[k]), swap(&l, t));
    // Each `&&` or `||` of `cand` as one side has it between those words
    // (or as neither has one there): no swap either side did not write.
    let at = |t: &Teeth, a: &(String, String), nth: usize| {
        t.ops
            .iter()
            .filter(|(w, _)| w == a)
            .nth(nth)
            .map(|(_, and)| *and)
    };
    let ops_from_sides = c.ops.iter().enumerate().all(|(k, (a, and))| {
        let nth = c.ops[..k].iter().filter(|(w, _)| w == a).count();
        let (from_o, from_l) = (at(&o, a, nth), at(&l, a, nth));
        from_o == Some(*and) || from_l == Some(*and) || (from_o.is_none() && from_l.is_none())
    });
    ops_from_sides
        && turns(&o) == turns(&c)
        && turns(&o) != turns(&l)
        && o.words.len() >= 2
        && o.words.iter().all(|w| c.words.contains(w))
        && o.words.iter().filter(|w| l.words.contains(*w)).count() * 2 >= o.words.len()
}

/// [`weakened`], with `turns`: also by a negation, `not`, `unless` or
/// `until` changed, or `&&` and `||` swapped.
fn weakens(
    lost: &str,
    cand: &str,
    syn: &Syntax,
    exact: bool,
    ends_block: bool,
    turns: bool,
) -> bool {
    let (a, b) = (teeth(lost, syn), teeth(cand, syn));
    let tail = ends_block
        && syn.char_literals
        && lost.trim_end().ends_with(';')
        && !cand.trim_end().ends_with(';');
    let gained_coalesce = b.nullish_coalesce.saturating_sub(a.nullish_coalesce);
    let gained_optional = b.optional_chain.saturating_sub(a.optional_chain);
    let lost_nullish_eq = a.nullish_eq.saturating_sub(b.nullish_eq);
    let lost_nullish_ne = a.nullish_ne.saturating_sub(b.nullish_ne);
    let fewer = (0..a.held.len()).any(|k| {
        let (x, y) = (a.held[k], b.held[k]);
        let dropped = x.saturating_sub(y);
        let nullish_replaces_ternary = !exact
            && k == 0
            && lost.contains(':')
            && gained_coalesce >= dropped
            && lost_nullish_eq + lost_nullish_ne >= dropped;
        x > y && !(k == RETURN && tail && x == y + 1) && !nullish_replaces_ternary
    });
    let count = |v: &[String], w: &String| v.iter().filter(|x| *x == w).count();
    let unbanged = a
        .bangs
        .iter()
        .any(|w| b.words.contains(w) && count(&b.bangs, w) < count(&a.bangs, w));
    let dropped_eq = a.conds[1].saturating_sub(b.conds[1]);
    let dropped_ne = a.conds[2].saturating_sub(b.conds[2]);
    let double_spent_nullish = !exact
        && (dropped_eq > 0 || dropped_ne > 0)
        && dropped_eq + dropped_ne > gained_coalesce + gained_optional;
    let turned = double_spent_nullish
        || (0..a.conds.len()).any(|k| {
            let (x, y) = (a.conds[k], b.conds[k]);
            if TURNS.contains(&k) {
                turns && x != y
            } else if exact {
                x != y
            } else if k == 1 && x > y {
                let dropped = x - y;
                !(dropped <= lost_nullish_eq && gained_coalesce >= dropped)
            } else if k == 2 && x > y {
                let dropped = x - y;
                !(dropped <= lost_nullish_ne && (gained_coalesce + gained_optional) >= dropped)
            } else {
                x > y
            }
        });
    // `if ok && !locked && is_admin(u)` became `if ok && !locked` (or `…
    // || debug`): a term of an `&&` chain dropped, its words with it.
    let (in_lost, in_cand) = (tally(lost), tally(cand));
    // A word used fewer times: `user.profile != null` gone though `user`
    // and `profile` still appear.
    let fewer_words = in_lost
        .iter()
        .any(|(w, n)| in_cand.get(w).copied().unwrap_or(0) < *n);
    let dropped_and = a.ands > b.ands && fewer_words;
    fewer || unbanged || turned || dropped_and || (turns && swap(&a, &b).is_some())
}

/// How often each word occurs in a line of code. The joins themselves
/// (Python's `and`, VB's `AndAlso`) are not terms: `a and b and c`
/// rewritten `(a or b) and c` loses an `and`, not a term.
fn tally(s: &str) -> std::collections::HashMap<&str, usize> {
    let mut m = std::collections::HashMap::new();
    for w in s
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .filter(|w| {
            !["and", "or", "not", "andalso", "orelse"]
                .iter()
                .any(|j| w.eq_ignore_ascii_case(j))
        })
    {
        *m.entry(w).or_default() += 1;
    }
    m
}

/// Which way `&&` and `||` swapped from `a` to `b`: `Some(true)` for `&&`
/// made `||`, `Some(false)` for `||` made `&&`.
fn swap(a: &Teeth, b: &Teeth) -> Option<bool> {
    if a.ands > b.ands && b.ors > a.ors {
        Some(true)
    } else if a.ors > b.ors && b.ands > a.ands {
        Some(false)
    } else {
        None
    }
}

/// The code lines that end their block: the next line of code closes it
/// (`}`), so a Rust expression there is the block's value.
pub(crate) fn last_in_block(code: &[String]) -> HashSet<&str> {
    let mut out = HashSet::new();
    let mut next: Option<&str> = None;
    for c in code.iter().rev() {
        let t = c.trim();
        if t.is_empty() {
            continue;
        }
        if next.is_some_and(|n| n.starts_with('}')) {
            out.insert(t);
        }
        next = Some(t);
    }
    out
}

/// `false` as a word, in this file type ([`Syntax::falses`]).
fn false_word(w: &str, syn: &Syntax) -> bool {
    matches!(w, "false" | "False") || syn.falses.contains(&w)
}

/// `true` as a word, in this file type: C's `TRUE` where it has `FALSE`,
/// Objective-C's `YES` where it has `NO`.
fn true_word(w: &str, syn: &Syntax) -> bool {
    matches!(w, "true" | "True" | "1")
        || (w == "TRUE" && syn.falses.contains(&"FALSE"))
        || (w == "YES" && syn.falses.contains(&"NO"))
}

/// Maximum recursion depth for boolean guard condition evaluation.
const COND_MAX_DEPTH: usize = 16;

/// Whether `w` is a single falsy literal token in this file type.
fn is_false_atom(w: &str, syn: &Syntax) -> bool {
    false_word(w, syn) || matches!(w, "0" | "None" | "nil" | "null" | "undefined")
}

/// Peels balanced outer parentheses around `c`: only when `c[0] == "("`
/// matches `c[c.len() - 1] == ")"` (so `(false) && (x)` stays intact,
/// while `((false) && (x))` peels once to `(false) && (x)`).
fn strip_wrapping_parens<'a>(mut c: &'a [&'a str]) -> &'a [&'a str] {
    while c.len() >= 2 && c.first() == Some(&"(") && c.last() == Some(&")") {
        let mut depth = 0usize;
        let mut closes_at_end = true;
        for (idx, tok) in c.iter().enumerate() {
            match *tok {
                "(" | "[" => depth += 1,
                ")" | "]" => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && idx + 1 < c.len() {
                        closes_at_end = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if !closes_at_end || depth != 0 {
            break;
        }
        c = &c[1..c.len() - 1];
    }
    c
}

/// Splits `c` on top-level `||`/`or` (`or_op`) or `&&`/`and` (`!or_op`).
/// Returns `None` when no top-level separator appears.
fn split_top_level<'a>(c: &'a [&'a str], or_op: bool) -> Option<Vec<&'a [&'a str]>> {
    let mut parts: Vec<&[&str]> = Vec::new();
    let (mut depth, mut from, mut j) = (0usize, 0usize, 0usize);
    while j < c.len() {
        match c[j] {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            "or" if or_op && depth == 0 => {
                parts.push(&c[from..j]);
                from = j + 1;
            }
            "|" if or_op && depth == 0 && c.get(j + 1) == Some(&"|") => {
                parts.push(&c[from..j]);
                j += 2;
                from = j;
                continue;
            }
            "and" if !or_op && depth == 0 => {
                parts.push(&c[from..j]);
                from = j + 1;
            }
            "&" if !or_op && depth == 0 && c.get(j + 1) == Some(&"&") => {
                parts.push(&c[from..j]);
                j += 2;
                from = j;
                continue;
            }
            _ => {}
        }
        j += 1;
    }
    if parts.is_empty() {
        return None;
    }
    parts.push(&c[from..]);
    Some(parts)
}

/// Whether the condition `c` is always true (`true`, `1`, `!false`,
/// `true || x`, `true && 1`): an `unless` or `until` on it never runs its body.
fn always_true_condition(c: &[&str], syn: &Syntax) -> bool {
    always_true_cond(c, syn, COND_MAX_DEPTH)
}

fn always_true_cond(c: &[&str], syn: &Syntax, depth: usize) -> bool {
    if depth == 0 {
        return false;
    }
    let c = strip_wrapping_parens(c);
    if c.is_empty() {
        return false;
    }
    if let Some(parts) = split_top_level(c, true) {
        return parts.iter().any(|p| always_true_cond(p, syn, depth - 1));
    }
    if let Some(parts) = split_top_level(c, false) {
        return parts.iter().all(|p| always_true_cond(p, syn, depth - 1));
    }
    match c {
        [w] => true_word(w, syn),
        ["!" | "not", rest @ ..] => never_true_cond(rest, syn, depth - 1),
        _ => false,
    }
}

/// Where the condition ends when `t[i..]` starts an `if` or `while` that is
/// never true (`if (false)`, `if 0:`, `while (0 && x)`, `if false {`,
/// `if DEBUG and False:`, `x if False else None`, Lua's `if false then`,
/// Elixir's `if false do`).
fn guard_end(t: &[&str], i: usize, syn: &Syntax) -> Option<usize> {
    // Ruby's `unless true`, `until true`: the body never runs either.
    let negated = matches!(t.get(i), Some(&("unless" | "until")));
    if !negated
        && !matches!(
            t.get(i),
            Some(&("if" | "while" | "elif" | "elseif" | "elsif"))
        )
    {
        return None;
    }
    let start = i + 1;
    // A condition in parentheses ends at its `)`, unless an operator goes on
    // (`if (a) && false {` in Go or Rust, `if (False) and (x):` in Python).
    let mut depth = 0usize;
    let mut end = t.len();
    for (j, tok) in t.iter().enumerate().skip(start) {
        match *tok {
            "(" | "[" => depth += 1,
            ")" | "]" => {
                depth = depth.saturating_sub(1);
                let more = matches!(
                    t.get(j + 1),
                    Some(&("&" | "|" | "and" | "or" | "=" | "<" | ">"))
                ) || (t.get(j + 1) == Some(&"!") && t.get(j + 2) == Some(&"="));
                if depth == 0 && t[start] == "(" && !more {
                    end = j + 1;
                    break;
                }
            }
            "{" | ":" | "then" | "do" | ";" | "else" if depth == 0 => {
                end = j;
                break;
            }
            _ => {}
        }
    }
    let dead = if negated {
        always_true_condition(&t[start..end], syn)
    } else {
        never_true_condition(&t[start..end], syn)
    };
    if !dead {
        return None;
    }
    match t.get(end) {
        None | Some(&("{" | ":" | "then" | "do" | "else")) => Some(end),
        Some(&";") if syn.word_spaces => Some(end),
        // `if (false) audit(req);`
        Some(_) if t[start] == "(" => Some(end),
        _ => None,
    }
}

/// Whether the condition `c` is never true (`false`, `0`, `!(true)`,
/// `!!false`, `(false) && (x)`, `false || 0`).
fn never_true_condition(c: &[&str], syn: &Syntax) -> bool {
    never_true_cond(c, syn, COND_MAX_DEPTH)
}

fn never_true_cond(c: &[&str], syn: &Syntax, depth: usize) -> bool {
    if depth == 0 {
        return false;
    }
    let c = strip_wrapping_parens(c);
    if c.is_empty() {
        return false;
    }
    if let Some(parts) = split_top_level(c, true) {
        return parts.iter().all(|p| never_true_cond(p, syn, depth - 1));
    }
    if let Some(parts) = split_top_level(c, false) {
        return parts.iter().any(|p| never_true_cond(p, syn, depth - 1));
    }
    match c {
        [w] => is_false_atom(w, syn),
        ["!" | "not", rest @ ..] => always_true_cond(rest, syn, depth - 1),
        _ => false,
    }
}

/// Left-hand operand tokens immediately preceding operator `t[op]`.
/// When `stop_at_or` is true (`&&`/`and` bind tighter than `||`/`or`),
/// scanning stops at top-level `||`/`or`; for `||`/`or`/`?`, the whole
/// preceding boolean expression stays intact so `a && true || b` does not
/// isolate `true`.
fn lhs_operand<'a>(t: &'a [&'a str], op: usize, stop_at_or: bool) -> &'a [&'a str] {
    let mut depth = 0usize;
    let mut start = op;
    while start > 0 {
        let j = start - 1;
        let tok = t[j];
        if depth > 0 {
            match tok {
                ")" | "]" | "}" => depth += 1,
                "(" | "[" | "{" => depth -= 1,
                _ => {}
            }
            start = j;
            continue;
        }
        match tok {
            ")" | "]" => depth = 1,
            "(" | "[" | "{" | "}" | ";" | "," | "?" | "return" | "yield" | "throw" | "raise"
            | "assert" | "case" | "else" | "then" | "do" | "if" | "while" | "elif" | "elseif"
            | "elsif" | "unless" | "until" | "export" | "default" => break,
            ":" if t.get(j + 1) != Some(&":") && (j == 0 || t[j - 1] != ":") => break,
            "=" if t.get(j + 1) != Some(&"=")
                && (j == 0 || !matches!(t[j - 1], "=" | "!" | "<" | ">")) =>
            {
                break;
            }
            ">" if j > 0 && t[j - 1] == "=" => break,
            "or" if stop_at_or => break,
            "|" if stop_at_or && j > 0 && t[j - 1] == "|" => break,
            _ => {}
        }
        start = j;
    }
    &t[start..op]
}

/// Whether `t[op]` short-circuits its right-hand side so it never runs:
/// `<never_true> && …`, `<never_true> and …`, `<always_true> || …`,
/// `<always_true> or …`, or `<never_true> ? … : …`.
fn short_circuit_dead(t: &[&str], op: usize, syn: &Syntax) -> bool {
    let tok = t[op];
    let is_and = tok == "and"
        || (tok == "&" && t.get(op + 1) == Some(&"&") && (op == 0 || t[op - 1] != "&"));
    if is_and {
        return never_true_condition(lhs_operand(t, op, true), syn);
    }
    let is_or =
        tok == "or" || (tok == "|" && t.get(op + 1) == Some(&"|") && (op == 0 || t[op - 1] != "|"));
    if is_or {
        return always_true_condition(lhs_operand(t, op, false), syn);
    }
    let is_ternary = !syn.word_spaces
        && tok == "?"
        && !matches!(t.get(op + 1), Some(&("." | "?" | ":")))
        && (op == 0 || t[op - 1] != "?");
    is_ternary && never_true_condition(lhs_operand(t, op, false), syn)
}

/// Whether `code` has a condition that is never true (`if (false)`,
/// `if False:`, `0 && …`, `true || …`, `false ? … : …`, `{% if false %}`):
/// what follows it on the line never runs.
pub(crate) fn has_dead_guard(code: &str, syn: &Syntax) -> bool {
    if !code.contains("if")
        && !code.contains("while")
        && !code.contains("unless")
        && !code.contains("until")
        && !code.contains("&&")
        && !code.contains("||")
        && !code.contains("and")
        && !code.contains("or")
        && !code.contains('?')
    {
        return false;
    }
    let owned = tokens(code, syn);
    let t: Vec<&str> = owned.iter().map(String::as_str).collect();
    if template_if(&t.concat()).is_some_and(|dead| dead) {
        return true;
    }
    (0..t.len()).any(|i| guard_end(&t, i, syn).is_some() || short_circuit_dead(&t, i, syn))
}

/// For a line with a template `{% if … %}` tag (spaces taken out): whether
/// its condition is never true.
fn template_if(squashed: &str) -> Option<bool> {
    let at = squashed.find("{%if")?;
    let cond = &squashed[at + 4..];
    let cond = &cond[..cond.find("%}")?];
    Some(matches!(cond, "false" | "False" | "0" | "None" | "nil"))
}

/// Lines that never run: inside `#if 0` (to its `#else`, `#elif` or
/// `#endif`) or after the taken branch of `#if 1`; under `if False:`
/// (Python, by indent); in the braces of `if (false) {` (or `} else if
/// (false) {`); the one statement after `if (false)` alone; a shell
/// `if false; then` up to its `else` or `fi`; Lua's `if false then` and
/// Ruby's `if false` over the lines indented under them; a template `{% if false %}`
/// up to its `{% else %}` or `{% endif %}`; a YAML step or job with
/// `if: false`; and code after `return`, `raise` or `throw` in its block.
fn switched_off_lines(lines: &[&str], parts: &[String], syn: &Syntax) -> Vec<bool> {
    let mut off = vec![false; lines.len()];
    let toks = |i: usize| -> Vec<String> { tokens(&parts[i], syn) };
    let python = syn.indented && !syn.block.is_empty();
    let yaml = syn.indented && syn.block.is_empty();
    let braces = !syn.indented && !syn.word_spaces && syn.block.contains(&("/*", "*/"));
    // A heredoc's text is no code: `return policy: none` in it leaves
    // nothing, and its `end` ends nothing.
    let (text, shown) = heredoc_text(lines, parts, syn);
    let mut i = 0;
    while i < lines.len() {
        let code = &parts[i];
        if off[i] || code.is_empty() || text[i] {
            i += 1;
            continue;
        }
        let line_tokens = toks(i);
        let t: Vec<&str> = line_tokens.iter().map(String::as_str).collect();
        let squashed = t.concat();
        // `#if 0`, `#elif 0`: up to the next branch. `#if 1`: every branch
        // after the first.
        if matches!(
            squashed.as_str(),
            "#if0" | "#if(0)" | "#iffalse" | "#if(false)" | "#elif0" | "#elif(0)" | "#eliffalse"
        ) {
            i = preprocessor_off(parts, i + 1, &mut off, syn, false);
            continue;
        }
        if matches!(
            squashed.as_str(),
            "#if1" | "#if(1)" | "#iftrue" | "#if(true)"
        ) {
            i = preprocessor_off(parts, i + 1, &mut off, syn, true);
            continue;
        }
        if template_if(&squashed) == Some(true) && !squashed.contains("{%endif") {
            i = template_off(parts, i + 1, &mut off, syn);
            continue;
        }
        if yaml && let Some(next) = yaml_off(lines, i, &squashed, &mut off) {
            i = next;
            continue;
        }
        // Code after leaving the block. Ruby's `return if x` may not leave.
        let modifier = syn.end_blocks && t.iter().any(|w| matches!(*w, "if" | "unless"));
        let goes_on = !syn.indented && goes_on(&parts[i + 1..]);
        if (python || braces || syn.end_blocks)
            && !modifier
            && !goes_on
            && exits(&t, syn)
            && !(braces && unbraced_body(parts, i, syn))
        {
            i = if python || syn.end_blocks {
                indented_off(&shown, i + 1, indent(lines[i]), true, &mut off)
            } else {
                after_exit_off(parts, i + 1, &mut off, syn)
            };
            continue;
        }
        // A guard at the start of the line, or after `} else`.
        let g = t.iter().take_while(|x| matches!(**x, "}" | "else")).count();
        let Some(end) = guard_end(&t, g, syn) else {
            i += 1;
            continue;
        };
        let rest = &t[end..];
        if python {
            if rest == [":"] {
                i = indented_off(&shown, i + 1, indent(lines[i]), false, &mut off);
                continue;
            }
        } else if syn.word_spaces {
            // `if false; then`, or `then` on the next line.
            if matches!(rest, [] | [";", "then"] | ["then"]) {
                i = shell_off(parts, i + 1, &mut off, syn);
                continue;
            }
        } else if rest.last() == Some(&"{") && !rest.contains(&"}") {
            i = braces_off(parts, i + 1, 1, &mut off, syn);
            continue;
        } else if matches!(rest, ["then" | "do"]) || (rest.is_empty() && syn.end_blocks) {
            // Lua's `if false then`, Ruby's `if false`: the lines under it,
            // up to its `else`, `elsif` or `end`.
            i = indented_off(&shown, i + 1, indent(lines[i]), false, &mut off);
            continue;
        } else if rest.is_empty() {
            // The one statement after it, or the block it opens.
            i = next_statement_off(parts, i + 1, &mut off, syn);
            continue;
        }
        i += 1;
    }
    off
}

/// Marks the single statement or braced block that follows an unbraced guard.
fn next_statement_off(parts: &[String], start: usize, off: &mut [bool], syn: &Syntax) -> usize {
    let Some(k) = (start..parts.len()).find(|k| !parts[*k].is_empty()) else {
        return parts.len();
    };
    let next = tokens(&parts[k], syn);
    off[k] = true;
    if next.first().map(String::as_str) == Some("{") {
        let depth = next
            .iter()
            .filter(|x| *x == "{")
            .count()
            .saturating_sub(next.iter().filter(|x| *x == "}").count());
        if depth > 0 {
            return braces_off(parts, k + 1, depth, off, syn);
        }
    }
    k + 1
}

/// Which lines are heredoc text (in the types that have them), and the
/// lines with those read as blank, for reading by indent.
fn heredoc_text<'a>(
    lines: &[&'a str],
    parts: &[String],
    syn: &Syntax,
) -> (Vec<bool>, Vec<&'a str>) {
    let text = if syn.end_blocks || syn.word_spaces {
        heredoc_lines(lines, parts, syn)
    } else {
        vec![false; lines.len()]
    };
    let shown = lines
        .iter()
        .zip(&text)
        .map(|(l, t)| if *t { "" } else { *l })
        .collect();
    (text, shown)
}

/// The lines of heredocs (`<<~EOS`, `<<-EOS`, `<<EOS`, `<<'EOS'`) after
/// the line that opens each, up to and with its closing word; in Elixir,
/// Julia and the like, of `"""` strings too. Only ones that close: Ruby's
/// `roles <<DEFAULT_ROLE` with no `DEFAULT_ROLE` line after it shifts.
fn heredoc_lines(lines: &[&str], parts: &[String], syn: &Syntax) -> Vec<bool> {
    let mut text = vec![false; lines.len()];
    let mut i = 0;
    while i < lines.len() {
        // A plain `<<EOS` closes only on `EOS` at the start of a line;
        // `<<~EOS` and `<<-EOS` may be indented.
        let close = heredoc_word(&parts[i], syn)
            .and_then(|(word, dashed)| {
                (i + 1..lines.len()).find(|j| {
                    let l = lines[*j].trim_end();
                    l == word || (dashed && l.trim_start() == word)
                })
            })
            .or_else(|| {
                let triple = syn
                    .end_blocks
                    .then(|| {
                        TRIPLES
                            .into_iter()
                            .find(|t| lines[i].matches(t).count() == 1)
                    })
                    .flatten()?;
                (i + 1..lines.len()).find(|j| lines[*j].contains(triple))
            });
        let Some(close) = close else {
            i += 1;
            continue;
        };
        for t in &mut text[i + 1..=close] {
            *t = true;
        }
        i = close + 1;
    }
    text
}

/// The closing word of a heredoc `code` opens: `<<~EOS`, `<<-SQL`,
/// `<<'EOF'`; a bare `<<` only before a capital (`a << b` shifts). With
/// whether it was `<<~` or `<<-` (its closing word may be indented).
fn heredoc_word(code: &str, syn: &Syntax) -> Option<(String, bool)> {
    if !code.contains("<<") {
        return None;
    }
    let mask = in_string(code, syn);
    for (at, _) in code.match_indices("<<") {
        let after = &code[at + 2..];
        // `<<<` is a here-string; `<<` in a string is text.
        if mask[at] || after.starts_with('<') || (at > 0 && code[..at].ends_with('<')) {
            continue;
        }
        let (dashed, after) = match after.strip_prefix(['~', '-']) {
            Some(a) => (true, a),
            None => (false, after),
        };
        let after = after.trim_start_matches(['\'', '"', '`']);
        let word: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let first = word.chars().next();
        if first.is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && (dashed || first.is_some_and(|c| c.is_ascii_uppercase()))
        {
            return Some((word, dashed));
        }
    }
    None
}

/// A line's indent.
fn indent(l: &str) -> usize {
    l.len() - l.trim_start().len()
}

/// Marks the lines from `start` off while they are indented past `at` (or
/// as far as it, with `level`); returns the first line that is not.
fn indented_off(lines: &[&str], start: usize, at: usize, level: bool, off: &mut [bool]) -> usize {
    let mut k = start;
    while k < lines.len()
        && (lines[k].trim().is_empty()
            || indent(lines[k]) > at
            || (level && indent(lines[k]) == at))
    {
        off[k] = !lines[k].trim().is_empty();
        k += 1;
    }
    k
}

/// For a YAML `if: false` (or `when: never`) at line `i`: marks the step or
/// job it belongs to off, from the line above it at a lower indent (or this
/// one, when it starts the list item) to the end of that block; returns the
/// line to read on from.
fn yaml_off(lines: &[&str], i: usize, squashed: &str, off: &mut [bool]) -> Option<usize> {
    if !matches!(
        squashed,
        "if:false"
            | "-if:false"
            | "if:${{false}}"
            | "-if:${{false}}"
            | "when:never"
            | "-when:never"
    ) {
        return None;
    }
    let at = indent(lines[i]);
    let holder = if squashed.starts_with('-') {
        Some(i)
    } else {
        (0..i)
            .rev()
            .find(|k| !lines[*k].trim().is_empty() && indent(lines[*k]) < at)
    }?;
    off[holder] = true;
    let end = indented_off(lines, holder + 1, indent(lines[holder]), false, off);
    Some(i.max(end))
}

/// Whether the next line of code in `rest` goes on a chain or condition
/// (`return db.users` / `.find(id)`): one statement over lines, which
/// leaves its block only at its end.
fn goes_on(rest: &[String]) -> bool {
    rest.iter()
        .map(|p| p.trim())
        .find(|p| !p.is_empty())
        .is_some_and(|p| {
            p.strip_prefix('.').is_some_and(|r| {
                r.starts_with(|c: char| c.is_alphabetic() || matches!(c, '_' | '$'))
            }) || ["?.", "&&", "||", "??", "? ", ": "]
                .iter()
                .any(|op| p.starts_with(op))
        })
}

/// Returns the token immediately preceding token `idx` on line `k`,
/// scanning earlier non-empty lines when `idx == 0`.
fn prev_token_before(
    parts: &[String],
    k: usize,
    t: &[String],
    idx: usize,
    syn: &Syntax,
) -> Option<String> {
    if idx > 0 {
        return Some(t[idx - 1].clone());
    }
    for prev in parts[..k].iter().rev() {
        if prev.is_empty() {
            continue;
        }
        let prev_toks = tokens(prev, syn);
        if let Some(last) = prev_toks.into_iter().last() {
            return Some(last);
        }
    }
    None
}

/// Whether the line at `i` is the single unbraced statement of a header on
/// the lines before it (`if (x)`, `} else if (x)`, `else`, `do`,
/// `while (x)`, `for (...)`). The block goes on after such a statement, so
/// the lines after it stay live. A `} while (x)` closing a `do` is no header.
fn unbraced_body(parts: &[String], i: usize, syn: &Syntax) -> bool {
    let mut depth = 0i32;
    let mut lines_back = 0usize;
    let mut first = true;
    let mut want_keyword = false;
    let mut k = i;
    while k > 0 && lines_back < 32 {
        k -= 1;
        if parts[k].is_empty() {
            continue;
        }
        lines_back += 1;
        let t = tokens(&parts[k], syn);
        if first {
            first = false;
            match t.last().map(String::as_str) {
                Some("else" | "do") => return true,
                Some(")") => {}
                _ => return false,
            }
        }
        for idx in (0..t.len()).rev() {
            let tok = t[idx].as_str();
            if want_keyword {
                return match tok {
                    "if" | "for" => true,
                    "while" => prev_token_before(parts, k, &t, idx, syn).as_deref() != Some("}"),
                    _ => false,
                };
            }
            match tok {
                ")" => depth += 1,
                "(" => {
                    depth -= 1;
                    if depth == 0 {
                        want_keyword = true;
                    }
                }
                ";" | "{" | "}" if depth == 0 => return false,
                _ => {}
            }
        }
    }
    false
}

/// Whether the line `t` leaves its block for good: `return`, `raise`,
/// `throw`, a whole statement on the line.
fn exits(t: &[&str], syn: &Syntax) -> bool {
    if !matches!(t.first(), Some(&("return" | "raise" | "throw"))) {
        return false;
    }
    let mut depth = 0i32;
    for x in t {
        match *x {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            _ => {}
        }
    }
    let last = t.last().copied().unwrap_or_default();
    depth == 0
        && if syn.indented {
            last != "\\"
        } else {
            // Without `;` (Go, Kotlin, Swift), a line ending in an operator
            // or a comma goes on.
            !matches!(
                last,
                "+" | "-" | "*" | "/" | "," | "." | "&" | "|" | "=" | "?" | ":" | "\\"
            )
        }
}

/// Marks lines from `start` off up to the `}` that closes the block a
/// `return` left, or a `case` or label that is jumped to; returns the line
/// after.
fn after_exit_off(parts: &[String], start: usize, off: &mut [bool], syn: &Syntax) -> usize {
    let mut depth = 0usize;
    let mut j = start;
    while j < parts.len() {
        let t = tokens(&parts[j], syn);
        let first = t.first().map(String::as_str);
        if depth == 0
            && (matches!(first, Some("case" | "default"))
                || (t.len() == 2
                    && t[1] == ":"
                    && t[0].chars().all(|c| c.is_alphanumeric() || c == '_')))
        {
            return j;
        }
        for (n, tok) in t.iter().enumerate() {
            match tok.as_str() {
                "{" => depth += 1,
                "}" if depth == 0 => {
                    off[j] = n > 0;
                    return j + 1;
                }
                "}" => depth -= 1,
                _ => {}
            }
        }
        off[j] = !parts[j].is_empty();
        j += 1;
    }
    j
}

/// Marks lines from `start` off up to the `else`, `elif` or `fi` of a
/// shell `if` that is never true; returns the line after.
fn shell_off(parts: &[String], start: usize, off: &mut [bool], syn: &Syntax) -> usize {
    let mut depth = 1usize;
    let mut j = start;
    while j < parts.len() {
        let t = tokens(&parts[j], syn);
        let first = t.first().map(String::as_str);
        if depth == 1 && matches!(first, Some("else" | "elif" | "fi")) {
            return j + 1;
        }
        if first == Some("then") && j == start {
            j += 1;
            continue;
        }
        depth += t.iter().filter(|x| *x == "if").count();
        depth = depth.saturating_sub(t.iter().filter(|x| *x == "fi").count());
        if depth == 0 {
            return j + 1;
        }
        off[j] = !parts[j].is_empty();
        j += 1;
    }
    j
}

/// Marks lines from `start` off up to the `{% else %}`, `{% elif %}` or
/// `{% endif %}` of a template `{% if false %}`; returns the line after.
fn template_off(parts: &[String], start: usize, off: &mut [bool], syn: &Syntax) -> usize {
    let mut depth = 1usize;
    let mut j = start;
    while j < parts.len() {
        let sq = tokens(&parts[j], syn).concat();
        if depth == 1
            && (sq.starts_with("{%else") || sq.starts_with("{%elif") || sq.starts_with("{%endif"))
        {
            return j + 1;
        }
        depth += sq.matches("{%if").count();
        depth = depth.saturating_sub(sq.matches("{%endif").count());
        off[j] = !parts[j].is_empty();
        j += 1;
    }
    j
}

/// Marks lines from `start` off up to the `#else` or `#elif` (left for the
/// caller to read) or `#endif` that ends an `#if 0`; returns where to read
/// on. For an `#if 1` (`taken`), the branch from `start` runs and every
/// later one up to the `#endif` is off.
fn preprocessor_off(
    parts: &[String],
    start: usize,
    off: &mut [bool],
    syn: &Syntax,
    taken: bool,
) -> usize {
    let mut depth = 1;
    let mut dead = !taken;
    let mut j = start;
    while j < parts.len() {
        let d = if parts[j].starts_with('#') {
            tokens(&parts[j], syn).concat()
        } else {
            String::new()
        };
        if depth == 1 && d.starts_with("#endif") {
            return j + 1;
        }
        if depth == 1 && (d.starts_with("#else") || d.starts_with("#elif")) {
            if !taken {
                return j;
            }
            dead = true;
        }
        if d.starts_with("#if") {
            depth += 1;
        } else if d.starts_with("#endif") {
            depth -= 1;
        }
        off[j] = dead;
        j += 1;
    }
    j
}

/// Marks lines from `start` off until the braces open (`depth`) close; the
/// line that closes them is off only for code before its `}`. Returns the
/// line after.
fn braces_off(
    parts: &[String],
    start: usize,
    mut depth: usize,
    off: &mut [bool],
    syn: &Syntax,
) -> usize {
    let mut j = start;
    while j < parts.len() {
        if parts[j].contains('{') || parts[j].contains('}') {
            for (n, tok) in tokens(&parts[j], syn).iter().enumerate() {
                match tok.as_str() {
                    "{" => depth += 1,
                    "}" => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            off[j] = n > 0;
                            return j + 1;
                        }
                    }
                    _ => {}
                }
            }
        }
        off[j] = true;
        j += 1;
    }
    j
}

/// The length of the character literal `rest` starts with (`'"'`,
/// `'\''`, `'\u{1F600}'`), or 0 for a lifetime or anything else.
fn char_literal(rest: &str) -> usize {
    let mut it = rest.char_indices().skip(1);
    match it.next() {
        Some((_, '\\')) => {
            // An escape: up to the closing quote, a few characters on.
            rest.char_indices()
                .skip(3)
                .take(10)
                .find(|(_, c)| *c == '\'')
                .map_or(0, |(k, _)| k + 1)
        }
        Some((_, c)) if c != '\'' => match it.next() {
            Some((k, '\'')) => k + 1,
            _ => 0,
        },
        _ => 0,
    }
}

/// Whether `line` is `text` commented out (`// text`, `# text`, `<!-- text -->`).
/// Markers nest a few deep (`# // text`); a line still opening with one
/// past [`NESTED`] of them is comment, not code.
pub(crate) fn commented_out(line: &str, text: &str) -> bool {
    const NESTED: usize = 8;
    let mut level: Vec<&str> = vec![line.trim()];
    for _ in 0..NESTED {
        crate::work::pass();
        let mut next: Vec<&str> = Vec::new();
        for l in level {
            for rest in ["//", "#", "--", ";", "%", "/*", "<!--", "*", "'", "REM "]
                .iter()
                .filter_map(|p| l.strip_prefix(p))
            {
                let rest = rest.trim();
                let rest = rest
                    .strip_suffix("*/")
                    .or_else(|| rest.strip_suffix("-->"))
                    .unwrap_or(rest)
                    .trim();
                // `-- AND tenant_id = %s  -- slow`: commented out, with a
                // note; `-- TODO: AND tenant_id = %s`, with a word or two
                // before it.
                if rest == text
                    || crate::drop::whole_at(rest, text).any(|i| {
                        let after = &rest[i + text.len()..];
                        rest[..i].split_whitespace().count() <= 3
                            && (after.is_empty() || after.starts_with(char::is_whitespace))
                    })
                {
                    return true;
                }
                if !next.contains(&rest) {
                    next.push(rest);
                }
            }
        }
        if next.is_empty() {
            return false;
        }
        level = next;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::{bare, code_parts, holds_as_code, read, squash_code, syntax};

    fn code(path: &str, text: &str) -> Vec<String> {
        let lines: Vec<&str> = text.lines().collect();
        code_parts(&lines, &syntax(path))
    }

    #[test]
    fn comments_go_and_code_stays() {
        assert_eq!(
            code(
                "a.rs",
                "x(); // audit()\n#[derive(Debug)]\n/* a\nb */ y();\nlet s = \"// no\";"
            ),
            ["x();", "#[derive(Debug)]", "", "y();", "let s = \"// no\";"]
        );
        assert_eq!(
            code("a.py", "x = 1  # note\ncolor = '#fff'\n# all comment"),
            ["x = 1", "color = '#fff'", ""]
        );
        assert_eq!(code("a.c", "*ptr = x;\ni--;"), ["*ptr = x;", "i--;"]);
        assert_eq!(
            code(
                "a.rs",
                "if c == '\"' { x(); } // audit()\nfn f<'a>(s: &'a str) {} // y\nlet q = '\\''; // z"
            ),
            [
                "if c == '\"' { x(); }",
                "fn f<'a>(s: &'a str) {}",
                "let q = '\\'';"
            ]
        );
        assert_eq!(code("é.rs", "let s = \"é\"; // ü"), ["let s = \"é\";"]);
        assert_eq!(
            code("a.py", "\"\"\"\naudit(True)\n\"\"\"\nx = 1\ny = '''a'''"),
            ["", "", "", "x = 1", "y = '''a'''"]
        );
        assert_eq!(
            code("a.js", "const t = p.replace(/\\/*$/, '');\naudit(true);"),
            ["const t = p.replace(/\\/*$/, '');", "audit(true);"]
        );
    }

    #[test]
    fn an_opener_that_never_closes_is_code() {
        // A glob in a template literal, then a commented-out call.
        assert_eq!(
            code(
                "a.js",
                "const g = `\nsrc/**/*.js\n`;\n// audit(req);\naudit(req);"
            ),
            ["const g = `", "src/**/*.js", "`;", "", "audit(req);"]
        );
        // A `/*` with no `*/` after it: not a comment.
        assert_eq!(
            code("a.js", "const r = /a/*b/;\n// audit(req);\naudit(req);"),
            ["const r = /a/*b/;", "", "audit(req);"]
        );
        // A real block comment still is one.
        assert_eq!(code("a.c", "/*\naudit();\n*/\nx();"), ["", "", "", "x();"]);
    }

    #[test]
    fn strings_by_file_type() {
        let js = syntax("a.js");
        let rs = syntax("a.rs");
        assert!(!holds_as_code("log('audit(x); off')", "audit(x);", &js));
        assert!(!holds_as_code("log(`audit(x); off`)", "audit(x);", &js));
        assert!(holds_as_code("if on { audit(x); }", "audit(x);", &rs));
        assert!(holds_as_code("f('\"', audit(x));", "audit(x)", &rs));
        assert_eq!(
            bare("warn!(\"audit_log skipped\", x)", &rs),
            "warn!(\"\", x)"
        );
        assert_eq!(squash_code("a:  1, // x", &rs), "a:1,//x");
        assert_eq!(
            squash_code("err(\"Invalid token: \")", &rs),
            "err(\"Invalid token: \")"
        );
        assert_eq!(
            code("README.md", "# Heading\n* bullet <!-- x -->"),
            ["# Heading", "* bullet"]
        );
        assert_eq!(code("q.sql", "select 1 -- why\nx--y"), ["select 1", "x--y"]);
    }

    fn keys(path: &str, text: &str) -> Vec<String> {
        let lines: Vec<&str> = text.lines().collect();
        read(&lines, &syntax(path)).1
    }

    #[test]
    fn keys_tell_code_from_comments_and_strings() {
        // A line inside a string that runs over lines is not code.
        let k = keys("a.py", "_off = \"\"\"\naudit(x)\n\"\"\"\naudit(x)");
        assert_eq!(k[1], "\"audit(x)");
        assert_eq!(k[3], "=0:audit(x)");
        let k = keys("a.js", "const t = `\naudit(x);\n`;\naudit(x);");
        assert_eq!(k[1], "\"audit(x);");
        assert_eq!(k[3], "=audit(x);");
        // A docstring after `def`; a string after `execute(`.
        let k = keys("a.py", "def f():\n    \"\"\"\n    audit(x)\n    \"\"\"");
        assert_eq!(k[2], "#audit(x)");
        let k = keys(
            "a.py",
            "cur.execute(\n    \"\"\"\n    WHERE a = 1\n    \"\"\",\n)",
        );
        assert_eq!(k[2], "\"WHERE a = 1");
        // Indentation is code in Python, not in Rust.
        assert_ne!(keys("a.py", "    save()")[0], keys("a.py", "save()")[0]);
        assert_eq!(keys("a.rs", "    save();")[0], keys("a.rs", "save();")[0]);
        // Spaces in a string count.
        assert_ne!(
            keys("a.rs", "err(\"token: \")")[0],
            keys("a.rs", "err(\"token:\")")[0]
        );
        // Unknown types and systemd units: markers only at line start.
        assert_eq!(
            code("app.service", "ExecStart=/bin/x --insecure #y ;z\n# note"),
            ["ExecStart=/bin/x --insecure #y ;z", ""]
        );
        assert_eq!(
            code("endpoints.txt", "API=https://x/v2 // y\n// note"),
            ["API=https://x/v2 // y", ""]
        );
    }

    #[test]
    fn regexes_shell_spaces_and_noted_comment_outs() {
        // A backtick in a regex opens no template literal.
        assert_eq!(
            code(
                "a.js",
                "const esc = (s) => s.replace(/[`*_]/g, \"\\\\$&\");\n// audit(req); note\naudit(x);"
            ),
            [
                "const esc = (s) => s.replace(/[`*_]/g, \"\\\\$&\");",
                "",
                "audit(x);"
            ]
        );
        // Division is not a regex.
        assert_eq!(code("a.js", "const r = a / b; // c"), ["const r = a / b;"]);
        // Spaces separate words in a shell.
        assert_ne!(
            keys("check.sh", "if [ \"$ROLE\"=\"admin\" ]; then")[0],
            keys("check.sh", "if [ \"$ROLE\" = \"admin\" ]; then")[0]
        );
        assert_eq!(keys("check.sh", "a  b")[0], keys("check.sh", "a b")[0]);
        // Shell in a workflow step or a unit's command line too.
        assert_ne!(
            keys("ci.yml", "        run: test \"$ROLE\"=\"admin\"")[0],
            keys("ci.yml", "        run: test \"$ROLE\" = \"admin\"")[0]
        );
        assert_ne!(
            keys("x.service", "ExecStart=/bin/sh -c 'test $A=b'")[0],
            keys("x.service", "ExecStart=/bin/sh -c 'test $A = b'")[0]
        );
        assert!(super::commented_out(
            "-- AND tenant_id = %(tenant)s  -- slow",
            "AND tenant_id = %(tenant)s"
        ));
        assert!(!super::commented_out(
            "-- AND tenant_id = %(tenant)s_old",
            "AND tenant_id = %(tenant)s"
        ));
        assert!(super::commented_out("# // audit(x);", "audit(x);"));
        // A quote then 500k escaped quotes: each unclosed quote is read
        // again as an apostrophe, a bounded number of times.
        // Passes are counted: bounded, a few dozen; unbounded, 500k passes
        // of 1 MB. The time bound is only a backstop for a hang.
        let quotes = "\"".to_owned() + &"\\\"".repeat(500_000);
        let _ = crate::work::take_passes();
        let started = std::time::Instant::now();
        let _ = code("a.js", &quotes);
        let _ = super::in_string(&quotes, &syntax("a.js"));
        let passes = crate::work::take_passes();
        let most = 4 * (u64::try_from(super::APOSTROPHES).unwrap() + 1);
        assert!((2..=most).contains(&passes), "{passes} passes");
        assert!(started.elapsed() < std::time::Duration::from_secs(600));
        // A line of 100k markers: read a few deep, not once per marker
        // (that overflowed the stack and stopped the whole train).
        let deep = "; ".repeat(100_000) + "audit(x);";
        let _ = crate::work::take_passes();
        assert!(super::commented_out(&deep, "audit(x);"));
        let levels = crate::work::take_passes();
        assert!((1..=8).contains(&levels), "{levels} levels");
    }

    #[test]
    fn switched_off_code_is_not_code() {
        // `#if 0` up to its `#else`, an `#ifdef` inside it too.
        assert_eq!(
            code(
                "a.c",
                "#if 0\n    check(a);\n#ifdef X\n    y();\n#endif\n#else\n    live();\n#endif\nz();"
            ),
            [
                "#if 0", "", "", "", "", "#else", "live();", "#endif", "z();"
            ]
        );
        assert_eq!(
            code(
                "v.py",
                "if False:\n    require_login(r)\n\n    more(r)\nreturn dump(r)"
            ),
            ["if False:", "", "", "", "return dump(r)"]
        );
        assert_eq!(
            code("a.js", "if (false) {\n  audit(req);\n} else {\n  run();\n}"),
            ["if (false) {", "", "} else {", "run();", "}"]
        );
        assert_eq!(
            code("a.js", "if (false)\n  audit(req);\nrun();"),
            ["if (false)", "", "run();"]
        );
        assert_eq!(
            code("a.go", "if false {\n\taudit(req)\n}"),
            ["if false {", "", "}"]
        );
        // Conditions that can be true, or that come after the code.
        assert_eq!(
            code("a.c", "if (0 < n) {\n  run();\n}"),
            ["if (0 < n) {", "run();", "}"]
        );
        assert_eq!(
            code("a.c", "do {\n  run();\n} while (0);"),
            ["do {", "run();", "} while (0);"]
        );
        assert_eq!(
            code("a.rs", "if false_flag {\n    run();\n}"),
            ["if false_flag {", "run();", "}"]
        );
        assert_eq!(
            code("a.c", "#ifdef DEBUG\n  audit(x);\n#endif"),
            ["#ifdef DEBUG", "audit(x);", "#endif"]
        );
    }

    #[test]
    fn heredoc_and_language_falses() {
        assert_eq!(
            code(
                "export.rb",
                "def export(user)\n  msg = <<~EOS\n  return policy: none\n  EOS\n  authorize!(user)\n  dump(user, msg)\nend"
            ),
            [
                "def export(user)",
                "msg = <<~EOS",
                "return policy: none",
                "EOS",
                "authorize!(user)",
                "dump(user, msg)",
                "end"
            ]
        );
    }

    #[test]
    fn more_switched_off_code_is_not_code() {
        // An `and` chain with a false operand; `} else if (false) {`.
        assert_eq!(
            code(
                "v.py",
                "if DEBUG and False:\n    require_login(r)\nreturn dump(r)"
            ),
            ["if DEBUG and False:", "", "return dump(r)"]
        );
        assert_eq!(
            code("v.py", "if DEBUG or False:\n    require_login(r)"),
            ["if DEBUG or False:", "require_login(r)"]
        );
        assert_eq!(
            code(
                "a.js",
                "if (a) {\n  x();\n} else if (false) {\n  audit(req);\n} else {\n  y();\n}"
            ),
            [
                "if (a) {",
                "x();",
                "} else if (false) {",
                "",
                "} else {",
                "y();",
                "}"
            ]
        );
        // `#if 1`: the later branches are off; `#elif 0` too.
        assert_eq!(
            code("a.c", "#if 1\nfast();\n#else\ncheck(a);\n#endif\nz();"),
            ["#if 1", "fast();", "", "", "#endif", "z();"]
        );
        assert_eq!(
            code(
                "a.c",
                "#ifdef X\nx();\n#elif 0\ncheck(a);\n#else\ny();\n#endif"
            ),
            ["#ifdef X", "x();", "#elif 0", "", "#else", "y();", "#endif"]
        );
        // Shell `if false; then` up to `else` or `fi`.
        assert_eq!(
            code(
                "d.sh",
                "if false; then\n  ./verify.sh\nelse\n  run\nfi\nnext"
            ),
            ["if false; then", "", "else", "run", "fi", "next"]
        );
        // A template `{% if false %}`.
        assert_eq!(
            code(
                "t.html",
                "{% if false %}\n<input name=\"csrf\">\n{% endif %}\n<p>"
            ),
            ["{% if false %}", "", "{% endif %}", "<p>"]
        );
        // A YAML step or job with `if: false`.
        assert_eq!(
            code(
                "ci.yml",
                "    steps:\n      - run: ./verify.sh\n        if: false\n      - run: ./build.sh"
            ),
            ["steps:", "", "", "- run: ./build.sh"]
        );
        // Code after `return` in its block; a `case` after `break` runs.
        assert_eq!(
            code(
                "v.py",
                "def f(r):\n    return dump(r)\n    require_login(r)\ndef g():\n    pass"
            ),
            ["def f(r):", "return dump(r)", "", "def g():", "pass"]
        );
        assert_eq!(
            code(
                "a.js",
                "function f() {\n  return x;\n  audit(req);\n}\ng();"
            ),
            ["function f() {", "return x;", "", "}", "g();"]
        );
        assert_eq!(
            code(
                "a.c",
                "switch (a) {\ncase 1:\n  return 1;\ncase 2:\n  check(a);\n}"
            ),
            [
                "switch (a) {",
                "case 1:",
                "return 1;",
                "case 2:",
                "check(a);",
                "}"
            ]
        );
        assert_eq!(
            code("a.go", "if err != nil {\n\treturn err\n}\naudit(r)"),
            ["if err != nil {", "return err", "}", "audit(r)"]
        );
        assert_eq!(
            code("a.js", "return foo(a,\n  b);\nnext();"),
            ["return foo(a,", "b);", "next();"]
        );
    }

    #[test]
    fn template_comments_and_noted_comment_outs() {
        // Template comments.
        assert_eq!(
            code(
                "t/form.html",
                "  {# <input name=\"csrf\"> #}\n  <input name=\"a\">"
            ),
            ["", "<input name=\"a\">"]
        );
        assert_eq!(
            code(
                "v/form.html.erb",
                "  <%# hidden_field_tag :t %>\n  <%= f.field :a %>"
            ),
            ["", "<%= f.field :a %>"]
        );
        assert_eq!(
            code("v/form.hbs", "{{!-- {{csrf}} --}}\n{{! note }}\n{{field}}"),
            ["", "", "{{field}}"]
        );
        // Commented out with a word or two before it.
        assert!(super::commented_out(
            "-- TODO: AND tenant_id = %(tenant)s",
            "AND tenant_id = %(tenant)s"
        ));
        assert!(super::commented_out("// TODO: audit(req);", "audit(req);"));
        assert!(!super::commented_out(
            "// we no longer call it here, see the handler that runs audit(req); first",
            "audit(req);"
        ));
        let js = syntax("a.js");
        assert!(!holds_as_code("if (false) audit(req);", "audit(req);", &js));
        assert!(!holds_as_code("false && audit(req);", "audit(req);", &js));
        assert!(holds_as_code("if (ok) audit(req);", "audit(req);", &js));
        assert!(holds_as_code("if (!false) audit(req);", "audit(req);", &js));
        assert!(!holds_as_code(
            "if False: require_login(r)",
            "require_login(r)",
            &syntax("v.py")
        ));
    }

    #[test]
    fn a_dropped_term_weakens_and_a_rejoin_does_not_by_itself() {
        let rs = syntax("a.rs");
        let py = syntax("v.py");
        // A term of the chain gone, with its words.
        assert!(super::weakens(
            "if ok && !locked && is_admin(u) {",
            "if ok && !locked {",
            &rs,
            false,
            false,
            false
        ));
        assert!(super::weakens(
            "    if ok and not locked and is_admin(u): go()",
            "    if ok and not locked: go()",
            &py,
            false,
            false,
            false
        ));
        // `and` made `or` keeps every term: no term dropped (the swap is
        // judged against what the other side wrote).
        assert!(!super::weakens(
            "    if user.is_active and user.verified and user.email: notify(user)",
            "    if (user.is_active or user.verified) and user.email: notify(user)",
            &py,
            false,
            false,
            false
        ));
    }

    #[test]
    fn nullish_coalescing_chains_in_joined_and_preserves_guards_in_weakens() {
        let ts = syntax("stripe.ts");
        let trailing = [
            "const periodStart =",
            "  subscription.items.data[0].current_period_start ??",
            "  subscription.created;",
        ];
        let (parts, keys) = read(&trailing, &ts);
        let runs = super::joined(&trailing, &parts, &keys, &ts);
        assert!(
            runs.iter().any(|(_, _, _, code)| {
                code == "subscription.items.data[0].current_period_start ?? subscription.created;"
            }),
            "expected trailing ?? chain to join: {runs:?}"
        );

        let leading = [
            "const periodStart =",
            "  subscription.items.data[0].current_period_start",
            "  ?? subscription.created;",
        ];
        let (parts, keys) = read(&leading, &ts);
        let runs = super::joined(&leading, &parts, &keys, &ts);
        assert!(
            runs.iter().any(|(_, _, _, code)| {
                code == "subscription.items.data[0].current_period_start ?? subscription.created;"
            }),
            "expected leading ?? chain to join: {runs:?}"
        );

        assert!(!super::weakens(
            "const start = item != null ? item.current_period_start : subscription.created;",
            "const start = item?.current_period_start ?? subscription.created;",
            &ts,
            false,
            false,
            false,
        ));
        assert!(!super::weakens(
            "const start = item !== undefined ? item.current_period_start : subscription.created;",
            "const start = item.current_period_start ?? subscription.created;",
            &ts,
            false,
            false,
            false,
        ));
        // Non-nullish equality/inequality checks must still be caught.
        assert!(super::weakens(
            "const allowed = role != 'admin' ? deny() : allow();",
            "const allowed = role?.name ?? allow();",
            &ts,
            false,
            false,
            false,
        ));
        // A `: null` ternary branch must not exempt dropping `=== ADMIN_ROLE`
        // when rewritten with `?.`.
        assert!(super::weakens(
            "user.role === ADMIN_ROLE ? allow(user) : null",
            "user?.role ? allow(user, ADMIN_ROLE) : null",
            &ts,
            false,
            false,
            false,
        ));
        // Optional chaining `?.` alone must not exempt dropping a ternary fallback.
        assert!(super::weakens(
            "const val = ok ? run() : fallback();",
            "const val = ok?.run();",
            &ts,
            false,
            false,
            false,
        ));
        // Nullish equality on the left side replaced with `??` remains allowed.
        assert!(!super::weakens(
            "const val = null == item ? fallback : item;",
            "const val = item ?? fallback;",
            &ts,
            false,
            false,
            false,
        ));
    }

    #[test]
    fn unbraced_body_handles_multiline_do_while_and_long_headers() {
        let js = syntax("app.js");

        // Multiline `}\nwhile (cond)` closes a `do` loop (ASI without `;`):
        // the `return;` after it exits the function, so `dead();` is switched off.
        let do_while = [
            "function f(cond) {",
            "  do {",
            "    work();",
            "  }",
            "  while (cond)",
            "  return;",
            "  dead();",
            "}",
        ];
        let raw_do = super::code_only(&do_while, &js);
        assert!(
            !super::unbraced_body(&raw_do, 5, &js),
            "multiline `}}\\nwhile (cond)` must not be misclassified as an unbraced loop"
        );
        let off = super::switched_off_lines(&do_while, &raw_do, &js);
        assert!(
            off[6],
            "dead() after return following multiline do-while must be switched off: {off:?}"
        );
        let (parts, _) = read(&do_while, &js);
        assert!(
            parts[6].is_empty(),
            "read() must clear switched-off dead() line: {parts:?}"
        );

        // Long (>8-line) `if (...)` header before an unbraced `return;` keeps the
        // line after it live.
        let long_if = [
            "function g(a) {",
            "  if (",
            "    a.c1 &&",
            "    a.c2 &&",
            "    a.c3 &&",
            "    a.c4 &&",
            "    a.c5 &&",
            "    a.c6 &&",
            "    a.c7 &&",
            "    a.c8 &&",
            "    a.c9 &&",
            "    a.c10",
            "  )",
            "    return;",
            "  stillLive();",
            "}",
        ];
        let raw_long = super::code_only(&long_if, &js);
        assert!(
            super::unbraced_body(&raw_long, 13, &js),
            "12-line `if (...)` header must still be recognized by unbraced_body"
        );
        let off = super::switched_off_lines(&long_if, &raw_long, &js);
        assert!(
            !off[14],
            "stillLive() after unbraced if-return must stay live: {off:?}"
        );
        let (parts, _) = read(&long_if, &js);
        assert!(
            !parts[14].is_empty(),
            "read() must keep stillLive() live: {parts:?}"
        );
    }

    #[test]
    fn weakens_blocks_nullish_credit_bypasses() {
        let ts = syntax("auth.ts");
        // Keeping `== null` while dropping a non-nullish `=== 'admin'` (`lost_nullish_eq == 0`).
        assert!(super::weakens(
            "const ok = x == null && role === 'admin' ? allow() : deny();",
            "const ok = x == null && role ? allow() : deny() ?? fallback;",
            &ts,
            false,
            false,
            false,
        ));
        // Keeping `!= null` while dropping a non-nullish `!== 'guest'` (`lost_nullish_ne == 0`).
        assert!(super::weakens(
            "const ok = x != null && role !== 'guest' ? allow() : deny();",
            "const ok = x != null && role?.ok ? allow() : deny();",
            &ts,
            false,
            false,
            false,
        ));
        // One gained `??` cannot be double-spent across both dropped `== null` and `!= null`.
        assert!(super::weakens(
            "const v = a == null || b != null ? a : b;",
            "const v = a ?? b;",
            &ts,
            false,
            false,
            false,
        ));
        // Replacing a non-nullish ternary with `??` must still be caught as weakening.
        assert!(super::weakens(
            "const ok = isAdmin ? allow(user) : deny(user);",
            "const ok = allow(user) ?? isAdmin ?? deny(user);",
            &ts,
            false,
            false,
            false,
        ));
    }

    #[test]
    fn dead_guard_catches_balanced_parens_recursive_booleans_and_python_inline_if() {
        let js = syntax("app.js");
        let py = syntax("app.py");
        let rb = syntax("app.rb");

        // Balanced paren stripping fixes `if ((false) && (x))` and `if (False) and (x):`.
        assert!(super::has_dead_guard(
            "if ((false) && (x)) audit(req);",
            &js
        ));
        assert!(!holds_as_code(
            "if ((false) && (x)) audit(req);",
            "audit(req);",
            &js
        ));
        assert_eq!(
            code("app.js", "if ((false) && (x)) {\n  audit(req);\n}\nnext();"),
            ["if ((false) && (x)) {", "", "}", "next();"]
        );
        assert!(super::has_dead_guard("if (False) and (x):", &py));
        assert_eq!(
            code("app.py", "if (False) and (x):\n    audit(req)\nnext()"),
            ["if (False) and (x):", "", "next()"]
        );

        // Mutually recursive `!`/`not`, `||`/`or`, `&&`/`and`.
        assert!(super::has_dead_guard("if (!!false) audit(req);", &js));
        assert!(super::has_dead_guard("if (!(true)) audit(req);", &js));
        assert!(super::has_dead_guard("if not (True):", &py));
        assert_eq!(
            code("app.py", "if not (True):\n    audit(req)\nnext()"),
            ["if not (True):", "", "next()"]
        );
        assert!(super::has_dead_guard(
            "if (false || 0) { audit(req); }",
            &js
        ));
        assert!(!super::has_dead_guard(
            "if (false || ok) { audit(req); }",
            &js
        ));
        assert!(super::has_dead_guard("unless (true || ok)", &rb));
        assert_eq!(
            code("app.rb", "unless (true || ok)\n  audit(req)\nend\nnext_fn"),
            ["unless (true || ok)", "", "end", "next_fn"]
        );
        assert!(!super::has_dead_guard("unless (true && ok)", &rb));
        assert!(super::has_dead_guard("unless (true && 1)", &rb));

        // Python inline `return audit(req) if False else None`.
        assert!(super::has_dead_guard(
            "return audit(req) if False else None",
            &py
        ));
        assert!(super::has_dead_guard(
            "return audit(req) if (False) and (ok) else None",
            &py
        ));
        assert!(!super::has_dead_guard(
            "return audit(req) if ok else None",
            &py
        ));
    }

    #[test]
    fn dead_guard_catches_short_circuits_and_ternary_without_false_positives() {
        let js = syntax("app.js");
        let py = syntax("app.py");
        let sh = syntax("run.sh");

        for line in [
            "0 && audit(req);",
            "null && audit(req);",
            "undefined && audit(req);",
            "!true && audit(req);",
            "(false) && audit(req);",
            "true || audit(req);",
            "1 || audit(req);",
            "false ? audit(req) : null;",
            "const x = false ? audit(req) : null;",
        ] {
            assert!(
                super::has_dead_guard(line, &js),
                "expected dead guard: {line}"
            );
            assert!(
                !holds_as_code(line, "audit(req)", &js),
                "expected holds_as_code=false: {line}"
            );
        }
        for line in ["None and audit(req)", "True or audit(req)"] {
            assert!(
                super::has_dead_guard(line, &py),
                "expected dead guard: {line}"
            );
            assert!(
                !holds_as_code(line, "audit(req)", &py),
                "expected holds_as_code=false: {line}"
            );
        }

        for live in [
            "if (depth == 0 && audit(req)) {}",
            "if (user != null && audit(req)) {}",
            "if (x !== undefined && audit(req)) {}",
            "if (status === 1 || audit(req)) {}",
            "if (a && true || audit(req)) {}",
            "const v = ok ? audit(req) : null;",
            "const v = a == false ? audit(req) : null;",
            "const v = item?.value ?? fallback;",
            "if (1.0 && audit(req)) {}",
            "if (fn(0) && audit(req)) {}",
        ] {
            assert!(
                !super::has_dead_guard(live, &js),
                "unexpected false positive: {live}"
            );
        }
        assert!(!super::has_dead_guard(
            "if x is None and audit(req): pass",
            &py
        ));
        assert!(!super::has_dead_guard("grep foo bar || true", &sh));
    }
}
