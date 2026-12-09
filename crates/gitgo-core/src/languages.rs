//! The languages GitGo can name, and how a file's path or first line picks
//! one.
//!
//! The syntax-tree scanner (`gitgo-ast`) parses four of them (TypeScript,
//! TSX, JavaScript and Python). The model-backed scanner (`gitgo-llmscan`)
//! reads the rest, and reads files in languages this table does not list as
//! well: the table only names a language and says what kind of file it is.
//! A scanner config can add languages, extensions and file names on top.

use std::collections::HashMap;
use std::fmt;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

/// What a language's files hold. The model-backed scanner reads
/// `Programming`, `Markup` and `Config` files by default; `Data` and `Prose`
/// only when a config asks; `Secret` never.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LanguageKind {
    /// Code: general-purpose, scripting, query, shader and hardware languages,
    /// and component formats that embed code (`.vue`, `.svelte`).
    Programming,
    /// Markup and templates that can hold calls or endpoints: HTML, CSS,
    /// ERB, Jinja, Liquid.
    Markup,
    /// Configuration and infrastructure: YAML, TOML, HCL, Dockerfile.
    Config,
    /// Data and lockfiles: JSON, CSV, XML, `Cargo.lock`.
    Data,
    /// Documentation: Markdown, `reStructuredText`, plain text.
    Prose,
    /// Keys, certificates and environment files. Never sent to a model.
    Secret,
}

impl LanguageKind {
    pub const ALL: [Self; 6] = [
        Self::Programming,
        Self::Markup,
        Self::Config,
        Self::Data,
        Self::Prose,
        Self::Secret,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Programming => "programming",
            Self::Markup => "markup",
            Self::Config => "config",
            Self::Data => "data",
            Self::Prose => "prose",
            Self::Secret => "secret",
        }
    }

    /// Parses `programming`, `markup`, `config`, `data`, `prose` or
    /// `secret`, in any case.
    pub fn parse(name: &str) -> Option<Self> {
        let name = name.trim();
        Self::ALL
            .into_iter()
            .find(|k| k.as_str().eq_ignore_ascii_case(name))
    }
}

impl fmt::Display for LanguageKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One language: a stable id, a display name, and the extensions, file
/// names and `#!` interpreters that mark its files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanguageInfo {
    /// Lower-case, stable: `go`, `csharp`, `objective-c`.
    pub id: &'static str,
    pub name: &'static str,
    pub kind: LanguageKind,
    /// Lower-case, without the dot. Compound extensions (`blade.php`) win
    /// over their last part.
    pub extensions: &'static [&'static str],
    /// Whole file names, compared without case: `Makefile`, `Gemfile`.
    pub filenames: &'static [&'static str],
    /// Programs named on a `#!` line: `python3` matches `python`.
    pub interpreters: &'static [&'static str],
}

macro_rules! languages {
    ($( $id:literal $name:literal $kind:ident [$($ext:literal),*] [$($file:literal),*] [$($int:literal),*] ;)*) => {
        &[ $( LanguageInfo {
            id: $id,
            name: $name,
            kind: LanguageKind::$kind,
            extensions: &[$($ext),*],
            filenames: &[$($file),*],
            interpreters: &[$($int),*],
        }, )* ]
    };
}

/// The id of [`UNKNOWN`]: a text file whose language the table does not name.
pub const UNKNOWN_ID: &str = "unknown";

/// The entry for text files no other entry matches.
pub static UNKNOWN: LanguageInfo = LanguageInfo {
    id: UNKNOWN_ID,
    name: "Unknown",
    kind: LanguageKind::Programming,
    extensions: &[],
    filenames: &[],
    interpreters: &[],
};

/// Every language in the table, the four the syntax-tree scanner parses
/// first. Each extension, file name and id appears once (a test checks).
pub static LANGUAGES: &[LanguageInfo] = languages! {
    // Parsed by the syntax-tree scanner.
    "typescript" "TypeScript" Programming ["ts", "mts", "cts"] [] ["ts-node", "tsx"];
    "tsx" "TSX" Programming ["tsx"] [] [];
    "javascript" "JavaScript" Programming ["js", "mjs", "cjs", "jsx"] ["Jakefile"] ["node", "nodejs", "deno", "bun", "qjs"];
    "python" "Python" Programming ["py", "pyi", "pyw", "rpy", "gyp", "bzlmod"] ["SConstruct", "SConscript", "wscript"] ["python", "pypy", "uv", "python-config"];

    // Systems and compiled languages.
    "c" "C" Programming ["c", "h", "idc"] [] ["tcc"];
    "cpp" "C++" Programming ["cpp", "cc", "cxx", "c++", "hpp", "hh", "hxx", "h++", "ipp", "tpp", "inl", "ixx", "cppm"] [] [];
    "csharp" "C#" Programming ["cs", "csx", "cake"] [] ["dotnet-script"];
    "fsharp" "F#" Programming ["fs", "fsi", "fsx"] [] [];
    "vbnet" "Visual Basic .NET" Programming ["vb"] [] [];
    "vbscript" "VBScript" Programming ["vbs"] [] ["cscript", "wscript"];
    "vba" "VBA" Programming ["bas", "vba"] [] [];
    "java" "Java" Programming ["java", "jav", "jsh"] [] ["jshell"];
    "kotlin" "Kotlin" Programming ["kt", "kts", "ktm"] [] ["kotlin", "kotlinc"];
    "scala" "Scala" Programming ["scala", "sc", "sbt", "mill"] [] ["scala", "amm", "scala-cli"];
    "groovy" "Groovy" Programming ["groovy", "gvy", "gy", "gsh", "gradle", "grt", "gtpl"] ["Jenkinsfile"] ["groovy"];
    "clojure" "Clojure" Programming ["clj", "cljs", "cljc", "cljr", "boot"] [] ["clojure", "bb", "planck", "lumo"];
    "go" "Go" Programming ["go"] [] ["gorun"];
    "go-module" "Go module" Config [] ["go.mod", "go.work"] [];
    "rust" "Rust" Programming ["rs"] [] ["rust-script", "run-cargo-script"];
    "swift" "Swift" Programming ["swift"] [] ["swift"];
    "objective-c" "Objective-C" Programming ["m"] [] [];
    "objective-cpp" "Objective-C++" Programming ["mm"] [] [];
    "dart" "Dart" Programming ["dart"] [] ["dart"];
    "zig" "Zig" Programming ["zig", "zon"] [] [];
    "nim" "Nim" Programming ["nim", "nims", "nimble"] [] ["nim"];
    "d" "D" Programming ["d", "di"] [] ["rdmd"];
    "odin" "Odin" Programming ["odin"] [] [];
    "v" "V" Programming ["vsh", "vv"] [] [];
    "jai" "Jai" Programming ["jai"] [] [];
    "carbon" "Carbon" Programming ["carbon"] [] [];
    "mojo" "Mojo" Programming ["mojo"] [] ["mojo"];
    "hare" "Hare" Programming ["ha"] [] [];
    "c3" "C3" Programming ["c3", "c3i"] [] [];
    "vala" "Vala" Programming ["vala", "vapi"] [] ["vala"];
    "crystal" "Crystal" Programming ["cr"] [] ["crystal"];
    "pascal" "Pascal" Programming ["pas", "dpr", "lpr", "dpk", "pascal"] [] ["instantfpc"];
    "ada" "Ada" Programming ["adb", "ads", "ada", "gpr"] [] [];
    "fortran" "Fortran" Programming ["f", "for", "f77", "f90", "f95", "f03", "f08", "f18", "fpp", "ftn"] [] [];
    "cobol" "COBOL" Programming ["cob", "cbl", "cpy", "ccp", "cobol"] [] [];
    "pli" "PL/I" Programming ["pli", "pl1"] [] [];
    "rpg" "RPG" Programming ["rpgle", "sqlrpgle", "rpg", "clle"] [] [];
    "jcl" "JCL" Programming ["jcl"] [] [];
    "rexx" "REXX" Programming ["rexx", "rexx2"] [] ["rexx", "regina"];
    "abap" "ABAP" Programming ["abap"] [] [];
    "apex" "Apex" Programming ["cls", "trigger", "apex"] [] [];
    "visualforce" "Visualforce" Markup ["page"] [] [];
    "al" "AL" Programming ["al"] [] [];
    "xpp" "X++" Programming ["xpp"] [] [];
    "1c-enterprise" "1C:Enterprise" Programming ["bsl", "os"] [] [];
    "foxpro" "Visual FoxPro" Programming ["prg", "fxp"] [] [];
    "eiffel" "Eiffel" Programming ["e"] [] [];
    "smalltalk" "Smalltalk" Programming ["st"] [] ["gst", "pharo"];
    "haxe" "Haxe" Programming ["hx", "hxsl"] [] [];
    "actionscript" "ActionScript" Programming ["as"] [] [];
    "ballerina" "Ballerina" Programming ["bal"] [] [];
    "ceylon" "Ceylon" Programming ["ceylon"] [] [];
    "chapel" "Chapel" Programming ["chpl"] [] [];
    "pony" "Pony" Programming ["pony"] [] [];
    "xtend" "Xtend" Programming ["xtend"] [] [];
    "processing" "Processing" Programming ["pde"] [] [];
    "arduino" "Arduino" Programming ["ino"] [] [];
    "qml" "QML" Programming ["qml", "qbs"] [] [];
    "gdscript" "GDScript" Programming ["gd"] [] [];
    "smali" "Smali" Programming ["smali"] [] [];
    "assembly" "Assembly" Programming ["asm", "s", "nasm", "a51"] [] [];
    "llvm" "LLVM IR" Programming ["ll"] [] [];
    "webassembly" "WebAssembly text" Programming ["wat", "wast"] [] [];
    "cuda" "CUDA" Programming ["cu", "cuh"] [] [];
    "opencl" "OpenCL" Programming ["cl", "opencl"] [] [];
    "glsl" "GLSL" Programming ["glsl", "vert", "frag", "geom", "comp", "tesc", "tese", "fsh"] [] [];
    "hlsl" "HLSL" Programming ["hlsl", "fx", "fxh", "hlsli"] [] [];
    "wgsl" "WGSL" Programming ["wgsl"] [] [];
    "metal" "Metal" Programming ["metal"] [] [];
    "verilog" "Verilog" Programming ["v", "vh"] [] [];
    "systemverilog" "SystemVerilog" Programming ["sv", "svh"] [] [];
    "vhdl" "VHDL" Programming ["vhd", "vhdl"] [] [];
    "solidity" "Solidity" Programming ["sol"] [] [];
    "vyper" "Vyper" Programming ["vy"] [] [];
    "move" "Move" Programming ["move"] [] [];
    "cairo" "Cairo" Programming ["cairo"] [] [];
    "clarity" "Clarity" Programming ["clar"] [] [];

    // Scripting languages.
    "ruby" "Ruby" Programming ["rb", "rbw", "rake", "gemspec", "ru", "rbi", "jbuilder", "podspec", "rabl", "thor"] ["Rakefile", "Gemfile", "Guardfile", "Podfile", "Fastfile", "Brewfile", "Vagrantfile", "Capfile", "Dangerfile", "Appfile", "Matchfile", "Berksfile", "Thorfile", "Steepfile"] ["ruby", "jruby", "rbx", "macruby", "truffleruby"];
    "php" "PHP" Programming ["php", "phtml", "php3", "php4", "php5", "php7", "php8", "phps", "phpt", "ctp"] [] ["php"];
    "hack" "Hack" Programming ["hack", "hhi"] [] ["hhvm"];
    "perl" "Perl" Programming ["pl", "pm", "psgi", "cgi", "plx", "al-perl"] ["cpanfile", "Makefile.PL"] ["perl", "cperl"];
    "raku" "Raku" Programming ["raku", "rakumod", "rakutest", "p6", "pm6", "pl6", "nqp"] [] ["raku", "perl6", "rakudo"];
    "lua" "Lua" Programming ["lua", "rockspec", "wlua"] [] ["lua", "luajit"];
    "luau" "Luau" Programming ["luau"] [] ["luau"];
    "moonscript" "MoonScript" Programming ["moon"] [] ["moon"];
    "teal" "Teal" Programming ["tl"] [] [];
    "fennel" "Fennel" Programming ["fnl"] [] ["fennel"];
    "tcl" "Tcl" Programming ["tcl", "tk", "itcl", "tm", "exp"] [] ["tclsh", "wish", "expect"];
    "r" "R" Programming ["r", "rd", "rsx"] [".Rprofile"] ["rscript", "r"];
    "julia" "Julia" Programming ["jl"] [] ["julia"];
    "matlab" "MATLAB" Programming ["matlab"] [] [];
    "wolfram" "Wolfram Language" Programming ["wl", "wls", "wlt", "mt"] [] ["wolframscript"];
    "sas" "SAS" Programming ["sas"] [] [];
    "stata" "Stata" Programming ["do", "ado", "doh", "ihlp", "mata"] [] [];
    "gnuplot" "Gnuplot" Programming ["gp", "gnuplot", "gnu", "plt"] [] ["gnuplot"];
    "coffeescript" "CoffeeScript" Programming ["coffee", "cjsx", "iced", "cson"] ["Cakefile"] ["coffee"];
    "livescript" "LiveScript" Programming ["ls"] ["Slakefile"] ["lsc"];
    "applescript" "AppleScript" Programming ["applescript"] [] ["osascript"];
    "autohotkey" "AutoHotkey" Programming ["ahk", "ahkl"] [] [];
    "autoit" "AutoIt" Programming ["au3"] [] [];
    "squirrel" "Squirrel" Programming ["nut"] [] [];
    "wren" "Wren" Programming ["wren"] [] [];
    "janet" "Janet" Programming ["janet", "jdn"] [] ["janet"];
    "io" "Io" Programming ["io"] [] ["io"];
    "red" "Red" Programming ["red", "reds"] [] [];
    "rebol" "Rebol" Programming ["reb", "rebol", "r2", "r3"] [] ["rebol"];
    "elvish" "Elvish" Programming ["elv"] [] ["elvish"];
    "brainfuck" "Brainfuck" Programming ["bf", "b"] [] [];
    "jq" "jq" Programming ["jq"] [] ["jq"];
    "awk" "Awk" Programming ["awk", "gawk", "mawk", "nawk", "auk"] [] ["awk", "gawk", "mawk", "nawk", "busybox-awk"];
    "sed" "sed" Programming ["sed"] [] ["sed", "gsed", "ssed"];
    "vim-script" "Vim script" Programming ["vim", "vimrc", "vmb"] [".vimrc", "_vimrc", ".gvimrc", ".exrc"] ["vim"];
    "emacs-lisp" "Emacs Lisp" Programming ["el"] [".emacs", ".spacemacs", ".abbrev_defs"] [];

    // Shells and build scripts.
    "shell" "Shell" Programming ["sh", "bash", "zsh", "ksh", "mksh", "bats", "command", "tmux", "ebuild", "eclass"] [".bashrc", ".bash_profile", ".bash_logout", ".bash_aliases", ".zshrc", ".zshenv", ".zprofile", ".zlogin", ".profile", ".kshrc", "PKGBUILD", "APKBUILD", "configure", "gradlew"] ["sh", "bash", "zsh", "ksh", "dash", "ash", "mksh", "pdksh", "rc", "busybox"];
    "fish" "fish" Programming ["fish"] [] ["fish"];
    "nushell" "Nushell" Programming ["nu"] [] ["nu"];
    "xonsh" "Xonsh" Programming ["xsh", "xonshrc"] [".xonshrc"] ["xonsh"];
    "powershell" "PowerShell" Programming ["ps1", "psm1", "psd1", "ps1xml"] [] ["pwsh", "powershell"];
    "batch" "Batchfile" Programming ["bat", "cmd"] [] [];
    "make" "Makefile" Programming ["mk", "mak", "make", "mkfile"] ["Makefile", "GNUmakefile", "BSDmakefile", "Kbuild", "Makefile.am", "Makefile.in", "Makefile.inc"] ["make", "gmake"];
    "cmake" "CMake" Programming ["cmake"] ["CMakeLists.txt"] [];
    "just" "Just" Programming ["just"] ["justfile", ".justfile"] ["just"];
    "meson" "Meson" Programming [] ["meson.build", "meson_options.txt", "meson.options"] [];
    "ninja" "Ninja" Config ["ninja"] [] [];
    "gn" "GN" Programming ["gn", "gni"] [".gn"] [];
    "starlark" "Starlark" Programming ["bzl", "star", "bazel", "bck"] ["BUILD", "BUILD.bazel", "WORKSPACE", "WORKSPACE.bazel", "MODULE.bazel", "Tiltfile", "BUCK"] [];
    "bitbake" "BitBake" Programming ["bb", "bbappend", "bbclass"] [] [];
    "nsis" "NSIS" Programming ["nsi", "nsh"] [] [];
    "inno-setup" "Inno Setup" Programming ["iss", "isl"] [] [];
    "dockerfile" "Dockerfile" Config ["dockerfile", "containerfile"] ["Dockerfile", "Containerfile"] [];
    "nix" "Nix" Programming ["nix"] [] [];

    // Functional and logic languages.
    "haskell" "Haskell" Programming ["hs", "lhs", "hs-boot", "hsc"] [] ["runhaskell", "runghc", "stack"];
    "elm" "Elm" Programming ["elm"] [] [];
    "purescript" "PureScript" Programming ["purs"] [] [];
    "ocaml" "OCaml" Programming ["ml", "mli", "mll", "mly", "eliom", "eliomi"] [] ["ocaml", "ocamlrun", "ocamlscript"];
    "reason" "Reason" Programming ["re", "rei"] [] [];
    "rescript" "ReScript" Programming ["res", "resi"] [] [];
    "standard-ml" "Standard ML" Programming ["sml", "sig", "fun"] [] [];
    "elixir" "Elixir" Programming ["ex", "exs", "heex", "leex"] [] ["elixir"];
    "erlang" "Erlang" Programming ["erl", "hrl", "escript", "xrl", "yrl", "app.src"] ["rebar.config", "rebar.config.script", "sys.config"] ["escript"];
    "gleam" "Gleam" Programming ["gleam"] [] [];
    "lfe" "LFE" Programming ["lfe"] [] [];
    "common-lisp" "Common Lisp" Programming ["lisp", "lsp", "asd", "ny"] [] ["sbcl", "clisp", "ecl", "ccl"];
    "scheme" "Scheme" Programming ["scm", "ss", "sps", "sld", "chez"] [] ["guile", "csi", "chicken", "gosh", "chibi-scheme"];
    "racket" "Racket" Programming ["rkt", "rktl", "rktd", "scrbl"] [] ["racket"];
    "hy" "Hy" Programming ["hy"] [] ["hy"];
    "idris" "Idris" Programming ["idr", "lidr"] [] [];
    "agda" "Agda" Programming ["agda", "lagda"] [] [];
    "lean" "Lean" Programming ["lean"] [] [];
    "fstar" "F*" Programming ["fst", "fsti"] [] [];
    "dafny" "Dafny" Programming ["dfy"] [] [];
    "isabelle" "Isabelle" Programming ["thy"] [] [];
    "tla" "TLA+" Programming ["tla"] [] [];
    "alloy" "Alloy" Programming ["als"] [] [];
    "koka" "Koka" Programming ["kk"] [] [];
    "grain" "Grain" Programming ["gr"] [] [];
    "roc" "Roc" Programming ["roc"] [] [];
    "futhark" "Futhark" Programming ["fut"] [] [];
    "prolog" "Prolog" Programming ["pro", "prolog", "yap"] [] ["swipl", "yap", "gprolog"];
    "logtalk" "Logtalk" Programming ["lgt", "logtalk"] [] [];
    "mercury" "Mercury" Programming ["moo"] [] [];
    "apl" "APL" Programming ["apl", "dyalog", "apla", "aplf", "aplo", "apln"] [] ["apl", "dyalog"];
    "j" "J" Programming ["ijs"] [] ["jconsole"];
    "q" "q" Programming ["q"] [] [];
    "forth" "Forth" Programming ["fth", "4th", "forth", "frt"] [] ["gforth"];
    "factor" "Factor" Programming ["factor"] [] [];

    // Query, API and schema languages.
    "sql" "SQL" Programming ["sql", "ddl", "dml", "pgsql", "psql", "mysql", "cql", "hql", "prc", "udf"] [] [];
    "plsql" "PL/SQL" Programming ["pls", "pck", "pkb", "pks", "plb", "plsql", "fnc"] [] [];
    "graphql" "GraphQL" Programming ["graphql", "gql", "graphqls"] [] [];
    "sparql" "SPARQL" Programming ["sparql", "rq"] [] [];
    "cypher" "Cypher" Programming ["cypher", "cyp"] [] [];
    "kusto" "Kusto Query Language" Programming ["kql", "csl"] [] [];
    "xquery" "XQuery" Programming ["xq", "xquery", "xqy", "xql", "xqm"] [] [];
    "promql" "PromQL" Programming ["promql"] [] [];
    "protobuf" "Protocol Buffers" Config ["proto", "textproto", "pbtxt"] [] [];
    "thrift" "Thrift" Config ["thrift"] [] [];
    "avro-idl" "Avro IDL" Config ["avdl"] [] [];
    "capnp" "Cap'n Proto" Config ["capnp"] [] [];
    "smithy" "Smithy" Config ["smithy"] [] [];
    "typespec" "TypeSpec" Config ["tsp"] [] [];
    "prisma" "Prisma" Config ["prisma"] [] [];
    "edgeql" "EdgeQL" Programming ["edgeql", "esdl"] [] [];

    // Web components, templates and styles.
    "vue" "Vue" Programming ["vue"] [] [];
    "svelte" "Svelte" Programming ["svelte"] [] [];
    "astro" "Astro" Programming ["astro"] [] [];
    "marko" "Marko" Programming ["marko"] [] [];
    "riot" "Riot" Programming ["riot"] [] [];
    "imba" "Imba" Programming ["imba"] [] [];
    "html" "HTML" Markup ["html", "htm", "xhtml", "shtml", "inc.html"] [] [];
    "css" "CSS" Markup ["css"] [] [];
    "scss" "SCSS" Markup ["scss"] [] [];
    "sass" "Sass" Markup ["sass"] [] [];
    "less" "Less" Markup ["less"] [] [];
    "stylus" "Stylus" Markup ["styl", "stylus"] [] [];
    "postcss" "PostCSS" Markup ["pcss", "postcss"] [] [];
    "erb" "ERB" Markup ["erb", "rhtml"] [] [];
    "haml" "Haml" Markup ["haml"] [] [];
    "slim" "Slim" Markup ["slim"] [] [];
    "jinja" "Jinja" Markup ["jinja", "jinja2", "j2", "jinja-html"] [] [];
    "liquid" "Liquid" Markup ["liquid"] [] [];
    "handlebars" "Handlebars" Markup ["hbs", "handlebars"] [] [];
    "mustache" "Mustache" Markup ["mustache"] [] [];
    "ejs" "EJS" Markup ["ejs"] [] [];
    "pug" "Pug" Markup ["pug", "jade"] [] [];
    "nunjucks" "Nunjucks" Markup ["njk", "nunjucks"] [] [];
    "twig" "Twig" Markup ["twig"] [] [];
    "blade" "Blade" Markup ["blade.php"] [] [];
    "smarty" "Smarty" Markup ["tpl", "smarty"] [] [];
    "go-template" "Go template" Markup ["tmpl", "gotmpl", "gohtml", "gotxt"] [] [];
    "templ" "templ" Programming ["templ"] [] [];
    "jsp" "JSP" Markup ["jsp", "jspx", "jspf", "tag"] [] [];
    "asp" "ASP" Markup ["asp", "asax", "ascx", "ashx", "asmx", "aspx", "axd"] [] [];
    "razor" "Razor" Markup ["cshtml", "razor", "vbhtml"] [] [];
    "velocity" "Velocity" Markup ["vm", "vtl"] [] [];
    "freemarker" "FreeMarker" Markup ["ftl", "ftlh", "ftlx"] [] [];
    "thymeleaf" "Thymeleaf" Markup ["th.html"] [] [];
    "xslt" "XSLT" Markup ["xsl", "xslt"] [] [];
    "svg" "SVG" Data ["svg"] [] [];

    // Configuration and infrastructure.
    "yaml" "YAML" Config ["yaml", "yml", "reek", "rviz", "syntax"] [".clang-format", ".clang-tidy", ".gemrc", "glide.lock", "CITATION.cff"] [];
    "toml" "TOML" Config ["toml"] ["Pipfile", "poetry.toml", "Cargo.toml.orig"] [];
    "ini" "INI" Config ["ini", "cfg", "cnf", "prefs", "conf", "dof", "lektorproject"] [".editorconfig", ".gitconfig", "setup.cfg", "tox.ini", ".flake8", ".pylintrc"] [];
    "java-properties" "Java properties" Config ["properties"] [] [];
    "hcl" "HCL" Config ["hcl", "tf", "nomad", "workflow"] [".terraformrc", "terraform.rc"] [];
    "bicep" "Bicep" Config ["bicep", "bicepparam"] [] [];
    "puppet" "Puppet" Config ["pp"] ["Modulefile"] [];
    "saltstack" "SaltStack" Config ["sls"] [] [];
    "jsonnet" "Jsonnet" Config ["jsonnet", "libsonnet"] [] [];
    "cue" "CUE" Config ["cue"] [] [];
    "dhall" "Dhall" Config ["dhall"] [] [];
    "pkl" "Pkl" Config ["pkl"] [] [];
    "kdl" "KDL" Config ["kdl"] [] [];
    "nginx" "Nginx config" Config ["nginxconf", "vhost"] ["nginx.conf"] [];
    "apache-conf" "Apache config" Config ["apacheconf"] [".htaccess", "apache2.conf", "httpd.conf"] [];
    "caddyfile" "Caddyfile" Config ["caddyfile"] ["Caddyfile"] [];
    "procfile" "Procfile" Config [] ["Procfile"] [];
    "systemd" "systemd unit" Config ["service", "socket", "timer", "mount"] [] [];
    "git-config" "Git config" Config [] [".gitmodules", ".gitattributes", ".gitignore", ".dockerignore", ".npmignore"] [];

    // Data, lockfiles and notebooks.
    "json" "JSON" Data ["json", "jsonc", "json5", "jsonl", "ndjson", "geojson", "webmanifest", "har", "avsc", "jsonld"] [".babelrc", ".eslintrc", ".prettierrc", ".swcrc"] [];
    "jupyter" "Jupyter Notebook" Programming ["ipynb"] [] [];
    "xml" "XML" Data ["xml", "xsd", "plist", "csproj", "vbproj", "fsproj", "vcxproj", "props", "targets", "nuspec", "resx", "xaml", "wsdl", "pom", "rss", "atom", "storyboard", "xib"] ["pom.xml", "web.config", "app.config"] [];
    "csv" "CSV" Data ["csv", "tsv", "psv"] [] [];
    "edn" "edn" Data ["edn"] [] [];
    "lockfile" "Lockfile" Data ["lock", "lockb"] ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock", "Gemfile.lock", "poetry.lock", "composer.lock", "Pipfile.lock", "go.sum", "mix.lock", "pubspec.lock", "Podfile.lock", "packages.lock.json", "flake.lock", "deno.lock", "uv.lock", "gradle.lockfile", "Package.resolved", "npm-shrinkwrap.json", "bun.lock", "Manifest.toml", "renv.lock", "conda-lock.yml"] [];
    "diff" "Diff" Data ["diff", "patch", "rej"] [] [];
    "sqlite" "SQLite database" Data ["sqlite", "sqlite3", "db"] [] [];

    // Documentation.
    "markdown" "Markdown" Prose ["md", "markdown", "mdown", "mkd", "mkdn", "mdwn", "ronn", "workbook"] ["README", "CHANGELOG", "CONTRIBUTING"] [];
    "mdx" "MDX" Markup ["mdx"] [] [];
    "rmarkdown" "R Markdown" Prose ["rmd", "qmd"] [] [];
    "restructuredtext" "reStructuredText" Prose ["rst", "rest"] [] [];
    "asciidoc" "AsciiDoc" Prose ["adoc", "asciidoc", "asc"] [] [];
    "org" "Org" Prose ["org"] [] [];
    "tex" "TeX" Prose ["tex", "sty", "ltx", "cls-tex", "bib", "bbx", "cbx", "dtx", "ins"] [] [];
    "roff" "Roff" Prose ["roff", "man", "mdoc", "me", "ms", "nroff", "troff", "tmac"] [] [];
    "pod" "Pod" Prose ["pod"] [] [];
    "text" "Text" Prose ["txt", "text", "nfo"] ["LICENSE", "LICENCE", "COPYING", "NOTICE", "AUTHORS", "CODEOWNERS", "VERSION"] [];

    // Never sent to a model.
    "dotenv" "Environment file" Secret ["env"] [".env", ".env.local", ".env.development", ".env.production", ".env.test", ".env.staging", ".envrc", ".envrc.local", ".flaskenv"] [];
    "secret" "Key or credential" Secret ["pem", "key", "crt", "cer", "der", "p12", "pfx", "jks", "jceks", "bks", "pkcs12", "pk8", "keystore", "p8", "ppk", "gpg", "asc-key", "kdb", "kdbx", "ovpn", "age", "tfstate", "tfvars", "vault-token"] [".npmrc", ".pypirc", ".netrc", "_netrc", ".git-credentials", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "credentials", "credentials.json", "service-account.json", ".htpasswd", "kubeconfig", ".dockercfg", "terraform.tfstate", "terraform.tfstate.backup", ".pgpass", ".s3cfg", ".my.cnf", "my.cnf", ".boto", ".dockerconfigjson", "secrets.yml", "secrets.yaml", "secrets.json", "secrets.toml"] [];
};

/// Other names people use for a language, mapped to its id.
static ALIASES: &[(&str, &str)] = &[
    ("ts", "typescript"),
    ("js", "javascript"),
    ("node", "javascript"),
    ("nodejs", "javascript"),
    ("node.js", "javascript"),
    ("ecmascript", "javascript"),
    ("py", "python"),
    ("python3", "python"),
    ("golang", "go"),
    ("c++", "cpp"),
    ("cplusplus", "cpp"),
    ("c#", "csharp"),
    ("cs", "csharp"),
    ("dotnet", "csharp"),
    ("f#", "fsharp"),
    ("vb", "vbnet"),
    ("vb.net", "vbnet"),
    ("visual-basic", "vbnet"),
    ("objc", "objective-c"),
    ("obj-c", "objective-c"),
    ("objective-c++", "objective-cpp"),
    ("objc++", "objective-cpp"),
    ("rb", "ruby"),
    ("rs", "rust"),
    ("kt", "kotlin"),
    ("bash", "shell"),
    ("sh", "shell"),
    ("zsh", "shell"),
    ("shellscript", "shell"),
    ("pwsh", "powershell"),
    ("ps1", "powershell"),
    ("bat", "batch"),
    ("terraform", "hcl"),
    ("tf", "hcl"),
    ("makefile", "make"),
    ("docker", "dockerfile"),
    ("yml", "yaml"),
    ("md", "markdown"),
    ("elisp", "emacs-lisp"),
    ("lisp", "common-lisp"),
    ("perl6", "raku"),
    ("sml", "standard-ml"),
    ("delphi", "pascal"),
    ("object-pascal", "pascal"),
    ("mathematica", "wolfram"),
    ("wolfram-language", "wolfram"),
    ("tsql", "sql"),
    ("t-sql", "sql"),
    ("postgresql", "sql"),
    ("mysql", "sql"),
    ("gql", "graphql"),
    ("proto", "protobuf"),
    ("protocol-buffers", "protobuf"),
    ("asm", "assembly"),
    ("wasm", "webassembly"),
    ("salesforce-apex", "apex"),
    ("vimscript", "vim-script"),
    ("viml", "vim-script"),
    ("ipython", "jupyter"),
    ("notebook", "jupyter"),
    ("hcl2", "hcl"),
    ("cobol85", "cobol"),
    ("fortran90", "fortran"),
    ("sass-scss", "scss"),
    ("html5", "html"),
];

static BY_ID: LazyLock<HashMap<&'static str, &'static LanguageInfo>> = LazyLock::new(|| {
    LANGUAGES
        .iter()
        .chain(std::iter::once(&UNKNOWN))
        .map(|l| (l.id, l))
        .collect()
});

static BY_EXTENSION: LazyLock<HashMap<&'static str, &'static LanguageInfo>> = LazyLock::new(|| {
    let mut map = HashMap::new();
    for language in LANGUAGES {
        for ext in language.extensions {
            map.entry(*ext).or_insert(language);
        }
    }
    map
});

static BY_FILENAME: LazyLock<HashMap<String, &'static LanguageInfo>> = LazyLock::new(|| {
    let mut map = HashMap::new();
    for language in LANGUAGES {
        for name in language.filenames {
            map.entry(name.to_ascii_lowercase()).or_insert(language);
        }
    }
    map
});

static BY_INTERPRETER: LazyLock<HashMap<&'static str, &'static LanguageInfo>> =
    LazyLock::new(|| {
        let mut map = HashMap::new();
        for language in LANGUAGES {
            for program in language.interpreters {
                map.entry(*program).or_insert(language);
            }
        }
        map
    });

/// Every language in the table (not [`UNKNOWN`]).
pub fn all() -> &'static [LanguageInfo] {
    LANGUAGES
}

/// The language with this id, display name, alias or extension, in any
/// case: `go`, `Go`, `golang`, `C#` and `.kt` all resolve. `unknown`
/// resolves to [`UNKNOWN`].
pub fn by_name(name: &str) -> Option<&'static LanguageInfo> {
    by_id_or_name(name).or_else(|| {
        let lower = name.trim().to_ascii_lowercase();
        BY_EXTENSION
            .get(lower.strip_prefix('.').unwrap_or(&lower))
            .copied()
    })
}

/// Like [`by_name`], without the extension fallback: for names that come
/// from outside (a model's answer), where `tag` should not become JSP.
pub fn by_id_or_name(name: &str) -> Option<&'static LanguageInfo> {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let lower = lower.as_str();
    if let Some(info) = BY_ID.get(lower) {
        return Some(info);
    }
    if let Some((_, id)) = ALIASES.iter().find(|(alias, _)| *alias == lower) {
        return BY_ID.get(id).copied();
    }
    LANGUAGES
        .iter()
        .find(|l| l.name.eq_ignore_ascii_case(lower))
}

/// The language of the file at `path` (a repository-relative path; only the
/// file name counts), given its first bytes `head` for a `#!` line and for
/// telling Objective-C from MATLAB in `.m` files. In order: the whole file
/// name, the longest extension the table knows (`blade.php` before `php`),
/// then the `#!` interpreter. `None` when nothing matches: the caller may
/// still treat the file as text in an unknown language ([`UNKNOWN`]).
pub fn detect(path: &str, head: &[u8]) -> Option<&'static LanguageInfo> {
    // Private key headers always classify as Secret regardless of extension
    // (catches keys inside `.conf`, `.asc`, `.yaml`, or suffixed `id_ed25519_*`).
    if head_has_private_key(head) {
        return BY_ID.get("secret").copied();
    }
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let lower = name.to_ascii_lowercase();
    if let Some(info) = BY_FILENAME.get(&lower) {
        return Some(info);
    }
    // `.env*` files and suffixed SSH private key files (`id_ed25519_prod`, `id_rsa_ci`).
    if lower.starts_with(".env") {
        return BY_ID.get("dotenv").copied();
    }
    let is_pub = std::path::Path::new(&lower)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("pub"));
    if !is_pub
        && ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]
            .iter()
            .any(|p| lower.starts_with(p))
    {
        return BY_ID.get("secret").copied();
    }
    // Extensions, longest first. A leading dot names a hidden file, not an
    // extension (`.bashrc` is matched by name above).
    let body = lower.strip_prefix('.').unwrap_or(&lower);
    for (at, _) in body.match_indices('.') {
        let ext = &body[at + 1..];
        if ext == "m" {
            return Some(objective_c_or_matlab(head));
        }
        if let Some(info) = BY_EXTENSION.get(ext) {
            return Some(info);
        }
    }
    shebang(head)
}

/// True when `head` contains a PEM, `OpenSSH`, PGP, or `PuTTY` private key header.
fn head_has_private_key(head: &[u8]) -> bool {
    let slice = &head[..head.len().min(4096)];
    let text = String::from_utf8_lossy(slice);
    (text.contains("-----BEGIN ")
        && (text.contains("PRIVATE KEY-----") || text.contains("PGP PRIVATE KEY BLOCK-----")))
        || text.contains("PuTTY-User-Key-File-")
}

/// `.m` is Objective-C when the file imports, includes or declares an
/// Objective-C interface; MATLAB otherwise.
fn objective_c_or_matlab(head: &[u8]) -> &'static LanguageInfo {
    let text = String::from_utf8_lossy(&head[..head.len().min(4096)]);
    let objc = [
        "#import",
        "#include",
        "@interface",
        "@implementation",
        "@protocol",
    ];
    let id = if objc.iter().any(|m| text.contains(m)) {
        "objective-c"
    } else {
        "matlab"
    };
    BY_ID[id]
}

/// The language a `#!` first line names: `#!/usr/bin/env python3 -u` is
/// Python, `#!/bin/bash` is Shell.
fn shebang(head: &[u8]) -> Option<&'static LanguageInfo> {
    let line = head.strip_prefix(b"#!")?;
    let end = line.iter().position(|b| *b == b'\n').unwrap_or(line.len());
    let line = std::str::from_utf8(&line[..end]).ok()?;
    let mut words = line.split_whitespace();
    let mut program = words.next()?.rsplit('/').next()?;
    if program == "env" {
        program = words.find(|w| !w.starts_with('-') && !w.contains('='))?;
        program = program.rsplit('/').next()?;
    }
    let program = program.to_ascii_lowercase();
    if let Some(info) = BY_INTERPRETER.get(program.as_str()) {
        return Some(info);
    }
    // `python3.12`, `ruby2.7`, `perl5`: drop a trailing version.
    let bare = program.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '-');
    BY_INTERPRETER.get(bare).copied()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn ids_extensions_and_names_are_unique_and_lower_case() {
        let mut ids = HashSet::new();
        let mut exts = HashSet::new();
        let mut names = HashSet::new();
        for l in LANGUAGES {
            assert!(ids.insert(l.id), "id {} twice", l.id);
            assert_eq!(l.id, l.id.to_ascii_lowercase());
            assert_ne!(l.id, UNKNOWN_ID);
            for e in l.extensions {
                assert!(exts.insert(*e), "extension {e} twice");
                assert_eq!(*e, e.to_ascii_lowercase());
                assert!(!e.starts_with('.'));
            }
            for f in l.filenames {
                assert!(names.insert(f.to_ascii_lowercase()), "file name {f} twice");
            }
        }
        for (alias, id) in ALIASES {
            assert!(
                BY_ID.contains_key(id),
                "alias {alias} names unknown id {id}"
            );
        }
        assert!(LANGUAGES.len() >= 250, "{}", LANGUAGES.len());
    }

    #[test]
    fn detects_by_extension_name_and_shebang() {
        let id = |path: &str, head: &str| detect(path, head.as_bytes()).map(|l| l.id);
        assert_eq!(id("cmd/server/main.go", ""), Some("go"));
        assert_eq!(id("app/models/user.rb", ""), Some("ruby"));
        assert_eq!(id("src/Billing.CS", ""), Some("csharp"));
        assert_eq!(id("lib/pay.ex", ""), Some("elixir"));
        assert_eq!(id("Gemfile", ""), Some("ruby"));
        assert_eq!(id("services/Makefile", ""), Some("make"));
        assert_eq!(id("Dockerfile", ""), Some("dockerfile"));
        assert_eq!(id("go.mod", ""), Some("go-module"));
        assert_eq!(id("go.sum", ""), Some("lockfile"));
        assert_eq!(id("pnpm-lock.yaml", ""), Some("lockfile"));
        assert_eq!(id("deploy.yaml", ""), Some("yaml"));
        assert_eq!(id("resources/views/pay.blade.php", ""), Some("blade"));
        assert_eq!(id("pay.php", ""), Some("php"));
        assert_eq!(
            id("bin/deploy", "#!/usr/bin/env python3 -u\nprint(1)"),
            Some("python")
        );
        assert_eq!(id("bin/run", "#!/bin/bash\n"), Some("shell"));
        assert_eq!(id("bin/run", "#!/usr/bin/env ruby2.7\n"), Some("ruby"));
        assert_eq!(
            id("tools/x", "#!/usr/bin/env -S deno run\n"),
            Some("javascript")
        );
        assert_eq!(
            id("Pay.m", "#import <Foundation/Foundation.h>\n"),
            Some("objective-c")
        );
        assert_eq!(id("solve.m", "function y = f(x)\n"), Some("matlab"));
        assert_eq!(id(".bashrc", ""), Some("shell"));
        assert_eq!(id(".env.production", ""), Some("dotenv"));
        assert_eq!(id("certs/server.pem", ""), Some("secret"));
        assert_eq!(id("notes.zzz", ""), None);
        assert_eq!(id("LICENSE", ""), Some("text"));
        assert_eq!(id("no_extension", ""), None);
    }

    #[test]
    fn names_resolve_by_id_alias_display_name_and_extension() {
        assert_eq!(by_name("golang").map(|l| l.id), Some("go"));
        assert_eq!(by_name("C#").map(|l| l.id), Some("csharp"));
        assert_eq!(by_name("  Go ").map(|l| l.id), Some("go"));
        assert_eq!(by_name("Visual Basic .NET").map(|l| l.id), Some("vbnet"));
        assert_eq!(by_name(".kt").map(|l| l.id), Some("kotlin"));
        assert_eq!(by_name("unknown").map(|l| l.id), Some(UNKNOWN_ID));
        assert_eq!(by_name("zimbu"), None);
        assert_eq!(by_name(""), None);
    }

    #[test]
    fn kinds_parse() {
        assert_eq!(LanguageKind::parse("Config"), Some(LanguageKind::Config));
        assert_eq!(LanguageKind::parse("nope"), None);
        assert_eq!(
            by_name("dotenv").map(|l| l.kind),
            Some(LanguageKind::Secret)
        );
    }
}
