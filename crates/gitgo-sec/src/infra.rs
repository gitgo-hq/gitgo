//! Deterministic SQL migration safety and infrastructure config hardening rules.

use std::collections::HashSet;

use crate::{Finding, Severity};

/// Scan SQL migrations and infrastructure config files (`Dockerfile`,
/// `Containerfile`, `*.service`, `Caddyfile`, `*.nft`) for operational and
/// security hazards.
pub fn scan_content(path: &str, content: &str) -> Vec<Finding> {
    let norm = path.replace('\\', "/");
    let lower_path = norm.to_ascii_lowercase();
    let base = norm.rsplit('/').next().unwrap_or(&norm);
    let lower_base = base.to_ascii_lowercase();

    let ext_is = |want: &str| {
        std::path::Path::new(&lower_base)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case(want))
    };

    if ext_is("sql")
        && (lower_path.contains("/migrations/")
            || lower_path.starts_with("migrations/")
            || lower_path.contains("/migrations-cloud/")
            || lower_path.starts_with("migrations-cloud/"))
    {
        return scan_sql_migration(path, content);
    }

    if matches!(lower_base.as_str(), "dockerfile" | "containerfile")
        || lower_base.starts_with("dockerfile.")
        || lower_base.starts_with("containerfile.")
        || ext_is("dockerfile")
        || ext_is("containerfile")
    {
        return scan_dockerfile(path, content);
    }

    if lower_base == "caddyfile" || ext_is("caddyfile") {
        return scan_caddyfile(path, content);
    }

    if ext_is("service") {
        return scan_systemd_unit(path, content);
    }

    if ext_is("nft") {
        return scan_nftables(path, content);
    }

    Vec::new()
}

/// Match a PostgreSQL dollar-quote delimiter (`$$` or `$tag$`) at `bytes[i..]`.
fn sql_dollar_tag(bytes: &[u8], i: usize) -> Option<&[u8]> {
    if bytes.get(i) != Some(&b'$') {
        return None;
    }
    if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
        return None;
    }
    if bytes.get(i + 1) == Some(&b'$') {
        return Some(&bytes[i..=i + 1]);
    }
    let first = *bytes.get(i + 1)?;
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }
    let mut j = i + 2;
    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
        j += 1;
    }
    (bytes.get(j) == Some(&b'$')).then(|| &bytes[i..=j])
}

/// Split SQL into statements while stripping `--` line comments, nested
/// `/* ... */` block comments, and keeping single-quoted (`'...'`, `E'...'`)
/// and PostgreSQL `$tag$...$tag$` dollar-quoted literals intact.
#[allow(
    clippy::too_many_lines,
    reason = "complete PostgreSQL lexical statement splitter (nested comments, E-strings, dollar quotes)"
)]
fn sql_statements(content: &str) -> Vec<(usize, String)> {
    let bytes = content.as_bytes();
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut stmt_line = 1usize;
    let mut line = 1usize;
    let mut i = 0usize;
    let mut block_comment_depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if block_comment_depth > 0 {
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                block_comment_depth += 1;
                i += 2;
            } else if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                block_comment_depth -= 1;
                i += 2;
                if block_comment_depth == 0 {
                    cur.push(' ');
                }
            } else {
                if b == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            continue;
        }
        // Line comment `--`
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            cur.push(' ');
            continue;
        }
        // Nested block comment `/* ... */`
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            block_comment_depth = 1;
            i += 2;
            continue;
        }
        // Dollar-quoted literal `$$...$$` or `$tag$...$tag$`
        if b == b'$'
            && let Some(tag) = sql_dollar_tag(bytes, i)
        {
            if cur.trim().is_empty() {
                stmt_line = line;
            }
            let tag_len = tag.len();
            i += tag_len;
            while i < bytes.len() {
                if bytes[i..].starts_with(tag) {
                    i += tag_len;
                    break;
                }
                if bytes[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            // Emit placeholder literal so semicolons/keywords inside dollar quotes never leak.
            cur.push_str("''");
            continue;
        }
        // Single-quoted string (`'...'` or PostgreSQL C-escape `E'...'`)
        if b == b'\'' {
            if cur.trim().is_empty() {
                stmt_line = line;
            }
            let c_escape = i > 0
                && matches!(bytes[i - 1], b'E' | b'e')
                && (i == 1 || !(bytes[i - 2].is_ascii_alphanumeric() || bytes[i - 2] == b'_'));
            cur.push('\'');
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\n' {
                    line += 1;
                }
                if c_escape && c == b'\\' {
                    cur.push('\\');
                    i += 1;
                    if i < bytes.len() {
                        if bytes[i] == b'\n' {
                            line += 1;
                        }
                        if let Some(ch) = content[i..].chars().next() {
                            cur.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                    continue;
                }
                if c == b'\'' {
                    cur.push('\'');
                    i += 1;
                    if bytes.get(i) == Some(&b'\'') {
                        cur.push('\'');
                        i += 1;
                        continue;
                    }
                    break;
                }
                if let Some(ch) = content[i..].chars().next() {
                    cur.push(ch);
                    i += ch.len_utf8();
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if b == b';' {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                out.push((stmt_line, trimmed.to_owned()));
            }
            cur.clear();
            i += 1;
            continue;
        }
        if b == b'\n' {
            line += 1;
            cur.push(' ');
            i += 1;
            continue;
        }
        if let Some(ch) = content[i..].chars().next() {
            if cur.trim().is_empty() && !ch.is_ascii_whitespace() {
                stmt_line = line;
            }
            cur.push(if ch.is_ascii_whitespace() { ' ' } else { ch });
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        out.push((stmt_line, trimmed.to_owned()));
    }
    out
}

/// Split `s` on commas that are outside parentheses and single-quoted SQL literals.
fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut in_quote = false;
    let mut iter = s.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        if in_quote {
            if ch == '\'' {
                if iter.peek().is_some_and(|(_, next)| *next == '\'') {
                    iter.next();
                } else {
                    in_quote = false;
                }
            }
            continue;
        }
        match ch {
            '\'' => in_quote = true,
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&s[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    parts
}

fn collapse_ws_lower(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn strip_single_quoted_literals(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    let mut in_quote = false;
    while let Some(ch) = chars.next() {
        if in_quote {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                } else {
                    in_quote = false;
                    out.push(' ');
                }
            }
        } else if ch == '\'' {
            in_quote = true;
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

fn normalize_sql_table(raw: &str) -> String {
    raw.rsplit('.')
        .next()
        .unwrap_or(raw)
        .trim_matches('"')
        .to_owned()
}

/// Parses `ALTER TABLE [IF EXISTS] [ONLY] <table> <actions>` returning `(table_name, actions)`.
fn parse_alter_table(norm: &str) -> Option<(String, &str)> {
    let mut rest = norm.strip_prefix("alter table ")?.trim_start();
    if let Some(after) = rest.strip_prefix("if exists ") {
        rest = after.trim_start();
    }
    if let Some(after) = rest.strip_prefix("only ") {
        rest = after.trim_start();
    }
    let end = rest.find(char::is_whitespace)?;
    let tbl = normalize_sql_table(&rest[..end]);
    let actions = rest[end..].trim_start();
    (!tbl.is_empty()).then_some((tbl, actions))
}

/// Returns true if an `ADD [COLUMN]` clause specifies a column `DEFAULT` value
/// (ignoring single-quoted literals and FK actions like `ON DELETE SET DEFAULT`).
fn clause_has_column_default(clause: &str) -> bool {
    let stripped = strip_single_quoted_literals(clause);
    let tokens: Vec<&str> = stripped.split_whitespace().collect();
    for (idx, &tok) in tokens.iter().enumerate() {
        if tok == "default" {
            let preceded_by_set = idx > 0 && tokens[idx - 1] == "set";
            if !preceded_by_set {
                return true;
            }
        }
    }
    false
}

#[allow(
    clippy::too_many_lines,
    reason = "checks destructive DDL, locking ADD COLUMN NOT NULL, and per-table org_id RLS"
)]
fn scan_sql_migration(path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let stmts = sql_statements(content);

    // Collect every table that explicitly enables RLS in this migration.
    let mut rls_tables: HashSet<String> = HashSet::new();
    for (_, raw) in &stmts {
        let norm = collapse_ws_lower(raw);
        if let Some(rest) = norm.strip_prefix("select gitgo_rls_enable(")
            && let Some(tbl) = rest.split('\'').nth(1)
        {
            rls_tables.insert(normalize_sql_table(tbl));
        }
        if let Some((tbl, actions)) = parse_alter_table(&norm)
            && actions.contains("enable row level security")
        {
            rls_tables.insert(tbl);
        }
    }

    for (line, raw) in &stmts {
        let norm = collapse_ws_lower(raw);

        if norm.starts_with("truncate ") {
            findings.push(Finding {
                rule_code: "sec:sql_migration_safety".to_owned(),
                pattern_key: "sql_migration_safety".to_owned(),
                severity: Severity::Warn,
                path: path.to_owned(),
                line: *line,
                title: "Destructive TRUNCATE in SQL migration".to_owned(),
                detail: "TRUNCATE in a schema migration deletes live production rows and takes an ACCESS EXCLUSIVE lock.".to_owned(),
            });
        } else if norm.starts_with("drop table ") {
            findings.push(Finding {
                rule_code: "sec:sql_migration_safety".to_owned(),
                pattern_key: "sql_migration_safety".to_owned(),
                severity: Severity::Warn,
                path: path.to_owned(),
                line: *line,
                title: "Destructive DROP TABLE in SQL migration".to_owned(),
                detail: "DROP TABLE in a migration permanently discards data and breaks older app binaries during rolling deploys.".to_owned(),
            });
        }

        // Statement-level `ALTER TABLE ... ADD [COLUMN] ... NOT NULL` without `DEFAULT`
        // and `ALTER TABLE ... ADD [COLUMN] org_id` without RLS.
        if let Some((tbl, actions)) = parse_alter_table(&norm) {
            let mut reported_not_null = false;
            let mut reported_org_id_rls = false;
            for clause in split_top_level_commas(actions) {
                let ct = clause.trim_start();
                let clause_tokens: Vec<&str> = ct.split_whitespace().collect();
                let is_add_col = if clause_tokens.first() == Some(&"add") {
                    !matches!(
                        clause_tokens.get(1).copied(),
                        Some("constraint" | "primary" | "unique" | "foreign" | "check" | "exclude")
                    )
                } else {
                    false
                };
                if !is_add_col {
                    continue;
                }
                let col_name_idx = if clause_tokens.get(1) == Some(&"column") {
                    if clause_tokens.get(2..5) == Some(["if", "not", "exists"].as_slice()) {
                        5
                    } else {
                        2
                    }
                } else if clause_tokens.get(1..4) == Some(["if", "not", "exists"].as_slice()) {
                    4
                } else {
                    1
                };
                if !reported_org_id_rls
                    && clause_tokens
                        .get(col_name_idx)
                        .is_some_and(|c| c.trim_matches('"') == "org_id")
                    && !rls_tables.contains(&tbl)
                {
                    reported_org_id_rls = true;
                    findings.push(Finding {
                        rule_code: "sec:sql_migration_safety".to_owned(),
                        pattern_key: "sql_migration_safety".to_owned(),
                        severity: Severity::Block,
                        path: path.to_owned(),
                        line: *line,
                        title: "Org-scoped column added without row-level security".to_owned(),
                        detail: format!(
                            "Migration adds `org_id` to `{tbl}` without calling `gitgo_rls_enable('{tbl}')` or `ENABLE ROW LEVEL SECURITY`."
                        ),
                    });
                }
                let has_not_null = clause_tokens.windows(2).any(|w| w == ["not", "null"]);
                if !reported_not_null && has_not_null && !clause_has_column_default(ct) {
                    reported_not_null = true;
                    findings.push(Finding {
                        rule_code: "sec:sql_migration_safety".to_owned(),
                        pattern_key: "sql_migration_safety".to_owned(),
                        severity: Severity::Block,
                        path: path.to_owned(),
                        line: *line,
                        title: "Locking ADD COLUMN NOT NULL without DEFAULT".to_owned(),
                        detail: "Adding a NOT NULL column without a DEFAULT fails on non-empty tables and breaks zero-downtime deploys.".to_owned(),
                    });
                }
            }
        }

        // Per-table check: `CREATE [UNLOGGED] TABLE ... (..., org_id ...)` must enable RLS.
        if (norm.starts_with("create table ") || norm.starts_with("create unlogged table "))
            && let Some((table_name, body)) = parse_create_table(&norm)
            && has_org_id_column(body)
            && !rls_tables.contains(&table_name)
        {
            findings.push(Finding {
                rule_code: "sec:sql_migration_safety".to_owned(),
                pattern_key: "sql_migration_safety".to_owned(),
                severity: Severity::Block,
                path: path.to_owned(),
                line: *line,
                title: "Org-scoped table created without row-level security".to_owned(),
                detail: format!(
                    "Migration creates org-scoped table `{table_name}` without calling `gitgo_rls_enable('{table_name}')` or `ENABLE ROW LEVEL SECURITY`."
                ),
            });
        }
    }

    findings
}

fn parse_create_table(norm: &str) -> Option<(String, &str)> {
    let paren = norm.find('(')?;
    let header = &norm[..paren];
    let body = &norm[paren + 1..];
    let name = normalize_sql_table(header.split_whitespace().last()?);
    (!name.is_empty()).then_some((name, body))
}

fn has_org_id_column(body: &str) -> bool {
    split_top_level_commas(body).into_iter().any(|col| {
        let first = col
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches('"');
        first == "org_id"
    })
}

fn scan_dockerfile(path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut logical = String::new();
    let mut start_line = 1usize;

    let mut flush = |line_no: usize, stmt: &str| {
        let trimmed = stmt.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return;
        }
        let lower = collapse_ws_lower(trimmed);
        let pipes_shell = (lower.contains("curl ") || lower.contains("wget "))
            && (lower.contains("| sh")
                || lower.contains("| bash")
                || lower.contains("| dash")
                || lower.contains("|/bin/sh")
                || lower.contains("| /bin/sh")
                || lower.contains("| /bin/bash")
                || lower.contains("| /bin/dash")
                || lower.contains("| /usr/bin/env sh")
                || lower.contains("| /usr/bin/env bash")
                || lower.contains("| env sh")
                || lower.contains("| env bash")
                || lower.contains("| sudo sh")
                || lower.contains("| sudo bash")
                || lower.contains("|sh")
                || lower.contains("|bash")
                || lower.contains("sh <(curl")
                || lower.contains("sh <(wget")
                || lower.contains("bash <(curl")
                || lower.contains("bash <(wget"));
        if pipes_shell {
            findings.push(Finding {
                rule_code: "sec:infra_config".to_owned(),
                pattern_key: "infra_config".to_owned(),
                severity: Severity::Block,
                path: path.to_owned(),
                line: line_no,
                title: "Remote script piped directly to shell in Dockerfile".to_owned(),
                detail: "Piping curl/wget directly into sh/bash skips checksum verification and enables supply-chain compromise.".to_owned(),
            });
        }
        if lower.starts_with("add ") && (lower.contains(" http://") || lower.contains("\"http://"))
        {
            findings.push(Finding {
                rule_code: "sec:infra_config".to_owned(),
                pattern_key: "infra_config".to_owned(),
                severity: Severity::Block,
                path: path.to_owned(),
                line: line_no,
                title: "Cleartext HTTP ADD in Dockerfile".to_owned(),
                detail: "Fetching build assets over unencrypted `http://` allows MITM tampering."
                    .to_owned(),
            });
        }
    };

    for (idx, raw) in content.lines().enumerate() {
        let t = raw.trim();
        // Comments never continue onto the next line in Dockerfiles (even if ending in `\`).
        if t.starts_with('#') {
            continue;
        }
        if logical.is_empty() {
            start_line = idx + 1;
        }
        if let Some(cont) = t.strip_suffix('\\') {
            logical.push_str(cont);
            logical.push(' ');
        } else {
            logical.push_str(t);
            flush(start_line, &logical);
            logical.clear();
        }
    }
    if !logical.is_empty() {
        flush(start_line, &logical);
    }
    findings
}

fn scan_caddyfile(path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (idx, raw) in content.lines().enumerate() {
        let no_comment = raw.split('#').next().unwrap_or(raw).trim();
        if no_comment.is_empty() {
            continue;
        }
        let tokens: Vec<String> = no_comment
            .replace(['{', '}'], " ")
            .split_whitespace()
            .map(|t| t.trim_matches(['"', '\'']).to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        for w in tokens.windows(2) {
            if w[0] == "admin" {
                let addr = w[1]
                    .strip_prefix("tcp/")
                    .or_else(|| w[1].strip_prefix("tcp4/"))
                    .or_else(|| w[1].strip_prefix("tcp6/"))
                    .unwrap_or(w[1].as_str());
                if addr.starts_with("0.0.0.0")
                    || addr.starts_with("[::]")
                    || addr.starts_with("[::0]")
                    || addr.starts_with(':')
                {
                    findings.push(Finding {
                        rule_code: "sec:infra_config".to_owned(),
                        pattern_key: "infra_config".to_owned(),
                        severity: Severity::Block,
                        path: path.to_owned(),
                        line: idx + 1,
                        title: "Caddy admin API bound to all interfaces".to_owned(),
                        detail: "Binding Caddy's unauthenticated admin API to `0.0.0.0`, `[::]`, or `:port` exposes full proxy reconfiguration to the network.".to_owned(),
                    });
                }
            }
            if w[0] == "auto_https" && w[1] == "off" {
                findings.push(Finding {
                    rule_code: "sec:infra_config".to_owned(),
                    pattern_key: "infra_config".to_owned(),
                    severity: Severity::Warn,
                    path: path.to_owned(),
                    line: idx + 1,
                    title: "Caddy automatic HTTPS disabled".to_owned(),
                    detail: "`auto_https off` disables automatic TLS provisioning and HTTP-to-HTTPS redirects.".to_owned(),
                });
            }
        }
    }
    findings
}

fn scan_systemd_unit(path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut in_service = false;
    let mut has_service_section = false;
    let mut has_no_new_privs = false;
    let mut service_line = 1usize;

    for (idx, raw) in content.lines().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with('[') && lower.ends_with(']') {
            in_service = lower == "[service]";
            if in_service {
                has_service_section = true;
                service_line = idx + 1;
            }
            continue;
        }
        if in_service
            && let Some((k, v)) = lower.split_once('=')
            && k.trim() == "nonewprivileges"
        {
            match v.trim() {
                "yes" | "true" | "1" | "on" => has_no_new_privs = true,
                "no" | "false" | "0" | "off" => has_no_new_privs = false,
                _ => {}
            }
        }
    }

    if has_service_section && !has_no_new_privs {
        findings.push(Finding {
            rule_code: "sec:infra_config".to_owned(),
            pattern_key: "infra_config".to_owned(),
            severity: Severity::Warn,
            path: path.to_owned(),
            line: service_line,
            title: "systemd unit missing NoNewPrivileges=yes".to_owned(),
            detail: "Adding `NoNewPrivileges=yes` under `[Service]` blocks setuid/capability privilege escalation.".to_owned(),
        });
    }
    findings
}

fn scan_nftables(path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut depth = 0usize;
    let mut in_chain_depth: Option<usize> = None;
    let mut chain_input_accept_line: Option<usize> = None;
    let mut chain_has_drop_or_reject = false;

    for (idx, raw) in content.lines().enumerate() {
        let line_no = idx + 1;
        let lower = raw
            .split('#')
            .next()
            .unwrap_or(raw)
            .trim()
            .to_ascii_lowercase();
        if lower.is_empty() {
            continue;
        }
        let opens = lower.bytes().filter(|&b| b == b'{').count();
        let closes = lower.bytes().filter(|&b| b == b'}').count();

        if in_chain_depth.is_none() && lower.starts_with("chain ") && opens > 0 {
            in_chain_depth = Some(depth + 1);
            chain_input_accept_line = None;
            chain_has_drop_or_reject = false;
        }
        depth += opens;

        if in_chain_depth.is_some() {
            if lower.contains("hook input") && lower.contains("policy accept") {
                chain_input_accept_line = Some(line_no);
            }
            if lower
                .split_whitespace()
                .map(|t| t.trim_matches([';', '{', '}']))
                .any(|tok| matches!(tok, "drop" | "reject"))
            {
                chain_has_drop_or_reject = true;
            }
        }

        depth = depth.saturating_sub(closes);
        if let Some(cd) = in_chain_depth
            && depth < cd
        {
            if let Some(l) = chain_input_accept_line
                && !chain_has_drop_or_reject
            {
                findings.push(Finding {
                    rule_code: "sec:infra_config".to_owned(),
                    pattern_key: "infra_config".to_owned(),
                    severity: Severity::Warn,
                    path: path.to_owned(),
                    line: l,
                    title: "Permissive nftables input chain with no drop rules".to_owned(),
                    detail: "Input chain uses `policy accept` without any drop or reject rules."
                        .to_owned(),
                });
            }
            in_chain_depth = None;
            chain_input_accept_line = None;
            chain_has_drop_or_reject = false;
        }
    }
    if let Some(l) = chain_input_accept_line
        && !chain_has_drop_or_reject
    {
        findings.push(Finding {
            rule_code: "sec:infra_config".to_owned(),
            pattern_key: "infra_config".to_owned(),
            severity: Severity::Warn,
            path: path.to_owned(),
            line: l,
            title: "Permissive nftables input chain with no drop rules".to_owned(),
            detail: "Input chain uses `policy accept` without any drop or reject rules.".to_owned(),
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_unsafe_sql_migration_and_missing_per_table_rls() {
        let bad = "CREATE TABLE foo (id UUID PRIMARY KEY, org_id UUID NOT NULL);\n\
                   CREATE TABLE bar (id UUID PRIMARY KEY, org_id UUID NOT NULL);\n\
                   SELECT gitgo_rls_enable('foo');\n\
                   ALTER TABLE bar ADD COLUMN is_default BOOLEAN NOT NULL;\n";
        let hits = scan_content("crates/x/migrations/0009_foo.sql", bad);
        assert!(
            hits.iter().any(|h| h.title.contains("NOT NULL")),
            "{hits:?}"
        );
        assert!(
            hits.iter().any(|h| h.detail.contains("`bar`")),
            "second org table missing RLS must still be flagged: {hits:?}"
        );

        let good_multiline = "CREATE TABLE foo (id UUID PRIMARY KEY, org_id UUID NOT NULL);\n\
                              SELECT gitgo_rls_enable('foo');\n\
                              ALTER TABLE foo ADD COLUMN x TEXT NOT NULL\n\
                                  CHECK (x IN ('a', 'b')) DEFAULT 'a';\n\
                              -- UTF-8 comment: café\n\
                              ALTER TABLE foo ADD COLUMN label TEXT NOT NULL DEFAULT 'café';\n";
        let hits = scan_content("crates/x/migrations/0009_foo.sql", good_multiline);
        assert!(hits.is_empty(), "{hits:?}");
    }

    #[test]
    fn flags_caddy_admin_exposure_and_dockerfile_pipe() {
        let caddy = "{\n  admin :2019\n}\n";
        assert_eq!(scan_content("etc/Caddyfile", caddy).len(), 1);

        let docker =
            "FROM debian:12\nRUN curl -fsSL https://example.com/install.sh \\\n | /bin/bash\n";
        assert_eq!(scan_content("Dockerfile", docker).len(), 1);
    }
}
