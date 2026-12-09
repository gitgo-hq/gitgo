#!/usr/bin/env bash
# Text from the API descriptions and from gitgo's errors must never become a
# workflow command of its own. Runs action/run.sh with a stub gitgo and checks
# every line GitHub would read as a command (a CR ends a line for the runner
# too). Usage: bash action/tests/workflow-commands.sh; needs jq.
set -euo pipefail

run_sh="$(cd "$(dirname "$0")/.." && pwd)/run.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/ws"
cat > "$tmp/bin/gitgo" <<'EOF'
#!/usr/bin/env bash
cat "$FAKE_STDOUT"
if [ -n "${FAKE_STDERR:-}" ]; then cat "$FAKE_STDERR" >&2; fi
exit "${FAKE_CODE:-0}"
EOF
chmod +x "$tmp/bin/gitgo"
echo '{}' > "$tmp/ws/old.json"
echo '{}' > "$tmp/ws/new.json"

failed=0
# $1 case name; $2 gitgo's stdout; $3 gitgo's stderr; $4 gitgo's exit code;
# $5 a regex some line of the output must match.
check() {
  local name="$1" out="$tmp/$1.out"
  printf '%b' "$2" > "$tmp/$name.stdout"
  printf '%b' "$3" > "$tmp/$name.stderr"
  : > "$tmp/output" && : > "$tmp/summary"
  (
    cd "$tmp/ws"
    PATH="$tmp/bin:$PATH" RUNNER_TEMP="$tmp" GITHUB_OUTPUT="$tmp/output" GITHUB_STEP_SUMMARY="$tmp/summary" \
      INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false INPUT_FAIL_ON=breaking \
      FAKE_STDOUT="$tmp/$name.stdout" FAKE_STDERR="$tmp/$name.stderr" FAKE_CODE="$4" \
      bash "$run_sh"
  ) > "$out" 2>&1 || true
  if ! tr '\r' '\n' < "$out" | awk -v name="$name" -v want="$5" '
    $0 ~ want { seen = 1 }
    stop != "" { if ($0 == "::" stop "::") stop = ""; next }
    /^::stop-commands::[0-9a-f]+$/ { stop = substr($0, 18); next }
    /^::(error|warning|notice) / && !/^::[a-z]+ (file=INJ|title=INJECTED)/ { next }
    /^::/ { print name ": injected workflow command: " $0; bad = 1 }
    END {
      if (stop != "") { print name ": commands still stopped at the end"; bad = 1 }
      if (!seen) { print name ": no line matches " want; bad = 1 }
      exit bad
    }
  '; then
    failed=1
    sed 's/^/    /' "$out"
  fi
}

# A path or method that breaks the line or the field separator of the
# annotation records.
check annotations '{"changes":[
  {"severity":"breaking","message":"m1","rule_id":"r","location":{"surface":{"kind":"operation","method":"GET","path":"/a\\nnotice title=INJECTED::pwned"}}},
  {"severity":"breaking","message":"m2","rule_id":"r","location":{"surface":{"kind":"operation","method":"GET","path":"/b\\u001fINJ::x"}}},
  {"severity":"risky","message":"m3","rule_id":"r","location":{"surface":{"kind":"operation","method":"GET\\nadd-mask::m","path":"/c"}}}
]}' '' 1 '^::error file=new.json,title=GitGo%3A breaking API change::GET /b'
# gitgo's own warnings, passed through to the log.
check stderr '{"changes":[]}' 'gitgo: warning: x\n::add-mask::pwned' 0 '^gitgo: warning: x$'
# gitgo's last error line, in the ::error annotation.
check error '' 'gitgo: bad spec\r::add-mask::pwned\n' 2 '^::error title=GitGo::gitgo could not run: bad spec%0D::add-mask::pwned$'

if [ "$failed" = 0 ]; then echo "workflow-commands: ok"; fi
exit "$failed"
