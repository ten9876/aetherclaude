#!/usr/bin/env bash
# Shared Cisco DefenseClaw CodeGuard scanner.
#
# Scans the files changed since the merge-base with `main` in <scan_root> with
# CodeGuard, records the findings to the events DB (tagged by SOURCE/REF, each
# marked on_changed_line) + codeguard-latest.json (for the dashboard), and
# prints the findings on changed lines as JSON to stdout:
#     {"findings":[ {id,severity,title,description,location,remediation,file,
#                    line_number,on_changed_line}, ... ],
#      "errors":[ {file,error}, ... ],
#      "filtered":{"non_codeguard":N, "ignored_rules":N, "outside_diff":N}}
# Only the CodeGuard rules (CG-*) count, minus CODEGUARD_IGNORED_RULES.
# `scan code` also runs DefenseClaw's ClawShield content patterns (CS-*),
# written for prompts and tool calls; on source code they match comment
# backticks, `&&`, hex constants and LAN addresses, so they are dropped here.
# A finding without a line number is treated as on a changed line.
# A file the scanner could not scan (non-zero exit, or output that is not a
# findings object) is listed under "errors", never counted as clean.
#
# ADVISORY: always exits 0 — the caller decides whether to block. Both the
# Validation Gate (validate-diff.sh, SOURCE=agent) and PR review
# (run-agent.sh review_single_pr, SOURCE=pr) call this so there is exactly one
# CodeGuard implementation.
#
# Usage: codeguard-scan.sh <scan_root> <source> <ref>
#   scan_root — a checkout; files changed vs main are the scan set
#   source    — "agent" | "pr" (tags the finding rows)
#   ref       — issue/PR number for attribution (may be empty)
set -uo pipefail

SCAN_ROOT="${1:-.}"
SOURCE="${2:-agent}"
REF="${3:-}"

source "$(dirname "${BASH_SOURCE[0]}")/ac-host.sh" || exit 1
EVENTS_DB="${CODEGUARD_EVENTS_DB:-$AC_DATA/events.db}"
LATEST_JSON="${CODEGUARD_LATEST_JSON:-$AC_LOGS/codeguard-latest.json}"
# `defenseclaw-gateway scan code` runs against the real ~/.defenseclaw: since
# 0.8.5 it requires the v8 config there and refuses an empty isolated HOME.
CODEGUARD="$AC_HOME/.local/bin/defenseclaw-gateway"
if [[ $OSTYPE == linux* ]]; then
    export HOME="$AC_HOME/.connector-state"
    CODEGUARD="$HOME/.local/bin/defenseclaw-gateway"
fi

emit_empty() { echo '{"findings":[],"errors":[]}'; exit 0; }

[ -x "$CODEGUARD" ] || { jq -cn --arg e "scanner not installed: $CODEGUARD" '{findings:[], errors:[{file:"", error:$e}]}'; exit 0; }
[ -d "$SCAN_ROOT" ] || emit_empty

# The merge-base, not main's tip: a branch behind main would otherwise count
# main's later changes as its own. Covers uncommitted work too.
BASE=$(git -C "$SCAN_ROOT" merge-base main HEAD 2>/dev/null || echo main)
CHANGED=$(git -C "$SCAN_ROOT" diff --name-only "$BASE" 2>/dev/null || true)
[ -n "$CHANGED" ] || emit_empty

ACC=$(mktemp -t codeguard-acc.XXXXXX)
ERRS=$(mktemp -t codeguard-errs.XXXXXX)
CG_ERR=$(mktemp -t codeguard-stderr.XXXXXX)
COUNTS=$(mktemp -t codeguard-counts.XXXXXX)
echo '[]' > "$ACC"
trap 'rm -f "$ACC" "$ERRS" "$CG_ERR" "$COUNTS"' EXIT

for file in $CHANGED; do
    [ -f "$SCAN_ROOT/$file" ] || continue
    case "$file" in
        *.cpp|*.h|*.c|*.py|*.js|*.ts|*.go|*.java|*.rb|*.php|*.sh|*.yaml|*.yml|*.json|*.xml|*.rs) ;;
        *) continue ;;
    esac

    RES=$("$CODEGUARD" scan code "$SCAN_ROOT/$file" --json 2>"$CG_ERR")
    rc=$?
    if [ "$rc" -ne 0 ] || ! printf '%s' "$RES" | jq -e 'type == "object" and has("findings")' >/dev/null 2>&1; then
        msg=$( { head -c 300 "$CG_ERR"; printf '%s' "$RES" | head -c 300; } | tr '\n' ' ')
        jq -cn --arg f "$file" --arg e "exit ${rc}: ${msg}" '{file:$f, error:$e}' >> "$ERRS"
        continue
    fi

    # Lines this change adds or modifies in the file, as "a-b,c-d".
    RANGES=$(git -C "$SCAN_ROOT" diff -U0 "$BASE" -- "$file" 2>/dev/null \
        | sed -nE 's/^@@ -[0-9,]+ \+([0-9]+)(,([0-9]+))? @@.*/\1 \3/p' \
        | awk '{n = ($2 == "") ? 1 : $2; if (n > 0) printf "%s%d-%d", (c++ ? "," : ""), $1, $1 + n - 1}')

    # Record findings (tagged) + accumulate them for the caller.
    echo "$RES" | SCAN_ROOT="$SCAN_ROOT" SCAN_FILE="$file" CG_SOURCE="$SOURCE" CG_REF="$REF" \
        EVENTS_DB="$EVENTS_DB" LATEST_JSON="$LATEST_JSON" ACC="$ACC" COUNTS="$COUNTS" \
        CHANGED_RANGES="$RANGES" python3 -c '
import sys, json, sqlite3, os
try:
    d = json.loads(sys.stdin.read() or "{}")
except Exception:
    d = {}
findings = d.get("findings", []) or []
IGNORED_RULES = {"CG-PATH-001"}   # matches every relative #include ("../")
raw = len(findings)
findings = [f for f in findings if str(f.get("id", "")).startswith("CG-")]
non_codeguard = raw - len(findings)
findings = [f for f in findings if f.get("id") not in IGNORED_RULES]
ignored = raw - non_codeguard - len(findings)
changed = []
for part in (os.environ.get("CHANGED_RANGES") or "").split(","):
    if "-" in part:
        a, b = part.split("-", 1)
        changed.append((int(a), int(b)))
def _on_changed(f):
    line = f.get("line_number")
    return not isinstance(line, int) or any(a <= line <= b for a, b in changed)
for f in findings:
    f["on_changed_line"] = _on_changed(f)
in_diff = [f for f in findings if f["on_changed_line"]]
with open(os.environ["COUNTS"], "a") as fh:
    fh.write(json.dumps({"non_codeguard": non_codeguard, "ignored_rules": ignored,
                         "outside_diff": len(findings) - len(in_diff)}) + "\n")
if not findings:
    sys.exit(0)
scan_file = os.environ.get("SCAN_FILE", "")
source = os.environ.get("CG_SOURCE", "agent")
ref = os.environ.get("CG_REF", "")
for f in findings:
    f["file"] = scan_file

# Since 0.8.5 the scan JSON redacts description/location/remediation. Rebuild
# the first two from the scanned file and line_number (the pre-0.8.5 shapes:
# the matched source line, and path:line). Remediation is a fixed string per
# rule, mirrored here from internal/scanner/codeguard.go in DefenseClaw 0.8.10.
REMEDIATION = {
    "CG-CRED-001": "Move credentials to environment variables or a secrets manager",
    "CG-CRED-002": "Rotate the key and store in AWS Secrets Manager or environment variables",
    "CG-CRED-003": "Remove the private key from source code; use a certificate store or secrets manager",
    "CG-EXEC-001": "Use parameterized execution or an allowlist of commands",
    "CG-EXEC-002": "Avoid shell=True; pass arguments as a list",
    "CG-NET-001": "Validate and allowlist outbound URLs",
    "CG-DESER-001": "Use yaml.safe_load or json for deserialization; never unpickle untrusted data",
    "CG-SQL-001": "Use parameterized queries with bind variables",
    "CG-CRYPTO-001": "Use SHA-256 or stronger; see CodeGuard additional-cryptography",
    "CG-PATH-001": "Canonicalize paths and validate against an allowed root directory",
}
def _redacted(v):
    return isinstance(v, str) and v.startswith("<redacted")
try:
    with open(os.path.join(os.environ.get("SCAN_ROOT", "."), scan_file), errors="replace") as fh:
        src_lines = fh.read().splitlines()
except Exception:
    src_lines = []
for f in findings:
    line = f.get("line_number")
    path = os.path.join(os.environ.get("SCAN_ROOT", "."), scan_file)
    if _redacted(f.get("location")) and isinstance(line, int):
        f["location"] = f"{path}:{line}"
    if _redacted(f.get("description")) and isinstance(line, int) and 0 < line <= len(src_lines):
        f["description"] = src_lines[line - 1].strip()
    if _redacted(f.get("remediation")) and f.get("id") in REMEDIATION:
        f["remediation"] = REMEDIATION[f["id"]]

# accumulate for stdout aggregation
acc_path = os.environ["ACC"]
try:
    with open(acc_path) as fh:
        acc = json.load(fh)
except Exception:
    acc = []
acc.extend(in_diff)
with open(acc_path, "w") as fh:
    json.dump(acc, fh)

# codeguard-latest.json (dashboard back-compat) tracks the agent validation-
# gate scan only; PR scans go to the tagged table, not here.
if source == "agent":
    try:
        lj = os.environ["LATEST_JSON"]
        try:
            with open(lj) as fh:
                existing = json.load(fh)
        except Exception:
            existing = []
        existing.extend(in_diff)
        with open(lj, "w") as fh:
            json.dump(existing, fh)
    except Exception:
        pass

# SQLite (with source/ref columns; migrate older DBs in place)
try:
    db = sqlite3.connect(os.environ["EVENTS_DB"], timeout=10)
    db.execute("""CREATE TABLE IF NOT EXISTS codeguard_findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_time TEXT DEFAULT CURRENT_TIMESTAMP,
        file_path TEXT, rule_id TEXT, severity TEXT,
        title TEXT, description TEXT, location TEXT, remediation TEXT,
        source TEXT DEFAULT "agent", ref TEXT)""")
    cols = {r[1] for r in db.execute("PRAGMA table_info(codeguard_findings)")}
    if "source" not in cols:
        db.execute("ALTER TABLE codeguard_findings ADD COLUMN source TEXT DEFAULT \"agent\"")
    if "ref" not in cols:
        db.execute("ALTER TABLE codeguard_findings ADD COLUMN ref TEXT")
    if "on_changed_line" not in cols:
        db.execute("ALTER TABLE codeguard_findings ADD COLUMN on_changed_line INTEGER")
    for f in findings:
        db.execute(
            "INSERT INTO codeguard_findings (file_path, rule_id, severity, title, description, location, remediation, source, ref, on_changed_line) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (scan_file, f.get("id",""), f.get("severity",""), f.get("title",""),
             f.get("description",""), f.get("location",""), f.get("remediation",""),
             source, ref, 1 if f["on_changed_line"] else 0))
    db.commit(); db.close()
except Exception:
    pass
'
done

# Emit the aggregated findings for the caller (block decision / comment / feed).
ACC="$ACC" ERRS="$ERRS" COUNTS="$COUNTS" python3 -c '
import json, os
try:
    with open(os.environ["ACC"]) as fh:
        acc = json.load(fh)
except Exception:
    acc = []
try:
    with open(os.environ["ERRS"]) as fh:
        errors = [json.loads(l) for l in fh if l.strip()]
except Exception:
    errors = [{"file": "", "error": "could not read scanner errors"}]
filtered = {"non_codeguard": 0, "ignored_rules": 0, "outside_diff": 0}
try:
    with open(os.environ["COUNTS"]) as fh:
        for l in fh:
            if l.strip():
                for k, v in json.loads(l).items():
                    filtered[k] = filtered.get(k, 0) + v
except Exception:
    pass
print(json.dumps({"findings": acc, "errors": errors, "filtered": filtered}))
' 2>/dev/null || echo '{"findings":[],"errors":[{"file":"","error":"could not aggregate scanner output"}]}'
exit 0
