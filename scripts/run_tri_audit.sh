#!/usr/bin/env bash
set -euo pipefail

# Chạy Terraform (tuỳ chọn) + gọi Lambda nt542-audit-pipeline + in báo cáo bảng đẹp ra terminal
# Cách dùng:
#   ./scripts/run_tri_audit.sh audit              # Chỉ chạy audit (không chạy Terraform) và in kết quả
#   ./scripts/run_tri_audit.sh round1             # Terraform hardened=false -> chạy audit -> in kết quả
#   ./scripts/run_tri_audit.sh round2             # Terraform hardened=true  -> chạy audit -> in kết quả
#   ./scripts/run_tri_audit.sh round2 --tri-only  # Chỉ lọc 6 control của Trí (3.2.3, 3.2.4, 4.6, 5.3, 5.4, 5.10)

MODE="${1:-audit}"
TRI_ONLY="false"
for arg in "${@:2}"; do
  if [[ "$arg" == "--tri-only" ]]; then
    TRI_ONLY="true"
  fi
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TF_DIR="$REPO_ROOT/terraform/terraform-tri"
REGION="${AWS_REGION:-us-east-1}"
FUNCTION_NAME="${AUDIT_FUNCTION_NAME:-nt542-audit-pipeline}"
LOG_GROUP="/aws/lambda/${FUNCTION_NAME}"

case "$MODE" in
  round1)
    echo "==> [Vòng 1] Chạy Terraform (hardened = false) tại $TF_DIR ..."
    cd "$TF_DIR"
    terraform apply -auto-approve -var="hardened=false"
    ;;
  round2)
    echo "==> [Vòng 2] Chạy Terraform (hardened = true) tại $TF_DIR ..."
    cd "$TF_DIR"
    terraform apply -auto-approve -var="hardened=true"
    ;;
  audit)
    echo "==> Bỏ qua Terraform, gọi trực tiếp Lambda audit..."
    ;;
  *)
    echo "Cách dùng: $0 [audit|round1|round2] [--tri-only]"
    exit 1
    ;;
esac

echo "==> Đang gọi Lambda '$FUNCTION_NAME' (region: $REGION)..."
START_MS=$(( $(date +%s) * 1000 - 10000 ))
OUT_JSON="/tmp/nt542-tri-audit-response.json"
INVOKE_META="$(aws lambda invoke \
  --region "$REGION" \
  --function-name "$FUNCTION_NAME" \
  --payload '{"mode":"scheduled"}' \
  --cli-binary-format raw-in-base64-out \
  --log-type Tail \
  "$OUT_JSON")"

python3 - "$REPO_ROOT" "$REGION" "$LOG_GROUP" "$START_MS" "$TRI_ONLY" "$OUT_JSON" "$INVOKE_META" <<'PY'
import base64
import json
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

repo_root, region, log_group, start_ms, tri_only_str, out_json_path, invoke_meta_str = sys.argv[1:8]
tri_only = tri_only_str == "true"
tri_controls = {"3.2.3", "3.2.4", "4.6", "5.3", "5.4", "5.10"}

sys.path.insert(0, str(Path(repo_root) / "lambda" / "audit"))
try:
    from report import CONTROL_NAMES
except Exception:
    CONTROL_NAMES = {}

# ANSI colors
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
GREEN = "\033[32m"
RED = "\033[31m"
YELLOW = "\033[33m"
CYAN = "\033[36m"

meta = json.loads(invoke_meta_str)
log_tail = base64.b64decode(meta.get("LogResult", "")).decode("utf-8", errors="replace")

req_match = re.search(r"RequestId:\s*([0-9a-fA-F-]+)", log_tail)
request_id = req_match.group(1) if req_match else None
if not request_id:
    for line in log_tail.splitlines():
        if '"request_id"' in line:
            try:
                request_id = json.loads(line).get("request_id")
                if request_id:
                    break
            except Exception:
                pass


def parse_json_lines(lines):
    records = []
    for line in lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if isinstance(obj, dict) and "action" in obj:
            if not request_id or obj.get("request_id") == request_id:
                records.append(obj)
    return records


records = []
if request_id:
    for _ in range(8):
        proc = subprocess.run(
            [
                "aws", "logs", "filter-log-events",
                "--region", region,
                "--log-group-name", log_group,
                "--start-time", start_ms,
                "--filter-pattern", f'"{request_id}"',
                "--output", "json",
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            events = json.loads(proc.stdout).get("events", [])
            parsed = parse_json_lines([e.get("message", "") for e in events])
            if any(r.get("action") == "audit_summary" for r in parsed):
                records = parsed
                break
        time.sleep(2)

if not records:
    records = parse_json_lines(log_tail.splitlines())

account = "unknown"
gaps = []
rows = []
for r in records:
    action = r.get("action")
    if action == "discovery_started":
        account = (r.get("scope") or {}).get("account", account)
    elif action == "discovery_gap":
        gaps.append(r.get("reason", ""))
    elif action == "control_result":
        cid = r.get("control", "")
        status = r.get("status", "")
        if status not in ("PASS", "FAIL", "MANUAL"):
            continue
        if tri_only and cid not in tri_controls:
            continue
        rows.append((cid, status, r.get("resource", ""), r.get("evidence", "")))

if not rows:
    print(f"{RED}Không tìm thấy control_result trong CloudWatch Logs.{RESET}")
    print("Lambda response:", Path(out_json_path).read_text(encoding="utf-8", errors="replace"))
    sys.exit(0)


def sort_key(row):
    cid = row[0]
    parts = [int(p) if p.isdigit() else 999 for p in cid.split(".")]
    return (parts, row[2])


rows.sort(key=sort_key)


def short_resource(name):
    if ":key/" in name:
        return "kms/" + name.split(":key/", 1)[1]
    if ":trail/" in name:
        return "trail/" + name.split(":trail/", 1)[1]
    return name


def badge(status):
    if status == "PASS":
        return f"{GREEN}{BOLD} PASS {RESET}"
    if status == "FAIL":
        return f"{RED}{BOLD} FAIL {RESET}"
    return f"{YELLOW}{BOLD}MANUAL{RESET}"


def extract_detail(cid, status, name, note):
    evidence = {}
    if isinstance(note, str) and note.startswith("{"):
        try:
            evidence = json.loads(note)
        except Exception:
            evidence = {}
    if status == "FAIL":
        findings = evidence.get("findings", []) if isinstance(evidence, dict) else []
        if findings:
            parts = []
            for f in findings[:2]:
                target = f.get("resource") or f.get("trail") or ""
                reason = f.get("reason", "")
                parts.append(f"{target}: {reason}".strip(": "))
            return "; ".join(parts)
        return str(note)[:110]
    if status == "MANUAL":
        if isinstance(evidence, dict) and evidence.get("verified_pipelines"):
            p = evidence["verified_pipelines"][0]
            return f"verified: filter={p.get('filter')} -> alarm={p.get('alarm')}"
        if not evidence and note:
            return str(note)[:110]
    if status == "PASS" and note and not note.startswith("{"):
        return str(note)[:110]
    return ""


counts = Counter(r[1] for r in rows)
W = 104
scope_label = "6 CONTROL CỦA TRÍ" if tri_only else "TOÀN BỘ TÀI KHOẢN"

print("")
print(f"{CYAN}{BOLD}┌{'─' * (W - 2)}┐{RESET}")
header = f" AWS CIS BENCHMARK AUDIT REPORT — {scope_label}"
print(f"{CYAN}{BOLD}│{header:<{W - 2}}│{RESET}")
print(f"{CYAN}{BOLD}├{'─' * (W - 2)}┤{RESET}")
print(f"{CYAN}│{RESET}  Account   : {BOLD}{account}{RESET}   │  Region: {BOLD}{region}{RESET}")
print(f"{CYAN}│{RESET}  RequestID : {DIM}{request_id or 'N/A'}{RESET}")
print(
    f"{CYAN}│{RESET}  Tổng hợp  : {BOLD}{len({r[0] for r in rows})} controls ({len(rows)} checks){RESET}  │  "
    f"{GREEN}{BOLD}PASS: {counts['PASS']}{RESET}  │  "
    f"{RED}{BOLD}FAIL: {counts['FAIL']}{RESET}  │  "
    f"{YELLOW}{BOLD}MANUAL: {counts['MANUAL']}{RESET}"
)
if gaps:
    print(f"{CYAN}│{RESET}  Lưu ý     : {YELLOW}Incomplete coverage ({len(gaps)} discovery_gap trong CloudWatch Logs){RESET}")
print(f"{CYAN}{BOLD}└{'─' * (W - 2)}┘{RESET}")


def print_table(title, items):
    if not items:
        return
    print(f"\n{BOLD}{CYAN}▶ {title}{RESET}")
    print(f"{DIM}{'─' * W}{RESET}")
    print(f"  {BOLD}{'ID':<6} {'STATUS':<10} {'TIÊU CHÍ CIS':<46} {'TÀI NGUYÊN'}{RESET}")
    print(f"{DIM}{'─' * W}{RESET}")
    for cid, status, name, note in items:
        title_str = CONTROL_NAMES.get(cid, cid)
        if len(title_str) > 44:
            title_str = title_str[:41] + "..."
        res_str = short_resource(name)
        print(f"  {BOLD}{cid:<6}{RESET} [{badge(status)}]   {title_str:<46} {DIM}{res_str}{RESET}")
        detail = extract_detail(cid, status, name, note)
        if detail:
            color = RED if status == "FAIL" else (GREEN if status == "PASS" else YELLOW)
            print(f"         {color}└─ {detail}{RESET}")
    print(f"{DIM}{'─' * W}{RESET}")


table_title = (
    "6 CONTROL PHẠM VI HUỲNH MINH TRÍ (3.2.3, 3.2.4, 4.6, 5.3, 5.4, 5.10)"
    if tri_only
    else "KẾT QUẢ KIỂM TOÁN CIS BENCHMARK"
)
print_table(table_title, rows)
print("")
PY
