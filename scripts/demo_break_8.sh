#!/usr/bin/env bash
set -euo pipefail

# Demo Video — Script 1:
# 1. Giữ nguyên các control nhạy cảm (RDS 3.2.1, 3.2.2, 3.2.3) ở trạng thái PASS
# 2. Cố ý làm FAIL 8 control có Auto-Remediation: 3.1.1, 3.1.4, 4.2, 4.5, 4.6, 6.4, 6.5, 6.7
# 3. Chạy Lambda Audit (--auto-only) -> in bảng PASS/FAIL ra terminal + gửi email SNS cảnh báo

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

cd "$REPO_ROOT"
uv run --offline --with-requirements requirements-dev.txt python scripts/demo_8_controls.py break
"$SCRIPT_DIR/run_tri_audit.sh" audit --auto-only
