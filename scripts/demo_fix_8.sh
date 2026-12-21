#!/usr/bin/env bash
set -euo pipefail

# Demo Video — Script 2:
# 1. Tự động sửa (Auto-Remediation bằng Boto3) đồng loạt 8 control: 3.1.1, 3.1.4, 4.2, 4.5, 4.6, 6.4, 6.5, 6.7
# 2. Giữ nguyên các control nhạy cảm (RDS 3.2.1, 3.2.2, 3.2.3) PASS
# 3. Chạy lại Lambda Audit (--auto-only) -> in bảng 100% PASS ra terminal + gửi email SNS xác nhận

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

cd "$REPO_ROOT"
uv run --offline --with-requirements requirements-dev.txt python scripts/demo_8_controls.py fix
"$SCRIPT_DIR/run_tri_audit.sh" audit --auto-only
