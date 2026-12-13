"""Render portable HTML and JSON without including raw evidence files."""
from html import escape
import json
import re


TITLES = {"audit": "Audit Report", "remediation": "Remediation Report", "compliance": "Final Compliance Report"}
JSON = "application/json"
HTML = "text/html; charset=utf-8"
STATES = {"audit": "audit_status", "remediation": "remediation_status", "compliance": "compliance_status"}
DETAIL_LABELS = {
    "before": "Before audit", "after": "After audit", "guidance": "Manual guidance and reviewer checklist",
    "actions": "Recorded administrator actions", "evidence": "Evidence manifest",
    "verification": "Manual re-audit", "reviewer_decision": "Reviewer decision",
    "operations": "Scoped remediation operations", "remaining_findings": "Remaining compliance findings",
    "operation_findings": "Remaining or unverified operation findings", "limitations": "Limitations",
    "coverage_gaps": "Coverage gaps", "remediation_needed": "Remediation needed", "as_of": "Verification time (UTC)",
}
REDACTED = "[REDACTED]"
SECRET_KEYS = re.compile(
    r"password|passwd|secret|credential|authorization|sessiontoken|accesstoken|refreshtoken|accesskey|privatekey|apikey|^token$"
)
INLINE_SECRETS = re.compile(
    r"(?i)\b(?:aws[_ -]?(?:secret[_ -]?access[_ -]?key|session[_ -]?token)|"
    r"access[_ -]?token|password|passwd|api[_ -]?key|authorization)\s*[:=]\s*(?:Bearer\s+)?[^\s,;]+"
)
AWS_KEYS = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
EMAILS = re.compile(r"\b[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}\b")

STYLE = """
:root{color-scheme:light;font:16px/1.5 system-ui,sans-serif;color:#182335;background:#f3f6fa}
body{margin:0}main{max-width:72rem;margin:auto;padding:2rem 1rem 4rem}h1,h2,h3{line-height:1.2}
h1{margin:0 0 .5rem}h2{margin-top:2rem}p{overflow-wrap:anywhere}nav{margin-bottom:1.5rem}
a{color:#074f9a}a+a{margin-left:.8rem}.notice{background:#fff2cc;border-left:4px solid #946c12;padding:.6rem 1rem}
.card{background:#fff;border:1px solid #c9d3e0;border-radius:.45rem;padding:1rem;margin:1rem 0}
.table-wrap{overflow-x:auto}table{width:100%;border-collapse:collapse;background:#fff}
td,th{padding:.55rem;text-align:left;vertical-align:top;border-bottom:1px solid #c9d3e0}
.status{font-weight:650}.bad{color:#a3282e}.good{color:#00613a}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f3f6fa;padding:.65rem;margin:.4rem 0}
summary{cursor:pointer;font-weight:600}dl{margin:0}dt{font-weight:600}dd{margin:0 0 .65rem 1rem}
"""


def redact(value):
    if isinstance(value, dict):
        return {redact(key): REDACTED if SECRET_KEYS.search(re.sub(r"[^a-z0-9]", "", key.lower()))
                else redact(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, str):
        return EMAILS.sub(REDACTED, AWS_KEYS.sub(REDACTED, INLINE_SECRETS.sub(REDACTED, value)))
    return value


def json_text(value):
    return json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)


def json_bytes(value):
    return (json_text(value) + "\n").encode("utf-8")


def structured(value):
    if isinstance(value, dict) and value:
        return "<dl>" + "".join(f"<dt>{escape(key.replace('_', ' '))}</dt><dd>{structured(item)}</dd>"
                                for key, item in value.items()) + "</dl>"
    if isinstance(value, list) and value:
        return "<ul>" + "".join(f"<li>{structured(item)}</li>" for item in value) + "</ul>"
    if isinstance(value, str):
        return escape(value)
    return escape(json_text(value))


def status_markup(value):
    if value in ("PASS", "VERIFIED", "REMEDIATED"):
        css = " good"
    elif value in ("FAIL", "FAILED", "ERROR", "PARTIAL", "BLOCKED"):
        css = " bad"
    else:
        css = ""
    return f'<span class="status{css}">{escape(value)}</span>'


def control_detail(row):
    control = escape(row["control_id"])
    body = [f'<section class="card" id="cis-{control}"><h3>CIS {control} · {escape(row["title"])}</h3>']
    scope = row["scope"]
    body.append(f'<p>{escape(row["level"])} · {escape(scope["partition"])} · {escape(scope["account"])} · '
                f'{escape(", ".join(scope["regions"]))}</p>')
    if scope["resources"]:
        body.append(f'<p>Resource scope · {escape(", ".join(scope["resources"]))}</p>')
    if row.get("remediation_status") == "NOT_STARTED" and row.get("remediation_needed") is False:
        body.append("<p>No remediation required for the verified scope.</p>")
    for key, label in DETAIL_LABELS.items():
        value = row.get(key)
        if value is not None and value != []:
            inner = structured(value) if key in ("guidance", "actions", "evidence", "coverage_gaps", "limitations") else \
                f"<pre>{escape(json_text(value))}</pre>"
            opened = " open" if key in ("remaining_findings", "coverage_gaps", "limitations") else ""
            body.append(f"<details{opened}><summary>{label}</summary>{inner}</details>")
    body.append("</section>")
    return "\n".join(body)


def html_text(kind, report):
    title = TITLES[kind]
    run = escape(report["run_id"])
    nav = " ".join(f'<a href="{key}-report.html">{value}</a>' for key, value in TITLES.items())
    navigation = "" if report.get("invocation") else f'<nav aria-label="Reports">{nav}</nav>'
    warning = ('<p class="notice"><strong>Synthetic example.</strong> '
               'This report contains fixture data and does not document real AWS activity.</p>'
               if report["synthetic"] else "")
    summary = " · ".join(f"{escape(state)} {total}" for state, total in sorted(report["summary"].items()))
    extras = {"audit": ("remediation_type", "Type"), "remediation": ("compliance_status", "Compliance"),
              "compliance": ("comparison", "Before/after comparison")}
    field, label = extras[kind]
    rows = []
    for row in report["controls"]:
        control = escape(row["control_id"])
        rows.append(f'<tr><th scope="row"><a href="#cis-{control}">{control} · {escape(row["title"])}</a></th>'
                    f'<td>{status_markup(row[STATES[kind]])}</td><td>{escape(row[field])}</td></tr>')
    groups = {"MANUAL": "Manual Remediation", "AUTOMATED": "Automated Remediation"}
    detail = "\n".join(f'<h2>{label}</h2>\n' + "\n".join(control_detail(row) for row in report["controls"]
                                                       if row["remediation_type"] == key)
                       for key, label in groups.items()) if kind == "remediation" else "\n".join(
                           control_detail(row) for row in report["controls"])
    limits = f'<div class="notice">{structured(report["limitations"])}</div>' if report["limitations"] else ""
    scope_details = ""
    if report.get("invocation"):
        scope_details += f'<details><summary>Invocation scope</summary>{structured(report["invocation"])}</details>'
    if report.get("scoped_operation"):
        scope_details += ('<p>The notification outcome is recorded separately in '
                          '<a href="notification.json">notification.json</a> when available.</p>'
                          '<details><summary>Scoped operation</summary><pre>'
                          + escape(json_text(report["scoped_operation"])) + '</pre></details>')
    if any(row.get("reviewer_decision") for row in report["controls"]):
        scope_details += ('<p class="notice">Reviewer identity is self-asserted. '
                          'The report verifies artifact integrity and scope matching. '
                          'Approval identity and the origin of the evidence require separate verification.</p>')
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title><style>{STYLE}</style></head>
<body><main>{navigation}
<h1>{title}</h1><p>{escape(report["benchmark"])} · Run {run} · <a href="{kind}-report.json">JSON</a></p>
{warning}{limits}{scope_details}
<p>{summary}</p>
<div class="table-wrap"><table><thead><tr><th scope="col">Control</th><th scope="col">Status</th>
<th scope="col">{label}</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div>
{detail}
</main></body></html>
"""


def report_artifacts(kind, document):
    if kind not in TITLES:
        raise ValueError("Unsupported report type")
    safe = redact(document)
    return {f"{kind}-report.html": (html_text(kind, safe).encode("utf-8"), HTML),
            f"{kind}-report.json": (json_bytes(safe), JSON)}


def write_reports(reports, destination):
    artifacts = {}
    for kind, report in reports.items():
        artifacts.update(report_artifacts(kind, report))
    destination.mkdir(parents=True, exist_ok=True)
    for name, (body, _) in artifacts.items():
        (destination / name).write_bytes(body)
