"""Rebuild Resources in the EventBridge CloudFormation stack."""
from pathlib import Path
from textwrap import indent

root = Path(__file__).resolve().parents[1]
template = root / "template.yaml"
header = template.read_text(encoding="utf-8").split("\nResources:\n", 1)[0]
folder = root / "eventbridge"
sources = sorted([folder / "daily_audit.yaml", *folder.glob("*_events.yaml")])
parts = [f"  # eventbridge/{path.name}\n" + indent(path.read_text(encoding="utf-8").rstrip(), "  ") + "\n" for path in sources]
template.write_text(header + "\nResources:\n" + "".join(parts), encoding="utf-8")
