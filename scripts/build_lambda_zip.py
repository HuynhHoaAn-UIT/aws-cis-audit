"""Build the production audit or remediation Lambda ZIP offline."""
import argparse
from hashlib import file_digest
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


ROOT = Path(__file__).resolve().parents[1]
REMEDIATION_IMPORTS = (
    "audit_inventory.py",
    "security_group_inventory.py",
    "report.py",
    "controls/__init__.py",
    "controls/cis_6_4_ipv6_management_ports.py",
)


def build(target, output):
    source = ROOT / "lambda" / target
    modules = {path.relative_to(source).as_posix(): path for path in source.rglob("*.py")}
    if target == "remediation":
        modules.update({name: ROOT / "lambda/audit" / name for name in REMEDIATION_IMPORTS})
    modules.update({path.relative_to(ROOT).as_posix(): path for path in (ROOT / "reporting").rglob("*.py")})
    required = {"handler.py", "reporting/__init__.py", "reporting/runtime.py"}
    if target == "remediation":
        required.add("scoped_handler.py")
    if not required <= modules.keys():
        raise ValueError("Lambda entry points or reporting package missing")
    entries = {}
    for name, path in sorted(modules.items()):
        body = path.read_bytes()
        compile(body, str(path), "exec")
        entries[name] = body
    output.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(output, "x", compression=ZIP_DEFLATED) as archive:
        for name, body in entries.items():
            archive.writestr(name, body)
    with ZipFile(output) as archive:
        if archive.testzip() is not None:
            raise ValueError("ZIP integrity check failed")
    with output.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=("audit", "remediation"), default="audit")
    parser.add_argument("--output", required=True, type=Path)
    options = parser.parse_args()
    try:
        digest = build(options.target, options.output)
    except (OSError, SyntaxError, ValueError) as error:
        parser.exit(2, f"ZIP build failed: {error}\n")
    print(f"{options.output} SHA-256 {digest}")


if __name__ == "__main__":
    main()
