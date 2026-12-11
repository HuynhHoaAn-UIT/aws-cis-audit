"""Build a source-only Lambda ZIP without importing or calling AWS."""
import argparse
import hashlib
import zipfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source = Path(__file__).resolve().parents[1] / "lambda" / "audit"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(args.output, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(source.rglob("*.py")):
            compile(path.read_text(), str(path), "exec")
            archive.write(path, path.relative_to(source))
    with zipfile.ZipFile(args.output) as archive:
        assert archive.testzip() is None
        assert "handler.py" in archive.namelist()
        print(f"ZIP: {args.output}")
        print(f"Python source files: {len(archive.namelist())}")
    print(f"SHA256: {hashlib.sha256(args.output.read_bytes()).hexdigest()}")


if __name__ == "__main__":
    main()
