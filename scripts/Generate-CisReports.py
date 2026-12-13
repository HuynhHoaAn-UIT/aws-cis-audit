"""Generate three offline reports from an approved JSON input bundle."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reporting.render import write_reports
from reporting.reports import build_reports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path, help="Path to the report run JSON file")
    parser.add_argument("--output-dir", required=True, type=Path, help="Directory for six HTML and JSON files")
    options = parser.parse_args()
    try:
        document = json.loads(options.input.read_text(encoding="utf-8-sig"))
        reports = build_reports(document, options.input.parent)
        write_reports(reports, options.output_dir)
    except ValueError as error:
        parser.exit(2, f"Invalid report input: {error}\n")
    except OSError:
        parser.exit(2, "Could not read report input or write the selected output directory.\n")
    print(f"Generated six reports in {options.output_dir}")


if __name__ == "__main__":
    main()
