"""Keep the original CLI and use the production builder, including reporting/."""
import argparse
from pathlib import Path
from build_lambda_zip import build


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    output = parser.parse_args().output
    print(f"{output} SHA-256 {build('audit', output)}")
