"""Publish approved report input to S3 or verify a downloaded bundle offline."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser("verify")
    verify.add_argument("--manifest", type=Path, required=True)
    publish = commands.add_parser("publish")
    publish.add_argument("--kind", required=True,
                         choices=("audit", "remediation", "compliance", "manual-evidence", "manual-review"))
    publish.add_argument("--input", type=Path, required=True)
    publish.add_argument("--observed-at", required=True)
    publish.add_argument("--bucket", required=True)
    publish.add_argument("--prefix", default="nt542")
    publish.add_argument("--account", required=True)
    publish.add_argument("--region", required=True)
    publish.add_argument("--profile")
    publish.add_argument("--control", choices=("4.1", "4.10", "5.5"))
    publish.add_argument("--enable-upload", action="store_true", required=True)
    options = parser.parse_args()
    try:
        if options.command == "verify":
            from reporting.workflows import verify_bundle

            result = verify_bundle(options.manifest)
            print(f"Verified {len(result['artifacts'])} artifacts for run {result['run_id']}")
            return 0
        import boto3
        from reporting.runtime import client_config
        from reporting.storage import Storage
        from reporting.workflows import publish_input
        source = json.loads(options.input.read_text(encoding="utf-8-sig"))
        client = boto3.Session(profile_name=options.profile).client("s3", region_name=options.region,
                                                                  config=client_config())
        result = publish_input(Storage(client, options.bucket, options.prefix, options.account),
                               options.kind, source, options.input.parent, options.observed_at, control=options.control)
        print(json.dumps(result))
        return 0 if result["upload_status"] == "UPLOADED" else 1
    except (OSError, ValueError) as error:
        parser.exit(2, f"Report operation failed: {error}\n")
    except Exception as error:
        parser.exit(2, f"Report operation failed: {type(error).__name__}\n")


if __name__ == "__main__":
    sys.exit(main())
