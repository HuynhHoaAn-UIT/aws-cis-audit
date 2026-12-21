"""MOCKED AWS demo, prints evidence but never contacts AWS."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from test_tri_controls import ENV, HandlerTests, inventory, kms_key_doc


def main():
    print("OFFLINE MOCK ONLY - no AWS invocation, no CloudWatch logs, no delivered email")
    enabled = "3.2.3,3.2.4,4.6,5.3,5.4,5.10"

    def read(group, identifier):
        if group == "rds":
            return {"DBInstanceIdentifier": "lab-db", "PubliclyAccessible": False,
                    "MultiAZ": True}
        if group == "kms":
            return kms_key_doc(rotation=True)
        data = inventory("5.3")
        for cid in ("5.4", "5.10"):
            extra = inventory(cid)
            data["filters"] += extra["filters"]
            data["alarms"] += extra["alarms"]
        return data

    result, _, client, logs = HandlerTests().invoke(
        {"mode": "scheduled"}, {**ENV, "ENABLED_CONTROLS": enabled}, read)
    for row in logs:
        print(json.dumps(row, ensure_ascii=False, sort_keys=True))
    print("Mock SNS publish payload:")
    print(json.dumps(client.publish.call_args.kwargs, ensure_ascii=False, indent=2))
    print("Mock return:", json.dumps(result))


if __name__ == "__main__":
    main()
