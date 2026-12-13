"""MOCKED AWS demo, prints evidence but never contacts AWS."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from test_tri_controls import ENV, REGION, HandlerTests, inventory


def main():
    print("OFFLINE MOCK ONLY - no AWS invocation, no CloudWatch logs, no delivered email")
    enabled = "3.2.3,3.2.4,5.3,5.4,5.16,RDS-EXTRA-01"

    def read(group, identifier):
        if group == "rds":
            return {"DBInstanceIdentifier": "lab-db", "PubliclyAccessible": False,
                    "MultiAZ": True, "DeletionProtection": True}
        if group == "monitoring":
            data = inventory()
            data["filters"] += inventory("5.4")["filters"]
            return data
        return {"region": REGION, "hub": {"HubArn": f"arn:aws:securityhub:{REGION}:123456789012:hub/default"}}

    result, _, client, logs = HandlerTests().invoke(
        {"mode": "scheduled"}, {**ENV, "ENABLED_CONTROLS": enabled}, read)
    for row in logs:
        print(json.dumps(row, ensure_ascii=False, sort_keys=True))
    print("Mock SNS publish payload:")
    print(json.dumps(client.publish.call_args.kwargs, ensure_ascii=False, indent=2))
    print("Mock return:", json.dumps(result))


if __name__ == "__main__":
    main()
