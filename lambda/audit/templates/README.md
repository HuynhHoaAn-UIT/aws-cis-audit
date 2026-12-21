# Mẫu viết control cho Lambda audit

Mỗi control là một module trong [controls](../controls) có `CONTROL_ID` duy nhất và hàm `check(resource)`. Hàm trả về bộ bốn giá trị `(control_id, status, resource_id, evidence)`. Cả bốn đều là chuỗi. Với bằng chứng có cấu trúc, dùng chuỗi JSON chứa một object.

File hướng dẫn này nằm ngoài gói triển khai. Chỉ sao chép phần Python cần dùng khi phát triển control mới. Các mã `EXAMPLE-*` bên dưới dành cho minh họa.

## Chọn dữ liệu đầu vào

Đối chiếu nhóm trong [registry.py](../registry.py) với dữ liệu mà [handler.py](../handler.py) chuyển vào từng lần gọi.

| Nhóm | Dữ liệu của một lần gọi | Control tham khảo |
| --- | --- | --- |
| `rds` | Một DB instance có `DBInstanceIdentifier` và các cờ cấu hình | 3.2.1, 3.2.2, 3.2.3, 3.2.4 |
| `trail` | Một trail có `TrailARN`, thông tin khóa KMS nếu có | 4.5 |
| `kms` | Một customer-managed symmetric CMK (`KeyId`, `KeyRotationEnabled`) | 4.6 |
| `trail_inventory` | `scope`, `gaps`, `trails` theo ARN và dữ liệu monitoring khi cần | 4.1, 4.2, 5.5 |
| `frontend_inventory` | `scope`, `gaps` và danh sách `frontends` | 4.10 |
| `monitoring` | `region`, `filters`, `alarms`, `subscriptions` | 5.3, 5.4, 5.10 |
| `security_group_inventory` | `scope`, `gaps`, dữ liệu VPC, nhóm, rule và ENI theo Region trong `regional` | 6.4, 6.5 |

## Mẫu chung

Sao chép khối sau vào một module mới. Ví dụ dùng cờ mã hóa RDS để minh họa cách xử lý cả bốn trạng thái. Repo đã có control 3.2.1 cho phép kiểm tra này. Khi viết tiêu chí mới, thay mã, trường định danh, điều kiện và bằng chứng theo tiêu chí đó.

```python
"""Mô tả tiêu chí, phạm vi và bằng chứng cần kiểm tra."""

CONTROL_ID = "EXAMPLE-01"
ID_FIELD = "DBInstanceIdentifier"
FIELD = "StorageEncrypted"
EXPECTED = True
MANUAL = False


def check(resource):
    identifier = resource.get(ID_FIELD) if isinstance(resource, dict) else None
    if not isinstance(identifier, str) or not identifier.strip():
        return CONTROL_ID, "ERROR", "(unknown)", f"Missing or invalid {ID_FIELD}"

    actual = resource.get(FIELD)
    if not isinstance(actual, bool):
        return CONTROL_ID, "ERROR", identifier, f"Missing or invalid {FIELD}"

    evidence = f"{FIELD}={actual}, expected={EXPECTED}"
    if actual != EXPECTED:
        return CONTROL_ID, "FAIL", identifier, evidence
    if MANUAL:
        return CONTROL_ID, "MANUAL", identifier, evidence + ". Review remaining requirements."
    return CONTROL_ID, "PASS", identifier, evidence
```

- **PASS** khi đủ bằng chứng kết luận đạt.
- **FAIL** khi có bằng chứng vi phạm. Phân biệt giá trị `False` với trường bị thiếu.
- **MANUAL** khi còn phần cần người đánh giá. Ghi rõ nội dung cần kiểm tra thêm.
- **ERROR** khi thiếu bằng chứng cần thiết hoặc dữ liệu sai kiểu. Discovery ghi lỗi vào log và loại dòng ERROR khỏi email.

Với cờ boolean của RDS, có thể dùng lại [check_flag](../controls/rds_flags.py). Với chuỗi metric filter → alarm → SNS, xem [check_pipeline](../controls/monitoring_pipeline.py) và khai báo mẫu filter tương ứng trong `PATTERNS`.

## Khi một control đánh giá nhiều tài nguyên

Giữ giao diện `check(resource)` và dùng [audit_result](../audit_inventory.py) để tổng hợp. Ví dụ sau minh họa dữ liệu đầu vào của nhóm `trail_inventory` như [control 4.2](../controls/cis_4_2_cloudtrail_validation.py). Chọn chính sách cho tập rỗng theo từng tiêu chí. Trong luồng discovery, handler bỏ qua nhóm khi không có trail đọc được.

```python
from audit_inventory import audit_result

CONTROL_ID = "EXAMPLE-02"


def check(resource):
    gaps = list(resource["gaps"])
    observations, findings = [], []
    for arn, item in resource["trails"].items():
        trail = item.get("trail") or {}
        value = trail.get("LogFileValidationEnabled")
        row = {"resource": arn, "region": trail.get("HomeRegion"),
               "LogFileValidationEnabled": value}
        observations.append(row)
        if value is False:
            findings.append({**row, "reason": "Log file validation disabled"})
        elif value is not True:
            gaps.append(f"{arn}: missing or invalid LogFileValidationEnabled")

    if not observations and not gaps:
        findings.append({"reason": "No trail in scope"})

    return audit_result(
        CONTROL_ID, resource,
        expected="Log file validation enabled on every trail",
        recommendation="Enable validation in the trail's Home Region",
        observations={"trails": observations},
        findings=findings, gaps=gaps, manual=False,
    )
```

`audit_result` ưu tiên FAIL khi đã phát hiện vi phạm, kể cả khi một Region khác thiếu dữ liệu. Nếu chưa có vi phạm, hàm trả ERROR khi còn thiếu bằng chứng, sau đó xét MANUAL hoặc PASS. Giữ các khoảng trống trong `coverage_gaps` để người đọc biết phạm vi thực sự đã kiểm tra.

## Tích hợp và kiểm thử

1. Đặt tên module theo tiêu chí. Dùng mã riêng cho phần mở rộng của dự án. Import module và thêm vào đúng nhóm trong [registry.py](../registry.py).
2. Kiểm tra bộ thu thập đã cấp đủ dữ liệu. Khi thêm dịch vụ hoặc trường mới, cập nhật `Discovery` trong [handler.py](../handler.py), xử lý phân trang, Region và lỗi đọc. Kiểm tra riêng luồng sự kiện nếu cần. Chỉ cấp quyền đọc cần thiết trong [Terraform](../../../terraform/audit-pipeline/iam.tf) và [mẫu IAM](../../nt542-audit-role.yaml).
3. Thêm tên hiển thị vào `CONTROL_NAMES` trong [report.py](../report.py). Discovery mặc định xét toàn bộ registry. Nếu có danh sách lọc, kiểm tra `AUDIT_DISCOVERY_CONTROLS` cho discovery và `ENABLED_CONTROLS` cho luồng cũ.
4. Để handler xử lý log và thông báo. Tránh ghi thông tin xác thực vào bằng chứng. Tách mọi thao tác sửa tài nguyên sang [remediation](../../remediation).
5. Viết test trong [tests](../../../tests) cho trường hợp đạt, vi phạm, thiếu trường, sai kiểu và MANUAL nếu áp dụng. Với nhiều tài nguyên, thêm trường hợp tập rỗng và vừa có vi phạm vừa thiếu quyền. Chạy `python -m unittest discover -s tests -v` từ gốc repo sau khi cài `requirements-dev.txt`.
