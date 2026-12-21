# CIS 4.6: Ensure rotation for customer-created symmetric CMKs is enabled (Automated)
# Vòng 1 (hardened=false): enable_key_rotation = false -> Audit báo FAIL.
# Vòng 2 (hardened=true):  enable_key_rotation = true  -> Audit báo PASS.

resource "aws_kms_key" "tri" {
  description              = "NT542 CIS 4.6 test customer-managed symmetric CMK (Huynh Minh Tri)"
  key_usage                = "ENCRYPT_DECRYPT"
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
  deletion_window_in_days  = 7
  enable_key_rotation      = var.hardened

  tags = merge(var.tags, {
    Name    = "${var.lab_name}-cmk"
    Control = "CIS-4.6"
  })
}

resource "aws_kms_alias" "tri" {
  name          = "alias/${var.lab_name}-cmk"
  target_key_id = aws_kms_key.tri.key_id
}
