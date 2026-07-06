resource "aws_dynamodb_table" "audit" {
  name         = "${local.name_prefix}-audit"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"

  attribute {
    name = "pk"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }

  # Audit records are immutable; PITR + SSE + append-only application logic
  # provide tamper-evidence in addition to the hash chain.
  tags = { Name = "${local.name_prefix}-audit" }
}
