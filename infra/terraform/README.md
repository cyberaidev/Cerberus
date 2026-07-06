# Cerberus — Terraform (plan-only reference)

This is a **reference** deployment of the Cerberus gateway on AWS ECS Fargate
with a DynamoDB audit table. It is intended for `terraform plan` review; do not
`apply` without adjusting the image URI, networking, and load balancing to your
environment.

## Resources

- **networking.tf** — VPC, public/private subnets, IGW, security group.
- **dynamodb.tf** — append-only audit table (PITR + SSE enabled).
- **iam.tf** — task execution + task roles. The task role can `PutItem`/`GetItem`
  but is explicitly **denied** `DeleteItem`/`DeleteTable` (append-only defense in
  depth on top of the application hash chain).
- **ecs.tf** — cluster, task definition, and service for the gateway container.
- **outputs.tf** — cluster/service names and the audit table ARN.

## Usage

```bash
cd infra/terraform
terraform init
terraform plan -var="container_image=<your-registry>/cerberus:<tag>"
```

## Notes

- No `terraform apply` is performed as part of the MVP build.
- Add an ALB / API Gateway in front of the ECS service for production ingress.
- OPA can run as a sidecar container in the task definition or as a separate
  service; the compose file shows the sidecar-style wiring for local dev.
