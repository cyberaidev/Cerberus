variable "aws_region" {
  description = "AWS region to deploy Cerberus into."
  type        = string
  default     = "us-east-1"
}

variable "project" {
  description = "Project/name prefix for resources."
  type        = string
  default     = "cerberus"
}

variable "environment" {
  description = "Deployment environment (e.g. dev, staging, prod)."
  type        = string
  default     = "dev"
}

variable "container_image" {
  description = "Container image URI for the Cerberus gateway."
  type        = string
  default     = "ghcr.io/example/cerberus:latest"
}

variable "container_port" {
  description = "Port the gateway listens on."
  type        = number
  default     = 8080
}

variable "desired_count" {
  description = "Number of gateway tasks."
  type        = number
  default     = 2
}

variable "vpc_cidr" {
  description = "CIDR block for the Cerberus VPC."
  type        = string
  default     = "10.42.0.0/16"
}

variable "tags" {
  description = "Common resource tags."
  type        = map(string)
  default = {
    Project = "cerberus"
    Owner   = "platform-security"
  }
}
