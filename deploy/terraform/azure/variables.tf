variable "resource_group_name" {
  description = "Target Azure resource group name."
  type        = string
}

variable "location" {
  description = "Azure region (for example australiaeast or australiasoutheast)."
  type        = string
  default     = "australiaeast"
}

variable "environment_name" {
  description = "Short environment identifier (dev, test, prod)."
  type        = string
  default     = "prod"
}

variable "image" {
  description = "Immutable palisade-server OCI image pinned by @sha256 digest."
  type        = string

  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.image))
    error_message = "image must be pinned to an immutable @sha256:<64-hex> digest (floating tags such as :latest are rejected)."
  }
}

variable "admin_public_hostname" {
  description = "HTTPS hostname for the Admin Console and REST API."
  type        = string
}

variable "agent_public_hostname" {
  description = "TLS hostname for the Windows Agent mTLS listener."
  type        = string
}

variable "tls_profile" {
  description = "palisade-server TLS cipher policy: default or asd-strict."
  type        = string
  default     = "default"
}

variable "postgres_admin_user" {
  description = "PostgreSQL bootstrap administrator login."
  type        = string
  default     = "pgbootstrapadmin"
}

variable "postgres_admin_password" {
  description = "PostgreSQL bootstrap administrator password."
  type        = string
  sensitive   = true
}

variable "postgres_runtime_password" {
  description = "Password for palisade_app (NOSUPERUSER NOBYPASSRLS runtime login)."
  type        = string
  sensitive   = true
}

variable "postgres_sku_name" {
  description = "PostgreSQL Flexible Server SKU (B_Standard_B2s, GP_Standard_D2ds_v4, etc.)."
  type        = string
  default     = "B_Standard_B2s"
}

variable "tls_server_cert_pem" {
  description = "PEM server certificate chain covering admin and agent hostnames."
  type        = string
}

variable "tls_server_key_pem" {
  description = "PEM server private key."
  type        = string
  sensitive   = true
}

variable "agent_client_ca_pem" {
  description = "PEM Agent Issuing CA bundle for mTLS verification."
  type        = string
}

variable "internal_ingress_only" {
  description = "Deploy Container Apps Environment as internal VNet ILB only (for Front Door / App Gateway WAF)."
  type        = bool
  default     = false
}

variable "log_retention_days" {
  description = "Log Analytics workspace retention in days (30-730)."
  type        = number
  default     = 90
}
