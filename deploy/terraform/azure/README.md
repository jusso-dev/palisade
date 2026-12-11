# Palisade on Microsoft Azure — Terraform Baseline

Baseline Terraform module provisioning the VNet-isolated Palisade Azure foundation:
Log Analytics, VNet (`10.70.0.0/16`) with delegated Container Apps and PostgreSQL
subnets, `pg-nsg` (allowing TCP `5432` strictly from `apps-subnet`), private
PostgreSQL 16 Flexible Server (`public_network_access_enabled = false`), least-privilege
Storage Account (`shared_access_key_enabled = false`, `default_action = "Deny"`), and
Container Apps Workload Profiles Environment.

For the full hardened single-command deployment (including dual Admin/Agent mTLS
Container Apps, `0600` secret-mode initContainers, Private Endpoints for Blob + Key
Vault, ACR Managed Identity pull, and 14-point verification), see
[`deploy/azure/main.bicep`](../../azure/main.bicep) and
[`docs/azure/deployment-guide.md`](../../../docs/azure/deployment-guide.md).

## Usage

```bash
cd deploy/terraform/azure
cp terraform.tfvars.example terraform.tfvars
terraform init
terraform plan -out palisade.tfplan
terraform apply palisade.tfplan
```
