#!/usr/bin/env bash
# Idempotent deployment script for Palisade on Microsoft Azure.
#
# Performs preflight checks, registers required resource providers, optionally
# provisions ACR + builds linux/amd64 via ACR BuildKit (`az acr run`), enforces
# immutable @sha256 image digest pinning (rejects :latest), runs Bicep deployment
# (with optional --what-if preview), and invokes verify.sh.
#
# Usage:
#   ./deploy/azure/deploy.sh \
#     --resource-group rg-palisade-prod \
#     --location australiaeast \
#     --environment prod \
#     --admin-host palisade-admin.corp.example \
#     --agent-host palisade-agent.corp.example \
#     --secrets-dir ./palisade-secrets \
#     [--build-image] [--protected] [--what-if] [--skip-verify]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"

RG=""
LOCATION="australiaeast"
ENV_NAME="prod"
ADMIN_HOST=""
AGENT_HOST=""
SECRETS_DIR=""
IMAGE="${PALISADE_AZURE_IMAGE:-}"
ACR_NAME="${PALISADE_ACR_NAME:-}"
KV_NAME="${PALISADE_KEY_VAULT_NAME:-}"
BUILD_IMAGE="false"
PROTECTED="false"
WHAT_IF="false"
SKIP_VERIFY="false"
TLS_PROFILE="default"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --resource-group|-g) RG="$2"; shift 2 ;;
    --location|-l) LOCATION="$2"; shift 2 ;;
    --environment|-e) ENV_NAME="$2"; shift 2 ;;
    --admin-host) ADMIN_HOST="$2"; shift 2 ;;
    --agent-host) AGENT_HOST="$2"; shift 2 ;;
    --secrets-dir) SECRETS_DIR="$2"; shift 2 ;;
    --image) IMAGE="$2"; shift 2 ;;
    --acr) ACR_NAME="$2"; shift 2 ;;
    --key-vault) KV_NAME="$2"; shift 2 ;;
    --tls-profile) TLS_PROFILE="$2"; shift 2 ;;
    --build-image) BUILD_IMAGE="true"; shift ;;
    --protected) PROTECTED="true"; TLS_PROFILE="asd-strict"; shift ;;
    --what-if) WHAT_IF="true"; shift ;;
    --skip-verify) SKIP_VERIFY="true"; shift ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$RG" && -n "$ADMIN_HOST" && -n "$AGENT_HOST" && -n "$SECRETS_DIR" ]] || {
  echo "Required: --resource-group <rg> --admin-host <fqdn> --agent-host <fqdn> --secrets-dir <dir>" >&2
  exit 2
}

for cmd in az jq openssl; do
  command -v "$cmd" >/dev/null || { echo "Missing required tool: $cmd" >&2; exit 1; }
done

az account show >/dev/null || { echo "Not logged in to Azure CLI. Run 'az login'." >&2; exit 1; }

# 1. Verify required secret files exist with restricted permissions
for f in tls/server.crt tls/server.key tls/root-ca.crt tls/agent-ca.crt tls/agent-ca.key tls/trust-set.bin \
         secrets/db-runtime.password secrets/db-owner.password secrets/management-kek.key \
         secrets/enrol-pepper.key secrets/escrow-kek.key secrets/policy-signing.key secrets/unlock-signing.key; do
  [[ -f "$SECRETS_DIR/$f" ]] || { echo "Missing required file: $SECRETS_DIR/$f (run deploy/scripts/bootstrap-pki.sh)" >&2; exit 1; }
done

# 2. Register required Azure resource providers
for ns in Microsoft.App Microsoft.DBforPostgreSQL Microsoft.Storage Microsoft.Network \
          Microsoft.OperationalInsights Microsoft.Insights Microsoft.ContainerRegistry \
          Microsoft.KeyVault Microsoft.ManagedIdentity; do
  state="$(az provider show -n "$ns" --query registrationState -o tsv 2>/dev/null || echo 'NotRegistered')"
  if [[ "$state" != "Registered" ]]; then
    echo "Registering provider $ns..."
    az provider register --namespace "$ns" --wait >/dev/null
  fi
done

# 3. Ensure resource group exists
az group create --name "$RG" --location "$LOCATION" --tags application=palisade environment="$ENV_NAME" >/dev/null

# 4. Provision private ACR & build linux/amd64 image natively if --build-image
if [[ "$BUILD_IMAGE" == "true" ]]; then
  ACR_SKU="Basic"
  [[ "$PROTECTED" == "true" ]] && ACR_SKU="Premium"
  if [[ -z "$ACR_NAME" ]]; then
    echo "Provisioning private Azure Container Registry (SKU: $ACR_SKU)..."
    ACR_NAME="$(az deployment group create \
      --resource-group "$RG" \
      --name "palisade-${ENV_NAME}-acr" \
      --template-file "$HERE/acr.bicep" \
      --parameters environmentName="$ENV_NAME" location="$LOCATION" skuName="$ACR_SKU" \
      --query properties.outputs.acrName.value -o tsv)"
  fi
  COMMIT_SHA="$(git -C "$REPO_ROOT" rev-parse --short=7 HEAD 2>/dev/null || echo 'local')"
  TAG="0.1.0-${COMMIT_SHA}"
  echo "Building linux/amd64 image in ACR '$ACR_NAME' (tag: $TAG)..."
  (cd "$REPO_ROOT" && az acr run \
    --registry "$ACR_NAME" \
    --resource-group "$RG" \
    --file deploy/azure/acr-build.yaml \
    --platform linux/amd64 \
    --set "TAG=${TAG}" \
    --set "TARGET=distroless" \
    .)
  ACR_SERVER="$(az acr show -g "$RG" -n "$ACR_NAME" --query loginServer -o tsv)"
  DIGEST="$(az acr repository show --name "$ACR_NAME" --image "palisade-server:${TAG}" --query digest -o tsv)"
  IMAGE="${ACR_SERVER}/palisade-server@${DIGEST}"
  echo "Pinned immutable image: $IMAGE"
fi

# 5. Enforce immutable digest pinning (reject :latest)
[[ -n "$IMAGE" ]] || { echo "Provide --image <registry/repo@sha256:...> or pass --build-image" >&2; exit 2; }
if [[ "$IMAGE" == *":latest" ]] || [[ "$IMAGE" != *"@sha256:"* ]]; then
  echo "Refusing unpinned image '$IMAGE': production Azure deploys require an immutable @sha256:<64-hex> digest." >&2
  exit 1
fi

# 6. Provision Key Vault Premium in --protected mode if none specified
if [[ "$PROTECTED" == "true" && -z "$KV_NAME" ]]; then
  echo "Provisioning purge-protected Azure Key Vault Premium..."
  KV_NAME="$(az deployment group create \
    --resource-group "$RG" \
    --name "palisade-${ENV_NAME}-kv" \
    --template-file "$HERE/key-vault.bicep" \
    --parameters environmentName="$ENV_NAME" location="$LOCATION" skuName=premium enablePurgeProtection=true \
    --query properties.outputs.keyVaultName.value -o tsv)"
fi

# 7. Prepare parameters (PostgreSQL bootstrap admin password generated if absent)
PG_ADMIN_PW_FILE="$SECRETS_DIR/secrets/pg-bootstrap-admin.password"
if [[ ! -f "$PG_ADMIN_PW_FILE" ]]; then
  umask 077
  openssl rand -base64 32 | tr -d '\n' > "$PG_ADMIN_PW_FILE"
  chmod 0600 "$PG_ADMIN_PW_FILE"
fi

EXTRA_ARGS=()
if [[ "$PROTECTED" == "true" ]]; then
  EXTRA_ARGS+=(
    internalIngressOnly=true
    zoneRedundantContainerApps=true
    enablePrivateEndpoints=true
    postgresSkuName=Standard_D2ds_v4
    postgresSkuTier=GeneralPurpose
    postgresStorageSizeGB=128
    postgresBackupRetentionDays=35
    postgresGeoRedundantBackup=Enabled
    postgresHighAvailabilityMode=ZoneRedundant
    logRetentionInDays=365
  )
fi

# Secrets go to az in a private file. On the command line, every local user
# could read them in the process list.
SECRET_PARAMS="$(umask 077; mktemp "${TMPDIR:-/tmp}/palisade-params.XXXXXX")"
trap 'rm -f "$SECRET_PARAMS"' EXIT
jq -n \
  --rawfile pgAdmin "$PG_ADMIN_PW_FILE" \
  --rawfile pgRuntime "$SECRETS_DIR/secrets/db-runtime.password" \
  --rawfile managementKek "$SECRETS_DIR/secrets/management-kek.key" \
  --rawfile pgOwner "$SECRETS_DIR/secrets/db-owner.password" \
  --rawfile tlsCert "$SECRETS_DIR/tls/server.crt" \
  --rawfile tlsKey "$SECRETS_DIR/tls/server.key" \
  --rawfile agentCa "$SECRETS_DIR/tls/agent-ca.crt" \
  --rawfile rootCa "$SECRETS_DIR/tls/root-ca.crt" \
  --rawfile issuingKey "$SECRETS_DIR/tls/agent-ca.key" \
  --rawfile trustSet <(openssl base64 -A -in "$SECRETS_DIR/tls/trust-set.bin") \
  --rawfile pepper "$SECRETS_DIR/secrets/enrol-pepper.key" \
  --rawfile escrowKek "$SECRETS_DIR/secrets/escrow-kek.key" \
  --rawfile policyKey "$SECRETS_DIR/secrets/policy-signing.key" \
  --rawfile unlockKey "$SECRETS_DIR/secrets/unlock-signing.key" \
  'def line: gsub("[\\r\\n]"; ""); def pem: sub("\\n+$"; "");
  {
    "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
    contentVersion: "1.0.0.0",
    parameters: ({
      postgresAdminPassword: ($pgAdmin | line),
      postgresRuntimePassword: ($pgRuntime | line),
      managementKek: ($managementKek | line),
      postgresOwnerPassword: ($pgOwner | line),
      tlsServerCertPem: ($tlsCert | pem),
      tlsServerKeyPem: ($tlsKey | pem),
      agentClientCaCertPem: ($agentCa | pem),
      enrolment: {
        rootCaCertPem: ($rootCa | pem),
        issuingCaKeyPem: ($issuingKey | pem),
        trustSetBase64: ($trustSet | line),
        pepper: ($pepper | line),
        escrowKek: ($escrowKek | line),
        policySigningKeyPem: ($policyKey | pem),
        unlockSigningKeyPem: ($unlockKey | pem)
      }
    } | map_values({value: .}))
  }' > "$SECRET_PARAMS"

CMD=(az deployment group)
if [[ "$WHAT_IF" == "true" ]]; then
  CMD+=(what-if)
else
  CMD+=(create)
fi

"${CMD[@]}" \
  --resource-group "$RG" \
  --name "palisade-${ENV_NAME}-stack" \
  --template-file "$HERE/main.bicep" \
  --parameters "@$SECRET_PARAMS" \
  --parameters \
    location="$LOCATION" \
    environmentName="$ENV_NAME" \
    image="$IMAGE" \
    adminPublicHostname="$ADMIN_HOST" \
    agentPublicHostname="$AGENT_HOST" \
    tlsProfile="$TLS_PROFILE" \
    acrName="$ACR_NAME" \
    keyVaultName="$KV_NAME" \
    "${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}"

if [[ "$WHAT_IF" == "false" && "$SKIP_VERIFY" == "false" ]]; then
  "$HERE/verify.sh" --resource-group "$RG" --environment "$ENV_NAME"
fi
