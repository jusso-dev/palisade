#!/usr/bin/env bash
# Idempotent deployment script for Palisade on Microsoft Azure.
#
# Performs preflight checks, registers required resource providers, optionally
# provisions ACR and packages a built palisade-server there (--server-binary), enforces
# immutable @sha256 image digest pinning (rejects :latest), deploys the network and database,
# runs the setup job in it (database logins, migrations, first administrator), deploys the apps,
# and invokes verify.sh. With --what-if it only previews. --skip-setup leaves the database alone.
#
# Usage:
#   ./deploy/azure/deploy.sh \
#     --resource-group rg-palisade-prod \
#     --location australiaeast \
#     --environment prod \
#     --admin-host palisade-admin.corp.example \
#     --agent-host palisade-agent.corp.example \
#     --secrets-dir ./palisade-secrets \
#     [--server-binary target/dist/linux-x64/palisade-server | --image <registry/repo@sha256:...>] \
#     [--protected] [--what-if] [--skip-setup] [--skip-verify]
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
SERVER_BINARY=""
PROTECTED="false"
WHAT_IF="false"
SKIP_VERIFY="false"
SKIP_SETUP="false"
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
    --server-binary) SERVER_BINARY="$2"; shift 2 ;;
    --build-image)
      echo "--build-image is gone: the registry's build machine has too little memory to compile the server." >&2
      echo "Build it on Linux x64 with 'cargo xtask dist --target x86_64-unknown-linux-gnu --out target/dist/linux-x64'," >&2
      echo "or take it from a release, and pass --server-binary <path>." >&2
      exit 2 ;;
    --protected) PROTECTED="true"; TLS_PROFILE="asd-strict"; shift ;;
    --what-if) WHAT_IF="true"; shift ;;
    --skip-verify) SKIP_VERIFY="true"; shift ;;
    --skip-setup) SKIP_SETUP="true"; shift ;;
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

# 4. Provision a private ACR and package the server there, if --server-binary
if [[ -n "$SERVER_BINARY" ]]; then
  # ELF, 64-bit, x86-64: anything else would only fail once it is deployed.
  [[ "$(od -An -tx1 -N20 "$SERVER_BINARY" | tr -d ' \n')" =~ ^7f454c4602.{26}3e00$ ]] || {
    echo "$SERVER_BINARY is not a Linux x64 program" >&2; exit 2; }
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
  TAG="$(openssl dgst -sha256 -r "$SERVER_BINARY" | cut -c1-16)"
  echo "Building the image in ACR '$ACR_NAME' (tag: $TAG)..."
  CONTEXT="$(mktemp -d "${TMPDIR:-/tmp}/palisade-image.XXXXXX")"
  cp "$SERVER_BINARY" "$CONTEXT/palisade-server"
  cp "$REPO_ROOT/packaging/server/Containerfile" "$HERE/acr-build.yaml" "$CONTEXT/"
  built=0
  az acr run \
    --registry "$ACR_NAME" \
    --resource-group "$RG" \
    --platform linux/amd64 \
    --file acr-build.yaml \
    --set "TAG=${TAG}" \
    "$CONTEXT" || built=$?
  rm -rf "$CONTEXT"
  [[ "$built" -eq 0 ]] || { echo "The image could not be built" >&2; exit "$built"; }
  ACR_SERVER="$(az acr show -g "$RG" -n "$ACR_NAME" --query loginServer -o tsv)"
  DIGEST="$(az acr repository show --name "$ACR_NAME" --image "palisade-server:${TAG}" --query digest -o tsv)"
  IMAGE="${ACR_SERVER}/palisade-server@${DIGEST}"
  echo "Pinned immutable image: $IMAGE"
fi

# 5. Enforce immutable digest pinning (reject :latest)
[[ -n "$IMAGE" ]] || { echo "Provide --image <registry/repo@sha256:...> or --server-binary <path>" >&2; exit 2; }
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

# 7. Prepare parameters. Passwords that do not exist yet are generated.
new_password() {
  if [[ ! -f "$1" ]]; then
    (umask 077 && openssl rand -base64 32 | tr -d '\n' > "$1")
    echo "wrote $1"
  fi
}
PG_ADMIN_PW_FILE="$SECRETS_DIR/secrets/pg-bootstrap-admin.password"
FIRST_ADMIN_PW_FILE="$SECRETS_DIR/secrets/breakglass-admin.password"
new_password "$PG_ADMIN_PW_FILE"
new_password "$FIRST_ADMIN_PW_FILE"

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
SETUP_JOB=""
cleanup() {
  rm -f "$SECRET_PARAMS"
  # The job's secrets include the database administrator's password, so it never stays.
  if [[ -n "$SETUP_JOB" ]]; then
    az resource delete --ids "$SETUP_JOB" --api-version 2024-03-01 >/dev/null ||
      echo "Delete the setup job yourself, it holds secrets: $SETUP_JOB" >&2
  fi
}
trap cleanup EXIT
jq -n \
  --rawfile pgAdmin "$PG_ADMIN_PW_FILE" \
  --rawfile firstAdmin "$FIRST_ADMIN_PW_FILE" \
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
      firstAdminPassword: ($firstAdmin | line),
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

# deploy_stack <create|what-if> [parameter=value ...]
deploy_stack() {
  local action="$1"; shift
  az deployment group "$action" \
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
      "${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}" \
      "$@"
}

run_setup_job() {
  local run state="Unknown"
  run="$(az rest --method post --url "https://management.azure.com$SETUP_JOB/start?api-version=2024-03-01" \
    --headers Content-Type=application/json --body '{}' --query name -o tsv)"
  echo "Setting up the database (job execution $run)..."
  for _ in $(seq 1 180); do
    state="$(az rest --method get --url "https://management.azure.com$SETUP_JOB/executions/$run?api-version=2024-03-01" --query properties.status -o tsv 2>/dev/null || echo Unknown)"
    case "$state" in
      Succeeded) echo "The database is ready."; return 0 ;;
      Failed|Stopped|Degraded) break ;;
    esac
    sleep 10
  done
  cat >&2 <<EOF
The setup job did not succeed ($state). The apps were not changed. Its log, after a few minutes:
  az monitor log-analytics query -w "\$(az monitor log-analytics workspace show -g $RG -n palisade-${ENV_NAME}-logs --query customerId -o tsv)" \\
    --analytics-query "ContainerAppConsoleLogs_CL | where ContainerGroupName_s startswith '$run' | order by TimeGenerated asc | project ContainerName_s, Log_s" -o table
EOF
  return 1
}

# 8. Deploy
if [[ "$WHAT_IF" == "true" ]]; then
  deploy_stack what-if
  exit 0
fi
if [[ "$SKIP_SETUP" == "false" ]]; then
  # The apps cannot start before the setup job made their logins, so they come second.
  SETUP_JOB="$(az group show --name "$RG" --query id -o tsv)/providers/Microsoft.App/jobs/palisade-${ENV_NAME}-setup"
  deploy_stack create deploySetupJob=true deployApps=false -o none
  run_setup_job
  az resource delete --ids "$SETUP_JOB" --api-version 2024-03-01 >/dev/null
  SETUP_JOB=""
fi
deploy_stack create --query properties.outputs

if [[ "$SKIP_VERIFY" == "false" ]]; then
  "$HERE/verify.sh" --resource-group "$RG" --environment "$ENV_NAME"
fi
