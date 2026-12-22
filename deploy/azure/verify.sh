#!/usr/bin/env bash
# 14-point post-deployment security posture and runtime verification script
# for Palisade on Microsoft Azure.
#
# Usage:
#   ./deploy/azure/verify.sh --resource-group rg-palisade-prod --environment prod
set -euo pipefail

RG=""
ENV_NAME="prod"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --resource-group|-g) RG="$2"; shift 2 ;;
    --environment|-e) ENV_NAME="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$RG" ]] || { echo "Required: --resource-group <rg>" >&2; exit 2; }
for cmd in az jq; do command -v "$cmd" >/dev/null || { echo "Missing $cmd" >&2; exit 1; }; done

PASS=0
FAIL=0

check() {
  local desc="$1"
  local ok="$2"
  if [[ "$ok" == "true" ]]; then
    printf "[PASS] %s\n" "$desc"
    PASS=$((PASS + 1))
  else
    printf "[FAIL] %s\n" "$desc" >&2
    FAIL=$((FAIL + 1))
  fi
}

PG_NAME="$(az postgres flexible-server list -g "$RG" --query "[?starts_with(name, 'palisade-${ENV_NAME}-pg-')].name | [0]" -o tsv)"
ST_NAME="$(az storage account list -g "$RG" --query "[?starts_with(name, 'pal')].name | [0]" -o tsv)"
ADMIN_APP="palisade-${ENV_NAME}-admin"
AGENT_APP="palisade-${ENV_NAME}-agent"
PG_NSG="palisade-${ENV_NAME}-pg-nsg"
PE_NSG="palisade-${ENV_NAME}-pe-nsg"

# 1. PostgreSQL public network access disabled
PG_PUB="$(az postgres flexible-server show -g "$RG" -n "$PG_NAME" --query network.publicNetworkAccess -o tsv 2>/dev/null || echo 'Unknown')"
check "1. PostgreSQL publicNetworkAccess == Disabled ($PG_PUB)" "$([[ "$PG_PUB" == "Disabled" ]] && echo true || echo false)"

# 2. PostgreSQL require_secure_transport == ON
PG_SSL="$(az postgres flexible-server parameter show -g "$RG" --server-name "$PG_NAME" --name require_secure_transport --query value -o tsv 2>/dev/null || echo 'OFF')"
check "2. PostgreSQL require_secure_transport == ON ($PG_SSL)" "$([[ "$(tr '[:lower:]' '[:upper:]' <<< "$PG_SSL")" == "ON" ]] && echo true || echo false)"

# 3. PostgreSQL ssl_min_protocol_version >= TLSv1.2
PG_TLS="$(az postgres flexible-server parameter show -g "$RG" --server-name "$PG_NAME" --name ssl_min_protocol_version --query value -o tsv 2>/dev/null || echo '')"
check "3. PostgreSQL ssl_min_protocol_version == TLSv1.2 ($PG_TLS)" "$([[ "$PG_TLS" == "TLSv1.2" || "$PG_TLS" == "TLSv1.3" ]] && echo true || echo false)"

# 4. PostgreSQL NSG denies lateral VNet traffic
PG_NSG_DENY="$(az network nsg rule show -g "$RG" --nsg-name "$PG_NSG" -n DenyOtherVnetInbound --query access -o tsv 2>/dev/null || echo '')"
check "4. PostgreSQL NSG ($PG_NSG) enforces DenyOtherVnetInbound" "$([[ "$PG_NSG_DENY" == "Deny" ]] && echo true || echo false)"

# 5. Private Endpoints NSG denies lateral VNet traffic
PE_NSG_DENY="$(az network nsg rule show -g "$RG" --nsg-name "$PE_NSG" -n DenyOtherVnetInbound --query access -o tsv 2>/dev/null || echo '')"
check "5. Private Endpoints NSG ($PE_NSG) enforces DenyOtherVnetInbound" "$([[ "$PE_NSG_DENY" == "Deny" ]] && echo true || echo false)"

# 6. Storage allowSharedKeyAccess == false
ST_SHARED="$(az storage account show -g "$RG" -n "$ST_NAME" --query allowSharedKeyAccess -o tsv 2>/dev/null || echo 'true')"
check "6. Storage Account allowSharedKeyAccess == false ($ST_SHARED)" "$([[ "$ST_SHARED" == "false" ]] && echo true || echo false)"

# 7. Storage allowBlobPublicAccess == false
ST_PUB="$(az storage account show -g "$RG" -n "$ST_NAME" --query allowBlobPublicAccess -o tsv 2>/dev/null || echo 'true')"
check "7. Storage Account allowBlobPublicAccess == false ($ST_PUB)" "$([[ "$ST_PUB" == "false" ]] && echo true || echo false)"

# 8. Storage firewall defaultAction == Deny
ST_FW="$(az storage account show -g "$RG" -n "$ST_NAME" --query networkRuleSet.defaultAction -o tsv 2>/dev/null || echo 'Allow')"
check "8. Storage Account networkAcls.defaultAction == Deny ($ST_FW)" "$([[ "$ST_FW" == "Deny" ]] && echo true || echo false)"

# 9. Admin Container App uses immutable @sha256 digest
ADMIN_IMG="$(az containerapp show -g "$RG" -n "$ADMIN_APP" --query "properties.template.containers[?name=='palisade-server'].image | [0]" -o tsv 2>/dev/null || echo '')"
check "9. Admin Container App pinned by @sha256 digest" "$([[ "$ADMIN_IMG" == *"@sha256:"* ]] && echo true || echo false)"

# 10. Agent Container App uses immutable @sha256 digest
AGENT_IMG="$(az containerapp show -g "$RG" -n "$AGENT_APP" --query "properties.template.containers[?name=='palisade-server'].image | [0]" -o tsv 2>/dev/null || echo '')"
check "10. Agent Container App pinned by @sha256 digest" "$([[ "$AGENT_IMG" == *"@sha256:"* ]] && echo true || echo false)"

# 11. Admin Container App allowInsecure == false
ADMIN_INSEC="$(az containerapp show -g "$RG" -n "$ADMIN_APP" --query properties.configuration.ingress.allowInsecure -o tsv 2>/dev/null || echo 'true')"
check "11. Admin Container App allowInsecure == false" "$([[ "$ADMIN_INSEC" == "false" ]] && echo true || echo false)"

# 12. Agent Container App uses TCP passthrough for end-to-end mTLS
AGENT_TRANS="$(az containerapp show -g "$RG" -n "$AGENT_APP" --query properties.configuration.ingress.transport -o tsv 2>/dev/null || echo '')"
check "12. Agent Container App ingress transport == Tcp (mTLS passthrough)" "$([[ "$(tr '[:upper:]' '[:lower:]' <<< "$AGENT_TRANS")" == "tcp" ]] && echo true || echo false)"

# 13. Admin Container App latest revision healthy
ADMIN_REV="$(az containerapp show -g "$RG" -n "$ADMIN_APP" --query properties.runningStatus -o tsv 2>/dev/null || echo '')"
check "13. Admin Container App runningStatus == Running ($ADMIN_REV)" "$([[ "$ADMIN_REV" == "Running" ]] && echo true || echo false)"

# 14. Agent Container App latest revision healthy
AGENT_REV="$(az containerapp show -g "$RG" -n "$AGENT_APP" --query properties.runningStatus -o tsv 2>/dev/null || echo '')"
check "14. Agent Container App runningStatus == Running ($AGENT_REV)" "$([[ "$AGENT_REV" == "Running" ]] && echo true || echo false)"

echo ""
echo "Verification summary: ${PASS} passed, ${FAIL} failed."
[[ "$FAIL" -eq 0 ]]
