#!/usr/bin/env bash
# Safe resource group teardown for Palisade on Microsoft Azure.
#
# Usage:
#   ./deploy/azure/destroy.sh --resource-group rg-palisade-dev [--yes]
set -euo pipefail

RG=""
CONFIRMED="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --resource-group|-g) RG="$2"; shift 2 ;;
    --yes) CONFIRMED="true"; shift ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$RG" ]] || { echo "Required: --resource-group <rg>" >&2; exit 2; }
command -v az >/dev/null || { echo "Azure CLI (az) is required." >&2; exit 1; }

echo "Resources currently in resource group '$RG':"
az resource list --resource-group "$RG" --output table

KV_COUNT="$(az keyvault list -g "$RG" --query "length(@)" -o tsv 2>/dev/null || echo 0)"
if [[ "$KV_COUNT" -gt 0 ]]; then
  echo ""
  echo "WARNING: $KV_COUNT Azure Key Vault(s) exist in '$RG'. Vaults with purge protection remain soft-deleted for up to 90 days."
fi

if [[ "$CONFIRMED" != "true" ]]; then
  read -r -p "Type '$RG' to confirm permanent deletion: " REPLY
  [[ "$REPLY" == "$RG" ]] || { echo "Aborted."; exit 1; }
fi

az group delete --name "$RG" --yes --no-wait
echo "Deletion requested for resource group '$RG'."
