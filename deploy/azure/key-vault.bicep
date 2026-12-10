targetScope = 'resourceGroup'

@description('Azure region for the Key Vault.')
param location string = resourceGroup().location

@description('Short environment name (2-16 lowercase alphanumeric characters or hyphens).')
@minLength(2)
@maxLength(16)
param environmentName string = 'prod'

@description('Key Vault SKU. Premium provides FIPS 140-3 Level 3 HSM-backed keys for policy signing and CA material.')
@allowed([
  'standard'
  'premium'
])
param skuName string = 'premium'

@description('Soft-delete retention window in days (7-90).')
@minValue(7)
@maxValue(90)
param softDeleteRetentionInDays int = 90

@description('Enable purge protection (mandatory for IRAP / PROTECTED; cannot be disabled once enabled).')
param enablePurgeProtection bool = true

@description('Optional Log Analytics Workspace resource ID for AuditEvent diagnostic logging.')
param logAnalyticsWorkspaceId string = ''

@description('Disable public network access when attaching a Private Endpoint in the workload VNet.')
param disablePublicNetworkAccess bool = false

@description('Tags applied to the Key Vault.')
param tags object = {
  application: 'palisade'
  environment: environmentName
  managedBy: 'bicep'
}

var suffix = take(uniqueString(resourceGroup().id), 6)
var envCompact = take(replace(toLower(environmentName), '-', ''), 8)
var vaultName = toLower('pal-${envCompact}-kv-${suffix}')

resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: vaultName
  location: location
  tags: tags
  properties: {
    tenantId: subscription().tenantId
    sku: {
      family: 'A'
      name: skuName
    }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: softDeleteRetentionInDays
    enablePurgeProtection: enablePurgeProtection ? true : null
    enabledForDeployment: false
    enabledForDiskEncryption: false
    enabledForTemplateDeployment: false
    publicNetworkAccess: disablePublicNetworkAccess ? 'Disabled' : 'Enabled'
    networkAcls: {
      bypass: 'AzureServices'
      defaultAction: disablePublicNetworkAccess ? 'Deny' : 'Allow'
    }
  }
}

resource kvDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = if (!empty(logAnalyticsWorkspaceId)) {
  name: 'palisade-kv-audit'
  scope: keyVault
  properties: {
    workspaceId: logAnalyticsWorkspaceId
    logs: [
      {
        categoryGroup: 'audit'
        enabled: true
      }
      {
        categoryGroup: 'allLogs'
        enabled: true
      }
    ]
    metrics: [
      {
        category: 'AllMetrics'
        enabled: true
      }
    ]
  }
}

output keyVaultName string = keyVault.name
output keyVaultUri string = keyVault.properties.vaultUri
output keyVaultResourceId string = keyVault.id
