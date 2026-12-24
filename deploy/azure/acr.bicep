targetScope = 'resourceGroup'

@description('Azure region for the container registry.')
param location string = resourceGroup().location

@description('Short environment name (2-16 lowercase alphanumeric characters or hyphens).')
@minLength(2)
@maxLength(16)
param environmentName string = 'prod'

@description('Azure Container Registry SKU. Use Premium for Private Link, zone redundancy, and content trust.')
@allowed([
  'Basic'
  'Standard'
  'Premium'
])
param skuName string = 'Basic'

@description('Enable availability-zone redundancy (requires Premium SKU in an AZ-capable region).')
param zoneRedundancy bool = false

@description('Tags applied to the registry.')
param tags object = {
  application: 'palisade'
  environment: environmentName
  managedBy: 'bicep'
}

var suffix = take(uniqueString(resourceGroup().id), 6)
var envCompact = replace(toLower(environmentName), '-', '')
var acrName = toLower('palisade${envCompact}acr${suffix}')

resource acr 'Microsoft.ContainerRegistry/registries@2023-11-01-preview' = {
  name: acrName
  location: location
  tags: tags
  sku: {
    name: skuName
  }
  properties: {
    adminUserEnabled: false
    anonymousPullEnabled: false
    publicNetworkAccess: 'Enabled'
    networkRuleBypassOptions: 'AzureServices'
    zoneRedundancy: (skuName == 'Premium' && zoneRedundancy) ? 'Enabled' : 'Disabled'
    // Exports can only be turned off together with public network access, which the build needs.
    policies: {
      quarantinePolicy: {
        status: 'disabled'
      }
      retentionPolicy: {
        days: 30
        status: skuName == 'Premium' ? 'enabled' : 'disabled'
      }
    }
  }
}

output acrName string = acr.name
output acrLoginServer string = acr.properties.loginServer
output acrResourceId string = acr.id
