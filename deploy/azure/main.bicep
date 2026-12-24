targetScope = 'resourceGroup'

@description('Azure region for all Palisade workload resources (for example australiaeast or australiasoutheast).')
param location string = resourceGroup().location

@description('Short environment name used in resource names (2-16 lowercase alphanumeric characters or hyphens).')
@minLength(2)
@maxLength(16)
param environmentName string = 'prod'

@description('Immutable container image for palisade-server pinned by @sha256 digest (never :latest).')
param image string

@description('Public HTTPS hostname for the Admin Console and REST API (must match a SAN on tlsServerCertPem).')
param adminPublicHostname string

@description('Public TLS hostname for the Windows Agent mTLS listener (must match a SAN on tlsServerCertPem).')
param agentPublicHostname string

@description('TLS cipher policy for palisade-server listeners.')
@allowed([
  'default'
  'asd-strict'
])
param tlsProfile string = 'default'

@description('Minimum TLS version for palisade-server listeners.')
@allowed([
  '1.2'
  '1.3'
])
param tlsMinVersion string = '1.2'

@description('Optional comma-separated NTP servers for palisade-server SNTP clock health check (ISM-0988).')
param ntpServers string = 'time.windows.com,au.pool.ntp.org'

@description('Log level for palisade-server structured JSON logs.')
@allowed([
  'error'
  'warn'
  'info'
  'debug'
])
param logLevel string = 'info'

@description('PostgreSQL administrator login name (used once to bootstrap palisade_owner and palisade_app roles).')
param postgresAdminUser string = 'pgbootstrapadmin'

@secure()
@description('PostgreSQL administrator password.')
param postgresAdminPassword string

@description('PostgreSQL database name.')
param postgresDatabaseName string = 'palisade'

@description('PostgreSQL runtime role name (NOSUPERUSER NOBYPASSRLS, member of palisade_runtime).')
param postgresRuntimeUser string = 'palisade_app'

@secure()
@description('PostgreSQL runtime role password (written to 0600 secret file inside container emptyDir).')
param postgresRuntimePassword string

@secure()
@minLength(43)
@description('Key that encrypts the secrets in stored management state: 32 bytes as hex or base64 (secrets/management-kek.key). Back it up; the server cannot start without it.')
param managementKek string

@description('PostgreSQL migration/owner role name (owns schema, used only for migrate up).')
param postgresOwnerUser string = 'palisade_owner'

@secure()
@description('PostgreSQL migration/owner role password (optional; leave empty on runtime pods when running migrations via separate job).')
param postgresOwnerPassword string = ''

@description('Enable automatic forward-only migrations on Admin container startup (set false for controlled change windows).')
param autoMigrate bool = false

@description('Deploy the job that creates the database, its logins, the schema and the first administrator. deploy.sh deploys and runs it before the apps, and then deletes it.')
param deploySetupJob bool = false

@description('Deploy the Admin and Agent apps. They only start once the setup job has run.')
param deployApps bool = true

@secure()
@description('Password of the first administrator, for the setup job. 14 characters or more.')
param firstAdminPassword string = ''

@description('Username of the first administrator, for the setup job.')
param firstAdminUsername string = 'breakglass-admin'

@description('Email address of the first administrator, for the setup job.')
param firstAdminEmail string = 'breakglass-admin@${adminPublicHostname}'

@description('PEM-encoded server certificate chain (leaf first) covering adminPublicHostname and agentPublicHostname.')
param tlsServerCertPem string

@secure()
@description('PEM-encoded server private key matching tlsServerCertPem (materialised as 0600 file at runtime).')
param tlsServerKeyPem string

@description('PEM-encoded Agent Issuing CA certificate bundle used by the Agent listener to verify mTLS client certificates.')
param agentClientCaCertPem string

@secure()
@description('''What the server needs to enrol agents, from the directory that `palisade-server init` makes. Leave it empty to run a server that agents cannot join.
Members: rootCaCertPem (tls/root-ca.crt), issuingCaKeyPem (tls/agent-ca.key), trustSetBase64 (tls/trust-set.bin in base64), pepper (secrets/enrol-pepper.key), escrowKek (secrets/escrow-kek.key), policySigningKeyPem (secrets/policy-signing.key), unlockSigningKeyPem (secrets/unlock-signing.key).''')
param enrolment object = {}

@description('Optional existing Azure Container Registry name (in this resource group) for Managed Identity AcrPull.')
param acrName string = ''

@description('Optional existing Azure Key Vault name (in this resource group) for Managed Identity Key Vault Secrets User RBAC and optional Private Endpoint.')
param keyVaultName string = ''

@description('Virtual Network CIDR block.')
param vnetAddressPrefix string = '10.70.0.0/16'

@description('Container Apps Workload Profiles delegated subnet CIDR (/23 minimum).')
param appsSubnetPrefix string = '10.70.0.0/23'

@description('PostgreSQL Flexible Server delegated subnet CIDR.')
param postgresSubnetPrefix string = '10.70.2.0/24'

@description('Private Endpoints subnet CIDR (Storage / Key Vault / ACR Private Endpoints).')
param privateEndpointsSubnetPrefix string = '10.70.3.0/24'

@description('Deploy Container Apps Environment as internal VNet ILB only (required for PROTECTED / Front Door Private Link / App Gateway WAF v2).')
param internalIngressOnly bool = false

@description('Port that browsers and enrolling agents use for adminPublicHostname: 8443 when they reach the Container App directly, 443 behind an edge such as Front Door.')
param adminPublicPort int = internalIngressOnly ? 443 : 8443

@description('Enable availability-zone redundancy on the Container Apps Environment (requires AZ-capable region such as australiaeast).')
param zoneRedundantContainerApps bool = false

@description('Optional IP allow-list CIDR blocks for Admin Container App ingress when internalIngressOnly is false.')
param adminAllowedIpCidrs array = []

@description('PostgreSQL Flexible Server SKU name (Standard_B1ms dev, Standard_B2s small prod, Standard_D2ds_v4 enterprise/PROTECTED).')
param postgresSkuName string = 'Standard_B2s'

@description('PostgreSQL Flexible Server SKU tier.')
@allowed([
  'Burstable'
  'GeneralPurpose'
  'MemoryOptimized'
])
param postgresSkuTier string = 'Burstable'

@description('PostgreSQL storage size in GiB.')
@minValue(32)
param postgresStorageSizeGB int = 64

@description('PostgreSQL automated backup retention in days (7-35).')
@minValue(7)
@maxValue(35)
param postgresBackupRetentionDays int = 14

@description('PostgreSQL geo-redundant backup setting.')
@allowed([
  'Disabled'
  'Enabled'
])
param postgresGeoRedundantBackup string = 'Disabled'

@description('PostgreSQL high availability mode (ZoneRedundant requires GeneralPurpose or MemoryOptimized).')
@allowed([
  'Disabled'
  'SameZone'
  'ZoneRedundant'
])
param postgresHighAvailabilityMode string = 'Disabled'

@description('Storage Account SKU for signed TUF updates and immutable audit archives.')
@allowed([
  'Standard_LRS'
  'Standard_ZRS'
  'Standard_GRS'
  'Standard_GZRS'
])
param storageSkuName string = 'Standard_ZRS'

@description('Attach Private Endpoints for Blob Storage (and Key Vault when keyVaultName is provided) and disable public storage network access.')
param enablePrivateEndpoints bool = false

@description('Admin Container App CPU cores.')
param adminCpu string = '1.0'

@description('Admin Container App memory.')
param adminMemory string = '2Gi'

@description('Admin Container App minimum replicas.')
@minValue(1)
@maxValue(20)
param adminMinReplicas int = 1

@description('Admin Container App maximum replicas.')
@minValue(1)
@maxValue(20)
param adminMaxReplicas int = 5

@description('Agent mTLS Container App CPU cores.')
param agentCpu string = '1.0'

@description('Agent mTLS Container App memory.')
param agentMemory string = '2Gi'

@description('Agent mTLS Container App minimum replicas.')
@minValue(1)
@maxValue(30)
param agentMinReplicas int = 1

@description('Agent mTLS Container App maximum replicas.')
@minValue(1)
@maxValue(30)
param agentMaxReplicas int = 10

@description('Log Analytics Workspace retention in days (30-730; use >= 365 for ISM / PROTECTED).')
@minValue(30)
@maxValue(730)
param logRetentionInDays int = 90

@description('Helper container image used by initContainers to set strict 0600 permissions on mounted config/key files.')
param initContainerImage string = 'registry.access.redhat.com/ubi9/ubi-minimal:9.5'

@description('Resource tags applied to all resources.')
param tags object = {
  application: 'palisade'
  environment: environmentName
  managedBy: 'bicep'
}

var env = toLower(environmentName)
var envCompact = replace(env, '-', '')
var suffix = take(uniqueString(resourceGroup().id), 6)

var vnetName = 'palisade-${env}-vnet'
var appsSubnetName = 'palisade-${env}-apps-subnet'
var postgresSubnetName = 'palisade-${env}-postgres-subnet'
var peSubnetName = 'palisade-${env}-private-endpoints-subnet'
var pgNsgName = 'palisade-${env}-pg-nsg'
var peNsgName = 'palisade-${env}-pe-nsg'
var logAnalyticsName = 'palisade-${env}-logs'
var appInsightsName = 'palisade-${env}-ai'
var postgresName = 'palisade-${env}-pg-${suffix}'
var storageName = toLower('pal${take(envCompact, 8)}st${suffix}')
var appsEnvName = 'palisade-${env}-apps'
var adminAppName = 'palisade-${env}-admin'
var agentAppName = 'palisade-${env}-agent'
var setupJobName = 'palisade-${env}-setup'

// Built-in Azure RBAC role definition IDs (least-privilege data plane only)
var acrPullRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7f951dda-4ed3-4680-a7ca-43fe172d538d')
var storageBlobDataContributorRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe')
var keyVaultSecretsUserRoleId = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')

var hasAcr = !empty(acrName)
var hasKeyVault = !empty(keyVaultName)
var hasEnrolment = !empty(enrolment)
var hasOwnerMigration = !empty(postgresOwnerPassword) && autoMigrate

var adminIpRestrictions = [
  for (cidr, idx) in adminAllowedIpCidrs: {
    name: 'allow-cidr-${idx}'
    ipAddressRange: cidr
    action: 'Allow'
    description: 'Approved administrator CIDR block'
  }
]

// Init script run inside the ephemeral initContainer to materialize secret files
// with strict 0600 permissions (required fail-closed by palisade-server secret.rs)
// and render /run/palisade/config/server.toml without embedding secrets in TOML.
var initScriptCommon = '''
set -eu
umask 077
mkdir -p /run/palisade/secrets /run/palisade/tls /run/palisade/config
install -m 0600 /mnt/secrets/server-key /run/palisade/tls/server.key
install -m 0644 /mnt/secrets/server-cert /run/palisade/tls/server.crt
install -m 0644 /mnt/secrets/agent-ca /run/palisade/tls/agent-ca.crt
install -m 0600 /mnt/secrets/db-runtime-pw /run/palisade/secrets/db-runtime.password
install -m 0600 /mnt/secrets/management-kek /run/palisade/secrets/management-kek.key
for name in db-owner-pw:db-owner pg-admin-pw:pg-admin first-admin-pw:first-admin; do
  if [ -s "/mnt/secrets/${name%%:*}" ]; then
    install -m 0600 "/mnt/secrets/${name%%:*}" "/run/palisade/secrets/${name##*:}.password"
  fi
done
cat > /run/palisade/config/server.toml <<EOF
[deployment]
profile = "standard"

[tls]
cert_file = "/run/palisade/tls/server.crt"
key_file = "/run/palisade/tls/server.key"
min_version = "${PALISADE_TLS_MIN_VERSION}"
profile = "${PALISADE_TLS_PROFILE}"

[listen.admin]
bind = "0.0.0.0"
port = 8443
public_url = "https://${PALISADE_ADMIN_HOST}:${PALISADE_ADMIN_PORT}"
body_limit_bytes = 16777216
request_timeout_secs = 30
max_connections = 4096

[listen.agent]
bind = "0.0.0.0"
port = 8444
public_url = "https://${PALISADE_AGENT_HOST}:8444"
client_ca_file = "/run/palisade/tls/agent-ca.crt"
body_limit_bytes = 8388608
request_timeout_secs = 30
max_connections = 4096

[listen.metrics]
bind = "127.0.0.1"
port = 9464

[shutdown]
grace_secs = 30

[log]
level = "${PALISADE_LOG_LEVEL}"

[management]
kek_file = "/run/palisade/secrets/management-kek.key"

[database]
host = "${PALISADE_DB_HOST}"
port = 5432
name = "${PALISADE_DB_NAME}"
user = "${PALISADE_DB_USER}"
password_file = "/run/palisade/secrets/db-runtime.password"
tls = "verify-full"
max_connections = 16
connect_timeout_secs = 5
auto_migrate = ${PALISADE_AUTO_MIGRATE}
EOF
if [ "${PALISADE_AUTO_MIGRATE}" = "true" ] && [ -s /run/palisade/secrets/db-owner.password ]; then
  cat >> /run/palisade/config/server.toml <<EOF

[database.migration]
user = "${PALISADE_DB_OWNER}"
password_file = "/run/palisade/secrets/db-owner.password"
EOF
fi
if [ -s /mnt/secrets/enrol-issuing-key ]; then
  install -m 0644 /mnt/secrets/enrol-root-ca /run/palisade/tls/root-ca.crt
  install -m 0600 /mnt/secrets/enrol-issuing-key /run/palisade/tls/agent-ca.key
  base64 -d /mnt/secrets/enrol-trust-set > /run/palisade/tls/trust-set.bin
  for name in enrol-pepper escrow-kek policy-signing unlock-signing; do
    install -m 0600 "/mnt/secrets/$name" "/run/palisade/secrets/$name.key"
  done
  cat >> /run/palisade/config/server.toml <<EOF

[enrol]
root_cert_file = "/run/palisade/tls/root-ca.crt"
issuing_cert_file = "/run/palisade/tls/agent-ca.crt"
issuing_key_file = "/run/palisade/tls/agent-ca.key"
trust_set_file = "/run/palisade/tls/trust-set.bin"
pepper_file = "/run/palisade/secrets/enrol-pepper.key"
policy_key_file = "/run/palisade/secrets/policy-signing.key"
unlock_key_file = "/run/palisade/secrets/unlock-signing.key"
escrow_kek_file = "/run/palisade/secrets/escrow-kek.key"
EOF
fi
# This runs as root, and palisade-server as 65532, which must own its secrets.
chown -R 65532:65532 /run/palisade/secrets /run/palisade/tls /run/palisade/config
'''

// ---------------------------------------------------------------------------
// 1. Observability (Log Analytics + Application Insights)
// ---------------------------------------------------------------------------

resource logAnalytics 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: logAnalyticsName
  location: location
  tags: tags
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: logRetentionInDays
    features: {
      enableLogAccessUsingOnlyResourcePermissions: true
    }
  }
}

resource appInsights 'Microsoft.Insights/components@2020-02-02' = {
  name: appInsightsName
  location: location
  kind: 'web'
  tags: tags
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: logAnalytics.id
    publicNetworkAccessForIngestion: 'Enabled'
    publicNetworkAccessForQuery: 'Enabled'
  }
}

// ---------------------------------------------------------------------------
// 2. Network Security Groups, VNet, Subnets, and Private DNS
// ---------------------------------------------------------------------------

resource pgNsg 'Microsoft.Network/networkSecurityGroups@2023-11-01' = {
  name: pgNsgName
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'AllowAppsToPostgresTls'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: appsSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: postgresSubnetPrefix
          destinationPortRange: '5432'
          description: 'Allow TLS PostgreSQL traffic strictly from Container Apps subnet'
        }
      }
      {
        name: 'DenyOtherVnetInbound'
        properties: {
          priority: 4000
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourceAddressPrefix: 'VirtualNetwork'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
          description: 'Deny lateral VNet access to PostgreSQL subnet'
        }
      }
    ]
  }
}

resource peNsg 'Microsoft.Network/networkSecurityGroups@2023-11-01' = {
  name: peNsgName
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'AllowAppsToPrivateEndpointsHttps'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: appsSubnetPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: privateEndpointsSubnetPrefix
          destinationPortRange: '443'
          description: 'Allow HTTPS from Container Apps subnet to Storage and Key Vault Private Endpoints'
        }
      }
      {
        name: 'DenyOtherVnetInbound'
        properties: {
          priority: 4000
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourceAddressPrefix: 'VirtualNetwork'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
          description: 'Deny lateral VNet access to Private Endpoints subnet'
        }
      }
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2023-11-01' = {
  name: vnetName
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: [
        vnetAddressPrefix
      ]
    }
    subnets: [
      {
        name: appsSubnetName
        properties: {
          addressPrefix: appsSubnetPrefix
          delegations: [
            {
              name: 'Microsoft.App.environments'
              properties: {
                serviceName: 'Microsoft.App/environments'
              }
            }
          ]
          serviceEndpoints: [
            {
              service: 'Microsoft.Storage'
            }
            {
              service: 'Microsoft.KeyVault'
            }
          ]
        }
      }
      {
        name: postgresSubnetName
        properties: {
          addressPrefix: postgresSubnetPrefix
          networkSecurityGroup: {
            id: pgNsg.id
          }
          delegations: [
            {
              name: 'Microsoft.DBforPostgreSQL.flexibleServers'
              properties: {
                serviceName: 'Microsoft.DBforPostgreSQL/flexibleServers'
              }
            }
          ]
        }
      }
      {
        name: peSubnetName
        properties: {
          addressPrefix: privateEndpointsSubnetPrefix
          networkSecurityGroup: {
            id: peNsg.id
          }
          privateEndpointNetworkPolicies: 'Enabled'
        }
      }
    ]
  }
}

resource pgPrivateDnsZone 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: 'privatelink.postgres.database.azure.com'
  location: 'global'
  tags: tags
}

resource pgDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = {
  parent: pgPrivateDnsZone
  name: '${vnetName}-pg-link'
  location: 'global'
  properties: {
    registrationEnabled: false
    virtualNetwork: {
      id: vnet.id
    }
  }
}

resource blobPrivateDnsZone 'Microsoft.Network/privateDnsZones@2020-06-01' = if (enablePrivateEndpoints) {
  name: 'privatelink.blob.${environment().suffixes.storage}'
  location: 'global'
  tags: tags
}

resource blobDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = if (enablePrivateEndpoints) {
  parent: blobPrivateDnsZone
  name: '${vnetName}-blob-link'
  location: 'global'
  properties: {
    registrationEnabled: false
    virtualNetwork: {
      id: vnet.id
    }
  }
}

resource kvPrivateDnsZone 'Microsoft.Network/privateDnsZones@2020-06-01' = if (enablePrivateEndpoints && hasKeyVault) {
  name: 'privatelink.vaultcore.azure.net'
  location: 'global'
  tags: tags
}

resource kvDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = if (enablePrivateEndpoints && hasKeyVault) {
  parent: kvPrivateDnsZone
  name: '${vnetName}-kv-link'
  location: 'global'
  properties: {
    registrationEnabled: false
    virtualNetwork: {
      id: vnet.id
    }
  }
}

// ---------------------------------------------------------------------------
// 3. Dedicated User-Assigned Managed Identities (Plane Separation)
// ---------------------------------------------------------------------------

resource acrPullIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = if (hasAcr) {
  name: 'palisade-${env}-acr-pull'
  location: location
  tags: tags
}

resource storageIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'palisade-${env}-storage-mi'
  location: location
  tags: tags
}

resource keyVaultIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = if (hasKeyVault) {
  name: 'palisade-${env}-kv-secrets'
  location: location
  tags: tags
}

resource existingAcr 'Microsoft.ContainerRegistry/registries@2023-11-01-preview' existing = if (hasAcr) {
  name: acrName
}

resource acrPullAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (hasAcr) {
  name: guid(resourceGroup().id, acrName, 'palisade-acr-pull')
  scope: existingAcr
  properties: {
    principalId: acrPullIdentity!.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: acrPullRoleId
  }
}

resource existingKeyVault 'Microsoft.KeyVault/vaults@2023-07-01' existing = if (hasKeyVault) {
  name: keyVaultName
}

resource kvSecretsAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (hasKeyVault) {
  name: guid(resourceGroup().id, keyVaultName, 'palisade-kv-secrets-user')
  scope: existingKeyVault
  properties: {
    principalId: keyVaultIdentity!.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: keyVaultSecretsUserRoleId
  }
}

// ---------------------------------------------------------------------------
// 4. Private Azure Database for PostgreSQL Flexible Server v16
// ---------------------------------------------------------------------------

resource postgres 'Microsoft.DBforPostgreSQL/flexibleServers@2023-12-01-preview' = {
  name: postgresName
  location: location
  tags: tags
  sku: {
    name: postgresSkuName
    tier: postgresSkuTier
  }
  properties: {
    version: '16'
    administratorLogin: postgresAdminUser
    administratorLoginPassword: postgresAdminPassword
    network: {
      delegatedSubnetResourceId: vnet.properties.subnets[1].id
      privateDnsZoneArmResourceId: pgPrivateDnsZone.id
      publicNetworkAccess: 'Disabled'
    }
    storage: {
      storageSizeGB: postgresStorageSizeGB
      autoGrow: 'Enabled'
    }
    backup: {
      backupRetentionDays: postgresBackupRetentionDays
      geoRedundantBackup: postgresGeoRedundantBackup
    }
    highAvailability: {
      mode: postgresHighAvailabilityMode
    }
  }
  dependsOn: [
    pgDnsLink
  ]
}

// One after the other: the server refuses a setting while it applies another.
resource pgRequireSsl 'Microsoft.DBforPostgreSQL/flexibleServers/configurations@2023-12-01-preview' = {
  parent: postgres
  name: 'require_secure_transport'
  properties: {
    value: 'ON'
    source: 'user-override'
  }
}

resource pgMinTls 'Microsoft.DBforPostgreSQL/flexibleServers/configurations@2023-12-01-preview' = {
  parent: postgres
  name: 'ssl_min_protocol_version'
  properties: {
    value: 'TLSv1.2'
    source: 'user-override'
  }
  dependsOn: [
    pgRequireSsl
  ]
}

resource pgLogConnections 'Microsoft.DBforPostgreSQL/flexibleServers/configurations@2023-12-01-preview' = {
  parent: postgres
  name: 'log_connections'
  properties: {
    value: 'ON'
    source: 'user-override'
  }
  dependsOn: [
    pgMinTls
  ]
}

resource pgLogDisconnections 'Microsoft.DBforPostgreSQL/flexibleServers/configurations@2023-12-01-preview' = {
  parent: postgres
  name: 'log_disconnections'
  properties: {
    value: 'ON'
    source: 'user-override'
  }
  dependsOn: [
    pgLogConnections
  ]
}

resource pgDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'palisade-pg-diagnostics'
  scope: postgres
  properties: {
    workspaceId: logAnalytics.id
    logs: [
      {
        category: 'PostgreSQLLogs'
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

// ---------------------------------------------------------------------------
// 5. Private Storage Account (TUF Updates & Audit Archives, Shared Key Disabled)
// ---------------------------------------------------------------------------

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageName
  location: location
  tags: tags
  kind: 'StorageV2'
  sku: {
    name: storageSkuName
  }
  properties: {
    accessTier: 'Hot'
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    allowCrossTenantReplication: false
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
    publicNetworkAccess: enablePrivateEndpoints ? 'Disabled' : 'Enabled'
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'AzureServices'
      virtualNetworkRules: enablePrivateEndpoints
        ? []
        : [
            {
              id: vnet.properties.subnets[0].id
              action: 'Allow'
            }
          ]
    }
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: storage
  name: 'default'
  properties: {
    deleteRetentionPolicy: {
      enabled: true
      days: 14
    }
    containerDeleteRetentionPolicy: {
      enabled: true
      days: 14
    }
    isVersioningEnabled: true
  }
}

resource updatesContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: 'palisade-updates'
  properties: {
    publicAccess: 'None'
  }
}

resource auditArchiveContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: 'palisade-audit-archive'
  properties: {
    publicAccess: 'None'
  }
}

resource updatesBlobRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storage.id, 'palisade-updates', 'storage-blob-contributor')
  scope: updatesContainer
  properties: {
    principalId: storageIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: storageBlobDataContributorRoleId
  }
}

resource auditBlobRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storage.id, 'palisade-audit-archive', 'storage-blob-contributor')
  scope: auditArchiveContainer
  properties: {
    principalId: storageIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: storageBlobDataContributorRoleId
  }
}

resource blobDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'palisade-blob-diagnostics'
  scope: blobService
  properties: {
    workspaceId: logAnalytics.id
    logs: [
      {
        category: 'StorageRead'
        enabled: true
      }
      {
        category: 'StorageWrite'
        enabled: true
      }
      {
        category: 'StorageDelete'
        enabled: true
      }
    ]
    metrics: [
      {
        category: 'Transaction'
        enabled: true
      }
    ]
  }
}

resource blobPrivateEndpoint 'Microsoft.Network/privateEndpoints@2023-11-01' = if (enablePrivateEndpoints) {
  name: 'palisade-${env}-blob-pe'
  location: location
  tags: tags
  properties: {
    subnet: {
      id: vnet.properties.subnets[2].id
    }
    privateLinkServiceConnections: [
      {
        name: 'palisade-blob-plsc'
        properties: {
          privateLinkServiceId: storage.id
          groupIds: [
            'blob'
          ]
        }
      }
    ]
  }
}

resource blobPeDnsZoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2023-11-01' = if (enablePrivateEndpoints) {
  parent: blobPrivateEndpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'privatelink-blob'
        properties: {
          privateDnsZoneId: blobPrivateDnsZone.id
        }
      }
    ]
  }
}

resource kvPrivateEndpoint 'Microsoft.Network/privateEndpoints@2023-11-01' = if (enablePrivateEndpoints && hasKeyVault) {
  name: 'palisade-${env}-kv-pe'
  location: location
  tags: tags
  properties: {
    subnet: {
      id: vnet.properties.subnets[2].id
    }
    privateLinkServiceConnections: [
      {
        name: 'palisade-kv-plsc'
        properties: {
          privateLinkServiceId: existingKeyVault.id
          groupIds: [
            'vault'
          ]
        }
      }
    ]
  }
}

resource kvPeDnsZoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2023-11-01' = if (enablePrivateEndpoints && hasKeyVault) {
  parent: kvPrivateEndpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'privatelink-vault'
        properties: {
          privateDnsZoneId: kvPrivateDnsZone.id
        }
      }
    ]
  }
}

// ---------------------------------------------------------------------------
// 6. Azure Container Apps Environment (Workload Profiles, VNet-Integrated)
// ---------------------------------------------------------------------------

resource appsEnv 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: appsEnvName
  location: location
  tags: tags
  properties: {
    zoneRedundant: zoneRedundantContainerApps
    vnetConfiguration: {
      infrastructureSubnetId: vnet.properties.subnets[0].id
      internal: internalIngressOnly
    }
    workloadProfiles: [
      {
        name: 'Consumption'
        workloadProfileType: 'Consumption'
      }
    ]
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logAnalytics.properties.customerId
        sharedKey: logAnalytics.listKeys().primarySharedKey
      }
    }
  }
}

resource appsEnvDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'palisade-apps-diagnostics'
  scope: appsEnv
  properties: {
    workspaceId: logAnalytics.id
    logs: [
      {
        category: 'ContainerAppConsoleLogs'
        enabled: true
      }
      {
        category: 'ContainerAppSystemLogs'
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

var enrolSecrets = hasEnrolment
  ? [
      { name: 'enrol-root-ca', value: enrolment.rootCaCertPem }
      { name: 'enrol-issuing-key', value: enrolment.issuingCaKeyPem }
      { name: 'enrol-trust-set', value: enrolment.trustSetBase64 }
      { name: 'enrol-pepper', value: enrolment.pepper }
      { name: 'escrow-kek', value: enrolment.escrowKek }
      { name: 'policy-signing', value: enrolment.policySigningKeyPem }
      { name: 'unlock-signing', value: enrolment.unlockSigningKeyPem }
    ]
  : []

var sharedSecrets = concat(enrolSecrets, [
  {
    name: 'server-cert'
    value: tlsServerCertPem
  }
  {
    name: 'server-key'
    value: tlsServerKeyPem
  }
  {
    name: 'agent-ca'
    value: agentClientCaCertPem
  }
  {
    name: 'db-runtime-pw'
    value: postgresRuntimePassword
  }
  {
    name: 'management-kek'
    value: managementKek
  }
])

// Only what runs migrations gets the password of the schema's owner.
var ownerSecrets = [
  {
    name: 'db-owner-pw'
    value: empty(postgresOwnerPassword) ? 'unused' : postgresOwnerPassword
  }
]
var adminSecrets = hasOwnerMigration ? concat(sharedSecrets, ownerSecrets) : sharedSecrets
var setupSecrets = concat(sharedSecrets, ownerSecrets, [
  {
    name: 'pg-admin-pw'
    value: postgresAdminPassword
  }
  {
    name: 'first-admin-pw'
    value: empty(firstAdminPassword) ? 'unused' : firstAdminPassword
  }
])

var sharedRegistries = hasAcr
  ? [
      {
        server: existingAcr!.properties.loginServer
        identity: acrPullIdentity.id
      }
    ]
  : []

var sharedUserIdentities = union(
  {
    '${storageIdentity.id}': {}
  },
  hasAcr
    ? {
        '${acrPullIdentity.id}': {}
      }
    : {},
  hasKeyVault
    ? {
        '${keyVaultIdentity.id}': {}
      }
    : {}
)

var commonEnv = [
  { name: 'PALISADE_CONFIG', value: '/run/palisade/config/server.toml' }
  { name: 'PALISADE_TLS_MIN_VERSION', value: tlsMinVersion }
  { name: 'PALISADE_TLS_PROFILE', value: tlsProfile }
  { name: 'PALISADE_ADMIN_HOST', value: adminPublicHostname }
  { name: 'PALISADE_ADMIN_PORT', value: string(adminPublicPort) }
  { name: 'PALISADE_AGENT_HOST', value: agentPublicHostname }
  { name: 'PALISADE_LOG_LEVEL', value: logLevel }
  { name: 'PALISADE_DB_HOST', value: postgres.properties.fullyQualifiedDomainName }
  { name: 'PALISADE_DB_NAME', value: postgresDatabaseName }
  { name: 'PALISADE_DB_USER', value: postgresRuntimeUser }
  { name: 'PALISADE_DB_OWNER', value: postgresOwnerUser }
  { name: 'PALISADE_CLOCK__NTP_SERVERS', value: ntpServers }
  { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: appInsights.properties.ConnectionString }
]

// ---------------------------------------------------------------------------
// 7. Setup job: database, logins, schema and first administrator
// ---------------------------------------------------------------------------

// PostgreSQL has no public address and accepts only the apps subnet, so this runs there. Every step
// can run again: an upgrade uses it to apply new migrations before the apps change.
var setupVolumeMounts = [
  { volumeName: 'runtime-state', mountPath: '/run/palisade' }
]
var setupResources = {
  cpu: json('0.5')
  memory: '1Gi'
}

resource setupJob 'Microsoft.App/jobs@2024-03-01' = if (deploySetupJob) {
  name: setupJobName
  location: location
  tags: tags
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: sharedUserIdentities
  }
  properties: {
    environmentId: appsEnv.id
    workloadProfileName: 'Consumption'
    configuration: {
      triggerType: 'Manual'
      manualTriggerConfig: {
        parallelism: 1
        replicaCompletionCount: 1
      }
      replicaTimeout: 900
      replicaRetryLimit: 1
      registries: sharedRegistries
      secrets: setupSecrets
    }
    template: {
      initContainers: [
        {
          name: 'secret-mode-init'
          image: initContainerImage
          command: ['/bin/sh', '-c', initScriptCommon]
          env: concat(commonEnv, [
            { name: 'PALISADE_AUTO_MIGRATE', value: 'true' }
          ])
          resources: setupResources
          volumeMounts: concat(setupVolumeMounts, [
            { volumeName: 'aca-secrets', mountPath: '/mnt/secrets' }
          ])
        }
        {
          name: 'create-database'
          image: image
          args: [
            'create-database'
            '--admin-user'
            postgresAdminUser
            '--admin-password-file'
            '/run/palisade/secrets/pg-admin.password'
          ]
          env: commonEnv
          resources: setupResources
          volumeMounts: setupVolumeMounts
        }
        {
          name: 'migrate'
          image: image
          args: ['migrate', 'up']
          env: commonEnv
          resources: setupResources
          volumeMounts: setupVolumeMounts
        }
      ]
      containers: [
        {
          name: 'first-admin'
          image: image
          args: [
            'create-admin'
            '--if-new'
            '--username'
            firstAdminUsername
            '--email'
            firstAdminEmail
            '--display-name'
            'Break-Glass Super Admin'
            '--password-file'
            '/run/palisade/secrets/first-admin.password'
          ]
          env: commonEnv
          resources: setupResources
          volumeMounts: setupVolumeMounts
        }
      ]
      volumes: [
        {
          name: 'aca-secrets'
          storageType: 'Secret'
        }
        {
          name: 'runtime-state'
          storageType: 'EmptyDir'
        }
      ]
    }
  }
  dependsOn: [
    pgLogDisconnections
  ]
}

// ---------------------------------------------------------------------------
// 8. Container App: Admin Surface (Console, REST API, Enrolment — :8443 TLS)
// ---------------------------------------------------------------------------

resource adminApp 'Microsoft.App/containerApps@2024-03-01' = if (deployApps) {
  name: adminAppName
  location: location
  tags: tags
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: sharedUserIdentities
  }
  properties: {
    managedEnvironmentId: appsEnv.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      registries: sharedRegistries
      secrets: adminSecrets
      ingress: {
        external: true
        targetPort: 8443
        transport: 'tcp'
        allowInsecure: false
        ipSecurityRestrictions: empty(adminIpRestrictions) ? null : adminIpRestrictions
      }
    }
    template: {
      initContainers: [
        {
          name: 'secret-mode-init'
          image: initContainerImage
          command: [
            '/bin/sh'
            '-c'
            initScriptCommon
          ]
          env: concat(commonEnv, [
            { name: 'PALISADE_AUTO_MIGRATE', value: hasOwnerMigration ? 'true' : 'false' }
          ])
          volumeMounts: [
            { volumeName: 'aca-secrets', mountPath: '/mnt/secrets' }
            { volumeName: 'runtime-state', mountPath: '/run/palisade' }
          ]
        }
      ]
      containers: [
        {
          name: 'palisade-server'
          image: image
          args: [
            'serve'
            '--config'
            '/run/palisade/config/server.toml'
          ]
          env: commonEnv
          resources: {
            cpu: json(adminCpu)
            memory: adminMemory
          }
          volumeMounts: [
            { volumeName: 'runtime-state', mountPath: '/run/palisade' }
          ]
          probes: [
            {
              type: 'Startup'
              tcpSocket: {
                port: 8443
              }
              initialDelaySeconds: 5
              periodSeconds: 5
              failureThreshold: 30
            }
            {
              type: 'Liveness'
              tcpSocket: {
                port: 8443
              }
              initialDelaySeconds: 15
              periodSeconds: 20
              failureThreshold: 3
            }
            {
              type: 'Readiness'
              tcpSocket: {
                port: 8443
              }
              initialDelaySeconds: 10
              periodSeconds: 10
              failureThreshold: 3
            }
          ]
        }
      ]
      scale: {
        minReplicas: adminMinReplicas
        maxReplicas: adminMaxReplicas
      }
      volumes: [
        {
          name: 'aca-secrets'
          storageType: 'Secret'
        }
        {
          name: 'runtime-state'
          storageType: 'EmptyDir'
        }
      ]
    }
  }
  dependsOn: [
    pgLogDisconnections
  ]
}

// ---------------------------------------------------------------------------
// 9. Container App: Agent mTLS Surface (Check-in, Policy, Events — :8444 mTLS)
// ---------------------------------------------------------------------------

resource agentApp 'Microsoft.App/containerApps@2024-03-01' = if (deployApps) {
  name: agentAppName
  location: location
  tags: tags
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: sharedUserIdentities
  }
  properties: {
    managedEnvironmentId: appsEnv.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      registries: sharedRegistries
      secrets: sharedSecrets
      ingress: {
        external: true
        targetPort: 8444
        exposedPort: 8444
        transport: 'tcp'
        allowInsecure: false
      }
    }
    template: {
      initContainers: [
        {
          name: 'secret-mode-init'
          image: initContainerImage
          command: [
            '/bin/sh'
            '-c'
            initScriptCommon
          ]
          env: concat(commonEnv, [
            { name: 'PALISADE_AUTO_MIGRATE', value: 'false' }
          ])
          volumeMounts: [
            { volumeName: 'aca-secrets', mountPath: '/mnt/secrets' }
            { volumeName: 'runtime-state', mountPath: '/run/palisade' }
          ]
        }
      ]
      containers: [
        {
          name: 'palisade-server'
          image: image
          args: [
            'serve'
            '--config'
            '/run/palisade/config/server.toml'
          ]
          env: commonEnv
          resources: {
            cpu: json(agentCpu)
            memory: agentMemory
          }
          volumeMounts: [
            { volumeName: 'runtime-state', mountPath: '/run/palisade' }
          ]
          probes: [
            {
              type: 'Startup'
              tcpSocket: {
                port: 8444
              }
              initialDelaySeconds: 5
              periodSeconds: 5
              failureThreshold: 30
            }
            {
              type: 'Liveness'
              tcpSocket: {
                port: 8444
              }
              initialDelaySeconds: 15
              periodSeconds: 20
              failureThreshold: 3
            }
            {
              type: 'Readiness'
              tcpSocket: {
                port: 8444
              }
              initialDelaySeconds: 10
              periodSeconds: 10
              failureThreshold: 3
            }
          ]
        }
      ]
      scale: {
        minReplicas: agentMinReplicas
        maxReplicas: agentMaxReplicas
      }
      volumes: [
        {
          name: 'aca-secrets'
          storageType: 'Secret'
        }
        {
          name: 'runtime-state'
          storageType: 'EmptyDir'
        }
      ]
    }
  }
  dependsOn: [
    pgLogDisconnections
  ]
}

// ---------------------------------------------------------------------------
// Outputs
// ---------------------------------------------------------------------------

output adminFqdn string = deployApps ? adminApp!.properties.configuration.ingress.fqdn : ''
output agentFqdn string = deployApps ? agentApp!.properties.configuration.ingress.fqdn : ''
output postgresFqdn string = postgres.properties.fullyQualifiedDomainName
output storageAccountName string = storage.name
output logAnalyticsWorkspaceId string = logAnalytics.id
output appsEnvironmentStaticIp string = appsEnv.properties.staticIp
output vnetResourceId string = vnet.id
output storageIdentityPrincipalId string = storageIdentity.properties.principalId
output acrPullIdentityPrincipalId string = hasAcr ? acrPullIdentity!.properties.principalId : ''
output keyVaultIdentityPrincipalId string = hasKeyVault ? keyVaultIdentity!.properties.principalId : ''
