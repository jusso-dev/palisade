using './main.bicep'

param location = readEnvironmentVariable('PALISADE_AZURE_LOCATION', 'australiaeast')
param environmentName = readEnvironmentVariable('PALISADE_AZURE_ENV', 'prod')
param image = readEnvironmentVariable('PALISADE_AZURE_IMAGE')
param adminPublicHostname = readEnvironmentVariable('PALISADE_ADMIN_HOST')
param agentPublicHostname = readEnvironmentVariable('PALISADE_AGENT_HOST')
param tlsProfile = readEnvironmentVariable('PALISADE_TLS_PROFILE', 'default')
param tlsMinVersion = readEnvironmentVariable('PALISADE_TLS_MIN_VERSION', '1.2')
param postgresAdminUser = readEnvironmentVariable('PALISADE_PG_ADMIN_USER', 'pgbootstrapadmin')
param postgresAdminPassword = readEnvironmentVariable('PALISADE_PG_ADMIN_PASSWORD')
param postgresRuntimePassword = readEnvironmentVariable('PALISADE_PG_RUNTIME_PASSWORD')
param managementKek = readEnvironmentVariable('PALISADE_MANAGEMENT_KEK')
param postgresOwnerPassword = readEnvironmentVariable('PALISADE_PG_OWNER_PASSWORD', '')
param autoMigrate = readEnvironmentVariable('PALISADE_AUTO_MIGRATE', 'false') == 'true'
param tlsServerCertPem = readEnvironmentVariable('PALISADE_TLS_CERT_PEM')
param tlsServerKeyPem = readEnvironmentVariable('PALISADE_TLS_KEY_PEM')
param agentClientCaCertPem = readEnvironmentVariable('PALISADE_AGENT_CA_PEM')
param enrolment = json(readEnvironmentVariable('PALISADE_ENROLMENT_JSON', '{}'))
param acrName = readEnvironmentVariable('PALISADE_ACR_NAME', '')
param keyVaultName = readEnvironmentVariable('PALISADE_KEY_VAULT_NAME', '')
param internalIngressOnly = readEnvironmentVariable('PALISADE_INTERNAL_INGRESS', 'false') == 'true'
param zoneRedundantContainerApps = readEnvironmentVariable('PALISADE_ZONE_REDUNDANT', 'false') == 'true'
param enablePrivateEndpoints = readEnvironmentVariable('PALISADE_PRIVATE_ENDPOINTS', 'false') == 'true'
param postgresSkuName = readEnvironmentVariable('PALISADE_PG_SKU_NAME', 'Standard_B2s')
param postgresSkuTier = readEnvironmentVariable('PALISADE_PG_SKU_TIER', 'Burstable')
param postgresHighAvailabilityMode = readEnvironmentVariable('PALISADE_PG_HA_MODE', 'Disabled')
param logRetentionInDays = 90
