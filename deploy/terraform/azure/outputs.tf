output "resource_group_name" {
  value = azurerm_resource_group.this.name
}

output "postgres_fqdn" {
  value = azurerm_postgresql_flexible_server.this.fqdn
}

output "storage_account_name" {
  value = azurerm_storage_account.this.name
}

output "container_app_environment_id" {
  value = azurerm_container_app_environment.this.id
}

output "container_app_environment_static_ip" {
  value = azurerm_container_app_environment.this.static_ip_address
}

output "log_analytics_workspace_id" {
  value = azurerm_log_analytics_workspace.this.id
}
