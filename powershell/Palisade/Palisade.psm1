Set-StrictMode -Version Latest

$script:PalisadeModuleVersion = '0.1.0'
$script:PalisadeConnection = $null

$privateFiles = @(
    'Errors.ps1'
    'Client.ps1'
    'CliBridge.ps1'
)

foreach ($file in $privateFiles) {
    $path = Join-Path (Join-Path $PSScriptRoot 'Private') $file
    . $path
}

$publicFiles = @(
    'Connection.ps1'
    'Computers.ps1'
    'Groups.ps1'
    'Policies.ps1'
    'Rules.ps1'
    'Files.ps1'
    'Requests.ps1'
    'Governance.ps1'
    'Events.ps1'
    'Admin.ps1'
    'Jobs.ps1'
    'LocalHelpers.ps1'
)

foreach ($file in $publicFiles) {
    $path = Join-Path (Join-Path $PSScriptRoot 'Public') $file
    . $path
}

$exportedFunctions = @(
    # Connection
    'Connect-Palisade'
    'Disconnect-Palisade'
    'Get-PalisadeConnection'
    # Computers
    'Get-PalComputer'
    'Set-PalComputer'
    'Move-PalComputer'
    'Remove-PalComputer'
    'Invoke-PalComputerAction'
    'Get-PalEffectivePolicy'
    # Groups
    'Get-PalGroup'
    'New-PalGroup'
    'Set-PalGroup'
    'Remove-PalGroup'
    'Copy-PalGroup'
    'Get-PalGroupMember'
    'Get-PalGroupSetting'
    'Set-PalGroupSetting'
    'Get-PalGroupMapping'
    'New-PalGroupMapping'
    'Set-PalGroupMapping'
    'Remove-PalGroupMapping'
    'Test-PalGroupMapping'
    # Policies
    'Get-PalPolicy'
    'New-PalPolicy'
    'Set-PalPolicy'
    'Remove-PalPolicy'
    'Get-PalPolicyVersion'
    'Compare-PalPolicy'
    'Restore-PalPolicyVersion'
    'Publish-PalPolicy'
    'Export-PalPolicy'
    'Import-PalPolicy'
    # Rules
    'Get-PalRule'
    'New-PalRule'
    'Set-PalRule'
    'Remove-PalRule'
    'Enable-PalRule'
    'Disable-PalRule'
    'Get-PalRuleHit'
    'Find-PalMatchingRule'
    'Get-PalRuleGroup'
    'New-PalRuleGroup'
    'Set-PalRuleGroup'
    'Remove-PalRuleGroup'
    'Add-PalRuleGroupMember'
    'Remove-PalRuleGroupMember'
    # Files
    'Get-PalFile'
    'Find-PalFile'
    'Set-PalFileState'
    'Get-PalFileHistory'
    'Test-PalHash'
    # Requests
    'Get-PalRequest'
    'Approve-PalRequest'
    'Deny-PalRequest'
    'Invoke-PalRequestAction'
    # Governance
    'Get-PalException'
    'New-PalException'
    'Set-PalException'
    'New-PalOverrideCode'
    'Get-PalOverrideCode'
    'Revoke-PalOverrideCode'
    'Start-PalMaintenanceWindow'
    'Stop-PalMaintenanceWindow'
    # Events & Audit
    'Get-PalEvent'
    'Receive-PalEvent'
    'Get-PalAuditLog'
    # Admin
    'Get-PalUser'
    'New-PalUser'
    'Set-PalUser'
    'Remove-PalUser'
    'Get-PalRole'
    'New-PalRole'
    'Set-PalRole'
    'Remove-PalRole'
    'Get-PalRoleBinding'
    'New-PalRoleBinding'
    'Set-PalRoleBinding'
    'Remove-PalRoleBinding'
    'Get-PalApiClient'
    'New-PalApiClient'
    'Set-PalApiClient'
    'Remove-PalApiClient'
    'Reset-PalApiClientSecret'
    'Get-PalWebhook'
    'New-PalWebhook'
    'Set-PalWebhook'
    'Remove-PalWebhook'
    'Test-PalWebhook'
    # Jobs & Raw API
    'Get-PalJob'
    'Wait-PalJob'
    'Stop-PalJob'
    'Invoke-PalApi'
    # Offline Local Helpers
    'Get-PalFileInformation'
    'Test-PalPolicy'
    'Invoke-PalPolicyLint'
    'Invoke-PalPolicyTest'
    'Invoke-PalPolicySimulation'
    'Get-PalLocalPolicy'
    'Get-PalLocalEvent'
)

Export-ModuleMember -Function $exportedFunctions
