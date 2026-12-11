@{
    RootModule           = 'Palisade.psm1'
    ModuleVersion        = '0.1.0'
    CompatiblePSEditions = @('Desktop', 'Core')
    GUID                 = 'c7f4d2e9-8b1a-4c3e-9f50-1a2b3c4d5e6f'
    Author               = 'Palisade Project Contributors'
    CompanyName          = 'Palisade Project'
    Copyright            = '(c) Palisade Project Contributors. Dual-licensed under Apache-2.0 OR MIT.'
    Description          = 'PowerShell administration and offline policy testing module for Palisade application control.'
    PowerShellVersion    = '5.1'
    FormatsToProcess     = @('Palisade.Format.ps1xml')

    FunctionsToExport    = @(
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

        # Governance (Exceptions, Override Codes, Maintenance Windows)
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

        # Admin (Users, Roles, Role Bindings, API Clients, Webhooks)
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

    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()

    PrivateData          = @{
        PSData = @{
            Tags         = @(
                'Palisade'
                'ApplicationControl'
                'Allowlisting'
                'Security'
                'Windows'
                'Policy'
                'PSEdition_Desktop'
                'PSEdition_Core'
            )
            LicenseUri   = 'https://github.com/jusso-dev/palisade/blob/main/LICENSE-APACHE'
            ProjectUri   = 'https://github.com/jusso-dev/palisade'
            ReleaseNotes = 'Initial release of the Palisade PowerShell administration and offline policy testing module.'
        }
    }
}
