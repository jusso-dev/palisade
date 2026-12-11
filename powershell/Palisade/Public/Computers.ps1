# Computer / device management cmdlets.

function Get-PalComputer {
    <#
    .SYNOPSIS
        Retrieves enrolled computers from the Palisade management server.

    .DESCRIPTION
        Lists enrolled computers with streaming cursor pagination (-All) or fetches a single
        computer or its health snapshot by identifier.

    .EXAMPLE
        Get-PalComputer -All | Where-Object { $_.status -eq 'online' }

    .EXAMPLE
        Get-PalComputer -Id '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b'

    .OUTPUTS
        Palisade.Computer
    #>
    [CmdletBinding(DefaultParameterSetName = 'List')]
    [OutputType('Palisade.Computer')]
    param(
        [Parameter(ParameterSetName = 'ById', Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('ComputerId', 'DeviceId', 'device_id')]
        [string]$Id,

        [Parameter(ParameterSetName = 'List')]
        [string]$GroupId,

        [Parameter(ParameterSetName = 'List')]
        [string]$Status,

        [Parameter(ParameterSetName = 'List')]
        [string]$Query,

        [Parameter(ParameterSetName = 'List')]
        [ValidateRange(1, 1000)]
        [int]$PageSize = 100,

        [Parameter(ParameterSetName = 'List')]
        [string]$Cursor = '',

        [Parameter(ParameterSetName = 'List')]
        [switch]$All,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if ($PSCmdlet.ParameterSetName -eq 'ById') {
            $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
            return Invoke-PalisadeRequest -Method 'GET' -Path "/api/v1/devices/$seg" -TypeName 'Palisade.Computer' -Raw:$Raw
        }

        $q = @{}
        if (-not [string]::IsNullOrWhiteSpace($GroupId)) { $q['group_id'] = $GroupId }
        if (-not [string]::IsNullOrWhiteSpace($Status)) { $q['status'] = $Status }
        if (-not [string]::IsNullOrWhiteSpace($Query)) { $q['q'] = $Query }

        Invoke-PalisadePagedRequest `
            -Path '/api/v1/devices' `
            -Query $q `
            -ItemsProperty @('devices', 'items') `
            -TypeName 'Palisade.Computer' `
            -PageSize $PageSize `
            -Cursor $Cursor `
            -All:$All `
            -Raw:$Raw
    }
}

function Set-PalComputer {
    <#
    .SYNOPSIS
        Updates mutable properties on an enrolled computer.

    .DESCRIPTION
        Sends a PATCH update for a computer's display metadata, tags, or group assignment.

    .EXAMPLE
        Set-PalComputer -Id '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b' -Tags @('finance', 'ring-1')

    .OUTPUTS
        Palisade.Computer
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.Computer')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('ComputerId', 'DeviceId', 'device_id')]
        [string]$Id,

        [Parameter()]
        [string]$Description,

        [Parameter()]
        [string[]]$Tags,

        [Parameter()]
        [hashtable]$Properties,

        [Parameter()]
        [switch]$Raw
    )

    process {
        $body = @{}
        if ($PSBoundParameters.ContainsKey('Description')) { $body['description'] = $Description }
        if ($PSBoundParameters.ContainsKey('Tags')) { $body['tags'] = $Tags }
        if ($PSBoundParameters.ContainsKey('Properties') -and $null -ne $Properties) {
            foreach ($k in $Properties.Keys) { $body[$k] = $Properties[$k] }
        }

        if (-not $PSCmdlet.ShouldProcess($Id, 'Update Palisade computer')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'PATCH' -Path "/api/v1/devices/$seg" -Body $body -TypeName 'Palisade.Computer' -Raw:$Raw
    }
}

function Move-PalComputer {
    <#
    .SYNOPSIS
        Moves one or more computers into a target Palisade group.

    .DESCRIPTION
        Assigns each piped or specified computer to the target group identifier.

    .EXAMPLE
        Get-PalComputer -GroupId $oldGroup | Move-PalComputer -TargetGroupId $newGroup -WhatIf

    .OUTPUTS
        Palisade.Computer
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.Computer')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('ComputerId', 'DeviceId', 'device_id')]
        [string]$Id,

        [Parameter(Mandatory = $true, Position = 1)]
        [Alias('GroupId')]
        [string]$TargetGroupId,

        [Parameter()]
        [string]$Reason = '',

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, "Move computer to group '$TargetGroupId'")) {
            return
        }

        $body = @{ group_id = $TargetGroupId }
        if (-not [string]::IsNullOrWhiteSpace($Reason)) {
            $body['reason'] = $Reason
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'PATCH' -Path "/api/v1/devices/$seg" -Body $body -TypeName 'Palisade.Computer' -Raw:$Raw
    }
}

function Remove-PalComputer {
    <#
    .SYNOPSIS
        Revokes and removes an enrolled computer from Palisade.

    .DESCRIPTION
        Revokes the computer's enrolment credentials. Because this action is high-impact,
        ConfirmImpact is set to High and supports -WhatIf and -Confirm.

    .EXAMPLE
        Remove-PalComputer -Id '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b' -WhatIf

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('ComputerId', 'DeviceId', 'device_id')]
        [string]$Id,

        [Parameter()]
        [string]$Reason = '',

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'Revoke and remove computer')) {
            return
        }

        $body = if (-not [string]::IsNullOrWhiteSpace($Reason)) { @{ reason = $Reason } } else { $null }
        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'POST' -Path "/api/v1/devices/$seg/revoke" -Body $body -Raw:$Raw
    }
}

function Invoke-PalComputerAction {
    <#
    .SYNOPSIS
        Executes a lifecycle or containment action on a computer or tenant fleet.

    .DESCRIPTION
        Supports Quarantine, Unquarantine, Lockdown, ReleaseLockdown, Revoke, CheckIn,
        and CleanupStale actions. Declared with ConfirmImpact = 'High' for destructive and
        lockdown operations.

    .EXAMPLE
        Invoke-PalComputerAction -Id '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b' -Action Quarantine -WhatIf

    .EXAMPLE
        Invoke-PalComputerAction -Action Lockdown -Reason 'Active incident containment' -Confirm

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('ComputerId', 'DeviceId', 'device_id')]
        [string]$Id,

        [Parameter(Mandatory = $true, Position = 1)]
        [ValidateSet('Quarantine', 'Unquarantine', 'Lockdown', 'ReleaseLockdown', 'Revoke', 'CheckIn', 'CleanupStale')]
        [string]$Action,

        [Parameter()]
        [string]$Reason = '',

        [Parameter()]
        [switch]$Raw
    )

    process {
        $requiresId = $Action -in @('Quarantine', 'Unquarantine', 'Revoke', 'CheckIn')
        if ($requiresId -and [string]::IsNullOrWhiteSpace($Id)) {
            $err = New-PalisadeErrorRecord `
                -Message "Action '$Action' requires -Id." `
                -ErrorId 'Palisade.MissingComputerId' `
                -Category ([System.Management.Automation.ErrorCategory]::InvalidArgument)
            throw $err
        }

        $targetLabel = if (-not [string]::IsNullOrWhiteSpace($Id)) { $Id } else { 'tenant-fleet' }
        if (-not $PSCmdlet.ShouldProcess($targetLabel, "Invoke computer action '$Action'")) {
            return
        }

        $body = if (-not [string]::IsNullOrWhiteSpace($Reason)) { @{ reason = $Reason } } else { $null }
        $path = switch ($Action) {
            'Quarantine'      { "/api/v1/devices/$(ConvertTo-PalisadeEncodedSegment -Value $Id)/quarantine" }
            'Unquarantine'    { "/api/v1/devices/$(ConvertTo-PalisadeEncodedSegment -Value $Id)/unquarantine" }
            'Revoke'          { "/api/v1/devices/$(ConvertTo-PalisadeEncodedSegment -Value $Id)/revoke" }
            'CheckIn'         { "/api/v1/devices/$(ConvertTo-PalisadeEncodedSegment -Value $Id)/check-in" }
            'CleanupStale'    { '/api/v1/devices/cleanup-stale' }
            'Lockdown'        { '/api/v1/emergency-lockdown' }
            'ReleaseLockdown' { '/api/v1/emergency-lockdown/restore' }
        }

        Invoke-PalisadeRequest -Method 'POST' -Path $path -Body $body -Raw:$Raw
    }
}

function Get-PalEffectivePolicy {
    <#
    .SYNOPSIS
        Retrieves the effective policy (Resultant Set of Policy) for a computer.

    .DESCRIPTION
        Queries /api/v1/computers/{id}/effective-policy to show the resolved policy,
        group inheritance chain, and enforcement mode for an enrolled computer.

    .EXAMPLE
        Get-PalComputer | Get-PalEffectivePolicy

    .OUTPUTS
        Palisade.EffectivePolicy
    #>
    [CmdletBinding()]
    [OutputType('Palisade.EffectivePolicy')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('ComputerId', 'DeviceId', 'device_id')]
        [string]$Id,

        [Parameter()]
        [switch]$Raw
    )

    process {
        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'GET' -Path "/api/v1/computers/$seg/effective-policy" -TypeName 'Palisade.EffectivePolicy' -Raw:$Raw
    }
}
