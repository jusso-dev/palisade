# Governance cmdlets: exceptions, override/unlock codes, and maintenance windows.

function Get-PalException {
    <#
    .SYNOPSIS
        Retrieves policy exceptions and developer exception records.

    .DESCRIPTION
        Lists active or historical policy exceptions with streaming pagination (-All) or fetches
        a single exception by identifier.

    .EXAMPLE
        Get-PalException -All

    .OUTPUTS
        Palisade.Exception
    #>
    [CmdletBinding(DefaultParameterSetName = 'List')]
    [OutputType('Palisade.Exception')]
    param(
        [Parameter(ParameterSetName = 'ById', Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('ExceptionId', 'exception_id')]
        [string]$Id,

        [Parameter(ParameterSetName = 'List')]
        [string]$Status = '',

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
            return Invoke-PalisadeRequest -Method 'GET' -Path "/api/v1/exceptions/$seg" -TypeName 'Palisade.Exception' -Raw:$Raw
        }

        $q = @{}
        if (-not [string]::IsNullOrWhiteSpace($Status)) { $q['status'] = $Status }

        Invoke-PalisadePagedRequest `
            -Path '/api/v1/exceptions' `
            -Query $q `
            -ItemsProperty @('items', 'exceptions') `
            -TypeName 'Palisade.Exception' `
            -PageSize $PageSize `
            -Cursor $Cursor `
            -All:$All `
            -Raw:$Raw
    }
}

function New-PalException {
    <#
    .SYNOPSIS
        Creates a time-bound policy exception with business justification.

    .DESCRIPTION
        Registers a new exception with an owner, scope, expiry timestamp, and risk justification.

    .EXAMPLE
        New-PalException -Name 'Legacy ERP' -Scope @{ group_id = $groupId } -Reason 'Vendor migration Q3' -ExpiresAt (Get-Date).AddDays(30)

    .OUTPUTS
        Palisade.Exception
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.Exception')]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [hashtable]$Scope,

        [Parameter(Mandatory = $true)]
        [string]$Reason,

        [Parameter(Mandatory = $true)]
        [datetimeoffset]$ExpiresAt,

        [Parameter()]
        [string]$Owner = '',

        [Parameter()]
        [string]$TicketReference = '',

        [Parameter()]
        [switch]$Raw
    )

    if (-not $PSCmdlet.ShouldProcess($Name, 'Create Palisade policy exception')) {
        return
    }

    $body = @{
        name       = $Name
        scope      = $Scope
        reason     = $Reason
        expires_at = $ExpiresAt.ToUniversalTime().ToString('o')
    }
    if (-not [string]::IsNullOrWhiteSpace($Owner)) { $body['owner'] = $Owner }
    if (-not [string]::IsNullOrWhiteSpace($TicketReference)) { $body['ticket_ref'] = $TicketReference }

    Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/exceptions' -Body $body -TypeName 'Palisade.Exception' -Raw:$Raw
}

function Set-PalException {
    <#
    .SYNOPSIS
        Updates an existing policy exception (extend expiry, update reason, or retire).

    .DESCRIPTION
        Patches an exception record via PATCH /api/v1/exceptions/{id}.

    .EXAMPLE
        Set-PalException -Id $exceptionId -Reason 'Extended 14 days pending vendor patch' -WhatIf

    .OUTPUTS
        Palisade.Exception
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.Exception')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('ExceptionId', 'exception_id')]
        [string]$Id,

        [Parameter()]
        [string]$Reason,

        [Parameter()]
        [datetimeoffset]$ExpiresAt,

        [Parameter()]
        [ValidateSet('active', 'retired', 'expired')]
        [string]$Status,

        [Parameter()]
        [switch]$Raw
    )

    process {
        $body = @{}
        if ($PSBoundParameters.ContainsKey('Reason')) { $body['reason'] = $Reason }
        if ($PSBoundParameters.ContainsKey('ExpiresAt')) { $body['expires_at'] = $ExpiresAt.ToUniversalTime().ToString('o') }
        if ($PSBoundParameters.ContainsKey('Status')) { $body['status'] = $Status }

        if (-not $PSCmdlet.ShouldProcess($Id, 'Update Palisade exception')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'PATCH' -Path "/api/v1/exceptions/$seg" -Body $body -TypeName 'Palisade.Exception' -Raw:$Raw
    }
}

function New-PalOverrideCode {
    <#
    .SYNOPSIS
        Issues a time-limited tamper or break-glass override token for a computer.

    .DESCRIPTION
        Invokes POST /api/v1/devices/{id}/unlock-tokens with required reason and TTL.

    .EXAMPLE
        New-PalOverrideCode -ComputerId $computerId -DurationMinutes 30 -Reason 'Emergency driver repair'

    .OUTPUTS
        Palisade.OverrideCode
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType('Palisade.OverrideCode')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('Id', 'DeviceId', 'device_id')]
        [string]$ComputerId,

        [Parameter(Mandatory = $true)]
        [string]$Reason,

        [Parameter()]
        [ValidateRange(1, 1440)]
        [int]$DurationMinutes = 30,

        [Parameter()]
        [string]$Scope = 'maintenance',

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($ComputerId, "Issue $DurationMinutes-minute override code")) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $ComputerId
        $body = @{
            reason           = $Reason
            duration_minutes = $DurationMinutes
            scope            = $Scope
        }
        Invoke-PalisadeRequest -Method 'POST' -Path "/api/v1/devices/$seg/unlock-tokens" -Body $body -TypeName 'Palisade.OverrideCode' -Raw:$Raw
    }
}

function Get-PalOverrideCode {
    <#
    .SYNOPSIS
        Lists issued tamper and break-glass override codes.

    .DESCRIPTION
        Queries /api/v1/unlock-tokens with optional computer filter and streaming pagination.

    .EXAMPLE
        Get-PalOverrideCode -All

    .OUTPUTS
        Palisade.OverrideCode
    #>
    [CmdletBinding()]
    [OutputType('Palisade.OverrideCode')]
    param(
        [Parameter(ValueFromPipelineByPropertyName = $true)]
        [Alias('DeviceId', 'device_id')]
        [string]$ComputerId = '',

        [Parameter()]
        [ValidateRange(1, 1000)]
        [int]$PageSize = 100,

        [Parameter()]
        [string]$Cursor = '',

        [Parameter()]
        [switch]$All,

        [Parameter()]
        [switch]$Raw
    )

    process {
        $q = @{}
        if (-not [string]::IsNullOrWhiteSpace($ComputerId)) { $q['device_id'] = $ComputerId }

        Invoke-PalisadePagedRequest `
            -Path '/api/v1/unlock-tokens' `
            -Query $q `
            -ItemsProperty @('items', 'tokens') `
            -TypeName 'Palisade.OverrideCode' `
            -PageSize $PageSize `
            -Cursor $Cursor `
            -All:$All `
            -Raw:$Raw
    }
}

function Revoke-PalOverrideCode {
    <#
    .SYNOPSIS
        Revokes an active override or unlock token immediately.

    .DESCRIPTION
        Calls DELETE /api/v1/unlock-tokens/{id}. Declared with ConfirmImpact = 'High'.

    .EXAMPLE
        Revoke-PalOverrideCode -Id $tokenId -WhatIf

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('TokenId', 'token_id')]
        [string]$Id,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'Revoke override code')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'DELETE' -Path "/api/v1/unlock-tokens/$seg" -Raw:$Raw
    }
}

function Start-PalMaintenanceWindow {
    <#
    .SYNOPSIS
        Starts a scheduled or ad-hoc maintenance window for a computer or group.

    .DESCRIPTION
        Invokes POST /api/v1/windows to open a maintenance or install window with bounded duration.

    .EXAMPLE
        Start-PalMaintenanceWindow -Name 'Patch Tuesday' -GroupId $groupId -DurationMinutes 60 -Reason 'OS security updates'

    .OUTPUTS
        Palisade.MaintenanceWindow
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.MaintenanceWindow')]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter()]
        [string]$GroupId = '',

        [Parameter()]
        [string]$ComputerId = '',

        [Parameter()]
        [ValidateRange(1, 1440)]
        [int]$DurationMinutes = 60,

        [Parameter()]
        [string]$Reason = '',

        [Parameter()]
        [switch]$Raw
    )

    $target = if (-not [string]::IsNullOrWhiteSpace($GroupId)) { $GroupId } elseif (-not [string]::IsNullOrWhiteSpace($ComputerId)) { $ComputerId } else { $Name }
    if (-not $PSCmdlet.ShouldProcess($target, "Start maintenance window '$Name' ($DurationMinutes min)")) {
        return
    }

    $body = @{
        name             = $Name
        duration_minutes = $DurationMinutes
    }
    if (-not [string]::IsNullOrWhiteSpace($GroupId)) { $body['group_id'] = $GroupId }
    if (-not [string]::IsNullOrWhiteSpace($ComputerId)) { $body['computer_id'] = $ComputerId }
    if (-not [string]::IsNullOrWhiteSpace($Reason)) { $body['reason'] = $Reason }

    Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/windows' -Body $body -TypeName 'Palisade.MaintenanceWindow' -Raw:$Raw
}

function Stop-PalMaintenanceWindow {
    <#
    .SYNOPSIS
        Ends an active maintenance window immediately.

    .DESCRIPTION
        Invokes POST /api/v1/windows/{id}/end to terminate an active window before its scheduled expiry.

    .EXAMPLE
        Stop-PalMaintenanceWindow -Id $windowId -Reason 'Patching completed early'

    .OUTPUTS
        Palisade.MaintenanceWindow
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.MaintenanceWindow')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('WindowId', 'window_id')]
        [string]$Id,

        [Parameter()]
        [string]$Reason = '',

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'End Palisade maintenance window')) {
            return
        }

        $body = if (-not [string]::IsNullOrWhiteSpace($Reason)) { @{ reason = $Reason } } else { @{} }
        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'POST' -Path "/api/v1/windows/$seg/end" -Body $body -TypeName 'Palisade.MaintenanceWindow' -Raw:$Raw
    }
}
