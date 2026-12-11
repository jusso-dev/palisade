# File catalogue, sighting history, and hash lookup cmdlets.

function Get-PalFile {
    <#
    .SYNOPSIS
        Retrieves observed file records from the Palisade file catalogue.

    .DESCRIPTION
        Lists catalogued files with streaming pagination (-All) or retrieves a single file
        record by SHA-256 hash or identifier.

    .EXAMPLE
        Get-PalFile -All | Where-Object { $_.signed -eq $false }

    .EXAMPLE
        Get-PalFile -Sha256 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'

    .OUTPUTS
        Palisade.File
    #>
    [CmdletBinding(DefaultParameterSetName = 'List')]
    [OutputType('Palisade.File')]
    param(
        [Parameter(ParameterSetName = 'ByHash', Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('Id', 'Hash')]
        [string]$Sha256,

        [Parameter(ParameterSetName = 'List')]
        [string]$State = '',

        [Parameter(ParameterSetName = 'List')]
        [string]$Publisher = '',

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
        if ($PSCmdlet.ParameterSetName -eq 'ByHash') {
            $seg = ConvertTo-PalisadeEncodedSegment -Value $Sha256
            return Invoke-PalisadeRequest -Method 'GET' -Path "/api/v1/files/$seg" -TypeName 'Palisade.File' -Raw:$Raw
        }

        $q = @{}
        if (-not [string]::IsNullOrWhiteSpace($State)) { $q['state'] = $State }
        if (-not [string]::IsNullOrWhiteSpace($Publisher)) { $q['publisher'] = $Publisher }

        Invoke-PalisadePagedRequest `
            -Path '/api/v1/files' `
            -Query $q `
            -ItemsProperty @('items', 'files') `
            -TypeName 'Palisade.File' `
            -PageSize $PageSize `
            -Cursor $Cursor `
            -All:$All `
            -Raw:$Raw
    }
}

function Find-PalFile {
    <#
    .SYNOPSIS
        Searches the Palisade file inventory by name, publisher, hash, or path.

    .DESCRIPTION
        Queries the server file search endpoint with streaming pagination support.

    .EXAMPLE
        Find-PalFile -Query 'contoso-app.exe' -All

    .OUTPUTS
        Palisade.File
    #>
    [CmdletBinding()]
    [OutputType('Palisade.File')]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$Query,

        [Parameter()]
        [string]$GroupId = '',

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

    $q = @{ q = $Query }
    if (-not [string]::IsNullOrWhiteSpace($GroupId)) { $q['group_id'] = $GroupId }

    Invoke-PalisadePagedRequest `
        -Path '/api/v1/files' `
        -Query $q `
        -ItemsProperty @('items', 'files') `
        -TypeName 'Palisade.File' `
        -PageSize $PageSize `
        -Cursor $Cursor `
        -All:$All `
        -Raw:$Raw
}

function Set-PalFileState {
    <#
    .SYNOPSIS
        Sets the trust state of an observed file in the Palisade catalogue.

    .DESCRIPTION
        Marks a file by SHA-256 as approved, banned, unapproved, or pending review.

    .EXAMPLE
        Set-PalFileState -Sha256 $hash -State 'banned' -Reason 'Unauthorised remote access tool' -WhatIf

    .OUTPUTS
        Palisade.File
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.File')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('Id', 'Hash')]
        [string]$Sha256,

        [Parameter(Mandatory = $true, Position = 1)]
        [ValidateSet('approved', 'banned', 'unapproved', 'pending')]
        [string]$State,

        [Parameter()]
        [string]$Reason = '',

        [Parameter()]
        [string]$PolicyId = '',

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Sha256, "Set file state to '$State'")) {
            return
        }

        $body = @{ state = $State }
        if (-not [string]::IsNullOrWhiteSpace($Reason)) { $body['reason'] = $Reason }
        if (-not [string]::IsNullOrWhiteSpace($PolicyId)) { $body['policy_id'] = $PolicyId }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Sha256
        Invoke-PalisadeRequest -Method 'PATCH' -Path "/api/v1/files/$seg/state" -Body $body -TypeName 'Palisade.File' -Raw:$Raw
    }
}

function Get-PalFileHistory {
    <#
    .SYNOPSIS
        Retrieves sighting and state-change history for a catalogued file.

    .DESCRIPTION
        Queries historical sightings and administrative decisions for a file SHA-256.

    .EXAMPLE
        Get-PalFile -Sha256 $hash | Get-PalFileHistory -All

    .OUTPUTS
        Palisade.FileHistory
    #>
    [CmdletBinding()]
    [OutputType('Palisade.FileHistory')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('Id', 'Hash')]
        [string]$Sha256,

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
        $seg = ConvertTo-PalisadeEncodedSegment -Value $Sha256
        Invoke-PalisadePagedRequest `
            -Path "/api/v1/files/$seg/history" `
            -ItemsProperty @('items', 'history') `
            -TypeName 'Palisade.FileHistory' `
            -PageSize $PageSize `
            -Cursor $Cursor `
            -All:$All `
            -Raw:$Raw
    }
}

function Test-PalHash {
    <#
    .SYNOPSIS
        Checks whether one or more SHA-256 hashes are known, allowed, or denied by Palisade.

    .DESCRIPTION
        Queries the server hash lookup endpoint for reputation, catalogue status, and policy state.

    .EXAMPLE
        Get-FileHash 'C:\Apps\tool.exe' -Algorithm SHA256 | Test-PalHash

    .OUTPUTS
        Palisade.HashCheckResult
    #>
    [CmdletBinding()]
    [OutputType('Palisade.HashCheckResult')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('Hash')]
        [string]$Sha256,

        [Parameter()]
        [string]$GroupId = '',

        [Parameter()]
        [switch]$Raw
    )

    process {
        $body = @{ sha256 = $Sha256.ToLowerInvariant() }
        if (-not [string]::IsNullOrWhiteSpace($GroupId)) { $body['group_id'] = $GroupId }
        Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/files/check-hash' -Body $body -TypeName 'Palisade.HashCheckResult' -Raw:$Raw
    }
}
