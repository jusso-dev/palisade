# End-user approval request cmdlets.

function Get-PalRequest {
    <#
    .SYNOPSIS
        Retrieves end-user approval requests from Palisade.

    .DESCRIPTION
        Lists approval requests with streaming cursor pagination (-All) or fetches one request
        and its event history by identifier.

    .EXAMPLE
        Get-PalRequest -Status 'open' -All

    .EXAMPLE
        Get-PalRequest -Id $requestId

    .OUTPUTS
        Palisade.Request
    #>
    [CmdletBinding(DefaultParameterSetName = 'List')]
    [OutputType('Palisade.Request')]
    param(
        [Parameter(ParameterSetName = 'ById', Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('RequestId', 'request_id')]
        [string]$Id,

        [Parameter(ParameterSetName = 'List')]
        [string]$Status = '',

        [Parameter(ParameterSetName = 'List')]
        [string]$ComputerId = '',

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
            return Invoke-PalisadeRequest -Method 'GET' -Path "/api/v1/approvals/$seg" -TypeName 'Palisade.Request' -Raw:$Raw
        }

        $q = @{}
        if (-not [string]::IsNullOrWhiteSpace($Status)) { $q['status'] = $Status }
        if (-not [string]::IsNullOrWhiteSpace($ComputerId)) { $q['computer_id'] = $ComputerId }

        Invoke-PalisadePagedRequest `
            -Path '/api/v1/approvals' `
            -Query $q `
            -ItemsProperty @('items', 'requests') `
            -TypeName 'Palisade.Request' `
            -PageSize $PageSize `
            -Cursor $Cursor `
            -All:$All `
            -Raw:$Raw
    }
}

function Approve-PalRequest {
    <#
    .SYNOPSIS
        Approves an end-user execution or elevation request.

    .DESCRIPTION
        Invokes POST /api/v1/approvals/{id}/approve with optional comment, resolution taxonomy,
        optimistic-concurrency expected revision, and temporary approval flag.

    .EXAMPLE
        Get-PalRequest -Status 'open' | Where-Object { $_.sha256 -eq $trustedHash } | Approve-PalRequest -Comment 'Verified signed release' -WhatIf

    .OUTPUTS
        Palisade.Request
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.Request')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('RequestId', 'request_id')]
        [string]$Id,

        [Parameter()]
        [string]$Comment = '',

        [Parameter()]
        [string]$Resolution = '',

        [Parameter()]
        [string]$ResolutionNote = '',

        [Parameter()]
        [uint64]$ExpectedRevision,

        [Parameter()]
        [switch]$Temporary,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'Approve Palisade request')) {
            return
        }

        $body = @{}
        if (-not [string]::IsNullOrWhiteSpace($Comment)) { $body['comment'] = $Comment }
        if (-not [string]::IsNullOrWhiteSpace($Resolution)) { $body['resolution'] = $Resolution }
        if (-not [string]::IsNullOrWhiteSpace($ResolutionNote)) { $body['resolution_note'] = $ResolutionNote }
        if ($PSBoundParameters.ContainsKey('ExpectedRevision')) { $body['expected_revision'] = $ExpectedRevision }
        if ($Temporary.IsPresent) { $body['temporary'] = $true }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'POST' -Path "/api/v1/approvals/$seg/approve" -Body $body -TypeName 'Palisade.Request' -Raw:$Raw
    }
}

function Deny-PalRequest {
    <#
    .SYNOPSIS
        Denies an end-user execution or elevation request.

    .DESCRIPTION
        Invokes POST /api/v1/approvals/{id}/deny with audit comment and optional resolution code.

    .EXAMPLE
        Deny-PalRequest -Id $requestId -Comment 'Policy working as intended' -Resolution 'policy_working_as_intended' -WhatIf

    .OUTPUTS
        Palisade.Request
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.Request')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('RequestId', 'request_id')]
        [string]$Id,

        [Parameter()]
        [string]$Comment = '',

        [Parameter()]
        [string]$Resolution = '',

        [Parameter()]
        [string]$ResolutionNote = '',

        [Parameter()]
        [uint64]$ExpectedRevision,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'Deny Palisade request')) {
            return
        }

        $body = @{}
        if (-not [string]::IsNullOrWhiteSpace($Comment)) { $body['comment'] = $Comment }
        if (-not [string]::IsNullOrWhiteSpace($Resolution)) { $body['resolution'] = $Resolution }
        if (-not [string]::IsNullOrWhiteSpace($ResolutionNote)) { $body['resolution_note'] = $ResolutionNote }
        if ($PSBoundParameters.ContainsKey('ExpectedRevision')) { $body['expected_revision'] = $ExpectedRevision }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'POST' -Path "/api/v1/approvals/$seg/deny" -Body $body -TypeName 'Palisade.Request' -Raw:$Raw
    }
}

function Invoke-PalRequestAction {
    <#
    .SYNOPSIS
        Executes a workflow action (Escalate, Expire, or PreviewRule) on an approval request.

    .DESCRIPTION
        Dispatches Escalate, Expire, or PreviewRule against /api/v1/approvals/{id}/*.

    .EXAMPLE
        Invoke-PalRequestAction -Id $requestId -Action Escalate -Comment 'Requires security review'

    .OUTPUTS
        Palisade.Request
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('RequestId', 'request_id')]
        [string]$Id,

        [Parameter(Mandatory = $true, Position = 1)]
        [ValidateSet('Escalate', 'Expire', 'PreviewRule')]
        [string]$Action,

        [Parameter()]
        [string]$Comment = '',

        [Parameter()]
        [switch]$Raw
    )

    process {
        if ($Action -eq 'Escalate' -and [string]::IsNullOrWhiteSpace($Comment)) {
            $err = New-PalisadeErrorRecord `
                -Message 'Action Escalate requires a non-empty -Comment.' `
                -ErrorId 'Palisade.MissingComment' `
                -Category ([System.Management.Automation.ErrorCategory]::InvalidArgument)
            throw $err
        }

        if ($Action -ne 'PreviewRule' -and -not $PSCmdlet.ShouldProcess($Id, "Invoke request action '$Action'")) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        $body = @{}
        if (-not [string]::IsNullOrWhiteSpace($Comment)) { $body['comment'] = $Comment }

        $path = switch ($Action) {
            'Escalate'    { "/api/v1/approvals/$seg/escalate" }
            'Expire'      { "/api/v1/approvals/$seg/expire" }
            'PreviewRule' { "/api/v1/approvals/$seg/preview-rule" }
        }

        $mutating = ($Action -ne 'PreviewRule')
        Invoke-PalisadeRequest -Method 'POST' -Path $path -Body $body -Mutating:$mutating -TypeName 'Palisade.Request' -Raw:$Raw
    }
}
