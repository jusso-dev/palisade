# Policy lifecycle cmdlets.

function Get-PalPolicy {
    <#
    .SYNOPSIS
        Retrieves managed policies from the Palisade server.

    .DESCRIPTION
        Lists managed policies with streaming cursor pagination (-All) or fetches one policy by ID.

    .EXAMPLE
        Get-PalPolicy -All

    .EXAMPLE
        Get-PalPolicy -Id $policyId

    .OUTPUTS
        Palisade.Policy
    #>
    [CmdletBinding(DefaultParameterSetName = 'List')]
    [OutputType('Palisade.Policy')]
    param(
        [Parameter(ParameterSetName = 'ById', Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('PolicyId', 'policy_id')]
        [string]$Id,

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
            return Invoke-PalisadeRequest -Method 'GET' -Path "/api/v1/policies/$seg" -TypeName 'Palisade.Policy' -Raw:$Raw
        }

        Invoke-PalisadePagedRequest `
            -Path '/api/v1/policies' `
            -ItemsProperty @('items', 'policies') `
            -TypeName 'Palisade.Policy' `
            -PageSize $PageSize `
            -Cursor $Cursor `
            -All:$All `
            -Raw:$Raw
    }
}

function New-PalPolicy {
    <#
    .SYNOPSIS
        Creates a new managed policy on the Palisade server.

    .DESCRIPTION
        Creates a policy container with optional initial document content.

    .EXAMPLE
        New-PalPolicy -Name 'Windows Workstations Baseline' -Platform 'windows'

    .OUTPUTS
        Palisade.Policy
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.Policy')]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$Name,

        [Parameter()]
        [string]$Description = '',

        [Parameter()]
        [string]$Platform = 'windows',

        [Parameter()]
        [object]$Document,

        [Parameter()]
        [switch]$Raw
    )

    if (-not $PSCmdlet.ShouldProcess($Name, 'Create Palisade policy')) {
        return
    }

    $body = @{
        name     = $Name
        platform = $Platform
    }
    if (-not [string]::IsNullOrWhiteSpace($Description)) { $body['description'] = $Description }
    if ($PSBoundParameters.ContainsKey('Document') -and $null -ne $Document) { $body['document'] = $Document }

    Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/policies' -Body $body -TypeName 'Palisade.Policy' -Raw:$Raw
}

function Set-PalPolicy {
    <#
    .SYNOPSIS
        Saves a draft update to an existing managed policy.

    .DESCRIPTION
        Uploads updated policy document content to PUT /api/v1/policies/{id}/draft.

    .EXAMPLE
        Set-PalPolicy -Id $policyId -Document $doc -Comment 'Add signed accounting tool' -WhatIf

    .OUTPUTS
        Palisade.Policy
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.Policy')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('PolicyId', 'policy_id')]
        [string]$Id,

        [Parameter(Mandatory = $true, Position = 1)]
        [object]$Document,

        [Parameter()]
        [string]$Comment = '',

        [Parameter()]
        [long]$ExpectedRevision,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'Save draft for Palisade policy')) {
            return
        }

        $body = @{ document = $Document }
        if (-not [string]::IsNullOrWhiteSpace($Comment)) { $body['comment'] = $Comment }
        if ($PSBoundParameters.ContainsKey('ExpectedRevision')) { $body['expected_revision'] = $ExpectedRevision }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'PUT' -Path "/api/v1/policies/$seg/draft" -Body $body -TypeName 'Palisade.Policy' -Raw:$Raw
    }
}

function Remove-PalPolicy {
    <#
    .SYNOPSIS
        Moves a managed policy to the recycle bin.

    .DESCRIPTION
        Deletes a managed policy via DELETE /api/v1/policies/{id}. High-impact operation.

    .EXAMPLE
        Remove-PalPolicy -Id $policyId -WhatIf

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('PolicyId', 'policy_id')]
        [string]$Id,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'Delete Palisade policy')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'DELETE' -Path "/api/v1/policies/$seg" -Raw:$Raw
    }
}

function Get-PalPolicyVersion {
    <#
    .SYNOPSIS
        Lists immutable revisions of a managed policy.

    .DESCRIPTION
        Queries /api/v1/policies/{id}/revisions with optional streaming pagination.

    .EXAMPLE
        Get-PalPolicy -Id $policyId | Get-PalPolicyVersion -All

    .OUTPUTS
        Palisade.PolicyVersion
    #>
    [CmdletBinding()]
    [OutputType('Palisade.PolicyVersion')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('Id', 'policy_id')]
        [string]$PolicyId,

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
        $seg = ConvertTo-PalisadeEncodedSegment -Value $PolicyId
        Invoke-PalisadePagedRequest `
            -Path "/api/v1/policies/$seg/revisions" `
            -ItemsProperty @('items', 'revisions') `
            -TypeName 'Palisade.PolicyVersion' `
            -PageSize $PageSize `
            -Cursor $Cursor `
            -All:$All `
            -Raw:$Raw
    }
}

function Compare-PalPolicy {
    <#
    .SYNOPSIS
        Compares two revisions of a managed policy.

    .DESCRIPTION
        Queries /api/v1/policies/{id}/diff between -FromRevision and -ToRevision.

    .EXAMPLE
        Compare-PalPolicy -PolicyId $policyId -FromRevision 3 -ToRevision 4

    .OUTPUTS
        Palisade.PolicyDiff
    #>
    [CmdletBinding()]
    [OutputType('Palisade.PolicyDiff')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipelineByPropertyName = $true)]
        [Alias('Id', 'policy_id')]
        [string]$PolicyId,

        [Parameter(Mandatory = $true, Position = 1)]
        [long]$FromRevision,

        [Parameter(Mandatory = $true, Position = 2)]
        [long]$ToRevision,

        [Parameter()]
        [switch]$Raw
    )

    $seg = ConvertTo-PalisadeEncodedSegment -Value $PolicyId
    Invoke-PalisadeRequest `
        -Method 'GET' `
        -Path "/api/v1/policies/$seg/diff" `
        -Query @{ from = [string]$FromRevision; to = [string]$ToRevision } `
        -TypeName 'Palisade.PolicyDiff' `
        -Raw:$Raw
}

function Restore-PalPolicyVersion {
    <#
    .SYNOPSIS
        Rolls a managed policy forward to the contents of an earlier revision.

    .DESCRIPTION
        Invokes POST /api/v1/policies/{id}/rollback with a required audit reason.
        High-impact operation supporting -WhatIf and -Confirm.

    .EXAMPLE
        Restore-PalPolicyVersion -PolicyId $policyId -ToRevision 3 -Reason 'Revert regression' -WhatIf

    .OUTPUTS
        Palisade.Policy
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType('Palisade.Policy')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('Id', 'policy_id')]
        [string]$PolicyId,

        [Parameter(Mandatory = $true, Position = 1)]
        [long]$ToRevision,

        [Parameter(Mandatory = $true)]
        [string]$Reason,

        [Parameter()]
        [string]$TicketReference = '',

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($PolicyId, "Restore policy to revision $ToRevision")) {
            return
        }

        $body = @{
            target_revision = $ToRevision
            reason          = $Reason
        }
        if (-not [string]::IsNullOrWhiteSpace($TicketReference)) {
            $body['ticket_ref'] = $TicketReference
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $PolicyId
        Invoke-PalisadeRequest -Method 'POST' -Path "/api/v1/policies/$seg/rollback" -Body $body -TypeName 'Palisade.Policy' -Raw:$Raw
    }
}

function Publish-PalPolicy {
    <#
    .SYNOPSIS
        Publishes a policy draft as a new signed revision for fleet deployment.

    .DESCRIPTION
        Invokes POST /api/v1/policies/{id}/publish. Declared with ConfirmImpact = 'High'
        because publishing changes fleet enforcement behaviour.

    .EXAMPLE
        Publish-PalPolicy -PolicyId $policyId -Reason 'Monthly baseline update' -WhatIf

    .OUTPUTS
        Palisade.Policy
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType('Palisade.Policy')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('Id', 'policy_id')]
        [string]$PolicyId,

        [Parameter()]
        [string]$Reason = '',

        [Parameter()]
        [string]$TicketReference = '',

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($PolicyId, 'Publish Palisade policy')) {
            return
        }

        $body = @{}
        if (-not [string]::IsNullOrWhiteSpace($Reason)) { $body['reason'] = $Reason }
        if (-not [string]::IsNullOrWhiteSpace($TicketReference)) { $body['ticket_ref'] = $TicketReference }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $PolicyId
        Invoke-PalisadeRequest -Method 'POST' -Path "/api/v1/policies/$seg/publish" -Body $body -TypeName 'Palisade.Policy' -Raw:$Raw
    }
}

function Export-PalPolicy {
    <#
    .SYNOPSIS
        Exports a managed policy definition to JSON or a local file.

    .DESCRIPTION
        Fetches a policy (or specific revision) from the server and writes it to -Path or returns
        the exported payload.

    .EXAMPLE
        Export-PalPolicy -PolicyId $policyId -Path './baseline-policy.json'

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('Id', 'policy_id')]
        [string]$PolicyId,

        [Parameter(Position = 1)]
        [string]$Path = '',

        [Parameter()]
        [long]$Revision,

        [Parameter()]
        [switch]$Raw
    )

    process {
        $seg = ConvertTo-PalisadeEncodedSegment -Value $PolicyId
        $query = @{}
        if ($PSBoundParameters.ContainsKey('Revision')) {
            $query['revision'] = [string]$Revision
        }

        $content = Invoke-PalisadeRequest -Method 'GET' -Path "/api/v1/policies/$seg" -Query $query -Raw
        if (-not [string]::IsNullOrWhiteSpace($Path)) {
            $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
            Set-Content -LiteralPath $resolved -Value $content -Encoding UTF8
            return (Get-Item -LiteralPath $resolved)
        }

        if ($Raw.IsPresent) {
            return $content
        }
        return (Add-PalisadeTypeName -InputObject ($content | ConvertFrom-Json) -TypeName 'Palisade.Policy')
    }
}

function Import-PalPolicy {
    <#
    .SYNOPSIS
        Imports a local policy file into a Palisade server policy draft or new policy.

    .DESCRIPTION
        Reads a JSON or YAML policy document from disk and uploads it to the server as a new
        policy or as a draft update on an existing -PolicyId.

    .EXAMPLE
        Import-PalPolicy -Path './baseline-policy.json' -PolicyId $policyId -WhatIf

    .OUTPUTS
        Palisade.Policy
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.Policy')]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$Path,

        [Parameter()]
        [Alias('Id', 'policy_id')]
        [string]$PolicyId = '',

        [Parameter()]
        [string]$Name = '',

        [Parameter()]
        [string]$Comment = '',

        [Parameter()]
        [switch]$Raw
    )

    $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
        $err = New-PalisadeErrorRecord `
            -Message "Policy file not found at '$resolved'." `
            -ErrorId 'Palisade.FileNotFound' `
            -Category ([System.Management.Automation.ErrorCategory]::ObjectNotFound) `
            -TargetObject $resolved
        throw $err
    }

    $target = if (-not [string]::IsNullOrWhiteSpace($PolicyId)) { $PolicyId } elseif (-not [string]::IsNullOrWhiteSpace($Name)) { $Name } else { $resolved }
    if (-not $PSCmdlet.ShouldProcess($target, "Import policy from '$resolved'")) {
        return
    }

    $rawText = Get-Content -LiteralPath $resolved -Raw -Encoding UTF8
    $docObj = $rawText
    try {
        $docObj = $rawText | ConvertFrom-Json
    }
    catch {
        $docObj = $rawText
    }

    if (-not [string]::IsNullOrWhiteSpace($PolicyId)) {
        $seg = ConvertTo-PalisadeEncodedSegment -Value $PolicyId
        $body = @{ document = $docObj }
        if (-not [string]::IsNullOrWhiteSpace($Comment)) { $body['comment'] = $Comment }
        return Invoke-PalisadeRequest -Method 'PUT' -Path "/api/v1/policies/$seg/draft" -Body $body -TypeName 'Palisade.Policy' -Raw:$Raw
    }

    $policyName = if (-not [string]::IsNullOrWhiteSpace($Name)) { $Name } else { [System.IO.Path]::GetFileNameWithoutExtension($resolved) }
    $createBody = @{
        name     = $policyName
        document = $docObj
    }
    Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/policies' -Body $createBody -TypeName 'Palisade.Policy' -Raw:$Raw
}
