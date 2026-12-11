# Background job management and raw REST API escape hatch cmdlets.

function Get-PalJob {
    <#
    .SYNOPSIS
        Retrieves background jobs from the Palisade management server.

    .DESCRIPTION
        Lists background jobs with streaming cursor pagination (-All) or retrieves a single job by ID.

    .EXAMPLE
        Get-PalJob -All

    .EXAMPLE
        Get-PalJob -Id $jobId

    .OUTPUTS
        Palisade.Job
    #>
    [CmdletBinding(DefaultParameterSetName = 'List')]
    [OutputType('Palisade.Job')]
    param(
        [Parameter(ParameterSetName = 'ById', Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('JobId', 'job_id')]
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
            return Invoke-PalisadeRequest -Method 'GET' -Path "/api/v1/jobs/$seg" -TypeName 'Palisade.Job' -Raw:$Raw
        }

        Invoke-PalisadePagedRequest `
            -Path '/api/v1/jobs' `
            -ItemsProperty @('items', 'jobs') `
            -TypeName 'Palisade.Job' `
            -PageSize $PageSize `
            -Cursor $Cursor `
            -All:$All `
            -Raw:$Raw
    }
}

function Wait-PalJob {
    <#
    .SYNOPSIS
        Waits until a Palisade background job reaches a terminal state.

    .DESCRIPTION
        Polls GET /api/v1/jobs/{id} until status is no longer 'queued' or 'running'.
        Throws an error if the job fails, is cancelled, or exceeds -TimeoutSeconds.

    .EXAMPLE
        Wait-PalJob -Id $jobId -PollIntervalSeconds 2 -TimeoutSeconds 300

    .OUTPUTS
        Palisade.Job
    #>
    [CmdletBinding()]
    [OutputType('Palisade.Job')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('JobId', 'job_id')]
        [string]$Id,

        [Parameter()]
        [ValidateRange(1, 60)]
        [int]$PollIntervalSeconds = 2,

        [Parameter()]
        [ValidateRange(1, 86400)]
        [int]$TimeoutSeconds = 3600,

        [Parameter()]
        [switch]$Raw
    )

    process {
        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        $elapsed = 0

        while ($true) {
            $rawContent = Invoke-PalisadeRequest -Method 'GET' -Path "/api/v1/jobs/$seg" -Raw
            $job = $rawContent | ConvertFrom-Json
            $status = if ($null -ne $job -and ($job.PSObject.Properties.Name -contains 'status')) { [string]$job.status } else { '' }

            if ($status -notin @('queued', 'running')) {
                if ($status -ne 'succeeded') {
                    $err = New-PalisadeErrorRecord `
                        -Message ("Palisade job '{0}' finished with status '{1}'." -f $Id, $status) `
                        -ErrorId 'Palisade.JobFailed' `
                        -Category ([System.Management.Automation.ErrorCategory]::InvalidResult) `
                        -TargetObject $job
                    throw $err
                }
                if ($Raw.IsPresent) {
                    return $rawContent
                }
                return (Add-PalisadeTypeName -InputObject $job -TypeName 'Palisade.Job')
            }

            if ($elapsed -ge $TimeoutSeconds) {
                $err = New-PalisadeErrorRecord `
                    -Message ("Timed out waiting for Palisade job '{0}' after {1}s (status: {2})." -f $Id, $TimeoutSeconds, $status) `
                    -ErrorId 'Palisade.JobTimeout' `
                    -Category ([System.Management.Automation.ErrorCategory]::OperationTimeout) `
                    -TargetObject $job
                throw $err
            }

            Start-PalisadeRetryDelay -Seconds $PollIntervalSeconds
            $elapsed += $PollIntervalSeconds
        }
    }
}

function Stop-PalJob {
    <#
    .SYNOPSIS
        Cancels a queued or running Palisade background job.

    .DESCRIPTION
        Invokes DELETE /api/v1/jobs/{id}. Declared with ConfirmImpact = 'High'.

    .EXAMPLE
        Stop-PalJob -Id $jobId -WhatIf

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('JobId', 'job_id')]
        [string]$Id,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'Cancel Palisade background job')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'DELETE' -Path "/api/v1/jobs/$seg" -Raw:$Raw
    }
}

function Invoke-PalApi {
    <#
    .SYNOPSIS
        Sends an authenticated, tenant-aware REST request to any Palisade API endpoint.

    .DESCRIPTION
        Raw escape hatch for invoking any Palisade management API route with automatic retries,
        request IDs, tenant header, and Idempotency-Key on mutations. Supports -WhatIf/-Confirm
        for mutating HTTP methods.

    .EXAMPLE
        Invoke-PalApi -Method GET -Path '/api/v1/about'

    .EXAMPLE
        Invoke-PalApi -Method POST -Path '/api/v1/devices/cleanup-stale' -WhatIf

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateSet('GET', 'POST', 'PUT', 'PATCH', 'DELETE')]
        [string]$Method,

        [Parameter(Mandatory = $true, Position = 1)]
        [string]$Path,

        [Parameter()]
        [hashtable]$Query = $null,

        [Parameter()]
        [object]$Body = $null,

        [Parameter()]
        [hashtable]$Headers = $null,

        [Parameter()]
        [string]$IdempotencyKey = '',

        [Parameter()]
        [switch]$Raw
    )

    if (-not $Path.StartsWith('/') -or $Path.Contains('..') -or $Path.Contains('?') -or $Path.Contains('#')) {
        $err = New-PalisadeErrorRecord `
            -Message "API path must start with '/' and must not contain '..', '?', or '#'; use -Query for parameters." `
            -ErrorId 'Palisade.InvalidApiPath' `
            -Category ([System.Management.Automation.ErrorCategory]::InvalidArgument) `
            -TargetObject $Path
        throw $err
    }

    $isMutating = $Method -ne 'GET'
    if ($isMutating) {
        if (-not $PSCmdlet.ShouldProcess($Path, "Send HTTP $Method request")) {
            return
        }
    }

    Invoke-PalisadeRequest `
        -Method $Method `
        -Path $Path `
        -Query $Query `
        -Body $Body `
        -AdditionalHeaders $Headers `
        -IdempotencyKey $IdempotencyKey `
        -Mutating:$isMutating `
        -Raw:$Raw
}
