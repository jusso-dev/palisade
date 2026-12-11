# Event search, live event streaming, and admin audit log cmdlets.

function Get-PalEvent {
    <#
    .SYNOPSIS
        Searches execution and enforcement events using Palisade Query Language (PQL).

    .DESCRIPTION
        Sends a PQL search request to POST /api/v1/events/search (or pulls paginated events
        when -Query is omitted) and streams typed Palisade.Event records to the pipeline.

    .EXAMPLE
        Get-PalEvent -Query 'decision = "block"'

    .EXAMPLE
        Get-PalEvent -All -PageSize 200 | Group-Object -Property decision

    .OUTPUTS
        Palisade.Event
    #>
    [CmdletBinding()]
    [OutputType('Palisade.Event')]
    param(
        [Parameter(Position = 0)]
        [string]$Query = '',

        [Parameter()]
        [ValidateRange(1, 10000)]
        [int]$PageSize = 100,

        [Parameter()]
        [string]$Cursor = '',

        [Parameter()]
        [switch]$All,

        [Parameter()]
        [switch]$Raw
    )

    if (-not [string]::IsNullOrWhiteSpace($Query)) {
        $body = @{
            query = $Query
            limit = $PageSize
        }
        if (-not [string]::IsNullOrWhiteSpace($Cursor)) {
            $body['cursor'] = $Cursor
        }
        $resp = Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/events/search' -Body $body -Mutating:$false -Raw:$Raw
        if ($Raw.IsPresent) {
            return $resp
        }
        $items = $null
        if ($null -ne $resp) {
            $props = $resp.PSObject.Properties.Name
            if ($props -contains 'items' -and $null -ne $resp.items) {
                $items = $resp.items
            }
            elseif ($props -contains 'stats' -and $null -ne $resp.stats) {
                $items = $resp.stats
            }
            else {
                $items = @($resp)
            }
        }
        foreach ($item in $items) {
            Write-Output (Add-PalisadeTypeName -InputObject $item -TypeName 'Palisade.Event')
        }
        return
    }

    Invoke-PalisadePagedRequest `
        -Path '/api/v1/siem/pull/events' `
        -ItemsProperty @('items', 'events') `
        -TypeName 'Palisade.Event' `
        -PageSize $PageSize `
        -Cursor $Cursor `
        -All:$All `
        -Raw:$Raw
}

function Receive-PalEvent {
    <#
    .SYNOPSIS
        Streams live or checkpointed execution events from the Palisade server.

    .DESCRIPTION
        Reads batches from /api/v1/siem/pull/events (or SSE snapshots from /api/v1/stream)
        and yields each event immediately to the pipeline. Supports -MaxEvents, -AfterCursor,
        and -Follow polling.

    .EXAMPLE
        Receive-PalEvent -MaxEvents 25

    .EXAMPLE
        Receive-PalEvent -AfterCursor $lastCursor -Raw

    .OUTPUTS
        Palisade.Event
    #>
    [CmdletBinding()]
    [OutputType('Palisade.Event')]
    param(
        [Parameter()]
        [string]$AfterCursor = '',

        [Parameter()]
        [ValidateRange(1, 10000)]
        [int]$BatchSize = 100,

        [Parameter()]
        [ValidateRange(1, 1000000)]
        [int]$MaxEvents = 0,

        [Parameter()]
        [ValidateRange(1, 300)]
        [int]$PollIntervalSeconds = 2,

        [Parameter()]
        [switch]$Follow,

        [Parameter()]
        [switch]$Raw
    )

    $cursor = $AfterCursor
    $emitted = 0

    while ($true) {
        $q = @{ limit = [string]$BatchSize }
        if (-not [string]::IsNullOrWhiteSpace($cursor)) {
            $q['cursor'] = $cursor
        }

        $rawPage = Invoke-PalisadeRequest -Method 'GET' -Path '/api/v1/siem/pull/events' -Query $q -Raw
        if ([string]::IsNullOrWhiteSpace($rawPage)) {
            if (-not $Follow.IsPresent) { return }
            Start-PalisadeRetryDelay -Seconds $PollIntervalSeconds
            continue
        }

        $page = $rawPage | ConvertFrom-Json
        $items = @()
        $nextCursor = $null

        if ($page -is [System.Array]) {
            $items = $page
        }
        elseif ($null -ne $page) {
            $props = $page.PSObject.Properties.Name
            if ($props -contains 'items' -and $null -ne $page.items) {
                $items = @($page.items)
            }
            elseif ($props -contains 'events' -and $null -ne $page.events) {
                $items = @($page.events)
            }
            if ($props -contains 'next_cursor' -and -not [string]::IsNullOrWhiteSpace([string]$page.next_cursor)) {
                $nextCursor = [string]$page.next_cursor
            }
            elseif ($props -contains 'checkpoint' -and -not [string]::IsNullOrWhiteSpace([string]$page.checkpoint)) {
                $nextCursor = [string]$page.checkpoint
            }
        }

        foreach ($item in $items) {
            if ($Raw.IsPresent) {
                Write-Output ($item | ConvertTo-Json -Depth 20 -Compress)
            }
            else {
                Write-Output (Add-PalisadeTypeName -InputObject $item -TypeName 'Palisade.Event')
            }
            $emitted++
            if ($MaxEvents -gt 0 -and $emitted -ge $MaxEvents) {
                return
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($nextCursor) -and $nextCursor -ne $cursor) {
            $cursor = $nextCursor
        }
        elseif (-not $Follow.IsPresent) {
            return
        }

        if (-not $Follow.IsPresent) {
            if ($items.Count -eq 0 -or [string]::IsNullOrWhiteSpace($nextCursor)) {
                return
            }
        }
        else {
            if ($items.Count -eq 0) {
                Start-PalisadeRetryDelay -Seconds $PollIntervalSeconds
            }
        }
    }
}

function Get-PalAuditLog {
    <#
    .SYNOPSIS
        Retrieves tamper-evident administrative audit log entries from Palisade.

    .DESCRIPTION
        Queries /api/v1/audit with optional sequence cursor (-AfterSequence), PQL filter,
        and streaming pagination (-All). Pass -VerifyChain to verify the hash chain via
        GET /api/v1/audit/verify.

    .EXAMPLE
        Get-PalAuditLog -AfterSequence 100 -All

    .EXAMPLE
        Get-PalAuditLog -VerifyChain

    .OUTPUTS
        Palisade.AuditEntry
    #>
    [CmdletBinding(DefaultParameterSetName = 'List')]
    [OutputType('Palisade.AuditEntry')]
    param(
        [Parameter(ParameterSetName = 'List')]
        [long]$AfterSequence,

        [Parameter(ParameterSetName = 'List')]
        [string]$Filter = '',

        [Parameter(ParameterSetName = 'List')]
        [ValidateRange(1, 10000)]
        [int]$PageSize = 100,

        [Parameter(ParameterSetName = 'List')]
        [string]$Cursor = '',

        [Parameter(ParameterSetName = 'List')]
        [switch]$All,

        [Parameter(ParameterSetName = 'Verify', Mandatory = $true)]
        [switch]$VerifyChain,

        [Parameter()]
        [switch]$Raw
    )

    if ($PSCmdlet.ParameterSetName -eq 'Verify') {
        return Invoke-PalisadeRequest -Method 'GET' -Path '/api/v1/audit/verify' -TypeName 'Palisade.AuditEntry' -Raw:$Raw
    }

    $q = @{}
    if ($PSBoundParameters.ContainsKey('AfterSequence')) { $q['after'] = [string]$AfterSequence }
    if (-not [string]::IsNullOrWhiteSpace($Filter)) { $q['filter'] = $Filter }

    Invoke-PalisadePagedRequest `
        -Path '/api/v1/audit' `
        -Query $q `
        -ItemsProperty @('items', 'entries') `
        -TypeName 'Palisade.AuditEntry' `
        -PageSize $PageSize `
        -Cursor $Cursor `
        -All:$All `
        -Raw:$Raw
}
