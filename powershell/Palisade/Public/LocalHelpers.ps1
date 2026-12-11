# Offline local helper cmdlets wrapping the `pal` CLI executable (`pal --json` / `--format json`).

function Get-PalFileInformation {
    <#
    .SYNOPSIS
        Inspects local file identities offline using `pal fileid inspect`.

    .DESCRIPTION
        Accepts file paths from the pipeline (including FileInfo objects from Get-ChildItem),
        invokes `pal fileid inspect <path> --json`, and returns typed Palisade.FileInformation
        objects without requiring network connectivity or a management server.

    .EXAMPLE
        Get-ChildItem -Path 'C:\Apps' -Filter '*.exe' | Get-PalFileInformation

    .EXAMPLE
        Get-PalFileInformation -Path 'C:\Apps\tool.exe' -Tiers 't0..t3'

    .OUTPUTS
        Palisade.FileInformation
    #>
    [CmdletBinding()]
    [OutputType('Palisade.FileInformation')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('FullName', 'PSPath', 'LiteralPath')]
        [string[]]$Path,

        [Parameter()]
        [string]$Tiers = '',

        [Parameter()]
        [switch]$Recursive,

        [Parameter()]
        [string[]]$Anchor = @(),

        [Parameter()]
        [string[]]$AnchorDirectory = @(),

        [Parameter()]
        [string]$CatalogRoot = '',

        [Parameter()]
        [switch]$IncludeAds,

        [Parameter()]
        [string]$PalPath = '',

        [Parameter()]
        [switch]$Raw
    )

    process {
        foreach ($itemPath in $Path) {
            $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($itemPath)
            $argsList = New-Object System.Collections.Generic.List[string]
            [void]$argsList.Add('fileid')
            [void]$argsList.Add('inspect')
            [void]$argsList.Add($resolved)
            [void]$argsList.Add('--json')

            if (-not [string]::IsNullOrWhiteSpace($Tiers)) {
                [void]$argsList.Add('--tiers')
                [void]$argsList.Add($Tiers)
            }
            if ($Recursive.IsPresent) { [void]$argsList.Add('--recursive') }
            if ($IncludeAds.IsPresent) { [void]$argsList.Add('--include-ads') }
            foreach ($cert in $Anchor) {
                [void]$argsList.Add('--anchor')
                [void]$argsList.Add($cert)
            }
            foreach ($dir in $AnchorDirectory) {
                [void]$argsList.Add('--anchor-dir')
                [void]$argsList.Add($dir)
            }
            if (-not [string]::IsNullOrWhiteSpace($CatalogRoot)) {
                [void]$argsList.Add('--catroot')
                [void]$argsList.Add($CatalogRoot)
            }

            $isDir = Test-Path -LiteralPath $resolved -PathType Container
            Invoke-PalCliCommand `
                -Arguments $argsList.ToArray() `
                -PalPath $PalPath `
                -TypeName 'Palisade.FileInformation' `
                -Ndjson:$isDir `
                -Raw:$Raw
        }
    }
}

function Test-PalPolicy {
    <#
    .SYNOPSIS
        Evaluates files, hashes, or recorded events against a local Palisade policy offline.

    .DESCRIPTION
        Wraps `pal policy test --policy <path> --json` and returns per-item evaluation results.
        Use -Filter Allowed, Denied, or Audited to narrow returned decisions.

    .EXAMPLE
        Get-ChildItem 'C:\Apps\*.exe' | Test-PalPolicy -Policy '.\policy.yaml' -Filter Denied

    .EXAMPLE
        Test-PalPolicy -Policy '.\policy.yaml' -Hash $sha256

    .OUTPUTS
        Palisade.PolicyTestResult
    #>
    [CmdletBinding()]
    [OutputType('Palisade.PolicyTestResult')]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$Policy,

        [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('FullName', 'PSPath')]
        [string[]]$Path = @(),

        [Parameter()]
        [string[]]$Hash = @(),

        [Parameter()]
        [string[]]$EventsPath = @(),

        [Parameter()]
        [string]$CandidatePolicy = '',

        [Parameter()]
        [string]$ObjectType = '',

        [Parameter()]
        [ValidateSet('enforce', 'audit', 'monitor', 'learning', 'disabled')]
        [string]$Mode = '',

        [Parameter()]
        [string]$UserSid = '',

        [Parameter()]
        [ValidateSet('All', 'Allowed', 'Denied', 'Audited')]
        [string]$Filter = 'All',

        [Parameter()]
        [string]$PalPath = '',

        [Parameter()]
        [switch]$Raw
    )

    begin {
        $collectedPaths = New-Object System.Collections.Generic.List[string]
    }

    process {
        foreach ($p in $Path) {
            if (-not [string]::IsNullOrWhiteSpace($p)) {
                [void]$collectedPaths.Add($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($p))
            }
        }
    }

    end {
        $resolvedPolicy = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Policy)
        $argsList = New-Object System.Collections.Generic.List[string]
        [void]$argsList.Add('policy')
        [void]$argsList.Add('test')
        [void]$argsList.Add('--policy')
        [void]$argsList.Add($resolvedPolicy)
        [void]$argsList.Add('--json')

        if (-not [string]::IsNullOrWhiteSpace($CandidatePolicy)) {
            [void]$argsList.Add('--candidate')
            [void]$argsList.Add($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CandidatePolicy))
        }
        foreach ($p in $collectedPaths) {
            [void]$argsList.Add('--path')
            [void]$argsList.Add($p)
        }
        foreach ($h in $Hash) {
            [void]$argsList.Add('--hash')
            [void]$argsList.Add($h)
        }
        foreach ($ev in $EventsPath) {
            [void]$argsList.Add('--events')
            [void]$argsList.Add($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ev))
        }
        if (-not [string]::IsNullOrWhiteSpace($ObjectType)) {
            [void]$argsList.Add('--object-type')
            [void]$argsList.Add($ObjectType)
        }
        if (-not [string]::IsNullOrWhiteSpace($Mode)) {
            [void]$argsList.Add('--mode')
            [void]$argsList.Add($Mode)
        }
        if (-not [string]::IsNullOrWhiteSpace($UserSid)) {
            [void]$argsList.Add('--user-sid')
            [void]$argsList.Add($UserSid)
        }

        if ($Raw.IsPresent) {
            return Invoke-PalCliCommand -Arguments $argsList.ToArray() -PalPath $PalPath -AllowedExitCodes @(0, 12) -Raw
        }

        $report = Invoke-PalCliCommand -Arguments $argsList.ToArray() -PalPath $PalPath -AllowedExitCodes @(0, 12)
        if ($null -eq $report) {
            return
        }

        $items = if ($report.PSObject.Properties.Name -contains 'results') {
            $report.results
        }
        elseif ($report.PSObject.Properties.Name -contains 'items') {
            $report.items
        }
        else {
            @($report)
        }

        foreach ($item in $items) {
            $outcome = ''
            if ($null -ne $item) {
                $props = $item.PSObject.Properties.Name
                if ($props -contains 'decision' -and $null -ne $item.decision) {
                    if ($item.decision -is [string]) {
                        $outcome = $item.decision.ToLowerInvariant()
                    }
                    elseif ($item.decision.PSObject.Properties.Name -contains 'outcome') {
                        $outcome = [string]$item.decision.outcome
                        $outcome = $outcome.ToLowerInvariant()
                    }
                }
                elseif ($props -contains 'outcome') {
                    $outcome = ([string]$item.outcome).ToLowerInvariant()
                }
            }

            $include = switch ($Filter) {
                'All'     { $true }
                'Allowed' { $outcome -in @('allow', 'allowed') }
                'Denied'  { $outcome -in @('deny', 'denied', 'block', 'blocked') }
                'Audited' { $outcome -in @('audit', 'audited', 'would_block', 'wouldblock') }
            }

            if ($include) {
                Write-Output (Add-PalisadeTypeName -InputObject $item -TypeName 'Palisade.PolicyTestResult')
            }
        }
    }
}

function Invoke-PalPolicyLint {
    <#
    .SYNOPSIS
        Lints a local Palisade policy document for validation errors and guardrail findings.

    .DESCRIPTION
        Wraps `pal policy lint <path> --format json` (or SARIF) and returns structured findings
        offline. Exit codes 10 (lint errors) and 11 (strict warnings) return the parsed report
        unless -FailOnError is specified.

    .EXAMPLE
        Invoke-PalPolicyLint -Path '.\policy.yaml' -Strict

    .OUTPUTS
        Palisade.PolicyLintResult
    #>
    [CmdletBinding()]
    [OutputType('Palisade.PolicyLintResult')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('FullName', 'PSPath')]
        [string]$Path,

        [Parameter()]
        [ValidateSet('error', 'warning')]
        [string]$FailOn = 'error',

        [Parameter()]
        [switch]$Strict,

        [Parameter()]
        [string[]]$WritablePath = @(),

        [Parameter()]
        [string[]]$RestrictedPublisher = @(),

        [Parameter()]
        [string[]]$TrustedShare = @(),

        [Parameter()]
        [string]$PalPath = '',

        [Parameter()]
        [switch]$Raw
    )

    process {
        $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $argsList = New-Object System.Collections.Generic.List[string]
        [void]$argsList.Add('policy')
        [void]$argsList.Add('lint')
        [void]$argsList.Add($resolved)
        [void]$argsList.Add('--format')
        [void]$argsList.Add('json')
        [void]$argsList.Add('--fail-on')
        [void]$argsList.Add($FailOn)

        if ($Strict.IsPresent) { [void]$argsList.Add('--strict') }
        foreach ($w in $WritablePath) {
            [void]$argsList.Add('--writable-path')
            [void]$argsList.Add($w)
        }
        foreach ($rp in $RestrictedPublisher) {
            [void]$argsList.Add('--restricted-publisher')
            [void]$argsList.Add($rp)
        }
        foreach ($ts in $TrustedShare) {
            [void]$argsList.Add('--trusted-share')
            [void]$argsList.Add($ts)
        }

        Invoke-PalCliCommand `
            -Arguments $argsList.ToArray() `
            -PalPath $PalPath `
            -AllowedExitCodes @(0, 10, 11) `
            -TypeName 'Palisade.PolicyLintResult' `
            -Raw:$Raw
    }
}

function Invoke-PalPolicyTest {
    <#
    .SYNOPSIS
        Runs a batch policy test suite against recorded events, hashes, or paths offline.

    .DESCRIPTION
        Wraps `pal policy test` and returns the complete structured test report including
        decision traces and unsimulatable rule warnings.

    .EXAMPLE
        Invoke-PalPolicyTest -Policy '.\policy.yaml' -EventsPath '.\fixtures\events.jsonl'

    .OUTPUTS
        Palisade.PolicyTestResult
    #>
    [CmdletBinding()]
    [OutputType('Palisade.PolicyTestResult')]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$Policy,

        [Parameter()]
        [string[]]$EventsPath = @(),

        [Parameter()]
        [string[]]$Path = @(),

        [Parameter()]
        [string[]]$Hash = @(),

        [Parameter()]
        [string]$CandidatePolicy = '',

        [Parameter()]
        [string]$PalPath = '',

        [Parameter()]
        [switch]$Raw
    )

    $argsList = New-Object System.Collections.Generic.List[string]
    [void]$argsList.Add('policy')
    [void]$argsList.Add('test')
    [void]$argsList.Add('--policy')
    [void]$argsList.Add($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Policy))
    [void]$argsList.Add('--json')

    if (-not [string]::IsNullOrWhiteSpace($CandidatePolicy)) {
        [void]$argsList.Add('--candidate')
        [void]$argsList.Add($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CandidatePolicy))
    }
    foreach ($ev in $EventsPath) {
        [void]$argsList.Add('--events')
        [void]$argsList.Add($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ev))
    }
    foreach ($p in $Path) {
        [void]$argsList.Add('--path')
        [void]$argsList.Add($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($p))
    }
    foreach ($h in $Hash) {
        [void]$argsList.Add('--hash')
        [void]$argsList.Add($h)
    }

    Invoke-PalCliCommand `
        -Arguments $argsList.ToArray() `
        -PalPath $PalPath `
        -AllowedExitCodes @(0, 12) `
        -TypeName 'Palisade.PolicyTestResult' `
        -Raw:$Raw
}

function Invoke-PalPolicySimulation {
    <#
    .SYNOPSIS
        Simulates the impact of a candidate policy against a baseline policy over recorded events.

    .DESCRIPTION
        Wraps `pal policy test --policy <baseline> --candidate <candidate> --events <events> --json`
        to compute allow-to-deny regressions and newly allowed executions offline.

    .EXAMPLE
        Invoke-PalPolicySimulation -BaselinePolicy '.\current.yaml' -CandidatePolicy '.\proposed.yaml' -EventsPath '.\week-events.jsonl'

    .OUTPUTS
        Palisade.PolicySimulationResult
    #>
    [CmdletBinding()]
    [OutputType('Palisade.PolicySimulationResult')]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$BaselinePolicy,

        [Parameter(Mandatory = $true, Position = 1)]
        [string]$CandidatePolicy,

        [Parameter(Mandatory = $true, Position = 2)]
        [string[]]$EventsPath,

        [Parameter()]
        [string]$PalPath = '',

        [Parameter()]
        [switch]$Raw
    )

    $argsList = New-Object System.Collections.Generic.List[string]
    [void]$argsList.Add('policy')
    [void]$argsList.Add('test')
    [void]$argsList.Add('--policy')
    [void]$argsList.Add($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BaselinePolicy))
    [void]$argsList.Add('--candidate')
    [void]$argsList.Add($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CandidatePolicy))
    foreach ($ev in $EventsPath) {
        [void]$argsList.Add('--events')
        [void]$argsList.Add($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ev))
    }
    [void]$argsList.Add('--json')

    Invoke-PalCliCommand `
        -Arguments $argsList.ToArray() `
        -PalPath $PalPath `
        -AllowedExitCodes @(0, 14) `
        -TypeName 'Palisade.PolicySimulationResult' `
        -Raw:$Raw
}

function Get-PalLocalPolicy {
    <#
    .SYNOPSIS
        Inspects the policy currently cached on the local Palisade endpoint agent.

    .DESCRIPTION
        Wraps `pal agent policy show --json` (or `pal agent policy history --json` with -History)
        for offline endpoint diagnostics.

    .EXAMPLE
        Get-PalLocalPolicy

    .EXAMPLE
        Get-PalLocalPolicy -History

    .OUTPUTS
        Palisade.LocalPolicy
    #>
    [CmdletBinding()]
    [OutputType('Palisade.LocalPolicy')]
    param(
        [Parameter()]
        [switch]$History,

        [Parameter()]
        [string]$ConfigPath = '',

        [Parameter()]
        [string]$PalPath = '',

        [Parameter()]
        [switch]$Raw
    )

    $argsList = New-Object System.Collections.Generic.List[string]
    [void]$argsList.Add('agent')
    [void]$argsList.Add('policy')
    if ($History.IsPresent) {
        [void]$argsList.Add('history')
    }
    else {
        [void]$argsList.Add('show')
        if (-not [string]::IsNullOrWhiteSpace($ConfigPath)) {
            [void]$argsList.Add('--config')
            [void]$argsList.Add($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ConfigPath))
        }
    }
    [void]$argsList.Add('--json')

    Invoke-PalCliCommand `
        -Arguments $argsList.ToArray() `
        -PalPath $PalPath `
        -TypeName 'Palisade.LocalPolicy' `
        -Raw:$Raw
}

function Get-PalLocalEvent {
    <#
    .SYNOPSIS
        Reads recent execution events from the local Palisade endpoint agent.

    .DESCRIPTION
        Wraps `pal agent events tail --json` to retrieve recent local enforcement and audit events.

    .EXAMPLE
        Get-PalLocalEvent -Limit 50

    .OUTPUTS
        Palisade.LocalEvent
    #>
    [CmdletBinding()]
    [OutputType('Palisade.LocalEvent')]
    param(
        [Parameter()]
        [ValidateRange(1, 10000)]
        [int]$Limit = 50,

        [Parameter()]
        [string]$PalPath = '',

        [Parameter()]
        [switch]$Raw
    )

    $argsList = @(
        'agent',
        'events',
        'tail',
        '--limit',
        [string]$Limit,
        '--json'
    )

    Invoke-PalCliCommand `
        -Arguments $argsList `
        -PalPath $PalPath `
        -TypeName 'Palisade.LocalEvent' `
        -Raw:$Raw
}
