# Private bridge wrapping the local `pal` CLI executable for offline helpers.

function Resolve-PalCliPath {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter()]
        [string]$PalPath = ''
    )

    if (-not [string]::IsNullOrWhiteSpace($PalPath)) {
        if (-not (Test-Path -LiteralPath $PalPath -PathType Leaf)) {
            $err = New-PalisadeErrorRecord `
                -Message "Specified pal CLI binary was not found at '$PalPath'." `
                -ErrorId 'Palisade.CliNotFound' `
                -Category ([System.Management.Automation.ErrorCategory]::ObjectNotFound) `
                -TargetObject $PalPath
            throw $err
        }
        return $PalPath
    }

    if (-not [string]::IsNullOrWhiteSpace($env:PAL_CLI_PATH)) {
        return $env:PAL_CLI_PATH
    }

    $cmd = Get-Command -Name 'pal' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $cmd) {
        return $cmd.Source
    }

    $err = New-PalisadeErrorRecord `
        -Message "The 'pal' CLI executable was not found on PATH. Install pal or pass -PalPath." `
        -ErrorId 'Palisade.CliNotFound' `
        -Category ([System.Management.Automation.ErrorCategory]::ObjectNotFound) `
        -RecommendedAction 'Install palisade-cli and add pal to PATH, or specify -PalPath.'
    throw $err
}

function Invoke-PalCliProcess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Executable,

        [Parameter(Mandatory = $true)]
        [string[]]$Arguments
    )

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Executable
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true

    if ($psi.PSObject.Properties.Name -contains 'ArgumentList') {
        foreach ($arg in $Arguments) {
            [void]$psi.ArgumentList.Add($arg)
        }
    }
    else {
        $escaped = foreach ($arg in $Arguments) {
            if ($arg -match '[\s"]') {
                '"' + ($arg -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"'
            }
            else {
                $arg
            }
        }
        $psi.Arguments = $escaped -join ' '
    }

    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $psi
    try {
        [void]$process.Start()
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $process.WaitForExit()
        return [PSCustomObject]@{
            ExitCode = $process.ExitCode
            StdOut   = $stdoutTask.GetAwaiter().GetResult()
            StdErr   = $stderrTask.GetAwaiter().GetResult()
        }
    }
    finally {
        $process.Dispose()
    }
}

function Invoke-PalCliCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments,

        [Parameter()]
        [string]$PalPath = '',

        [Parameter()]
        [int[]]$AllowedExitCodes = @(0),

        [Parameter()]
        [string]$TypeName = $null,

        [Parameter()]
        [switch]$Ndjson,

        [Parameter()]
        [switch]$Raw
    )

    $exe = Resolve-PalCliPath -PalPath $PalPath
    Write-Verbose ("Invoking pal CLI: {0} {1}" -f $exe, ($Arguments -join ' '))
    $result = Invoke-PalCliProcess -Executable $exe -Arguments $Arguments

    if ($AllowedExitCodes -notcontains $result.ExitCode) {
        $category = switch ($result.ExitCode) {
            2 { [System.Management.Automation.ErrorCategory]::InvalidArgument }
            3 { [System.Management.Automation.ErrorCategory]::AuthenticationError }
            4 { [System.Management.Automation.ErrorCategory]::PermissionDenied }
            5 { [System.Management.Automation.ErrorCategory]::ObjectNotFound }
            6 { [System.Management.Automation.ErrorCategory]::ResourceExists }
            7 { [System.Management.Automation.ErrorCategory]::LimitsExceeded }
            8 { [System.Management.Automation.ErrorCategory]::InvalidData }
            default { [System.Management.Automation.ErrorCategory]::InvalidOperation }
        }
        $detail = if (-not [string]::IsNullOrWhiteSpace($result.StdErr)) { $result.StdErr.Trim() } else { "pal exited with code $($result.ExitCode)." }
        $err = New-PalisadeErrorRecord `
            -Message ("pal CLI failed (exit {0}): {1}" -f $result.ExitCode, $detail) `
            -ErrorId ("Palisade.Cli.Exit{0}" -f $result.ExitCode) `
            -Category $category `
            -TargetObject ($Arguments -join ' ')
        throw $err
    }

    if ($Raw.IsPresent) {
        return $result.StdOut
    }

    if ([string]::IsNullOrWhiteSpace($result.StdOut)) {
        return $null
    }

    if ($Ndjson.IsPresent) {
        $lines = $result.StdOut -split "`r?`n"
        foreach ($line in $lines) {
            $trimmed = $line.Trim()
            if ([string]::IsNullOrWhiteSpace($trimmed)) {
                continue
            }
            $obj = $trimmed | ConvertFrom-Json
            if (-not [string]::IsNullOrWhiteSpace($TypeName)) {
                $obj = Add-PalisadeTypeName -InputObject $obj -TypeName $TypeName
            }
            Write-Output $obj
        }
        return
    }

    $parsed = $result.StdOut | ConvertFrom-Json
    if (-not [string]::IsNullOrWhiteSpace($TypeName)) {
        if ($parsed -is [System.Array]) {
            foreach ($item in $parsed) {
                Write-Output (Add-PalisadeTypeName -InputObject $item -TypeName $TypeName)
            }
            return
        }
        $parsed = Add-PalisadeTypeName -InputObject $parsed -TypeName $TypeName
    }
    return $parsed
}
