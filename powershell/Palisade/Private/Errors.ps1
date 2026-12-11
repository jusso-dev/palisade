# Private error handling and HTTP status mapping helpers for the Palisade module.

function New-PalisadeErrorRecord {
    [CmdletBinding()]
    [OutputType([System.Management.Automation.ErrorRecord])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message,

        [Parameter(Mandatory = $true)]
        [string]$ErrorId,

        [Parameter(Mandatory = $true)]
        [System.Management.Automation.ErrorCategory]$Category,

        [Parameter()]
        [object]$TargetObject = $null,

        [Parameter()]
        [string]$RecommendedAction = $null,

        [Parameter()]
        [System.Exception]$InnerException = $null
    )

    if ($null -ne $InnerException) {
        $exception = New-Object System.InvalidOperationException ($Message, $InnerException)
    }
    else {
        $exception = New-Object System.InvalidOperationException $Message
    }

    $record = New-Object System.Management.Automation.ErrorRecord (
        $exception,
        $ErrorId,
        $Category,
        $TargetObject
    )
    $record.ErrorDetails = New-Object System.Management.Automation.ErrorDetails $Message
    if (-not [string]::IsNullOrWhiteSpace($RecommendedAction)) {
        $record.ErrorDetails.RecommendedAction = $RecommendedAction
    }
    return $record
}

function Get-PalisadeHeaderValue {
    [CmdletBinding()]
    param(
        [Parameter()]
        [object]$Headers,

        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    if ($null -eq $Headers) {
        return $null
    }

    # Handle IDictionary (hashtable, ResponseHeaders in mocks)
    if ($Headers -is [System.Collections.IDictionary]) {
        foreach ($key in $Headers.Keys) {
            if ([string]::Equals([string]$key, $Name, [System.StringComparison]::OrdinalIgnoreCase)) {
                $val = $Headers[$key]
                if ($val -is [System.Array] -or $val -is [System.Collections.IList]) {
                    return ($val -join ', ')
                }
                return [string]$val
            }
        }
        return $null
    }

    # Handle HttpHeaders (PS 7+) or WebHeaderCollection (PS 5.1)
    if ($Headers.PSObject.Methods.Name -contains 'TryGetValues') {
        $values = $null
        if ($Headers.TryGetValues($Name, [ref]$values)) {
            return ($values -join ', ')
        }
    }

    if ($Headers.PSObject.Properties.Name -contains 'AllKeys') {
        foreach ($key in $Headers.AllKeys) {
            if ([string]::Equals([string]$key, $Name, [System.StringComparison]::OrdinalIgnoreCase)) {
                return [string]$Headers[$key]
            }
        }
    }

    return $null
}

function Get-PalisadeHttpStatusCategory {
    [CmdletBinding()]
    [OutputType([System.Management.Automation.ErrorCategory])]
    param(
        [Parameter(Mandatory = $true)]
        [int]$StatusCode,

        [Parameter()]
        [string]$ProblemType = '',

        [Parameter()]
        [string]$ProblemCode = ''
    )

    switch ($StatusCode) {
        400 { return [System.Management.Automation.ErrorCategory]::InvalidArgument }
        401 { return [System.Management.Automation.ErrorCategory]::AuthenticationError }
        403 { return [System.Management.Automation.ErrorCategory]::PermissionDenied }
        404 { return [System.Management.Automation.ErrorCategory]::ObjectNotFound }
        409 {
            $combined = ($ProblemType + ' ' + $ProblemCode).ToLowerInvariant()
            if ($combined -match 'precondition|revision|state|locked|invalid_operation') {
                return [System.Management.Automation.ErrorCategory]::InvalidOperation
            }
            return [System.Management.Automation.ErrorCategory]::ResourceExists
        }
        412 { return [System.Management.Automation.ErrorCategory]::InvalidOperation }
        422 { return [System.Management.Automation.ErrorCategory]::InvalidArgument }
        429 { return [System.Management.Automation.ErrorCategory]::LimitsExceeded }
        default {
            if ($StatusCode -ge 500 -and $StatusCode -le 599) {
                return [System.Management.Automation.ErrorCategory]::InvalidResult
            }
            return [System.Management.Automation.ErrorCategory]::NotSpecified
        }
    }
}

function Get-PalisadeRetryAfterSeconds {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter()]
        [object]$Headers,

        [Parameter()]
        [int]$Attempt = 0,

        [Parameter()]
        [int]$MaxSeconds = 60
    )

    $raw = Get-PalisadeHeaderValue -Headers $Headers -Name 'Retry-After'
    if (-not [string]::IsNullOrWhiteSpace($raw)) {
        $trimmed = $raw.Trim()
        $parsedSeconds = 0
        if ([int]::TryParse($trimmed, [ref]$parsedSeconds)) {
            if ($parsedSeconds -lt 0) {
                return 0
            }
            if ($parsedSeconds -gt $MaxSeconds) {
                return $MaxSeconds
            }
            return $parsedSeconds
        }

        $parsedDate = [datetimeoffset]::MinValue
        if ([datetimeoffset]::TryParse($trimmed, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsedDate)) {
            $delta = [int][math]::Ceiling(($parsedDate - [datetimeoffset]::UtcNow).TotalSeconds)
            if ($delta -lt 0) {
                return 0
            }
            if ($delta -gt $MaxSeconds) {
                return $MaxSeconds
            }
            return $delta
        }
    }

    $exp = [math]::Min($Attempt, 3)
    return [int][math]::Pow(2, $exp)
}

function ConvertFrom-PalisadeHttpError {
    [CmdletBinding()]
    [OutputType([System.Management.Automation.ErrorRecord])]
    param(
        [Parameter(Mandatory = $true)]
        [int]$StatusCode,

        [Parameter()]
        [string]$ResponseBody = '',

        [Parameter()]
        [object]$Headers = $null,

        [Parameter()]
        [string]$RequestId = '',

        [Parameter()]
        [string]$TargetUri = '',

        [Parameter()]
        [System.Exception]$InnerException = $null
    )

    $headerRequestId = Get-PalisadeHeaderValue -Headers $Headers -Name 'Palisade-Request-Id'
    if (-not [string]::IsNullOrWhiteSpace($headerRequestId)) {
        $RequestId = $headerRequestId
    }

    $parsed = $null
    if (-not [string]::IsNullOrWhiteSpace($ResponseBody)) {
        try {
            $parsed = $ResponseBody | ConvertFrom-Json
        }
        catch {
            $parsed = $null
        }
    }

    $title = "HTTP $StatusCode"
    $detail = $null
    $problemType = ''
    $problemCode = ''
    $missingPermissions = New-Object System.Collections.Generic.List[string]

    if ($null -ne $parsed) {
        $propNames = $parsed.PSObject.Properties.Name
        if (($propNames -contains 'title') -and -not [string]::IsNullOrWhiteSpace([string]$parsed.title)) {
            $title = [string]$parsed.title
        }
        if (($propNames -contains 'detail') -and -not [string]::IsNullOrWhiteSpace([string]$parsed.detail)) {
            $detail = [string]$parsed.detail
        }
        elseif (($propNames -contains 'error') -and -not [string]::IsNullOrWhiteSpace([string]$parsed.error)) {
            $detail = [string]$parsed.error
        }
        if ($propNames -contains 'type') {
            $problemType = [string]$parsed.type
        }
        if ($propNames -contains 'code') {
            $problemCode = [string]$parsed.code
        }
        if (($propNames -contains 'request_id') -and [string]::IsNullOrWhiteSpace($RequestId)) {
            $RequestId = [string]$parsed.request_id
        }
        if (($propNames -contains 'missing_permission') -and -not [string]::IsNullOrWhiteSpace([string]$parsed.missing_permission)) {
            [void]$missingPermissions.Add([string]$parsed.missing_permission)
        }
        if (($propNames -contains 'missing_permissions') -and ($null -ne $parsed.missing_permissions)) {
            foreach ($perm in $parsed.missing_permissions) {
                if (-not [string]::IsNullOrWhiteSpace([string]$perm)) {
                    [void]$missingPermissions.Add([string]$perm)
                }
            }
        }
    }
    elseif (-not [string]::IsNullOrWhiteSpace($ResponseBody)) {
        $snippet = $ResponseBody.Trim()
        if ($snippet.Length -gt 300) {
            $snippet = $snippet.Substring(0, 300) + '...'
        }
        $detail = $snippet
    }

    $message = if (-not [string]::IsNullOrWhiteSpace($detail)) {
        "{0}: {1}" -f $title, $detail
    }
    else {
        $title
    }

    $meta = New-Object System.Collections.Generic.List[string]
    [void]$meta.Add("HTTP $StatusCode")
    if (-not [string]::IsNullOrWhiteSpace($RequestId)) {
        [void]$meta.Add("request_id=$RequestId")
    }
    if ($missingPermissions.Count -gt 0) {
        [void]$meta.Add("missing_permissions=" + ($missingPermissions -join ','))
    }

    $fullMessage = "{0} ({1})" -f $message, ($meta -join '; ')
    $category = Get-PalisadeHttpStatusCategory -StatusCode $StatusCode -ProblemType $problemType -ProblemCode $problemCode

    $recommendedAction = switch ($StatusCode) {
        401 { 'Authenticate with Connect-Palisade or refresh your token.' }
        403 {
            if ($missingPermissions.Count -gt 0) {
                "Grant the required permission(s): $($missingPermissions -join ', ')."
            }
            else {
                'Verify your role bindings and tenant scope.'
            }
        }
        404 { 'Check the resource identifier and tenant scope.' }
        429 { 'Wait for the Retry-After window to elapse before retrying.' }
        default { $null }
    }

    return New-PalisadeErrorRecord `
        -Message $fullMessage `
        -ErrorId "Palisade.Http.$StatusCode" `
        -Category $category `
        -TargetObject $TargetUri `
        -RecommendedAction $recommendedAction `
        -InnerException $InnerException
}

function ConvertFrom-PalisadeWebException {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Management.Automation.ErrorRecord]$ErrorRecord
    )

    $ex = $ErrorRecord.Exception
    $statusCode = 0
    $headers = $null
    $body = ''

    # PowerShell 7+ HttpResponseException
    if ($ex.PSObject.Properties.Name -contains 'Response' -and $null -ne $ex.Response) {
        $resp = $ex.Response
        if ($resp.PSObject.Properties.Name -contains 'StatusCode') {
            $statusCode = [int]$resp.StatusCode
        }
        if ($resp.PSObject.Properties.Name -contains 'Headers') {
            $headers = $resp.Headers
        }
        if ($null -ne $ErrorRecord.ErrorDetails -and -not [string]::IsNullOrWhiteSpace($ErrorRecord.ErrorDetails.Message)) {
            $body = $ErrorRecord.ErrorDetails.Message
        }
        elseif ($resp.PSObject.Methods.Name -contains 'GetResponseStream') {
            try {
                $stream = $resp.GetResponseStream()
                if ($null -ne $stream) {
                    $reader = New-Object System.IO.StreamReader $stream
                    try {
                        $body = $reader.ReadToEnd()
                    }
                    finally {
                        $reader.Dispose()
                    }
                }
            }
            catch {
                $body = ''
            }
        }
    }

    return [PSCustomObject]@{
        StatusCode = $statusCode
        Headers    = $headers
        Body       = $body
        Exception  = $ex
    }
}
