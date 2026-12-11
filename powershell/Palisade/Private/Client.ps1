# Private HTTP transport, authentication, pagination, and SecretManagement helpers.

function Assert-PalisadeServerOrigin {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Server
    )

    $trimmed = $Server.Trim().TrimEnd('/')
    $uri = $null
    if (-not [System.Uri]::TryCreate($trimmed, [System.UriKind]::Absolute, [ref]$uri)) {
        $err = New-PalisadeErrorRecord `
            -Message "Invalid server origin '$Server': expected https://host[:port]." `
            -ErrorId 'Palisade.InvalidServerOrigin' `
            -Category ([System.Management.Automation.ErrorCategory]::InvalidArgument) `
            -TargetObject $Server
        throw $err
    }

    if ($uri.Scheme -ne 'https' -and $uri.Scheme -ne 'http') {
        $err = New-PalisadeErrorRecord `
            -Message "Unsupported server scheme '$($uri.Scheme)': use https:// (http:// is allowed only for loopback)." `
            -ErrorId 'Palisade.InvalidServerScheme' `
            -Category ([System.Management.Automation.ErrorCategory]::InvalidArgument) `
            -TargetObject $Server
        throw $err
    }

    if (-not [string]::IsNullOrEmpty($uri.UserInfo) -or
        ($uri.AbsolutePath -ne '/' -and -not [string]::IsNullOrEmpty($uri.AbsolutePath)) -or
        -not [string]::IsNullOrEmpty($uri.Query) -or
        -not [string]::IsNullOrEmpty($uri.Fragment)) {
        $err = New-PalisadeErrorRecord `
            -Message "Server origin must not include credentials, path, query, or fragment: '$Server'." `
            -ErrorId 'Palisade.InvalidServerOrigin' `
            -Category ([System.Management.Automation.ErrorCategory]::InvalidArgument) `
            -TargetObject $Server
        throw $err
    }

    if ($uri.Scheme -eq 'http') {
        $hostLower = $uri.Host.ToLowerInvariant().Trim('[', ']')
        if ($hostLower -notin @('localhost', '127.0.0.1', '::1')) {
            $err = New-PalisadeErrorRecord `
                -Message "Plain http:// is permitted only for loopback addresses; use https:// for '$($uri.Host)'." `
                -ErrorId 'Palisade.InsecureTransportRejected' `
                -Category ([System.Management.Automation.ErrorCategory]::SecurityError) `
                -TargetObject $Server
            throw $err
        }
    }

    return $trimmed
}

function ConvertFrom-PalisadeSecureString {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [System.Security.SecureString]$SecureValue
    )

    $cred = New-Object System.Management.Automation.PSCredential ('palisade', $SecureValue)
    return $cred.GetNetworkCredential().Password
}

function ConvertTo-PalisadeSecureString {
    [CmdletBinding()]
    [OutputType([System.Security.SecureString])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$PlainText
    )

    return ConvertTo-SecureString -String $PlainText -AsPlainText -Force
}

function ConvertTo-PalisadeEncodedSegment {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Value
    )

    return [System.Uri]::EscapeDataString($Value)
}

function ConvertTo-PalisadeQueryString {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter()]
        [System.Collections.IDictionary]$Query
    )

    if ($null -eq $Query -or $Query.Count -eq 0) {
        return ''
    }

    $pairs = New-Object System.Collections.Generic.List[string]
    foreach ($key in $Query.Keys) {
        $val = $Query[$key]
        if ($null -eq $val) {
            continue
        }
        $strVal = [string]$val
        if ([string]::IsNullOrEmpty($strVal)) {
            continue
        }
        [void]$pairs.Add(('{0}={1}' -f [System.Uri]::EscapeDataString([string]$key), [System.Uri]::EscapeDataString($strVal)))
    }

    if ($pairs.Count -eq 0) {
        return ''
    }
    return '?' + ($pairs -join '&')
}

function Add-PalisadeTypeName {
    [CmdletBinding()]
    param(
        [Parameter(ValueFromPipeline = $true)]
        [object]$InputObject,

        [Parameter()]
        [string]$TypeName
    )

    process {
        if ($null -eq $InputObject) {
            return
        }
        if (-not [string]::IsNullOrWhiteSpace($TypeName) -and ($InputObject -is [psobject] -or $InputObject -is [System.Management.Automation.PSCustomObject])) {
            if ($InputObject.PSObject.TypeNames -notcontains $TypeName) {
                $InputObject.PSObject.TypeNames.Insert(0, $TypeName)
            }
        }
        return $InputObject
    }
}

function Get-PalisadeActiveConnection {
    [CmdletBinding()]
    param()

    if ($null -eq $script:PalisadeConnection) {
        $err = New-PalisadeErrorRecord `
            -Message 'Not connected to a Palisade server. Run Connect-Palisade first.' `
            -ErrorId 'Palisade.NotConnected' `
            -Category ([System.Management.Automation.ErrorCategory]::AuthenticationError) `
            -RecommendedAction 'Run Connect-Palisade -Server https://palisade.example.org'
        throw $err
    }

    return $script:PalisadeConnection
}

function Get-PalisadeCliConfigPath {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    if (-not [string]::IsNullOrWhiteSpace($env:PAL_CONFIG)) {
        return $env:PAL_CONFIG
    }

    $isWindowsHost = ($PSVersionTable.PSEdition -eq 'Desktop') -or ($IsWindows -eq $true)
    if ($isWindowsHost -and -not [string]::IsNullOrWhiteSpace($env:APPDATA)) {
        return (Join-Path (Join-Path $env:APPDATA 'Palisade') 'config.toml')
    }

    if (-not [string]::IsNullOrWhiteSpace($env:XDG_CONFIG_HOME)) {
        return (Join-Path (Join-Path $env:XDG_CONFIG_HOME 'palisade') 'config.toml')
    }

    $homeDir = if (-not [string]::IsNullOrWhiteSpace($env:HOME)) { $env:HOME } else { $HOME }
    return (Join-Path (Join-Path (Join-Path $homeDir '.config') 'palisade') 'config.toml')
}

function Read-PalisadeSimpleTomlProfile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter()]
        [string]$ProfileName = ''
    )

    $result = @{
        CurrentProfile = 'default'
        Profile        = @{}
    }

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $result
    }

    $lines = Get-Content -LiteralPath $Path -ErrorAction SilentlyContinue
    $currentSection = ''
    $profiles = @{}

    foreach ($rawLine in $lines) {
        $line = $rawLine.Trim()
        if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith('#')) {
            continue
        }

        if ($line -match '^\[profiles\.([^\]]+)\]$') {
            $currentSection = $Matches[1].Trim().Trim('"', "'")
            if (-not $profiles.ContainsKey($currentSection)) {
                $profiles[$currentSection] = @{}
            }
            continue
        }
        elseif ($line -match '^\[([^\]]+)\]$') {
            $currentSection = ''
            continue
        }

        if ($line -match '^([A-Za-z0-9_\-]+)\s*=\s*"([^"]*)"') {
            $k = $Matches[1]
            $v = $Matches[2]
            if ([string]::IsNullOrEmpty($currentSection)) {
                if ($k -eq 'current_profile') {
                    $result.CurrentProfile = $v
                }
            }
            else {
                $profiles[$currentSection][$k] = $v
            }
        }
    }

    $selected = if (-not [string]::IsNullOrWhiteSpace($ProfileName)) { $ProfileName } else { $result.CurrentProfile }
    $result.CurrentProfile = $selected
    if ($profiles.ContainsKey($selected)) {
        $result.Profile = $profiles[$selected]
    }
    return $result
}

function Get-PalisadeSecretVaultToken {
    [CmdletBinding()]
    param(
        [Parameter()]
        [string]$SecretName = 'Palisade.Token',

        [Parameter()]
        [string]$Vault = '',

        [Parameter()]
        [string]$ProfileName = ''
    )

    $getSecretCmd = Get-Command -Name 'Get-Secret' -ErrorAction SilentlyContinue
    if ($null -ne $getSecretCmd) {
        $params = @{
            Name        = $SecretName
            ErrorAction = 'SilentlyContinue'
        }
        if (-not [string]::IsNullOrWhiteSpace($Vault)) {
            $params['Vault'] = $Vault
        }

        $secret = Get-Secret @params
        if ($null -ne $secret) {
            if ($secret -is [System.Security.SecureString]) {
                return [PSCustomObject]@{
                    Token  = $secret
                    Source = 'SecretManagement'
                }
            }
            elseif ($secret -is [System.Management.Automation.PSCredential]) {
                return [PSCustomObject]@{
                    Token  = $secret.Password
                    Source = 'SecretManagement'
                }
            }
            elseif ($secret -is [string] -and -not [string]::IsNullOrWhiteSpace($secret)) {
                return [PSCustomObject]@{
                    Token  = (ConvertTo-PalisadeSecureString -PlainText $secret)
                    Source = 'SecretManagement'
                }
            }
        }
    }

    # Fallback 1: PAL_TOKEN environment variable
    if (-not [string]::IsNullOrWhiteSpace($env:PAL_TOKEN)) {
        return [PSCustomObject]@{
            Token  = (ConvertTo-PalisadeSecureString -PlainText $env:PAL_TOKEN.Trim())
            Source = 'PAL_TOKEN'
        }
    }

    # Fallback 2: pal CLI profile credentials store (keychain/profile fallback)
    $configPath = Get-PalisadeCliConfigPath
    $credPath = Join-Path (Split-Path -Path $configPath -Parent) 'credentials.toml'
    $profileInfo = Read-PalisadeSimpleTomlProfile -Path $configPath -ProfileName $ProfileName
    $selectedProfile = if (-not [string]::IsNullOrWhiteSpace($ProfileName)) { $ProfileName } else { $profileInfo.CurrentProfile }

    if (Test-Path -LiteralPath $credPath -PathType Leaf) {
        $credInfo = Read-PalisadeSimpleTomlProfile -Path $credPath -ProfileName $selectedProfile
        if ($credInfo.Profile.ContainsKey('token') -and -not [string]::IsNullOrWhiteSpace($credInfo.Profile['token'])) {
            return [PSCustomObject]@{
                Token  = (ConvertTo-PalisadeSecureString -PlainText $credInfo.Profile['token'])
                Source = "PalProfile:$selectedProfile"
            }
        }
    }

    return $null
}

function Set-PalisadeSecretVaultToken {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Security.SecureString]$Token,

        [Parameter()]
        [string]$SecretName = 'Palisade.Token',

        [Parameter()]
        [string]$Vault = ''
    )

    $setSecretCmd = Get-Command -Name 'Set-Secret' -ErrorAction SilentlyContinue
    if ($null -eq $setSecretCmd) {
        $err = New-PalisadeErrorRecord `
            -Message 'PowerShell SecretManagement is not installed; cannot save token to SecretVault.' `
            -ErrorId 'Palisade.SecretManagementUnavailable' `
            -Category ([System.Management.Automation.ErrorCategory]::ResourceUnavailable) `
            -RecommendedAction 'Install the PowerShell SecretManagement module and a vault extension module.'
        throw $err
    }

    $params = @{
        Name   = $SecretName
        Secret = $Token
    }
    if (-not [string]::IsNullOrWhiteSpace($Vault)) {
        $params['Vault'] = $Vault
    }

    Set-Secret @params
}

function Start-PalisadeRetryDelay {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [int]$Seconds
    )

    if ($Seconds -gt 0) {
        Start-Sleep -Seconds $Seconds
    }
}

function Invoke-PalisadeWebRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Uri,

        [Parameter(Mandatory = $true)]
        [string]$Method,

        [Parameter(Mandatory = $true)]
        [hashtable]$Headers,

        [Parameter()]
        [string]$Body = $null,

        [Parameter()]
        [string]$ContentType = $null,

        [Parameter()]
        [string]$CertificateThumbprint = $null,

        [Parameter()]
        [string]$Proxy = $null,

        [Parameter()]
        [int]$TimeoutSeconds = 30
    )

    $params = @{
        Uri                = $Uri
        Method             = $Method
        Headers            = $Headers
        UseBasicParsing    = $true
        MaximumRedirection = 0
        TimeoutSec         = $TimeoutSeconds
        ErrorAction        = 'Stop'
    }

    if ($null -ne $Body) {
        $params['Body'] = $Body
    }
    if (-not [string]::IsNullOrWhiteSpace($ContentType)) {
        $params['ContentType'] = $ContentType
    }
    if (-not [string]::IsNullOrWhiteSpace($CertificateThumbprint)) {
        $params['CertificateThumbprint'] = $CertificateThumbprint
    }
    if (-not [string]::IsNullOrWhiteSpace($Proxy)) {
        $params['Proxy'] = $Proxy
    }

    # Note: TLS certificate validation is never bypassed.
    return Invoke-WebRequest @params
}

function Invoke-PalisadeRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('GET', 'POST', 'PUT', 'PATCH', 'DELETE')]
        [string]$Method,

        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter()]
        [System.Collections.IDictionary]$Query = $null,

        [Parameter()]
        [object]$Body = $null,

        [Parameter()]
        [string]$TypeName = $null,

        [Parameter()]
        [switch]$Raw,

        [Parameter()]
        [switch]$Mutating,

        [Parameter()]
        [string]$IdempotencyKey = $null,

        [Parameter()]
        [int]$MaxRetries = 3,

        [Parameter()]
        [hashtable]$AdditionalHeaders = $null,

        [Parameter()]
        [object]$Connection = $null
    )

    $conn = if ($null -ne $Connection) { $Connection } else { Get-PalisadeActiveConnection }
    $normalizedPath = if ($Path.StartsWith('/')) { $Path } else { '/' + $Path }
    $queryString = ConvertTo-PalisadeQueryString -Query $Query
    $uri = $conn.Server + $normalizedPath + $queryString

    $isMutating = $Mutating.IsPresent -or ($Method -in @('POST', 'PUT', 'PATCH', 'DELETE'))
    $effectiveIdempotencyKey = $null
    if ($isMutating) {
        $effectiveIdempotencyKey = if (-not [string]::IsNullOrWhiteSpace($IdempotencyKey)) {
            $IdempotencyKey
        }
        else {
            [guid]::NewGuid().ToString()
        }
    }

    $jsonBody = $null
    $contentType = $null
    if ($null -ne $Body) {
        if ($Body -is [string]) {
            $jsonBody = $Body
        }
        else {
            $jsonBody = $Body | ConvertTo-Json -Depth 20 -Compress
        }
        $contentType = 'application/json; charset=utf-8'
    }

    $attempt = 0
    while ($true) {
        $requestId = [guid]::NewGuid().ToString()
        $headers = @{
            'Accept'              = 'application/json'
            'User-Agent'          = "Palisade-PowerShell/$script:PalisadeModuleVersion"
            'Palisade-Request-Id' = $requestId
        }

        if ($null -ne $conn.Token) {
            $plainToken = ConvertFrom-PalisadeSecureString -SecureValue $conn.Token
            if (-not [string]::IsNullOrWhiteSpace($plainToken)) {
                $headers['Authorization'] = "Bearer $plainToken"
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($conn.Tenant)) {
            $headers['Palisade-Tenant'] = $conn.Tenant
        }
        if (-not [string]::IsNullOrWhiteSpace($effectiveIdempotencyKey)) {
            $headers['Idempotency-Key'] = $effectiveIdempotencyKey
        }
        if ($null -ne $AdditionalHeaders) {
            foreach ($k in $AdditionalHeaders.Keys) {
                $headers[$k] = [string]$AdditionalHeaders[$k]
            }
        }

        try {
            $response = Invoke-PalisadeWebRequest `
                -Uri $uri `
                -Method $Method `
                -Headers $headers `
                -Body $jsonBody `
                -ContentType $contentType `
                -CertificateThumbprint $conn.CertificateThumbprint `
                -Proxy $conn.Proxy `
                -TimeoutSeconds $conn.TimeoutSeconds

            $statusCode = if ($response.PSObject.Properties.Name -contains 'StatusCode') { [int]$response.StatusCode } else { 200 }
            $respHeaders = if ($response.PSObject.Properties.Name -contains 'Headers') { $response.Headers } else { $null }
            $content = if ($response.PSObject.Properties.Name -contains 'Content') { [string]$response.Content } else { '' }

            if ($statusCode -eq 429 -or $statusCode -eq 503 -or (-not $isMutating -and ($statusCode -eq 502 -or $statusCode -eq 504))) {
                if ($attempt -lt $MaxRetries) {
                    $delay = Get-PalisadeRetryAfterSeconds -Headers $respHeaders -Attempt $attempt
                    Write-Verbose ("Palisade API returned HTTP {0} for {1} {2}; retrying in {3}s (attempt {4}/{5})." -f $statusCode, $Method, $normalizedPath, $delay, ($attempt + 1), $MaxRetries)
                    Start-PalisadeRetryDelay -Seconds $delay
                    $attempt++
                    continue
                }
            }

            if ($statusCode -ge 400) {
                $errRecord = ConvertFrom-PalisadeHttpError `
                    -StatusCode $statusCode `
                    -ResponseBody $content `
                    -Headers $respHeaders `
                    -RequestId $requestId `
                    -TargetUri $uri
                throw $errRecord
            }

            if ($Raw.IsPresent) {
                return $content
            }

            if ([string]::IsNullOrWhiteSpace($content)) {
                return $null
            }

            $obj = $content | ConvertFrom-Json
            if (-not [string]::IsNullOrWhiteSpace($TypeName)) {
                $obj = Add-PalisadeTypeName -InputObject $obj -TypeName $TypeName
            }
            return $obj
        }
        catch {
            if ($_.Exception -is [System.Management.Automation.ErrorRecord] -or $_.FullyQualifiedErrorId -like 'Palisade.*') {
                throw
            }

            $httpErr = ConvertFrom-PalisadeWebException -ErrorRecord $_
            if ($httpErr.StatusCode -gt 0) {
                $shouldRetry = ($httpErr.StatusCode -eq 429) -or
                    ($httpErr.StatusCode -eq 503) -or
                    (-not $isMutating -and ($httpErr.StatusCode -eq 502 -or $httpErr.StatusCode -eq 504))

                if ($shouldRetry -and $attempt -lt $MaxRetries) {
                    $delay = Get-PalisadeRetryAfterSeconds -Headers $httpErr.Headers -Attempt $attempt
                    Write-Verbose ("Palisade API returned HTTP {0} for {1} {2}; retrying in {3}s (attempt {4}/{5})." -f $httpErr.StatusCode, $Method, $normalizedPath, $delay, ($attempt + 1), $MaxRetries)
                    Start-PalisadeRetryDelay -Seconds $delay
                    $attempt++
                    continue
                }

                $errRecord = ConvertFrom-PalisadeHttpError `
                    -StatusCode $httpErr.StatusCode `
                    -ResponseBody $httpErr.Body `
                    -Headers $httpErr.Headers `
                    -RequestId $requestId `
                    -TargetUri $uri `
                    -InnerException $httpErr.Exception
                throw $errRecord
            }

            $transportRecord = New-PalisadeErrorRecord `
                -Message ("Request to {0} failed: {1}" -f $uri, $_.Exception.Message) `
                -ErrorId 'Palisade.TransportError' `
                -Category ([System.Management.Automation.ErrorCategory]::ConnectionError) `
                -TargetObject $uri `
                -InnerException $_.Exception
            throw $transportRecord
        }
    }
}

function Invoke-PalisadePagedRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter()]
        [System.Collections.IDictionary]$Query = $null,

        [Parameter()]
        [string[]]$ItemsProperty = @('items', 'devices', 'data', 'reports', 'entries'),

        [Parameter()]
        [string]$TypeName = $null,

        [Parameter()]
        [int]$PageSize = 0,

        [Parameter()]
        [string]$Cursor = '',

        [Parameter()]
        [switch]$All,

        [Parameter()]
        [switch]$Raw
    )

    $nextCursor = $Cursor
    $seenCursors = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)

    while ($true) {
        $pageQuery = @{}
        if ($null -ne $Query) {
            foreach ($k in $Query.Keys) {
                $pageQuery[$k] = $Query[$k]
            }
        }
        if ($PageSize -gt 0) {
            $pageQuery['limit'] = [string]$PageSize
        }
        if (-not [string]::IsNullOrWhiteSpace($nextCursor)) {
            $pageQuery['cursor'] = $nextCursor
        }

        if ($Raw.IsPresent -and -not $All.IsPresent) {
            $rawPage = Invoke-PalisadeRequest -Method 'GET' -Path $Path -Query $pageQuery -Raw
            Write-Output $rawPage
            return
        }

        $rawContent = Invoke-PalisadeRequest -Method 'GET' -Path $Path -Query $pageQuery -Raw
        if ([string]::IsNullOrWhiteSpace($rawContent)) {
            return
        }

        if ($Raw.IsPresent) {
            Write-Output $rawContent
        }

        $page = $rawContent | ConvertFrom-Json
        $items = $null

        if ($page -is [System.Array]) {
            $items = $page
        }
        elseif ($null -ne $page) {
            $props = $page.PSObject.Properties.Name
            foreach ($candidate in $ItemsProperty) {
                if ($props -contains $candidate) {
                    $items = $page.$candidate
                    break
                }
            }
            if ($null -eq $items) {
                $items = @($page)
            }
        }

        if (-not $Raw.IsPresent -and $null -ne $items) {
            foreach ($item in $items) {
                if (-not [string]::IsNullOrWhiteSpace($TypeName)) {
                    $item = Add-PalisadeTypeName -InputObject $item -TypeName $TypeName
                }
                # Stream each item immediately to the pipeline without buffering all pages.
                Write-Output $item
            }
        }

        if (-not $All.IsPresent) {
            return
        }

        $resolvedNext = $null
        if ($null -ne $page -and -not ($page -is [System.Array])) {
            $props = $page.PSObject.Properties.Name
            if (($props -contains 'next_cursor') -and -not [string]::IsNullOrWhiteSpace([string]$page.next_cursor)) {
                $resolvedNext = [string]$page.next_cursor
            }
            elseif (($props -contains 'cursor') -and -not [string]::IsNullOrWhiteSpace([string]$page.cursor)) {
                $resolvedNext = [string]$page.cursor
            }
            elseif (($props -contains 'next_page_token') -and -not [string]::IsNullOrWhiteSpace([string]$page.next_page_token)) {
                $resolvedNext = [string]$page.next_page_token
            }
            elseif (($props -contains 'pagination') -and $null -ne $page.pagination) {
                $pProps = $page.pagination.PSObject.Properties.Name
                if (($pProps -contains 'next_cursor') -and -not [string]::IsNullOrWhiteSpace([string]$page.pagination.next_cursor)) {
                    $resolvedNext = [string]$page.pagination.next_cursor
                }
            }
        }

        if ([string]::IsNullOrWhiteSpace($resolvedNext) -or (-not $seenCursors.Add($resolvedNext))) {
            return
        }

        $nextCursor = $resolvedNext
    }
}
