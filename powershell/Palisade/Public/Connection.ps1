# Connection lifecycle cmdlets: Connect-Palisade, Disconnect-Palisade, Get-PalisadeConnection.

function Connect-Palisade {
    <#
    .SYNOPSIS
        Establishes an authenticated session with a Palisade management server.

    .DESCRIPTION
        Connects to a Palisade management server over HTTPS (or loopback HTTP for local development)
        and stores the active session in module scope. Supports bearer token (SecureString),
        PSCredential login, OAuth device-code flow, and SecretManagement vault lookup with
        automatic fallback to the local pal CLI profile store. TLS certificate validation is
        always enforced.

    .EXAMPLE
        $token = Read-Host -AsSecureString -Prompt 'API token'
        Connect-Palisade -Server 'https://palisade.example.org' -Tenant 'default' -Token $token

    .EXAMPLE
        Connect-Palisade -Server 'https://palisade.example.org' -UseSecretVault -SecretName 'Palisade.Prod'

    .EXAMPLE
        Connect-Palisade -Server 'https://palisade.example.org' -DeviceCode

    .OUTPUTS
        Palisade.Connection
    #>
    [CmdletBinding(DefaultParameterSetName = 'Token')]
    [OutputType('Palisade.Connection')]
    param(
        [Parameter(Position = 0)]
        [string]$Server = '',

        [Parameter()]
        [string]$Tenant = '',

        [Parameter(ParameterSetName = 'Token', Mandatory = $true)]
        [System.Security.SecureString]$Token,

        [Parameter(ParameterSetName = 'Credential', Mandatory = $true)]
        [System.Management.Automation.PSCredential]$Credential,

        [Parameter(ParameterSetName = 'DeviceCode', Mandatory = $true)]
        [switch]$DeviceCode,

        [Parameter(ParameterSetName = 'SecretVault', Mandatory = $true)]
        [switch]$UseSecretVault,

        [Parameter()]
        [string]$Vault = '',

        [Parameter()]
        [string]$SecretName = 'Palisade.Token',

        [Parameter()]
        [string]$ProfileName = '',

        [Parameter()]
        [string]$CertificateThumbprint = '',

        [Parameter()]
        [string]$Proxy = '',

        [Parameter()]
        [ValidateRange(1, 3600)]
        [int]$TimeoutSeconds = 30,

        [Parameter()]
        [switch]$SaveToSecretVault
    )

    $resolvedServer = $Server
    $resolvedTenant = $Tenant
    $resolvedProfile = $ProfileName

    if ([string]::IsNullOrWhiteSpace($resolvedServer) -or [string]::IsNullOrWhiteSpace($resolvedTenant)) {
        $configPath = Get-PalisadeCliConfigPath
        $toml = Read-PalisadeSimpleTomlProfile -Path $configPath -ProfileName $ProfileName
        if ([string]::IsNullOrWhiteSpace($resolvedProfile)) {
            $resolvedProfile = $toml.CurrentProfile
        }
        if ([string]::IsNullOrWhiteSpace($resolvedServer)) {
            if (-not [string]::IsNullOrWhiteSpace($env:PAL_SERVER)) {
                $resolvedServer = $env:PAL_SERVER
            }
            elseif ($toml.Profile.ContainsKey('server')) {
                $resolvedServer = $toml.Profile['server']
            }
        }
        if ([string]::IsNullOrWhiteSpace($resolvedTenant)) {
            if (-not [string]::IsNullOrWhiteSpace($env:PAL_TENANT)) {
                $resolvedTenant = $env:PAL_TENANT
            }
            elseif ($toml.Profile.ContainsKey('tenant')) {
                $resolvedTenant = $toml.Profile['tenant']
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($resolvedServer)) {
        $err = New-PalisadeErrorRecord `
            -Message 'No Palisade server specified. Provide -Server, set PAL_SERVER, or configure a pal CLI profile.' `
            -ErrorId 'Palisade.MissingServer' `
            -Category ([System.Management.Automation.ErrorCategory]::InvalidArgument)
        throw $err
    }

    $origin = Assert-PalisadeServerOrigin -Server $resolvedServer
    $resolvedToken = $null
    $authMethod = $PSCmdlet.ParameterSetName
    $tokenSource = $authMethod

    $tempConn = [PSCustomObject]@{
        Server                = $origin
        Tenant                = $resolvedTenant
        Token                 = $null
        CertificateThumbprint = $CertificateThumbprint
        Proxy                 = $Proxy
        TimeoutSeconds        = $TimeoutSeconds
    }

    switch ($PSCmdlet.ParameterSetName) {
        'Token' {
            $resolvedToken = $Token
            $authMethod = 'Token'
            $tokenSource = 'Parameter'
        }
        'Credential' {
            $body = @{
                username = $Credential.UserName
                password = $Credential.GetNetworkCredential().Password
            }
            $loginResp = Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/auth/login' -Body $body -Connection $tempConn
            $issuedToken = $null
            if ($null -ne $loginResp) {
                $props = $loginResp.PSObject.Properties.Name
                if ($props -contains 'token' -and -not [string]::IsNullOrWhiteSpace([string]$loginResp.token)) {
                    $issuedToken = [string]$loginResp.token
                }
                elseif ($props -contains 'access_token' -and -not [string]::IsNullOrWhiteSpace([string]$loginResp.access_token)) {
                    $issuedToken = [string]$loginResp.access_token
                }
            }
            if ([string]::IsNullOrWhiteSpace($issuedToken)) {
                $err = New-PalisadeErrorRecord `
                    -Message 'Login succeeded without returning a session token.' `
                    -ErrorId 'Palisade.MissingSessionToken' `
                    -Category ([System.Management.Automation.ErrorCategory]::AuthenticationError) `
                    -TargetObject $origin
                throw $err
            }
            $resolvedToken = ConvertTo-PalisadeSecureString -PlainText $issuedToken
            $authMethod = 'Credential'
            $tokenSource = 'Login'
        }
        'DeviceCode' {
            $startResp = Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/oauth/device/authorize' -Body @{ client_id = 'palisade-powershell' } -Connection $tempConn
            $verifyUri = if ($null -ne $startResp -and ($startResp.PSObject.Properties.Name -contains 'verification_uri')) { [string]$startResp.verification_uri } else { "$origin/device" }
            $userCode = if ($null -ne $startResp -and ($startResp.PSObject.Properties.Name -contains 'user_code')) { [string]$startResp.user_code } else { '' }
            $deviceCodeValue = if ($null -ne $startResp -and ($startResp.PSObject.Properties.Name -contains 'device_code')) { [string]$startResp.device_code } else { '' }
            $interval = if ($null -ne $startResp -and ($startResp.PSObject.Properties.Name -contains 'interval') -and [int]$startResp.interval -gt 0) { [int]$startResp.interval } else { 5 }
            $expiresIn = if ($null -ne $startResp -and ($startResp.PSObject.Properties.Name -contains 'expires_in') -and [int]$startResp.expires_in -gt 0) { [int]$startResp.expires_in } else { 300 }

            Write-Warning ("Open {0} and enter code: {1}" -f $verifyUri, $userCode)

            $deadline = [datetimeoffset]::UtcNow.AddSeconds($expiresIn)
            while ([datetimeoffset]::UtcNow -lt $deadline) {
                $pollResp = Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/oauth/token' -Body @{
                    grant_type  = 'urn:ietf:params:oauth:grant-type:device_code'
                    device_code = $deviceCodeValue
                    client_id   = 'palisade-powershell'
                } -Connection $tempConn

                if ($null -ne $pollResp -and ($pollResp.PSObject.Properties.Name -contains 'access_token') -and -not [string]::IsNullOrWhiteSpace([string]$pollResp.access_token)) {
                    $resolvedToken = ConvertTo-PalisadeSecureString -PlainText ([string]$pollResp.access_token)
                    break
                }
                Start-PalisadeRetryDelay -Seconds $interval
            }

            if ($null -eq $resolvedToken) {
                $err = New-PalisadeErrorRecord `
                    -Message 'Device-code authentication timed out before completion.' `
                    -ErrorId 'Palisade.DeviceCodeTimeout' `
                    -Category ([System.Management.Automation.ErrorCategory]::OperationTimeout) `
                    -TargetObject $origin
                throw $err
            }
            $authMethod = 'DeviceCode'
            $tokenSource = 'DeviceCode'
        }
        'SecretVault' {
            $lookup = Get-PalisadeSecretVaultToken -SecretName $SecretName -Vault $Vault -ProfileName $resolvedProfile
            if ($null -eq $lookup -or $null -eq $lookup.Token) {
                $err = New-PalisadeErrorRecord `
                    -Message "No token found in SecretManagement ('$SecretName'), PAL_TOKEN, or pal CLI profile credentials." `
                    -ErrorId 'Palisade.SecretNotFound' `
                    -Category ([System.Management.Automation.ErrorCategory]::ObjectNotFound) `
                    -RecommendedAction "Store a token with Set-Secret -Name '$SecretName' or pass -Token."
                throw $err
            }
            $resolvedToken = $lookup.Token
            $authMethod = 'SecretVault'
            $tokenSource = $lookup.Source
        }
    }

    if ($SaveToSecretVault.IsPresent -and $null -ne $resolvedToken) {
        Set-PalisadeSecretVaultToken -Token $resolvedToken -SecretName $SecretName -Vault $Vault
    }

    $script:PalisadeConnection = [PSCustomObject]@{
        Server                = $origin
        Tenant                = $resolvedTenant
        Token                 = $resolvedToken
        AuthMethod            = $authMethod
        TokenSource           = $tokenSource
        ProfileName           = $resolvedProfile
        CertificateThumbprint = $CertificateThumbprint
        Proxy                 = $Proxy
        TimeoutSeconds        = $TimeoutSeconds
        ConnectedAt           = [datetimeoffset]::UtcNow
    }

    return Get-PalisadeConnection
}

function Disconnect-Palisade {
    <#
    .SYNOPSIS
        Closes the active Palisade session and clears credentials from memory.

    .DESCRIPTION
        Optionally revokes the server session via POST /api/v1/auth/logout and clears the
        in-memory connection state stored by Connect-Palisade.

    .EXAMPLE
        Disconnect-Palisade

    .EXAMPLE
        Disconnect-Palisade -LocalOnly

    .OUTPUTS
        None
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
    param(
        [Parameter()]
        [switch]$LocalOnly
    )

    if ($null -eq $script:PalisadeConnection) {
        Write-Verbose 'No active Palisade connection to disconnect.'
        return
    }

    $target = $script:PalisadeConnection.Server
    if (-not $PSCmdlet.ShouldProcess($target, 'Disconnect Palisade session')) {
        return
    }

    if (-not $LocalOnly.IsPresent) {
        try {
            [void](Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/auth/logout' -MaxRetries 0)
        }
        catch {
            Write-Verbose ("Server logout call did not complete cleanly: {0}" -f $_.Exception.Message)
        }
    }

    $script:PalisadeConnection = $null
}

function Get-PalisadeConnection {
    <#
    .SYNOPSIS
        Returns details of the active Palisade server connection.

    .DESCRIPTION
        Inspects the active Palisade session without exposing the underlying secret token.
        Returns $null if Connect-Palisade has not been called.

    .EXAMPLE
        Get-PalisadeConnection

    .OUTPUTS
        Palisade.Connection
    #>
    [CmdletBinding()]
    [OutputType('Palisade.Connection')]
    param()

    if ($null -eq $script:PalisadeConnection) {
        return $null
    }

    $summary = [PSCustomObject]@{
        Server                = $script:PalisadeConnection.Server
        Tenant                = $script:PalisadeConnection.Tenant
        AuthMethod            = $script:PalisadeConnection.AuthMethod
        TokenSource           = $script:PalisadeConnection.TokenSource
        ProfileName           = $script:PalisadeConnection.ProfileName
        HasToken              = ($null -ne $script:PalisadeConnection.Token)
        CertificateThumbprint = $script:PalisadeConnection.CertificateThumbprint
        Proxy                 = $script:PalisadeConnection.Proxy
        TimeoutSeconds        = $script:PalisadeConnection.TimeoutSeconds
        ConnectedAt           = $script:PalisadeConnection.ConnectedAt
    }

    return (Add-PalisadeTypeName -InputObject $summary -TypeName 'Palisade.Connection')
}
