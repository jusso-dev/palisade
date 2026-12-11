# Administration cmdlets: users, roles, role bindings, API clients, and webhooks.

# --- Users ---

function Get-PalUser {
    <#
    .SYNOPSIS
        Retrieves Palisade console and administrative user accounts.

    .DESCRIPTION
        Lists users with streaming pagination (-All) or retrieves a single user by ID.

    .EXAMPLE
        Get-PalUser -All

    .OUTPUTS
        Palisade.User
    #>
    [CmdletBinding(DefaultParameterSetName = 'List')]
    [OutputType('Palisade.User')]
    param(
        [Parameter(ParameterSetName = 'ById', Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('UserId', 'user_id')]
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
            return Invoke-PalisadeRequest -Method 'GET' -Path "/api/v1/users/$seg" -TypeName 'Palisade.User' -Raw:$Raw
        }

        Invoke-PalisadePagedRequest `
            -Path '/api/v1/users' `
            -ItemsProperty @('items', 'users') `
            -TypeName 'Palisade.User' `
            -PageSize $PageSize `
            -Cursor $Cursor `
            -All:$All `
            -Raw:$Raw
    }
}

function New-PalUser {
    <#
    .SYNOPSIS
        Creates a new Palisade administrative user account.

    .DESCRIPTION
        Registers a user via POST /api/v1/users.

    .EXAMPLE
        New-PalUser -Email 'operator@example.org' -DisplayName 'Security Operator'

    .OUTPUTS
        Palisade.User
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.User')]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Email,

        [Parameter(Mandatory = $true)]
        [string]$DisplayName,

        [Parameter()]
        [System.Security.SecureString]$Password,

        [Parameter()]
        [string[]]$Roles = @(),

        [Parameter()]
        [switch]$Raw
    )

    if (-not $PSCmdlet.ShouldProcess($Email, 'Create Palisade user')) {
        return
    }

    $body = @{
        email        = $Email
        display_name = $DisplayName
    }
    if ($PSBoundParameters.ContainsKey('Password') -and $null -ne $Password) {
        $body['password'] = ConvertFrom-PalisadeSecureString -SecureValue $Password
    }
    if ($Roles.Count -gt 0) {
        $body['roles'] = $Roles
    }

    Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/users' -Body $body -TypeName 'Palisade.User' -Raw:$Raw
}

function Set-PalUser {
    <#
    .SYNOPSIS
        Updates properties or enabled status of a Palisade user account.

    .DESCRIPTION
        Patches a user record via PATCH /api/v1/users/{id}.

    .EXAMPLE
        Set-PalUser -Id $userId -Enabled $false -WhatIf

    .OUTPUTS
        Palisade.User
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.User')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('UserId', 'user_id')]
        [string]$Id,

        [Parameter()]
        [string]$DisplayName,

        [Parameter()]
        [string]$Email,

        [Parameter()]
        [bool]$Enabled,

        [Parameter()]
        [switch]$Raw
    )

    process {
        $body = @{}
        if ($PSBoundParameters.ContainsKey('DisplayName')) { $body['display_name'] = $DisplayName }
        if ($PSBoundParameters.ContainsKey('Email')) { $body['email'] = $Email }
        if ($PSBoundParameters.ContainsKey('Enabled')) { $body['enabled'] = $Enabled }

        if (-not $PSCmdlet.ShouldProcess($Id, 'Update Palisade user')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'PATCH' -Path "/api/v1/users/$seg" -Body $body -TypeName 'Palisade.User' -Raw:$Raw
    }
}

function Remove-PalUser {
    <#
    .SYNOPSIS
        Deletes a Palisade user account.

    .DESCRIPTION
        Invokes DELETE /api/v1/users/{id}. High-impact operation supporting -WhatIf and -Confirm.

    .EXAMPLE
        Remove-PalUser -Id $userId -WhatIf

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('UserId', 'user_id')]
        [string]$Id,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'Delete Palisade user')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'DELETE' -Path "/api/v1/users/$seg" -Raw:$Raw
    }
}

# --- RBAC Roles ---

function Get-PalRole {
    <#
    .SYNOPSIS
        Retrieves RBAC role definitions from Palisade.

    .DESCRIPTION
        Lists built-in and custom RBAC roles from /api/v1/rbac/roles.

    .EXAMPLE
        Get-PalRole -All

    .OUTPUTS
        Palisade.Role
    #>
    [CmdletBinding(DefaultParameterSetName = 'List')]
    [OutputType('Palisade.Role')]
    param(
        [Parameter(ParameterSetName = 'ById', Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('RoleId', 'role_id')]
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
            return Invoke-PalisadeRequest -Method 'GET' -Path "/api/v1/rbac/roles/$seg" -TypeName 'Palisade.Role' -Raw:$Raw
        }

        Invoke-PalisadePagedRequest `
            -Path '/api/v1/rbac/roles' `
            -ItemsProperty @('items', 'roles') `
            -TypeName 'Palisade.Role' `
            -PageSize $PageSize `
            -Cursor $Cursor `
            -All:$All `
            -Raw:$Raw
    }
}

function New-PalRole {
    <#
    .SYNOPSIS
        Creates a custom RBAC role in Palisade.

    .DESCRIPTION
        Creates a role with an explicit permission set via POST /api/v1/rbac/roles.

    .EXAMPLE
        New-PalRole -Name 'Auditor' -Permissions @('audit.view', 'policy.view')

    .OUTPUTS
        Palisade.Role
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.Role')]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [string[]]$Permissions,

        [Parameter()]
        [string]$Description = '',

        [Parameter()]
        [switch]$Raw
    )

    if (-not $PSCmdlet.ShouldProcess($Name, 'Create Palisade RBAC role')) {
        return
    }

    $body = @{
        name        = $Name
        permissions = $Permissions
    }
    if (-not [string]::IsNullOrWhiteSpace($Description)) { $body['description'] = $Description }

    Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/rbac/roles' -Body $body -TypeName 'Palisade.Role' -Raw:$Raw
}

function Set-PalRole {
    <#
    .SYNOPSIS
        Updates a custom RBAC role's description or permissions.

    .DESCRIPTION
        Invokes PUT /api/v1/rbac/roles/{id}.

    .EXAMPLE
        Set-PalRole -Id $roleId -Permissions @('audit.view', 'policy.view', 'events.view') -WhatIf

    .OUTPUTS
        Palisade.Role
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.Role')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('RoleId', 'role_id')]
        [string]$Id,

        [Parameter()]
        [string]$Name,

        [Parameter()]
        [string]$Description,

        [Parameter()]
        [string[]]$Permissions,

        [Parameter()]
        [switch]$Raw
    )

    process {
        $body = @{}
        if ($PSBoundParameters.ContainsKey('Name')) { $body['name'] = $Name }
        if ($PSBoundParameters.ContainsKey('Description')) { $body['description'] = $Description }
        if ($PSBoundParameters.ContainsKey('Permissions')) { $body['permissions'] = $Permissions }

        if (-not $PSCmdlet.ShouldProcess($Id, 'Update Palisade RBAC role')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'PUT' -Path "/api/v1/rbac/roles/$seg" -Body $body -TypeName 'Palisade.Role' -Raw:$Raw
    }
}

function Remove-PalRole {
    <#
    .SYNOPSIS
        Deletes a custom RBAC role from Palisade.

    .DESCRIPTION
        Invokes DELETE /api/v1/rbac/roles/{id}. High-impact operation.

    .EXAMPLE
        Remove-PalRole -Id $roleId -WhatIf

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('RoleId', 'role_id')]
        [string]$Id,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'Delete Palisade RBAC role')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'DELETE' -Path "/api/v1/rbac/roles/$seg" -Raw:$Raw
    }
}

# --- RBAC Role Bindings ---

function Get-PalRoleBinding {
    <#
    .SYNOPSIS
        Retrieves RBAC role bindings from Palisade.

    .DESCRIPTION
        Lists role bindings assigning roles to principals via GET /api/v1/rbac/bindings.

    .EXAMPLE
        Get-PalRoleBinding -All

    .OUTPUTS
        Palisade.RoleBinding
    #>
    [CmdletBinding()]
    [OutputType('Palisade.RoleBinding')]
    param(
        [Parameter()]
        [string]$PrincipalId = '',

        [Parameter()]
        [string]$RoleId = '',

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

    $q = @{}
    if (-not [string]::IsNullOrWhiteSpace($PrincipalId)) { $q['principal_id'] = $PrincipalId }
    if (-not [string]::IsNullOrWhiteSpace($RoleId)) { $q['role_id'] = $RoleId }

    Invoke-PalisadePagedRequest `
        -Path '/api/v1/rbac/bindings' `
        -Query $q `
        -ItemsProperty @('items', 'bindings') `
        -TypeName 'Palisade.RoleBinding' `
        -PageSize $PageSize `
        -Cursor $Cursor `
        -All:$All `
        -Raw:$Raw
}

function New-PalRoleBinding {
    <#
    .SYNOPSIS
        Grants an RBAC role to a user or service principal.

    .DESCRIPTION
        Creates a role binding via POST /api/v1/rbac/bindings.

    .EXAMPLE
        New-PalRoleBinding -PrincipalId $userId -RoleId $roleId -Scope 'tenant'

    .OUTPUTS
        Palisade.RoleBinding
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.RoleBinding')]
    param(
        [Parameter(Mandatory = $true)]
        [string]$PrincipalId,

        [Parameter(Mandatory = $true)]
        [string]$RoleId,

        [Parameter()]
        [string]$Scope = 'tenant',

        [Parameter()]
        [string]$GroupId = '',

        [Parameter()]
        [switch]$Raw
    )

    if (-not $PSCmdlet.ShouldProcess($PrincipalId, "Bind role '$RoleId'")) {
        return
    }

    $body = @{
        principal_id = $PrincipalId
        role_id      = $RoleId
        scope        = $Scope
    }
    if (-not [string]::IsNullOrWhiteSpace($GroupId)) { $body['group_id'] = $GroupId }

    Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/rbac/bindings' -Body $body -TypeName 'Palisade.RoleBinding' -Raw:$Raw
}

function Set-PalRoleBinding {
    <#
    .SYNOPSIS
        Updates the scope or metadata of an existing RBAC role binding.

    .DESCRIPTION
        Updates a role binding via PATCH /api/v1/rbac/bindings/{id}.

    .EXAMPLE
        Set-PalRoleBinding -Id $bindingId -Scope 'group' -GroupId $groupId -WhatIf

    .OUTPUTS
        Palisade.RoleBinding
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.RoleBinding')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('BindingId', 'binding_id')]
        [string]$Id,

        [Parameter()]
        [string]$RoleId,

        [Parameter()]
        [string]$Scope,

        [Parameter()]
        [string]$GroupId,

        [Parameter()]
        [switch]$Raw
    )

    process {
        $body = @{}
        if ($PSBoundParameters.ContainsKey('RoleId')) { $body['role_id'] = $RoleId }
        if ($PSBoundParameters.ContainsKey('Scope')) { $body['scope'] = $Scope }
        if ($PSBoundParameters.ContainsKey('GroupId')) { $body['group_id'] = $GroupId }

        if (-not $PSCmdlet.ShouldProcess($Id, 'Update Palisade role binding')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'PATCH' -Path "/api/v1/rbac/bindings/$seg" -Body $body -TypeName 'Palisade.RoleBinding' -Raw:$Raw
    }
}

function Remove-PalRoleBinding {
    <#
    .SYNOPSIS
        Revokes an RBAC role binding.

    .DESCRIPTION
        Invokes DELETE /api/v1/rbac/bindings/{id}. High-impact operation.

    .EXAMPLE
        Remove-PalRoleBinding -Id $bindingId -WhatIf

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('BindingId', 'binding_id')]
        [string]$Id,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'Revoke Palisade role binding')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'DELETE' -Path "/api/v1/rbac/bindings/$seg" -Raw:$Raw
    }
}

# --- API Clients ---

function Get-PalApiClient {
    <#
    .SYNOPSIS
        Retrieves OAuth / service API clients registered in Palisade.

    .DESCRIPTION
        Lists API clients from /api/v1/api-clients or fetches one client by ID.

    .EXAMPLE
        Get-PalApiClient -All

    .OUTPUTS
        Palisade.ApiClient
    #>
    [CmdletBinding(DefaultParameterSetName = 'List')]
    [OutputType('Palisade.ApiClient')]
    param(
        [Parameter(ParameterSetName = 'ById', Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('ClientId', 'client_id')]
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
            return Invoke-PalisadeRequest -Method 'GET' -Path "/api/v1/api-clients/$seg" -TypeName 'Palisade.ApiClient' -Raw:$Raw
        }

        Invoke-PalisadePagedRequest `
            -Path '/api/v1/api-clients' `
            -ItemsProperty @('items', 'clients') `
            -TypeName 'Palisade.ApiClient' `
            -PageSize $PageSize `
            -Cursor $Cursor `
            -All:$All `
            -Raw:$Raw
    }
}

function New-PalApiClient {
    <#
    .SYNOPSIS
        Registers a new service API client in Palisade.

    .DESCRIPTION
        Creates an API client via POST /api/v1/api-clients with scoped permissions.

    .EXAMPLE
        New-PalApiClient -Name 'SIEM Collector' -Permissions @('audit.view', 'events.view')

    .OUTPUTS
        Palisade.ApiClient
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.ApiClient')]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [string[]]$Permissions,

        [Parameter()]
        [string]$Description = '',

        [Parameter()]
        [switch]$Raw
    )

    if (-not $PSCmdlet.ShouldProcess($Name, 'Create Palisade API client')) {
        return
    }

    $body = @{
        name        = $Name
        permissions = $Permissions
    }
    if (-not [string]::IsNullOrWhiteSpace($Description)) { $body['description'] = $Description }

    Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/api-clients' -Body $body -TypeName 'Palisade.ApiClient' -Raw:$Raw
}

function Set-PalApiClient {
    <#
    .SYNOPSIS
        Enables, disables, or updates a Palisade API client.

    .DESCRIPTION
        Supports enabling/disabling an API client via its action endpoints or updating metadata.

    .EXAMPLE
        Set-PalApiClient -Id $clientId -Enabled $false -WhatIf

    .OUTPUTS
        Palisade.ApiClient
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.ApiClient')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('ClientId', 'client_id')]
        [string]$Id,

        [Parameter()]
        [bool]$Enabled,

        [Parameter()]
        [string]$Description,

        [Parameter()]
        [string[]]$Permissions,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'Update Palisade API client')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        if ($PSBoundParameters.ContainsKey('Enabled') -and -not $PSBoundParameters.ContainsKey('Description') -and -not $PSBoundParameters.ContainsKey('Permissions')) {
            $action = if ($Enabled) { 'enable' } else { 'disable' }
            return Invoke-PalisadeRequest -Method 'POST' -Path "/api/v1/api-clients/$seg/actions/$action" -TypeName 'Palisade.ApiClient' -Raw:$Raw
        }

        $body = @{}
        if ($PSBoundParameters.ContainsKey('Enabled')) { $body['enabled'] = $Enabled }
        if ($PSBoundParameters.ContainsKey('Description')) { $body['description'] = $Description }
        if ($PSBoundParameters.ContainsKey('Permissions')) { $body['permissions'] = $Permissions }

        Invoke-PalisadeRequest -Method 'PATCH' -Path "/api/v1/api-clients/$seg" -Body $body -TypeName 'Palisade.ApiClient' -Raw:$Raw
    }
}

function Remove-PalApiClient {
    <#
    .SYNOPSIS
        Deletes an API client and revokes its credentials.

    .DESCRIPTION
        Invokes DELETE /api/v1/api-clients/{id}. High-impact operation.

    .EXAMPLE
        Remove-PalApiClient -Id $clientId -WhatIf

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('ClientId', 'client_id')]
        [string]$Id,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'Delete Palisade API client')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'DELETE' -Path "/api/v1/api-clients/$seg" -Raw:$Raw
    }
}

function Reset-PalApiClientSecret {
    <#
    .SYNOPSIS
        Rotates the client secret for a Palisade API client.

    .DESCRIPTION
        Calls POST /api/v1/api-clients/{id}/actions/rotate. High-impact operation because
        existing clients using the old secret may stop authenticating once the grace window ends.

    .EXAMPLE
        Reset-PalApiClientSecret -Id $clientId -WhatIf

    .OUTPUTS
        Palisade.ApiClient
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType('Palisade.ApiClient')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('ClientId', 'client_id')]
        [string]$Id,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'Rotate Palisade API client secret')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'POST' -Path "/api/v1/api-clients/$seg/actions/rotate" -TypeName 'Palisade.ApiClient' -Raw:$Raw
    }
}

# --- Webhooks ---

function Get-PalWebhook {
    <#
    .SYNOPSIS
        Retrieves configured webhook subscriptions from Palisade.

    .DESCRIPTION
        Lists webhooks from /api/v1/webhooks or fetches a single webhook by ID.

    .EXAMPLE
        Get-PalWebhook -All

    .OUTPUTS
        Palisade.Webhook
    #>
    [CmdletBinding(DefaultParameterSetName = 'List')]
    [OutputType('Palisade.Webhook')]
    param(
        [Parameter(ParameterSetName = 'ById', Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('WebhookId', 'webhook_id')]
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
            return Invoke-PalisadeRequest -Method 'GET' -Path "/api/v1/webhooks/$seg" -TypeName 'Palisade.Webhook' -Raw:$Raw
        }

        Invoke-PalisadePagedRequest `
            -Path '/api/v1/webhooks' `
            -ItemsProperty @('items', 'webhooks') `
            -TypeName 'Palisade.Webhook' `
            -PageSize $PageSize `
            -Cursor $Cursor `
            -All:$All `
            -Raw:$Raw
    }
}

function New-PalWebhook {
    <#
    .SYNOPSIS
        Creates a new webhook subscription in Palisade.

    .DESCRIPTION
        Registers an HTTPS webhook endpoint via POST /api/v1/webhooks for selected event topics.

    .EXAMPLE
        New-PalWebhook -Name 'SOC Alerts' -Url 'https://hooks.example.org/palisade' -Events @('alert.opened', 'approval.requested')

    .OUTPUTS
        Palisade.Webhook
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.Webhook')]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [string]$Url,

        [Parameter(Mandatory = $true)]
        [string[]]$Events,

        [Parameter()]
        [bool]$Enabled = $true,

        [Parameter()]
        [switch]$Raw
    )

    if (-not $PSCmdlet.ShouldProcess($Name, "Create webhook targeting '$Url'")) {
        return
    }

    $body = @{
        name    = $Name
        url     = $Url
        events  = $Events
        enabled = $Enabled
    }
    Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/webhooks' -Body $body -TypeName 'Palisade.Webhook' -Raw:$Raw
}

function Set-PalWebhook {
    <#
    .SYNOPSIS
        Updates an existing webhook subscription.

    .DESCRIPTION
        Patches webhook URL, subscribed events, or enabled state via PATCH /api/v1/webhooks/{id}.

    .EXAMPLE
        Set-PalWebhook -Id $webhookId -Enabled $false -WhatIf

    .OUTPUTS
        Palisade.Webhook
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.Webhook')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('WebhookId', 'webhook_id')]
        [string]$Id,

        [Parameter()]
        [string]$Name,

        [Parameter()]
        [string]$Url,

        [Parameter()]
        [string[]]$Events,

        [Parameter()]
        [bool]$Enabled,

        [Parameter()]
        [switch]$Raw
    )

    process {
        $body = @{}
        if ($PSBoundParameters.ContainsKey('Name')) { $body['name'] = $Name }
        if ($PSBoundParameters.ContainsKey('Url')) { $body['url'] = $Url }
        if ($PSBoundParameters.ContainsKey('Events')) { $body['events'] = $Events }
        if ($PSBoundParameters.ContainsKey('Enabled')) { $body['enabled'] = $Enabled }

        if (-not $PSCmdlet.ShouldProcess($Id, 'Update Palisade webhook')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'PATCH' -Path "/api/v1/webhooks/$seg" -Body $body -TypeName 'Palisade.Webhook' -Raw:$Raw
    }
}

function Remove-PalWebhook {
    <#
    .SYNOPSIS
        Deletes a webhook subscription from Palisade.

    .DESCRIPTION
        Invokes DELETE /api/v1/webhooks/{id}. High-impact operation.

    .EXAMPLE
        Remove-PalWebhook -Id $webhookId -WhatIf

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('WebhookId', 'webhook_id')]
        [string]$Id,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'Delete Palisade webhook')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'DELETE' -Path "/api/v1/webhooks/$seg" -Raw:$Raw
    }
}

function Test-PalWebhook {
    <#
    .SYNOPSIS
        Sends a signed synthetic test delivery to a Palisade webhook.

    .DESCRIPTION
        Invokes POST /api/v1/webhooks/{id}/test and returns the delivery status.

    .EXAMPLE
        Test-PalWebhook -Id $webhookId

    .OUTPUTS
        Palisade.WebhookTestResult
    #>
    [CmdletBinding()]
    [OutputType('Palisade.WebhookTestResult')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('WebhookId', 'webhook_id')]
        [string]$Id,

        [Parameter()]
        [switch]$Raw
    )

    process {
        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'POST' -Path "/api/v1/webhooks/$seg/test" -TypeName 'Palisade.WebhookTestResult' -Raw:$Raw
    }
}
