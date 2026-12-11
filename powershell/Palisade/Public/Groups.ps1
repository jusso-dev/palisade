# Computer group, membership, settings, and assignment-rule mapping cmdlets.

function Get-PalGroup {
    <#
    .SYNOPSIS
        Retrieves computer groups from Palisade.

    .DESCRIPTION
        Lists computer groups with optional cursor pagination (-All) or retrieves a single group
        by identifier or slug.

    .EXAMPLE
        Get-PalGroup -All

    .EXAMPLE
        Get-PalGroup -Id 'workstations'

    .OUTPUTS
        Palisade.Group
    #>
    [CmdletBinding(DefaultParameterSetName = 'List')]
    [OutputType('Palisade.Group')]
    param(
        [Parameter(ParameterSetName = 'ById', Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('GroupId', 'group_id')]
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
            return Invoke-PalisadeRequest -Method 'GET' -Path "/api/v1/groups/$seg" -TypeName 'Palisade.Group' -Raw:$Raw
        }

        Invoke-PalisadePagedRequest `
            -Path '/api/v1/groups' `
            -ItemsProperty @('items', 'groups') `
            -TypeName 'Palisade.Group' `
            -PageSize $PageSize `
            -Cursor $Cursor `
            -All:$All `
            -Raw:$Raw
    }
}

function New-PalGroup {
    <#
    .SYNOPSIS
        Creates a new computer group in Palisade.

    .DESCRIPTION
        Creates a managed computer group with optional parent group, description, and policy mode.

    .EXAMPLE
        New-PalGroup -Name 'Finance Workstations' -ParentId $rootGroupId -Mode 'audit'

    .OUTPUTS
        Palisade.Group
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.Group')]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$Name,

        [Parameter()]
        [string]$Description = '',

        [Parameter()]
        [string]$ParentId = '',

        [Parameter()]
        [ValidateSet('enforce', 'audit', 'monitor', 'learning', 'disabled')]
        [string]$Mode,

        [Parameter()]
        [string]$PolicyId = '',

        [Parameter()]
        [switch]$Raw
    )

    $body = @{ name = $Name }
    if (-not [string]::IsNullOrWhiteSpace($Description)) { $body['description'] = $Description }
    if (-not [string]::IsNullOrWhiteSpace($ParentId)) { $body['parent_id'] = $ParentId }
    if ($PSBoundParameters.ContainsKey('Mode')) { $body['mode'] = $Mode }
    if (-not [string]::IsNullOrWhiteSpace($PolicyId)) { $body['policy_id'] = $PolicyId }

    if (-not $PSCmdlet.ShouldProcess($Name, 'Create Palisade group')) {
        return
    }

    Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/groups' -Body $body -TypeName 'Palisade.Group' -Raw:$Raw
}

function Set-PalGroup {
    <#
    .SYNOPSIS
        Updates an existing Palisade computer group.

    .DESCRIPTION
        Patches name, description, parent group, policy attachment, or enforcement mode.

    .EXAMPLE
        Set-PalGroup -Id $groupId -Mode 'enforce' -WhatIf

    .OUTPUTS
        Palisade.Group
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.Group')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('GroupId', 'group_id')]
        [string]$Id,

        [Parameter()]
        [string]$Name,

        [Parameter()]
        [string]$Description,

        [Parameter()]
        [string]$ParentId,

        [Parameter()]
        [ValidateSet('enforce', 'audit', 'monitor', 'learning', 'disabled')]
        [string]$Mode,

        [Parameter()]
        [string]$PolicyId,

        [Parameter()]
        [switch]$Raw
    )

    process {
        $body = @{}
        if ($PSBoundParameters.ContainsKey('Name')) { $body['name'] = $Name }
        if ($PSBoundParameters.ContainsKey('Description')) { $body['description'] = $Description }
        if ($PSBoundParameters.ContainsKey('ParentId')) { $body['parent_id'] = $ParentId }
        if ($PSBoundParameters.ContainsKey('Mode')) { $body['mode'] = $Mode }
        if ($PSBoundParameters.ContainsKey('PolicyId')) { $body['policy_id'] = $PolicyId }

        if (-not $PSCmdlet.ShouldProcess($Id, 'Update Palisade group')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'PATCH' -Path "/api/v1/groups/$seg" -Body $body -TypeName 'Palisade.Group' -Raw:$Raw
    }
}

function Remove-PalGroup {
    <#
    .SYNOPSIS
        Deletes a computer group from Palisade.

    .DESCRIPTION
        Removes a computer group. High-impact operation supporting -WhatIf and -Confirm.

    .EXAMPLE
        Remove-PalGroup -Id $groupId -WhatIf

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('GroupId', 'group_id')]
        [string]$Id,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'Delete Palisade group')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'DELETE' -Path "/api/v1/groups/$seg" -Raw:$Raw
    }
}

function Copy-PalGroup {
    <#
    .SYNOPSIS
        Duplicates an existing computer group configuration under a new name.

    .DESCRIPTION
        Reads the source group definition and creates a new group copying its description,
        parent group, enforcement mode, and policy reference.

    .EXAMPLE
        Copy-PalGroup -Id $sourceGroupId -NewName 'Finance Workstations (Pilot)'

    .OUTPUTS
        Palisade.Group
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.Group')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('GroupId', 'group_id')]
        [string]$Id,

        [Parameter(Mandatory = $true, Position = 1)]
        [string]$NewName,

        [Parameter()]
        [string]$ParentId,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, "Copy group to '$NewName'")) {
            return
        }

        $source = Get-PalGroup -Id $Id
        $body = @{ name = $NewName }
        if ($null -ne $source) {
            $props = $source.PSObject.Properties.Name
            if ($props -contains 'description' -and -not [string]::IsNullOrWhiteSpace([string]$source.description)) {
                $body['description'] = [string]$source.description
            }
            if ($PSBoundParameters.ContainsKey('ParentId')) {
                $body['parent_id'] = $ParentId
            }
            elseif ($props -contains 'parent_id' -and -not [string]::IsNullOrWhiteSpace([string]$source.parent_id)) {
                $body['parent_id'] = [string]$source.parent_id
            }
            if ($props -contains 'mode' -and -not [string]::IsNullOrWhiteSpace([string]$source.mode)) {
                $body['mode'] = [string]$source.mode
            }
            if ($props -contains 'policy_id' -and -not [string]::IsNullOrWhiteSpace([string]$source.policy_id)) {
                $body['policy_id'] = [string]$source.policy_id
            }
        }

        Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/groups' -Body $body -TypeName 'Palisade.Group' -Raw:$Raw
    }
}

function Get-PalGroupMember {
    <#
    .SYNOPSIS
        Lists computers belonging to a Palisade group.

    .DESCRIPTION
        Queries computers assigned to the specified group with streaming cursor pagination.

    .EXAMPLE
        Get-PalGroup -Id 'workstations' | Get-PalGroupMember -All

    .OUTPUTS
        Palisade.Computer
    #>
    [CmdletBinding()]
    [OutputType('Palisade.Computer')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('Id', 'group_id')]
        [string]$GroupId,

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
        Invoke-PalisadePagedRequest `
            -Path '/api/v1/devices' `
            -Query @{ group_id = $GroupId } `
            -ItemsProperty @('devices', 'items') `
            -TypeName 'Palisade.Computer' `
            -PageSize $PageSize `
            -Cursor $Cursor `
            -All:$All `
            -Raw:$Raw
    }
}

function Get-PalGroupSetting {
    <#
    .SYNOPSIS
        Retrieves settings for a Palisade computer group.

    .DESCRIPTION
        Fetches group-level configuration and policy settings from the group resource.

    .EXAMPLE
        Get-PalGroupSetting -GroupId $groupId

    .OUTPUTS
        Palisade.GroupSetting
    #>
    [CmdletBinding()]
    [OutputType('Palisade.GroupSetting')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('Id', 'group_id')]
        [string]$GroupId,

        [Parameter()]
        [switch]$Raw
    )

    process {
        $seg = ConvertTo-PalisadeEncodedSegment -Value $GroupId
        Invoke-PalisadeRequest -Method 'GET' -Path "/api/v1/groups/$seg/settings" -TypeName 'Palisade.GroupSetting' -Raw:$Raw
    }
}

function Set-PalGroupSetting {
    <#
    .SYNOPSIS
        Updates settings on a Palisade computer group.

    .DESCRIPTION
        Applies group-level settings such as check-in interval, telemetry options, or mode overrides.

    .EXAMPLE
        Set-PalGroupSetting -GroupId $groupId -Settings @{ learning_enabled = $true } -WhatIf

    .OUTPUTS
        Palisade.GroupSetting
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.GroupSetting')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('Id', 'group_id')]
        [string]$GroupId,

        [Parameter(Mandatory = $true, Position = 1)]
        [hashtable]$Settings,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($GroupId, 'Update Palisade group settings')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $GroupId
        Invoke-PalisadeRequest -Method 'PATCH' -Path "/api/v1/groups/$seg" -Body @{ settings = $Settings } -TypeName 'Palisade.GroupSetting' -Raw:$Raw
    }
}

function Get-PalGroupMapping {
    <#
    .SYNOPSIS
        Lists dynamic computer group assignment rules.

    .DESCRIPTION
        Retrieves the ordered list of dynamic assignment rules from /api/v1/assignment-rules.

    .EXAMPLE
        Get-PalGroupMapping

    .OUTPUTS
        Palisade.GroupMapping
    #>
    [CmdletBinding()]
    [OutputType('Palisade.GroupMapping')]
    param(
        [Parameter()]
        [switch]$Raw
    )

    Invoke-PalisadePagedRequest `
        -Path '/api/v1/assignment-rules' `
        -ItemsProperty @('rules', 'items') `
        -TypeName 'Palisade.GroupMapping' `
        -Raw:$Raw
}

function New-PalGroupMapping {
    <#
    .SYNOPSIS
        Adds a new dynamic computer group assignment mapping rule.

    .DESCRIPTION
        Appends a new assignment rule mapping device attributes (such as OU, OS, or tags) to a target group.

    .EXAMPLE
        New-PalGroupMapping -Name 'Servers OU' -GroupId $serversGroup -Match @{ ou = 'OU=Servers,DC=corp,DC=local' } -Priority 10

    .OUTPUTS
        Palisade.GroupMapping
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.GroupMapping')]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [string]$GroupId,

        [Parameter(Mandatory = $true)]
        [hashtable]$Match,

        [Parameter()]
        [int]$Priority = 100,

        [Parameter()]
        [switch]$Raw
    )

    if (-not $PSCmdlet.ShouldProcess($Name, "Add group mapping to '$GroupId'")) {
        return
    }

    $existing = @(Get-PalGroupMapping)
    $newRule = [PSCustomObject]@{
        id       = [guid]::NewGuid().ToString()
        name     = $Name
        group_id = $GroupId
        match    = $Match
        priority = $Priority
    }
    $combined = @($existing) + @($newRule)
    Invoke-PalisadeRequest -Method 'PUT' -Path '/api/v1/assignment-rules' -Body @{ rules = $combined } -TypeName 'Palisade.GroupMapping' -Raw:$Raw
}

function Set-PalGroupMapping {
    <#
    .SYNOPSIS
        Replaces or updates dynamic computer group assignment mapping rules.

    .DESCRIPTION
        Updates the ordered set of dynamic assignment rules via PUT /api/v1/assignment-rules.

    .EXAMPLE
        Set-PalGroupMapping -Rules $rules -WhatIf

    .OUTPUTS
        Palisade.GroupMapping
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.GroupMapping')]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [object[]]$Rules,

        [Parameter()]
        [switch]$Raw
    )

    if (-not $PSCmdlet.ShouldProcess('assignment-rules', "Replace $($Rules.Count) group mapping rule(s)")) {
        return
    }

    Invoke-PalisadeRequest -Method 'PUT' -Path '/api/v1/assignment-rules' -Body @{ rules = $Rules } -TypeName 'Palisade.GroupMapping' -Raw:$Raw
}

function Remove-PalGroupMapping {
    <#
    .SYNOPSIS
        Removes a dynamic computer group assignment mapping rule by identifier.

    .DESCRIPTION
        Removes the matching mapping rule and updates the server's assignment rule list.

    .EXAMPLE
        Remove-PalGroupMapping -Id $mappingId -WhatIf

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('MappingId')]
        [string]$Id,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'Remove group mapping rule')) {
            return
        }

        $existing = @(Get-PalGroupMapping)
        $remaining = @($existing | Where-Object { $_.id -ne $Id })
        Invoke-PalisadeRequest -Method 'PUT' -Path '/api/v1/assignment-rules' -Body @{ rules = $remaining } -Raw:$Raw
    }
}

function Test-PalGroupMapping {
    <#
    .SYNOPSIS
        Previews which computer group dynamic assignment rules select for candidate facts.

    .DESCRIPTION
        Invokes POST /api/v1/assignment-rules/preview without modifying any computer's group membership.

    .EXAMPLE
        Test-PalGroupMapping -Facts @{ hostname = 'FIN-WKS-01'; ou = 'OU=Finance,DC=corp,DC=local' }

    .OUTPUTS
        Palisade.GroupMappingTestResult
    #>
    [CmdletBinding()]
    [OutputType('Palisade.GroupMappingTestResult')]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [hashtable]$Facts,

        [Parameter()]
        [object[]]$Rules,

        [Parameter()]
        [switch]$Raw
    )

    $body = @{ facts = $Facts }
    if ($PSBoundParameters.ContainsKey('Rules')) {
        $body['rules'] = $Rules
    }

    Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/assignment-rules/preview' -Body $body -TypeName 'Palisade.GroupMappingTestResult' -Raw:$Raw
}
