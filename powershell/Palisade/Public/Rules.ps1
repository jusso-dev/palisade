# Policy rule and rule-group management cmdlets.

function Get-PalRule {
    <#
    .SYNOPSIS
        Retrieves policy rules from a Palisade policy or the tenant rule library.

    .DESCRIPTION
        Lists rules with streaming cursor pagination (-All) or retrieves a single rule by ID.

    .EXAMPLE
        Get-PalRule -PolicyId $policyId -All

    .OUTPUTS
        Palisade.Rule
    #>
    [CmdletBinding(DefaultParameterSetName = 'List')]
    [OutputType('Palisade.Rule')]
    param(
        [Parameter(ParameterSetName = 'ById', Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('RuleId', 'rule_id')]
        [string]$Id,

        [Parameter(ParameterSetName = 'List', ValueFromPipelineByPropertyName = $true)]
        [Alias('policy_id')]
        [string]$PolicyId = '',

        [Parameter(ParameterSetName = 'List')]
        [string]$Action = '',

        [Parameter(ParameterSetName = 'List')]
        [string]$RuleGroupId = '',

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
            return Invoke-PalisadeRequest -Method 'GET' -Path "/api/v1/rules/$seg" -TypeName 'Palisade.Rule' -Raw:$Raw
        }

        $q = @{}
        if (-not [string]::IsNullOrWhiteSpace($PolicyId)) { $q['policy_id'] = $PolicyId }
        if (-not [string]::IsNullOrWhiteSpace($Action)) { $q['action'] = $Action }
        if (-not [string]::IsNullOrWhiteSpace($RuleGroupId)) { $q['rule_group_id'] = $RuleGroupId }

        Invoke-PalisadePagedRequest `
            -Path '/api/v1/rules' `
            -Query $q `
            -ItemsProperty @('items', 'rules') `
            -TypeName 'Palisade.Rule' `
            -PageSize $PageSize `
            -Cursor $Cursor `
            -All:$All `
            -Raw:$Raw
    }
}

function New-PalRule {
    <#
    .SYNOPSIS
        Creates a new allow, deny, or audit rule in Palisade.

    .DESCRIPTION
        Submits a new rule definition targeting a policy or rule group.

    .EXAMPLE
        New-PalRule -PolicyId $policyId -Name 'Allow Signed Tool' -Action 'allow' -Match @{ publisher = 'CN=Example Corp' }

    .OUTPUTS
        Palisade.Rule
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.Rule')]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [ValidateSet('allow', 'deny', 'audit', 'elevate')]
        [string]$Action,

        [Parameter(Mandatory = $true)]
        [hashtable]$Match,

        [Parameter()]
        [string]$PolicyId = '',

        [Parameter()]
        [string]$RuleGroupId = '',

        [Parameter()]
        [string]$Description = '',

        [Parameter()]
        [bool]$Enabled = $true,

        [Parameter()]
        [switch]$Raw
    )

    if (-not $PSCmdlet.ShouldProcess($Name, "Create Palisade $Action rule")) {
        return
    }

    $body = @{
        name    = $Name
        action  = $Action
        match   = $Match
        enabled = $Enabled
    }
    if (-not [string]::IsNullOrWhiteSpace($PolicyId)) { $body['policy_id'] = $PolicyId }
    if (-not [string]::IsNullOrWhiteSpace($RuleGroupId)) { $body['rule_group_id'] = $RuleGroupId }
    if (-not [string]::IsNullOrWhiteSpace($Description)) { $body['description'] = $Description }

    Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/rules' -Body $body -TypeName 'Palisade.Rule' -Raw:$Raw
}

function Set-PalRule {
    <#
    .SYNOPSIS
        Updates an existing policy rule.

    .DESCRIPTION
        Modifies name, description, action, match conditions, or enabled state on a rule.

    .EXAMPLE
        Set-PalRule -Id $ruleId -Description 'Approved quarterly build' -WhatIf

    .OUTPUTS
        Palisade.Rule
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.Rule')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('RuleId', 'rule_id')]
        [string]$Id,

        [Parameter()]
        [string]$Name,

        [Parameter()]
        [string]$Description,

        [Parameter()]
        [ValidateSet('allow', 'deny', 'audit', 'elevate')]
        [string]$Action,

        [Parameter()]
        [hashtable]$Match,

        [Parameter()]
        [bool]$Enabled,

        [Parameter()]
        [switch]$Raw
    )

    process {
        $body = @{}
        if ($PSBoundParameters.ContainsKey('Name')) { $body['name'] = $Name }
        if ($PSBoundParameters.ContainsKey('Description')) { $body['description'] = $Description }
        if ($PSBoundParameters.ContainsKey('Action')) { $body['action'] = $Action }
        if ($PSBoundParameters.ContainsKey('Match')) { $body['match'] = $Match }
        if ($PSBoundParameters.ContainsKey('Enabled')) { $body['enabled'] = $Enabled }

        if (-not $PSCmdlet.ShouldProcess($Id, 'Update Palisade rule')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'PATCH' -Path "/api/v1/rules/$seg" -Body $body -TypeName 'Palisade.Rule' -Raw:$Raw
    }
}

function Remove-PalRule {
    <#
    .SYNOPSIS
        Deletes a rule from Palisade.

    .DESCRIPTION
        Removes the specified rule. High-impact operation supporting -WhatIf and -Confirm.

    .EXAMPLE
        Remove-PalRule -Id $ruleId -WhatIf

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('RuleId', 'rule_id')]
        [string]$Id,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'Delete Palisade rule')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'DELETE' -Path "/api/v1/rules/$seg" -Raw:$Raw
    }
}

function Enable-PalRule {
    <#
    .SYNOPSIS
        Enables a disabled policy rule.

    .DESCRIPTION
        Sets enabled = true on the specified rule via PATCH /api/v1/rules/{id}.

    .EXAMPLE
        Get-PalRule -PolicyId $policyId | Enable-PalRule -WhatIf

    .OUTPUTS
        Palisade.Rule
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.Rule')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('RuleId', 'rule_id')]
        [string]$Id,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'Enable Palisade rule')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'PATCH' -Path "/api/v1/rules/$seg" -Body @{ enabled = $true } -TypeName 'Palisade.Rule' -Raw:$Raw
    }
}

function Disable-PalRule {
    <#
    .SYNOPSIS
        Disables an active policy rule without deleting it.

    .DESCRIPTION
        Sets enabled = false on the specified rule via PATCH /api/v1/rules/{id}.

    .EXAMPLE
        Disable-PalRule -Id $ruleId -WhatIf

    .OUTPUTS
        Palisade.Rule
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.Rule')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('RuleId', 'rule_id')]
        [string]$Id,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'Disable Palisade rule')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'PATCH' -Path "/api/v1/rules/$seg" -Body @{ enabled = $false } -TypeName 'Palisade.Rule' -Raw:$Raw
    }
}

function Get-PalRuleHit {
    <#
    .SYNOPSIS
        Retrieves hit statistics and evaluation counters for a policy rule.

    .DESCRIPTION
        Queries /api/v1/rules/{id}/hits (or governance rule metadata) for telemetry counts.

    .EXAMPLE
        Get-PalRuleHit -Id $ruleId

    .OUTPUTS
        Palisade.RuleHit
    #>
    [CmdletBinding()]
    [OutputType('Palisade.RuleHit')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('RuleId', 'rule_id')]
        [string]$Id,

        [Parameter()]
        [string]$Since = '',

        [Parameter()]
        [switch]$Raw
    )

    process {
        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        $q = @{}
        if (-not [string]::IsNullOrWhiteSpace($Since)) { $q['since'] = $Since }
        Invoke-PalisadeRequest -Method 'GET' -Path "/api/v1/rules/$seg/hits" -Query $q -TypeName 'Palisade.RuleHit' -Raw:$Raw
    }
}

function Find-PalMatchingRule {
    <#
    .SYNOPSIS
        Finds rules matching a file hash, path, or publisher in a policy or group.

    .DESCRIPTION
        Evaluates candidate file attributes against server rules to identify which rules match.

    .EXAMPLE
        Find-PalMatchingRule -PolicyId $policyId -Sha256 $hash

    .OUTPUTS
        Palisade.Rule
    #>
    [CmdletBinding()]
    [OutputType('Palisade.Rule')]
    param(
        [Parameter()]
        [string]$PolicyId = '',

        [Parameter()]
        [string]$GroupId = '',

        [Parameter(ValueFromPipelineByPropertyName = $true)]
        [Alias('Hash')]
        [string]$Sha256 = '',

        [Parameter(ValueFromPipelineByPropertyName = $true)]
        [string]$FilePath = '',

        [Parameter(ValueFromPipelineByPropertyName = $true)]
        [string]$Publisher = '',

        [Parameter()]
        [switch]$Raw
    )

    process {
        $body = @{}
        if (-not [string]::IsNullOrWhiteSpace($PolicyId)) { $body['policy_id'] = $PolicyId }
        if (-not [string]::IsNullOrWhiteSpace($GroupId)) { $body['group_id'] = $GroupId }
        if (-not [string]::IsNullOrWhiteSpace($Sha256)) { $body['sha256'] = $Sha256 }
        if (-not [string]::IsNullOrWhiteSpace($FilePath)) { $body['path'] = $FilePath }
        if (-not [string]::IsNullOrWhiteSpace($Publisher)) { $body['publisher'] = $Publisher }

        $resp = Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/rules/match' -Body $body -Raw:$Raw
        if ($Raw.IsPresent) {
            return $resp
        }
        $items = if ($null -ne $resp -and ($resp.PSObject.Properties.Name -contains 'items')) { $resp.items } else { @($resp) }
        foreach ($item in $items) {
            Write-Output (Add-PalisadeTypeName -InputObject $item -TypeName 'Palisade.Rule')
        }
    }
}

function Get-PalRuleGroup {
    <#
    .SYNOPSIS
        Retrieves reusable rule groups from Palisade.

    .DESCRIPTION
        Lists rule groups via GET /api/v1/rule-groups with optional streaming pagination (-All),
        or filters by identifier.

    .EXAMPLE
        Get-PalRuleGroup -All

    .OUTPUTS
        Palisade.RuleGroup
    #>
    [CmdletBinding(DefaultParameterSetName = 'List')]
    [OutputType('Palisade.RuleGroup')]
    param(
        [Parameter(ParameterSetName = 'ById', Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('RuleGroupId', 'rule_group_id')]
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
            return Invoke-PalisadeRequest -Method 'GET' -Path "/api/v1/rule-groups/$seg" -TypeName 'Palisade.RuleGroup' -Raw:$Raw
        }

        Invoke-PalisadePagedRequest `
            -Path '/api/v1/rule-groups' `
            -ItemsProperty @('items', 'rule_groups') `
            -TypeName 'Palisade.RuleGroup' `
            -PageSize $PageSize `
            -Cursor $Cursor `
            -All:$All `
            -Raw:$Raw
    }
}

function New-PalRuleGroup {
    <#
    .SYNOPSIS
        Creates a reusable rule group in Palisade.

    .DESCRIPTION
        Creates a named collection of rules via POST /api/v1/rule-groups.

    .EXAMPLE
        New-PalRuleGroup -Name 'Developer Tooling' -Description 'Approved build tools'

    .OUTPUTS
        Palisade.RuleGroup
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.RuleGroup')]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$Name,

        [Parameter()]
        [string]$Description = '',

        [Parameter()]
        [string[]]$RuleIds = @(),

        [Parameter()]
        [switch]$Raw
    )

    if (-not $PSCmdlet.ShouldProcess($Name, 'Create Palisade rule group')) {
        return
    }

    $body = @{ name = $Name }
    if (-not [string]::IsNullOrWhiteSpace($Description)) { $body['description'] = $Description }
    if ($RuleIds.Count -gt 0) { $body['rule_ids'] = $RuleIds }

    Invoke-PalisadeRequest -Method 'POST' -Path '/api/v1/rule-groups' -Body $body -TypeName 'Palisade.RuleGroup' -Raw:$Raw
}

function Set-PalRuleGroup {
    <#
    .SYNOPSIS
        Updates a reusable rule group in Palisade.

    .DESCRIPTION
        Updates name, description, or membership on PUT /api/v1/rule-groups/{id}.

    .EXAMPLE
        Set-PalRuleGroup -Id $rgId -Description 'Updated description' -WhatIf

    .OUTPUTS
        Palisade.RuleGroup
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.RuleGroup')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('RuleGroupId', 'rule_group_id')]
        [string]$Id,

        [Parameter()]
        [string]$Name,

        [Parameter()]
        [string]$Description,

        [Parameter()]
        [string[]]$RuleIds,

        [Parameter()]
        [switch]$Raw
    )

    process {
        $body = @{}
        if ($PSBoundParameters.ContainsKey('Name')) { $body['name'] = $Name }
        if ($PSBoundParameters.ContainsKey('Description')) { $body['description'] = $Description }
        if ($PSBoundParameters.ContainsKey('RuleIds')) { $body['rule_ids'] = $RuleIds }

        if (-not $PSCmdlet.ShouldProcess($Id, 'Update Palisade rule group')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'PUT' -Path "/api/v1/rule-groups/$seg" -Body $body -TypeName 'Palisade.RuleGroup' -Raw:$Raw
    }
}

function Remove-PalRuleGroup {
    <#
    .SYNOPSIS
        Deletes a reusable rule group from Palisade.

    .DESCRIPTION
        Removes the specified rule group via DELETE /api/v1/rule-groups/{id}.

    .EXAMPLE
        Remove-PalRuleGroup -Id $rgId -WhatIf

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('RuleGroupId', 'rule_group_id')]
        [string]$Id,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($Id, 'Delete Palisade rule group')) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $Id
        Invoke-PalisadeRequest -Method 'DELETE' -Path "/api/v1/rule-groups/$seg" -Raw:$Raw
    }
}

function Add-PalRuleGroupMember {
    <#
    .SYNOPSIS
        Adds one or more rules to a Palisade rule group.

    .DESCRIPTION
        Associates rule identifiers with a reusable rule group.

    .EXAMPLE
        Add-PalRuleGroupMember -RuleGroupId $rgId -RuleId $ruleId

    .OUTPUTS
        Palisade.RuleGroup
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    [OutputType('Palisade.RuleGroup')]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [Alias('GroupId')]
        [string]$RuleGroupId,

        [Parameter(Mandatory = $true, Position = 1, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('Id', 'rule_id')]
        [string]$RuleId,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($RuleGroupId, "Add rule '$RuleId' to rule group")) {
            return
        }

        $seg = ConvertTo-PalisadeEncodedSegment -Value $RuleGroupId
        Invoke-PalisadeRequest -Method 'POST' -Path "/api/v1/rule-groups/$seg/members" -Body @{ rule_id = $RuleId } -TypeName 'Palisade.RuleGroup' -Raw:$Raw
    }
}

function Remove-PalRuleGroupMember {
    <#
    .SYNOPSIS
        Removes a rule from a Palisade rule group.

    .DESCRIPTION
        Dissociates a rule from the specified reusable rule group.

    .EXAMPLE
        Remove-PalRuleGroupMember -RuleGroupId $rgId -RuleId $ruleId -WhatIf

    .OUTPUTS
        PSCustomObject
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [Alias('GroupId')]
        [string]$RuleGroupId,

        [Parameter(Mandatory = $true, Position = 1, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('Id', 'rule_id')]
        [string]$RuleId,

        [Parameter()]
        [switch]$Raw
    )

    process {
        if (-not $PSCmdlet.ShouldProcess($RuleGroupId, "Remove rule '$RuleId' from rule group")) {
            return
        }

        $rgSeg = ConvertTo-PalisadeEncodedSegment -Value $RuleGroupId
        $ruleSeg = ConvertTo-PalisadeEncodedSegment -Value $RuleId
        Invoke-PalisadeRequest -Method 'DELETE' -Path "/api/v1/rule-groups/$rgSeg/members/$ruleSeg" -Raw:$Raw
    }
}
