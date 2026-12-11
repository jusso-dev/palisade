#Requires -Version 5.1

BeforeAll {
    $script:ModuleRoot = Split-Path -Path $PSScriptRoot -Parent
    $script:ManifestPath = Join-Path $script:ModuleRoot 'Palisade.psd1'
    $script:FormatPath = Join-Path $script:ModuleRoot 'Palisade.Format.ps1xml'

    Remove-Module -Name Palisade -Force -ErrorAction SilentlyContinue
    Import-Module -Name $script:ManifestPath -Force
}

AfterAll {
    Disconnect-Palisade -LocalOnly -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Module -Name Palisade -Force -ErrorAction SilentlyContinue
}

Describe 'Palisade Module Manifest, Formatting, and CLM Compliance' {
    It 'passes Test-ModuleManifest with Desktop and Core compatibility' {
        $manifest = Test-ModuleManifest -Path $script:ManifestPath
        $manifest.RootModule | Should -Be 'Palisade.psm1'
        $manifest.PowerShellVersion | Should -Be ([version]'5.1')
        $manifest.CompatiblePSEditions | Should -Contain 'Desktop'
        $manifest.CompatiblePSEditions | Should -Contain 'Core'
        $manifest.ExportedFormatFiles | Should -Not -BeNullOrEmpty
        $manifest.ExportedFunctions.Count | Should -BeGreaterOrEqual 99
    }

    It 'exports only cmdlets using official PowerShell approved verbs' {
        $approvedVerbs = (Get-Verb).Verb
        $commands = Get-Command -Module Palisade
        $commands.Count | Should -BeGreaterOrEqual 99
        foreach ($cmd in $commands) {
            $approvedVerbs | Should -Contain $cmd.Verb -Because "Cmdlet $($cmd.Name) must use an approved PowerShell verb"
        }
    }

    It 'contains comment-based SYNOPSIS and EXAMPLE help on every exported cmdlet' {
        $commands = Get-Command -Module Palisade
        foreach ($cmd in $commands) {
            $help = Get-Help -Name $cmd.Name
            $help.Synopsis | Should -Not -BeNullOrEmpty -Because "$($cmd.Name) must have .SYNOPSIS"
            $help.Examples.Example.Count | Should -BeGreaterOrEqual 1 -Because "$($cmd.Name) must have at least one .EXAMPLE"
        }
    }

    It 'never bypasses TLS certificate verification or uses CLM-unsafe primitives' {
        $sourceFiles = Get-ChildItem -Path $script:ModuleRoot -Include '*.ps1', '*.psm1', '*.psd1' -Recurse |
            Where-Object { $_.FullName -notlike '*Tests*' }

        $forbiddenTlsFlag = '-Skip' + 'CertificateCheck'
        $forbiddenTlsCallback = 'ServerCertificate' + 'ValidationCallback'
        foreach ($file in $sourceFiles) {
            $content = Get-Content -LiteralPath $file.FullName -Raw
            $content | Should -Not -Match ("(?i)$forbiddenTlsFlag") -Because "$($file.Name) must never skip TLS validation"
            $content | Should -Not -Match ("(?i)$forbiddenTlsCallback") -Because "$($file.Name) must never disable TLS callback validation"
            $content | Should -Not -Match '(?i)\bInvoke-Expression\b' -Because "$($file.Name) must stay CLM-safe"
            $content | Should -Not -Match '(?i)\bAdd-Type\b' -Because "$($file.Name) must stay CLM-safe"
        }
    }

    It 'provides well-formed XML format definitions for all core Palisade types' {
        [xml]$xml = Get-Content -LiteralPath $script:FormatPath -Raw
        $typeNames = @($xml.Configuration.ViewDefinitions.View.ViewSelectedBy.TypeName)
        foreach ($expected in @(
                'Palisade.Computer',
                'Palisade.Group',
                'Palisade.Policy',
                'Palisade.Rule',
                'Palisade.Request',
                'Palisade.Event',
                'Palisade.FileInformation',
                'Palisade.PolicyTestResult'
            )) {
            $typeNames | Should -Contain $expected
        }
    }
}

Describe 'Connection Lifecycle and Security' {
    BeforeEach {
        Disconnect-Palisade -LocalOnly -Confirm:$false -ErrorAction SilentlyContinue
    }

    It 'connects with a SecureString token and hides the secret from Get-PalisadeConnection' {
        $secure = ConvertTo-SecureString -String 'unit-test-placeholder' -AsPlainText -Force
        $conn = Connect-Palisade -Server 'https://palisade.example.org/' -Tenant 'acme' -Token $secure

        $conn.PSObject.TypeNames | Should -Contain 'Palisade.Connection'
        $conn.Server | Should -Be 'https://palisade.example.org'
        $conn.Tenant | Should -Be 'acme'
        $conn.HasToken | Should -BeTrue
        $conn.PSObject.Properties.Name | Should -Not -Contain 'Token'
    }

    It 'rejects plain http:// for non-loopback servers' {
        $secure = ConvertTo-SecureString -String 'unit-test-placeholder' -AsPlainText -Force
        { Connect-Palisade -Server 'http://palisade.example.org' -Token $secure } | Should -Throw '*loopback*'
    }

    It 'permits plain http:// only for loopback servers' {
        $secure = ConvertTo-SecureString -String 'unit-test-placeholder' -AsPlainText -Force
        $conn = Connect-Palisade -Server 'http://127.0.0.1:8443' -Token $secure
        $conn.Server | Should -Be 'http://127.0.0.1:8443'
    }

    It 'supports UseSecretVault fallback via PAL_TOKEN when SecretManagement has no entry' {
        $prevToken = $env:PAL_TOKEN
        try {
            $env:PAL_TOKEN = 'env-placeholder-value'
            $conn = Connect-Palisade -Server 'https://palisade.example.org' -UseSecretVault -SecretName 'Palisade.NonExistent.Test'
            $conn.HasToken | Should -BeTrue
            $conn.TokenSource | Should -Be 'PAL_TOKEN'
        }
        finally {
            $env:PAL_TOKEN = $prevToken
        }
    }

    It 'throws AuthenticationError when calling cmdlets while disconnected' {
        $caught = $null
        try {
            Get-PalComputer
        }
        catch {
            $caught = $_
        }
        $caught | Should -Not -BeNullOrEmpty
        $caught.CategoryInfo.Category | Should -Be ([System.Management.Automation.ErrorCategory]::AuthenticationError)
    }
}

Describe 'WhatIf Zero-Mutation Safety and ConfirmImpact' {
    BeforeEach {
        $secure = ConvertTo-SecureString -String 'unit-test-placeholder' -AsPlainText -Force
        [void](Connect-Palisade -Server 'https://palisade.example.org' -Tenant 'default' -Token $secure)
        Mock -ModuleName Palisade -CommandName Invoke-PalisadeWebRequest -MockWith {
            throw 'HTTP transport must NOT be invoked under -WhatIf'
        }
    }

    It 'makes zero HTTP requests across mutating cmdlets when -WhatIf is supplied' {
        Remove-PalComputer -Id 'comp-1' -WhatIf
        Move-PalComputer -Id 'comp-1' -TargetGroupId 'grp-2' -WhatIf
        Invoke-PalComputerAction -Id 'comp-1' -Action Quarantine -WhatIf
        Invoke-PalComputerAction -Action Lockdown -Reason 'Drill' -WhatIf
        New-PalGroup -Name 'Test Group' -WhatIf
        Remove-PalGroup -Id 'grp-1' -WhatIf
        Publish-PalPolicy -PolicyId 'pol-1' -Reason 'Test' -WhatIf
        Remove-PalPolicy -Id 'pol-1' -WhatIf
        Approve-PalRequest -Id 'req-1' -Comment 'OK' -WhatIf
        Deny-PalRequest -Id 'req-1' -Comment 'No' -WhatIf
        Revoke-PalOverrideCode -Id 'tok-1' -WhatIf
        Start-PalMaintenanceWindow -Name 'Maint' -GroupId 'grp-1' -WhatIf
        Stop-PalMaintenanceWindow -Id 'win-1' -WhatIf
        Reset-PalApiClientSecret -Id 'cli-1' -WhatIf
        Stop-PalJob -Id 'job-1' -WhatIf
        Invoke-PalApi -Method DELETE -Path '/api/v1/policies/pol-1' -WhatIf

        Should -Invoke -ModuleName Palisade -CommandName Invoke-PalisadeWebRequest -Times 0 -Exactly
    }

    It 'declares ConfirmImpact High on destructive, lockdown, revoke, and publish cmdlets' {
        foreach ($name in @(
                'Remove-PalComputer',
                'Invoke-PalComputerAction',
                'Remove-PalGroup',
                'Remove-PalPolicy',
                'Publish-PalPolicy',
                'Restore-PalPolicyVersion',
                'Remove-PalRule',
                'Revoke-PalOverrideCode',
                'Reset-PalApiClientSecret',
                'Stop-PalJob'
            )) {
            $meta = New-Object System.Management.Automation.CommandMetadata (Get-Command -Name $name)
            $meta.SupportsShouldProcess | Should -BeTrue -Because "$name must declare SupportsShouldProcess"
            $meta.ConfirmImpact | Should -Be ([System.Management.Automation.ConfirmImpact]::High) -Because "$name must declare ConfirmImpact High"
        }
    }
}

Describe 'Streaming Cursor Pagination, Retries, Idempotency-Key, and Error Mapping' {
    BeforeEach {
        $secure = ConvertTo-SecureString -String 'unit-test-placeholder' -AsPlainText -Force
        [void](Connect-Palisade -Server 'https://palisade.example.org' -Tenant 'tenant-a' -Token $secure)
        Mock -ModuleName Palisade -CommandName Start-PalisadeRetryDelay -MockWith { }
    }

    It 'streams cursor pages lazily without fetching later pages when pipeline stops early' {
        $script:FetchedPages = 0
        Mock -ModuleName Palisade -CommandName Invoke-PalisadeWebRequest -MockWith {
            $script:FetchedPages++
            if ($Uri -notmatch 'cursor=') {
                return [PSCustomObject]@{
                    StatusCode = 200
                    Headers    = @{}
                    Content    = '{"devices":[{"device_id":"d1","hostname":"host-1"},{"device_id":"d2","hostname":"host-2"}],"next_cursor":"page-2"}'
                }
            }
            elseif ($Uri -match 'cursor=page-2') {
                return [PSCustomObject]@{
                    StatusCode = 200
                    Headers    = @{}
                    Content    = '{"devices":[{"device_id":"d3","hostname":"host-3"}],"next_cursor":null}'
                }
            }
            throw "Unexpected URI: $Uri"
        }

        $firstTwo = @(Get-PalComputer -All | Select-Object -First 2)
        $firstTwo.Count | Should -Be 2
        $firstTwo[0].PSObject.TypeNames | Should -Contain 'Palisade.Computer'
        $script:FetchedPages | Should -Be 1

        $script:FetchedPages = 0
        $all = @(Get-PalComputer -All)
        $all.Count | Should -Be 3
        $script:FetchedPages | Should -Be 2
    }

    It 'retries on 429 respecting Retry-After and attaches Idempotency-Key on mutations' {
        $script:CallCount = 0
        $script:CapturedHeaders = $null
        Mock -ModuleName Palisade -CommandName Invoke-PalisadeWebRequest -MockWith {
            $script:CallCount++
            $script:CapturedHeaders = $Headers
            if ($script:CallCount -eq 1) {
                return [PSCustomObject]@{
                    StatusCode = 429
                    Headers    = @{ 'Retry-After' = '3'; 'Palisade-Request-Id' = 'req-429' }
                    Content    = '{"title":"Too Many Requests","detail":"rate limit exceeded"}'
                }
            }
            return [PSCustomObject]@{
                StatusCode = 201
                Headers    = @{ 'Palisade-Request-Id' = 'req-201' }
                Content    = '{"id":"grp-99","name":"Finance"}'
            }
        }

        $group = New-PalGroup -Name 'Finance' -Confirm:$false
        $group.id | Should -Be 'grp-99'
        $group.PSObject.TypeNames | Should -Contain 'Palisade.Group'
        $script:CallCount | Should -Be 2
        $script:CapturedHeaders['Idempotency-Key'] | Should -Not -BeNullOrEmpty
        $script:CapturedHeaders['Palisade-Tenant'] | Should -Be 'tenant-a'
        $script:CapturedHeaders['Palisade-Request-Id'] | Should -Not -BeNullOrEmpty
        Should -Invoke -ModuleName Palisade -CommandName Start-PalisadeRetryDelay -Times 1 -ParameterFilter { $Seconds -eq 3 }
    }

    It 'maps HTTP 403, 404, and 409 responses to accurate PowerShell ErrorCategory with request ID' {
        Mock -ModuleName Palisade -CommandName Invoke-PalisadeWebRequest -MockWith {
            return [PSCustomObject]@{
                StatusCode = 403
                Headers    = @{ 'Palisade-Request-Id' = 'req-forbidden-1' }
                Content    = '{"title":"Forbidden","detail":"missing role","missing_permission":"policy.publish"}'
            }
        }
        $err403 = $null
        try { Get-PalPolicy -Id 'pol-1' } catch { $err403 = $_ }
        $err403.CategoryInfo.Category | Should -Be ([System.Management.Automation.ErrorCategory]::PermissionDenied)
        $err403.ErrorDetails.Message | Should -Match 'req-forbidden-1'
        $err403.ErrorDetails.Message | Should -Match 'policy.publish'

        Mock -ModuleName Palisade -CommandName Invoke-PalisadeWebRequest -MockWith {
            return [PSCustomObject]@{
                StatusCode = 404
                Headers    = @{ 'Palisade-Request-Id' = 'req-notfound-2' }
                Content    = '{"title":"Not Found","detail":"policy does not exist"}'
            }
        }
        $err404 = $null
        try { Get-PalPolicy -Id 'missing' } catch { $err404 = $_ }
        $err404.CategoryInfo.Category | Should -Be ([System.Management.Automation.ErrorCategory]::ObjectNotFound)
        $err404.ErrorDetails.Message | Should -Match 'req-notfound-2'

        Mock -ModuleName Palisade -CommandName Invoke-PalisadeWebRequest -MockWith {
            return [PSCustomObject]@{
                StatusCode = 409
                Headers    = @{ 'Palisade-Request-Id' = 'req-conflict-3' }
                Content    = '{"title":"Conflict","detail":"group name already exists"}'
            }
        }
        $err409 = $null
        try { New-PalGroup -Name 'Duplicate' -Confirm:$false } catch { $err409 = $_ }
        $err409.CategoryInfo.Category | Should -Be ([System.Management.Automation.ErrorCategory]::ResourceExists)
        $err409.ErrorDetails.Message | Should -Match 'req-conflict-3'
    }
}

Describe 'Pipeline Binding Across Cmdlets' {
    BeforeEach {
        $secure = ConvertTo-SecureString -String 'unit-test-placeholder' -AsPlainText -Force
        [void](Connect-Palisade -Server 'https://palisade.example.org' -Token $secure)
    }

    It 'pipes Get-PalComputer into Move-PalComputer by property name' {
        $script:PatchedUris = New-Object System.Collections.Generic.List[string]
        Mock -ModuleName Palisade -CommandName Invoke-PalisadeWebRequest -MockWith {
            if ($Method -eq 'GET' -and $Uri -match '/api/v1/devices') {
                return [PSCustomObject]@{
                    StatusCode = 200
                    Headers    = @{}
                    Content    = '{"devices":[{"device_id":"dev-101","hostname":"wk-1"},{"device_id":"dev-102","hostname":"wk-2"}]}'
                }
            }
            if ($Method -eq 'PATCH') {
                [void]$script:PatchedUris.Add($Uri)
                return [PSCustomObject]@{
                    StatusCode = 200
                    Headers    = @{}
                    Content    = '{"device_id":"dev-101","group_id":"grp-target"}'
                }
            }
            throw "Unexpected $Method $Uri"
        }

        $moved = @(Get-PalComputer | Move-PalComputer -TargetGroupId 'grp-target' -Confirm:$false)
        $moved.Count | Should -Be 2
        $script:PatchedUris | Should -Contain 'https://palisade.example.org/api/v1/devices/dev-101'
        $script:PatchedUris | Should -Contain 'https://palisade.example.org/api/v1/devices/dev-102'
    }
}

Describe 'Offline Local Helpers Wrapping pal CLI' {
    It 'pipes FileInfo objects into Get-PalFileInformation and emits Palisade.FileInformation' {
        Mock -ModuleName Palisade -CommandName Resolve-PalCliPath -MockWith { return '/usr/local/bin/pal' }
        Mock -ModuleName Palisade -CommandName Invoke-PalCliProcess -MockWith {
            return [PSCustomObject]@{
                ExitCode = 0
                StdOut   = '{"path":"sample.exe","kind":"pe","sha256":"abc123","publisher":"Example Corp","product":"Tool"}'
                StdErr   = ''
            }
        }

        $fileObj = [PSCustomObject]@{ FullName = $script:ManifestPath }
        $info = $fileObj | Get-PalFileInformation
        $info.PSObject.TypeNames | Should -Contain 'Palisade.FileInformation'
        $info.publisher | Should -Be 'Example Corp'
        Should -Invoke -ModuleName Palisade -CommandName Invoke-PalCliProcess -Times 1 -ParameterFilter {
            ($Arguments -contains 'fileid') -and ($Arguments -contains 'inspect') -and ($Arguments -contains '--json')
        }
    }

    It 'filters Test-PalPolicy results by Allowed, Denied, and Audited' {
        Mock -ModuleName Palisade -CommandName Resolve-PalCliPath -MockWith { return '/usr/local/bin/pal' }
        Mock -ModuleName Palisade -CommandName Invoke-PalCliProcess -MockWith {
            return [PSCustomObject]@{
                ExitCode = 0
                StdOut   = '{"results":[{"input_ref":"a.exe","decision":{"outcome":"allow"}},{"input_ref":"b.exe","decision":{"outcome":"block"}},{"input_ref":"c.exe","decision":{"outcome":"would_block"}}]}'
                StdErr   = ''
            }
        }

        $allowed = @(Test-PalPolicy -Policy 'policy.yaml' -Path 'a.exe' -Filter Allowed)
        $denied = @(Test-PalPolicy -Policy 'policy.yaml' -Path 'b.exe' -Filter Denied)
        $audited = @(Test-PalPolicy -Policy 'policy.yaml' -Path 'c.exe' -Filter Audited)

        $allowed.Count | Should -Be 1
        $allowed[0].input_ref | Should -Be 'a.exe'
        $allowed[0].PSObject.TypeNames | Should -Contain 'Palisade.PolicyTestResult'

        $denied.Count | Should -Be 1
        $denied[0].input_ref | Should -Be 'b.exe'

        $audited.Count | Should -Be 1
        $audited[0].input_ref | Should -Be 'c.exe'
    }

    It 'wraps Invoke-PalPolicyLint, Invoke-PalPolicySimulation, Get-PalLocalPolicy, and Get-PalLocalEvent' {
        Mock -ModuleName Palisade -CommandName Resolve-PalCliPath -MockWith { return '/usr/local/bin/pal' }
        Mock -ModuleName Palisade -CommandName Invoke-PalCliProcess -MockWith {
            return [PSCustomObject]@{
                ExitCode = 0
                StdOut   = '{"clean":true,"findings":[]}'
                StdErr   = ''
            }
        }

        $lint = Invoke-PalPolicyLint -Path 'policy.yaml' -Strict
        $lint.PSObject.TypeNames | Should -Contain 'Palisade.PolicyLintResult'

        $sim = Invoke-PalPolicySimulation -BaselinePolicy 'base.yaml' -CandidatePolicy 'cand.yaml' -EventsPath 'events.jsonl'
        $sim.PSObject.TypeNames | Should -Contain 'Palisade.PolicySimulationResult'

        $localPol = Get-PalLocalPolicy
        $localPol.PSObject.TypeNames | Should -Contain 'Palisade.LocalPolicy'

        $localEv = Get-PalLocalEvent -Limit 10
        $localEv.PSObject.TypeNames | Should -Contain 'Palisade.LocalEvent'
    }
}
