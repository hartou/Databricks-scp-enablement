BeforeAll {
    . (Join-Path $PSScriptRoot '..\scripts\Invoke-DatabricksCsp.ps1')

    function Get-TestWorkspace {
        param(
            [string] $Sku = 'premium',
            [string] $CspValue = 'Enabled',
            [string[]] $Standards = @('HIPAA'),
            [string] $MonitoringValue = 'Enabled',
            [string] $UpdateValue = 'Enabled'
        )

        @{
            sku = @{ name = $Sku }
            properties = @{
                enhancedSecurityCompliance = @{
                    complianceSecurityProfile = @{
                        value = $CspValue
                        complianceStandards = $Standards
                    }
                    enhancedSecurityMonitoring = @{ value = $MonitoringValue }
                    automaticClusterUpdate = @{ value = $UpdateValue }
                }
            }
        }
    }

    # Invoke-AzRestMethod returns error responses instead of throwing.
    function Get-TestArmResponse {
        param(
            [int] $StatusCode,
            [object] $Body
        )

        [pscustomobject]@{
            StatusCode = $StatusCode
            Content = $Body | ConvertTo-Json -Depth 20
        }
    }
}

Describe 'Get-WorkspaceAssessment' {
    It 'classifies a fully configured Premium workspace as compliant' {
        $assessment = Get-WorkspaceAssessment -Workspace (Get-TestWorkspace) -DesiredStandard @('HIPAA') -Excluded $false -VnetEncryptionState Enabled

        $assessment.Status | Should -Be 'Compliant'
        $assessment.Eligible | Should -BeTrue
    }

    It 'classifies an excluded workspace without allowing remediation' {
        $assessment = Get-WorkspaceAssessment -Workspace (Get-TestWorkspace) -DesiredStandard @('HIPAA') -Excluded $true -VnetEncryptionState Enabled

        $assessment.Status | Should -Be 'Excluded'
        $assessment.Eligible | Should -BeFalse
    }

    It 'classifies a non-Premium workspace as ineligible' {
        $assessment = Get-WorkspaceAssessment -Workspace (Get-TestWorkspace -Sku 'standard') -DesiredStandard @('HIPAA') -Excluded $false -VnetEncryptionState NotApplicable

        $assessment.Status | Should -Be 'IneligibleSku'
        $assessment.Eligible | Should -BeFalse
    }

    It 'requires remediation when a requested standard is absent' {
        $assessment = Get-WorkspaceAssessment -Workspace (Get-TestWorkspace) -DesiredStandard @('PCI_DSS') -Excluded $false -VnetEncryptionState Enabled

        $assessment.Status | Should -Be 'RemediationRequired'
        $assessment.MissingComplianceStandards | Should -Be @('PCI_DSS')
    }

    It 'requires remediation when CSP is disabled' {
        $workspace = Get-TestWorkspace -CspValue 'Disabled' -Standards @() -MonitoringValue 'Disabled' -UpdateValue 'Disabled'

        $assessment = Get-WorkspaceAssessment -Workspace $workspace -DesiredStandard @('HIPAA') -Excluded $false -VnetEncryptionState Disabled

        $assessment.Status | Should -Be 'RemediationRequired'
        $assessment.Eligible | Should -BeTrue
    }
}

Describe 'Get-RemediationBody' {
    It 'enables all three required controls' {
        $body = Get-RemediationBody -DesiredStandard @('HIPAA', 'PCI_DSS')

        $body.properties.enhancedSecurityCompliance.complianceSecurityProfile.value | Should -Be 'Enabled'
        $body.properties.enhancedSecurityCompliance.enhancedSecurityMonitoring.value | Should -Be 'Enabled'
        $body.properties.enhancedSecurityCompliance.automaticClusterUpdate.value | Should -Be 'Enabled'
        $body.properties.enhancedSecurityCompliance.complianceSecurityProfile.complianceStandards | Should -Be @('HIPAA', 'PCI_DSS')
    }
}

Describe 'Compliance standard preservation' {
    It 'combines existing and requested standards without duplicates' {
        $existing = @('HIPAA')
        $requested = @('HIPAA', 'PCI_DSS')

        $standardsToApply = @($existing + $requested | Where-Object { $_ } | Sort-Object -Unique)

        $standardsToApply | Should -Be @('HIPAA', 'PCI_DSS')
    }
}

Describe 'Invoke-DatabricksCsp safety behavior' {
    BeforeEach {
        $script:workspace = @{
            id = '/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Databricks/workspaces/ws'
            name = 'ws'
            resourceGroup = 'rg'
            subscriptionId = 'sub-1'
            tenantId = 'tenant-1'
            location = 'eastus'
            tags = @{}
            sku = @{ name = 'premium' }
            properties = @{
                enhancedSecurityCompliance = @{
                    complianceSecurityProfile = @{ value = 'Disabled'; complianceStandards = @() }
                    enhancedSecurityMonitoring = @{ value = 'Disabled' }
                    automaticClusterUpdate = @{ value = 'Disabled' }
                }
            }
        }
        Mock Get-TargetSubscriptionId { @('sub-1') }
        Mock Get-DatabricksWorkspaceResource { @($script:workspace) }
        Mock Get-VnetEncryptionState { 'NotApplicable' }
        Mock Invoke-ArmRequest {
            if ($Method -eq 'PATCH') {
                throw 'A PATCH was not expected.'
            }
            $script:workspace
        }
    }

    It 'does not patch in audit mode' {
        $null = Invoke-DatabricksCsp -OperationMode Audit -DesiredStandard @('HIPAA') -ReportDirectory $TestDrive

        Should -Invoke Invoke-ArmRequest -ParameterFilter { $Method -eq 'PATCH' } -Times 0
    }

    It 'rejects remediation without an explicit standard' {
        { Invoke-DatabricksCsp -OperationMode Remediate -ReportDirectory $TestDrive } | Should -Throw '*requires at least one explicit compliance standard*'
    }
}

Describe 'Invoke-DatabricksCsp error responses' {
    BeforeEach {
        $script:workspace = @{
            id = '/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Databricks/workspaces/ws'
            name = 'ws'
            resourceGroup = 'rg'
            subscriptionId = 'sub-1'
            tenantId = 'tenant-1'
            location = 'eastus'
            tags = @{}
            sku = @{ name = 'premium' }
            properties = @{
                enhancedSecurityCompliance = @{
                    complianceSecurityProfile = @{ value = 'Disabled'; complianceStandards = @() }
                    enhancedSecurityMonitoring = @{ value = 'Disabled' }
                    automaticClusterUpdate = @{ value = 'Disabled' }
                }
            }
        }
        Mock Get-TargetSubscriptionId { @('sub-1') }
        Mock Get-DatabricksWorkspaceResource { @($script:workspace) }
        Mock Get-VnetEncryptionState { 'NotApplicable' }
    }

    It 'reports a workspace that cannot be read as InspectionFailed' {
        Mock Invoke-AzRestMethod {
            Get-TestArmResponse -StatusCode 429 -Body @{ error = @{ code = 'TooManyRequests'; message = 'Too many requests.' } }
        }

        $result = Invoke-DatabricksCsp -OperationMode Audit -DesiredStandard @('HIPAA') -ReportDirectory $TestDrive

        $result.status | Should -Be 'InspectionFailed'
        $result.error | Should -BeLike '*HTTP 429*TooManyRequests*Too many requests.*'
    }

    It 'does not report a rejected PATCH as an update' {
        Mock Invoke-AzRestMethod {
            if ($Method -eq 'PATCH') {
                return Get-TestArmResponse -StatusCode 400 -Body @{ error = @{ code = 'InvalidRequestContent'; message = 'Rejected.' } }
            }
            Get-TestArmResponse -StatusCode 200 -Body $script:workspace
        }

        $result = Invoke-DatabricksCsp -OperationMode Remediate -DesiredStandard @('HIPAA') -ReportDirectory $TestDrive -Confirm:$false

        $result.action | Should -Be 'None'
        $result.status | Should -Be 'InspectionFailed'
        $result.error | Should -BeLike '*PATCH*HTTP 400*InvalidRequestContent*Rejected.*'
    }
}

Describe 'Invoke-ArmRequest' {
    It 'returns the parsed body of a successful response' {
        Mock Invoke-AzRestMethod { Get-TestArmResponse -StatusCode 200 -Body @{ name = 'ws' } }

        $response = Invoke-ArmRequest -Method GET -Path '/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Databricks/workspaces/ws?api-version=2024-05-01' -Body $null

        $response.name | Should -Be 'ws'
    }

    It 'surfaces a failed Resource Graph query' {
        Mock Invoke-AzRestMethod {
            Get-TestArmResponse -StatusCode 403 -Body @{ error = @{ code = 'AuthorizationFailed'; message = 'Not allowed.' } }
        }

        { Get-DatabricksWorkspaceResource -TargetSubscriptionId @('sub-1') } | Should -Throw '*POST*HTTP 403*AuthorizationFailed*Not allowed.*'
    }

    It 'reports the status code when the error body is not JSON' {
        Mock Invoke-AzRestMethod { [pscustomobject]@{ StatusCode = 502; Content = '<html>Bad Gateway</html>' } }

        { Invoke-ArmRequest -Method GET -Path '/subscriptions/sub-1?api-version=2022-12-01' -Body $null } | Should -Throw 'GET /subscriptions/sub-1?api-version=2022-12-01 failed with HTTP 502'
    }
}
