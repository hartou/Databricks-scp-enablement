[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Audit', 'Remediate')]
    [string] $Mode = 'Audit',

    [string] $TenantId,

    [string[]] $SubscriptionId = @(),

    [ValidateSet('HIPAA', 'PCI_DSS', 'HITRUST', 'IRAP_PROTECTED', 'UK_CYBER_ESSENTIALS_PLUS', 'CANADA_PROTECTED_B', 'NONE')]
    [string[]] $ComplianceStandard = @(),

    [string] $ExclusionTagName = 'DatabricksCspExclude',

    [string] $ExclusionTagValue = 'true',

    [string] $OutputDirectory = (Join-Path $PWD 'artifacts'),

    [string] $DatabricksApiVersion = '2024-05-01'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-NestedValue {
    param(
        [AllowNull()]
        [object] $InputObject,
        [Parameter(Mandatory)]
        [string[]] $Path
    )

    $current = $InputObject
    foreach ($segment in $Path) {
        if ($null -eq $current) {
            return $null
        }

        if ($current -is [System.Collections.IDictionary]) {
            if (-not $current.Contains($segment)) {
                return $null
            }
            $current = $current[$segment]
            continue
        }

        $property = $current.PSObject.Properties[$segment]
        if ($null -eq $property) {
            return $null
        }
        $current = $property.Value
    }

    return $current
}

function ConvertFrom-ArmResponse {
    param([Parameter(Mandatory)] [object] $Response)

    if ($Response.PSObject.Properties['Content']) {
        return $Response.Content | ConvertFrom-Json -Depth 100
    }

    return $Response
}

function Assert-ArmSuccess {
    param(
        [Parameter(Mandatory)] [object] $Response,
        [Parameter(Mandatory)] [string] $Method,
        [Parameter(Mandatory)] [string] $Path
    )

    # Invoke-AzRestMethod returns 4xx/5xx responses instead of throwing.
    $statusCode = Get-NestedValue -InputObject $Response -Path @('StatusCode')
    if ($null -eq $statusCode -or [int]$statusCode -lt 400) {
        return
    }

    $detail = ''
    $content = Get-NestedValue -InputObject $Response -Path @('Content')
    if ($content) {
        try {
            $errorBody = $content | ConvertFrom-Json -Depth 100
            $parts = @(
                Get-NestedValue -InputObject $errorBody -Path @('error', 'code')
                Get-NestedValue -InputObject $errorBody -Path @('error', 'message')
            ) | Where-Object { $_ }
            $detail = @($parts) -join ': '
        }
        catch {
            $detail = ''
        }
    }

    $message = "$Method $Path failed with HTTP $([int]$statusCode)"
    if ($detail) {
        $message += ": $detail"
    }
    throw $message
}

function Invoke-ArmRequest {
    param(
        [Parameter(Mandatory)] [ValidateSet('GET', 'POST', 'PATCH')] [string] $Method,
        [Parameter(Mandatory)] [string] $Path,
        [AllowNull()] [object] $Body
    )

    $parameters = @{
        Method = $Method
        Path = $Path
    }
    if ($null -ne $Body) {
        $parameters.Payload = $Body | ConvertTo-Json -Depth 100 -Compress
    }

    $response = Invoke-AzRestMethod @parameters
    Assert-ArmSuccess -Response $response -Method $Method -Path $Path
    ConvertFrom-ArmResponse -Response $response
}

function Get-TargetSubscriptionId {
    param(
        [string] $RequestedTenantId,
        [string[]] $RequestedSubscriptionId
    )

    $subscriptions = @(Get-AzSubscription | Where-Object State -eq 'Enabled')
    if ($RequestedTenantId) {
        $subscriptions = @($subscriptions | Where-Object TenantId -eq $RequestedTenantId)
    }
    if ($RequestedSubscriptionId.Count -gt 0) {
        $subscriptions = @($subscriptions | Where-Object Id -in $RequestedSubscriptionId)
        $missing = @($RequestedSubscriptionId | Where-Object { $_ -notin $subscriptions.Id })
        if ($missing.Count -gt 0) {
            throw "The identity cannot access requested subscription(s): $($missing -join ', ')."
        }
    }

    return @($subscriptions.Id | Sort-Object -Unique)
}

function Get-DatabricksWorkspaceResource {
    param([Parameter(Mandatory)] [string[]] $TargetSubscriptionId)

    $query = @'
resources
| where type =~ 'microsoft.databricks/workspaces'
| project id, name, resourceGroup, subscriptionId, tenantId, location, tags
| order by id asc
'@
    $request = @{
        subscriptions = $TargetSubscriptionId
        query = $query
        options = @{ resultFormat = 'objectArray' }
    }
    $resources = [System.Collections.Generic.List[object]]::new()

    do {
        $response = Invoke-ArmRequest -Method POST -Path '/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01' -Body $request
        foreach ($resource in @($response.data)) {
            $resources.Add($resource)
        }

        $skipToken = Get-NestedValue -InputObject $response -Path @('$skipToken')
        if ($skipToken) {
            $request.options['$skipToken'] = $skipToken
        }
    } while ($skipToken)

    return $resources.ToArray()
}

function Test-ResourceExcluded {
    param(
        [AllowNull()] [object] $Tags,
        [string] $TagName,
        [string] $TagValue
    )

    if (-not $TagName -or $null -eq $Tags) {
        return $false
    }

    $actualValue = Get-NestedValue -InputObject $Tags -Path @($TagName)
    return $null -ne $actualValue -and [string]$actualValue -ieq $TagValue
}

function Get-VnetEncryptionState {
    param(
        [Parameter(Mandatory)] [object] $Workspace,
        [string] $NetworkApiVersion = '2024-05-01'
    )

    $vnetId = Get-NestedValue -InputObject $Workspace -Path @('properties', 'parameters', 'customVirtualNetworkId', 'value')
    if (-not $vnetId) {
        return 'NotApplicable'
    }

    try {
        $vnet = Invoke-ArmRequest -Method GET -Path "$vnetId`?api-version=$NetworkApiVersion" -Body $null
        $enabled = Get-NestedValue -InputObject $vnet -Path @('properties', 'encryption', 'enabled')
        if ($enabled -eq $true) { return 'Enabled' }
        if ($enabled -eq $false) { return 'Disabled' }
        return 'Unknown'
    }
    catch {
        return 'Unknown'
    }
}

function Get-WorkspaceAssessment {
    param(
        [Parameter(Mandatory)] [object] $Workspace,
        [string[]] $DesiredStandard,
        [bool] $Excluded,
        [string] $VnetEncryptionState
    )

    $sku = [string](Get-NestedValue -InputObject $Workspace -Path @('sku', 'name'))
    $cspValue = [string](Get-NestedValue -InputObject $Workspace -Path @('properties', 'enhancedSecurityCompliance', 'complianceSecurityProfile', 'value'))
    $monitoringValue = [string](Get-NestedValue -InputObject $Workspace -Path @('properties', 'enhancedSecurityCompliance', 'enhancedSecurityMonitoring', 'value'))
    $updatesValue = [string](Get-NestedValue -InputObject $Workspace -Path @('properties', 'enhancedSecurityCompliance', 'automaticClusterUpdate', 'value'))
    $currentStandards = @(Get-NestedValue -InputObject $Workspace -Path @('properties', 'enhancedSecurityCompliance', 'complianceSecurityProfile', 'complianceStandards'))

    $isPremium = $sku -ieq 'premium'
    $cspEnabled = $cspValue -ieq 'Enabled'
    $monitoringEnabled = $monitoringValue -ieq 'Enabled'
    $updatesEnabled = $updatesValue -ieq 'Enabled'
    $missingStandards = @($DesiredStandard | Where-Object { $_ -notin $currentStandards })
    $compliant = $cspEnabled -and $monitoringEnabled -and $updatesEnabled -and $missingStandards.Count -eq 0

    $status = if ($Excluded) {
        'Excluded'
    }
    elseif (-not $isPremium) {
        'IneligibleSku'
    }
    elseif ($compliant) {
        'Compliant'
    }
    else {
        'RemediationRequired'
    }

    [pscustomobject]@{
        Sku = $sku
        CspEnabled = $cspEnabled
        EnhancedSecurityMonitoringEnabled = $monitoringEnabled
        AutomaticClusterUpdateEnabled = $updatesEnabled
        ComplianceStandards = $currentStandards
        MissingComplianceStandards = $missingStandards
        VnetEncryptionState = $VnetEncryptionState
        Eligible = $isPremium -and -not $Excluded
        Status = $status
    }
}

function Get-RemediationBody {
    param([Parameter(Mandatory)] [string[]] $DesiredStandard)

    @{
        properties = @{
            enhancedSecurityCompliance = @{
                automaticClusterUpdate = @{ value = 'Enabled' }
                complianceSecurityProfile = @{
                    value = 'Enabled'
                    complianceStandards = $DesiredStandard
                }
                enhancedSecurityMonitoring = @{ value = 'Enabled' }
            }
        }
    }
}

function Invoke-DatabricksCsp {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [ValidateSet('Audit', 'Remediate')] [string] $OperationMode = 'Audit',
        [string] $RequestedTenantId,
        [string[]] $RequestedSubscriptionId = @(),
        [string[]] $DesiredStandard = @(),
        [string] $ExcludeTagName = 'DatabricksCspExclude',
        [string] $ExcludeTagValue = 'true',
        [string] $ReportDirectory = (Join-Path $PWD 'artifacts'),
        [string] $WorkspaceApiVersion = '2024-05-01'
    )

    if ($OperationMode -eq 'Remediate' -and $DesiredStandard.Count -eq 0) {
        throw 'Remediation requires at least one explicit compliance standard. Use NONE for CSP without a regulated-data standard.'
    }

    $targetSubscriptions = @(Get-TargetSubscriptionId -RequestedTenantId $RequestedTenantId -RequestedSubscriptionId $RequestedSubscriptionId)
    if ($targetSubscriptions.Count -eq 0) {
        throw 'No accessible subscriptions matched the requested scope.'
    }

    $inventory = @(Get-DatabricksWorkspaceResource -TargetSubscriptionId $targetSubscriptions)
    $results = [System.Collections.Generic.List[object]]::new()

    foreach ($resource in $inventory) {
        $result = [ordered]@{
            schemaVersion = '1.0'
            timestampUtc = [DateTime]::UtcNow.ToString('o')
            tenantId = $resource.tenantId
            subscriptionId = $resource.subscriptionId
            resourceGroup = $resource.resourceGroup
            workspaceName = $resource.name
            resourceId = $resource.id
            location = $resource.location
            mode = $OperationMode
            status = 'InspectionFailed'
            sku = $null
            cspEnabled = $false
            enhancedSecurityMonitoringEnabled = $false
            automaticClusterUpdateEnabled = $false
            complianceStandards = @()
            missingComplianceStandards = @()
            vnetEncryptionState = 'Unknown'
            action = 'None'
            verified = $false
            error = $null
        }

        try {
            $excluded = Test-ResourceExcluded -Tags $resource.tags -TagName $ExcludeTagName -TagValue $ExcludeTagValue
            $workspace = Invoke-ArmRequest -Method GET -Path "$($resource.id)?api-version=$WorkspaceApiVersion" -Body $null
            $vnetState = Get-VnetEncryptionState -Workspace $workspace
            $assessment = Get-WorkspaceAssessment -Workspace $workspace -DesiredStandard $DesiredStandard -Excluded $excluded -VnetEncryptionState $vnetState

            $result.status = $assessment.Status
            $result.sku = $assessment.Sku
            $result.cspEnabled = $assessment.CspEnabled
            $result.enhancedSecurityMonitoringEnabled = $assessment.EnhancedSecurityMonitoringEnabled
            $result.automaticClusterUpdateEnabled = $assessment.AutomaticClusterUpdateEnabled
            $result.complianceStandards = $assessment.ComplianceStandards
            $result.missingComplianceStandards = $assessment.MissingComplianceStandards
            $result.vnetEncryptionState = $assessment.VnetEncryptionState
            $result.verified = $assessment.Status -eq 'Compliant'

            if ($OperationMode -eq 'Remediate' -and $assessment.Eligible -and $assessment.Status -eq 'RemediationRequired') {
                if ($PSCmdlet.ShouldProcess($resource.id, "Enable CSP with standards: $($DesiredStandard -join ', ')")) {
                    $standardsToApply = @($assessment.ComplianceStandards + $DesiredStandard | Where-Object { $_ } | Sort-Object -Unique)
                    $body = Get-RemediationBody -DesiredStandard $standardsToApply
                    $null = Invoke-ArmRequest -Method PATCH -Path "$($resource.id)?api-version=$WorkspaceApiVersion" -Body $body
                    $result.action = 'Updated'

                    $verifiedWorkspace = Invoke-ArmRequest -Method GET -Path "$($resource.id)?api-version=$WorkspaceApiVersion" -Body $null
                    $verifiedAssessment = Get-WorkspaceAssessment -Workspace $verifiedWorkspace -DesiredStandard $DesiredStandard -Excluded $false -VnetEncryptionState $vnetState
                    $result.status = $verifiedAssessment.Status
                    $result.cspEnabled = $verifiedAssessment.CspEnabled
                    $result.enhancedSecurityMonitoringEnabled = $verifiedAssessment.EnhancedSecurityMonitoringEnabled
                    $result.automaticClusterUpdateEnabled = $verifiedAssessment.AutomaticClusterUpdateEnabled
                    $result.complianceStandards = $verifiedAssessment.ComplianceStandards
                    $result.missingComplianceStandards = $verifiedAssessment.MissingComplianceStandards
                    $result.verified = $verifiedAssessment.Status -eq 'Compliant'
                    if (-not $result.verified) {
                        $result.status = 'VerificationFailed'
                    }
                }
            }
        }
        catch {
            $result.status = if ($result.action -eq 'Updated') { 'VerificationFailed' } else { 'InspectionFailed' }
            $result.error = $_.Exception.Message
        }

        $results.Add([pscustomobject]$result)
    }

    New-Item -ItemType Directory -Path $ReportDirectory -Force | Out-Null
    $jsonPath = Join-Path $ReportDirectory 'databricks-csp-report.json'
    $csvPath = Join-Path $ReportDirectory 'databricks-csp-report.csv'
    $results.ToArray() | ConvertTo-Json -Depth 20 | Set-Content -Path $jsonPath -Encoding utf8
    $results.ToArray() | Select-Object timestampUtc, tenantId, subscriptionId, resourceGroup, workspaceName, resourceId, location, mode, status, sku, cspEnabled, enhancedSecurityMonitoringEnabled, automaticClusterUpdateEnabled, @{ Name = 'complianceStandards'; Expression = { $_.complianceStandards -join ';' } }, @{ Name = 'missingComplianceStandards'; Expression = { $_.missingComplianceStandards -join ';' } }, vnetEncryptionState, action, verified, error | Export-Csv -Path $csvPath -NoTypeInformation -Encoding utf8

    return $results.ToArray()
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-DatabricksCsp -OperationMode $Mode -RequestedTenantId $TenantId -RequestedSubscriptionId $SubscriptionId -DesiredStandard $ComplianceStandard -ExcludeTagName $ExclusionTagName -ExcludeTagValue $ExclusionTagValue -ReportDirectory $OutputDirectory -WorkspaceApiVersion $DatabricksApiVersion -WhatIf:$WhatIfPreference
}
