[CmdletBinding()]
param(
    [ValidateSet('Audit', 'Remediate')]
    [string] $Mode = 'Audit',

    [ValidateSet('ManagedIdentity', 'ServicePrincipalCertificate')]
    [string] $AuthenticationMode = 'ManagedIdentity',

    [string] $TenantIdsCsv = '',

    [string] $SubscriptionIdsCsv = '',

    [string] $ComplianceStandardsCsv = '',

    [Parameter(Mandatory)]
    [uri] $EngineUri,

    [string] $EngineSha256,

    [string] $ApplicationId,

    [string] $CertificateThumbprint,

    [string] $ExclusionTagName = 'DatabricksCspExclude',

    [string] $ExclusionTagValue = 'true'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Disable-AzContextAutosave -Scope Process | Out-Null

$TenantId = @($TenantIdsCsv.Split(',', [System.StringSplitOptions]::RemoveEmptyEntries) | ForEach-Object Trim)
$SubscriptionId = @($SubscriptionIdsCsv.Split(',', [System.StringSplitOptions]::RemoveEmptyEntries) | ForEach-Object Trim)
$ComplianceStandard = @($ComplianceStandardsCsv.Split(',', [System.StringSplitOptions]::RemoveEmptyEntries) | ForEach-Object Trim)

if ($EngineUri.Scheme -ne 'https') {
    throw 'EngineUri must use HTTPS.'
}
if ($Mode -eq 'Remediate' -and $ComplianceStandard.Count -eq 0) {
    throw 'Remediation requires at least one explicit compliance standard.'
}
if ($AuthenticationMode -eq 'ServicePrincipalCertificate' -and (-not $ApplicationId -or -not $CertificateThumbprint -or $TenantId.Count -eq 0)) {
    throw 'Certificate authentication requires ApplicationId, CertificateThumbprint, and at least one TenantId.'
}

$enginePath = Join-Path $env:TEMP 'Invoke-DatabricksCsp.ps1'
Invoke-WebRequest -Uri $EngineUri -OutFile $enginePath -UseBasicParsing
if ($EngineSha256) {
    $actualHash = (Get-FileHash -Path $enginePath -Algorithm SHA256).Hash
    if ($actualHash -ine $EngineSha256) {
        throw "Engine checksum mismatch. Expected $EngineSha256 but downloaded $actualHash."
    }
}

$tenantTargets = if ($TenantId.Count -gt 0) { $TenantId } else { @($null) }
$allResults = [System.Collections.Generic.List[object]]::new()

foreach ($targetTenant in $tenantTargets) {
    if ($AuthenticationMode -eq 'ManagedIdentity') {
        $connectParameters = @{ Identity = $true }
        if ($targetTenant) {
            $connectParameters.Tenant = $targetTenant
        }
        Connect-AzAccount @connectParameters | Out-Null
    }
    else {
        Connect-AzAccount -ServicePrincipal -Tenant $targetTenant -ApplicationId $ApplicationId -CertificateThumbprint $CertificateThumbprint | Out-Null
    }

    $tenantOutput = Join-Path $env:TEMP ("databricks-csp-{0}" -f ($targetTenant ?? 'current'))
    $arguments = @{
        Mode = $Mode
        SubscriptionId = $SubscriptionId
        ComplianceStandard = $ComplianceStandard
        ExclusionTagName = $ExclusionTagName
        ExclusionTagValue = $ExclusionTagValue
        OutputDirectory = $tenantOutput
    }
    if ($targetTenant) {
        $arguments.TenantId = $targetTenant
    }

    $results = @(& $enginePath @arguments)
    foreach ($result in $results) {
        $allResults.Add($result)
    }
}

$summary = [pscustomobject]@{
    schemaVersion = '1.0'
    timestampUtc = [DateTime]::UtcNow.ToString('o')
    mode = $Mode
    workspaceCount = $allResults.Count
    compliantCount = @($allResults | Where-Object status -eq 'Compliant').Count
    failedCount = @($allResults | Where-Object status -in @('InspectionFailed', 'VerificationFailed')).Count
    results = $allResults.ToArray()
}

$summary | ConvertTo-Json -Depth 30
