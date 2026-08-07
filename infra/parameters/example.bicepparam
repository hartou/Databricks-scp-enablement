using '../main.bicep'

param resourceGroupName = '<customer-resource-group>'
param location = '<azure-region>'
param namePrefix = '<customer-prefix>'

param runbookUri = 'https://<customer-artifact-host>/Invoke-TenantDatabricksCsp.ps1'
param runbookSha256 = '<optional-sha256-or-empty>'
param engineUri = 'https://<customer-artifact-host>/Invoke-DatabricksCsp.ps1'
param engineSha256 = '<optional-sha256-or-empty>'
param azAccountsPackageUri = 'https://<customer-package-host>/Az.Accounts.nupkg'
param azAccountsPackageSha256 = '<optional-sha256-or-empty>'

param mode = 'Audit'
param tenantIdsCsv = '<tenant-id>'
param subscriptionIdsCsv = ''
param complianceStandardsCsv = 'HIPAA'
param exclusionTagName = 'DatabricksCspExclude'
param exclusionTagValue = 'true'

param scheduleEnabled = true
param scheduleStartTime = '2026-09-01T02:00:00+00:00'
param scheduleFrequency = 'Day'
param scheduleInterval = 1
param scheduleTimeZone = 'Etc/UTC'

param createRoleAssignment = false
param tags = {
  solution: 'databricks-csp-governance'
  environment: '<customer-environment>'
}
