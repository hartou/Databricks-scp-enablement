targetScope = 'subscription'

@description('Resource group that hosts the customer CSP governance automation.')
param resourceGroupName string

@description('Azure region for the resource group and Automation resources.')
param location string

@minLength(2)
@maxLength(20)
@description('Customer-defined lowercase naming prefix.')
param namePrefix string

@description('Optional explicit Automation Account name. Empty generates a portable unique name.')
param automationAccountName string = ''

@description('Customer-owned HTTPS URI for runbooks/Invoke-TenantDatabricksCsp.ps1.')
param runbookUri string

@description('Optional SHA-256 hash of the runbook artifact.')
param runbookSha256 string = ''

@description('Customer-owned HTTPS URI for scripts/Invoke-DatabricksCsp.ps1.')
param engineUri string

@description('Optional SHA-256 hash of the engine artifact.')
param engineSha256 string = ''

@description('HTTPS package URI for an Az.Accounts package compatible with PowerShell 7.4.')
param azAccountsPackageUri string

@description('Optional SHA-256 hash of the Az.Accounts package.')
param azAccountsPackageSha256 string = ''

@allowed([
  'Audit'
  'Remediate'
])
param mode string = 'Audit'

param tenantIdsCsv string = ''
param subscriptionIdsCsv string = ''
param complianceStandardsCsv string = ''
param exclusionTagName string = 'DatabricksCspExclude'
param exclusionTagValue string = 'true'
param scheduleEnabled bool = true
param scheduleStartTime string = dateTimeAdd(utcNow(), 'PT10M')

@allowed([
  'Hour'
  'Day'
  'Week'
])
param scheduleFrequency string = 'Day'

@minValue(1)
param scheduleInterval int = 1
param scheduleTimeZone string = 'Etc/UTC'
param createRoleAssignment bool = false

@description('Optional role definition resource ID. Empty selects Reader for Audit or Contributor for Remediate.')
param roleDefinitionResourceId string = ''

param tags object = {}

var generatedAutomationAccountName = take(toLower('${namePrefix}-dbx-csp-${uniqueString(subscription().id, resourceGroupName)}'), 50)
var effectiveAutomationAccountName = empty(automationAccountName) ? generatedAutomationAccountName : automationAccountName
var effectiveRoleDefinitionResourceId = empty(roleDefinitionResourceId)
  ? subscriptionResourceId('Microsoft.Authorization/roleDefinitions', mode == 'Remediate' ? 'b24988ac-6180-42a0-ab88-20f7382dd24c' : 'acdd72a7-3385-48ef-bd42-f606fba81ae7')
  : roleDefinitionResourceId

resource resourceGroup 'Microsoft.Resources/resourceGroups@2024-11-01' = {
  name: resourceGroupName
  location: location
  tags: tags
}

module automation './modules/automation-account.bicep' = {
  scope: resourceGroup
  params: {
    automationAccountName: effectiveAutomationAccountName
    location: location
    runbookUri: runbookUri
    runbookSha256: runbookSha256
    engineUri: engineUri
    engineSha256: engineSha256
    azAccountsPackageUri: azAccountsPackageUri
    azAccountsPackageSha256: azAccountsPackageSha256
    mode: mode
    tenantIdsCsv: tenantIdsCsv
    subscriptionIdsCsv: subscriptionIdsCsv
    complianceStandardsCsv: complianceStandardsCsv
    exclusionTagName: exclusionTagName
    exclusionTagValue: exclusionTagValue
    scheduleEnabled: scheduleEnabled
    scheduleStartTime: scheduleStartTime
    scheduleFrequency: scheduleFrequency
    scheduleInterval: scheduleInterval
    scheduleTimeZone: scheduleTimeZone
    createRoleAssignment: createRoleAssignment
    roleDefinitionResourceId: effectiveRoleDefinitionResourceId
    tags: tags
  }
}

output automationAccountId string = automation.outputs.automationAccountId
output automationAccountPrincipalId string = automation.outputs.automationAccountPrincipalId
output runbookName string = automation.outputs.runbookName
