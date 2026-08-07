@description('Automation Account resource name.')
param automationAccountName string

@description('Azure region for Automation resources.')
param location string

@description('Customer-owned HTTPS URI for the published Automation wrapper.')
param runbookUri string

@description('Optional SHA-256 content hash for the Automation wrapper.')
param runbookSha256 string = ''

@description('Customer-owned HTTPS URI for the shared CSP engine passed to the runbook.')
param engineUri string

@description('Optional SHA-256 hash verified by the wrapper after downloading the engine.')
param engineSha256 string = ''

@description('HTTPS package URI for Az.Accounts compatible with PowerShell 7.4.')
param azAccountsPackageUri string

@description('Optional SHA-256 package content hash.')
param azAccountsPackageSha256 string = ''

@allowed([
  'Audit'
  'Remediate'
])
@description('Scheduled run operating mode.')
param mode string = 'Audit'

@description('Comma-separated target tenant IDs. Empty uses the managed identity current tenant.')
param tenantIdsCsv string = ''

@description('Comma-separated target subscription IDs. Empty uses all accessible subscriptions.')
param subscriptionIdsCsv string = ''

@description('Comma-separated compliance standards. Required when mode is Remediate.')
param complianceStandardsCsv string = ''

@description('Tag name that excludes a workspace from remediation.')
param exclusionTagName string = 'DatabricksCspExclude'

@description('Tag value that excludes a workspace from remediation.')
param exclusionTagValue string = 'true'

@description('Deploy and link a recurring schedule.')
param scheduleEnabled bool = true

@description('Schedule start time in ISO 8601 format and at least five minutes in the future.')
param scheduleStartTime string = dateTimeAdd(utcNow(), 'PT10M')

@allowed([
  'Hour'
  'Day'
  'Week'
])
@description('Schedule recurrence frequency.')
param scheduleFrequency string = 'Day'

@minValue(1)
@description('Schedule recurrence interval.')
param scheduleInterval int = 1

@description('IANA or Windows time zone accepted by Azure Automation.')
param scheduleTimeZone string = 'Etc/UTC'

@description('Create a role assignment for the Automation managed identity.')
param createRoleAssignment bool = false

@description('Role definition resource ID to assign. Contributor is needed for remediation; Reader is enough for audit.')
param roleDefinitionResourceId string = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', mode == 'Remediate' ? 'b24988ac-6180-42a0-ab88-20f7382dd24c' : 'acdd72a7-3385-48ef-bd42-f606fba81ae7')

@description('Resource tags.')
param tags object = {}

var runtimeEnvironmentName = 'PowerShell-74'
var runbookName = 'Invoke-TenantDatabricksCsp'
var scheduleName = '${runbookName}-${toLower(mode)}'

resource automationAccount 'Microsoft.Automation/automationAccounts@2024-10-23' = {
  name: automationAccountName
  location: location
  tags: tags
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    disableLocalAuth: true
    publicNetworkAccess: true
    sku: {
      name: 'Basic'
    }
  }
}

resource runtimeEnvironment 'Microsoft.Automation/automationAccounts/runtimeEnvironments@2024-10-23' = {
  parent: automationAccount
  name: runtimeEnvironmentName
  location: location
  properties: {
    description: 'Portable Azure Databricks CSP governance runtime'
    runtime: {
      language: 'PowerShell'
      version: '7.4'
    }
  }
}

resource azAccountsPackage 'Microsoft.Automation/automationAccounts/runtimeEnvironments/packages@2024-10-23' = {
  parent: runtimeEnvironment
  name: 'Az.Accounts'
  properties: {
    contentLink: {
      uri: azAccountsPackageUri
      contentHash: empty(azAccountsPackageSha256) ? null : {
        algorithm: 'SHA256'
        value: azAccountsPackageSha256
      }
    }
  }
}

resource runbook 'Microsoft.Automation/automationAccounts/runbooks@2024-10-23' = {
  parent: automationAccount
  name: runbookName
  location: location
  properties: {
    description: 'Audits and optionally remediates Azure Databricks CSP across configured customer scopes.'
    logProgress: true
    logVerbose: false
    runbookType: 'PowerShell72'
    runtimeEnvironment: runtimeEnvironmentName
    publishContentLink: {
      uri: runbookUri
      contentHash: empty(runbookSha256) ? null : {
        algorithm: 'SHA256'
        value: runbookSha256
      }
    }
  }
  dependsOn: [
    azAccountsPackage
  ]
}

resource schedule 'Microsoft.Automation/automationAccounts/schedules@2024-10-23' = if (scheduleEnabled) {
  parent: automationAccount
  name: scheduleName
  properties: {
    description: '${mode} Azure Databricks CSP on a recurring schedule.'
    frequency: scheduleFrequency
    interval: scheduleInterval
    startTime: scheduleStartTime
    timeZone: scheduleTimeZone
  }
}

resource jobSchedule 'Microsoft.Automation/automationAccounts/jobSchedules@2024-10-23' = if (scheduleEnabled) {
  parent: automationAccount
  name: guid(automationAccount.id, runbookName, scheduleName)
  properties: {
    runbook: {
      name: runbook.name
    }
    schedule: {
      name: schedule.name
    }
    parameters: {
      Mode: mode
      AuthenticationMode: 'ManagedIdentity'
      TenantIdsCsv: tenantIdsCsv
      SubscriptionIdsCsv: subscriptionIdsCsv
      ComplianceStandardsCsv: complianceStandardsCsv
      EngineUri: engineUri
      EngineSha256: engineSha256
      ExclusionTagName: exclusionTagName
      ExclusionTagValue: exclusionTagValue
    }
  }
}

resource roleAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (createRoleAssignment) {
  name: guid(subscription().id, automationAccount.id, roleDefinitionResourceId)
  properties: {
    principalId: automationAccount.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: roleDefinitionResourceId
    description: 'Azure Databricks CSP governance for ${automationAccount.name}'
  }
}

output automationAccountId string = automationAccount.id
output automationAccountPrincipalId string = automationAccount.identity.principalId
output runbookName string = runbook.name
