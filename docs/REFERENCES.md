# References

## Product guidance

- [Configure enhanced security and compliance settings](https://learn.microsoft.com/en-us/azure/databricks/security/privacy/enhanced-security-compliance)
- [Compliance security profile](https://learn.microsoft.com/en-us/azure/databricks/security/privacy/security-profile)
- [Enabling CSP for HIPAA on Azure Databricks](https://techcommunity.microsoft.com/blog/analyticsonazure/enabling-the-compliance-security-profile-csp-for-hipaa-on-azure-databricks/4541578)
- [What is Azure Virtual Network encryption?](https://learn.microsoft.com/en-us/azure/virtual-network/virtual-network-encryption-overview)

## ARM template and Bicep resource reference

- [Microsoft.Databricks/workspaces](https://learn.microsoft.com/en-us/azure/templates/microsoft.databricks/workspaces) — defines `properties.enhancedSecurityCompliance` with `complianceSecurityProfile`, `enhancedSecurityMonitoring`, and `automaticClusterUpdate`
- [Microsoft.Automation/automationAccounts](https://learn.microsoft.com/en-us/azure/templates/microsoft.automation/automationaccounts)
- [Microsoft.Automation/automationAccounts/runbooks](https://learn.microsoft.com/en-us/azure/templates/microsoft.automation/automationaccounts/runbooks)
- [Microsoft.Automation/automationAccounts/runtimeEnvironments](https://learn.microsoft.com/en-us/azure/templates/microsoft.automation/automationaccounts/runtimeenvironments)
- [Microsoft.Automation/automationAccounts/schedules](https://learn.microsoft.com/en-us/azure/templates/microsoft.automation/automationaccounts/schedules)
- [Microsoft.Automation/automationAccounts/jobSchedules](https://learn.microsoft.com/en-us/azure/templates/microsoft.automation/automationaccounts/jobschedules)
- [Microsoft.Authorization/roleAssignments](https://learn.microsoft.com/en-us/azure/templates/microsoft.authorization/roleassignments)
- [Microsoft.Resources/resourceGroups](https://learn.microsoft.com/en-us/azure/templates/microsoft.resources/resourcegroups)

## REST API reference

- [Databricks Workspaces REST API](https://learn.microsoft.com/en-us/rest/api/databricks/workspaces) — Get, Update, Create Or Update, List By Subscription
- [Azure Resource Graph Resources query](https://learn.microsoft.com/en-us/rest/api/azureresourcegraph/resourcegraph/resources/resources)

## Deployment and identity

- [Deploy Bicep to subscription scope](https://learn.microsoft.com/en-us/azure/azure-resource-manager/bicep/deploy-to-subscription)
- [Azure built-in roles](https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles)
- [Workload identity federation](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation)
- [Connect to Azure from GitHub Actions with OpenID Connect](https://learn.microsoft.com/en-us/azure/developer/github/connect-from-azure-openid-connect)
- [What is Azure Lighthouse?](https://learn.microsoft.com/en-us/azure/lighthouse/overview)
- [Azure Automation managed identity](https://learn.microsoft.com/en-us/azure/automation/enable-managed-identity-for-automation)

## API versions used by this solution

| Purpose | Resource / endpoint | API version |
| --- | --- | --- |
| Read and patch workspaces | `Microsoft.Databricks/workspaces` | `2024-05-01` (GA; parameterized) |
| Workspace discovery | `Microsoft.ResourceGraph/resources` | `2024-04-01` |
| Automation resources | `Microsoft.Automation/*` | `2024-10-23` |
| Role assignment | `Microsoft.Authorization/roleAssignments` | `2022-04-01` |

`Microsoft.Databricks/workspaces` also offers `2026-01-01`. This solution pins `2024-05-01` because it is GA, supports `enhancedSecurityCompliance`, and avoids the `computeMode` create-time requirement introduced later. The version is exposed as a parameter.

## Current constraints

- CSP requires the Premium pricing tier and the Enhanced Security and Compliance add-on.
- CSP, enhanced security monitoring, and automatic cluster updates must be enabled together when using ARM templates.
- Standards include `HIPAA`, `PCI_DSS`, `HITRUST`, `IRAP_PROTECTED`, `UK_CYBER_ESSENTIALS_PLUS`, `CANADA_PROTECTED_B`, and `NONE`.
- CSP enablement and adding standards are intended to be permanent.
- Azure VNet encryption enforcement for existing CSP workspaces begins February 1, 2027.
