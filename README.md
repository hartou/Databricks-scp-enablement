# Azure Databricks CSP Governance

Portable audit and remediation automation for the Azure Databricks Compliance Security Profile (CSP). See the [implementation plan](docs/PLAN.md), [source references](docs/REFERENCES.md), and [HTML presentation](presentation/index.html).

## Important

CSP enablement and adding compliance standards are intended to be permanent. Remediation also enables enhanced security monitoring and automatic cluster updates. Validate cost, Premium SKU, Enhanced Security and Compliance add-on licensing, VNet encryption, supported VM types, cluster startup, storage, DNS, and application behavior in a representative non-production workspace first.

## Operating modes

- `Audit`: inventory and report only. This is the default.
- `Remediate`: enable required CSP controls on eligible Premium workspaces and verify the result.

The exclusion tag defaults to `DatabricksCspExclude=true`. Existing standards are preserved when new standards are added.

## Local audit

Authenticate with Az PowerShell, then run:

```powershell
Connect-AzAccount -Tenant '<tenant-id>'
./scripts/Invoke-DatabricksCsp.ps1 `
	-Mode Audit `
	-TenantId '<tenant-id>' `
	-SubscriptionId @('<subscription-id>') `
	-ComplianceStandard @('HIPAA')
```

Reports are written to `artifacts/databricks-csp-report.json` and `.csv`. Omitting `SubscriptionId` targets all enabled subscriptions visible to the current identity in the selected tenant.

## GitHub Actions

1. Create a Microsoft Entra application and federated credential for the repository/environment.
2. Grant Reader for audit or Contributor (or a customer-defined least-privilege role) for remediation at each target scope.
3. Create GitHub environments named `databricks-csp-audit` and `databricks-csp-remediation`.
4. Add `AZURE_CLIENT_ID` as an environment variable in both environments.
5. Add required reviewers to the remediation environment.
6. Run the `Azure Databricks CSP` workflow and start with `Audit`.

The workflow accepts tenant, subscriptions, standards, and exclusion-tag inputs and uploads reports for 30 days.

## Azure Automation deployment

Host versioned copies of the runbook, engine, and compatible `Az.Accounts` package at customer-controlled HTTPS locations. Prefer immutable URIs and provide SHA-256 hashes.

Create a customer parameter file from `infra/parameters/example.bicepparam`, then deploy:

```powershell
az deployment sub what-if `
	--location '<deployment-region>' `
	--template-file infra/main.bicep `
	--parameters '<customer>.bicepparam'

az deployment sub create `
	--location '<deployment-region>' `
	--template-file infra/main.bicep `
	--parameters '<customer>.bicepparam'
```

Keep `mode = 'Audit'` until reports and prerequisites have been reviewed. Role assignment creation is disabled by default so customer security teams can manage access separately.

## Cross-tenant operation

Preferred: delegate target subscriptions through Azure Lighthouse to the Automation Account managed identity and grant Reader or the approved remediation role.

Alternative: configure a multi-tenant application, consent it in each tenant, upload its certificate to Automation, and start the runbook with `AuthenticationMode=ServicePrincipalCertificate`, tenant IDs, application ID, and certificate thumbprint. Do not use client secrets.

## Validation

```powershell
Invoke-Pester tests/Invoke-DatabricksCsp.Tests.ps1
```

The repository currently validates PowerShell parsing, eight safety behavior tests, Bicep compilation, the example parameter compilation, and GitHub workflow diagnostics.
