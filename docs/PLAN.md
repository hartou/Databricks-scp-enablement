# Azure Databricks CSP Enablement Plan

## Goal

Build a portable customer accelerator that inventories every Azure Databricks workspace visible to an authorized identity, reports its Compliance Security Profile (CSP) state, and optionally enables CSP in a controlled and verifiable manner.

The solution must deploy without source changes across Azure tenants, subscriptions, naming standards, regions, and GitHub organizations. It has two execution paths that share one PowerShell engine:

1. GitHub Actions for operator-initiated audit and remediation.
2. Azure Automation for scheduled subscription and cross-tenant governance.

## Safety constraints

- Audit is the default mode. Remediation requires an explicit mode selection.
- CSP enablement and adding compliance standards are intended to be permanent changes.
- Remediation only targets Premium workspaces.
- CSP remediation enables automatic cluster updates and enhanced security monitoring at the same time.
- Workspaces can be filtered by tenant and subscription and excluded by resource tag.
- Each update is verified by reading the workspace state after the operation.
- A failure on one workspace is recorded without stopping the remaining inventory.
- No component attempts to disable CSP or remove a compliance standard.
- VNet encryption readiness is reported for VNet-injected workspaces. Azure Databricks begins enforcing this requirement on February 1, 2027.

## Portability requirements

- No customer identifier, resource name, region, standard, schedule, or tag convention is hard-coded.
- Customer settings come from Bicep parameters, workflow inputs, Automation variables, or runbook parameters.
- Resource names derive from a customer prefix and Azure-unique suffix, with optional explicit overrides.
- Azure endpoints are discovered from the active Az environment.
- The artifacts support one subscription, multiple subscriptions in one tenant, Azure Lighthouse delegated subscriptions, or explicitly configured tenants.
- Identity is replaceable: GitHub OIDC, Automation managed identity with Lighthouse, and certificate-based multi-tenant service principals are documented patterns.
- Role assignments are optional because customers may provision them separately.
- The runbook content URI is a parameter so customers can host versioned artifacts themselves.
- Example parameter files contain placeholders only.
- Reports use a stable JSON schema for customer-owned storage, SIEM, or governance integration.

## Architecture

### Shared PowerShell engine

`scripts/Invoke-DatabricksCsp.ps1` will:

1. Use an existing authenticated Az context.
2. Enumerate selected accessible subscriptions.
3. Query Azure Resource Graph for `Microsoft.Databricks/workspaces`.
4. Read each workspace through Azure Resource Manager.
5. Classify CSP, SKU, enhanced monitoring, automatic updates, and VNet encryption readiness.
6. Emit structured JSON and CSV reports.
7. In `Remediate` mode, update eligible workspaces and verify the resulting state.

The engine uses Azure Resource Manager APIs so both hosts behave identically without the Azure CLI Databricks extension.

### GitHub Actions

The workflow authenticates through workload identity federation, accepts audit/remediation and scope inputs, uses a protected environment for remediation, runs the shared engine, and uploads reports even when individual resources fail.

### Azure Automation

Bicep deploys a system-assigned Automation Account, PowerShell modules, a published runbook, an optional schedule, and optional subscription-level role assignment. Names, locations, role behavior, schedules, content locations, and operating modes are parameters.

Cross-tenant execution uses either Azure Lighthouse delegation to the managed identity (preferred) or a multi-tenant application with certificate authentication and consent in each tenant. A managed identity cannot independently enumerate unrelated tenants without Lighthouse.

## Deliverables

```text
.github/workflows/databricks-csp.yml
docs/PLAN.md
docs/REFERENCES.md
infra/main.bicep
infra/modules/automation-account.bicep
infra/parameters/example.bicepparam
presentation/index.html
scripts/Invoke-DatabricksCsp.ps1
runbooks/Invoke-TenantDatabricksCsp.ps1
tests/Invoke-DatabricksCsp.Tests.ps1
README.md
```

## Delivery phases

### Phase 1: operator workflow

1. Implement inventory and state classification.
2. Implement remediation and post-update verification.
3. Add Pester tests for classification, filtering, and updates.
4. Add the GitHub Actions OIDC workflow and report artifacts.

### Phase 2: scheduled governance

1. Deploy Azure Automation, identity, modules, schedule, and runbook with Bicep.
2. Add tenant/subscription configuration and Lighthouse guidance.
3. Document least-privilege roles and operating procedures.

## Acceptance criteria

- Bicep and the example parameter file compile without errors.
- PowerShell passes static parsing and Pester tests.
- Audit mode never sends a workspace update request.
- Remediation skips non-Premium and excluded workspaces.
- A compliant workspace is not updated.
- A remediated workspace is re-read and reported as verified.
- GitHub Actions preserves reports when individual workspaces fail.
- Azure Automation runs in audit mode with its managed identity.
- Another customer deploys by supplying parameters only, without editing source files.
