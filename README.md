# Microsoft 365 administrative role assessment

The [PowerShell script](./Get-M365RolePermissionsReport.ps1) inventories administrative access in **Microsoft Entra ID**, **Microsoft Defender XDR**, **Microsoft Intune**, **Exchange Online**, and **Microsoft Purview**. It brings available roles, role groups, assignments, members, and scopes into a searchable report for access reviews.

Use the inventory to answer:

- Which roles and role groups exist, including those without assignments?
- Who was assigned access directly, who appears through group membership, and who is only eligible?
- Which roles are built-in or custom, which are privileged, and which permissions do they carry?
- Is each role protected by PIM on the role, by PIM for Groups, by both, or by neither? Who keeps standing access?
- Where can we remove redundant access, narrow scope, or replace standing access with just-in-time (JIT) activation?

> **Scope:** This is a read-only inventory of the sources queried, not a calculation of effective permissions. It does not modify roles, membership, policies, or Privileged Identity Management (PIM) settings. Azure RBAC is not covered.

## What the script collects

| Workload | Source | Data collected |
|---|---|---|
| Microsoft Entra ID | Microsoft Graph `v1.0`, directory RBAC (`beta` for privileged flags) | Built-in and custom definitions, allowed actions, privileged roles, active assignments, visible PIM eligibility, activation rules, and assignment scope. |
| Microsoft Defender XDR | Microsoft Graph `beta`, `/roleManagement/defender` | Unified RBAC role definitions and actions, assignments, principals, and returned scope IDs. The beta API is subject to change. |
| Microsoft Intune | Microsoft Graph `v1.0`, `/deviceManagement` | Built-in and custom role definitions, actions, assignments, admin groups, and scope groups. |
| Exchange Online | Exchange Online PowerShell (cmdlet prefix `Xch`) | Role groups, management roles, role entries (cmdlets), and members. |
| Microsoft Purview | Security & Compliance PowerShell | Role groups, roles in each group, available descriptions, and direct members. Individual actions of each role are not enumerated. |

For groups assigned to a role, the report keeps the direct group row and adds transitive members through Graph. It also adds members who are **only eligible** through PIM for Groups, and marks those whose membership is currently activated. `ViaGroup` identifies the assigned group, not every step in the nesting chain. A **role group** bundles roles; a value in **`ViaGroup`** describes how a principal appears in the inventory.

### How custom roles are identified

| Workload | Method |
|---|---|
| Entra, Defender, Intune | The `isBuiltIn` value returned by the source. |
| Exchange management roles | A custom role has a parent role. |
| Exchange and Purview role groups | **Heuristic:** comparison with the default role group names published by Microsoft, shown as `Built-in (name match)` or `Likely custom (name match)`. A renamed, localized, or newly released default group can be reported as custom. Verify before acting. |

`Privileged` applies to Entra roles only: built-in roles use the Graph flag, and custom roles are marked when they include a privileged action.

## Prerequisites

- PowerShell with access to Microsoft 365 and an identity authorized to read the selected sources.
- `Microsoft.Graph.Authentication` for Entra, Defender, Intune, and group lookups.
- `ExchangeOnlineManagement` for Exchange Online and Security & Compliance PowerShell.
- `ImportExcel` for XLSX export. It is optional; the script exports CSV files without it.

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
Install-Module ExchangeOnlineManagement -Scope CurrentUser
Install-Module ImportExcel -Scope CurrentUser # Optional
```

In interactive mode, the script requests `RoleManagement.Read.Directory`, `RoleEligibilitySchedule.Read.Directory`, `RoleAssignmentSchedule.Read.Directory`, `RoleManagement.Read.Defender`, and `Directory.Read.All`. With the Intune workload it also requests `DeviceManagementRBAC.Read.All`. Review and approve consent through your organization's process. Graph consent does not grant access to Exchange or Purview cmdlets; verify that the account can read role groups and their members.

For **PIM for Groups**, the script also requests `PrivilegedEligibilitySchedule.Read.AzureADGroup`, `PrivilegedAssignmentSchedule.Read.AzureADGroup`, and `RoleManagementPolicy.Read.AzureADGroup` (activation rules). With app-only authentication, grant these application permissions to the collection identity or use `-SkipGroupPim`. Verify PIM licensing and read access separately.

## Run the assessment

Open PowerShell in the script directory and replace the example values with those for your tenant:

```powershell
.\Get-M365RolePermissionsReport.ps1 `
  -Workloads Entra,Defender,Intune,Exchange,Purview `
  -TenantId '<tenant-guid>' `
  -UserPrincipalName 'auditor@contoso.onmicrosoft.com' `
  -OutputPath 'C:\Reports\M365Roles'
```

Exchange Online and Security & Compliance are separate connections, so expect a sign-in for each. Compared with earlier versions, all five workloads and roles without assignments are now included by default.

### Report language

When run interactively, the script asks which language to use:

```text
Idioma do relatorio / Report language:
  [1] Portugues
  [2] English
```

Use `-Language pt` or `-Language en` to skip the question. App-only (certificate) and non-interactive runs do not ask and default to English. The language applies to the HTML report, worksheet names, column names and values, output file names, and report warnings. Console progress messages stay in English, and role names, descriptions, permissions, and error messages returned by Microsoft are not translated.

In Portuguese, files are named `RelatorioFuncoes_<timestamp>` and worksheets (or CSV suffixes) are `Resumo`, `VisaoPorFuncao`, `Funcoes`, `Membros`, `PorUsuario`, `PIM`, `RegrasPIMGrupos`, `OwnersGrupos`, and `Avisos`. The descriptions below use the English names.

**Tenant check:** the script compares the Exchange and Purview connections with the Graph tenant and skips a workload connected to a different tenant. If it cannot verify the tenant, it collects the data and records a warning; confirm the account before interpreting it. `-UserPrincipalName` applies to interactive Exchange and Purview sign-in only.

| Parameter | When to use it |
|---|---|
| `-Workloads` | Run all workloads (the default) or select a subset such as `Entra,Purview`. |
| `-Language` | `pt` or `en`. Skips the language question. |
| `-OnlyAssignedRoles` | Omit roles and role groups without members. Role groups whose members could not be read are kept. |
| `-IncludeEmptyRoles` | Retained for compatibility. Empty roles are included without this option. |
| `-SkipGroupExpansion` | Inventory direct assignments without enumerating transitive or eligible group members. Standing and eligible counts are then understated. |
| `-SkipGroupPim` | Omit PIM for Groups queries and additional delegated scopes. This does not disable PIM collection for Entra roles and is independent of `-SkipGroupExpansion`. |
| `-OutputPath` | Set the local output directory. The default is the current working directory. |
| `-UseDeviceCode` | Sign in to Graph using a device code, optionally combined with `-TenantId`. This does not change Exchange or Purview authentication. |

The script also supports certificate-based app-only authentication with `-TenantId`, `-ClientId`, and `-CertificateThumbprint`. For Exchange and Purview, also specify `-Organization` with the tenant's `onmicrosoft.com` domain. Configure the certificate, application permissions, and service authorization first; delegated scopes do not apply in this mode. Use a dedicated collection identity and verify that the required read cmdlets work in your environment before automating collection.

## Read the reports

Each run generates `RolePermissionsReport_<timestamp>.html` and, with `ImportExcel`, `RolePermissionsReport_<timestamp>.xlsx`. Without `ImportExcel`, it exports semicolon-delimited CSV files. The timestamp is precise to the minute, so use separate directories if you need to preserve multiple runs made in the same minute. In XLSX and CSV, text starting with `=`, `+`, `-`, or `@` is prefixed with an apostrophe so Excel does not evaluate it as a formula.

| XLSX worksheet / CSV suffix | How to use it |
|---|---|
| `Summary` | Triage by workload. Assignment and eligibility totals count **rows**, including expanded group members, not original grants. The `UniqueUsers` metric can include other identity types. |
| `RoleOverview` | **Start here.** One row per role or role group with classification, PIM model, principals, activation rules, and collection gaps. |
| `RoleGroups_Roles` | Review the collected definitions, descriptions, classification, and returned actions. Blank permissions do not mean there are no permissions. |
| `Members` | Review the workload, role or role group, principal, assignment type, scope, `ViaGroup`, and `AccountFlags` (guest, disabled, or synced from on-premises) before changing access. |
| `ByUser` | Find identities with access across workloads, tagged `[Privileged]`, `[Custom]`, `[Eligible]`, or `[Activated]`. This view may include nonhuman identities. |
| `PIM` | Distinguish PIM for Entra roles from PIM for Groups. Review active assignments, eligibility, timing when returned, and collection status. |
| `GroupPimPolicies` | MFA, approval, justification, and maximum duration for member and owner activation of PIM-enabled groups. |
| `GroupOwners` | Direct owners of groups that hold a role. Owners can manage membership and therefore grant the role. |
| `Warnings` | Check for failures, insufficient permissions, and missing data before reporting findings. An empty warnings worksheet does not establish full coverage. |

### Role overview columns

| Column | Meaning |
|---|---|
| `PimModel` | `By role` (eligibility or activation on the role), `By group` (the assigned group has eligible or activated members), `By role and by group`, `No PIM observed`, `No assignments`, or `Not verified`. |
| `StandingPrincipals` | Users and service principals with access that requires no activation, directly or through a group. A role can use PIM and still have standing access. |
| `EligiblePrincipals`, `ActivatedNow` | Principals who can activate access, and those with an activation observed now. |
| `ActivationMFA`, `ActivationApproval`, `ActivationMaxDuration` | Entra role activation rules, shown for roles that use PIM on the role. `Authentication context` means a Conditional Access context is required instead of the MFA rule. |
| `GroupActivationRules` | Member activation rules of the assigned PIM groups. |
| `Coverage` | What could not be verified. Counts can be understated whenever a gap is listed. |

Release note: worksheets and columns were added in this version. Update any downstream imports or filters that depend on the previous layout.

In HTML, search for roles, names, or UPNs, then open a match to see members and scopes. Keep these cases separate:

1. **Direct assignment:** the principal is the target of the assignment and `ViaGroup` is empty. The principal can be a user, an application, or a group.
2. **Access through a group:** `ViaGroup` identifies the directly assigned group from which the row was expanded. Record both paths when the same principal also has a direct assignment.
3. **PIM eligibility:** the principal can activate access; it does not mean access is currently active. `Eligible via group (PIM)` means the principal can activate membership of a group that holds the role. Use the `PIM` tab to distinguish activation of the role from activation of group membership.

### Interpret the PIM tab

- **PIM for Entra roles:** active assignments are linked to PIM instances using the original assignment ID when available. Eligible assignments appear separately with their scope.
- **PIM for Groups:** the script queries groups identified as **directly assigned**. `RoleAssignmentType` shows how the group is assigned to the role. `GroupAccess` distinguishes `Member` from `Owner`; ownership does not confer membership. If a group is assigned to several roles, the observations appear for each link.
- **Coverage:** `not verified` indicates a failed query or missing context; `not requested` indicates a skipped query. `No current instances observed` does not mean the group was never onboarded to PIM or has no PIM policies. The report does not inventory activation history or eligibility of groups nested inside an assigned group.

### Verify outside the report

- **Entra:** `Active (no linked PIM instance)` and `Active (PIM not verified)` do not prove an assignment is permanent. Confirm its duration before removing or migrating it.
- **Defender:** check which workloads enforce Unified RBAC and review access granted through Entra or other applicable models. `All` is a fallback label when the source does not return scope IDs, not proof of unrestricted access.
- **Purview and Exchange:** confirm whether a `Likely custom` role group is really custom, member-specific scopes and expirations, and the roles needed for the operations in question. The fixed `Organization` label is not proof of organization-wide access. Check whether an Entra grant overrides a narrower assignment.
- **Groups:** failed expansion or unresolved objects do not mean the group is empty. Check group type and membership at the source before removing access or migrating the group to PIM.

## Turn findings into an access review

1. **Record the baseline.** Keep the collection date, tenant, verified workloads, and which sources were incomplete. Do not equate missing data with missing access.
2. **Start with high-impact grants.** Prioritize broad administrative access, the ability to grant privileges, access to sensitive content, and custom roles without a known owner. Validate findings with the service owner.
3. **Distinguish duplicate access from distinct grants.** The same role may appear with different scopes. Confirm the role, principal, path, scope, and duration before calling an assignment redundant.
4. **Record a decision per grant.** Use decisions such as `Keep`, `Remove`, `Reduce scope`, `Migrate to role PIM`, `Evaluate PIM for Groups`, or `Exception`. Record the owner, rationale, and evidence. Missing evidence is not authorization to remove access.
5. **Pilot the change and collect again.** Compare against the baseline and verify in the portal that the change preserved only the approved access.

| Review field | What to record |
|---|---|
| Workload and role | Role or role group, stable ID when available, built-in/custom/unknown classification, and associated roles. |
| Principal and access path | Assignment target, who can exercise the access, and all direct or group-based paths. |
| Scope and duration | Confirmed scope and whether access is permanently active, temporarily active, eligible, or unverified. |
| Decision and evidence | Proposed action, rationale, owner, portal checks, and pilot outcome. |

## Choose a PIM model

| Scenario | Recommended approach |
|---|---|
| Entra role assignment supported by PIM | Use eligibility on the role at the narrowest necessary scope. For team-managed access, consider assigning the role as eligible to a role-assignable group with active members. |
| Defender role or Purview role group without native PIM for that assignment | Consider **PIM for Groups** if the workload supports a compatible group. The group retains the grant and people become eligible for membership. Validate group compatibility, propagation, and revocation in the target service. |
| Nonhuman identity, emergency access account, or incompatible group | Treat it as an exception with its own owner and controls. Do not automatically migrate it to the user activation flow. |

Dynamic groups and groups synchronized from on-premises are not eligible for PIM for Groups. Do not assume every group type accepted by Entra is accepted by the target workload. For team-managed **Entra roles** that grant administrative access to Purview, Exchange, or SharePoint, review Microsoft's guidance on activating the **role** rather than group membership.

**Pilot:** Choose a test operation and an account without any equivalent grant. Verify that the operation fails before activation, succeeds during the approved window, and fails again after expiration and propagation. Record times and results. Replace standing grants only after confirming that the approved scope was preserved.

## Protect report data

Share the code and this guide, **not real tenant reports**. The included [`.gitignore`](./.gitignore) excludes the default report names, certificates, and private keys as a safety net, but it cannot protect renamed, force-added, or already tracked files. Do not publish HTML, XLSX, CSV, environment screenshots, group inventories, identities, tenant IDs, certificates, or secrets. Use synthetic data for public examples and review staged files before committing. Store real reports in a restricted location and follow your organization's retention policy.

## References

- [Microsoft Entra: PIM API concepts](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-apis)
- [Microsoft Entra: PIM for Groups and activation models](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/concept-pim-for-groups)
- [Microsoft Entra: plan a PIM deployment](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-deployment-plan)
- [Microsoft Defender XDR: activate Unified RBAC by workload](https://learn.microsoft.com/en-us/defender-xdr/activate-defender-rbac)
- [Microsoft Graph: Defender Unified RBAC assignments](https://learn.microsoft.com/en-us/graph/api/rbacapplicationmultiple-list-roleassignments?view=graph-rest-beta)
- [Microsoft Purview: permissions and role groups](https://learn.microsoft.com/en-us/purview/purview-permissions)
