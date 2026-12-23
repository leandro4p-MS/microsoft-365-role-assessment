<#
.SYNOPSIS
    Inventories administrative permissions (RBAC) in Microsoft Entra ID, Microsoft Defender XDR, Microsoft Intune,
    Exchange Online, and Microsoft Purview.

.DESCRIPTION
    Collects the following data:
      - Entra ID: built-in and custom directory roles, allowed resource actions, active and eligible
        assignments, PIM activation status where available, and scope.
      - Defender: Defender XDR Unified RBAC (Graph beta /roleManagement/defender) role definitions,
        permissions, assignments, members, and scope IDs.
      - Intune: role definitions, permissions, assignments, admin groups, and scope groups.
      - Exchange Online: role groups, management roles, role entries (cmdlets), and members.
      - Purview: Security & Compliance role groups, their roles, and members from Get-RoleGroup
        and Get-RoleGroupMember. These also appear as Email & collaboration roles in Defender.

    The script uses Microsoft Graph to expand assigned groups into transitive members, including members who are
    only eligible through PIM for Groups. The role overview shows, per role, the PIM model (by role, by group,
    both, or none observed), standing access, activation rules, and collection gaps.

    Output in -OutputPath:
      - RolePermissionsReport_<timestamp>.html (searchable report)
      - RolePermissionsReport_<timestamp>.xlsx (Summary, RoleOverview, RoleGroups_Roles, Members, ByUser, PIM,
        GroupPimPolicies, GroupOwners, Warnings). If ImportExcel is not installed, the script exports CSV files.

.REQUIREMENTS
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
    Install-Module ExchangeOnlineManagement        -Scope CurrentUser   (Exchange and Purview)
    Install-Module ImportExcel                     -Scope CurrentUser   (Excel)

    Microsoft Graph permissions (delegated or application):
      RoleManagement.Read.Directory, RoleEligibilitySchedule.Read.Directory, RoleAssignmentSchedule.Read.Directory,
      RoleManagement.Read.Defender, Directory.Read.All
      DeviceManagementRBAC.Read.All (Intune)
      PrivilegedEligibilitySchedule.Read.AzureADGroup, PrivilegedAssignmentSchedule.Read.AzureADGroup, and
      RoleManagementPolicy.Read.AzureADGroup (PIM for Groups; not requested with -SkipGroupPim).
    Exchange and Purview: an account authorized to read role groups and their members.
    PIM data requires applicable licensing and read access. Failed queries are reported as warnings.

.EXAMPLE
    .\Get-M365RolePermissionsReport.ps1

.EXAMPLE
    # Portuguese report without the language question
    .\Get-M365RolePermissionsReport.ps1 -Language pt

.EXAMPLE
    .\Get-M365RolePermissionsReport.ps1 -Workloads Entra,Purview -OutputPath C:\Reports -OnlyAssignedRoles

.EXAMPLE
    # App-only (certificate)
    .\Get-M365RolePermissionsReport.ps1 -TenantId <tenantId> -ClientId <appId> -CertificateThumbprint <thumb> -Organization contoso.onmicrosoft.com
#>
[CmdletBinding()]
param(
    [ValidateSet('Entra', 'Defender', 'Intune', 'Exchange', 'Purview')]
    [string[]]$Workloads = @('Entra', 'Defender', 'Intune', 'Exchange', 'Purview'),

    [string]$OutputPath = (Get-Location).Path,

    # Kept for compatibility: roles and role groups without members are now included by default
    [switch]$IncludeEmptyRoles,

    # Omits roles and role groups without members
    [switch]$OnlyAssignedRoles,

    # Do not expand members of assigned groups
    [switch]$SkipGroupExpansion,
    [switch]$SkipGroupPim,
    [switch]$UseDeviceCode,

    # App-only authentication (optional)
    [string]$TenantId,
    [string]$ClientId,
    [string]$CertificateThumbprint,
    # .onmicrosoft.com domain required for Exchange and Purview app-only authentication
    [string]$Organization,

    # UPN for interactive Exchange and Purview sign-in (optional)
    [string]$UserPrincipalName,

    # Report language. When omitted, interactive runs ask and unattended runs use English.
    [ValidateSet('en', 'pt')][string]$Language
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Off

#region ---------- Language ----------
function Select-ReportLanguage([string]$Requested, [bool]$Unattended) {
    if ($Requested) { return $Requested.ToLowerInvariant() }
    if ($Unattended -or -not [Environment]::UserInteractive -or [Console]::IsInputRedirected) { return 'en' }
    Write-Host ''
    Write-Host 'Idioma do relatorio / Report language:' -ForegroundColor Cyan
    Write-Host '  [1] Portugues'
    Write-Host '  [2] English'
    while ($true) {
        try { $answer = "$(Read-Host '1/2 (Enter = 2)')".Trim() } catch { return 'en' }
        if ($answer -in @('1', 'pt')) { return 'pt' }
        if ($answer -in @('', '2', 'en')) { return 'en' }
    }
}
$Language = Select-ReportLanguage $Language ([bool]($ClientId -or $CertificateThumbprint))

# Data stays in English internally; Portuguese is applied to displayed text and output.
$PtHeaders = @{
    Workload = 'Serviço'; RoleGroup = 'Função / Grupo'; RoleGroupDescription = 'Descrição do grupo'; Role = 'Função'
    RoleDescription = 'Descrição da função'; IsBuiltIn = 'Função nativa'; Classification = 'Classificação'
    PermissionCount = 'Qtd. permissões'; Permissions = 'Permissões'; Privileged = 'Privilegiada'; PimModel = 'Modelo PIM'
    StandingPrincipals = 'Acesso permanente'; EligiblePrincipals = 'Elegíveis'; ActivatedNow = 'Ativados agora'
    AssignedGroups = 'Grupos atribuídos'; GroupOwners = 'Owners de grupos'; ActivationMFA = 'MFA na ativação'
    ActivationApproval = 'Aprovação na ativação'; ActivationMaxDuration = 'Duração máxima'
    GroupActivationRules = 'Regras de ativação dos grupos'; Coverage = 'Cobertura'; RoleGroups = 'Funções / Grupos'
    Roles = 'Funções'; Custom = 'Customizadas'; Assignments = 'Atribuições'; UniqueUsers = 'Usuários únicos'
    ServicePrincipals = 'Service principals'; EligibleAssignments = 'Atribuições elegíveis'
    AssignmentType = 'Tipo de atribuição'; AssignmentName = 'Nome da atribuição'; Scope = 'Escopo'
    MemberDisplayName = 'Nome'; MemberUPN = 'UPN / Identificador'; MemberType = 'Tipo'; AccountFlags = 'Situação da conta'
    ViaGroup = 'Via grupo'; ViaGroupId = 'ID do grupo de origem'; MemberId = 'ID do membro'
    TotalAssignments = 'Total de atribuições'; RoleAssignmentType = 'Atribuição da função'; AccessPath = 'Caminho de acesso'
    Group = 'Grupo'; GroupId = 'ID do grupo'; Status = 'Situação'; GroupAccess = 'Acesso no grupo'; Principal = 'Principal'
    PrincipalId = 'ID do principal'; StartDateTime = 'Início'; EndDateTime = 'Fim'; MFA = 'MFA'; Approval = 'Aprovação'
    Justification = 'Justificativa'; MaxDuration = 'Duração máxima'; OwnerDisplayName = 'Owner'; OwnerUPN = 'UPN do owner'
    OwnerType = 'Tipo do owner'; OwnerId = 'ID do owner'; Step = 'Etapa'; Message = 'Mensagem'; Info = 'Informação'
}
# Columns with fixed values, the only ones whose values are translated
$EnumColumns = @('IsBuiltIn', 'Classification', 'Privileged', 'PimModel', 'ActivationMFA', 'ActivationApproval',
    'AssignmentType', 'RoleAssignmentType', 'Status', 'AccessPath', 'GroupAccess', 'MFA', 'Approval', 'Justification')
$PtValues = @{
    'True' = 'Sim'; 'False' = 'Não'; 'Yes' = 'Sim'; 'No' = 'Não'; 'Authentication context' = 'Contexto de autenticação'
    'Built-in' = 'Nativa'; 'Custom' = 'Customizada'; 'Built-in (name match)' = 'Nativa (pelo nome)'
    'Likely custom (name match)' = 'Provável customizada (pelo nome)'; 'Not verified' = 'Não verificado'
    'By role' = 'Por função'; 'By group' = 'Por grupo'; 'By role and by group' = 'Por função e por grupo'
    'No PIM observed' = 'Sem PIM observado'; 'No assignments' = 'Sem atribuições'
    'Active (PIM not verified)' = 'Ativa (PIM não verificado)'; 'Active (PIM activated)' = 'Ativa (ativada via PIM)'
    'Active (time-limited assignment)' = 'Ativa (atribuição temporária)'
    'Active (no end date reported)' = 'Ativa (sem data de término)'
    'Active (no linked PIM instance)' = 'Ativa (sem instância PIM vinculada)'; 'Active (assigned)' = 'Ativa (atribuída)'
    'Active (unknown assignment type)' = 'Ativa (tipo de atribuição desconhecido)'; 'Eligible' = 'Elegível'
    'Eligible (PIM)' = 'Elegível (PIM)'; 'Unified RBAC assignment' = 'Atribuição RBAC unificado'
    'Intune role assignment' = 'Atribuição de função do Intune'; 'Role group member' = 'Membro do grupo de funções'
    'Eligible (role and group via PIM)' = 'Elegível (função e grupo via PIM)'
    'Eligible via group (PIM)' = 'Elegível via grupo (PIM)'
    'Active via group (PIM activated)' = 'Ativa via grupo (ativada via PIM)'
    'PIM for Entra roles' = 'PIM para funções do Entra'; 'PIM for Groups' = 'PIM para Grupos'
    'Member' = 'Membro'; 'Owner' = 'Owner'
    'Eligibility: no current instances observed' = 'Elegibilidade: nenhuma instância atual'
    'Eligibility: not verified (query failed)' = 'Elegibilidade: não verificada (consulta falhou)'
    'Eligibility: not requested' = 'Elegibilidade: não solicitada'
    'Eligibility: not verified (Graph or group ID unavailable)' = 'Elegibilidade: não verificada (Graph ou ID do grupo indisponível)'
    'Eligibility: not verified (query failed).' = 'Elegibilidade: não verificada (consulta falhou)'
    'Active assignment: not requested' = 'Atribuição ativa: não solicitada'
    'Active assignment: no current instances observed' = 'Atribuição ativa: nenhuma instância atual'
    'Active assignment: not verified (Graph or group ID unavailable)' = 'Atribuição ativa: não verificada (Graph ou ID do grupo indisponível)'
    'Active assignment: not verified (query failed)' = 'Atribuição ativa: não verificada (consulta falhou)'
}
$PtText = @{
    '(object deleted or not found)' = '(objeto excluído ou não encontrado)'; '(no roles)' = '(sem funções)'
    'Tenant (/)' = 'Tenant (/)'; 'Admin Unit: {0}' = 'Unidade administrativa: {0}'; 'App: {0}' = 'Aplicativo: {0}'
    'Organization' = 'Organização'; 'All' = 'Todos'; 'Not returned' = 'Não informado'; 'Scope groups: {0}' = 'Grupos de escopo: {0}'
    'Guest' = 'Convidado'; 'Disabled' = 'Desativada'; 'Synced from on-premises' = 'Sincronizada do AD local'
    'Not verified' = 'Não verificado'; 'Privileged' = 'Privilegiada'; 'Custom' = 'Customizada'; 'Eligible' = 'Elegível'
    'Activated' = 'Ativado'; 'via {0}' = 'via {0}'
    'assignments not verified' = 'atribuições não verificadas'; 'members not verified' = 'membros não verificados'
    'role eligibility not verified' = 'elegibilidade de função não verificada'
    'activation status not verified' = 'status de ativação não verificado'
    'group members not expanded' = 'membros dos grupos não expandidos'
    'group without Entra ID not expanded' = 'grupo sem ID no Entra não expandido'
    'group expansion failed' = 'falha ao expandir grupo'; 'PIM for Groups not verified' = 'PIM para Grupos não verificado'
    'No gaps recorded' = 'Sem lacunas registradas'; '{0}: MFA={1}, Approval={2}, Max={3}' = '{0}: MFA={1}, Aprovação={2}, Máx={3}'
    'Group expansion' = 'Expansão de grupo'; 'Activation rules' = 'Regras de ativação'; 'Eligibility' = 'Elegibilidade'
    'Active assignment' = 'Atribuição ativa'; 'Resolve identities' = 'Resolver identidades'; 'Owners' = 'Owners'
    'Account status' = 'Situação das contas'; 'Tenant check' = 'Validação de tenant'; 'PIM activations' = 'Ativações PIM'
    'PIM eligibility' = 'Elegibilidade PIM'; 'Privileged roles' = 'Funções privilegiadas'
    'PIM activation rules' = 'Regras de ativação PIM'; 'Unified RBAC' = 'RBAC unificado'
    'Role definitions' = 'Definições de funções'; 'Role assignments' = 'Atribuições de funções'
    'Role descriptions' = 'Descrições de funções'; 'Members' = 'Membros'; 'Role entries' = 'Permissões da função'
    'Excel' = 'Excel'; 'Connection' = 'Conexão'; 'Collection' = 'Coleta'
    'Group {0}: {1}' = 'Grupo {0}: {1}'
    'PIM for Groups' = 'PIM para Grupos'; 'Groups' = 'Grupos'; 'Accounts' = 'Contas'; 'Report' = 'Relatório'
    'Could not verify that this connection and Graph use the same tenant.' = 'Não foi possível confirmar que esta conexão e o Graph usam o mesmo tenant.'
    'Skipped: connected to tenant {0}, but Graph uses {1}.' = 'Ignorado: conectado ao tenant {0}, mas o Graph usa {1}.'
    'Could not identify PIM activations: {0}' = 'Não foi possível identificar ativações PIM: {0}'
    'Could not read eligible assignments. Check PIM licensing and RoleEligibilitySchedule.Read.Directory: {0}' = 'Não foi possível ler as atribuições elegíveis. Verifique o licenciamento do PIM e RoleEligibilitySchedule.Read.Directory: {0}'
    'Could not read /roleManagement/defender. Check Unified RBAC activation and RoleManagement.Read.Defender: {0}' = 'Não foi possível ler /roleManagement/defender. Verifique a ativação do RBAC unificado e RoleManagement.Read.Defender: {0}'
    'Defender XDR Unified RBAC returned no roles. Check whether custom roles exist and whether Unified RBAC is active. Email & collaboration roles appear in the Purview tab.' = 'O RBAC unificado do Defender XDR não retornou funções. Verifique se existem funções customizadas e se o RBAC unificado está ativo. As funções de Email e colaboração aparecem na aba Purview.'
    'Check Intune licensing and DeviceManagementRBAC.Read.All: {0}' = 'Verifique o licenciamento do Intune e DeviceManagementRBAC.Read.All: {0}'
    'ImportExcel module not found. Exporting CSVs. To enable Excel output, run: Install-Module ImportExcel -Scope CurrentUser' = 'Módulo ImportExcel não encontrado. Exportando CSVs. Para gerar Excel, execute: Install-Module ImportExcel -Scope CurrentUser'
    'Administrative Permissions Report' = 'Relatório de Permissões Administrativas'; 'Generated' = 'Gerado em'
    'Workloads' = 'Serviços'; 'Role groups / roles' = 'Funções / grupos'; 'Assignments' = 'Atribuições'
    'Unique users' = 'Usuários únicos'; 'Assigned groups' = 'Grupos atribuídos'; 'Service principals' = 'Service principals'
    'Eligible (PIM)' = 'Elegíveis (PIM)'; 'Search role group, role, user, or UPN...' = 'Buscar grupo de funções, função, usuário ou UPN...'
    'Role overview' = 'Visão por função'; 'By user' = 'Por usuário'; 'Group PIM rules' = 'Regras PIM de grupos'
    'Group owners' = 'Owners de grupos'; 'Warnings' = 'Avisos'; 'PIM' = 'PIM'
    'One row per role or role group. PIM model reflects observed eligibility or activation; standing access counts users and service principals with access that does not require activation. Check coverage before drawing conclusions.' = 'Uma linha por função ou grupo de funções. O modelo PIM reflete elegibilidade ou ativação observada; o acesso permanente conta usuários e service principals com acesso que não exige ativação. Verifique a cobertura antes de tirar conclusões.'
    'Security & Compliance role groups also appear as Email & collaboration roles in the Microsoft Defender portal.' = 'Os grupos de funções do Security & Compliance também aparecem como funções de Email e colaboração no portal do Microsoft Defender.'
    'No data collected.' = 'Nenhum dado coletado.'; '{0} role(s)' = '{0} função(ões)'; '{0} direct member(s)' = '{0} membro(s) direto(s)'
    '{0} via group' = '{0} via grupo'; 'Description' = 'Descrição'; 'Built-in role' = 'Função nativa'; 'Permissions' = 'Permissões'
    '{0} action(s)' = '{0} ação(ões)'; 'Name' = 'Nome'; 'UPN / Identifier' = 'UPN / Identificador'; 'Type' = 'Tipo'
    'Account' = 'Conta'; 'Via group' = 'Via grupo'; 'Assignment' = 'Atribuição'; 'Assignment name' = 'Nome da atribuição'
    'Scope' = 'Escopo'; 'Role' = 'Função'; 'No members.' = 'Sem membros.'
    'Current instances from the sources queried. Eligibility is not active access, and group ownership is not membership. No observed instances does not mean PIM is not configured.' = 'Instâncias atuais das fontes consultadas. Elegibilidade não é acesso ativo, e ser owner de um grupo não é ser membro. Nenhuma instância observada não significa que o PIM não está configurado.'
    'Activation rules of PIM for Groups, read for groups with observed eligibility or activation. Entra role activation rules are in the role overview.' = 'Regras de ativação do PIM para Grupos, lidas para grupos com elegibilidade ou ativação observada. As regras das funções do Entra estão na visão por função.'
    'Direct owners of groups that hold a role. Owners can manage membership, so they can grant themselves the role.' = 'Owners diretos dos grupos que possuem uma função. Os owners gerenciam os membros e, por isso, podem conceder a função a si mesmos.'
    'No rows collected. Check the Warnings tab for collection failures.' = 'Nenhum registro coletado. Verifique falhas de coleta na aba Avisos.'
    'No data' = 'Sem dados'
}
# Worksheet names and CSV suffixes (ASCII, without spaces)
$PtSheetNames = @{
    Summary = 'Resumo'; RoleOverview = 'VisaoPorFuncao'; RoleGroups_Roles = 'Funcoes'; Members = 'Membros'
    ByUser = 'PorUsuario'; PIM = 'PIM'; GroupPimPolicies = 'RegrasPIMGrupos'; GroupOwners = 'OwnersGrupos'; Warnings = 'Avisos'
}

# Translates a text or a sentence with {0}, {1} placeholders
function T([string]$Text) {
    if ($Language -eq 'pt' -and $PtText.ContainsKey($Text)) { $Text = $PtText[$Text] }
    if ($args.Count) { return ($Text -f $args) }
    return $Text
}

# Translates the value of a fixed-value column
function V([string]$Column, $Value) {
    if ($Language -eq 'pt' -and $EnumColumns -contains $Column -and $PtValues.ContainsKey("$Value")) { return $PtValues["$Value"] }
    return $Value
}

function Get-ColumnName([string]$Name) {
    if ($Language -eq 'pt' -and $PtHeaders.ContainsKey($Name)) { return $PtHeaders[$Name] }
    return $Name
}

function ConvertTo-OutputRows($Rows) {
    foreach ($row in $Rows) {
        if ($Language -ne 'pt') { $row; continue }
        $copy = [ordered]@{}
        foreach ($p in $row.PSObject.Properties) { $copy[(Get-ColumnName $p.Name)] = V $p.Name $p.Value }
        [pscustomobject]$copy
    }
}
#endregion

#region ---------- State ----------
$script:RoleRows      = New-Object System.Collections.Generic.List[object]
$script:MemberRows    = New-Object System.Collections.Generic.List[object]
$script:Issues        = New-Object System.Collections.Generic.List[object]
$script:PimRows       = New-Object System.Collections.Generic.List[object]
$script:PrincipalById = @{}
$script:GroupMembers  = @{}
$script:AuNames       = @{}
$script:GraphReady    = $false
$script:OwnerRows     = New-Object System.Collections.Generic.List[object]
$script:GroupPolicyRows = New-Object System.Collections.Generic.List[object]
$script:Classification  = @{}   # "Workload|RoleGroup" -> built-in / custom
$script:Privileged      = @{}   # "Workload|RoleGroup" -> Yes / No / Not verified
$script:Unverified      = @{}   # "Workload|RoleGroup" -> reason the members are incomplete
$script:FailedGroups    = @{}   # group id -> expansion failed
$script:GroupPimState   = @{}   # group id -> HasPim / Verified
$script:RolePolicy      = @{}   # Entra role name -> activation rules
$script:EligibilityRead = $true
$MaxCellLength        = 32000
$ExchangePrefix       = 'Xch'

# Default role group names, used to tell built-in from likely custom. Sources:
# learn.microsoft.com/defender-office-365/scc-permissions and /exchange/permissions-exo/permissions-exo
$DefaultPurviewRoleGroups = @(
    'AI Administrators', 'Attack Simulator Administrators', 'Attack Simulator Payload Authors', 'Audit Manager',
    'Audit Reader', 'Billing Administrator', 'Communication Compliance', 'Communication Compliance Administrators',
    'Communication Compliance Analysts', 'Communication Compliance Investigators', 'Communication Compliance Viewers',
    'Compliance Administrator', 'Compliance Data Administrator', 'Compliance Manager Administrators',
    'Compliance Manager Assessors', 'Compliance Manager Contributors', 'Compliance Manager Readers',
    'Content Explorer Content Viewer', 'Content Explorer List Viewer', 'Data Catalog Curators',
    'Data Classification Contributors', 'Data Estate Insights Admins', 'Data Estate Insights Readers',
    'Data Governance', 'Data Investigator', 'Data Security AI Admins', 'Data Security AI Content Viewers',
    'Data Security AI Viewers', 'Data Security DLP Triage Agent', 'Data Security DSPM Posture Agent',
    'Data Security Investigation Admins', 'Data Security Investigation Investigators',
    'Data Security Investigation Reviewers', 'Data Security IRM Triage Agent', 'Data Security Management',
    'Data Security Viewers', 'Data Source Administrators', 'eDiscovery Manager', 'Exact Data Match Upload Admins',
    'Global Reader', 'Information Protection', 'Information Protection ABAC Attribute Assignment Administrators',
    'Information Protection ABAC Attribute Assignment Readers',
    'Information Protection ABAC Attribute Definition Administrators',
    'Information Protection ABAC Attribute Definition Readers', 'Information Protection ABAC Policy Administrators',
    'Information Protection ABAC Policy Readers', 'Information Protection Admins', 'Information Protection Analysts',
    'Information Protection Investigators', 'Information Protection Readers', 'Insider Risk Management',
    'Insider Risk Management Admins', 'Insider Risk Management Analysts', 'Insider Risk Management Approvers',
    'Insider Risk Management Auditors', 'Insider Risk Management Investigators',
    'Insider Risk Management Session Approvers', 'IRM Contributors', 'Knowledge Administrators',
    'MailFlow Administrator', 'Organization Management', 'Privacy Management', 'Privacy Management Administrators',
    'Privacy Management Analysts', 'Privacy Management Contributors', 'Privacy Management Investigators',
    'Privacy Management Viewers', 'Purview Administrators', 'Purview Agent Management',
    'Purview Consumption Management', 'Quarantine Administrator', 'Records Management', 'Reviewer',
    'Security Administrator', 'Security Operator', 'Security Reader', 'Service Assurance User',
    'Subject Rights Request Administrators', 'Subject Rights Request Approvers', 'Supervisory Review'
)
$DefaultExchangeRoleGroups = @(
    'Communication Compliance', 'Communication Compliance Administrators', 'Compliance Administrator',
    'Compliance Management', 'Discovery Management', 'Help Desk', 'Hygiene Management', 'Information Protection',
    'Information Protection Admins', 'Information Protection Analysts', 'Information Protection Investigators',
    'Information Protection Readers', 'Insider Risk Management', 'Insider Risk Management Admins',
    'Insider Risk Management Investigators', 'Organization Management', 'Privacy Management',
    'Privacy Management Administrators', 'Privacy Management Investigators', 'Recipient Management',
    'Records Management', 'Security Administrator', 'Security Operator', 'Security Reader',
    'View-Only Organization Management'
)
#endregion

#region ---------- Helpers ----------
function Write-Step([string]$Message) { Write-Host "[$(Get-Date -Format HH:mm:ss)] $Message" -ForegroundColor Cyan }

function Add-Issue([string]$Workload, [string]$Step, [string]$Message) {
    $Step = T $Step
    $Workload = T $Workload
    Write-Warning "[$Workload] $Step - $Message"
    $script:Issues.Add([pscustomobject]@{ Workload = $Workload; Step = $Step; Message = $Message })
}

function Limit-Text([string]$Text) {
    if ($Text -and $Text.Length -gt $MaxCellLength) { return $Text.Substring(0, $MaxCellLength) + ' ...(truncated)' }
    return $Text
}

function Get-LeafName([string]$Identity) {
    if (-not $Identity) { return $Identity }
    return ($Identity -split '[\\/]')[-1]
}

function Invoke-GraphPaged([string]$Uri) {
    $items = New-Object System.Collections.Generic.List[object]
    while ($Uri) {
        $resp = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject
        if ($resp.value) { foreach ($v in $resp.value) { $items.Add($v) } }
        $Uri = $resp.'@odata.nextLink'
    }
    return , $items
}

function Convert-GraphType([string]$ODataType) {
    switch -Wildcard ($ODataType) {
        '*user'             { 'User' }
        '*group'            { 'Group' }
        '*servicePrincipal' { 'ServicePrincipal' }
        '*device'           { 'Device' }
        default             { if ($ODataType) { $ODataType -replace '#microsoft.graph.', '' } else { 'Unknown' } }
    }
}

function New-PrincipalObject($o) {
    [pscustomobject]@{
        Id          = $o.id
        DisplayName = $o.displayName
        UPN         = $(if ($o.userPrincipalName) { $o.userPrincipalName } elseif ($o.appId) { "appId:$($o.appId)" } else { $o.mail })
        Type        = Convert-GraphType $o.'@odata.type'
    }
}

function Resolve-Principals([string[]]$Ids) {
    $pending = @($Ids | Where-Object { $_ -and -not $script:PrincipalById.ContainsKey($_) } | Select-Object -Unique)
    for ($i = 0; $i -lt $pending.Count; $i += 1000) {
        $chunk = $pending[$i..([Math]::Min($i + 999, $pending.Count - 1))]
        $body = @{ ids = @($chunk); types = @('user', 'group', 'servicePrincipal', 'device') } | ConvertTo-Json -Depth 3
        $resp = Invoke-MgGraphRequest -Method POST -Uri 'v1.0/directoryObjects/getByIds' -Body $body -ContentType 'application/json' -OutputType PSObject
        foreach ($o in $resp.value) { $script:PrincipalById[$o.id] = New-PrincipalObject $o }
    }
    foreach ($id in $pending) {
        if (-not $script:PrincipalById.ContainsKey($id)) {
            $script:PrincipalById[$id] = [pscustomobject]@{ Id = $id; DisplayName = (T '(object deleted or not found)'); UPN = ''; Type = 'Unknown' }
        }
    }
}

function Get-GroupTransitiveMembers([string]$GroupId, [string]$Workload) {
    if ($script:GroupMembers.ContainsKey($GroupId)) { return $script:GroupMembers[$GroupId] }
    $members = @()
    try {
        $raw = Invoke-GraphPaged "v1.0/groups/$GroupId/transitiveMembers?`$select=id,displayName,userPrincipalName,mail,appId&`$top=999"
        $members = @($raw | Where-Object { $_.'@odata.type' -notlike '*group' } | ForEach-Object { New-PrincipalObject $_ })
    }
    catch {
        $script:FailedGroups[$GroupId] = $true
        Add-Issue $Workload 'Group expansion' (T 'Group {0}: {1}' $GroupId $_.Exception.Message)
    }
    $script:GroupMembers[$GroupId] = $members
    return $members
}

function Get-AuName([string]$AuId) {
    if (-not $script:AuNames.ContainsKey($AuId)) {
        try { $script:AuNames[$AuId] = (Invoke-MgGraphRequest -Method GET -Uri "v1.0/directory/administrativeUnits/$AuId`?`$select=displayName" -OutputType PSObject).displayName }
        catch { $script:AuNames[$AuId] = $AuId }
    }
    return $script:AuNames[$AuId]
}

function Format-EntraScope([string]$ScopeId) {
    if (-not $ScopeId -or $ScopeId -eq '/') { return (T 'Tenant (/)') }
    if ($ScopeId -match '^/administrativeUnits/(.+)$') { return (T 'Admin Unit: {0}' (Get-AuName $Matches[1])) }
    return $ScopeId
}

function New-MemberRow($Base, $Principal, [string]$AssignmentType, [string]$ViaGroup, [string]$ViaGroupId) {
    $script:MemberRows.Add([pscustomobject]([ordered]@{
                Workload          = $Base.Workload
                RoleGroup         = $Base.RoleGroup
                Classification    = ''
                Roles             = $Base.Roles
                AssignmentType    = $AssignmentType
                AssignmentName    = $Base.AssignmentName
                Scope             = $Base.Scope
                MemberDisplayName = $Principal.DisplayName
                MemberUPN         = $Principal.UPN
                MemberType        = $Principal.Type
                AccountFlags      = ''
                ViaGroup          = $ViaGroup
                ViaGroupId        = $ViaGroupId
                MemberId          = $Principal.Id
            }))
}

# Retain the direct assignment alongside any expanded group members.
function Add-MemberRows {
    param($Base, $Principal)
    New-MemberRow $Base $Principal $Base.AssignmentType '' ''
    if ($Principal.Type -eq 'Group' -and $Principal.Id -and -not $SkipGroupExpansion -and $script:GraphReady) {
        foreach ($m in (Get-GroupTransitiveMembers $Principal.Id $Base.Workload)) {
            New-MemberRow $Base $m $Base.AssignmentType $Principal.DisplayName $Principal.Id
        }
    }
}

function Add-RoleRow($Workload, $RoleGroup, $RoleGroupDescription, $Role, $RoleDescription, $IsBuiltIn, [string[]]$Permissions, [string]$Classification) {
    $perms = @($Permissions | Where-Object { $_ } | Sort-Object -Unique)
    if (-not $Classification) {
        $Classification = if ($IsBuiltIn -eq $true) { 'Built-in' } elseif ($IsBuiltIn -eq $false) { 'Custom' } else { 'Not verified' }
    }
    $script:Classification["$Workload|$RoleGroup"] = $Classification
    $script:RoleRows.Add([pscustomobject]([ordered]@{
                Workload             = $Workload
                RoleGroup            = $RoleGroup
                RoleGroupDescription = $RoleGroupDescription
                Role                 = $Role
                RoleDescription      = $RoleDescription
                IsBuiltIn            = $IsBuiltIn
                Classification       = $Classification
                PermissionCount      = $perms.Count
                Permissions          = Limit-Text ($perms -join '; ')
            }))
}

function Add-PimRow {
    param($Context, [string]$Path, [string]$State, $Instance, [string]$PrincipalId)
    if (-not $PrincipalId -and $Instance) { $PrincipalId = $Instance.principalId }
    $principal = if ($PrincipalId) { $script:PrincipalById[$PrincipalId] }
    $access = switch ($Instance.accessId) {
        'member' { 'Member' }
        'owner'  { 'Owner' }
        default  { $Instance.accessId }
    }
    $script:PimRows.Add([pscustomobject][ordered]@{
        Workload        = $Context.Workload
        RoleGroup       = $Context.RoleGroup
        Classification  = $script:Classification["$($Context.Workload)|$($Context.RoleGroup)"]
        Scope           = $Context.Scope
        AssignmentName  = $Context.AssignmentName
        RoleAssignmentType = $Context.AssignmentType
        AccessPath      = $Path
        Group           = $Context.Group
        GroupId         = $Context.GroupId
        Status          = $State
        GroupAccess     = $access
        Principal       = $principal.DisplayName
        PrincipalId     = $PrincipalId
        StartDateTime   = $Instance.startDateTime
        EndDateTime     = $Instance.endDateTime
    })
}

function ConvertTo-ActivationRules($Policy) {
    $rules = @{}
    foreach ($r in @($Policy.rules)) { if ($r.id) { $rules[$r.id] = $r } }
    $enabled = @($rules['Enablement_EndUser_Assignment'].enabledRules)
    [pscustomobject]@{
        MFA           = $(if ($enabled -contains 'MultiFactorAuthentication') { 'Yes' } elseif ($rules['AuthenticationContext_EndUser_Assignment'].isEnabled) { 'Authentication context' } else { 'No' })
        Approval      = $(if ($rules['Approval_EndUser_Assignment'].setting.isApprovalRequired) { 'Yes' } else { 'No' })
        Justification = $(if ($enabled -contains 'Justification') { 'Yes' } else { 'No' })
        MaxDuration   = $rules['Expiration_EndUser_Assignment'].maximumDuration
    }
}

function Get-GroupPimPolicy($Link, [string]$GroupId) {
    try {
        $filter = [uri]::EscapeDataString("scopeId eq '$GroupId' and scopeType eq 'Group'")
        $policies = Invoke-GraphPaged "v1.0/policies/roleManagementPolicyAssignments?`$filter=$filter&`$expand=policy(`$expand=rules)"
        foreach ($p in $policies) {
            $rules = ConvertTo-ActivationRules $p.policy
            $script:GroupPolicyRows.Add([pscustomobject][ordered]@{
                    Group = $Link.MemberDisplayName; GroupId = $GroupId; GroupAccess = $p.roleDefinitionId
                    MFA = $rules.MFA; Approval = $rules.Approval; Justification = $rules.Justification; MaxDuration = $rules.MaxDuration
                })
        }
    } catch { Add-Issue 'PIM for Groups' 'Activation rules' (T 'Group {0}: {1}' $GroupId $_.Exception.Message) }
}

function Get-GroupPimData {
    $links = @($script:MemberRows | Where-Object { $_.MemberType -eq 'Group' -and -not $_.ViaGroup })
    $pending = New-Object System.Collections.Generic.List[object]
    $perGroup = @{}
    foreach ($group in ($links | Group-Object MemberId)) {
        $groupId = $group.Name
        $observations = @(
            foreach ($kind in @('eligibilityScheduleInstances', 'assignmentScheduleInstances')) {
                $isEligibility = $kind -eq 'eligibilityScheduleInstances'
                $source = if ($isEligibility) { 'Eligibility' } else { 'Active assignment' }
                if ($SkipGroupPim) {
                    @{ State = "${source}: not requested" }
                    continue
                }
                if (-not $script:GraphReady -or -not $groupId) {
                    @{ State = "${source}: not verified (Graph or group ID unavailable)" }
                    continue
                }
                try {
                    $filter = [uri]::EscapeDataString("groupId eq '$groupId'")
                    $instances = Invoke-GraphPaged "v1.0/identityGovernance/privilegedAccess/group/${kind}?`$filter=$filter"
                    if (-not $instances.Count) { @{ State = "${source}: no current instances observed" } }
                    foreach ($i in $instances) {
                        $state = if ($isEligibility) { 'Eligible' }
                                 elseif ($i.assignmentType -eq 'Activated') { 'Active (PIM activated)' }
                                 elseif ($i.assignmentType -eq 'Assigned') { 'Active (assigned)' }
                                 else { 'Active (unknown assignment type)' }
                        @{ State = $state; Instance = $i }
                    }
                } catch {
                    Add-Issue 'PIM for Groups' $source (T 'Group {0}: {1}' $groupId $_.Exception.Message)
                    @{ State = "${source}: not verified (query failed)" }
                }
            }
        )
        $perGroup[$groupId] = $observations
        $hasPim = @($observations | Where-Object { $_.Instance -and ($_.State -eq 'Eligible' -or $_.State -eq 'Active (PIM activated)') }).Count -gt 0
        $script:GroupPimState[$groupId] = @{
            HasPim   = $hasPim
            Verified = @($observations | Where-Object { $_.State -like '*not verified*' -or $_.State -like '*not requested*' }).Count -eq 0
        }
        if ($hasPim) { Get-GroupPimPolicy $group.Group[0] $groupId }
        foreach ($link in $group.Group) {
            $context = @{
                Workload = $link.Workload; RoleGroup = $link.RoleGroup; Scope = $link.Scope
                AssignmentName = $link.AssignmentName; AssignmentType = $link.AssignmentType
                Group = $link.MemberDisplayName; GroupId = $link.MemberId
            }
            foreach ($o in $observations) {
                $pending.Add(@{ Context = $context; Path = 'PIM for Groups'; State = $o.State; Instance = $o.Instance })
            }
        }
    }
    $ids = @($pending | ForEach-Object { $_.Instance.principalId } | Where-Object { $_ } | Select-Object -Unique)
    try { Resolve-Principals $ids }
    catch { Add-Issue 'PIM for Groups' 'Resolve identities' $_.Exception.Message }
    foreach ($row in $pending) { Add-PimRow @row }
    Add-GroupPimMembers $links $perGroup
}

# Eligible members are not returned by transitiveMembers, so add them from the PIM for Groups instances.
function Add-GroupPimMembers($Links, $PerGroup) {
    foreach ($link in $Links) {
        $groupId = $link.MemberId
        if (-not $groupId -or $SkipGroupExpansion) { continue }
        $members = @($PerGroup[$groupId] | Where-Object { $_.Instance -and $_.Instance.accessId -eq 'member' })

        $activated = @($members | Where-Object { $_.State -eq 'Active (PIM activated)' } | ForEach-Object { $_.Instance.principalId })
        foreach ($row in $script:MemberRows) {
            if ($row.ViaGroupId -eq $groupId -and $activated -contains $row.MemberId -and $row.AssignmentType -notlike 'Eligible*') {
                $row.AssignmentType = 'Active via group (PIM activated)'
            }
        }

        $type = if ($link.AssignmentType -eq 'Eligible (PIM)') { 'Eligible (role and group via PIM)' } else { 'Eligible via group (PIM)' }
        $base = @{ Workload = $link.Workload; RoleGroup = $link.RoleGroup; Roles = $link.Roles; AssignmentName = $link.AssignmentName; Scope = $link.Scope }
        foreach ($o in @($members | Where-Object { $_.State -eq 'Eligible' })) {
            $principal = $script:PrincipalById[$o.Instance.principalId]
            if (-not $principal) { continue }
            $people = if ($principal.Type -eq 'Group') { Get-GroupTransitiveMembers $principal.Id $link.Workload } else { $principal }
            foreach ($person in $people) { New-MemberRow $base $person $type $link.MemberDisplayName $groupId }
        }
    }
}

# Owners can add members to a group, and therefore grant its roles.
function Get-GroupOwnerData {
    if (-not $script:GraphReady) { return }
    $links = @($script:MemberRows | Where-Object { $_.MemberType -eq 'Group' -and -not $_.ViaGroup -and $_.MemberId })
    foreach ($group in ($links | Group-Object MemberId)) {
        try {
            $owners = Invoke-GraphPaged "v1.0/groups/$($group.Name)/owners?`$select=id,displayName,userPrincipalName,mail,appId"
            $owners = @($owners | ForEach-Object { New-PrincipalObject $_ })
        } catch {
            Add-Issue 'Groups' 'Owners' (T 'Group {0}: {1}' $group.Name $_.Exception.Message)
            continue
        }
        foreach ($link in $group.Group) {
            foreach ($o in $owners) {
                $script:OwnerRows.Add([pscustomobject][ordered]@{
                        Workload = $link.Workload; RoleGroup = $link.RoleGroup; Group = $link.MemberDisplayName; GroupId = $link.MemberId
                        OwnerDisplayName = $o.DisplayName; OwnerUPN = $o.UPN; OwnerType = $o.Type; AccountFlags = ''; OwnerId = $o.Id
                    })
            }
        }
    }
}

function Set-AccountFlags {
    if (-not $script:GraphReady) { return }
    $ids = @(@($script:MemberRows | Where-Object { $_.MemberType -notin @('Group', 'ServicePrincipal', 'Device') } | ForEach-Object MemberId) +
        @($script:OwnerRows | Where-Object OwnerType -eq 'User' | ForEach-Object OwnerId) |
        Where-Object { $_ -match '^[0-9a-fA-F-]{36}$' } | Select-Object -Unique)
    $flags = @{}
    for ($i = 0; $i -lt $ids.Count; $i += 15) {
        $chunk = @($ids[$i..([Math]::Min($i + 14, $ids.Count - 1))])
        try {
            $filter = [uri]::EscapeDataString("id in ('$($chunk -join "','")')")
            $users = Invoke-GraphPaged "v1.0/users?`$filter=$filter&`$select=id,accountEnabled,userType,onPremisesSyncEnabled"
            foreach ($u in $users) {
                $flags[$u.id] = @(
                    if ($u.userType -eq 'Guest') { T 'Guest' }
                    if ($u.accountEnabled -eq $false) { T 'Disabled' }
                    if ($u.onPremisesSyncEnabled) { T 'Synced from on-premises' }
                ) -join '; '
            }
        } catch {
            Add-Issue 'Accounts' 'Account status' $_.Exception.Message
            foreach ($id in $chunk) { $flags[$id] = T 'Not verified' }
        }
    }
    foreach ($row in $script:MemberRows) { if ($row.MemberId) { $row.AccountFlags = $flags[$row.MemberId] } }
    foreach ($row in $script:OwnerRows) { if ($row.OwnerId) { $row.AccountFlags = $flags[$row.OwnerId] } }
}
#endregion

#region ---------- Connections ----------
function Connect-Graph {
    if (-not (Get-Module -ListAvailable Microsoft.Graph.Authentication)) {
        throw 'Microsoft.Graph.Authentication module not found. Run: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
    }
    Import-Module Microsoft.Graph.Authentication
    $scopes = @('RoleManagement.Read.Directory', 'RoleEligibilitySchedule.Read.Directory', 'RoleAssignmentSchedule.Read.Directory',
        'RoleManagement.Read.Defender', 'Directory.Read.All')
    if ($Workloads -contains 'Intune') { $scopes += 'DeviceManagementRBAC.Read.All' }
    if (-not $SkipGroupPim) {
        $scopes += @('PrivilegedEligibilitySchedule.Read.AzureADGroup', 'PrivilegedAssignmentSchedule.Read.AzureADGroup',
            'RoleManagementPolicy.Read.AzureADGroup')
    }
    # Avoid reusing a context from another tenant through the token cache or Windows WAM.
    try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch {}
    $expectedTenant = $null
    if ($TenantId) {
        $expectedTenant = $TenantId
        if ($TenantId -notmatch '^[0-9a-fA-F-]{36}$') {
            try {
                $issuer = (Invoke-RestMethod "https://login.microsoftonline.com/$TenantId/v2.0/.well-known/openid-configuration").issuer
                $expectedTenant = ($issuer -split '/')[3]
            }
            catch { throw "Could not resolve tenant '$TenantId': $($_.Exception.Message)" }
        }
        if ((Get-Command Set-MgGraphOption -ErrorAction SilentlyContinue) -and (Get-Command Set-MgGraphOption).Parameters.ContainsKey('DisableLoginByWAM')) {
            Set-MgGraphOption -DisableLoginByWAM $true
        }
    }
    if ($ClientId -and $CertificateThumbprint -and $TenantId) {
        Connect-MgGraph -TenantId $expectedTenant -ClientId $ClientId -CertificateThumbprint $CertificateThumbprint -ContextScope Process -NoWelcome
    }
    elseif ($TenantId -and $UseDeviceCode) { Connect-MgGraph -TenantId $expectedTenant -Scopes $scopes -ContextScope Process -UseDeviceCode -NoWelcome }
    elseif ($TenantId) { Connect-MgGraph -TenantId $expectedTenant -Scopes $scopes -ContextScope Process -NoWelcome }
    elseif ($UseDeviceCode) { Connect-MgGraph -Scopes $scopes -ContextScope Process -UseDeviceCode -NoWelcome }
    else { Connect-MgGraph -Scopes $scopes -ContextScope Process -NoWelcome }
    $ctx = Get-MgContext
    if ($expectedTenant -and $ctx.TenantId -ne $expectedTenant) {
        Disconnect-MgGraph | Out-Null
        throw "Graph connected to tenant $($ctx.TenantId), but $expectedTenant was requested. Use an account from the expected tenant."
    }
    Write-Step "Connected to Graph: $($ctx.Account)$($ctx.AppName) | Tenant $($ctx.TenantId)"
    $script:GraphReady = $true
}

function Connect-Purview {
    if (-not (Get-Module -ListAvailable ExchangeOnlineManagement)) {
        throw 'ExchangeOnlineManagement module not found. Run: Install-Module ExchangeOnlineManagement -Scope CurrentUser'
    }
    Import-Module ExchangeOnlineManagement
    if ($ClientId -and $CertificateThumbprint) {
        if (-not $Organization) { throw 'Purview app-only authentication requires -Organization (for example, contoso.onmicrosoft.com).' }
        Connect-IPPSSession -AppId $ClientId -CertificateThumbprint $CertificateThumbprint -Organization $Organization -ShowBanner:$false
    }
    elseif ($UserPrincipalName) { Connect-IPPSSession -UserPrincipalName $UserPrincipalName -ShowBanner:$false }
    else { Connect-IPPSSession -ShowBanner:$false }
    Write-Step 'Connected to Security & Compliance PowerShell.'
}

function Connect-Exchange {
    if (-not (Get-Module -ListAvailable ExchangeOnlineManagement)) {
        throw 'ExchangeOnlineManagement module not found. Run: Install-Module ExchangeOnlineManagement -Scope CurrentUser'
    }
    Import-Module ExchangeOnlineManagement
    # The prefix keeps Exchange cmdlets from colliding with the Security & Compliance ones of the same name.
    $p = @{ Prefix = $ExchangePrefix; ShowBanner = $false }
    if ($ClientId -and $CertificateThumbprint) {
        if (-not $Organization) { throw 'Exchange app-only authentication requires -Organization (for example, contoso.onmicrosoft.com).' }
        $p.AppId = $ClientId; $p.CertificateThumbprint = $CertificateThumbprint; $p.Organization = $Organization
    }
    elseif ($UserPrincipalName) { $p.UserPrincipalName = $UserPrincipalName }
    Connect-ExchangeOnline @p
    Write-Step 'Connected to Exchange Online PowerShell.'
}

# Never mix data from two tenants in one report.
function Test-ServiceTenant([string]$Workload) {
    $connection = $null
    if (Get-Command Get-ConnectionInformation -ErrorAction SilentlyContinue) {
        $connections = @(Get-ConnectionInformation)
        $connection = if ($Workload -eq 'Exchange') { $connections | Where-Object ModulePrefix -eq $ExchangePrefix | Select-Object -Last 1 }
                      else { $connections | Where-Object ConnectionUri -like '*compliance*' | Select-Object -Last 1 }
    }
    if (-not $script:GraphReady -or -not $connection.TenantID) {
        Add-Issue $Workload 'Tenant check' (T 'Could not verify that this connection and Graph use the same tenant.')
        return $true
    }
    $graphTenant = (Get-MgContext).TenantId
    if ("$($connection.TenantID)" -ne "$graphTenant") {
        Add-Issue $Workload 'Tenant check' (T 'Skipped: connected to tenant {0}, but Graph uses {1}.' $connection.TenantID $graphTenant)
        return $false
    }
    return $true
}
#endregion

#region ---------- Collection: Entra ----------
function Get-EntraData {
    $wl = 'Entra'
    Write-Step 'Entra: reading role definitions...'
    $defs = Invoke-GraphPaged 'v1.0/roleManagement/directory/roleDefinitions'
    $defById = @{}
    foreach ($d in $defs) { $defById[$d.id] = $d }

    Write-Step 'Entra: reading active assignments...'
    $active = Invoke-GraphPaged 'v1.0/roleManagement/directory/roleAssignments'

    $scheduleByAssignmentId = @{}
    $activeSchedulesRead = $false
    try {
        $inst = Invoke-GraphPaged 'v1.0/roleManagement/directory/roleAssignmentScheduleInstances'
        foreach ($i in $inst) {
            if ($i.roleAssignmentOriginId) { $scheduleByAssignmentId[$i.roleAssignmentOriginId] = $i }
        }
        $activeSchedulesRead = $true
    }
    catch { Add-Issue $wl 'PIM activations' (T 'Could not identify PIM activations: {0}' $_.Exception.Message) }

    Write-Step 'Entra: reading eligible PIM assignments...'
    $eligible = @()
    $eligibilityRead = $false
    try {
        $eligible = Invoke-GraphPaged 'v1.0/roleManagement/directory/roleEligibilityScheduleInstances'
        $eligibilityRead = $true
    }
    catch {
        $script:EligibilityRead = $false
        Add-Issue $wl 'PIM eligibility' (T 'Could not read eligible assignments. Check PIM licensing and RoleEligibilitySchedule.Read.Directory: {0}' $_.Exception.Message)
    }

    $privilegedIds = @(); $privilegedActions = @(); $privilegeRead = $false
    try {
        $roles = Invoke-GraphPaged "beta/roleManagement/directory/roleDefinitions?`$filter=isPrivileged eq true"
        $actions = Invoke-GraphPaged "beta/roleManagement/directory/resourceNamespaces/microsoft.directory/resourceActions?`$filter=isPrivileged eq true"
        $privilegedIds = @($roles | ForEach-Object id)
        $privilegedActions = @($actions | ForEach-Object name)
        $privilegeRead = $true
    }
    catch { Add-Issue $wl 'Privileged roles' $_.Exception.Message }

    try {
        $filter = [uri]::EscapeDataString("scopeId eq '/' and scopeType eq 'DirectoryRole'")
        $policies = Invoke-GraphPaged "v1.0/policies/roleManagementPolicyAssignments?`$filter=$filter&`$expand=policy(`$expand=rules)"
        foreach ($p in $policies) {
            if ($defById[$p.roleDefinitionId]) { $script:RolePolicy[$defById[$p.roleDefinitionId].displayName] = ConvertTo-ActivationRules $p.policy }
        }
    }
    catch { Add-Issue $wl 'PIM activation rules' $_.Exception.Message }

    Resolve-Principals (@($active | ForEach-Object principalId) + @($eligible | ForEach-Object principalId))

    $assignments = @()
    foreach ($a in $active) {
        $instance = $scheduleByAssignmentId[$a.id]
        $type = if (-not $activeSchedulesRead) { 'Active (PIM not verified)' }
                elseif ($instance.assignmentType -eq 'Activated') { 'Active (PIM activated)' }
                elseif ($instance.assignmentType -eq 'Assigned' -and $instance.endDateTime) { 'Active (time-limited assignment)' }
                elseif ($instance.assignmentType -eq 'Assigned') { 'Active (no end date reported)' }
                else { 'Active (no linked PIM instance)' }
        $scope = if ($a.appScopeId) { T 'App: {0}' $a.appScopeId } else { Format-EntraScope $a.directoryScopeId }
        $assignments += [pscustomobject]@{ RoleId = $a.roleDefinitionId; PrincipalId = $a.principalId; Scope = $scope; Type = $type; Instance = $instance }
    }
    foreach ($e in $eligible) {
        $scope = if ($e.appScopeId) { T 'App: {0}' $e.appScopeId } else { Format-EntraScope $e.directoryScopeId }
        $assignments += [pscustomobject]@{ RoleId = $e.roleDefinitionId; PrincipalId = $e.principalId; Scope = $scope; Type = 'Eligible (PIM)'; Instance = $e }
    }

    $usedRoleIds = @($assignments | ForEach-Object RoleId | Select-Object -Unique)
    foreach ($d in ($defs | Sort-Object displayName)) {
        $perms = @($d.rolePermissions | ForEach-Object { $_.allowedResourceActions })
        # Graph only flags built-in roles, so custom roles are evaluated by their actions.
        $script:Privileged["$wl|$($d.displayName)"] =
            if (-not $privilegeRead) { 'Not verified' }
            elseif ($privilegedIds -contains $d.id -or @($perms | Where-Object { $privilegedActions -contains $_ }).Count) { 'Yes' }
            else { 'No' }
        if ($OnlyAssignedRoles -and $usedRoleIds -notcontains $d.id) { continue }
        Add-RoleRow $wl $d.displayName $d.description $d.displayName $d.description $d.isBuiltIn $perms
    }

    foreach ($a in $assignments) {
        $d = $defById[$a.RoleId]
        $roleName = $(if ($d) { $d.displayName } else { $a.RoleId })
        $base = @{ Workload = $wl; RoleGroup = $roleName; Roles = $roleName; AssignmentType = $a.Type; AssignmentName = ''; Scope = $a.Scope }
        Add-MemberRows -Base $base -Principal $script:PrincipalById[$a.PrincipalId]
        Add-PimRow -Context $base -Path 'PIM for Entra roles' -State $a.Type -Instance $a.Instance -PrincipalId $a.PrincipalId
    }
    if (-not $eligibilityRead -or -not $eligible.Count) {
        $state = if ($eligibilityRead) { 'Eligibility: no current instances observed' } else { 'Eligibility: not verified (query failed)' }
        Add-PimRow -Context @{ Workload = $wl } -Path 'PIM for Entra roles' -State $state
    }
    Write-Step "Entra: $($usedRoleIds.Count) roles with assignments, $($assignments.Count) assignments."
}
#endregion

#region ---------- Collection: Defender XDR (Unified RBAC) ----------
function Get-DefenderData {
    $wl = 'Defender'
    Write-Step 'Defender: reading Defender XDR Unified RBAC roles (Graph beta)...'
    try {
        $defs = Invoke-GraphPaged 'beta/roleManagement/defender/roleDefinitions'
        $assigns = Invoke-GraphPaged 'beta/roleManagement/defender/roleAssignments'
    }
    catch {
        Add-Issue $wl 'Unified RBAC' (T 'Could not read /roleManagement/defender. Check Unified RBAC activation and RoleManagement.Read.Defender: {0}' $_.Exception.Message)
        return
    }

    Resolve-Principals @($assigns | ForEach-Object { $_.principalIds })

    $defById = @{}
    foreach ($d in $defs) { $defById[$d.id] = $d }
    $usedRoleIds = @($assigns | ForEach-Object roleDefinitionId | Select-Object -Unique)

    foreach ($d in ($defs | Sort-Object displayName)) {
        if ($OnlyAssignedRoles -and $usedRoleIds -notcontains $d.id) { continue }
        $perms = @($d.rolePermissions | ForEach-Object { $_.allowedResourceActions })
        Add-RoleRow $wl $d.displayName $d.description $d.displayName $d.description $d.isBuiltIn $perms
    }

    foreach ($a in $assigns) {
        $d = $defById[$a.roleDefinitionId]
        $roleName = $(if ($d) { $d.displayName } else { $a.roleDefinitionId })
        $scopes = @(@($a.directoryScopeIds) + @($a.appScopeIds) | Where-Object { $_ } | Select-Object -Unique)
        $base = @{
            Workload = $wl; RoleGroup = $roleName; Roles = $roleName; AssignmentType = 'Unified RBAC assignment'
            AssignmentName = $a.displayName; Scope = $(if ($scopes.Count) { $scopes -join '; ' } else { T 'All' })
        }
        foreach ($p in @($a.principalIds)) { Add-MemberRows -Base $base -Principal $script:PrincipalById[$p] }
    }
    Write-Step "Defender: $($defs.Count) roles, $($assigns.Count) assignments."
    if ($defs.Count -eq 0) {
        Add-Issue $wl 'Unified RBAC' (T 'Defender XDR Unified RBAC returned no roles. Check whether custom roles exist and whether Unified RBAC is active. Email & collaboration roles appear in the Purview tab.')
    }
}
#endregion

#region ---------- Collection: Intune ----------
function Get-IntuneData {
    $wl = 'Intune'
    Write-Step 'Intune: reading role definitions and assignments...'
    try { $defs = Invoke-GraphPaged 'v1.0/deviceManagement/roleDefinitions' }
    catch {
        Add-Issue $wl 'Role definitions' (T 'Check Intune licensing and DeviceManagementRBAC.Read.All: {0}' $_.Exception.Message)
        return
    }

    $count = 0
    foreach ($d in ($defs | Sort-Object displayName)) {
        $assignments = @()
        $readFailed = $false
        try {
            $links = Invoke-GraphPaged "v1.0/deviceManagement/roleDefinitions/$($d.id)/roleAssignments"
            foreach ($link in $links) {
                $assignments += Invoke-MgGraphRequest -Method GET -Uri "v1.0/deviceManagement/roleAssignments/$($link.id)" -OutputType PSObject
            }
        }
        catch {
            $readFailed = $true
            $script:Unverified["$wl|$($d.displayName)"] = 'assignments not verified'
            Add-Issue $wl 'Role assignments' "$($d.displayName): $($_.Exception.Message)"
        }
        if ($OnlyAssignedRoles -and -not $readFailed -and -not $assignments.Count) { continue }

        $perms = @($d.rolePermissions | ForEach-Object { $_.resourceActions } | ForEach-Object { $_.allowedResourceActions })
        Add-RoleRow $wl $d.displayName $d.description $d.displayName $d.description $d.isBuiltIn $perms

        foreach ($a in $assignments) {
            $count++
            Resolve-Principals @(@($a.members) + @($a.resourceScopes))
            $scopes = @($a.resourceScopes | Where-Object { $_ } | ForEach-Object { $script:PrincipalById[$_].DisplayName })
            $base = @{
                Workload = $wl; RoleGroup = $d.displayName; Roles = $d.displayName; AssignmentType = 'Intune role assignment'
                AssignmentName = $a.displayName; Scope = $(if ($scopes.Count) { T 'Scope groups: {0}' ($scopes -join '; ') } else { T 'Not returned' })
            }
            foreach ($member in @($a.members | Where-Object { $_ })) { Add-MemberRows -Base $base -Principal $script:PrincipalById[$member] }
        }
    }
    Write-Step "Intune: $($defs.Count) roles, $count assignments."
}
#endregion

#region ---------- Collection: Exchange Online and Purview role groups ----------
function ConvertTo-NameKey([string]$Name) { return ($Name -replace '[^a-zA-Z0-9]', '').ToLowerInvariant() }

function Get-RoleGroupClassification($RoleGroup, [string[]]$Defaults) {
    $defaultKeys = @($Defaults | ForEach-Object { ConvertTo-NameKey $_ })
    foreach ($name in @($RoleGroup.Name, $RoleGroup.DisplayName)) {
        $key = ConvertTo-NameKey $name
        if ($key -and ($defaultKeys -contains $key -or $key -match '^(tenantadmins|exchangeserviceadmins|helpdeskadmins|rimmailboxadmins)')) {
            return 'Built-in (name match)'
        }
    }
    return 'Likely custom (name match)'
}

function Get-RoleGroupData([string]$Workload, [string]$Prefix, [string[]]$Defaults) {
    $wl = $Workload
    Write-Step "${wl}: reading role groups..."
    $roleGroups = @(& "Get-${Prefix}RoleGroup" -ResultSize Unlimited)

    $roleInfo = @{}
    if (Get-Command "Get-${Prefix}ManagementRole" -ErrorAction SilentlyContinue) {
        try { foreach ($r in (& "Get-${Prefix}ManagementRole")) { $roleInfo[$r.Name] = $r } }
        catch { Add-Issue $wl 'Role descriptions' $_.Exception.Message }
    }

    $roleEntries = @{}
    $readEntries = $wl -eq 'Exchange' -and (Get-Command "Get-${Prefix}ManagementRoleEntry" -ErrorAction SilentlyContinue)

    $i = 0
    foreach ($rg in ($roleGroups | Sort-Object DisplayName)) {
        $i++
        $rgName = $(if ($rg.DisplayName) { $rg.DisplayName } else { $rg.Name })
        Write-Progress -Activity "$wl role groups" -Status $rgName -PercentComplete (($i / $roleGroups.Count) * 100)

        # Try the GUID first: the distinguished name can match multiple entries.
        $members = @()
        $lastErr = $null
        $ids = @([string]$rg.Guid, [string]$rg.ExchangeObjectId, [string]$rg.Name, [string]$rg.Identity) | Where-Object { $_ } | Select-Object -Unique
        foreach ($id in $ids) {
            try { $members = @(& "Get-${Prefix}RoleGroupMember" -Identity $id -ResultSize Unlimited -ErrorAction Stop); $lastErr = $null; break }
            catch { $lastErr = $_.Exception.Message }
        }
        if ($lastErr) {
            $script:Unverified["$wl|$rgName"] = 'members not verified'
            Add-Issue $wl 'Members' "${rgName}: $lastErr"
        }

        if ($OnlyAssignedRoles -and -not $lastErr -and $members.Count -eq 0) { continue }

        $classification = Get-RoleGroupClassification $rg $Defaults
        $roles = @($rg.Roles | ForEach-Object { Get-LeafName ([string]$_) } | Sort-Object -Unique)
        foreach ($r in $roles) {
            $info = $roleInfo[$r]
            $builtIn = ''
            $permissions = @()
            if ($wl -eq 'Exchange' -and $info) {
                # Custom Exchange management roles are always children of another role
                $builtIn = -not $info.Parent
                if ($readEntries) {
                    if (-not $roleEntries.ContainsKey($r)) {
                        try { $roleEntries[$r] = @(& "Get-${Prefix}ManagementRoleEntry" -Identity "$r\*" | ForEach-Object Name) }
                        catch { $roleEntries[$r] = @(); Add-Issue $wl 'Role entries' "${r}: $($_.Exception.Message)" }
                    }
                    $permissions = $roleEntries[$r]
                }
            }
            Add-RoleRow $wl $rgName $rg.Description $r $info.Description $builtIn $permissions $classification
        }
        if ($roles.Count -eq 0) { Add-RoleRow $wl $rgName $rg.Description (T '(no roles)') '' '' @() $classification }

        $base = @{ Workload = $wl; RoleGroup = $rgName; Roles = ($roles -join '; '); AssignmentType = 'Role group member'; AssignmentName = ''; Scope = (T 'Organization') }
        foreach ($m in $members) {
            $objId = [string]$m.ExternalDirectoryObjectId
            $type = [string]$m.RecipientTypeDetails
            if (-not $type) { $type = [string]$m.RecipientType }
            $isGroup = $type -match 'Group' -and $type -ne 'RoleGroup'
            $principal = [pscustomobject]@{
                Id          = $objId
                DisplayName = $(if ($m.DisplayName) { $m.DisplayName } else { $m.Name })
                UPN         = $(if ($m.WindowsLiveID) { $m.WindowsLiveID } elseif ($m.PrimarySmtpAddress) { [string]$m.PrimarySmtpAddress } else { '' })
                Type        = $(if ($isGroup) { 'Group' } else { $type })
            }
            Add-MemberRows -Base $base -Principal $principal
        }
    }
    Write-Progress -Activity "$wl role groups" -Completed
    Write-Step "${wl}: read $($roleGroups.Count) role groups."
}
#endregion

#region ---------- Reports ----------
function Get-UserSummary {
    $MemberRows | Where-Object { $_.MemberType -ne 'Group' } |
    Group-Object { if ($_.MemberId) { $_.MemberId } else { "$($_.MemberUPN)|$($_.MemberDisplayName)" } } | ForEach-Object {
        $f = $_.Group[0]
        $grp = $_.Group
        $fmt = {
            param($wl)
            ($grp | Where-Object Workload -eq $wl | ForEach-Object {
                $s = $_.RoleGroup
                if ($script:Privileged["$($_.Workload)|$($_.RoleGroup)"] -eq 'Yes') { $s += " [$(T 'Privileged')]" }
                if ($_.Classification -like '*custom*') { $s += " [$(T 'Custom')]" }
                if ($_.ViaGroup) { $s += " ($(T 'via {0}' $_.ViaGroup))" }
                if ($_.AssignmentType -like 'Eligible*') { $s += " [$(T 'Eligible')]" }
                elseif ($_.AssignmentType -like '*PIM activated*') { $s += " [$(T 'Activated')]" }
                $s
            } | Sort-Object -Unique) -join '; '
        }
        [pscustomobject]([ordered]@{
                MemberDisplayName = $f.MemberDisplayName
                MemberUPN         = $f.MemberUPN
                MemberType        = $f.MemberType
                AccountFlags      = $f.AccountFlags
                TotalAssignments  = $grp.Count
                Entra             = Limit-Text (& $fmt 'Entra')
                Defender          = Limit-Text (& $fmt 'Defender')
                Intune            = Limit-Text (& $fmt 'Intune')
                Exchange          = Limit-Text (& $fmt 'Exchange')
                Purview           = Limit-Text (& $fmt 'Purview')
            })
    } | Sort-Object TotalAssignments -Descending
}

function Get-DistinctPrincipals($Rows) {
    @($Rows | Where-Object { $_ } | ForEach-Object { if ($_.MemberId) { $_.MemberId } else { "$($_.MemberUPN)|$($_.MemberDisplayName)" } } | Select-Object -Unique)
}

# One row per role or role group: how it is protected by PIM and who holds standing access.
function Get-RoleOverview {
    $membersByRole = @{}
    foreach ($m in $MemberRows) {
        $key = "$($m.Workload)|$($m.RoleGroup)"
        if (-not $membersByRole.ContainsKey($key)) { $membersByRole[$key] = New-Object System.Collections.Generic.List[object] }
        $membersByRole[$key].Add($m)
    }

    $overview = foreach ($role in ($RoleRows | Group-Object Workload, RoleGroup)) {
        $first = $role.Group[0]
        $wl = $first.Workload
        $key = "$wl|$($first.RoleGroup)"
        $rows = @($membersByRole[$key] | Where-Object { $_ })
        $people = @($rows | Where-Object { $_.MemberType -ne 'Group' })
        $direct = @($rows | Where-Object { -not $_.ViaGroup })
        $groupRows = @($direct | Where-Object { $_.MemberType -eq 'Group' })
        $groupIds = @($groupRows | ForEach-Object MemberId | Where-Object { $_ } | Select-Object -Unique)

        $gaps = @(
            $script:Unverified[$key]
            if ($wl -eq 'Entra' -and -not $script:EligibilityRead) { 'role eligibility not verified' }
            if (@($rows | Where-Object AssignmentType -eq 'Active (PIM not verified)').Count) { 'activation status not verified' }
            if ($groupIds.Count -and $SkipGroupExpansion) { 'group members not expanded' }
            if (@($groupRows | Where-Object { -not $_.MemberId }).Count) { 'group without Entra ID not expanded' }
            if (@($groupIds | Where-Object { $script:FailedGroups[$_] }).Count) { 'group expansion failed' }
            if (@($groupIds | Where-Object { -not $script:GroupPimState[$_].Verified }).Count) { 'PIM for Groups not verified' }
        ) | Where-Object { $_ } | ForEach-Object { T $_ }

        $byRole = @($direct | Where-Object { $_.AssignmentType -in @('Eligible (PIM)', 'Active (PIM activated)') }).Count -gt 0
        $byGroup = @($groupIds | Where-Object { $script:GroupPimState[$_].HasPim }).Count -gt 0
        $model = if ($byRole -and $byGroup) { 'By role and by group' }
                 elseif ($byRole) { 'By role' }
                 elseif ($byGroup) { 'By group' }
                 elseif (@($gaps).Count) { 'Not verified' }
                 elseif (-not $rows.Count) { 'No assignments' }
                 else { 'No PIM observed' }

        $rules = if ($wl -eq 'Entra' -and $byRole) { $script:RolePolicy[$first.RoleGroup] }
        $groupRules = @($script:GroupPolicyRows | Where-Object { $groupIds -contains $_.GroupId -and $_.GroupAccess -eq 'member' } |
                ForEach-Object { T '{0}: MFA={1}, Approval={2}, Max={3}' $_.Group (V 'MFA' $_.MFA) (V 'Approval' $_.Approval) $_.MaxDuration } | Select-Object -Unique) -join '; '

        [pscustomobject][ordered]@{
            Workload              = $wl
            RoleGroup             = $first.RoleGroup
            Classification        = $first.Classification
            Privileged            = $script:Privileged[$key]
            PimModel              = $model
            StandingPrincipals    = @(Get-DistinctPrincipals ($people | Where-Object { $_.AssignmentType -notlike 'Eligible*' -and $_.AssignmentType -notlike '*PIM activated*' -and $_.AssignmentType -ne 'Active (PIM not verified)' })).Count
            EligiblePrincipals    = @(Get-DistinctPrincipals ($people | Where-Object { $_.AssignmentType -like 'Eligible*' })).Count
            ActivatedNow          = @(Get-DistinctPrincipals ($people | Where-Object { $_.AssignmentType -like '*PIM activated*' })).Count
            AssignedGroups        = $groupIds.Count
            GroupOwners           = @($script:OwnerRows | Where-Object { $_.Workload -eq $wl -and $_.RoleGroup -eq $first.RoleGroup } | ForEach-Object OwnerId | Select-Object -Unique).Count
            ActivationMFA         = $rules.MFA
            ActivationApproval    = $rules.Approval
            ActivationMaxDuration = $rules.MaxDuration
            GroupActivationRules  = Limit-Text $groupRules
            Coverage              = $(if (@($gaps).Count) { @($gaps) -join '; ' } else { T 'No gaps recorded' })
        }
    }
    $overview | Sort-Object @{ Expression = 'Privileged'; Descending = $true }, @{ Expression = 'StandingPrincipals'; Descending = $true }, Workload, RoleGroup
}

function Get-Summary($Overview) {
    foreach ($wl in $Workloads) {
        $m = @($MemberRows | Where-Object Workload -eq $wl)
        [pscustomobject]([ordered]@{
                Workload             = $wl
                RoleGroups           = @($RoleRows | Where-Object Workload -eq $wl | Select-Object -ExpandProperty RoleGroup -Unique).Count
                Roles                = @($RoleRows | Where-Object Workload -eq $wl | Select-Object -ExpandProperty Role -Unique).Count
                Custom               = @($Overview | Where-Object { $_.Workload -eq $wl -and $_.Classification -like '*custom*' }).Count
                Assignments          = $m.Count
                UniqueUsers          = @($m | Where-Object MemberType -notin @('Group', 'ServicePrincipal') | ForEach-Object { if ($_.MemberId) { $_.MemberId } else { $_.MemberUPN } } | Select-Object -Unique).Count
                AssignedGroups       = @($m | Where-Object MemberType -eq 'Group' | Select-Object -ExpandProperty MemberDisplayName -Unique).Count
                ServicePrincipals    = @($m | Where-Object MemberType -eq 'ServicePrincipal' | Select-Object -ExpandProperty MemberId -Unique).Count
                EligibleAssignments  = @($m | Where-Object AssignmentType -like 'Eligible*').Count
            })
    }
}

function ConvertTo-HtmlTable($Rows) {
    # Enumerate through the pipeline: @() fails on a generic List created with New-Object
    $Rows = @($Rows | Where-Object { $_ })
    if (-not $Rows.Count) { return "<p>$([System.Net.WebUtility]::HtmlEncode((T 'No rows collected. Check the Warnings tab for collection failures.')))</p>" }
    $fields = $Rows[0].PSObject.Properties.Name
    $html = New-Object System.Text.StringBuilder
    [void]$html.Append("<table class='flt'><tr>")
    foreach ($field in $fields) { [void]$html.Append("<th>$([System.Net.WebUtility]::HtmlEncode($field))</th>") }
    [void]$html.Append('</tr>')
    foreach ($row in $Rows) {
        [void]$html.Append('<tr>')
        foreach ($field in $fields) { [void]$html.Append("<td>$([System.Net.WebUtility]::HtmlEncode([string]$row.$field))</td>") }
        [void]$html.Append('</tr>')
    }
    [void]$html.Append('</table>')
    return $html.ToString()
}

function Export-HtmlReport([string]$Path, $Summary, $UserSummary, $Overview) {
    $sb = New-Object System.Text.StringBuilder
    $e = { param($s) [System.Net.WebUtility]::HtmlEncode([string]$s) }
    $tx = { param($text, $a) & $e (T $text $a) }
    $tenant = ''
    if ($script:GraphReady) { $tenant = (Get-MgContext).TenantId }
    $htmlLang = if ($Language -eq 'pt') { 'pt-BR' } else { 'en' }

    [void]$sb.Append(@"
<!DOCTYPE html><html lang="$htmlLang"><head><meta charset="utf-8"><title>$(& $tx 'Administrative Permissions Report')</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f5f6f7;color:#23272b}
header{background:#252b31;color:#fff;padding:18px 28px}header h1{margin:0;font-size:22px}header p{margin:4px 0 0;font-size:13px;color:#cbd2d8}
main{padding:20px 28px}
.cards{display:flex;gap:14px;flex-wrap:wrap;margin-bottom:18px}
.card{background:#fff;border:1px solid #d5dadf;border-radius:8px;padding:14px 18px;min-width:210px}
.card h3{margin:0 0 8px;font-size:15px;color:#23272b}.card div{font-size:13px;line-height:1.6}
.tabs{display:flex;gap:6px;margin:10px 0}.tabs button{border:0;padding:8px 16px;border-radius:6px 6px 0 0;background:#eceff1;color:#37424b;cursor:pointer;font-size:14px}
.tabs button.active{background:#37424b;color:#fff;font-weight:600}
.panel{display:none;overflow-x:auto;background:#fff;padding:16px;border:1px solid #d5dadf;border-radius:0 8px 8px 8px}.panel.active{display:block}
#q{width:420px;padding:8px 10px;border:1px solid #aeb8bf;border-radius:6px;font-size:14px}#q:focus{outline:2px solid #46515b;border-color:#46515b}
details{border:1px solid #dde3ea;border-radius:6px;margin:8px 0;background:#fff}
details.rg[open]>summary{background:#f1f3f5}
summary{padding:9px 12px;cursor:pointer;font-weight:600;color:#23272b}summary .meta{font-weight:400;color:#555;font-size:12px;margin-left:8px}
.body{padding:4px 14px 12px}.desc{color:#555;font-size:13px;margin:6px 0}
table{border-collapse:collapse;width:100%;font-size:12.5px;margin:6px 0}th,td{border:1px solid #dde3ea;padding:5px 7px;text-align:left;vertical-align:top}
th{background:#eceff1;color:#23272b}tr:nth-child(even) td{background:#f7f8f9}
.tag{display:inline-block;padding:1px 7px;border-radius:10px;font-size:11px;background:#eceff1;color:#37424b}
.tag.el{background:#fff4ce;color:#8a5300}.tag.pim{background:#e6f5e9;color:#1e6b2f}
.perm{font-family:Consolas,monospace;font-size:11.5px;color:#333;max-height:220px;overflow:auto;white-space:pre-line}
.warn{background:#fff4ce;border-left:4px solid #8a5300;padding:8px 12px;margin:6px 0;font-size:13px}
</style></head><body>
<header><h1>$(& $tx 'Administrative Permissions Report') &mdash; $(& $e ($Workloads -join ', '))</h1>
<p>$(& $tx 'Generated') $(Get-Date -Format 'yyyy-MM-dd HH:mm') | Tenant: $(& $e $tenant) | $(& $tx 'Workloads'): $(& $e ($Workloads -join ', '))</p></header><main>
<div class="cards">
"@)
    foreach ($s in $Summary) {
        $lines = @(
            "$(& $tx 'Role groups / roles'): <b>$($s.RoleGroups)</b>", "$(Get-ColumnName 'Custom'): <b>$($s.Custom)</b>"
            "$(& $tx 'Assignments'): <b>$($s.Assignments)</b>", "$(& $tx 'Unique users'): <b>$($s.UniqueUsers)</b>"
            "$(& $tx 'Assigned groups'): <b>$($s.AssignedGroups)</b>", "$(& $tx 'Service principals'): <b>$($s.ServicePrincipals)</b>"
            "$(& $tx 'Eligible (PIM)'): <b>$($s.EligibleAssignments)</b>"
        )
        [void]$sb.Append("<div class='card'><h3>$(& $e $s.Workload)</h3><div>$($lines -join '<br>')</div></div>")
    }
    [void]$sb.Append("</div><input id='q' placeholder='$(& $tx 'Search role group, role, user, or UPN...')' oninput='filt()'><div class='tabs'>")
    $tabs = @('Overview') + @($Workloads) + @('ByUser', 'PIM', 'GroupRules', 'Owners')
    if ($Issues.Count) { $tabs += 'Warnings' }
    $first = $true
    foreach ($t in $tabs) {
        $label = switch ($t) { 'Overview' { & $tx 'Role overview' } 'ByUser' { & $tx 'By user' } 'GroupRules' { & $tx 'Group PIM rules' } 'Owners' { & $tx 'Group owners' } 'Warnings' { "$(& $tx 'Warnings') ($($Issues.Count))" } default { $t } }
        [void]$sb.Append("<button class='$(if($first){'active'})' onclick=""tab('$t',this)"">$label</button>")
        $first = $false
    }
    [void]$sb.Append('</div>')

    [void]$sb.Append("<div class='panel active' id='p-Overview'><p>$(& $tx 'One row per role or role group. PIM model reflects observed eligibility or activation; standing access counts users and service principals with access that does not require activation. Check coverage before drawing conclusions.')</p>")
    [void]$sb.Append((ConvertTo-HtmlTable (ConvertTo-OutputRows $Overview)))
    [void]$sb.Append('</div>')

    foreach ($wl in $Workloads) {
        [void]$sb.Append("<div class='panel' id='p-$wl'>")
        if ($wl -eq 'Purview') { [void]$sb.Append("<div class='warn'>$(& $tx 'Security & Compliance role groups also appear as Email & collaboration roles in the Microsoft Defender portal.')</div>") }
        $groups = @($RoleRows | Where-Object Workload -eq $wl | Group-Object RoleGroup | Sort-Object Name)
        if (-not $groups.Count) { [void]$sb.Append("<p>$(& $tx 'No data collected.')</p>") }
        foreach ($g in $groups) {
            $mem = @($MemberRows | Where-Object { $_.Workload -eq $wl -and $_.RoleGroup -eq $g.Name })
            $direct = @($mem | Where-Object { -not $_.ViaGroup }).Count
            $tags = " <span class='tag'>$(& $e (V 'Classification' $g.Group[0].Classification))</span>"
            if ($script:Privileged["$wl|$($g.Name)"] -eq 'Yes') { $tags += " <span class='tag el'>$(& $tx 'Privileged')</span>" }
            [void]$sb.Append("<details class='rg'><summary>$(& $e $g.Name)$tags<span class='meta'>$(& $tx '{0} role(s)' @($g.Group).Count) &middot; $(& $tx '{0} direct member(s)' $direct) &middot; $(& $tx '{0} via group' ($mem.Count - $direct))</span></summary><div class='body'>")
            $desc = $g.Group[0].RoleGroupDescription
            if ($desc) { [void]$sb.Append("<div class='desc'>$(& $e $desc)</div>") }
            [void]$sb.Append("<b>$(Get-ColumnName 'Roles')</b><table><tr><th>$(& $tx 'Role')</th><th>$(& $tx 'Description')</th><th>$(& $tx 'Built-in role')</th><th>$(& $tx 'Permissions')</th></tr>")
            foreach ($r in $g.Group) {
                $perm = ''
                if ($r.PermissionCount) { $perm = "<details><summary class='meta'>$(& $tx '{0} action(s)' $r.PermissionCount)</summary><div class='perm'>$(& $e ($r.Permissions -replace '; ', "`n"))</div></details>" }
                [void]$sb.Append("<tr><td>$(& $e $r.Role)</td><td>$(& $e $r.RoleDescription)</td><td>$(& $e (V 'IsBuiltIn' $r.IsBuiltIn))</td><td>$perm</td></tr>")
            }
            [void]$sb.Append("</table><b>$(& $tx 'Members')</b>")
            if ($mem.Count) {
                $columns = 'Name', 'UPN / Identifier', 'Type', 'Account', 'Via group', 'Assignment', 'Assignment name', 'Scope'
                [void]$sb.Append("<table><tr>$(($columns | ForEach-Object { "<th>$(& $tx $_)</th>" }) -join '')</tr>")
                foreach ($m in ($mem | Sort-Object ViaGroup, MemberDisplayName)) {
                    $cls = ''
                    if ($m.AssignmentType -like 'Eligible*') { $cls = ' el' } elseif ($m.AssignmentType -like '*PIM activated*') { $cls = ' pim' }
                    [void]$sb.Append("<tr><td>$(& $e $m.MemberDisplayName)</td><td>$(& $e $m.MemberUPN)</td><td>$(& $e $m.MemberType)</td><td>$(& $e $m.AccountFlags)</td><td>$(& $e $m.ViaGroup)</td><td><span class='tag$cls'>$(& $e (V 'AssignmentType' $m.AssignmentType))</span></td><td>$(& $e $m.AssignmentName)</td><td>$(& $e $m.Scope)</td></tr>")
                }
                [void]$sb.Append('</table>')
            }
            else { [void]$sb.Append("<p class=`"desc`">$(& $tx 'No members.')</p>") }
            [void]$sb.Append('</div></details>')
        }
        [void]$sb.Append('</div>')
    }

    [void]$sb.Append("<div class='panel' id='p-ByUser'>")
    [void]$sb.Append((ConvertTo-HtmlTable (ConvertTo-OutputRows $UserSummary)))
    [void]$sb.Append('</div>')

    [void]$sb.Append("<div class='panel' id='p-PIM'><p>$(& $tx 'Current instances from the sources queried. Eligibility is not active access, and group ownership is not membership. No observed instances does not mean PIM is not configured.')</p>")
    [void]$sb.Append((ConvertTo-HtmlTable (ConvertTo-OutputRows $PimRows)))
    [void]$sb.Append('</div>')

    [void]$sb.Append("<div class='panel' id='p-GroupRules'><p>$(& $tx 'Activation rules of PIM for Groups, read for groups with observed eligibility or activation. Entra role activation rules are in the role overview.')</p>")
    [void]$sb.Append((ConvertTo-HtmlTable (ConvertTo-OutputRows $script:GroupPolicyRows)))
    [void]$sb.Append('</div>')

    [void]$sb.Append("<div class='panel' id='p-Owners'><p>$(& $tx 'Direct owners of groups that hold a role. Owners can manage membership, so they can grant themselves the role.')</p>")
    [void]$sb.Append((ConvertTo-HtmlTable (ConvertTo-OutputRows $script:OwnerRows)))
    [void]$sb.Append('</div>')
    if ($Issues.Count) {
        [void]$sb.Append("<div class='panel' id='p-Warnings'>")
        [void]$sb.Append((ConvertTo-HtmlTable (ConvertTo-OutputRows $Issues)))
        [void]$sb.Append('</div>')
    }

    [void]$sb.Append(@'
</main><script>
function tab(id,b){document.querySelectorAll('.panel').forEach(p=>p.classList.remove('active'));document.querySelectorAll('.tabs button').forEach(x=>x.classList.remove('active'));document.getElementById('p-'+id).classList.add('active');b.classList.add('active');}
function filt(){var q=document.getElementById('q').value.toLowerCase();
document.querySelectorAll('details.rg').forEach(d=>{var hit=!q||d.textContent.toLowerCase().indexOf(q)>-1;d.style.display=hit?'':'none';d.open=!!q&&hit;});
document.querySelectorAll('table.flt').forEach(t=>Array.from(t.rows).slice(1).forEach(r=>{r.style.display=(!q||r.textContent.toLowerCase().indexOf(q)>-1)?'':'none';}));}
</script></body></html>
'@)
    [System.IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object System.Text.UTF8Encoding($true)))
}

# Display names come from the tenant; Excel would evaluate text starting with = + - @ as a formula.
function Protect-CellText($Rows) {
    foreach ($row in $Rows) {
        $copy = [ordered]@{}
        foreach ($p in $row.PSObject.Properties) {
            $value = $p.Value
            if ($value -is [string] -and $value -match '^[=+\-@]') { $value = "'$value" }
            $copy[$p.Name] = $value
        }
        [pscustomobject]$copy
    }
}

function Export-ExcelReport([string]$Path, $Summary, $UserSummary, $Overview) {
    $sources = [ordered]@{
        Summary          = $Summary
        RoleOverview     = $Overview
        RoleGroups_Roles = $RoleRows
        Members          = $MemberRows
        ByUser           = $UserSummary
        PIM              = $PimRows
        GroupPimPolicies = $script:GroupPolicyRows
        GroupOwners      = $script:OwnerRows
        Warnings         = $Issues
    }
    $sheets = [ordered]@{}
    foreach ($key in $sources.Keys) {
        $name = if ($Language -eq 'pt') { $PtSheetNames[$key] } else { $key }
        $sheets[$name] = [object[]]@(Protect-CellText (ConvertTo-OutputRows $sources[$key]))
    }
    if (Get-Module -ListAvailable ImportExcel) {
        Import-Module ImportExcel
        if (Test-Path $Path) { Remove-Item $Path -Force }
        $index = 0
        foreach ($name in $sheets.Keys) {
            $index++
            $data = $sheets[$name]
            if (-not $data.Count) { $data = @([pscustomobject]@{ (Get-ColumnName 'Info') = (T 'No data') }) }
            $pkg = $data | Export-Excel -Path $Path -WorksheetName $name -TableName "t_$index" -TableStyle Light1 -AutoSize -FreezeTopRow -BoldTopRow -MaxAutoSizeRows 500 -PassThru
            $ws = $pkg.Workbook.Worksheets[$name]
            $hdr = $ws.Cells[1, 1, 1, $ws.Dimension.End.Column].Style
            $hdr.Fill.PatternType = [OfficeOpenXml.Style.ExcelFillStyle]::Solid
            $hdr.Fill.BackgroundColor.SetColor([System.Drawing.Color]::FromArgb(0xEC, 0xEF, 0xF1))
            $hdr.Font.Color.SetColor([System.Drawing.Color]::FromArgb(0x23, 0x27, 0x2B))
            $ws.TabColor = [System.Drawing.Color]::FromArgb(0x56, 0x63, 0x6D)
            Close-ExcelPackage $pkg
        }
        return $Path
    }
    Add-Issue 'Report' 'Excel' (T 'ImportExcel module not found. Exporting CSVs. To enable Excel output, run: Install-Module ImportExcel -Scope CurrentUser')
    $base = [System.IO.Path]::ChangeExtension($Path, $null).TrimEnd('.')
    # utf8BOM keeps accents intact when Excel opens the CSV on PowerShell 7
    $encoding = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }
    foreach ($name in $sheets.Keys) { $sheets[$name] | Export-Csv "$base`_$name.csv" -NoTypeInformation -Encoding $encoding -Delimiter ';' }
    return "$base`_*.csv"
}
#endregion

#region ---------- Execution ----------
if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd_HHmm'
$fileName = if ($Language -eq 'pt') { "RelatorioFuncoes_$stamp" } else { "RolePermissionsReport_$stamp" }
$htmlPath = Join-Path $OutputPath "$fileName.html"
$xlsxPath = Join-Path $OutputPath "$fileName.xlsx"

# Connect to Purview and Exchange before Graph: on PowerShell 5.1 the first module fixes the MSAL version.
# If Graph loads first, Connect-IPPSSession can fail with "Method not found ... WithBroker".
$purviewConnected = $false
if ($Workloads -contains 'Purview') {
    try { Connect-Purview; $purviewConnected = $true }
    catch { Add-Issue 'Purview' 'Connection' $_.Exception.Message }
}
$exchangeConnected = $false
if ($Workloads -contains 'Exchange') {
    try { Connect-Exchange; $exchangeConnected = $true }
    catch { Add-Issue 'Exchange' 'Connection' $_.Exception.Message }
}

# Graph is also used to look up groups assigned in Exchange and Purview.
try { Connect-Graph }
catch {
    Add-Issue 'Graph' 'Connection' $_.Exception.Message
    if ($Workloads -contains 'Entra' -or $Workloads -contains 'Defender' -or $Workloads -contains 'Intune') { throw }
}

if ($Workloads -contains 'Entra') { try { Get-EntraData } catch { Add-Issue 'Entra' 'Collection' $_.Exception.Message } }
if ($Workloads -contains 'Defender') { try { Get-DefenderData } catch { Add-Issue 'Defender' 'Collection' $_.Exception.Message } }
if ($Workloads -contains 'Intune') { try { Get-IntuneData } catch { Add-Issue 'Intune' 'Collection' $_.Exception.Message } }
if ($exchangeConnected) {
    try { if (Test-ServiceTenant 'Exchange') { Get-RoleGroupData 'Exchange' $ExchangePrefix $DefaultExchangeRoleGroups } }
    catch { Add-Issue 'Exchange' 'Collection' $_.Exception.Message }
}
if ($purviewConnected) {
    try { if (Test-ServiceTenant 'Purview') { Get-RoleGroupData 'Purview' '' $DefaultPurviewRoleGroups } }
    catch { Add-Issue 'Purview' 'Collection' $_.Exception.Message }
}
Get-GroupPimData
Get-GroupOwnerData
Set-AccountFlags
foreach ($row in $script:MemberRows) { $row.Classification = $script:Classification["$($row.Workload)|$($row.RoleGroup)"] }

$RoleRows = $script:RoleRows
$MemberRows = $script:MemberRows
$Issues = $script:Issues
$PimRows = @($script:PimRows | Sort-Object Workload, RoleGroup, Group, AccessPath, Status, Principal)

Write-Step 'Generating reports...'
$overview = @(Get-RoleOverview)
$summary = @(Get-Summary $overview)
$userSummary = @(Get-UserSummary)
Export-HtmlReport -Path $htmlPath -Summary $summary -UserSummary $userSummary -Overview $overview
$excelOut = Export-ExcelReport -Path $xlsxPath -Summary $summary -UserSummary $userSummary -Overview $overview

$summary | Format-Table -AutoSize
Write-Host "HTML : $htmlPath" -ForegroundColor Green
Write-Host "Excel: $excelOut" -ForegroundColor Green
if ($Issues.Count) { Write-Host "$($Issues.Count) warning(s) recorded. See the Warnings tab." -ForegroundColor Yellow }
#endregion
