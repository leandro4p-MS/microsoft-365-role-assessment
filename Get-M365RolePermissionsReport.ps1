<#
.SYNOPSIS
    Inventário de permissões administrativas (RBAC) no Microsoft Entra ID, Microsoft Defender XDR e Microsoft Purview.

.DESCRIPTION
    Coleta, para cada workload:
      - Entra ID   : roles de diretório (built-in e custom), ações permitidas (allowedResourceActions),
                     atribuições ativas (permanentes e ativadas via PIM), atribuições elegíveis (PIM) e escopo (tenant / AU).
      - Defender   : Defender XDR Unified RBAC (Graph beta /roleManagement/defender) - roles custom,
                     permissões, atribuições, membros e escopos (data sources / device groups).
      - Purview    : Role groups do Security & Compliance (Get-RoleGroup), roles de cada role group e membros
                     (Get-RoleGroupMember). Esses role groups também são os "Email & collaboration roles" do portal do Defender.

    Grupos atribuídos às roles são expandidos (membros transitivos) via Microsoft Graph.

    Saídas (na pasta -OutputPath):
      - RolePermissionsReport_<data>.html  (relatório navegável, com busca)
      - RolePermissionsReport_<data>.xlsx  (abas: Resumo, RoleGroups_Roles, Membros, PorUsuario, Avisos)
        Se o módulo ImportExcel não estiver instalado, gera CSVs equivalentes.

.REQUIREMENTS
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
    Install-Module ExchangeOnlineManagement        -Scope CurrentUser   (Purview)
    Install-Module ImportExcel                     -Scope CurrentUser   (Excel)

    Permissões Graph (delegadas ou de aplicação):
      RoleManagement.Read.Directory, RoleEligibilitySchedule.Read.Directory, RoleAssignmentSchedule.Read.Directory,
      RoleManagement.Read.Defender, Directory.Read.All
    Purview: conta com role de leitura de role groups (ex.: Compliance Administrator, Global Reader, Organization Management).
    PIM (elegíveis / ativados) requer Entra ID P2; sem P2 o script continua e registra um aviso.

.EXAMPLE
    .\Get-M365RolePermissionsReport.ps1

.EXAMPLE
    .\Get-M365RolePermissionsReport.ps1 -Workloads Entra,Purview -OutputPath C:\Reports -IncludeEmptyRoles

.EXAMPLE
    # App-only (certificado)
    .\Get-M365RolePermissionsReport.ps1 -TenantId <tenantId> -ClientId <appId> -CertificateThumbprint <thumb> -Organization contoso.onmicrosoft.com
#>
[CmdletBinding()]
param(
    [ValidateSet('Entra', 'Defender', 'Purview')]
    [string[]]$Workloads = @('Entra', 'Defender', 'Purview'),

    [string]$OutputPath = (Get-Location).Path,

    # Inclui roles/role groups sem nenhum membro
    [switch]$IncludeEmptyRoles,

    # Não expande membros de grupos atribuídos às roles
    [switch]$SkipGroupExpansion,
    [switch]$UseDeviceCode,

    # Autenticação app-only (opcional)
    [string]$TenantId,
    [string]$ClientId,
    [string]$CertificateThumbprint,
    # Domínio .onmicrosoft.com - obrigatório para Purview app-only
    [string]$Organization,

    # UPN para o login interativo do Purview (opcional)
    [string]$UserPrincipalName
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Off

#region ---------- Estado ----------
$script:RoleRows      = New-Object System.Collections.Generic.List[object]
$script:MemberRows    = New-Object System.Collections.Generic.List[object]
$script:Issues        = New-Object System.Collections.Generic.List[object]
$script:PrincipalById = @{}
$script:GroupMembers  = @{}
$script:AuNames       = @{}
$script:GraphReady    = $false
$MaxCellLength        = 32000
#endregion

#region ---------- Helpers ----------
function Write-Step([string]$Message) { Write-Host "[$(Get-Date -Format HH:mm:ss)] $Message" -ForegroundColor Cyan }

function Add-Issue([string]$Workload, [string]$Step, [string]$Message) {
    Write-Warning "[$Workload] $Step - $Message"
    $script:Issues.Add([pscustomobject]@{ Workload = $Workload; Etapa = $Step; Mensagem = $Message })
}

function Limit-Text([string]$Text) {
    if ($Text -and $Text.Length -gt $MaxCellLength) { return $Text.Substring(0, $MaxCellLength) + ' ...(truncado)' }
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
            $script:PrincipalById[$id] = [pscustomobject]@{ Id = $id; DisplayName = '(objeto excluído ou não encontrado)'; UPN = ''; Type = 'Unknown' }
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
    catch { Add-Issue $Workload 'Expansão de grupo' "Grupo $GroupId : $($_.Exception.Message)" }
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
    if (-not $ScopeId -or $ScopeId -eq '/') { return 'Tenant (/)' }
    if ($ScopeId -match '^/administrativeUnits/(.+)$') { return "Admin Unit: $(Get-AuName $Matches[1])" }
    return $ScopeId
}

# Adiciona a linha do membro direto e, se for grupo, as linhas dos membros transitivos
function Add-MemberRows {
    param($Base, $Principal)
    $script:MemberRows.Add([pscustomobject]([ordered]@{
                Workload          = $Base.Workload
                RoleGroup         = $Base.RoleGroup
                Roles             = $Base.Roles
                AssignmentType    = $Base.AssignmentType
                AssignmentName    = $Base.AssignmentName
                Scope             = $Base.Scope
                MemberDisplayName = $Principal.DisplayName
                MemberUPN         = $Principal.UPN
                MemberType        = $Principal.Type
                ViaGroup          = ''
                MemberId          = $Principal.Id
            }))
    if ($Principal.Type -eq 'Group' -and $Principal.Id -and -not $SkipGroupExpansion -and $script:GraphReady) {
        foreach ($m in (Get-GroupTransitiveMembers $Principal.Id $Base.Workload)) {
            $script:MemberRows.Add([pscustomobject]([ordered]@{
                        Workload          = $Base.Workload
                        RoleGroup         = $Base.RoleGroup
                        Roles             = $Base.Roles
                        AssignmentType    = $Base.AssignmentType
                        AssignmentName    = $Base.AssignmentName
                        Scope             = $Base.Scope
                        MemberDisplayName = $m.DisplayName
                        MemberUPN         = $m.UPN
                        MemberType        = $m.Type
                        ViaGroup          = $Principal.DisplayName
                        MemberId          = $m.Id
                    }))
        }
    }
}

function Add-RoleRow($Workload, $RoleGroup, $RoleGroupDescription, $Role, $RoleDescription, $IsBuiltIn, [string[]]$Permissions) {
    $perms = @($Permissions | Where-Object { $_ } | Sort-Object -Unique)
    $script:RoleRows.Add([pscustomobject]([ordered]@{
                Workload             = $Workload
                RoleGroup            = $RoleGroup
                RoleGroupDescription = $RoleGroupDescription
                Role                 = $Role
                RoleDescription      = $RoleDescription
                IsBuiltIn            = $IsBuiltIn
                PermissionCount      = $perms.Count
                Permissions          = Limit-Text ($perms -join '; ')
            }))
}
#endregion

#region ---------- Conexões ----------
function Connect-Graph {
    if (-not (Get-Module -ListAvailable Microsoft.Graph.Authentication)) {
        throw 'Módulo Microsoft.Graph.Authentication não encontrado. Execute: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
    }
    Import-Module Microsoft.Graph.Authentication
    $scopes = @('RoleManagement.Read.Directory', 'RoleEligibilitySchedule.Read.Directory', 'RoleAssignmentSchedule.Read.Directory',
        'RoleManagement.Read.Defender', 'Directory.Read.All')
    # Evita reaproveitar token/contexto de outro tenant (cache em disco e login via WAM do Windows)
    try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch {}
    $expectedTenant = $null
    if ($TenantId) {
        $expectedTenant = $TenantId
        if ($TenantId -notmatch '^[0-9a-fA-F-]{36}$') {
            try {
                $issuer = (Invoke-RestMethod "https://login.microsoftonline.com/$TenantId/v2.0/.well-known/openid-configuration").issuer
                $expectedTenant = ($issuer -split '/')[3]
            }
            catch { throw "Não foi possível resolver o tenant '$TenantId': $($_.Exception.Message)" }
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
    else { Connect-MgGraph -Scopes $scopes -ContextScope Process -NoWelcome }
    $ctx = Get-MgContext
    if ($expectedTenant -and $ctx.TenantId -ne $expectedTenant) {
        Disconnect-MgGraph | Out-Null
        throw "Graph conectou no tenant $($ctx.TenantId), mas foi solicitado $expectedTenant. Use uma conta do tenant correto."
    }
    Write-Step "Graph conectado: $($ctx.Account)$($ctx.AppName) | Tenant $($ctx.TenantId)"
    $script:GraphReady = $true
}

function Connect-Purview {
    if (-not (Get-Module -ListAvailable ExchangeOnlineManagement)) {
        throw 'Módulo ExchangeOnlineManagement não encontrado. Execute: Install-Module ExchangeOnlineManagement -Scope CurrentUser'
    }
    Import-Module ExchangeOnlineManagement
    if ($ClientId -and $CertificateThumbprint) {
        if (-not $Organization) { throw 'Para Purview app-only informe -Organization (ex.: contoso.onmicrosoft.com).' }
        Connect-IPPSSession -AppId $ClientId -CertificateThumbprint $CertificateThumbprint -Organization $Organization -ShowBanner:$false
    }
    elseif ($UserPrincipalName) { Connect-IPPSSession -UserPrincipalName $UserPrincipalName -ShowBanner:$false }
    else { Connect-IPPSSession -ShowBanner:$false }
    Write-Step 'Security & Compliance PowerShell conectado.'
}
#endregion

#region ---------- Coleta: Entra ----------
function Get-EntraData {
    $wl = 'Entra'
    Write-Step 'Entra: lendo definições de roles...'
    $defs = Invoke-GraphPaged 'v1.0/roleManagement/directory/roleDefinitions'
    $defById = @{}
    foreach ($d in $defs) { $defById[$d.id] = $d }

    Write-Step 'Entra: lendo atribuições ativas...'
    $active = Invoke-GraphPaged 'v1.0/roleManagement/directory/roleAssignments'

    # Diferencia permanente x ativado via PIM
    $activatedKeys = @{}
    try {
        $inst = Invoke-GraphPaged 'v1.0/roleManagement/directory/roleAssignmentScheduleInstances'
        foreach ($i in $inst) {
            if ($i.assignmentType -eq 'Activated') { $activatedKeys["$($i.roleDefinitionId)|$($i.principalId)|$($i.directoryScopeId)"] = $i.endDateTime }
        }
    }
    catch { Add-Issue $wl 'PIM (ativações)' "Não foi possível diferenciar ativações PIM: $($_.Exception.Message)" }

    Write-Step 'Entra: lendo atribuições elegíveis (PIM)...'
    $eligible = @()
    try { $eligible = Invoke-GraphPaged 'v1.0/roleManagement/directory/roleEligibilityScheduleInstances' }
    catch { Add-Issue $wl 'PIM (elegíveis)' "Elegíveis não coletados (requer Entra ID P2 e RoleEligibilitySchedule.Read.Directory): $($_.Exception.Message)" }

    Resolve-Principals (@($active | ForEach-Object principalId) + @($eligible | ForEach-Object principalId))

    $assignments = @()
    foreach ($a in $active) {
        $key = "$($a.roleDefinitionId)|$($a.principalId)|$($a.directoryScopeId)"
        if ($activatedKeys.ContainsKey($key)) { $type = "Ativo (PIM ativado até $($activatedKeys[$key]))" } else { $type = 'Ativo (permanente)' }
        $assignments += [pscustomobject]@{ RoleId = $a.roleDefinitionId; PrincipalId = $a.principalId; Scope = $a.directoryScopeId; Type = $type }
    }
    foreach ($e in $eligible) {
        $assignments += [pscustomobject]@{ RoleId = $e.roleDefinitionId; PrincipalId = $e.principalId; Scope = $e.directoryScopeId; Type = 'Elegível (PIM)' }
    }

    $usedRoleIds = @($assignments | ForEach-Object RoleId | Select-Object -Unique)
    foreach ($d in ($defs | Sort-Object displayName)) {
        if (-not $IncludeEmptyRoles -and $usedRoleIds -notcontains $d.id) { continue }
        $perms = @($d.rolePermissions | ForEach-Object { $_.allowedResourceActions })
        Add-RoleRow $wl $d.displayName $d.description $d.displayName $d.description $d.isBuiltIn $perms
    }

    foreach ($a in $assignments) {
        $d = $defById[$a.RoleId]
        $roleName = $(if ($d) { $d.displayName } else { $a.RoleId })
        $base = @{ Workload = $wl; RoleGroup = $roleName; Roles = $roleName; AssignmentType = $a.Type; AssignmentName = ''; Scope = (Format-EntraScope $a.Scope) }
        Add-MemberRows -Base $base -Principal $script:PrincipalById[$a.PrincipalId]
    }
    Write-Step "Entra: $($usedRoleIds.Count) roles com atribuição, $($assignments.Count) atribuições."
}
#endregion

#region ---------- Coleta: Defender XDR (Unified RBAC) ----------
function Get-DefenderData {
    $wl = 'Defender'
    Write-Step 'Defender: lendo roles do Defender XDR Unified RBAC (Graph beta)...'
    try {
        $defs = Invoke-GraphPaged 'beta/roleManagement/defender/roleDefinitions'
        $assigns = Invoke-GraphPaged 'beta/roleManagement/defender/roleAssignments'
    }
    catch {
        Add-Issue $wl 'Unified RBAC' "Falha ao ler /roleManagement/defender (Unified RBAC ativo? permissão RoleManagement.Read.Defender?): $($_.Exception.Message)"
        return
    }

    Resolve-Principals @($assigns | ForEach-Object { $_.principalIds })

    $defById = @{}
    foreach ($d in $defs) { $defById[$d.id] = $d }
    $usedRoleIds = @($assigns | ForEach-Object roleDefinitionId | Select-Object -Unique)

    foreach ($d in ($defs | Sort-Object displayName)) {
        if (-not $IncludeEmptyRoles -and $usedRoleIds -notcontains $d.id) { continue }
        $perms = @($d.rolePermissions | ForEach-Object { $_.allowedResourceActions })
        Add-RoleRow $wl $d.displayName $d.description $d.displayName $d.description $d.isBuiltIn $perms
    }

    foreach ($a in $assigns) {
        $d = $defById[$a.roleDefinitionId]
        $roleName = $(if ($d) { $d.displayName } else { $a.roleDefinitionId })
        $scopes = @(@($a.directoryScopeIds) + @($a.appScopeIds) | Where-Object { $_ } | Select-Object -Unique)
        $base = @{
            Workload = $wl; RoleGroup = $roleName; Roles = $roleName; AssignmentType = 'Atribuição Unified RBAC'
            AssignmentName = $a.displayName; Scope = $(if ($scopes.Count) { $scopes -join '; ' } else { 'Todos' })
        }
        foreach ($p in @($a.principalIds)) { Add-MemberRows -Base $base -Principal $script:PrincipalById[$p] }
    }
    Write-Step "Defender: $($defs.Count) roles, $($assigns.Count) atribuições."
    if ($defs.Count -eq 0) {
        Add-Issue $wl 'Unified RBAC' 'Nenhuma role retornada pelo Unified RBAC do Defender XDR (sem roles customizadas criadas ou Unified RBAC não ativado). Roles de Email & collaboration aparecem na aba Purview.'
    }
}
#endregion

#region ---------- Coleta: Purview (Security & Compliance) ----------
function Get-PurviewData {
    $wl = 'Purview'
    Write-Step 'Purview: lendo role groups...'
    $roleGroups = @(Get-RoleGroup -ResultSize Unlimited)

    $roleDesc = @{}
    if (Get-Command Get-ManagementRole -ErrorAction SilentlyContinue) {
        try { foreach ($r in (Get-ManagementRole)) { $roleDesc[$r.Name] = $r.Description } }
        catch { Add-Issue $wl 'Descrição das roles' $_.Exception.Message }
    }

    $i = 0
    foreach ($rg in ($roleGroups | Sort-Object DisplayName)) {
        $i++
        $rgName = $(if ($rg.DisplayName) { $rg.DisplayName } else { $rg.Name })
        Write-Progress -Activity 'Purview role groups' -Status $rgName -PercentComplete (($i / $roleGroups.Count) * 100)

        # O Identity (DN) pode ser ambíguo ("matches multiple entries"); usa GUID primeiro.
        $members = @()
        $lastErr = $null
        $ids = @([string]$rg.Guid, [string]$rg.ExchangeObjectId, [string]$rg.Name, [string]$rg.Identity) | Where-Object { $_ } | Select-Object -Unique
        foreach ($id in $ids) {
            try { $members = @(Get-RoleGroupMember -Identity $id -ResultSize Unlimited -ErrorAction Stop); $lastErr = $null; break }
            catch { $lastErr = $_.Exception.Message }
        }
        if ($lastErr) { Add-Issue $wl 'Membros' "$rgName : $lastErr" }

        if (-not $IncludeEmptyRoles -and $members.Count -eq 0) { continue }

        $roles = @($rg.Roles | ForEach-Object { Get-LeafName ([string]$_) } | Sort-Object -Unique)
        foreach ($r in $roles) { Add-RoleRow $wl $rgName $rg.Description $r $roleDesc[$r] '' @() }
        if ($roles.Count -eq 0) { Add-RoleRow $wl $rgName $rg.Description '(sem roles)' '' '' @() }

        $base = @{ Workload = $wl; RoleGroup = $rgName; Roles = ($roles -join '; '); AssignmentType = 'Membro do role group'; AssignmentName = ''; Scope = 'Organização' }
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
    Write-Progress -Activity 'Purview role groups' -Completed
    Write-Step "Purview: $($roleGroups.Count) role groups lidos."
}
#endregion

#region ---------- Relatórios ----------
function Get-UserSummary {
    $MemberRows | Where-Object { $_.MemberType -ne 'Group' } |
    Group-Object { if ($_.MemberId) { $_.MemberId } else { "$($_.MemberUPN)|$($_.MemberDisplayName)" } } | ForEach-Object {
        $f = $_.Group[0]
        $grp = $_.Group
        $fmt = {
            param($wl)
            ($grp | Where-Object Workload -eq $wl | ForEach-Object {
                $s = $_.RoleGroup
                if ($_.ViaGroup) { $s += " (via $($_.ViaGroup))" }
                if ($_.AssignmentType -like 'Eleg*') { $s += ' [Elegível]' }
                $s
            } | Sort-Object -Unique) -join '; '
        }
        [pscustomobject]([ordered]@{
                MemberDisplayName = $f.MemberDisplayName
                MemberUPN         = $f.MemberUPN
                MemberType        = $f.MemberType
                TotalAssignments  = $grp.Count
                Entra             = Limit-Text (& $fmt 'Entra')
                Defender          = Limit-Text (& $fmt 'Defender')
                Purview           = Limit-Text (& $fmt 'Purview')
            })
    } | Sort-Object TotalAssignments -Descending
}

function Get-Summary {
    foreach ($wl in $Workloads) {
        $m = @($MemberRows | Where-Object Workload -eq $wl)
        [pscustomobject]([ordered]@{
                Workload             = $wl
                RoleGroups           = @($RoleRows | Where-Object Workload -eq $wl | Select-Object -ExpandProperty RoleGroup -Unique).Count
                Roles                = @($RoleRows | Where-Object Workload -eq $wl | Select-Object -ExpandProperty Role -Unique).Count
                Atribuicoes          = $m.Count
                UsuariosUnicos       = @($m | Where-Object MemberType -notin @('Group', 'ServicePrincipal') | ForEach-Object { if ($_.MemberId) { $_.MemberId } else { $_.MemberUPN } } | Select-Object -Unique).Count
                GruposAtribuidos     = @($m | Where-Object MemberType -eq 'Group' | Select-Object -ExpandProperty MemberDisplayName -Unique).Count
                ServicePrincipals    = @($m | Where-Object MemberType -eq 'ServicePrincipal' | Select-Object -ExpandProperty MemberId -Unique).Count
                AtribuicoesElegiveis = @($m | Where-Object AssignmentType -like 'Eleg*').Count
            })
    }
}

function Export-HtmlReport([string]$Path, $Summary, $UserSummary) {
    $sb = New-Object System.Text.StringBuilder
    $e = { param($s) [System.Net.WebUtility]::HtmlEncode([string]$s) }
    $tenant = ''
    if ($script:GraphReady) { $tenant = (Get-MgContext).TenantId }

    [void]$sb.Append(@"
<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><title>Relatório de Permissões - Entra / Defender / Purview</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f5f6fa;color:#222}
header{background:#FCFC30;color:#1B2A6B;padding:18px 28px;border-bottom:5px solid #465EFF}header h1{margin:0;font-size:22px;color:#1B2A6B}header p{margin:4px 0 0;font-size:13px;color:#1B2A6B}
main{padding:20px 28px}
.cards{display:flex;gap:14px;flex-wrap:wrap;margin-bottom:18px}
.card{background:#fff;border-radius:8px;padding:14px 18px;min-width:210px;box-shadow:0 1px 3px rgba(0,0,0,.12);border-top:5px solid #FCFC30}
.card h3{margin:0 0 8px;font-size:15px;color:#465EFF}.card div{font-size:13px;line-height:1.6}
.tabs{display:flex;gap:6px;margin:10px 0}.tabs button{border:0;padding:8px 16px;border-radius:6px 6px 0 0;background:#e4e7f5;color:#1B2A6B;cursor:pointer;font-size:14px}
.tabs button.active{background:#465EFF;color:#FCFC30;font-weight:600}
.panel{display:none;background:#fff;padding:16px;border-radius:0 8px 8px 8px;box-shadow:0 1px 3px rgba(0,0,0,.12);border-top:3px solid #465EFF}.panel.active{display:block}
#q{width:420px;padding:8px 10px;border:1px solid #b9c3d0;border-radius:6px;font-size:14px}#q:focus{outline:2px solid #465EFF;border-color:#465EFF}
details{border:1px solid #dde3ea;border-radius:6px;margin:8px 0;background:#fff}
details.rg>summary{border-left:5px solid #FCFC30}details.rg[open]>summary{background:#FEFED6}
summary{padding:9px 12px;cursor:pointer;font-weight:600;color:#1B2A6B}summary .meta{font-weight:400;color:#555;font-size:12px;margin-left:8px}
.body{padding:4px 14px 12px}.desc{color:#555;font-size:13px;margin:6px 0}
table{border-collapse:collapse;width:100%;font-size:12.5px;margin:6px 0}th,td{border:1px solid #dde3ea;padding:5px 7px;text-align:left;vertical-align:top}
th{background:#FCFC30;color:#1B2A6B}tr:nth-child(even) td{background:#fafbff}
.tag{display:inline-block;padding:1px 7px;border-radius:10px;font-size:11px;background:#e4e7ff;color:#1B2A6B}
.tag.el{background:#FEFEB0;color:#5c5200}.tag.pim{background:#e6f5e9;color:#1e6b2f}
.perm{font-family:Consolas,monospace;font-size:11.5px;color:#333;max-height:220px;overflow:auto;white-space:pre-line}
.warn{background:#FEFED6;border-left:4px solid #465EFF;padding:8px 12px;margin:6px 0;font-size:13px}
</style></head><body>
<header><h1>Relatório de Permissões Administrativas &mdash; Entra ID, Defender XDR e Purview</h1>
<p>Gerado em $(Get-Date -Format 'dd/MM/yyyy HH:mm') | Tenant: $(& $e $tenant) | Workloads: $(& $e ($Workloads -join ', '))</p></header><main>
<div class="cards">
"@)
    foreach ($s in $Summary) {
        [void]$sb.Append("<div class='card'><h3>$(& $e $s.Workload)</h3><div>Role groups / roles: <b>$($s.RoleGroups)</b><br>Atribuições: <b>$($s.Atribuicoes)</b><br>Usuários únicos: <b>$($s.UsuariosUnicos)</b><br>Grupos atribuídos: <b>$($s.GruposAtribuidos)</b><br>Service principals: <b>$($s.ServicePrincipals)</b><br>Elegíveis (PIM): <b>$($s.AtribuicoesElegiveis)</b></div></div>")
    }
    [void]$sb.Append("</div><input id='q' placeholder='Buscar role group, role, usuário, UPN...' oninput='filt()'><div class='tabs'>")
    $tabs = @($Workloads) + @('PorUsuario')
    if ($Issues.Count) { $tabs += 'Avisos' }
    $first = $true
    foreach ($t in $tabs) {
        $label = switch ($t) { 'PorUsuario' { 'Por usuário' } 'Avisos' { "Avisos ($($Issues.Count))" } default { $t } }
        [void]$sb.Append("<button class='$(if($first){'active'})' onclick=""tab('$t',this)"">$label</button>")
        $first = $false
    }
    [void]$sb.Append('</div>')

    $first = $true
    foreach ($wl in $Workloads) {
        [void]$sb.Append("<div class='panel$(if($first){' active'})' id='p-$wl'>")
        $first = $false
        if ($wl -eq 'Purview') { [void]$sb.Append("<div class='warn'>Os role groups do Security &amp; Compliance também representam os <i>Email &amp; collaboration roles</i> do portal do Microsoft Defender.</div>") }
        $groups = @($RoleRows | Where-Object Workload -eq $wl | Group-Object RoleGroup | Sort-Object Name)
        if (-not $groups.Count) { [void]$sb.Append("<p>Nenhum dado coletado.</p>") }
        foreach ($g in $groups) {
            $mem = @($MemberRows | Where-Object { $_.Workload -eq $wl -and $_.RoleGroup -eq $g.Name })
            $direct = @($mem | Where-Object { -not $_.ViaGroup }).Count
            [void]$sb.Append("<details class='rg'><summary>$(& $e $g.Name)<span class='meta'>$(@($g.Group).Count) role(s) &middot; $direct membro(s) direto(s) &middot; $($mem.Count - $direct) via grupo</span></summary><div class='body'>")
            $desc = $g.Group[0].RoleGroupDescription
            if ($desc) { [void]$sb.Append("<div class='desc'>$(& $e $desc)</div>") }
            [void]$sb.Append('<b>Roles</b><table><tr><th>Role</th><th>Descrição</th><th>Built-in</th><th>Permissões</th></tr>')
            foreach ($r in $g.Group) {
                $perm = ''
                if ($r.PermissionCount) { $perm = "<details><summary class='meta'>$($r.PermissionCount) ação(ões)</summary><div class='perm'>$(& $e ($r.Permissions -replace '; ', "`n"))</div></details>" }
                [void]$sb.Append("<tr><td>$(& $e $r.Role)</td><td>$(& $e $r.RoleDescription)</td><td>$(& $e $r.IsBuiltIn)</td><td>$perm</td></tr>")
            }
            [void]$sb.Append('</table><b>Membros</b>')
            if ($mem.Count) {
                [void]$sb.Append('<table><tr><th>Nome</th><th>UPN / Identificador</th><th>Tipo</th><th>Via grupo</th><th>Atribuição</th><th>Nome da atribuição</th><th>Escopo</th></tr>')
                foreach ($m in ($mem | Sort-Object ViaGroup, MemberDisplayName)) {
                    $cls = ''
                    if ($m.AssignmentType -like 'Eleg*') { $cls = ' el' } elseif ($m.AssignmentType -like '*PIM ativado*') { $cls = ' pim' }
                    [void]$sb.Append("<tr><td>$(& $e $m.MemberDisplayName)</td><td>$(& $e $m.MemberUPN)</td><td>$(& $e $m.MemberType)</td><td>$(& $e $m.ViaGroup)</td><td><span class='tag$cls'>$(& $e $m.AssignmentType)</span></td><td>$(& $e $m.AssignmentName)</td><td>$(& $e $m.Scope)</td></tr>")
                }
                [void]$sb.Append('</table>')
            }
            else { [void]$sb.Append('<p class="desc">Sem membros.</p>') }
            [void]$sb.Append('</div></details>')
        }
        [void]$sb.Append('</div>')
    }

    [void]$sb.Append("<div class='panel' id='p-PorUsuario'><table class='flt'><tr><th>Nome</th><th>UPN</th><th>Tipo</th><th>Total</th><th>Entra</th><th>Defender</th><th>Purview</th></tr>")
    foreach ($u in $UserSummary) {
        [void]$sb.Append("<tr><td>$(& $e $u.MemberDisplayName)</td><td>$(& $e $u.MemberUPN)</td><td>$(& $e $u.MemberType)</td><td>$($u.TotalAssignments)</td><td>$(& $e $u.Entra)</td><td>$(& $e $u.Defender)</td><td>$(& $e $u.Purview)</td></tr>")
    }
    [void]$sb.Append('</table></div>')

    if ($Issues.Count) {
        [void]$sb.Append("<div class='panel' id='p-Avisos'><table><tr><th>Workload</th><th>Etapa</th><th>Mensagem</th></tr>")
        foreach ($i in $Issues) { [void]$sb.Append("<tr><td>$(& $e $i.Workload)</td><td>$(& $e $i.Etapa)</td><td>$(& $e $i.Mensagem)</td></tr>") }
        [void]$sb.Append('</table></div>')
    }

    [void]$sb.Append(@'
</main><script>
function tab(id,b){document.querySelectorAll('.panel').forEach(p=>p.classList.remove('active'));document.querySelectorAll('.tabs button').forEach(x=>x.classList.remove('active'));document.getElementById('p-'+id).classList.add('active');b.classList.add('active');}
function filt(){var q=document.getElementById('q').value.toLowerCase();
document.querySelectorAll('details.rg').forEach(d=>{var hit=!q||d.textContent.toLowerCase().indexOf(q)>-1;d.style.display=hit?'':'none';d.open=!!q&&hit;});
document.querySelectorAll('table.flt tr').forEach((r,i)=>{if(i>0)r.style.display=(!q||r.textContent.toLowerCase().indexOf(q)>-1)?'':'none';});}
</script></body></html>
'@)
    [System.IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object System.Text.UTF8Encoding($true)))
}

function Export-ExcelReport([string]$Path, $Summary, $UserSummary) {
    $sheets = [ordered]@{
        Resumo           = [object[]]$Summary
        RoleGroups_Roles = [object[]]$RoleRows
        Membros          = [object[]]$MemberRows
        PorUsuario       = [object[]]$UserSummary
        Avisos           = [object[]]$Issues
    }
    if (Get-Module -ListAvailable ImportExcel) {
        Import-Module ImportExcel
        if (Test-Path $Path) { Remove-Item $Path -Force }
        foreach ($name in $sheets.Keys) {
            $data = $sheets[$name]
            if (-not $data.Count) { $data = @([pscustomobject]@{ Info = 'Sem dados' }) }
            $pkg = $data | Export-Excel -Path $Path -WorksheetName $name -TableName "t_$name" -TableStyle Light1 -AutoSize -FreezeTopRow -BoldTopRow -MaxAutoSizeRows 500 -PassThru
            $ws = $pkg.Workbook.Worksheets[$name]
            $hdr = $ws.Cells[1, 1, 1, $ws.Dimension.End.Column].Style
            $hdr.Fill.PatternType = [OfficeOpenXml.Style.ExcelFillStyle]::Solid
            $hdr.Fill.BackgroundColor.SetColor([System.Drawing.Color]::FromArgb(0xFC, 0xFC, 0x30))
            $hdr.Font.Color.SetColor([System.Drawing.Color]::FromArgb(0x1B, 0x2A, 0x6B))
            $ws.TabColor = [System.Drawing.Color]::FromArgb(0xFC, 0xFC, 0x30)
            Close-ExcelPackage $pkg
        }
        return $Path
    }
    Add-Issue 'Relatório' 'Excel' 'Módulo ImportExcel não encontrado; gerando CSVs. Instale com: Install-Module ImportExcel -Scope CurrentUser'
    $base = [System.IO.Path]::ChangeExtension($Path, $null).TrimEnd('.')
    foreach ($name in $sheets.Keys) { $sheets[$name] | Export-Csv "$base`_$name.csv" -NoTypeInformation -Encoding UTF8 -Delimiter ';' }
    return "$base`_*.csv"
}
#endregion

#region ---------- Execução ----------
if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd_HHmm'
$htmlPath = Join-Path $OutputPath "RolePermissionsReport_$stamp.html"
$xlsxPath = Join-Path $OutputPath "RolePermissionsReport_$stamp.xlsx"

# Purview conecta ANTES do Graph: no PowerShell 5.1 o módulo que carrega primeiro fixa a versão da MSAL;
# se o Graph carregar antes, o Connect-IPPSSession falha com "Method not found ... WithBroker".
$purviewConnected = $false
if ($Workloads -contains 'Purview') {
    try { Connect-Purview; $purviewConnected = $true }
    catch { Add-Issue 'Purview' 'Conexão' $_.Exception.Message }
}

# Graph é usado por Entra/Defender e para expandir grupos atribuídos no Purview
try { Connect-Graph }
catch {
    Add-Issue 'Graph' 'Conexão' $_.Exception.Message
    if ($Workloads -contains 'Entra' -or $Workloads -contains 'Defender') { throw }
}

if ($Workloads -contains 'Entra') { try { Get-EntraData } catch { Add-Issue 'Entra' 'Coleta' $_.Exception.Message } }
if ($Workloads -contains 'Defender') { try { Get-DefenderData } catch { Add-Issue 'Defender' 'Coleta' $_.Exception.Message } }
if ($purviewConnected) {
    try { Get-PurviewData }
    catch { Add-Issue 'Purview' 'Coleta' $_.Exception.Message }
}

$RoleRows = $script:RoleRows
$MemberRows = $script:MemberRows
$Issues = $script:Issues

Write-Step 'Gerando relatórios...'
$summary = @(Get-Summary)
$userSummary = @(Get-UserSummary)
Export-HtmlReport -Path $htmlPath -Summary $summary -UserSummary $userSummary
$excelOut = Export-ExcelReport -Path $xlsxPath -Summary $summary -UserSummary $userSummary

$summary | Format-Table -AutoSize
Write-Host "HTML : $htmlPath" -ForegroundColor Green
Write-Host "Excel: $excelOut" -ForegroundColor Green
if ($Issues.Count) { Write-Host "$($Issues.Count) aviso(s) registrados - veja a aba 'Avisos'." -ForegroundColor Yellow }
#endregion
