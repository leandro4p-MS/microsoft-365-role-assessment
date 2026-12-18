<#
.SYNOPSIS
    Inventories administrative permissions (RBAC) in Microsoft Entra ID, Microsoft Defender XDR, and Microsoft Purview.

.DESCRIPTION
    Collects the following data:
      - Entra ID: built-in and custom directory roles, allowed resource actions, active and eligible
        assignments, PIM activation status where available, and scope.
      - Defender: Defender XDR Unified RBAC (Graph beta /roleManagement/defender) role definitions,
        permissions, assignments, members, and scope IDs.
      - Purview: Security & Compliance role groups, their roles, and members from Get-RoleGroup
        and Get-RoleGroupMember. These also appear as Email & collaboration roles in Defender.

    The script uses Microsoft Graph to expand assigned groups into transitive members.
    The PIM tab records current assignments and eligibility for Entra roles and directly assigned groups.

    Output in -OutputPath:
      - RolePermissionsReport_<timestamp>.html (searchable report)
      - RolePermissionsReport_<timestamp>.xlsx (Summary, RoleGroups_Roles, Members, ByUser, PIM, Warnings)
        If ImportExcel is not installed, the script exports equivalent CSV files.

.REQUIREMENTS
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
    Install-Module ExchangeOnlineManagement        -Scope CurrentUser   (Purview)
    Install-Module ImportExcel                     -Scope CurrentUser   (Excel)

    Microsoft Graph permissions (delegated or application):
      RoleManagement.Read.Directory, RoleEligibilitySchedule.Read.Directory, RoleAssignmentSchedule.Read.Directory,
      RoleManagement.Read.Defender, Directory.Read.All
      PrivilegedEligibilitySchedule.Read.AzureADGroup and PrivilegedAssignmentSchedule.Read.AzureADGroup
      (PIM for Groups; not requested with -SkipGroupPim).
    Purview: an account authorized to read role groups and their members.
    PIM data requires applicable licensing and read access. Failed queries are reported as warnings.

.EXAMPLE
    .\Get-M365RolePermissionsReport.ps1

.EXAMPLE
    .\Get-M365RolePermissionsReport.ps1 -Workloads Entra,Purview -OutputPath C:\Reports -IncludeEmptyRoles

.EXAMPLE
    # App-only (certificate)
    .\Get-M365RolePermissionsReport.ps1 -TenantId <tenantId> -ClientId <appId> -CertificateThumbprint <thumb> -Organization contoso.onmicrosoft.com
#>
[CmdletBinding()]
param(
    [ValidateSet('Entra', 'Defender', 'Purview')]
    [string[]]$Workloads = @('Entra', 'Defender', 'Purview'),

    [string]$OutputPath = (Get-Location).Path,

    # Includes roles and role groups without members
    [switch]$IncludeEmptyRoles,

    # Do not expand members of assigned groups
    [switch]$SkipGroupExpansion,
    [switch]$SkipGroupPim,
    [switch]$UseDeviceCode,

    # App-only authentication (optional)
    [string]$TenantId,
    [string]$ClientId,
    [string]$CertificateThumbprint,
    # .onmicrosoft.com domain required for Purview app-only authentication
    [string]$Organization,

    # UPN for interactive Purview sign-in (optional)
    [string]$UserPrincipalName
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Off

#region ---------- State ----------
$script:RoleRows      = New-Object System.Collections.Generic.List[object]
$script:MemberRows    = New-Object System.Collections.Generic.List[object]
$script:Issues        = New-Object System.Collections.Generic.List[object]
$script:PimRows       = New-Object System.Collections.Generic.List[object]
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
            $script:PrincipalById[$id] = [pscustomobject]@{ Id = $id; DisplayName = '(object deleted or not found)'; UPN = ''; Type = 'Unknown' }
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
    catch { Add-Issue $Workload 'Group expansion' "Group ${GroupId}: $($_.Exception.Message)" }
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

# Retain the direct assignment alongside any expanded group members.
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

function Get-GroupPimData {
    $links = @($script:MemberRows | Where-Object { $_.MemberType -eq 'Group' -and -not $_.ViaGroup })
    $pending = New-Object System.Collections.Generic.List[object]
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
                    Add-Issue 'PIM for Groups' $source "Group ${groupId}: $($_.Exception.Message)"
                    @{ State = "${source}: not verified (query failed)" }
                }
            }
        )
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
    if (-not $SkipGroupPim) {
        $scopes += @('PrivilegedEligibilitySchedule.Read.AzureADGroup', 'PrivilegedAssignmentSchedule.Read.AzureADGroup')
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
    catch { Add-Issue $wl 'PIM activations' "Could not identify PIM activations: $($_.Exception.Message)" }

    Write-Step 'Entra: reading eligible PIM assignments...'
    $eligible = @()
    $eligibilityRead = $false
    try {
        $eligible = Invoke-GraphPaged 'v1.0/roleManagement/directory/roleEligibilityScheduleInstances'
        $eligibilityRead = $true
    }
    catch { Add-Issue $wl 'PIM eligibility' "Could not read eligible assignments. Check PIM licensing and RoleEligibilitySchedule.Read.Directory: $($_.Exception.Message)" }

    Resolve-Principals (@($active | ForEach-Object principalId) + @($eligible | ForEach-Object principalId))

    $assignments = @()
    foreach ($a in $active) {
        $instance = $scheduleByAssignmentId[$a.id]
        $type = if (-not $activeSchedulesRead) { 'Active (PIM not verified)' }
                elseif ($instance.assignmentType -eq 'Activated') { 'Active (PIM activated)' }
                elseif ($instance.assignmentType -eq 'Assigned' -and $instance.endDateTime) { 'Active (time-limited assignment)' }
                elseif ($instance.assignmentType -eq 'Assigned') { 'Active (no end date reported)' }
                else { 'Active (no linked PIM instance)' }
        $scope = if ($a.appScopeId) { "App: $($a.appScopeId)" } else { Format-EntraScope $a.directoryScopeId }
        $assignments += [pscustomobject]@{ RoleId = $a.roleDefinitionId; PrincipalId = $a.principalId; Scope = $scope; Type = $type; Instance = $instance }
    }
    foreach ($e in $eligible) {
        $scope = if ($e.appScopeId) { "App: $($e.appScopeId)" } else { Format-EntraScope $e.directoryScopeId }
        $assignments += [pscustomobject]@{ RoleId = $e.roleDefinitionId; PrincipalId = $e.principalId; Scope = $scope; Type = 'Eligible (PIM)'; Instance = $e }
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
        Add-Issue $wl 'Unified RBAC' "Could not read /roleManagement/defender. Check Unified RBAC activation and RoleManagement.Read.Defender: $($_.Exception.Message)"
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
            Workload = $wl; RoleGroup = $roleName; Roles = $roleName; AssignmentType = 'Unified RBAC assignment'
            AssignmentName = $a.displayName; Scope = $(if ($scopes.Count) { $scopes -join '; ' } else { 'All' })
        }
        foreach ($p in @($a.principalIds)) { Add-MemberRows -Base $base -Principal $script:PrincipalById[$p] }
    }
    Write-Step "Defender: $($defs.Count) roles, $($assigns.Count) assignments."
    if ($defs.Count -eq 0) {
        Add-Issue $wl 'Unified RBAC' 'Defender XDR Unified RBAC returned no roles. Check whether custom roles exist and whether Unified RBAC is active. Email & collaboration roles appear in the Purview tab.'
    }
}
#endregion

#region ---------- Collection: Purview (Security & Compliance) ----------
function Get-PurviewData {
    $wl = 'Purview'
    Write-Step 'Purview: reading role groups...'
    $roleGroups = @(Get-RoleGroup -ResultSize Unlimited)

    $roleDesc = @{}
    if (Get-Command Get-ManagementRole -ErrorAction SilentlyContinue) {
        try { foreach ($r in (Get-ManagementRole)) { $roleDesc[$r.Name] = $r.Description } }
        catch { Add-Issue $wl 'Role descriptions' $_.Exception.Message }
    }

    $i = 0
    foreach ($rg in ($roleGroups | Sort-Object DisplayName)) {
        $i++
        $rgName = $(if ($rg.DisplayName) { $rg.DisplayName } else { $rg.Name })
        Write-Progress -Activity 'Purview role groups' -Status $rgName -PercentComplete (($i / $roleGroups.Count) * 100)

        # Try the GUID first: the distinguished name can match multiple entries.
        $members = @()
        $lastErr = $null
        $ids = @([string]$rg.Guid, [string]$rg.ExchangeObjectId, [string]$rg.Name, [string]$rg.Identity) | Where-Object { $_ } | Select-Object -Unique
        foreach ($id in $ids) {
            try { $members = @(Get-RoleGroupMember -Identity $id -ResultSize Unlimited -ErrorAction Stop); $lastErr = $null; break }
            catch { $lastErr = $_.Exception.Message }
        }
        if ($lastErr) { Add-Issue $wl 'Members' "${rgName}: $lastErr" }

        if (-not $IncludeEmptyRoles -and $members.Count -eq 0) { continue }

        $roles = @($rg.Roles | ForEach-Object { Get-LeafName ([string]$_) } | Sort-Object -Unique)
        foreach ($r in $roles) { Add-RoleRow $wl $rgName $rg.Description $r $roleDesc[$r] '' @() }
        if ($roles.Count -eq 0) { Add-RoleRow $wl $rgName $rg.Description '(no roles)' '' '' @() }

        $base = @{ Workload = $wl; RoleGroup = $rgName; Roles = ($roles -join '; '); AssignmentType = 'Role group member'; AssignmentName = ''; Scope = 'Organization' }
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
    Write-Step "Purview: read $($roleGroups.Count) role groups."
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
                if ($_.ViaGroup) { $s += " (via $($_.ViaGroup))" }
                if ($_.AssignmentType -eq 'Eligible (PIM)') { $s += ' [Eligible]' }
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
                Assignments          = $m.Count
                UniqueUsers          = @($m | Where-Object MemberType -notin @('Group', 'ServicePrincipal') | ForEach-Object { if ($_.MemberId) { $_.MemberId } else { $_.MemberUPN } } | Select-Object -Unique).Count
                AssignedGroups       = @($m | Where-Object MemberType -eq 'Group' | Select-Object -ExpandProperty MemberDisplayName -Unique).Count
                ServicePrincipals    = @($m | Where-Object MemberType -eq 'ServicePrincipal' | Select-Object -ExpandProperty MemberId -Unique).Count
                EligibleAssignments  = @($m | Where-Object AssignmentType -eq 'Eligible (PIM)').Count
            })
    }
}

function Export-HtmlReport([string]$Path, $Summary, $UserSummary) {
    $sb = New-Object System.Text.StringBuilder
    $e = { param($s) [System.Net.WebUtility]::HtmlEncode([string]$s) }
    $tenant = ''
    if ($script:GraphReady) { $tenant = (Get-MgContext).TenantId }

    [void]$sb.Append(@"
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Administrative Permissions Report - Entra / Defender / Purview</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f5f6f7;color:#23272b}
header{background:#252b31;color:#fff;padding:18px 28px}header h1{margin:0;font-size:22px}header p{margin:4px 0 0;font-size:13px;color:#cbd2d8}
main{padding:20px 28px}
.cards{display:flex;gap:14px;flex-wrap:wrap;margin-bottom:18px}
.card{background:#fff;border:1px solid #d5dadf;border-radius:8px;padding:14px 18px;min-width:210px}
.card h3{margin:0 0 8px;font-size:15px;color:#23272b}.card div{font-size:13px;line-height:1.6}
.tabs{display:flex;gap:6px;margin:10px 0}.tabs button{border:0;padding:8px 16px;border-radius:6px 6px 0 0;background:#eceff1;color:#37424b;cursor:pointer;font-size:14px}
.tabs button.active{background:#37424b;color:#fff;font-weight:600}
.panel{display:none;background:#fff;padding:16px;border:1px solid #d5dadf;border-radius:0 8px 8px 8px}.panel.active{display:block}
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
<header><h1>Administrative Permissions Report &mdash; Entra ID, Defender XDR, and Purview</h1>
<p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm') | Tenant: $(& $e $tenant) | Workloads: $(& $e ($Workloads -join ', '))</p></header><main>
<div class="cards">
"@)
    foreach ($s in $Summary) {
        [void]$sb.Append("<div class='card'><h3>$(& $e $s.Workload)</h3><div>Role groups / roles: <b>$($s.RoleGroups)</b><br>Assignments: <b>$($s.Assignments)</b><br>Unique users: <b>$($s.UniqueUsers)</b><br>Assigned groups: <b>$($s.AssignedGroups)</b><br>Service principals: <b>$($s.ServicePrincipals)</b><br>Eligible (PIM): <b>$($s.EligibleAssignments)</b></div></div>")
    }
    [void]$sb.Append("</div><input id='q' placeholder='Search role group, role, user, or UPN...' oninput='filt()'><div class='tabs'>")
    $tabs = @($Workloads) + @('ByUser', 'PIM')
    if ($Issues.Count) { $tabs += 'Warnings' }
    $first = $true
    foreach ($t in $tabs) {
        $label = switch ($t) { 'ByUser' { 'By user' } 'Warnings' { "Warnings ($($Issues.Count))" } default { $t } }
        [void]$sb.Append("<button class='$(if($first){'active'})' onclick=""tab('$t',this)"">$label</button>")
        $first = $false
    }
    [void]$sb.Append('</div>')

    $first = $true
    foreach ($wl in $Workloads) {
        [void]$sb.Append("<div class='panel$(if($first){' active'})' id='p-$wl'>")
        $first = $false
        if ($wl -eq 'Purview') { [void]$sb.Append("<div class='warn'>Security &amp; Compliance role groups also appear as <i>Email &amp; collaboration roles</i> in the Microsoft Defender portal.</div>") }
        $groups = @($RoleRows | Where-Object Workload -eq $wl | Group-Object RoleGroup | Sort-Object Name)
        if (-not $groups.Count) { [void]$sb.Append("<p>No data collected.</p>") }
        foreach ($g in $groups) {
            $mem = @($MemberRows | Where-Object { $_.Workload -eq $wl -and $_.RoleGroup -eq $g.Name })
            $direct = @($mem | Where-Object { -not $_.ViaGroup }).Count
            [void]$sb.Append("<details class='rg'><summary>$(& $e $g.Name)<span class='meta'>$(@($g.Group).Count) role(s) &middot; $direct direct member(s) &middot; $($mem.Count - $direct) via group</span></summary><div class='body'>")
            $desc = $g.Group[0].RoleGroupDescription
            if ($desc) { [void]$sb.Append("<div class='desc'>$(& $e $desc)</div>") }
            [void]$sb.Append('<b>Roles</b><table><tr><th>Role</th><th>Description</th><th>Built-in</th><th>Permissions</th></tr>')
            foreach ($r in $g.Group) {
                $perm = ''
                if ($r.PermissionCount) { $perm = "<details><summary class='meta'>$($r.PermissionCount) action(s)</summary><div class='perm'>$(& $e ($r.Permissions -replace '; ', "`n"))</div></details>" }
                [void]$sb.Append("<tr><td>$(& $e $r.Role)</td><td>$(& $e $r.RoleDescription)</td><td>$(& $e $r.IsBuiltIn)</td><td>$perm</td></tr>")
            }
            [void]$sb.Append('</table><b>Members</b>')
            if ($mem.Count) {
                [void]$sb.Append('<table><tr><th>Name</th><th>UPN / Identifier</th><th>Type</th><th>Via group</th><th>Assignment</th><th>Assignment name</th><th>Scope</th></tr>')
                foreach ($m in ($mem | Sort-Object ViaGroup, MemberDisplayName)) {
                    $cls = ''
                    if ($m.AssignmentType -eq 'Eligible (PIM)') { $cls = ' el' } elseif ($m.AssignmentType -eq 'Active (PIM activated)') { $cls = ' pim' }
                    [void]$sb.Append("<tr><td>$(& $e $m.MemberDisplayName)</td><td>$(& $e $m.MemberUPN)</td><td>$(& $e $m.MemberType)</td><td>$(& $e $m.ViaGroup)</td><td><span class='tag$cls'>$(& $e $m.AssignmentType)</span></td><td>$(& $e $m.AssignmentName)</td><td>$(& $e $m.Scope)</td></tr>")
                }
                [void]$sb.Append('</table>')
            }
            else { [void]$sb.Append('<p class="desc">No members.</p>') }
            [void]$sb.Append('</div></details>')
        }
        [void]$sb.Append('</div>')
    }

    [void]$sb.Append("<div class='panel' id='p-ByUser'><table class='flt'><tr><th>Name</th><th>UPN</th><th>Type</th><th>Total</th><th>Entra</th><th>Defender</th><th>Purview</th></tr>")
    foreach ($u in $UserSummary) {
        [void]$sb.Append("<tr><td>$(& $e $u.MemberDisplayName)</td><td>$(& $e $u.MemberUPN)</td><td>$(& $e $u.MemberType)</td><td>$($u.TotalAssignments)</td><td>$(& $e $u.Entra)</td><td>$(& $e $u.Defender)</td><td>$(& $e $u.Purview)</td></tr>")
    }
    [void]$sb.Append('</table></div>')

    [void]$sb.Append("<div class='panel' id='p-PIM'><p>Current instances from the sources queried. Eligibility is not active access, and group ownership is not membership. No observed instances does not mean PIM is not configured.</p>")
    if ($PimRows.Count) {
        $fields = $PimRows[0].PSObject.Properties.Name
        [void]$sb.Append("<table class='flt'><tr>")
        foreach ($field in $fields) { [void]$sb.Append("<th>$(& $e $field)</th>") }
        [void]$sb.Append('</tr>')
        foreach ($row in $PimRows) {
            [void]$sb.Append('<tr>')
            foreach ($field in $fields) { [void]$sb.Append("<td>$(& $e $row.$field)</td>") }
            [void]$sb.Append('</tr>')
        }
        [void]$sb.Append('</table>')
    } else { [void]$sb.Append('<p>No PIM rows collected. Check the warnings for any collection failures.</p>') }
    [void]$sb.Append('</div>')

    if ($Issues.Count) {
        [void]$sb.Append("<div class='panel' id='p-Warnings'><table><tr><th>Workload</th><th>Step</th><th>Message</th></tr>")
        foreach ($i in $Issues) { [void]$sb.Append("<tr><td>$(& $e $i.Workload)</td><td>$(& $e $i.Step)</td><td>$(& $e $i.Message)</td></tr>") }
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
        Summary          = [object[]]$Summary
        RoleGroups_Roles = [object[]]$RoleRows
        Members          = [object[]]$MemberRows
        ByUser           = [object[]]$UserSummary
        PIM              = [object[]]$PimRows
        Warnings         = [object[]]$Issues
    }
    if (Get-Module -ListAvailable ImportExcel) {
        Import-Module ImportExcel
        if (Test-Path $Path) { Remove-Item $Path -Force }
        foreach ($name in $sheets.Keys) {
            $data = $sheets[$name]
            if (-not $data.Count) { $data = @([pscustomobject]@{ Info = 'No data' }) }
            $pkg = $data | Export-Excel -Path $Path -WorksheetName $name -TableName "t_$name" -TableStyle Light1 -AutoSize -FreezeTopRow -BoldTopRow -MaxAutoSizeRows 500 -PassThru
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
    Add-Issue 'Report' 'Excel' 'ImportExcel module not found. Exporting CSVs. To enable Excel output, run: Install-Module ImportExcel -Scope CurrentUser'
    $base = [System.IO.Path]::ChangeExtension($Path, $null).TrimEnd('.')
    foreach ($name in $sheets.Keys) { $sheets[$name] | Export-Csv "$base`_$name.csv" -NoTypeInformation -Encoding UTF8 -Delimiter ';' }
    return "$base`_*.csv"
}
#endregion

#region ---------- Execution ----------
if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd_HHmm'
$htmlPath = Join-Path $OutputPath "RolePermissionsReport_$stamp.html"
$xlsxPath = Join-Path $OutputPath "RolePermissionsReport_$stamp.xlsx"

# Connect to Purview before Graph: on PowerShell 5.1 the first module fixes the MSAL version.
# If Graph loads first, Connect-IPPSSession can fail with "Method not found ... WithBroker".
$purviewConnected = $false
if ($Workloads -contains 'Purview') {
    try { Connect-Purview; $purviewConnected = $true }
    catch { Add-Issue 'Purview' 'Connection' $_.Exception.Message }
}

# Graph is also used to look up groups assigned in Purview.
try { Connect-Graph }
catch {
    Add-Issue 'Graph' 'Connection' $_.Exception.Message
    if ($Workloads -contains 'Entra' -or $Workloads -contains 'Defender') { throw }
}

if ($Workloads -contains 'Entra') { try { Get-EntraData } catch { Add-Issue 'Entra' 'Collection' $_.Exception.Message } }
if ($Workloads -contains 'Defender') { try { Get-DefenderData } catch { Add-Issue 'Defender' 'Collection' $_.Exception.Message } }
if ($purviewConnected) {
    try { Get-PurviewData }
    catch { Add-Issue 'Purview' 'Collection' $_.Exception.Message }
}
Get-GroupPimData

$RoleRows = $script:RoleRows
$MemberRows = $script:MemberRows
$Issues = $script:Issues
$PimRows = @($script:PimRows | Sort-Object Workload, RoleGroup, Group, AccessPath, Status, Principal)

Write-Step 'Generating reports...'
$summary = @(Get-Summary)
$userSummary = @(Get-UserSummary)
Export-HtmlReport -Path $htmlPath -Summary $summary -UserSummary $userSummary
$excelOut = Export-ExcelReport -Path $xlsxPath -Summary $summary -UserSummary $userSummary

$summary | Format-Table -AutoSize
Write-Host "HTML : $htmlPath" -ForegroundColor Green
Write-Host "Excel: $excelOut" -ForegroundColor Green
if ($Issues.Count) { Write-Host "$($Issues.Count) warning(s) recorded. See the Warnings tab." -ForegroundColor Yellow }
#endregion
