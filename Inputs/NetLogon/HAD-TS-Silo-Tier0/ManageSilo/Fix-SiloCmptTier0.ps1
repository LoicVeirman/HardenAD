<#
    .SYNOPSIS
    Reconciliation script (State-Based) for the Tier 0 Authentication Silo (MACHINES).

    .DESCRIPTION
    This script is designed to be executed by a scheduled task (e.g., every hour/day).
    It ensures overall domain alignment with configuration-silo.xml requirements for computer accounts.
    It evaluates multi-OUs, multi-Groups, and comprehensive Exceptions lists.
#>

[CmdletBinding()]
Param()

# HMAD, and what PowerShell Core does not have: hmadCompat.psm1 is copied next to this script by the GPO.
if (-not (Get-Module -Name hmadCompat)) { Import-Module "$PSScriptRoot/hmadCompat.psm1" }

# --- UTILITY FUNCTIONS ---

Function Write-DebugLog
{
    Param(
        [Parameter(Mandatory=$true, Position=0)]
        [ValidateSet("inf","warn","error")]
        [String]$EventType,

        [Parameter(Mandatory=$true, Position=1)]
        [String]$EventMsg
    )

    Switch ($EventType)
    {
        "inf"   { $EventIs = "[INFORMATION]" }
        "warn"  { $EventIs = "[  WARNING  ]" }
        "error" { $EventIs = "[  !ERROR!  ]" }
    }

    $toAppend = @()
    foreach ($line in ($EventMsg -split "`n"))
    {
        $toAppend += "$(Get-Date -Format "yyyy/MM/dd HH:mm:ss")`t$EventIs`t$line"
    }
    Return $toAppend
}

Function Export-DebugLog
{
    Param(
        [Parameter(Mandatory=$true, Position=0)]
        [array]$MsgArray,

        [Parameter(Mandatory=$true, Position=1)]
        [String]$LogFilePath
    )

    $MsgArray += Write-DebugLog inf "--------------------`n###  SYNC END    ###`n--------------------"
    
    $LogDir = Split-Path -Parent $LogFilePath
    if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Force -Path $LogDir | Out-Null }

    $MsgArray | Out-File $LogFilePath -Encoding utf8 -Append

    if (-not((Get-CimInstance -ClassName Win32_OperatingSystem).Name -like "*2008*")) 
    {
        $Backup = Get-Content $LogFilePath -Tail 10000 
        $Backup | Out-File $LogFilePath -Force -Encoding utf8
    }
}

Function ConvertTo-LdapFilterValue
{
    # RFC 4515: escape the characters that are special inside an LDAP filter assertion value.
    Param(
        [Parameter(Mandatory=$true, Position=0)]
        [AllowEmptyString()]
        [String]$Value
    )

    Return ($Value -replace '\\','\5c' -replace '\*','\2a' -replace '\(','\28' -replace '\)','\29')
}

Function ConvertTo-ComparableAccountName
{
    # A computer sAMAccountName always ends with '$'. Administrators naturally write "SRV01" in <ExceptCmpt>,
    # which would never match "SRV01$". Normalise both sides before comparing.
    Param(
        [Parameter(Mandatory=$true, Position=0)]
        [AllowEmptyString()]
        [String]$Name
    )

    Return $Name.Trim().TrimEnd('$')
}

Function Get-GroupChainMemberDNs
{
    <#
        Returns the DistinguishedName of every object belonging to one of $GroupDNs, DIRECTLY OR THROUGH
        NESTED GROUPS, using LDAP_MATCHING_RULE_IN_CHAIN (1.2.840.113556.1.4.1941). The chain is walked
        server side, at any depth, without the 5000-entry cap of Get-ADGroupMember -Recursive.
        Resolved ONCE per run so the compliance matrix below stays a plain in-memory lookup.

        $Degraded is an OUT parameter. Pool source B runs the very same matching-rule query WITHOUT a
        try/catch: if the query succeeds there and fails here, the pool is full while the matrix is empty,
        every object reached through a group is judged out of scope, and the cleanup strips the lot. The
        caller therefore has to be told, and it disables the cleanup phase for the run.
    #>
    Param(
        [Parameter(Mandatory=$false, Position=0)]
        [AllowEmptyCollection()]
        [String[]]$GroupDNs,
        [Parameter(Mandatory=$false, Position=1)]
        [ref]$Degraded
    )

    $Members = @()

    foreach ($GroupDN in @($GroupDNs | Where-Object { -not [String]::IsNullOrWhiteSpace($_) }))
    {
        Try {
            $Members += @(Get-ADObject -LDAPFilter "(memberOf:1.2.840.113556.1.4.1941:=$(ConvertTo-LdapFilterValue $GroupDN))" -ErrorAction Stop | Select-Object -ExpandProperty DistinguishedName)
        } Catch {
            # A group whose chain cannot be read must NOT silently shrink the perimeter.
            if ($null -ne $Degraded) { $Degraded.Value = $true }
        }
    }

    Return @($Members | Select-Object -Unique)
}

Function Test-SiloMembership {
    <#
        Returns $true when $ObjectDN is currently listed in msDS-AuthNPolicySiloMembers on the Silo object,
        that is the SILO side of the link (the account side being msDS-AssignedAuthNPolicySilo).
        Deliberately kept OUT of the nominal path: it is only called to re-check after a write failed, so that
        a write which failed merely because the value was already correct is not reported as an error.

        THREE return values, not two: $true listed, $false not listed, and $null when the READ ITSELF failed.
        The third one matters. Returning $false on a read failure would be fail-open on the removal path -
        "not listed any more, so the removal worked" - and would stamp SUCCESS on an object still in the Silo.
        Callers must therefore test "-ne $false" on removal, and plain truthiness on add.
    #>
    Param(
        [Parameter(Mandatory=$true, Position=0)][String]$SiloDN,
        [Parameter(Mandatory=$true, Position=1)][String]$ObjectDN
    )
    Try {
        $SiloObj = Get-ADObject -Identity $SiloDN -Properties 'msDS-AuthNPolicySiloMembers' -ErrorAction Stop
        $Members = @($SiloObj.'msDS-AuthNPolicySiloMembers' | Where-Object { -not [String]::IsNullOrWhiteSpace($_) })
        Return ($Members -contains $ObjectDN)
    } Catch {
        Return $null
    }
}

# --- INITIALIZATION & PREPARATION ---

$CurrentDir     = Split-Path -Parent $MyInvocation.MyCommand.Definition
$EventLogName   = "Application"
$EventLogSource = 'HardenAD_{0}' -f $MyInvocation.MyCommand
$DebugFileName  = 'Debug_{0}.log' -f $MyInvocation.MyCommand
$DebugFile      = "$($CurrentDir)\$($DebugFileName)"

$debugMessage  = @()
$debugMessage += Write-DebugLog inf "--------------------`n### SYNC START ###`n--------------------"

# 1. Admin Check
if (-not ([Environment]::IsPrivilegedProcess))
{
    $debugMessage += Write-DebugLog error "RUN AS ADMINISTRATOR: False. The script must run as admin."
    Write-Error "Administrator rights required."
    Export-DebugLog $debugMessage $DebugFile
    Exit 1
}

# 2. EventLog Source Check
Try {
    if (-not ([System.Diagnostics.EventLog]::SourceExists($EventLogSource))) {
        New-EventLog -LogName $EventLogName -Source $EventLogSource -ErrorAction Stop
        $debugMessage += Write-DebugLog inf "EVENT VIEWER: Source '$EventLogSource' created."
    }
} Catch {
    $debugMessage += Write-DebugLog warn "EVENT VIEWER: Unable to verify/create source."
}

# --- CONFIGURATION (SHARED XML ON NETLOGON) ---

$SiloName            = "Silo_Tier0"
$Tier0_RelativePaths = @()
$Tier0_GroupNames    = @()
$Except_Machines     = @()
$Except_GroupNames   = @()
$Except_OUPaths      = @()

Try {
    $DomainDNS = (Get-ADDomain).DNSRoot
    $XmlConfigPath = Resolve-HADPath "\\$DomainDNS\NETLOGON\HardenAD\HAD-TS-Silo-Tier0\ManageSilo\configuration-silo.xml"
    
    if (-not (Test-Path $XmlConfigPath)) {
        $debugMessage += Write-DebugLog error "CONFIG FATAL: Configuration file not found: $XmlConfigPath"
        Export-DebugLog $debugMessage $DebugFile
        Exit 10
    }

    $debugMessage += Write-DebugLog inf "CONFIG: Configuration file detected: $XmlConfigPath"
    [xml]$xmlData = Get-Content $XmlConfigPath -Encoding utf8 -ErrorAction Stop
} Catch {
    $debugMessage += Write-DebugLog error "CONFIG FATAL: Corrupted or malformed XML configuration file. Detail: $($_.Exception.Message)"
    Export-DebugLog $debugMessage $DebugFile
    Exit 11
}

# CONFIGURATION VALIDATION (COMPUTERS RECONCILIATION)
$ConfigErrors = @()
$ForbiddenRegex = '[\*\?\[\]`]'

$SiloName = $xmlData.Settings.SiloConfiguration.SiloName
if ([string]::IsNullOrWhiteSpace($SiloName)) { 
    $ConfigErrors += "Tag <SiloName> is empty or missing." 
} elseif ($SiloName -match $ForbiddenRegex) { 
    $ConfigErrors += "Tag <SiloName> ('$SiloName') contains forbidden characters." 
}

# <SiloName> is the ONLY configuration value that ends up interpolated into an AD -Filter string
# ("msDS-AssignedAuthNPolicySilo -eq '<siloDN>'"). An apostrophe there yields a malformed filter and aborts the
# run. OU paths and group names never reach a -Filter, so they are deliberately left alone: French OU names
# legitimately contain apostrophes.
if ($SiloName -match "'") {
    $ConfigErrors += "Tag <SiloName> ('$SiloName') contains an apostrophe, which cannot be used inside an AD filter."
}

$Tier0_RelativePaths = @($xmlData.Settings.SiloConfiguration.Tier0CmptPathOU) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
$Tier0_GroupNames    = @($xmlData.Settings.SiloConfiguration.Tier0MachinesGroupName) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }

if ($xmlData.Settings.SiloConfiguration.Exceptions) {
    $Except_Machines   = @($xmlData.Settings.SiloConfiguration.Exceptions.ExceptCmpt) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    $Except_GroupNames = @($xmlData.Settings.SiloConfiguration.Exceptions.ExceptGroupName) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    $Except_OUPaths    = @($xmlData.Settings.SiloConfiguration.Exceptions.ExceptOUPath) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
}

$AllConfigEntries = $Tier0_RelativePaths + $Tier0_GroupNames + $Except_Machines + $Except_GroupNames + $Except_OUPaths
foreach ($entry in $AllConfigEntries) {
    if ($entry -match $ForbiddenRegex) { 
        $ConfigErrors += "Forbidden wildcard character ($Matches) detected in XML value: '$entry'" 
    }
}

if ($ConfigErrors.Count -gt 0) {
    foreach ($err in $ConfigErrors) { $debugMessage += Write-DebugLog error "CONFIG VALIDATION FAILED: $err" }
    $debugMessage += Write-DebugLog error "CONFIG FATAL: Aborting computer state reconciliation."
    Export-DebugLog $debugMessage $DebugFile
    Exit 12
}

$debugMessage += Write-DebugLog inf "CONFIG: Configuration file validated successfully."

# --- MAIN LOGIC ---

Try {
    # Binding to the directory is the first thing that can fail, and it fails in the LDAP/SSPI layer rather
    # than in this script's logic - "A local error has occurred", an unreachable ADWS endpoint, a Kerberos
    # ticket that cannot be obtained. Such an error says nothing about where it came from, so the bind gets its
    # own handler, its own exit code, and the exception type in the log.
    $DomainRoot  = $null
    $BindAttempt = 0
    $BindError   = 'none'
    while ($null -eq $DomainRoot -and $BindAttempt -lt 3) {
        if ($BindAttempt -gt 0) {
            $debugMessage += Write-DebugLog warn "AD BIND: attempt $BindAttempt failed ($BindError). Retrying in 3 seconds."
            Start-Sleep -Seconds 3
        }
        $BindStage = 'Import-Module HMAD'
        Try {
            Import-Module HMAD -ErrorAction Stop
            $BindStage  = 'Get-ADDomain'
            $DomainRoot = (Get-ADDomain -ErrorAction Stop).DistinguishedName
        } Catch {
            $BindError = "$BindStage -> $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        }
        $BindAttempt++
    }
    if ($null -eq $DomainRoot) {
        $debugMessage += Write-DebugLog error "AD BIND FATAL: the HMAD module could not be loaded, or the directory could not be reached, after 3 attempts. Last error: $BindError"
        Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType Error -EventId 99 -Category 0 -Message "Silo T0: directory unreachable. $BindError"
        Export-DebugLog $debugMessage $DebugFile
        Exit 16
    }
    $debugMessage += Write-DebugLog inf "AD BIND: directory reached on attempt $BindAttempt. Domain root: $DomainRoot"
    
    # 1. Resolve Targets
    # $TargetsDegraded disables the CLEANUP phase for this run. Cleanup clears BOTH sides of the link, including
    # msDS-AuthNPolicySiloMembers - the only register from which a wrongly emptied Silo could be rebuilt. A
    # target that fails to resolve shrinks the perimeter, and a shrunk perimeter reads as "nobody belongs here
    # any more". The protection phase stays enabled: adding is always safe.
    $TargetsDegraded = $false

    $TargetOU_FullDNs = @()
    foreach ($RelativePath in $Tier0_RelativePaths) {
        if (-not [string]::IsNullOrWhiteSpace($RelativePath)) { $TargetOU_FullDNs += "$RelativePath,$DomainRoot" }
    }

    $TargetGroupDNs = @()
    foreach ($TGroup in $Tier0_GroupNames) {
        if (-not [string]::IsNullOrWhiteSpace($TGroup)) {
            try { $TargetGroupDNs += (Get-ADGroup -Identity $TGroup -ErrorAction Stop).DistinguishedName }
            catch {
                $TargetsDegraded = $true
                $debugMessage += Write-DebugLog error "TARGET RESOLUTION FAILED: group '$TGroup' could not be resolved. Detail: $($_.Exception.Message)"
            }
        }
    }

    # 2. Resolve Exceptions DNs
    $ExceptGroupDNs = @()
    foreach ($ExGroup in $Except_GroupNames) {
        if (-not [string]::IsNullOrWhiteSpace($ExGroup)) {
            try { $ExceptGroupDNs += (Get-ADGroup -Identity $ExGroup -ErrorAction Stop).DistinguishedName }
            catch {
                # An unresolved EXCEPTION group can only widen the perimeter, never empty it. Logged, not blocking.
                $debugMessage += Write-DebugLog warn "EXCEPTION RESOLUTION FAILED: group '$ExGroup' could not be resolved. Detail: $($_.Exception.Message)"
            }
        }
    }
    $ExceptOU_FullDNs = @()
    foreach ($ExOU in $Except_OUPaths) {
        if (-not [string]::IsNullOrWhiteSpace($ExOU)) { $ExceptOU_FullDNs += "$ExOU,$DomainRoot" }
    }

    if ($TargetOU_FullDNs.Count -eq 0 -and $TargetGroupDNs.Count -eq 0) {
        $debugMessage += Write-DebugLog error "CONFIG FATAL: not a single Tier 0 target could be resolved (0 OU, 0 group). Aborting rather than treating the whole domain as out of scope."
        Export-DebugLog $debugMessage $DebugFile
        Exit 13
    }

    # 2bis. Resolve the FULL transitive membership of target and exception groups, once for the whole run.
    # Targets and exceptions must be resolved the same way: making targets recursive without doing the same
    # for exceptions would force a machine excluded through a nested exception group into the Silo.
    $TargetGroupMemberDNs = Get-GroupChainMemberDNs -GroupDNs $TargetGroupDNs -Degraded ([ref]$TargetsDegraded)
    $ExceptGroupMemberDNs = Get-GroupChainMemberDNs -GroupDNs $ExceptGroupDNs
    $debugMessage += Write-DebugLog inf "AD SCAN: Nested membership resolved - $($TargetGroupMemberDNs.Count) object(s) in the target group chain, $($ExceptGroupMemberDNs.Count) in the exception group chain."
    if ($TargetsDegraded) {
        $debugMessage += Write-DebugLog error "DEGRADED RUN: at least one Tier 0 target could not be resolved. The cleanup phase is DISABLED for this run so that a resolution failure cannot empty the Silo. Protection (adding) still runs."
    }

    # 3. Resolve the Silo object AND the other side of the link: the member list it carries.
    # The link is only effective when BOTH sides agree; checking msDS-AssignedAuthNPolicySilo alone lets a
    # half-written link pass for a healthy one. The member list is read through Get-ADObject so the attribute
    # always comes back under its exact lDAPDisplayName.
    # Aborting on failure is deliberate: an empty read would make every legitimate member look half-linked and
    # trigger a pointless domain-wide rewrite. A missing or unreadable Silo is a configuration fault with a
    # precise cause, and it earns its own exit code instead of the generic one.
    try {
        $Silo          = Get-ADAuthenticationPolicySilo -Identity $SiloName -ErrorAction Stop
        $SiloDN        = $Silo.DistinguishedName
        $SiloObject    = Get-ADObject -Identity $SiloDN -Properties 'msDS-AuthNPolicySiloMembers' -ErrorAction Stop
        $SiloMemberDNs = @($SiloObject.'msDS-AuthNPolicySiloMembers' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    } catch {
        $debugMessage += Write-DebugLog error "SILO FATAL: Silo '$SiloName' could not be resolved, or its member list could not be read. Check <SiloName> in configuration-silo.xml, and that the Silo object exists in the directory. Detail: $($_.Exception.Message)"
        Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType Error -EventId 99 -Category 0 -Message "Silo '$SiloName' unreachable: $($_.Exception.Message)"
        Export-DebugLog $debugMessage $DebugFile
        Exit 15
    }
    $debugMessage += Write-DebugLog inf "AD SCAN: the Silo object lists $($SiloMemberDNs.Count) member(s)."

    # Enforce = False means AUDIT: the KDC logs what it WOULD have refused and blocks nothing. Stated in the
    # log on purpose, so that "SUCCESS" is never read as "these machines are protected".
    $EnforceNote = 'ENFORCED - the KDC actually refuses out-of-silo authentication.'
    if (-not $Silo.Enforce) { $EnforceNote = 'AUDIT mode - the KDC logs what it would have refused and blocks nothing. Being in the Silo is not, on its own, protection.' }
    $debugMessage += Write-DebugLog inf "SILO: '$SiloName' resolved. Enforce = $($Silo.Enforce). $EnforceNote"

    # --- ADVANCED POOLING STRATEGY ---
    $debugMessage += Write-DebugLog inf "AD SCAN: Collecting machines from Target OUs, Target Groups, and current Silo members..."

    $MachinePool = @()
    
    # Pool source A: All computers in target OUs
    foreach ($OU_DN in $TargetOU_FullDNs) {
        $MachinePool += Get-ADComputer -SearchBase $OU_DN -Filter * -Properties msDS-AssignedAuthNPolicySilo, DistinguishedName, MemberOf, SID, SamAccountName
    }
    # Pool source B: All computers in target groups, NESTED GROUPS INCLUDED.
    # The pool and the compliance matrix below must use the same recursive resolution: a machine reached only
    # through nesting would otherwise enter the pool and then be rejected by the matrix - and, if already
    # holding the Silo, be REMOVED from it.
    foreach ($Group_DN in $TargetGroupDNs) {
        $MachinePool += Get-ADComputer -LDAPFilter "(memberOf:1.2.840.113556.1.4.1941:=$(ConvertTo-LdapFilterValue $Group_DN))" -Properties msDS-AssignedAuthNPolicySilo, DistinguishedName, MemberOf, SID, SamAccountName
    }
    # Pool source C: All computers currently holding the Silo link ON THEIR OWN ACCOUNT
    $MachinePool += Get-ADComputer -Filter "msDS-AssignedAuthNPolicySilo -eq '$SiloDN'" -Properties msDS-AssignedAuthNPolicySilo, DistinguishedName, MemberOf, SID, SamAccountName

    # Pool source D: All objects LISTED ON THE SILO OBJECT.
    # Source C queries the account side only, so it structurally cannot see an object that is still listed on
    # the Silo while its own msDS-AssignedAuthNPolicySilo has been cleared. Such an orphan would never enter the
    # pool, never be evaluated and never be cleaned up.
    # Source C is deliberately KEPT alongside D: C alone sees "assigned but not listed", D alone sees "listed
    # but not assigned". Neither is redundant, and neither can be dropped for the sake of a cheaper run.
    # The member list mixes users and computers, hence the ObjectClass filter: users are the sibling script's
    # business.
    $StaleMemberDNs    = @()
    $UnresolvedMembers = 0
    foreach ($MemberDN in $SiloMemberDNs) {
        try {
            $MemberObject = Get-ADComputer -Identity $MemberDN -Properties msDS-AssignedAuthNPolicySilo, DistinguishedName, MemberOf, SID, SamAccountName -ErrorAction Stop
            if ($MemberObject.ObjectClass -eq 'computer') { $MachinePool += $MemberObject }
        } catch {
            # Either a user / gMSA handled by the sibling script, or a DN that no longer resolves. The second
            # lookup tells them apart - and it needs its OWN try/catch: called bare inside a catch, a
            # terminating error would escape to the main handler and abort the whole reconciliation.
            # The exception type is compared by NAME, not with "catch [type]": the AD types are not loaded when
            # the file is parsed, and a typed catch clause would be a parse-time error on some hosts.
            try {
                if (-not (Get-ADObject -Identity $MemberDN -ErrorAction Stop)) { $StaleMemberDNs += $MemberDN }
            } catch {
                if ($_.Exception.GetType().Name -eq 'ADIdentityNotFoundException') {
                    $StaleMemberDNs += $MemberDN
                } else {
                    # Directory unreachable: state UNKNOWN, not stale. Never reported as an orphan.
                    $UnresolvedMembers++
                }
            }
        }
    }
    if ($StaleMemberDNs.Count -gt 0) {
        # Bounded on purpose: a directory-wide incident on a large Silo would otherwise flood the 10 000-line
        # rolling window and push out the very entries needed to diagnose it.
        $ShownStale = @($StaleMemberDNs | Select-Object -First 20)
        $MoreStale  = $StaleMemberDNs.Count - $ShownStale.Count
        $StaleTail  = ''
        if ($MoreStale -gt 0) { $StaleTail = "`n... and $MoreStale more (truncated)" }
        $debugMessage += Write-DebugLog warn "SILO HYGIENE: $($StaleMemberDNs.Count) member DN(s) listed on the Silo no longer resolve to an object. They are reported, not removed:`n$($ShownStale -join "`n")$StaleTail"
    }
    if ($UnresolvedMembers -gt 0) {
        $debugMessage += Write-DebugLog warn "SILO HYGIENE: $UnresolvedMembers member DN(s) could not be checked (directory unreachable). They are NOT reported as stale."
    }

    # Deduplicate the pool
    $MachinesToEvaluate = @($MachinePool) | Group-Object -Property DistinguishedName | ForEach-Object { $_.Group[0] }
    $debugMessage += Write-DebugLog inf "AD SCAN: Evaluation pool initialized with $($MachinesToEvaluate.Count) unique machines."

    # --- PROCESSING COMPLIANCE MATRIX ---
    $MachinesToProtect = @()
    $MachinesToClean   = @()
    $SkippedCleanups   = 0

    foreach ($Machine in $MachinesToEvaluate) {
        # Both sides of the Silo link are evaluated: the pointer carried by the account, and the entry carried
        # by the Silo object. A machine holding only one of the two is NOT protected and must be repaired.
        # [String] and [bool] are deliberate: should the attribute ever come back as an ADPropertyValueCollection,
        # "-eq" would return a filtered collection instead of a boolean, and every comparison downstream would
        # quietly stop meaning what it reads.
        $CurrentSiloDN  = [String]$Machine.'msDS-AssignedAuthNPolicySilo'
        $IsSiloAssigned = [bool]($CurrentSiloDN -eq $SiloDN)
        $IsSiloMember   = ($SiloMemberDNs -contains $Machine.DistinguishedName)

        # Target Checks
        $IsInTargetOU = $false
        foreach ($TargetDN in $TargetOU_FullDNs) {
            if ($Machine.DistinguishedName -like "*$TargetDN") { $IsInTargetOU = $true; break }
        }
        # Nested groups included: $TargetGroupMemberDNs holds the full transitive membership.
        $IsInTargetGroup = $TargetGroupMemberDNs -contains $Machine.DistinguishedName

        # Exception Checks
        # The trailing '$' of a computer sAMAccountName is normalised away on both sides, so
        # <ExceptCmpt>SRV01</ExceptCmpt> matches SRV01$ just as well as the DN or the SID.
        $MachineShortName = ConvertTo-ComparableAccountName $Machine.SamAccountName
        $IsExceptCmpt = $false
        foreach ($ExMach in $Except_Machines) {
            if ((ConvertTo-ComparableAccountName $ExMach) -eq $MachineShortName -or $Machine.DistinguishedName -eq $ExMach -or $Machine.SID.Value -eq $ExMach) { $IsExceptCmpt = $true; break }
        }
        # Exceptions are resolved as recursively as the targets, otherwise a machine excluded through a
        # nested exception group would be enrolled anyway - and re-enrolled at every run.
        $IsExceptGroup = $ExceptGroupMemberDNs -contains $Machine.DistinguishedName
        $IsExceptOU = $false
        foreach ($ExOU_DN in $ExceptOU_FullDNs) {
            if ($Machine.DistinguishedName -like "*$ExOU_DN") { $IsExceptOU = $true; break }
        }

        $IsAnException = ($IsExceptCmpt -or $IsExceptGroup -or $IsExceptOU)
        
        # Evaluate Final Rule
        $ShouldHaveSilo = ($IsInTargetOU -or $IsInTargetGroup) -and -not $IsAnException

        if (($IsSiloAssigned -ne $IsSiloMember)) {
            $debugMessage += Write-DebugLog warn "INCONSISTENT SILO LINK: $($Machine.SamAccountName) has only one side of the link set (assigned=$IsSiloAssigned, listed=$IsSiloMember). The machine is NOT effectively protected."
        }

        # The two flags travel WITH the object: the remediation loops below must act on the state that was
        # actually evaluated here, not re-derive it from raw attribute comparisons.
        $Machine | Add-Member -NotePropertyName 'HadSiloAssigned' -NotePropertyValue $IsSiloAssigned -Force
        $Machine | Add-Member -NotePropertyName 'HadSiloMember'   -NotePropertyValue $IsSiloMember   -Force

        # Sort into remediation buckets. Protection requires BOTH sides; cleanup is triggered by EITHER side,
        # so a half-written link is always repaired instead of being mistaken for a compliant state.
        if ($ShouldHaveSilo -and -not ($IsSiloAssigned -and $IsSiloMember)) {
            $MachinesToProtect += $Machine
        }
        elseif (-not $ShouldHaveSilo -and ($IsSiloAssigned -or $IsSiloMember)) {
            if ($TargetsDegraded) { $SkippedCleanups++ } else { $MachinesToClean += $Machine }
        }
    }

    if ($SkippedCleanups -gt 0) {
        $debugMessage += Write-DebugLog error "DEGRADED RUN: $SkippedCleanups machine(s) would have been removed from the Silo but were left untouched, because at least one Tier 0 target could not be resolved this run."
    }

    # --- EXECUTE REMEDIATION ---

    # Action 1: Add missing protections.
    # Each side of the link is written independently and only when it is actually missing: a failure on one
    # must never skip the other, and the operation is only reported as a success once both sides are set.
    $RemediationFailures = 0
    foreach ($Machine in $MachinesToProtect) {
        $debugMessage += Write-DebugLog warn "NON-COMPLIANT: $($Machine.SamAccountName) lacks Silo protection. Remediation triggered."
        $LinkOk = $true
        if (-not $Machine.HadSiloMember) {
            Try {
                Set-ADObject -Identity $SiloDN -Add @{ 'msDS-AuthNPolicySiloMembers' = $Machine.DistinguishedName } -ErrorAction Stop
            } Catch {
                # The write can fail simply because the value is already there: the directory may maintain that
                # side of the link on its own. Re-read before declaring a failure.
                if (-not (Test-SiloMembership -SiloDN $SiloDN -ObjectDN $Machine.DistinguishedName)) {
                    $LinkOk = $false
                    $debugMessage += Write-DebugLog error "FAILED: Unable to list $($Machine.SamAccountName) on the Silo object. Error: $($_.Exception.Message)"
                }
            }
        }
        if (-not $Machine.HadSiloAssigned) {
            Try {
                Set-ADAccountAuthenticationPolicySilo -Identity $Machine.DistinguishedName -AuthenticationPolicySilo $SiloDN -ErrorAction Stop
            } Catch {
                $LinkOk = $false
                $debugMessage += Write-DebugLog error "FAILED: Unable to assign the Silo to $($Machine.SamAccountName). Error: $($_.Exception.Message)"
            }
        }
        if ($LinkOk) {
            $debugMessage += Write-DebugLog inf "SUCCESS: $($Machine.SamAccountName) added to Silo (both sides of the link set)."
            Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType Information -EventId 301 -Category 0 -Message "SYNC SUCCESS: Machine $($Machine.SamAccountName) forced into Silo T0."
        } else {
            $RemediationFailures++
            $debugMessage += Write-DebugLog error "FAILED: the Silo link of $($Machine.SamAccountName) is left incomplete."
        }
    }

    # Action 2: Remove illegitimate protections / Process Exceptions
    foreach ($Machine in $MachinesToClean) {
        $debugMessage += Write-DebugLog warn "NON-COMPLIANT: $($Machine.SamAccountName) has Silo but fails criteria. Remediation triggered."
        $LinkOk = $true
        if ($Machine.HadSiloAssigned) {
            Try {
                Set-ADAccountAuthenticationPolicySilo -Identity $Machine.DistinguishedName -AuthenticationPolicySilo $null -ErrorAction Stop
            } Catch {
                $LinkOk = $false
                $debugMessage += Write-DebugLog error "FAILED: Unable to clear the Silo assignment of $($Machine.SamAccountName). Error: $($_.Exception.Message)"
            }
        }
        if ($Machine.HadSiloMember) {
            Try {
                Set-ADObject -Identity $SiloDN -Remove @{ 'msDS-AuthNPolicySiloMembers' = $Machine.DistinguishedName } -ErrorAction Stop
            } Catch {
                # Mirror of the add path, but fail-closed: "-ne $false" also catches the $null returned when the
                # re-read itself failed, so an unverifiable removal is never stamped as a success.
                if ((Test-SiloMembership -SiloDN $SiloDN -ObjectDN $Machine.DistinguishedName) -ne $false) {
                    $LinkOk = $false
                    $debugMessage += Write-DebugLog error "FAILED: Unable to unlist $($Machine.SamAccountName) from the Silo object. Error: $($_.Exception.Message)"
                }
            }
        }
        if ($LinkOk) {
            $debugMessage += Write-DebugLog inf "SUCCESS: $($Machine.SamAccountName) removed from Silo (both sides of the link cleared)."
            Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType Information -EventId 302 -Category 0 -Message "SYNC SUCCESS: Machine $($Machine.SamAccountName) stripped from Silo T0."
        } else {
            $RemediationFailures++
            $debugMessage += Write-DebugLog error "FAILED: the Silo link of $($Machine.SamAccountName) is left incomplete."
        }
    }

    if (($MachinesToProtect.Count -eq 0) -and ($MachinesToClean.Count -eq 0)) {
        $debugMessage += Write-DebugLog inf "COMPLIANT: State reconciliation finished. No divergence detected."
    }

    # A failed reconciliation must be visible from outside the DC. The Task Scheduler and the Event Viewer are
    # the only things anyone watches, so failures are counted, raised as an event and carried by the exit code
    # rather than left to whoever thinks to open the text log.
    if ($RemediationFailures -gt 0 -or $SkippedCleanups -gt 0) {
        $debugMessage += Write-DebugLog error "RECONCILIATION INCOMPLETE: $RemediationFailures remediation failure(s), $SkippedCleanups cleanup(s) skipped for a degraded run."
        Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType Error -EventId 99 -Category 0 -Message "Silo T0 machine reconciliation incomplete: $RemediationFailures failure(s), $SkippedCleanups cleanup(s) skipped."
        Export-DebugLog $debugMessage $DebugFile
        Exit 14
    }

} Catch {
    # An error reaching this handler is by definition one nobody anticipated, and its message alone rarely
    # says where it came from. The line number, the offending statement and the exception type are what make
    # it diagnosable without reproducing it.
    $ErrLine = $_.InvocationInfo.ScriptLineNumber
    $ErrText = $_.InvocationInfo.Line
    if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
    $debugMessage += Write-DebugLog error "CRITICAL ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
    Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType Error -EventId 99 -Category 0 -Message "Critical Script Error at line $($ErrLine): $($_.Exception.Message)"
    Export-DebugLog $debugMessage $DebugFile
    Exit 99
}

# --- END ---
Export-DebugLog $debugMessage $DebugFile
Exit 0