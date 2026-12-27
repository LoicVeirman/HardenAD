<#
    .SYNOPSIS
    This script manages automatic membership for the Tier 0 Authentication Silo (MACHINES).
#>

[CmdletBinding()]
Param(
    [Parameter(Mandatory=$true, Position=0)][String]$EventID,
    [Parameter(Mandatory=$false, Position=1)][String]$MachineName,
    [Parameter(Mandatory=$false, Position=2)][String]$NewDN,
    [Parameter(Mandatory=$false, Position=3)][String]$OldDN,
    [Parameter(Mandatory=$false, Position=4)][String]$MemberDN
)

# HMAD, and what PowerShell Core does not have: hmadCompat.psm1 is copied next to this script by the GPO.
if (-not (Get-Module -Name hmadCompat)) { Import-Module "$PSScriptRoot/hmadCompat.psm1" }
$PSDefaultParameterValues = Use-HADLocalDC

# --- UTILITY FUNCTIONS ---
Function Write-DebugLog {
    Param(
        [Parameter(Mandatory=$true, Position=0)][ValidateSet("inf","warn","error")][String]$EventType,
        [Parameter(Mandatory=$true, Position=1)][String]$EventMsg
    )
    Switch ($EventType) {
        "inf"   { $EventIs = "[INFORMATION]" }
        "warn"  { $EventIs = "[  WARNING  ]" }
        "error" { $EventIs = "[  !ERROR!  ]" }
    }
    $toAppend = @()
    foreach ($line in ($EventMsg -split "`n")) {
        $toAppend += "$(Get-Date -Format "yyyy/MM/dd HH:mm:ss")`t$EventIs`t$line"
    }
    Return $toAppend
}

Function Export-DebugLog {
    Param(
        [Parameter(Mandatory=$true, Position=0)][array]$MsgArray,
        [Parameter(Mandatory=$true, Position=1)][String]$LogFilePath
    )
    $MsgArray += Write-DebugLog inf "--------------------`n###  SCRIPT END  ###`n--------------------"
    $LogDir = Split-Path -Parent $LogFilePath
    if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Force -Path $LogDir | Out-Null }
    $MsgArray | Out-File $LogFilePath -Encoding utf8 -Append
    if (-not((Get-CimInstance -ClassName Win32_OperatingSystem).Name -like "*2008*")) {
        $Backup = Get-Content $LogFilePath -Tail 10000
        $Backup | Out-File $LogFilePath -Force -Encoding utf8
    }
}

Function ConvertTo-LdapFilterValue {
    # RFC 4515: escape the characters that are special inside an LDAP filter assertion value.
    Param(
        [Parameter(Mandatory=$true, Position=0)][AllowEmptyString()][String]$Value
    )
    Return ($Value -replace '\\','\5c' -replace '\*','\2a' -replace '\(','\28' -replace '\)','\29')
}

Function Test-InGroupChain {
    <#
        Returns $true when $ObjectDN belongs to at least one of $GroupDNs, DIRECTLY OR THROUGH NESTED GROUPS.
        Relies on LDAP_MATCHING_RULE_IN_CHAIN (1.2.840.113556.1.4.1941), which is evaluated server side: it
        walks the whole nesting chain at any depth, and is not capped at 5000 entries the way
        Get-ADGroupMember -Recursive is.
        $ObjectDN is passed as the search base, so it never has to be escaped into the filter itself.
    #>
    Param(
        [Parameter(Mandatory=$true, Position=0)][String]$ObjectDN,
        [Parameter(Mandatory=$false, Position=1)][AllowEmptyCollection()][String[]]$GroupDNs
    )
    $GroupDNs = @($GroupDNs | Where-Object { -not [String]::IsNullOrWhiteSpace($_) })
    if ($GroupDNs.Count -eq 0) { Return $false }

    $Clauses = @($GroupDNs | ForEach-Object { "(memberOf:1.2.840.113556.1.4.1941:=$(ConvertTo-LdapFilterValue $_))" })
    if ($Clauses.Count -eq 1) { $Filter = $Clauses[0] } else { $Filter = "(|" + ($Clauses -join '') + ")" }

    Try {
        $Hit = Get-ADObject -SearchBase $ObjectDN -SearchScope Base -LDAPFilter $Filter -ErrorAction Stop
        Return ($null -ne $Hit)
    } Catch {
        Return $false
    }
}

Function ConvertTo-ComparableAccountName {
    # A computer sAMAccountName always ends with '$'. Administrators naturally write "SRV01" in <ExceptCmpt>,
    # which would never match "SRV01$". Normalise both sides before comparing.
    Param(
        [Parameter(Mandatory=$true, Position=0)][AllowEmptyString()][String]$Name
    )
    Return $Name.Trim().TrimEnd('$')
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
$debugMessage += Write-DebugLog inf "--------------------`n### SCRIPT START ###`n--------------------"
$debugMessage += Write-DebugLog inf "Triggered by EventID: $EventID"

if ([Environment]::IsPrivilegedProcess) {
    $debugMessage += Write-DebugLog inf "RUN AS ADMINISTRATOR: True"
} Else {
    $debugMessage += Write-DebugLog error "RUN AS ADMINISTRATOR: False. The script must be run as admin."
    Export-DebugLog $debugMessage $DebugFile
    Exit 1
}

Try {
    if (-not ([System.Diagnostics.EventLog]::SourceExists($EventLogSource))) {
        New-EventLog -LogName $EventLogName -Source $EventLogSource -ErrorAction Stop
    }
} Catch {}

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

# CONFIGURATION VALIDATION (COMPUTERS)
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
    $debugMessage += Write-DebugLog error "CONFIG FATAL: Execution aborted to protect Active Directory."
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
    # The retry matters: the user and the computer task wake on the same events and bind within the same
    # second, and a bind that loses that race fails outright instead of waiting.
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
        Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 99 -Category 0 -Message "Silo T0: directory unreachable. $BindError"
        Export-DebugLog $debugMessage $DebugFile
        Exit 16
    }
    $debugMessage += Write-DebugLog inf "AD BIND: directory reached on attempt $BindAttempt. Domain root: $DomainRoot"
    
    $TargetOU_FullDNs = @($Tier0_RelativePaths | ForEach-Object { "$_,$DomainRoot" })

    # $TargetsDegraded disables the REMOVAL path for this run. Removal clears BOTH sides of the link, including
    # msDS-AuthNPolicySiloMembers - the only register from which a wrongly emptied Silo could be rebuilt. A
    # target that fails to resolve shrinks the perimeter, and a shrunk perimeter reads as "nobody belongs here
    # any more". Enrolment stays enabled: adding is always safe.
    $TargetsDegraded = $false
    $TargetGroupDNs = @()
    foreach ($TGroup in $Tier0_GroupNames) {
        try { $TargetGroupDNs += (Get-ADGroup -Identity $TGroup -ErrorAction Stop).DistinguishedName }
        catch {
            $TargetsDegraded = $true
            $debugMessage += Write-DebugLog error "TARGET RESOLUTION FAILED: group '$TGroup' could not be resolved. Detail: $($_.Exception.Message)"
        }
    }
    $ExceptGroupDNs = @()
    foreach ($ExGroup in $Except_GroupNames) {
        try { $ExceptGroupDNs += (Get-ADGroup -Identity $ExGroup -ErrorAction Stop).DistinguishedName }
        catch {
            # An unresolved EXCEPTION group can only widen the perimeter, never empty it. Logged, not blocking.
            $debugMessage += Write-DebugLog warn "EXCEPTION RESOLUTION FAILED: group '$ExGroup' could not be resolved. Detail: $($_.Exception.Message)"
        }
    }
    $ExceptOU_FullDNs = $Except_OUPaths | ForEach-Object { "$_,$DomainRoot" }

    if ($TargetOU_FullDNs.Count -eq 0 -and $TargetGroupDNs.Count -eq 0) {
        $debugMessage += Write-DebugLog error "CONFIG FATAL: not a single Tier 0 target could be resolved (0 OU, 0 group). Aborting rather than treating the whole domain as out of scope."
        Export-DebugLog $debugMessage $DebugFile
        Exit 13
    }
    
    $Machine = $null
    $GroupChangeEvents = @("4728", "4729", "4732", "4733", "4756", "4757")

    # The scheduled task exposes one variable per event field: TargetUserName (account creation),
    # MemberName (group membership change) and NewObjectDN (object moved). Pick the one that actually
    # carries the object for this EventID.
    Switch ($EventID) {
        "4741"  { $TargetIdentity = $MachineName }
        "5139"  { $TargetIdentity = $NewDN }
        Default {
            if ($EventID -in $GroupChangeEvents) {
                $TargetIdentity = $MemberDN
                # When the subscription supplies no MemberDN, the identity is carried by $MachineName instead.
                if ([String]::IsNullOrWhiteSpace($TargetIdentity)) { $TargetIdentity = $MachineName }
            } else {
                $TargetIdentity = $null
            }
        }
    }

    if ([String]::IsNullOrWhiteSpace($TargetIdentity)) {
        $debugMessage += Write-DebugLog warn "IGNORE: EventID $EventID carries no target identity. Nothing to do."
        Export-DebugLog $debugMessage $DebugFile
        Exit 0
    }

    $debugMessage += Write-DebugLog inf "[MODE] Machine Tracking ($EventID) - Target: $TargetIdentity"

    # Resolve the object ONCE, then branch on its real objectClass. The events that wake this script carry no
    # class information, so both the user and the computer task are triggered and each has to work out whether
    # the object concerns it. Only the class held by the object itself answers that reliably: a name-based
    # probe would confuse a computer account with a user account of the same name.
    $ADObject   = $null
    $RetryCount = 0
    while (-not $ADObject -and $RetryCount -lt 3) {
        if ($RetryCount -gt 0) {
            $debugMessage += Write-DebugLog warn "AD Replication delay hit. Retrying to find object... (Attempt $RetryCount)"
            Start-Sleep -Seconds 2
        }
        Try {
            if ($TargetIdentity -match '^\s*(CN|OU|DC)=') {
                $ADObject = Get-ADObject -Identity $TargetIdentity -Properties ObjectClass -ErrorAction Stop
            } else {
                # Get-ADObject -Identity only accepts a DN or a GUID: a sAMAccountName has to go through a filter.
                $ADObject = Get-ADObject -LDAPFilter "(sAMAccountName=$(ConvertTo-LdapFilterValue $TargetIdentity))" -Properties ObjectClass -ErrorAction Stop | Select-Object -First 1
            }
        } Catch {
            # Object not replicated yet: let the loop retry.
        }
        $RetryCount++
    }

    if (-not $ADObject) {
        $debugMessage += Write-DebugLog warn "IGNORE: Object '$TargetIdentity' not found (replication delay or deleted). Operation gracefully aborted."
        Export-DebugLog $debugMessage $DebugFile
        Exit 0
    }

    if ($ADObject.ObjectClass -eq "group") {
        $debugMessage += Write-DebugLog inf "INFO: '$TargetIdentity' is a GROUP. Nested group members are not enrolled in real time; the nightly reconciliation (HAD_Fix-SiloCmptTier0) will process them. Graceful exit."
        Export-DebugLog $debugMessage $DebugFile
        Exit 0
    }

    if ($ADObject.ObjectClass -ne "computer") {
        $debugMessage += Write-DebugLog inf "IGNORE: '$TargetIdentity' is a $($ADObject.ObjectClass). This script processes computers only. Graceful exit."
        Export-DebugLog $debugMessage $DebugFile
        Exit 0
    }

    Try {
        $Machine = Get-ADComputer -Identity $ADObject.DistinguishedName -Properties msDS-AssignedAuthNPolicySilo, DistinguishedName, ObjectClass, MemberOf, SID, SamAccountName -ErrorAction Stop
    } Catch {
        $debugMessage += Write-DebugLog warn "IGNORE: Computer object could not be loaded. Detail: $($_.Exception.Message)"
        Export-DebugLog $debugMessage $DebugFile
        Exit 0
    }

    # The Silo link has TWO sides and BOTH must be read before deciding anything:
    #   - msDS-AssignedAuthNPolicySilo, on the account, points at the Silo;
    #   - msDS-AuthNPolicySiloMembers, on the Silo object, lists the account.
    # They are two independent forward links: the directory keeps neither in step with the other, and the KDC
    # requires both before it treats the account as a Silo member. Reading only the account side would make a
    # half-written link indistinguishable from a healthy one - an object listed nowhere on the Silo would pass
    # for "already in Silo" and never be repaired.
    # The member list is read through Get-ADObject rather than Get-ADAuthenticationPolicySilo so the attribute
    # always comes back under its exact lDAPDisplayName.
    # Both reads share a dedicated error handler: a missing or unreadable Silo is a configuration fault with a
    # precise cause, and it earns its own exit code instead of the generic one.
    Try {
        $Silo          = Get-ADAuthenticationPolicySilo -Identity $SiloName -ErrorAction Stop
        $SiloDN        = $Silo.DistinguishedName
        $SiloObject    = Get-ADObject -Identity $SiloDN -Properties 'msDS-AuthNPolicySiloMembers' -ErrorAction Stop
        $SiloMemberDNs = @($SiloObject.'msDS-AuthNPolicySiloMembers' | Where-Object { -not [String]::IsNullOrWhiteSpace($_) })
    } Catch {
        $debugMessage += Write-DebugLog error "SILO FATAL: Silo '$SiloName' could not be resolved, or its member list could not be read. Check <SiloName> in configuration-silo.xml, and that the Silo object exists in the directory. Detail: $($_.Exception.Message)"
        Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 99 -Category 0 -Message "Silo '$SiloName' unreachable: $($_.Exception.Message)"
        Export-DebugLog $debugMessage $DebugFile
        Exit 15
    }

    # Enforce = False means AUDIT: the KDC logs what it WOULD have refused and blocks nothing. Stated in the
    # log on purpose, so that "SUCCESS" is never read as "this machine is protected".
    $EnforceNote = 'ENFORCED - the KDC actually refuses out-of-silo authentication.'
    if (-not $Silo.Enforce) { $EnforceNote = 'AUDIT mode - the KDC logs what it would have refused and blocks nothing. Being in the Silo is not, on its own, protection.' }
    $debugMessage += Write-DebugLog inf "SILO: '$SiloName' resolved. Enforce = $($Silo.Enforce). $EnforceNote"

    # [String] and [bool] are deliberate: should the attribute ever come back as an ADPropertyValueCollection,
    # "-eq" would return a filtered collection instead of a boolean, and every comparison downstream would
    # quietly stop meaning what it reads.
    $CurrentSiloDN  = [String]$Machine.'msDS-AssignedAuthNPolicySilo'
    $IsSiloAssigned = [bool]($CurrentSiloDN -eq $SiloDN)
    $IsSiloMember   = ($SiloMemberDNs -contains $Machine.DistinguishedName)

    if (-not [String]::IsNullOrWhiteSpace($CurrentSiloDN) -and -not $IsSiloAssigned) {
        # The account already belongs to ANOTHER silo. Enrolling it here silently overwrites that assignment,
        # so at least say so in the log.
        $debugMessage += Write-DebugLog warn "FOREIGN SILO: $($Machine.SamAccountName) is currently assigned to '$CurrentSiloDN', not to '$SiloDN'. Any enrolment below overwrites that assignment."
    }
    
    $IsInTargetOU = ($TargetOU_FullDNs | Where-Object { $Machine.DistinguishedName -like "*$_" }) -ne $null
    # Nested groups included: see Test-InGroupChain.
    $IsInTargetGroup = Test-InGroupChain -ObjectDN $Machine.DistinguishedName -GroupDNs $TargetGroupDNs

    # The trailing '$' of a computer sAMAccountName is normalised away on both sides, so <ExceptCmpt>SRV01</ExceptCmpt>
    # matches SRV01$ just as well as the DN or the SID.
    $MachineShortName = ConvertTo-ComparableAccountName $Machine.SamAccountName
    $IsExceptCmpt = ($Except_Machines | Where-Object { (ConvertTo-ComparableAccountName $_) -eq $MachineShortName -or $Machine.DistinguishedName -eq $_ -or $Machine.SID.Value -eq $_ }) -ne $null
    # Exceptions MUST stay as recursive as the targets, otherwise a machine excluded through a nested
    # exception group would still be enrolled by the rule below.
    $IsExceptGroup = Test-InGroupChain -ObjectDN $Machine.DistinguishedName -GroupDNs $ExceptGroupDNs
    $IsExceptOU = ($ExceptOU_FullDNs | Where-Object { $Machine.DistinguishedName -like "*$_" }) -ne $null

    $IsAnException = ($IsExceptCmpt -or $IsExceptGroup -or $IsExceptOU)

    # FINAL DECISION MATRIX
    $ShouldHaveSilo = ($IsInTargetOU -or $IsInTargetGroup) -and -not $IsAnException

    $debugMessage += Write-DebugLog inf "Decision Metrics for $($Machine.SamAccountName):`n>> Is Target OU?   : $IsInTargetOU`n>> Is Target Group? : $IsInTargetGroup (nested groups included)`n>> Exception Match?  : $IsAnException (Machine=$IsExceptCmpt, Group=$IsExceptGroup, OU=$IsExceptOU)`n>> Silo link state   : assigned on account = $IsSiloAssigned, listed on Silo object = $IsSiloMember`n>> RESULT : ShouldHaveSilo = $ShouldHaveSilo"

    if (($IsSiloAssigned -ne $IsSiloMember)) {
        $debugMessage += Write-DebugLog warn "INCONSISTENT SILO LINK: $($Machine.SamAccountName) has only one side of the link set (assigned=$IsSiloAssigned, listed=$IsSiloMember). The machine is NOT effectively protected. Repairing."
    }

    # Both sides must be present to consider the machine protected, and either side is enough to require a cleanup.
    if ($ShouldHaveSilo) {
        if (-not ($IsSiloAssigned -and $IsSiloMember)) {
            $debugMessage += Write-DebugLog inf "ACTION: Adding machine to Silo $SiloName."
            # Each side has its own error handler: a failure on one must never skip the other, or the link is
            # left half written.
            $LinkOk = $true
            if (-not $IsSiloMember) {
                Try {
                    Set-ADObject -Identity $SiloDN -Add @{ 'msDS-AuthNPolicySiloMembers' = $Machine.DistinguishedName } -ErrorAction Stop
                } Catch {
                    # The write can fail simply because the value is already there: the directory may maintain
                    # that side of the link on its own. Re-read before declaring a failure.
                    if (Test-SiloMembership -SiloDN $SiloDN -ObjectDN $Machine.DistinguishedName) {
                        $debugMessage += Write-DebugLog inf "INFO: the machine is already listed on the Silo object; that side of the link needed no write."
                    } else {
                        $LinkOk = $false
                        $debugMessage += Write-DebugLog error "FAILED to list the machine on the Silo object. Error: $($_.Exception.Message)"
                    }
                }
            }
            if (-not $IsSiloAssigned) {
                Try {
                    Set-ADAccountAuthenticationPolicySilo -Identity $Machine.DistinguishedName -AuthenticationPolicySilo $SiloDN -ErrorAction Stop
                } Catch {
                    $LinkOk = $false
                    $debugMessage += Write-DebugLog error "FAILED to assign the Silo to the machine account. Error: $($_.Exception.Message)"
                }
            }
            if ($LinkOk) {
                $debugMessage += Write-DebugLog inf "SUCCESS: Silo link complete for the machine (both sides set). Effective protection still depends on Enforce."
                Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType SuccessAudit -EventId 100 -Category 0 -Message "Machine $($Machine.SamAccountName) added to Silo T0."
            } else {
                $debugMessage += Write-DebugLog error "FAILED to add machine to Silo: the Silo link is left incomplete."
                Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 101 -Category 0 -Message "Failed to add $($Machine.SamAccountName) to Silo T0."
            }
        } else {
            $debugMessage += Write-DebugLog inf "OK: Machine already in Silo, both sides of the link set (No action needed)."
        }
    }
    elseif ($TargetsDegraded -and ($IsSiloAssigned -or $IsSiloMember)) {
        $debugMessage += Write-DebugLog error "SKIPPED REMOVAL: $($Machine.SamAccountName) is out of scope, but at least one Tier 0 target could not be resolved this run. Removal is disabled so that a resolution failure cannot empty the Silo. Fix the configuration or the directory, then let the nightly reconciliation converge."
    }
    else {
        if ($IsSiloAssigned -or $IsSiloMember) {
            $debugMessage += Write-DebugLog warn "ACTION: Removing machine from Silo (Out of scope or explicit Exception triggered)."
            $LinkOk = $true
            if ($IsSiloAssigned) {
                Try {
                    Set-ADAccountAuthenticationPolicySilo -Identity $Machine.DistinguishedName -AuthenticationPolicySilo $null -ErrorAction Stop
                } Catch {
                    $LinkOk = $false
                    $debugMessage += Write-DebugLog error "FAILED to clear the Silo assignment on the machine account. Error: $($_.Exception.Message)"
                }
            }
            if ($IsSiloMember) {
                Try {
                    Set-ADObject -Identity $SiloDN -Remove @{ 'msDS-AuthNPolicySiloMembers' = $Machine.DistinguishedName } -ErrorAction Stop
                } Catch {
                    # Mirror of the add path, but fail-closed: "-ne $false" also catches the $null returned when
                    # the re-read itself failed, so an unverifiable removal is never stamped as a success.
                    if ((Test-SiloMembership -SiloDN $SiloDN -ObjectDN $Machine.DistinguishedName) -ne $false) {
                        $LinkOk = $false
                        $debugMessage += Write-DebugLog error "FAILED to unlist the machine from the Silo object. Error: $($_.Exception.Message)"
                    } else {
                        $debugMessage += Write-DebugLog inf "INFO: the machine is no longer listed on the Silo object; that side of the link needed no write."
                    }
                }
            }
            if ($LinkOk) {
                $debugMessage += Write-DebugLog inf "SUCCESS: Protection removed (both sides of the Silo link cleared)."
                Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType SuccessAudit -EventId 200 -Category 0 -Message "Machine $($Machine.SamAccountName) removed from Silo T0."
            } else {
                $debugMessage += Write-DebugLog error "FAILED to remove machine from Silo: the Silo link is left incomplete."
                Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 201 -Category 0 -Message "Failed to remove $($Machine.SamAccountName) from Silo T0."
            }
        } else {
            $debugMessage += Write-DebugLog inf "OK: Machine does not require Silo and is not in one."
        }
    }

} Catch {
    # An error reaching this handler is by definition one nobody anticipated, and its message alone rarely
    # says where it came from. The line number, the offending statement and the exception type are what make
    # it diagnosable without reproducing it.
    $ErrLine = $_.InvocationInfo.ScriptLineNumber
    $ErrText = $_.InvocationInfo.Line
    if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
    $debugMessage += Write-DebugLog error "CRITICAL ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
    Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 99 -Category 0 -Message "Critical Script Error at line $($ErrLine): $($_.Exception.Message)"
    Export-DebugLog $debugMessage $DebugFile
    Exit 99
}

# --- END ---
Export-DebugLog $debugMessage $DebugFile
Exit 0