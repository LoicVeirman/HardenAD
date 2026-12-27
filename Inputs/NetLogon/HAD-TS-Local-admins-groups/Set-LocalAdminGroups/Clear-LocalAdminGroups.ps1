<#
    .SYNOPSIS
    This script hunt for local admins group which are no more used as the computer objet is inexistant.

    .DESCRIPTION
    On a periodic basis, the script set-lacolAdminsGroups.ps1 create new groups to handles builtin administrators delagation upon systems. This script will ensure that all of those groups are still needed.

    **How does it proceed?
    The script use the configuration.xml file to compute the base name of those group. 
    Then, the script collect all of them through a search, perform a compute of the computer and try to locate it. If the object is not found, the group is deleted.

    **How to use it?
    Just schedule it on one DC at a frequency that best feet your need (every hour is enough).

    .NOTES
    Version 01.00 by Loic VEIRMAN on 2024/04.09.
#>

Param()

# HMAD, and what PowerShell Core does not have: hmadCompat.psm1 is copied next to this script by the GPO.
if (-not (Get-Module -Name hmadCompat)) { Import-Module "$PSScriptRoot/hmadCompat.psm1" }

# FUNCTION: WRITE-DEBUGLOG
# This function will add log information to the debug file. It ensure a proper formating.
Function Write-DebugLog
{
    Param(
        [Parameter(mandatory,Position=0)]
        [ValidateSet("inf","warn","error")]
        [String]
        $EventType,

        [Parameter(mandatory,Position=1)]
        [String]
        $EventMsg
        )

    # Formating Event Type Log
    Switch ($EventType)
    {
        "inf"   { $EventIs = "[INFORMATION]" }
        "warn"  { $EventIs = "[  WARNING  ]" }
        "error" { $EventIs = "[  !ERROR!  ]" }
    }

    # Adding log to array
    $toAppend = @()
    foreach ($line in ($EventMsg -split "`n"))
    {
        $toAppend += "$(Get-Date -Format "yyyy/MM/dd hh:mm:ss")`t$EventIs`t$line"
    }

    Return $toAppend
}

# FUNCTION: EXPORT-DEBUGLOG
# This function ends the log stack and output it to a file.
Function Export-DebugLog
{
    Param(
        [Parameter(mandatory,position=0)]
        [array]
        $MsgArray,

        [Parameter(mandatory,Position=1)]
        [String]
        $LogFilePath
    )

    $MsgArray += Write-DebugLog inf "--------------------`n###  SCRIPT END  ###`n--------------------"
    $MsgArray | Out-File $LogFilePath -Encoding utf8 -Append

    if (-not((Get-WMIObject win32_operatingsystem).name -like "*2008*")) 
    {
        $Backup = Get-Content $LogFilePath -Tail 10000 
        $Backup | Out-File $LogFilePath -Force -Encoding utf8
    }
}

# STATIC PARTS 
$CurrentDir     = Split-Path -Parent $MyInvocation.MyCommand.Definition
$EventLogName   = "Application"
$EventLogSource = 'HardenAD_{0}' -f $MyInvocation.MyCommand
$DebugFileName  = 'Debug_{0}.log' -f $MyInvocation.MyCommand
$DebugFile      = "$($CurrentDir)\$($DebugFileName)"
$myPDC          = (Get-ADDomain).PDCEmulator

# PREPARE FOR LOGGING: EVENTVWR IS USED FOR TRACKING ACTIVITIES, WHEREAS DEBUGFILE IS USED FOR SCRIPT MAINTENANCE.
# First, we initiate the debug array. This one will be output to the file once the script is over.
$debugMessage  = @()
$debugMessage += Write-DebugLog inf "--------------------`n### SCRIPT START ###`n--------------------"

# Secondly, ensure we are running as administrator
if ([Environment]::IsPrivilegedProcess)
{
    $debugMessage += Write-DebugLog inf "RUN AS ADMINISTRATOR: True"
} Else {
    $debugMessage += Write-DebugLog inf "RUN AS ADMINISTRATOR: false"
    Write-Error "The script should be ran in the administrator context."
    Export-DebugLog $debugMessage $DebugFile
    Exit 1
}

# Thirdly, we ensure that the event log is ready to catch our event. To do so, we forcefully recreate the event source and trap the error if already existing.
Try {
    $null = New-EventLog -LogName $EventLogName -Source $EventLogSource -ErrorAction Stop
    $debugMessage += Write-DebugLog inf "EVENT VIEWER: the eventlog name '$eventLogName' has been updated with the source '$eventLogSource'."
} Catch {
    $debugMessage += Write-DebugLog inf "EVENT VIEWER: the eventlog name '$EventLogName' has already been set with the source '$EventLogSource'."
}

try {
    $domainName = (Get-ADDomain).DNSRoot
    $hardenNetlogonPath = "\\$domainName\SYSVOL\$domainName\scripts\HardenAD\HAD-TS-Local-admins-groups\Set-LocalAdminGroups"
    $debugMessage += Write-DebugLog inf "[NETLOGON HARDEN PATH : $hardenNetlogonPath]"
}
catch {
    $debugMessage += Write-DebugLog error "Could not Find NETLOGON FOLDER : $hardenNetlogonPath"
    $debugMessage += Write-DebugLog error "-- > Error detailled: $($Error[0].Exception.Message)"  
    Exit 2
}


Try {
    $myConfig = [xml](Get-Content (Resolve-HADPath "$hardenNetlogonPath\configuration-custom.xml") -Encoding UTF8 -ErrorAction SilentlyContinue)
    $debugMessage += Write-DebugLog inf "File 'configuration-custom.xml' loaded"
} Catch {
    $debugMessage += Write-DebugLog error "File 'configuration-custom.xml' is not accessible!"
    $debugMessage += Write-DebugLog error "-- > Error detailled: $($Error[0].Exception.Message)"  
    Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 22 -Category 0 -Message "File 'configuration-custom.xml' is not accessible"
    Export-DebugLog $debugMessage $DebugFile
    Exit 3
}

# Computing Mode
$mode = $myConfig.customRuleSet.config.mode

#revoir pour prendre les 2 types de groupes 
if ($mode -eq "LOCALADMIN" -or $mode -eq "BOTH")
{
    $GroupNameFilter = "$($myConfig.customRuleSet.config.PrefixDomLoc)$(($myConfig.customRuleSet.config.settings.LOCALADMIN.GroupName).REPLACE('%ComputerName%',''))"
    # Computing group name filter
    $debugMessage += Write-DebugLog INF "GROUP FILTER: $GroupNameFilter"

    # Finding groups
    $Groups = @()
    $TampusFilterus = $GroupNameFilter + "*"
    $Groups += Get-ADGroup -Filter { name -like $TampusFilterus } 
    $debugMessage += Write-DebugLog inf "Found $($Groups.Count) groups to control"

    # Checking groups Vs computers....
    foreach ($group in $Groups)
    {
        $debugMessage += Write-DebugLog INF "Working on: $($group.name)"
        $CptrName = ($group.Name).Replace($GroupNameFilter,'')
        $CptrChck = Get-ADObject -Filter { Name -eq $CptrName -and ObjectClass -eq 'computer' }
        
        if ( -not ($CptrChck))
        {
            Try {
                $void = Remove-ADGroup -Identity $group.NAME -Server $myPDC -Confirm:$false
                $debugMessage += Write-DebugLog inf "   SUCCESS: the group $($group.name) has been deleted."
                Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType SuccessAudit -EventId 0 -Category 0 -Message "SUCCESS: the group $($group.name) has been deleted."
            } Catch {
                $debugMessage += Write-DebugLog error "   FAILED: could not delete the group $($group.name)"
                Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 11 -Category 0 -Message "FAILED: could not delete the group $($group.name)."
            }
        }
    }
}

if ($mode -eq "RDU" -or $mode -eq "BOTH")
{
    $GroupNameFilter = "$($myConfig.customRuleSet.config.PrefixDomLoc)$(($myConfig.customRuleSet.config.settings.RDU.GroupName).REPLACE('%ComputerName%',''))"
    # Computing group name filter
    $debugMessage += Write-DebugLog INF "GROUP FILTER: $GroupNameFilter"

    # Finding groups
    $Groups = @()
    $TampusFilterus = $GroupNameFilter + "*"
    $Groups += Get-ADGroup -Filter { name -like $TampusFilterus } 
    $debugMessage += Write-DebugLog inf "Found $($Groups.Count) groups to control"

    # Checking groups Vs computers....
    foreach ($group in $Groups)
    {
        $debugMessage += Write-DebugLog INF "Working on: $($group.name)"
        $CptrName = ($group.Name).Replace($GroupNameFilter,'')
        $CptrChck = Get-ADObject -Filter { Name -eq $CptrName -and ObjectClass -eq 'computer' }
        
        if ( -not ($CptrChck))
        {
            Try {
                $void = Remove-ADGroup -Identity $group.NAME -Server $myPDC -Confirm:$false
                $debugMessage += Write-DebugLog inf "   SUCCESS: the group $($group.name) has been deleted."
                Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType SuccessAudit -EventId 0 -Category 0 -Message "SUCCESS: the group $($group.name) has been deleted."
            } Catch {
                $debugMessage += Write-DebugLog error "   FAILED: could not delete the group $($group.name)"
                Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 11 -Category 0 -Message "FAILED: could not delete the group $($group.name)."
            }
        }
    }
}


## Exit
Export-DebugLog $debugMessage $DebugFile
Exit 0