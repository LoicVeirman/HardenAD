<#
    .SYNOPSIS
    This script is intended to manage system's local administrator group membership.

    .DESCRIPTION
    When a windows computer object is joined to the domain, a GPO will apply to fillup the builtin\administrator group with a dedicated domainLocal group (L-S-LocalAdmins_%computername%).
    If the group does not exists, then an attackant with a right to create a group in AD will be able to sneak into the system by granting himself the local admin rights (and even move to another system in another tier). To circumvent this risk, this script is ran through a Task Schedule that will operate each time a computer object is created, modified or deleted - the schedule runs on every DC.

    ** How does the script works?
    The script receive from the event triggered the computer name to deal with:
    > First of all, the script will ensure if this is a Windows System or not. 
    > Secondly, the script will look for the group object and define if it will have to be created or not.
    > Thirdly, the script identify the computer as server or a station (only for Windows OS) OR protect it by adding it to the Tier 0 (Unknown OS).
    > Fourth, the script check if the systems belong to PAW or TIER 0 (special use case)
    > Fifth,  the script create or move the group to the correct location.

    ** How PAW is identified?
    A PAW is identified by the distinguished name (DN) of the computer object.
    To detect if the is the DN match the PAW main OU, the script use an XML file containing relevant information from the TasksSequence_HardenAD.xml file - created on script deployment. The group is then stored as a TIER 0 Protected group. 
    
    XML Reference: Settings/Translation/WellKnownID --> %OU-PAW-Acs%, %OU-PAW-T0%, %OU-PAW-T12L%


    ** How TIER 0 is identified?
    A TIER 0 is identified by the distinguished name (DN) of the computer object.
    To detect if the is the DN match the TIER 0 main OU, the script use an XML file containing relevant information from the TasksSequence_HardenAD.xml file - created on script deployment. The group is then stored as a TIER 0 Protected group.
    
    XML Reference: Settings/Translation/WellKnownID --> %OU-Production-T0%
    

    ** How TIER 1 is identified?
    A TIER 1 is identified when the combination of "OS is server" and "OS is not legacy" are filled. The group is then stored as a TIER 1 Protected group.

    ** How TIER 2 is identified?
    A TIER 2 is identified when the combination of "OS is not a server" and "OS is not legacy" are filled. The group is then stored as a TIER 2 Protected group.

    ** How TIER 1 LEGACY is identified?
    A TIER 1 LEGACY is identified when the combination of "OS is server" and "OS is legacy" are filled. The group is then stored as a TIER 1 LEGACY Protected group.

    ** How TIER 2 LEGACY is identified?
    A TIER 2 LEGACY is identified when the combination of "OS is not a server" and "OS is legacy" are filled. The group is then stored as a TIER 2 LEGACY Protected group.

    ** What about NON-WINDOWS systems?
    A NON-WINDOWS system is define when, either:
    > The OperatingSystem attributes is empty or null;
    > The OperatingSystem attributes dos not contains Windows as keyword.
    When such a condition is met, the group will be created to protect a possible system abuse (futur computer to be joined, linux systems using kerberos for authentication, ...). The group is then stored as a TIER 0 Protected group.

    ** How is determined the target path for the group (move/create)?
    The script will compute the target path from the XML file. There is two parts for the computation:
    > First of all, the script computing the common static part of the path: OU=%OU-LocalAdmins%,OU=?,OU=%OU-ADM%,%DN%
    > Secondly, the script will replace the question mark (?) by the tier specific group OU: 
      - Tier 0.......: %OU-ADM-Groups-T0%
      - Tier 1.......: %OU-ADM-Groups-T1%
      - Tier 2.......: %OU-ADM-Groups-T2%
      - Tier 1 Legacy: %OU-ADM-Groups-T1L%
      - Tier 2 Legacy: %OU-ADM-Groups-T2L%

    ** What if I modify my OU structure?
    If you modify your OU structure AFTER the GPO has been deployed (and thus the configuration.xml generated from the TasksSequence_HardenAD.xml file), you'll need to reflect this change to the configuration.xml file.
    The script is able to regenerate the configuration.xml file through a parameter call (see parameters).

    ** Special use-case
    Some of you may not match those default rules that were built for our security model. Hence, we have added a special option to enforce source and target path. 
    I Should tell you more about this but I screwed my nerves last night... So just let me come back later on this ;)

    .PARAMETER ComputerName
    The name of the computer object to deal with.

    .PARAMETER UpdateConfig
    When used, the script will generate the configuration.xml file from the TasksSequence_HardenAD.xml.

    .PARAMETER xmlSourcePath
    Teach the UpdateConfig parameter upon the location of the TasksSequence_HardenAD.xml.

    .PARAMETER CustomRules
    Teach the script to not use the configuration.xml file but configuration-custom.xml. Beware, its content is hand made, hence we can not guarantee this will works as you expect...

    .EXAMPLE
    PS> Set-LocalAdminGroups.ps1 -ComputerName MyComputer

    The script will create or move the group L-S-LocalAdmins_MyComputer to the correct OU. In the case of a move, the group will cleared off all its members.

    .EXAMPLE
    PS> Set-LocalAdminGroups.ps1 -UpdateConfig

    The script will create the configuration.xml file. The source path will be set as ..\..\Configs\TasksSequence_HardenAD.xml.

    .EXAMPLE
    PS> Set-LocalAdminGroups.ps1 -UpdateConfig -xmlSourcePath c:\HAD\Config\TasksSequence_HardenAD.xml

    The script will create the configuration.xml file. The source path will be set as c:\HAD\Configs\TasksSequence_HardenAD.xml.

    .NOTES
    Script version 01.00 by Loic VEIRMAN - MSSEC / 9th April 2024.
#>

[CmdletBinding(DefaultParameterSetName = 'RUN')]
Param(
    # Catch Computer name to works on
    [Parameter(ParameterSetName = 'RUN',   Position = 0)]
    [Parameter(ParameterSetName = 'CUSTO', Position = 1)]
    [String]
    $ComputerName,

    # Instrcut to generate the configuration.xml file
    [Parameter(ParameterSetName = 'BUILD', Position = 0)]
    [Switch]
    $UpdateConfig,

    # Indicate where to find the source xml file. If not specified, will consider as ran from the /tools folder.
    [Parameter(ParameterSetName = 'BUILD', Position = 1)]
    [String]
    $xmlSourcePath
)

# HMAD, and what PowerShell Core does not have: hmadCompat.psm1 is copied next to this script by the GPO.
if (-not (Get-Module -Name hmadCompat)) { Import-Module "$PSScriptRoot/hmadCompat.psm1" }
$PSDefaultParameterValues = Use-HADLocalDC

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
        $toAppend += "$(Get-Date -Format "yyyy/MM/dd HH:mm:ss")`t$EventIs`t$line"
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

# FUNCTION: FORMAT-XML
# This function ensure the file is written nicely with tab indentation.
Function Format-XML ([xml]$xml, $indent=1)
{
    $StringWriter = New-Object System.IO.StringWriter
    $XmlWriter = New-Object System.XMl.XmlTextWriter $StringWriter
    $xmlWriter.Formatting = “indented”
    $xmlWriter.Indentation = $Indent
    $xmlWriter.IndentChar = "`t"
    $xml.WriteContentTo($XmlWriter)
    $XmlWriter.Flush()
    $StringWriter.Flush()
    return $StringWriter.ToString()
}

# FUNCTION: GET-TIERPATH
# This function tells which tier a distinguishedName belongs to.
# A tier is identified by the <path> value of a <targets> section: two targets sharing the same path
# are the same tier, which is what makes the answer come from the configuration file instead of a
# hardcoded list of tier names.
# The match is done on the suffix, so a group stored in a sub-OU is still resolved to its tier, and the
# longest match wins so that a nested tier path is never shadowed by the shorter one it ends with.
# An empty return value means the DN sits outside of every declared tier.
Function Get-TierPath
{
    Param(
        [Parameter(Mandatory,Position=0)]
        [AllowEmptyString()]
        [String]
        $DistinguishedName,

        [Parameter(Mandatory,Position=1)]
        [AllowEmptyCollection()]
        [String[]]
        $TierPaths
    )

    $Found = ""

    if (-not [String]::IsNullOrWhiteSpace($DistinguishedName))
    {
        $Needle = $DistinguishedName.Trim().ToLower()

        foreach ($TierPath in $TierPaths)
        {
            if ([String]::IsNullOrWhiteSpace($TierPath)) { continue }

            $Candidate = $TierPath.Trim()
            $Compared  = $Candidate.ToLower()

            if (($Needle -eq $Compared -or $Needle.EndsWith(",$Compared")) -and $Candidate.Length -gt $Found.Length)
            {
                $Found = $Candidate
            }
        }
    }

    Return $Found
}

# STATIC PARTS 
$CurrentDir     = Split-Path -Parent $MyInvocation.MyCommand.Definition
$EventLogName   = "Application"
$EventLogSource = 'HardenAD_{0}' -f $MyInvocation.MyCommand
$DebugFileName  = 'Debug_{0}.log' -f $MyInvocation.MyCommand
$DebugFile      = "$($CurrentDir)\$($DebugFileName)"
$hostname          = hostname

# PREPARE FOR LOGGING: EVENTVWR IS USED FOR TRACKING ACTIVITIES, WHEREAS DEBUGFILE IS USED FOR SCRIPT MAINTENANCE.
# First, we initiate the debug array. This one will be output to the file once the script is over.
$debugMessage  = @()
$debugMessage += Write-DebugLog inf "--------------------`n### SCRIPT START ###`n--------------------"

# Secondly, ensure we are running as administrator
# (on Linux, -UpdateConfig only writes a file: Harden AD can be run without being root)
if ([Environment]::IsPrivilegedProcess -or ($UpdateConfig -and -not $IsWindows))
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
$debugMessage += Write-DebugLog inf "ComputerName: '$computerName'."

# Debug: is paramater computerName set?

# FIRST CASE: BUILD THE CONFIGURATION FILE
if ($UpdateConfig)
{
    $debugMessage += Write-DebugLog inf "[UpdateConfig] called"
    # Checking if a xml file has been specified.
    if ($xmlSourcePath) 
    {
        $debugMessage += Write-DebugLog inf "The xmlSourcePath has been specified. the script will use the following value: $xmlSourcePath"
     } Else {
        $xmlSourcePath = Convert-Path -LiteralPath "..\..\Configs\TasksSequence_HardenAD.xml"
        $debugMessage += Write-DebugLog warn "NO xmlSourcePath has been specified. the script will use the following value: $xmlSourcePath"
    }
    
    # Checking if the file exist, and if so will ensure this is the one expected.
    if (Test-Path $xmlSourcePath)
    {
        $debugMessage += Write-DebugLog inf "$xmlSourcePath is present"
        # Load file as XML
        Try {
            $SourceXml = [xml](Get-Content $xmlSourcePath -Encoding utf8 -ErrorAction Stop)
        } Catch {
            $debugMessage += Write-DebugLog error "Failed to get content of $xmlSourcePath"
            Write-Error "Failed to get content of $xmlSourcePath"
            Export-DebugLog $debugMessage $DebugFile
            Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 3 -Category 0 -Message "Could not update configuration.xml: failed to get content of $xmlSourcePath"
            exit 3
        }
        # Ensure this is the expected xml format...
        $CheckXml = $SourceXml.Settings.Translation.WellKnownID

        if ($CheckXml.count -gt 1)
        {
            $debugMessage += Write-DebugLog inf "successfully loaded the source xml file. Retrieving values..."
            
            Try {
                $CustomConfXml = [xml](Get-Content -Path "$CurrentDir\configuration-custom.xml" -Encoding utf8 -ErrorAction Stop)
                $debugMessage += Write-DebugLog inf "configuration-custom.xml array object loaded"
            } Catch {
                $debugMessage += Write-DebugLog error "Failed to load the configuration-custom.xml variable"
                Export-DebugLog $debugMessage $DebugFile
                Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 5 -Category 0 -Message "Could not update configuration.xml: Failed to create the configuration.xml variable"
                exit 5
            }
            
            $debugMessage += Write-DebugLog inf "Values from configuration-custom.xml file loaded."

            # Update mode from TaskSequence file
            $Data = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%LOCAL-ADMINS-RDU-MODE%' }).TranslateTo
            $CustomConfXml.customRuleSet.config.mode = $Data
            
            # Update OU LocalAdmins from TaskSequence file
            $Data = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OU-LocalAdmins%' }).TranslateTo
            $CustomConfXml.customRuleSet.config.settings.LOCALADMIN.OU = $Data

            # Update OU RDU from TaskSequence file
            $Data = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OU-LocalRDU%' }).TranslateTo
            $CustomConfXml.customRuleSet.config.settings.RDU.OU = $Data

            # Update GroupName for LocalAdmins from TaskSequence file
            $Data = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%Groups_Computers_LA%' }).TranslateTo
            $Data = $Data -replace '%ComputerName%', ''
            $CustomConfXml.customRuleSet.config.settings.LOCALADMIN.GroupName = $Data

            # Update GroupName for LocalRDU from TaskSequence file
            $Data = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%Groups_Computers_RDU%' }).TranslateTo
            $Data = $Data -replace '%ComputerName%', ''
            $CustomConfXml.customRuleSet.config.settings.RDU.GroupName = $Data

            # Update the members flush policy from TaskSequence file. SetAttribute is used so that a
            # configuration file written before this setting existed gains the attribute instead of
            # failing. A token left empty, or missing from the TaskSequence file, means "No": keeping
            # the members is the only value that can never destroy a membership by surprise.
            $Data = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%LOCAL-ADMINS-FLUSH-ON-TIER-CHANGE%' }).TranslateTo
            if ($Data -ne 'Yes') { $Data = 'No' }
            $CustomConfXml.customRuleSet.config.settings.LOCALADMIN.SetAttribute('FlushOnTierChange', $Data)
            $debugMessage += Write-DebugLog inf "LOCALADMIN FlushOnTierChange set to '$Data'."

            $Data = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%LOCAL-RDU-FLUSH-ON-TIER-CHANGE%' }).TranslateTo
            if ($Data -ne 'Yes') { $Data = 'No' }
            $CustomConfXml.customRuleSet.config.settings.RDU.SetAttribute('FlushOnTierChange', $Data)
            $debugMessage += Write-DebugLog inf "RDU FlushOnTierChange set to '$Data'."

            # Update OS Versions
            $Data = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OS-SRV-MAJOR-VERSION%' }).TranslateTo
            $CustomConfXml.customRuleSet.config.operatingSystems.supported.server.MajorVersion = $Data

            $Data = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OS-SRV-MINOR-VERSION%' }).TranslateTo
            $CustomConfXml.customRuleSet.config.operatingSystems.supported.server.MinorVersion = $Data

            $Data = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OS-SRV-BUILD%' }).TranslateTo
            if ($Data) { $CustomConfXml.customRuleSet.config.operatingSystems.supported.server.SetAttribute('Build', $Data) }

            $Data = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OS-CLIENT-MAJOR-VERSION%' }).TranslateTo
            $CustomConfXml.customRuleSet.config.operatingSystems.supported.client.MajorVersion = $Data

            $Data = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OS-CLIENT-MINOR-VERSION%' }).TranslateTo
            $CustomConfXml.customRuleSet.config.operatingSystems.supported.client.MinorVersion = $Data

            $Data = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OS-CLIENT-BUILD%' }).TranslateTo
            if ($Data) { $CustomConfXml.customRuleSet.config.operatingSystems.supported.client.SetAttribute('Build', $Data) }

            # Update Prefix
            $Data = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%Prefix-domLoc%' }).TranslateTo
            $CustomConfXml.customRuleSet.config.PrefixDomLoc = $Data
            

            # --- RÉCUPÉRATION DES BRIQUES DE TOPOLOGIE ---
            $Data_DOMAIN = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%RootDN%' }).TranslateTo
            $Data_ADMIN_OU = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OU-Adm%' }).TranslateTo
            
            # Briques d'Administration (Tiers et Groupes)
            $OU_Groups = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OU-ADM-Groups%' }).TranslateTo
            $OU_T0     = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OU-ADM-Tier0%' }).TranslateTo
            $OU_T1     = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OU-ADM-Tier1%' }).TranslateTo
            $OU_T2     = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OU-ADM-Tier2%' }).TranslateTo
            $OU_T1L    = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OU-ADM-Tier1L%' }).TranslateTo
            $OU_T2L    = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OU-ADM-Tier2L%' }).TranslateTo
            
            # Briques d'Administration (Ressources)
            $OU_PAW    = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OU-ADM-PAW%' }).TranslateTo
            $OU_Mgmt   = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OU-ADM-MgmtServers%' }).TranslateTo
            $OU_Srv    = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OU-ADM-Servers%' }).TranslateTo
            $OU_Wks    = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OU-ADM-Workstations%' }).TranslateTo

            # Briques de Production et Legacy
            $Prod_T0   = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OU-Production-T0%' }).TranslateTo
            $Prod_T1   = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OU-Production-T1%' }).TranslateTo
            $Prod_T2   = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OU-Production-T2%' }).TranslateTo
            $Prod_T1L  = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OU-Production-T1L%' }).TranslateTo
            $Prod_T2L  = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OU-Production-T2L%' }).TranslateTo
            
            # Brique Provisioning
            $Prov_OU   = ($SourceXml.Settings.Translation.WellKnownID | Where-Object { $_.TranslateFrom -eq '%OU-Provisionning%' }).TranslateTo

            $AdminRootPath = "OU=$Data_ADMIN_OU,$Data_DOMAIN"

            # --- 1. MISE A JOUR DES TARGETS ---
            $CustomConfXml.customRuleSet.default.target.path = "OU=$OU_Groups,OU=$OU_T0,$AdminRootPath"

            foreach ($node in $CustomConfXml.customRuleSet.targets.ChildNodes | Where-Object { $_.NodeType -eq 'Element' }) {
                switch -Regex ($node.Name) {
                    "tier1leg"      { $node.path = "OU=$OU_Groups,OU=$OU_T1L,$AdminRootPath"; break }
                    "tier2leg"      { $node.path = "OU=$OU_Groups,OU=$OU_T2L,$AdminRootPath"; break }
                    "tier1|pawprod" { $node.path = "OU=$OU_Groups,OU=$OU_T1,$AdminRootPath"; break }
                    "tier2"         { $node.path = "OU=$OU_Groups,OU=$OU_T2,$AdminRootPath"; break }
                    default         { $node.path = "OU=$OU_Groups,OU=$OU_T0,$AdminRootPath"; break } # tier0server, tier0client, pawtier0...
                }
            }


            # --- 2. MISE A JOUR DES SOURCES (DYNAMIQUE SELON LA TOPOLOGIE) ---
            $sourcesNode = $CustomConfXml.customRuleSet.sources
            $sourcesNode.RemoveAll()
            $debugMessage += Write-DebugLog inf "Node <sources> has been removed from configuration-custom.xml."

            $sourcesData = @()

            # A. Règles pour la Production T0
            if ($Prod_T0) {
                $dnPattern = "OU=$Prod_T0"
                $sourcesData += @{ dnPattern = $dnPattern; osPattern = "serve"; target = "tier0server"; LegacyTarget = "" }
                $sourcesData += @{ dnPattern = $dnPattern; osPattern = "Windo"; target = "tier0client"; LegacyTarget = "" }
                $sourcesData += @{ dnPattern = $dnPattern; osPattern = ".*"; target = "tier0server"; LegacyTarget = "" }
            }

            # B. Règles pour la Production T1 et T2
            if ($Prod_T1 -eq $Prod_T2 -and $Prod_T1) {
                # Cas: Topologie Combinée (Ex: Harden_T12)
                $dnPattern = "OU=$Prod_T1"
                $sourcesData += @{ dnPattern = $dnPattern; osPattern = "serve"; target = "tier1"; LegacyTarget = "tier1leg" }
                $sourcesData += @{ dnPattern = $dnPattern; osPattern = "Windo"; target = "tier2"; LegacyTarget = "tier2leg" }
                $sourcesData += @{ dnPattern = $dnPattern; osPattern = ".*"; target = "tier0server"; LegacyTarget = "" }
            } else {
                # Cas: Topologie Séparée (Ex: Harden_T1 et Harden_T2)
                if ($Prod_T1) {
                    $dnPattern = "OU=$Prod_T1"
                    $sourcesData += @{ dnPattern = $dnPattern; osPattern = "serve"; target = "tier1"; LegacyTarget = "tier1leg" }
                    $sourcesData += @{ dnPattern = $dnPattern; osPattern = ".*"; target = "tier0server"; LegacyTarget = "" }
                }
                if ($Prod_T2) {
                    $dnPattern = "OU=$Prod_T2"
                    $sourcesData += @{ dnPattern = $dnPattern; osPattern = "Windo"; target = "tier2"; LegacyTarget = "tier2leg" }
                    $sourcesData += @{ dnPattern = $dnPattern; osPattern = ".*"; target = "tier0server"; LegacyTarget = "" }
                }
            }

            # C. Règles pour la Production Legacy T1L et T2L
            if ($Prod_T1L -eq $Prod_T2L -and $Prod_T1L) {
                # Cas: Topologie Combinée Legacy (Ex: Harden_TL)
                $dnPattern = "OU=$Prod_T1L"
                $sourcesData += @{ dnPattern = $dnPattern; osPattern = "serve"; target = "tier1leg"; LegacyTarget = "tier1leg" }
                $sourcesData += @{ dnPattern = $dnPattern; osPattern = "Windo"; target = "tier2leg"; LegacyTarget = "tier2leg" }
                $sourcesData += @{ dnPattern = $dnPattern; osPattern = ".*"; target = "tier0server"; LegacyTarget = "" }
            } else {
                # Cas: Topologie Séparée Legacy (Ex: Harden_T1L et Harden_T2L)
                if ($Prod_T1L) {
                    $dnPattern = "OU=$Prod_T1L"
                    $sourcesData += @{ dnPattern = $dnPattern; osPattern = "serve"; target = "tier1leg"; LegacyTarget = "tier1leg" }
                    $sourcesData += @{ dnPattern = $dnPattern; osPattern = ".*"; target = "tier0server"; LegacyTarget = "" }
                }
                if ($Prod_T2L) {
                    $dnPattern = "OU=$Prod_T2L"
                    $sourcesData += @{ dnPattern = $dnPattern; osPattern = "Windo"; target = "tier2leg"; LegacyTarget = "tier2leg" }
                    $sourcesData += @{ dnPattern = $dnPattern; osPattern = ".*"; target = "tier0server"; LegacyTarget = "" }
                }
            }

            # D. Règles pour le Provisioning
            if ($Prov_OU) {
                $dnPattern = "OU=$Prov_OU"
                $sourcesData += @{ dnPattern = $dnPattern; osPattern = "serve"; target = "provisioningtier1"; LegacyTarget = "" }
                $sourcesData += @{ dnPattern = $dnPattern; osPattern = "Windo"; target = "provisioningtier2"; LegacyTarget = "" }
                $sourcesData += @{ dnPattern = $dnPattern; osPattern = ".*"; target = "provisioningtier0"; LegacyTarget = "" }
            }

            # E. Règles pour l'Administration (Briques dynamiques PAW et MgmtServers)
            if ($OU_PAW -and $OU_Wks -and $OU_T0) {
                $dnPattern = "OU=$OU_Wks,OU=$OU_PAW,OU=$OU_T0,OU=$Data_ADMIN_OU"
                $sourcesData += @{ dnPattern = $dnPattern; osPattern = ".*"; target = "pawtier0"; LegacyTarget = "" }
            }

            if ($OU_Mgmt -and $OU_Srv) {
                if ($OU_T0) {
                    $dnPattern = "OU=$OU_Srv,OU=$OU_Mgmt,OU=$OU_T0,OU=$Data_ADMIN_OU"
                    $sourcesData += @{ dnPattern = $dnPattern; osPattern = ".*"; target = "pawtier0"; LegacyTarget = "" }
                }
                if ($OU_T1) {
                    $dnPattern = "OU=$OU_Srv,OU=$OU_Mgmt,OU=$OU_T1,OU=$Data_ADMIN_OU"
                    $sourcesData += @{ dnPattern = $dnPattern; osPattern = ".*"; target = "pawprod"; LegacyTarget = "" }
                }
            }

            # --- ECRITURE DES NOUVELLES SOURCES ---
            foreach ($source in $sourcesData) {
                $sourceElement = $CustomConfXml.CreateElement("source")
                $sourceElement.SetAttribute("dnPattern", $source.dnPattern)
                $sourceElement.SetAttribute("osPattern", $source.osPattern)
                $sourceElement.SetAttribute("target", $source.target)
                $sourceElement.SetAttribute("LegacyTarget", $source.LegacyTarget)
                $sourcesNode.AppendChild($sourceElement) | Out-Null
            }

            # Ajouter la source par défaut (Catch-all final)
            $defaultSourceElement = $CustomConfXml.CreateElement("source")
            $defaultSourceElement.SetAttribute("dnPattern", ".*")
            $defaultSourceElement.SetAttribute("osPattern", ".*")
            $defaultSourceElement.SetAttribute("target", "")
            $defaultSourceElement.SetAttribute("LegacyTarget", "")
            $sourcesNode.AppendChild($defaultSourceElement) | Out-Null

            $CustomConfXml.Save("$CurrentDir/configuration-custom.xml")

            $debugMessage += Write-DebugLog inf "File configuration.xml and configuration-custom.xml generated."
            Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType SuccessAudit -EventId 0 -Category 0 -Message "configuration.xml: successfully updated."

            # If a backup file exists, then we need to overwrite it with the new file.
            if (Test-Path $CurrentDir\configuration.xml.backup)
            {
                $debugMessage += Write-DebugLog warn "File configuration.xml.backup is present!"
                Try {
                    Copy-Item -Path $CurrentDir\configuration.xml -Destination $CurrentDir\configuration.xml.backup -Force | Out-Null
                    $debugMessage += Write-DebugLog inf "File configuration.xml copied to configuration.xml.backup (overwrite)."
                } Catch {
                    $debugMessage += Write-DebugLog error "failed to copy the file configuration.xml to configuration.xml.backup (overwrite)!"
                }
            } Else {
                $debugMessage += Write-DebugLog inf "File configuration.xml.backup is not present: no action taken."
            }

        } Else {
            $debugMessage += Write-DebugLog error "$xmlSourcePath is not a correct XML!"
            Write-Error "$xmlSourcePath is not a correct XML!"
            Export-DebugLog $debugMessage $DebugFile
            Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 4 -Category 0 -Message "Could not update configuration.xml: $xmlSourcePath is not a correct XML!"
            exit 4
        }
    } Else {
        $debugMessage += Write-DebugLog error "$xmlSourcePath not found!"
        Write-Error "$xmlSourcePath not found!"
        Export-DebugLog $debugMessage $DebugFile
        Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 2 -Category 0 -Message "Could not update configuration.xml: $xmlSourcePath not found!"
        exit 2
    }
}



# SECOND CASE: RUN THE SCRIPT (CUSTOM RULES USE CASE)
if ($ComputerName -and -not($UpdateConfig))
{
    $debugMessage += Write-DebugLog inf "Sarting the script"

    # Get Computer AD information
    $Error.Clear()
    Try {
        $myComputer = Get-ADComputer $ComputerName -Server $hostname -Properties * -ErrorAction Stop

        $domainName = (Get-ADDomain).DNSRoot
        $hardenNetlogonPath = "\\$domainName\SYSVOL\$domainName\scripts\HardenAD\HAD-TS-Local-admins-groups\Set-LocalAdminGroups"

        $debugMessage += Write-DebugLog inf "[WORKING ON $myComputer]"
        $debugMessage += Write-DebugLog inf "[NETLOGON HARDEN PATH : $hardenNetlogonPath]"
    } Catch {
        $debugMessage += Write-DebugLog error "Could not retrieve computer object $ComputerName"
        $debugMessage += Write-DebugLog error "-- > Error detailled: $($Error[0].Exception.Message)"  
        Export-DebugLog $debugMessage $DebugFile
        Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 21 -Category 0 -Message "Could not retrieve computer object $ComputerName. No group created."
        Export-DebugLog $debugMessage $DebugFile
        exit 21
    }

    # Loading XML configuration
    $Error.Clear()
    Try {
        $myConfig = [xml](Get-Content (Resolve-HADPath "$hardenNetlogonPath\configuration-custom.xml") -Encoding UTF8 -ErrorAction SilentlyContinue)
        $debugMessage += Write-DebugLog inf "File 'configuration-custom.xml' loaded"
    } Catch {
        $debugMessage += Write-DebugLog error "File 'configuration-custom.xml' is not accessible!"
        $debugMessage += Write-DebugLog error "-- > Error detailled: $($Error[0].Exception.Message)"  
        Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 22 -Category 0 -Message "File 'configuration-custom.xml' is not accessible"
        Export-DebugLog $debugMessage $DebugFile
        Exit 22
    }

    # Build Sources Pattern...
    $Sources = Select-Xml $myConfig -XPath "//sources/source" | Select-Object -ExpandProperty "Node"
    $debugMessage += Write-DebugLog inf "Found $($Sources.count) Source as source identity."
    
    # Checking to which tier the computer belong...
    $debugMessage += Write-DebugLog inf "Analyzing: $($myComputer.DistinguishedName)"

    # Load the prefix value from the configuration file
    $prefixDomLoc = $myConfig.customRuleSet.config.PrefixDomLoc

    # Load the custom mode to define which group to create (LOCALADMIN, RDU, BOTH)
    $mode = $myConfig.customRuleSet.config.mode
    $LA_OU = $myConfig.customRuleSet.config.settings.LOCALADMIN.OU
    $RDU_OU = $myConfig.customRuleSet.config.settings.RDU.OU
    $LA_OU = "OU=$LA_OU,"
    $RDU_OU = "OU=$RDU_OU,"
    $LA_GroupName = $myConfig.customRuleSet.config.settings.LOCALADMIN.GroupName
    $RDU_GroupName = $myConfig.customRuleSet.config.settings.RDU.GroupName

    # Load the members flush policy of each group family. Only the literal value 'Yes' enables the
    # flush: an absent attribute, an empty one or any unexpected value keeps the members, because
    # removing a membership cannot be undone from here.
    $LA_Flush = ($myConfig.customRuleSet.config.settings.LOCALADMIN.FlushOnTierChange -eq 'Yes')
    $RDU_Flush = ($myConfig.customRuleSet.config.settings.RDU.FlushOnTierChange -eq 'Yes')

    # Collect every tier path declared by the configuration file. They are what tells a move inside a
    # tier from a move to another tier.
    $TierPaths = @()
    $TierPaths += @(Select-Xml $myConfig -XPath "//targets/*/path" | ForEach-Object { $_.Node.InnerText })
    $TierPaths += @(Select-Xml $myConfig -XPath "//default/target/path" | ForEach-Object { $_.Node.InnerText })
    $TierPaths = @($TierPaths | Where-Object { -not [String]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)

    $debugMessage += Write-DebugLog inf "Script mode : $mode"
    $debugMessage += Write-DebugLog inf "LOCALADMIN OU: $LA_OU"
    $debugMessage += Write-DebugLog inf "LOCALADMIN GroupName: $LA_GroupName"
    $debugMessage += Write-DebugLog inf "LOCALADMIN FlushOnTierChange: $LA_Flush"
    $debugMessage += Write-DebugLog inf "RDU OU: $RDU_OU"
    $debugMessage += Write-DebugLog inf "RDU GroupName: $RDU_GroupName"
    $debugMessage += Write-DebugLog inf "RDU FlushOnTierChange: $RDU_Flush"
    $debugMessage += Write-DebugLog inf "Tier paths declared: $($TierPaths.count)"




    # Check for a match...
    $srcFound = $false
    foreach ($Source in $Sources)
    {
        # Compare dnPattern to Computer DN. If match, exit.
        if ($myComputer.DistinguishedName -match $Source.dnPattern)
        {
            $debugMessage += Write-DebugLog inf "DN PATTERN: matching with $($Source.dnPattern)"
            # Second level of check: osPattern (if any)
            if ($myComputer.OperatingSystem -match $Source.osPattern)
            {
                $debugMessage += Write-DebugLog inf "OS PATTERN: matching with $($Source.osPattern)"
                # Third level: is it a legacy OS?
                if ($myComputer.OperatingSystem -match "Windows")
                {
                    $debugMessage += Write-DebugLog inf "OS PATTERN: detected as a Windows system"
                    # Legacy is different for servers and clients. We use the common base "serv" (from servers and serveurs) to identify a server OS.
                    switch ($myComputer.OperatingSystem -match 'serv')
                    {
                        $true {
                            $debugMessage += Write-DebugLog inf "OS PATTERN: detected as a Windows server (OperatingSystem matching 'serv')"
                            $osMaj = [int]$myConfig.customRuleSet.config.operatingSystems.supported.server.MajorVersion
                            $osMin = [int]$myConfig.customRuleSet.config.operatingSystems.supported.server.MinorVersion
                            $osBuild = [int]$myConfig.customRuleSet.config.operatingSystems.supported.server.Build
                        }
                        $false {
                            $debugMessage += Write-DebugLog inf "OS PATTERN: detected as a Windows client (OperatingSystem not matching 'serv'.)"
                            $osMaj = [int]$myConfig.customRuleSet.config.operatingSystems.supported.client.MajorVersion
                            $osMin = [int]$myConfig.customRuleSet.config.operatingSystems.supported.client.MinorVersion
                            $osBuild = [int]$myConfig.customRuleSet.config.operatingSystems.supported.client.Build
                        }
                    }
                    # Comparing existing value...

                    $osVersionClean = $myComputer.OperatingSystemVersion -replace '[()]','' -replace ' ','.'
                    $CptrOSver = $osVersionClean -split '\.'
                    
                    $cMaj = if ($CptrOSver.Count -ge 1) { [int]$CptrOSver[0] } else { 0 }
                    $cMin = if ($CptrOSver.Count -ge 2) { [int]$CptrOSver[1] } else { 0 }
                    $cBld = if ($CptrOSver.Count -ge 3) { [int]$CptrOSver[2] } else { 0 }

                    # La machine est Legacy si Major est inférieur, ou Minor inférieur, ou Build inférieur
                    if ( ($cMaj -lt $osMaj) -or 
                         ($cMaj -eq $osMaj -and $cMin -lt $osMin) -or 
                         ($cMaj -eq $osMaj -and $cMin -eq $osMin -and $cBld -lt $osBuild) )
                    {
                        # is Legacy
                        $debugMessage += Write-DebugLog warn "OS VERSION: legacy OS detected (Detected: $cMaj.$cMin.$cBld vs Target: $osMaj.$osMin.$osBuild)"
                        $debugMessage += Write-DebugLog warn "OS VERSION: [debug: <target='$($Source.target)' targetLegacy='$($Source.Legacytarget)'>]"
                        if ($Source.LegacyTarget -ne "" -and $Source.LegacyTarget -ne $null)
                        {
                            $myTarget = $Source.LegacyTarget
                        } Else {
                            $myTarget = $Source.Target
                        }
                    } Else {
                        $debugMessage += Write-DebugLog inf "OS VERSION: modern OS detected (Detected: $cMaj.$cMin.$cBld vs Target: $osMaj.$osMin.$osBuild)"
                        $myTarget = $Source.target
                    }
                } Else {
                    # Not a windows, we don't manage legacy use case here.
                    $debugMessage += Write-DebugLog inf "OS VERSION: unknown OS or unjoined Windows computer detect"
                    $myTarget = $Source.target
                }
                $srcFound = $true
                $debugMessage += Write-DebugLog inf "TARGET....: <$myTarget>"
                break
            }
        }
    }
    # A target is maybe found, but does it means that the <targets><myTarget> section exists? 
    if ($srcFound)
    {
        $Error.Clear()
        Try {
            $xmlTarget = Select-Xml $myConfig -XPath "//targets/$($myTarget)" -ErrorAction Stop | Select-Object -ExpandProperty "Node"
            $debugMessage += Write-DebugLog inf "TARGET....: xml data catche successfully"
        } Catch {
            $debugMessage += Write-DebugLog error "TARGET....: ERROR! Could not grab the xml data!"
            $debugMessage += Write-DebugLog error "-- > Error detailled: $($Error[0].Exception.Message)"  
            Export-DebugLog $debugMessage $DebugFile
            Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 99 -Category 0 -Message "TARGET....: ERROR! Could not grab the xml data!"   
            Exit 99
        }
        if ($xmlTarget.count -eq 0) 
        {
            # Not found!
            $debugMessage += Write-DebugLog error "TARGET....: <$myTarget> exists? FALSE! the default target will be use. Note: the target detection is case sensitive."
            $myTarget = $null
        } Else {
            $debugMessage += Write-DebugLog inf "TARGET....: <$myTarget> exists? True."
        }
    }

    # Manage the group to create depending on the mode selected.
    if ($mode -eq "LOCALADMIN" -or $mode -eq "BOTH")
    {
        $debugMessage += Write-DebugLog inf "STARTING group creation in mode : $mode"
        # Loop is done. Do we have found a target, or do we have to use the default one?
        if ($srcFound)
        {
            # Reading data from expected target.
            $GroupName = $prefixDomLoc + $LA_GroupName + $myComputer.Name
            $GroupDesc = ($xmlTarget.description).replace('%ComputerName%',$myComputer.Name)
            
            # Gestion du Subpath
            $subPath = $xmlTarget.subpath
            if ([string]::IsNullOrWhiteSpace($subPath)) {
                $GroupPath = $LA_OU + $xmlTarget.path
            } else {
                $GroupPath = $subPath + ","+ $LA_OU  + $xmlTarget.path
            }
            
            $GroupCate = $xmlTarget.category
            $GroupScop = $xmlTarget.scope
        } Else {
            # Reading data from default target.
            $xmlTarget = Select-Xml $myConfig -XPath "//default/target" | Select-Object -ExpandProperty "Node"
            $GroupName = $prefixDomLoc + $LA_GroupName + $myComputer.Name
            $GroupDesc = ($xmlTarget.description).replace( '%ComputerName',$myComputer.Name)
            
            # Gestion du Subpath
            $subPath = $xmlTarget.subpath
            if ([string]::IsNullOrWhiteSpace($subPath)) {
                $GroupPath = $LA_OU + $xmlTarget.path
            } else {
                $GroupPath = $subPath + "," + $LA_OU + $xmlTarget.path
            }
            
            $GroupCate = $xmlTarget.category
            $GroupScop = $xmlTarget.scope
        }
        # Flush policy in use for this family of groups
        $FlushEnabled = $LA_Flush

        # Debug log
        $debugMessage += Write-DebugLog inf ">> TARGET DATA (LOCALADMIN):`n>> Group Name......: $GroupName`n>> Description.....: $GroupDesc`n>> Group Category..: $GroupCate`n>> Group Scope.....: $GroupScop`n>> Path............: $GroupPath"

        # Time to deal with the group object. 
        # First: does the group already exists?
        $Error.clear()
        Try {
            $myGroup = Get-ADGroup $GroupName -Server $hostname -ErrorAction Stop
            $debugMessage += Write-DebugLog inf "Group object exists. the group will be checked."
            $CreateGrp = $false
        } Catch {
            $debugMessage += Write-DebugLog warn "Group object does not exists. the group will be created."
            $debugMessage += Write-DebugLog warn "-- > Error detailled: $($Error[0].Exception.Message)"
            $CreateGrp = $true
        }
        # Dealing the group creation
        if ($CreateGrp)
        {
            $Error.clear()
            try {
                $void = New-ADGroup -Name $GroupName -SamAccountName $GroupName -DisplayName $GroupName -Description $GroupDesc -GroupCategory $GroupCate -GroupScope $GroupScop -Server $hostname -Path $GroupPath
                $debugMessage += Write-DebugLog inf "SUCCESS: the group '$GroupName' has been created in $GroupPath"
                Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType SuccessAudit -EventId 0 -Category 0 -Message "SUCCESS: the group '$GroupName' has been created in $GroupPath"
            
            } Catch {
                $debugMessage += Write-DebugLog error "FAILED: the group '$GroupName' could not be created in $GroupePath"
                $debugMessage += Write-DebugLog error "-- > Error detailled: $($Error[0].Exception.Message)"  
                Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 23 -Category 0 -Message "Could not create group object '$GroupName' in $GroupPath."   
            }

        } Else {
            # Checking if the group is localized at the right place. If not, the group will be moved, and the
            # flush policy decides what happens to its members.
            $debugMessage += Write-DebugLog inf "Debug: [CurrentPath=$(($myGroup.DistinguishedName).Replace("CN=$($myGroup.Name),",''))]`nDebug: [  GroupPath=$GroupPath]"

            if (($myGroup.DistinguishedName).Replace("CN=$($myGroup.Name),",'') -eq $GroupPath)
            {
                # Nothing to do, the  group object is properly localized.
                $debugMessage += Write-DebugLog inf "NO CHANGE: the group '$GroupName' is already presents in $GroupPath"
                Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType SuccessAudit -EventId 0 -Category 0 -Message "NO CHANGE: the group '$GroupName' is already presents in $GroupPath"

            } Else {
                # The group is not present in the right OU: it will be moved. Its members are removed only
                # when the move crosses a tier boundary and the flush is enabled for this family of groups.
                # A move that stays inside the same tier - a subpath being added, an OU being renamed - is a
                # relocation, not a change of ownership, and must not cost the membership.
                $debugMessage += Write-DebugLog warn "CHANGE DETECTED: the group is not present in the right OU"

                $CurrentPath = ($myGroup.DistinguishedName).Replace("CN=$($myGroup.Name),",'')
                $SourceTier  = Get-TierPath $CurrentPath $TierPaths
                $TargetTier  = Get-TierPath $GroupPath $TierPaths
                $TierChanged = ($SourceTier -ne $TargetTier)

                if ([String]::IsNullOrWhiteSpace($SourceTier))
                {
                    # The current location belongs to no declared tier: the configuration file knows no
                    # owner for this group. It is handled as a tier change, so that members inherited from
                    # outside the model do not silently enter it.
                    $debugMessage += Write-DebugLog warn "TIER CHECK: the current location matches no declared tier."
                }
                $debugMessage += Write-DebugLog inf "TIER CHECK: from [$SourceTier] to [$TargetTier] - tier changed: $TierChanged - flush enabled: $FlushEnabled"

                if ($FlushEnabled -and $TierChanged)
                {
                    # Clearing membership
                    $Error.clear()
                    Try {
                        $void = $myGroup | Set-ADGroup -Clear member -Server $hostname
                        $debugMessage += Write-DebugLog inf "The group $GroupName has been cleared from its members."
                        Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType SuccessAudit -EventId 0 -Category 0 -Message "SUCCESS: the group '$GroupName' has been flushed from its members."
                    } Catch {
                        $debugMessage += Write-DebugLog error "The group $GroupName has NOT been cleared from its members."
                        $debugMessage += Write-DebugLog error "-- > Error detailled: $($Error[0].Exception.Message)"
                        Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 24 -Category 0 -Message "ERROR: the group '$GroupName' was not flushed from its members."
                    }

                } Else {
                    if (-not $FlushEnabled)
                    {
                        $KeepReason = "the flush on tier change is disabled"
                    } Else {
                        $KeepReason = "the group stays in the tier [$TargetTier]"
                    }
                    $debugMessage += Write-DebugLog inf "NO FLUSH: the group $GroupName keeps its members ($KeepReason)."
                    Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType SuccessAudit -EventId 26 -Category 0 -Message "NO FLUSH: the group '$GroupName' keeps its members ($KeepReason)."
                }

                # Moving group to the new OU
                $Error.clear()
                Try {
                    $void = Move-ADObject -Identity $myGroup.ObjectGUID -TargetPath $GroupPath -Server $hostname
                    $debugMessage += Write-DebugLog inf "The group $GroupName has been relocated to $GroupPath."
                    Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType SuccessAudit -EventId 0 -Category 0 -Message "SUCCESS: the group '$GroupName' has been relocated to $GroupPath."
                } Catch {
                    $debugMessage += Write-DebugLog error "The group $GroupName has NOT been relocated to $GroupPath."
                    $debugMessage += Write-DebugLog error "-- > Error detailled: $($Error[0].Exception.Message)"  
                    Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 25 -Category 0 -Message "ERROR: the group '$GroupName' has NOT been relocated to $GroupPath."
                }
            }
        }
    }

    if ($mode -eq "RDU" -or $mode -eq "BOTH")
    {
        # Loop is done. Do we have found a target, or do we have to use the default one?
        $debugMessage += Write-DebugLog inf "STARTING group creation in mode : $mode"
        if ($srcFound)
        {
            # Reading data from expected target.
            $GroupName = $prefixDomLoc + $RDU_GroupName  + $myComputer.Name
            $GroupDesc = ($xmlTarget.description).replace('%ComputerName%',$myComputer.Name)
            
            # Gestion du Subpath
            $subPath = $xmlTarget.subpath
            if ([string]::IsNullOrWhiteSpace($subPath)) {
                $GroupPath = $RDU_OU + $xmlTarget.path
            } else {
                $GroupPath = $subPath + "," + $RDU_OU + $xmlTarget.path
            }
            
            $GroupCate = $xmlTarget.category
            $GroupScop = $xmlTarget.scope
        } Else {
            # Reading data from default target.
            $xmlTarget = Select-Xml $myConfig -XPath "//default/target" | Select-Object -ExpandProperty "Node"
            $GroupName = $prefixDomLoc + $RDU_GroupName  + $myComputer.Name
            $GroupDesc = ($xmlTarget.description).replace( '%ComputerName',$myComputer.Name)
            
            # Gestion du Subpath
            $subPath = $xmlTarget.subpath
            if ([string]::IsNullOrWhiteSpace($subPath)) {
                $GroupPath = $RDU_OU + $xmlTarget.path
            } else {
                $GroupPath = $subPath + "," + $RDU_OU + $xmlTarget.path
            }
            
            $GroupCate = $xmlTarget.category
            $GroupScop = $xmlTarget.scope
        }
        
        # Flush policy in use for this family of groups
        $FlushEnabled = $RDU_Flush

        $debugMessage += Write-DebugLog inf ">> TARGET DATA (RDU):`n>> Group Name......: $GroupName`n>> Description.....: $GroupDesc`n>> Group Category..: $GroupCate`n>> Group Scope.....: $GroupScop`n>> Path............: $GroupPath"

        # Time to deal with the group object. 
        # First: does the group already exists?
        $Error.clear()
        Try {
            $myGroup = Get-ADGroup $GroupName -Server $hostname -ErrorAction Stop
            $debugMessage += Write-DebugLog inf "Group object exists. the group will be checked."
            $CreateGrp = $false
        } Catch {
            $debugMessage += Write-DebugLog warn "Group object does not exists. the group will be created."
            $debugMessage += Write-DebugLog warn "-- > Error detailled: $($Error[0].Exception.Message)"
            $CreateGrp = $true
        }
        # Dealing the group creation
        if ($CreateGrp)
        {
            $Error.clear()
            try {
                $void = New-ADGroup -Name $GroupName -SamAccountName $GroupName -DisplayName $GroupName -Description $GroupDesc -GroupCategory $GroupCate -GroupScope $GroupScop -Server $hostname -Path $GroupPath
                $debugMessage += Write-DebugLog inf "SUCCESS: the group '$GroupName' has been created in $GroupPath"
                Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType SuccessAudit -EventId 0 -Category 0 -Message "SUCCESS: the group '$GroupName' has been created in $GroupPath"
            
            } Catch {
                $debugMessage += Write-DebugLog error "FAILED: the group '$GroupName' could not be created in $GroupePath"
                $debugMessage += Write-DebugLog error "-- > Error detailled: $($Error[0].Exception.Message)"  
                Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 23 -Category 0 -Message "Could not create group object '$GroupName' in $GroupPath."   
            }

        } Else {
            # Checking if the group is localized at the right place. If not, the group will be moved, and the
            # flush policy decides what happens to its members.
            $debugMessage += Write-DebugLog inf "Debug: [CurrentPath=$(($myGroup.DistinguishedName).Replace("CN=$($myGroup.Name),",''))]`nDebug: [  GroupPath=$GroupPath]"

            if (($myGroup.DistinguishedName).Replace("CN=$($myGroup.Name),",'') -eq $GroupPath)
            {
                # Nothing to do, the  group object is properly localized.
                $debugMessage += Write-DebugLog inf "NO CHANGE: the group '$GroupName' is already presents in $GroupPath"
                Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType SuccessAudit -EventId 0 -Category 0 -Message "NO CHANGE: the group '$GroupName' is already presents in $GroupPath"

            } Else {
                # The group is not present in the right OU: it will be moved. Its members are removed only
                # when the move crosses a tier boundary and the flush is enabled for this family of groups.
                # A move that stays inside the same tier - a subpath being added, an OU being renamed - is a
                # relocation, not a change of ownership, and must not cost the membership.
                $debugMessage += Write-DebugLog warn "CHANGE DETECTED: the group is not present in the right OU"

                $CurrentPath = ($myGroup.DistinguishedName).Replace("CN=$($myGroup.Name),",'')
                $SourceTier  = Get-TierPath $CurrentPath $TierPaths
                $TargetTier  = Get-TierPath $GroupPath $TierPaths
                $TierChanged = ($SourceTier -ne $TargetTier)

                if ([String]::IsNullOrWhiteSpace($SourceTier))
                {
                    # The current location belongs to no declared tier: the configuration file knows no
                    # owner for this group. It is handled as a tier change, so that members inherited from
                    # outside the model do not silently enter it.
                    $debugMessage += Write-DebugLog warn "TIER CHECK: the current location matches no declared tier."
                }
                $debugMessage += Write-DebugLog inf "TIER CHECK: from [$SourceTier] to [$TargetTier] - tier changed: $TierChanged - flush enabled: $FlushEnabled"

                if ($FlushEnabled -and $TierChanged)
                {
                    # Clearing membership
                    $Error.clear()
                    Try {
                        $void = $myGroup | Set-ADGroup -Clear member -Server $hostname
                        $debugMessage += Write-DebugLog inf "The group $GroupName has been cleared from its members."
                        Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType SuccessAudit -EventId 0 -Category 0 -Message "SUCCESS: the group '$GroupName' has been flushed from its members."
                    } Catch {
                        $debugMessage += Write-DebugLog error "The group $GroupName has NOT been cleared from its members."
                        $debugMessage += Write-DebugLog error "-- > Error detailled: $($Error[0].Exception.Message)"
                        Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 24 -Category 0 -Message "ERROR: the group '$GroupName' was not flushed from its members."
                    }

                } Else {
                    if (-not $FlushEnabled)
                    {
                        $KeepReason = "the flush on tier change is disabled"
                    } Else {
                        $KeepReason = "the group stays in the tier [$TargetTier]"
                    }
                    $debugMessage += Write-DebugLog inf "NO FLUSH: the group $GroupName keeps its members ($KeepReason)."
                    Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType SuccessAudit -EventId 26 -Category 0 -Message "NO FLUSH: the group '$GroupName' keeps its members ($KeepReason)."
                }

                # Moving group to the new OU
                $Error.clear()
                Try {
                    $void = Move-ADObject -Identity $myGroup.ObjectGUID -TargetPath $GroupPath -Server $hostname
                    $debugMessage += Write-DebugLog inf "The group $GroupName has been relocated to $GroupPath."
                    Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType SuccessAudit -EventId 0 -Category 0 -Message "SUCCESS: the group '$GroupName' has been relocated to $GroupPath."
                } Catch {
                    $debugMessage += Write-DebugLog error "The group $GroupName has NOT been relocated to $GroupPath."
                    $debugMessage += Write-DebugLog error "-- > Error detailled: $($Error[0].Exception.Message)"  
                    Write-EventLog -LogName $EventLogName -Source $EventLogSource -EntryType FailureAudit -EventId 25 -Category 0 -Message "ERROR: the group '$GroupName' has NOT been relocated to $GroupPath."
                }
            }
        }
    }
    # Cleaning up
    $xmlTarget = $void
}

## Exit
Export-DebugLog $debugMessage $DebugFile
Exit 0
