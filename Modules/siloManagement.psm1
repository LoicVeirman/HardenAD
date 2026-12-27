##################################################################
## New-HardenSiloT0                                             ##
## ----------------                                             ##
## This function will create the Auth Policy and Silo for T0    ##
##                                                              ##
## Version: 01.01.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
Function New-HardenSiloT0 {
    <#
        .SYNOPSIS
        Creates the Authentication Policy and the Silo for Tier 0 assets.

        .DESCRIPTION
        This function checks if the Silo and Policy exist. If not, it creates them.
        It enforces a 2-hour TGT lifetime for Tier 0. Requires FFL 2012 R2 minimum.

        .PARAMETER SiloName
        The name of the Authentication Policy Silo to create.

        .PARAMETER PolicyName
        The name of the Authentication Policy to create.

        .NOTES
        Version: 01.01.000
    #>
    Param(
        [Parameter(Position = 0, Mandatory = $true, HelpMessage = "Name of the Silo")]
        [ValidateNotNullOrEmpty()]
        [string]
        $SiloName,

        [Parameter(Position = 1, Mandatory = $true, HelpMessage = "Name of the Auth Policy")]
        [ValidateNotNullOrEmpty()]
        [string]
        $PolicyName
    )

    ## Function Log Debug File
    $DbgFile = 'Debug_{0}.log' -f $MyInvocation.MyCommand
    $dbgMess = @()

    ## Start Debug Trace
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "****"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "**** FUNCTION STARTS"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "****"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Function caller..........: " + (Get-PSCallStack)[1].Command

    ## Variables initialization
    $Result = 0
    $ResMess = "Success"
    $ErrorOccurred = $false

    Try {
        # Check prerequisite: ActiveDirectory Module MUST be loaded first for the AD checks
        if (-not (Get-Module -Name HMAD)) {
            Import-Module HMAD -ErrorAction Stop
        }

        # Check prerequisite: Forest Functional Level >= Windows2012R2Forest (Enum value 6)
        $ForestMode = [HardenAD.ForestMode](Get-ADForest).ForestMode
        if ([int]$ForestMode -lt 6) {
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! SKIPPED: Forest Functional Level is '$ForestMode'. Silos require at least Windows2012R2Forest."
            $Result = 3 # Code 3 = Ignored/Already done or Not Applicable
            $ResMess = "Skipped: FFL < 2012 R2"
        }
        else {
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> FFL check passed ('$ForestMode'). Proceeding with Silo creation."

            # Load the configuration XML file
            $XmlPath = "$PSScriptRoot\..\Configs\TasksSequence_HardenAD.xml"
            
            if (Test-Path $XmlPath) {
                # Load the XML content (forcing UTF8 to handle special characters correctly)
                $cfgXml = [xml](Get-Content $XmlPath -Encoding utf8)
                
                # Access the translation table defined in the XML <Translation> section
                $Translat = $cfgXml.Settings.Translation.wellKnownID
                
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Translation: Processing dynamic variables..."

                # 2. Loop through the translation rules to update input parameters
                foreach ($transID in $Translat) {
                    # Check if $SiloName contains a placeholder
                    if ($SiloName -match $transID.translateFrom) {
                        $OldVal = $SiloName
                        # Replace the placeholder with the actual value from the XML
                        $SiloName = $SiloName -replace $transID.translateFrom, $transID.translateTo
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Translated SiloName: '$OldVal' -> '$SiloName'"
                    }
                    
                    # Check if $PolicyName contains a placeholder
                    if ($PolicyName -match $transID.translateFrom) {
                        $OldVal = $PolicyName
                        # Replace the placeholder with the actual value from the XML
                        $PolicyName = $PolicyName -replace $transID.translateFrom, $transID.translateTo
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Translated PolicyName: '$OldVal' -> '$PolicyName'"
                    }
                }
            }
            else {
                # Log a warning if the configuration file is missing; the script will proceed with raw parameters
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! WARNING: Config XML not found at $XmlPath. Using raw parameters."
            }

            # 1. Handle Authentication Policy (The Rules)
            $Policy = Get-ADAuthenticationPolicy -Filter "Name -eq '$PolicyName'" -ErrorAction SilentlyContinue
            
            if ($null -eq $Policy) {
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Policy '$PolicyName' not found. Creating..."
                
                # Create Policy: Enforced, 120min (2h) TGT lifetime
                New-ADAuthenticationPolicy -Name $PolicyName -Enforce:$false -UserTGTLifetimeMins 120 -ProtectedFromAccidentalDeletion:$true -ErrorAction Stop
                
                # Add SDDL to the policy
                $SDDL = 'O:SYG:SYD:(XA;OICI;CR;;;WD;(@USER.ad://ext/AuthenticationSilo == "{0}"))' -f $SiloName
                Set-ADAuthenticationPolicy -Identity $PolicyName -UserAllowedToAuthenticateFrom $SDDL -ErrorAction Stop

                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> +++ Policy '$PolicyName' created successfully."
            }
            else {
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Policy '$PolicyName' already exists. Skipping."
                $ResMess = "Silo/Policy already exist"
                $Result = 3 # Code 3 = Ignored/Already done (Cyan in main script)
            }

            # 2. Handle Authentication Policy Silo (The Container)
            $Silo = Get-ADAuthenticationPolicySilo -Filter "Name -eq '$SiloName'" -ErrorAction SilentlyContinue

            if ($null -eq $Silo) {
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Silo '$SiloName' not found. Creating..."

                # Retrieves the Authentication Policy DistinguisedName
                $Policy = Get-ADAuthenticationPolicy -Filter "Name -eq '$PolicyName'" -ErrorAction SilentlyContinue
                $PolicyDN = $Policy.DistinguishedName

                # Create Silo and Link Policy
                New-ADAuthenticationPolicySilo -Name $SiloName -Enforce:$false -ProtectedFromAccidentalDeletion:$true -OtherAttributes @{ 'msDS-ComputerAuthNPolicy' = $PolicyDN ; 'msDS-ServiceAuthNPolicy' = $PolicyDN ; 'msDS-UserAuthNPolicy' = $PolicyDN } -ErrorAction Stop

                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> +++ Silo '$SiloName' created successfully."
                $Result = 0 # Success
                $ResMess = "Silo created"
            }
            else {
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Silo '$SiloName' already exists. Skipping."
            }
        }
    }
    Catch {
        $ErrorOccurred = $true
        $Result = 2 # Failure
        $ResMess = "Error creating Silo"
        
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! !!! FATAL ERROR while creating Silo T0"
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message.Trim())"
    }

    ## Exit and Log Rotation (Copied from Push-DelegationModel style)
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> function return RESULT: $Result"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "===| INIT  ROTATIVE  LOG "
    
    # Rotation logic matching the source file
    if (Test-Path .\Logs\Debug\$DbgFile) {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Rotate log file......: 1000 last entries kept" 
        if (-not((Get-WMIObject win32_operatingsystem).name -like "*2008*")) {
            $Backup = Get-Content .\Logs\Debug\$DbgFile -Tail 1000 -Encoding utf8
            $Backup | Out-File .\Logs\Debug\$DbgFile -Force -Encoding utf8
        }
    }
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "===| STOP  ROTATIVE  LOG "
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ****")
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T **** FUNCTION ENDS")
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ****")
    
    # Ensure directory exists before writing
    if (-not (Test-Path ".\Logs\Debug")) { New-Item -Path ".\Logs\Debug" -ItemType Directory -Force | Out-Null }
    
    $DbgMess | Out-File .\Logs\Debug\$DbgFile -Append -Encoding utf8

    # Return PSObject compatible with HardenAD.ps1 main loop
    return (New-Object -TypeName psobject -Property @{ResultCode = $Result ; ResultMesg = $ResMess ; TaskExeLog = $ResMess })
}

##################################################################
## Set-SiloConfigFile                                           ##
## ------------------                                           ##
## Generates the XML configuration file for Silo scripts        ##
## locally in the Inputs directory based on the translation map.##
##################################################################
Function Set-SiloConfigFile {
    <#
        .SYNOPSIS
        Generates configuration-silo.xml in the local Inputs folder based on Translations.
    #>
    Param()

    ## Init Logs
    $DbgFile = 'Debug_{0}.log' -f $MyInvocation.MyCommand
    $dbgMess = @()
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "****"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "**** FUNCTION STARTS"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "****"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Function caller..........: " + (Get-PSCallStack)[1].Command

    $Result = 0
    $ResMess = "Success"

    Try {
        # Check prerequisite: ActiveDirectory Module MUST be loaded for FFL check
        if (-not (Get-Module -Name HMAD)) {
            Import-Module HMAD -ErrorAction Stop
        }

        # Check prerequisite: Forest Functional Level >= Windows2012R2Forest (Enum value 6)
        $ForestMode = [HardenAD.ForestMode](Get-ADForest).ForestMode
        if ([int]$ForestMode -lt 6) {
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! SKIPPED: Forest Functional Level is '$ForestMode'. Silos require at least Windows2012R2Forest. Config file will not be generated."
            $Result = 3
            $ResMess = "Skipped: Forest Functional Level < 2012 R2"
        }
        else {
            # 1. Locate and load the main sequence file
            $SeqXmlPath = "$PSScriptRoot\..\Configs\TasksSequence_HardenAD.xml"
            
            if (-not (Test-Path $SeqXmlPath)) {
                throw "TasksSequence_HardenAD.xml not found at $SeqXmlPath"
            }

            $cfgXml = [xml](Get-Content $SeqXmlPath -Encoding utf8)
            $Translations = $cfgXml.Settings.Translation.wellKnownID
            
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Loading translations from TasksSequence..."

            # 2. Define expected tag structure and default container mapping
            $TagSchema = [ordered]@{
                "SiloName"               = @{ Container = "Root";      Prefix = "AuthenticationPolicySiloName"; Default = "Silo_Tier0" }
                "Tier0UsersPathOU"       = @{ Container = "Root";      Prefix = "Tier0UsersPathOU";             Default = "" }
                "Tier0UsersGroupName"    = @{ Container = "Root";      Prefix = "Tier0UsersGroupName";          Default = "" }
                "Tier0CmptPathOU"        = @{ Container = "Root";      Prefix = "Tier0CmptPathOU";              Default = "" }
                "Tier0MachinesGroupName" = @{ Container = "Root";      Prefix = "Tier0MachinesGroupName";       Default = "" }
                "ExceptUser"             = @{ Container = "Exceptions"; Prefix = "ExceptUser";                  Default = "" }
                "ExceptCmpt"             = @{ Container = "Exceptions"; Prefix = "ExceptCmpt";                  Default = "" }
                "ExceptGroupName"        = @{ Container = "Exceptions"; Prefix = "ExceptGroupName";             Default = "" }
                "ExceptOUPath"           = @{ Container = "Exceptions"; Prefix = "ExceptOUPath";                Default = "" }
            }

            # 3. Resolve every schema entry against the translation table.
            $Resolved = [ordered]@{}

            foreach ($TagName in $TagSchema.Keys) {
                $Meta = $TagSchema[$TagName]
                $Prefix = $Meta.Prefix

                # Search translations matching %Prefix% or %Prefix<Index>%
                $MatchingTranslations = @($Translations | Where-Object {
                    $_.translateFrom -match "^%${Prefix}\d*%$"
                })

                if ($MatchingTranslations.Count -gt 0) {
                    # Sort translations numerically by the index number at the end of the key
                    $SortedTranslations = $MatchingTranslations | Sort-Object {
                        if ($_.translateFrom -match "(\d+)%$") { [int]$Matches[1] } else { 0 }
                    }

                    $Values = @()
                    foreach ($Trans in $SortedTranslations) {
                        $Val = $Trans.translateTo
                        if ($null -eq $Val) { $Val = "" }
                        $Values += $Val

                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Added <$TagName> from '$($Trans.translateFrom)' = '$Val'"
                    }
                    $Resolved[$TagName] = $Values
                }
                else {
                    # WARNING: No translation line found in sequence file. Apply Fallback.
                    $Resolved[$TagName] = @($Meta.Default)

                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! [WARNING] No translation key found for '%$Prefix%'. Appended default/empty <$TagName> tag."
                }
            }

            # 4. Render the file as text.
            # A StringBuilder is used instead of XmlWriter because the reference layout keeps a blank line
            # between each logical group of tags, which XmlWriter cannot emit. Values are XML-escaped
            # explicitly since we are no longer going through an XmlDocument.
            $Nl = "`n"
            $Sb = New-Object System.Text.StringBuilder

            [void]$Sb.Append('<?xml version="1.0" encoding="UTF-8"?>' + $Nl)
            [void]$Sb.Append('<Settings>' + $Nl)
            [void]$Sb.Append('    <SiloConfiguration>' + $Nl + $Nl)

            foreach ($TagName in @($Resolved.Keys)) {
                if ($TagSchema[$TagName].Container -ne "Root") { continue }
                foreach ($Val in $Resolved[$TagName]) {
                    [void]$Sb.Append(('        <{0}>{1}</{0}>' -f $TagName, [System.Security.SecurityElement]::Escape($Val)) + $Nl)
                }
                [void]$Sb.Append($Nl)
            }

            [void]$Sb.Append('        <Exceptions>' + $Nl)
            foreach ($TagName in @($Resolved.Keys)) {
                if ($TagSchema[$TagName].Container -eq "Root") { continue }
                foreach ($Val in $Resolved[$TagName]) {
                    [void]$Sb.Append(('            <{0}>{1}</{0}>' -f $TagName, [System.Security.SecurityElement]::Escape($Val)) + $Nl)
                }
            }
            [void]$Sb.Append('        </Exceptions>' + $Nl + $Nl)
            [void]$Sb.Append('    </SiloConfiguration>' + $Nl)
            [void]$Sb.Append('</Settings>' + $Nl)

            # 5. Write to local Inputs directory
            $TargetFile = "$PSScriptRoot/../Inputs/NetLogon/HAD-TS-Silo-Tier0/ManageSilo/configuration-silo.xml"
            $TargetDir  = Split-Path -Path $TargetFile -Parent

            if (-not (Test-Path $TargetDir)) {
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Creating missing directory: $TargetDir"
                New-Item -Path $TargetDir -ItemType Directory -Force | Out-Null
            }

            # UTF-8 WITHOUT BOM, LF line endings: matches the reference file shipped with the project.
            # Out-File / Set-Content are avoided on purpose, they would add a BOM and CRLF in PowerShell 5.1.
            [System.IO.File]::WriteAllText($TargetFile, $Sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))

            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> File written successfully to $TargetFile"
            $Result = 0
            $ResMess = "Configuration file updated locally"
        }

    } Catch {
        $Result = 2
        $ResMess = "Failed to update config file: $($_.Exception.Message)"
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
    }

    ## Final Logging (Standard HardenAD)
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> function return RESULT: $Result"

    if (-not (Test-Path ".\Logs\Debug")) {
        New-Item -Path ".\Logs\Debug" -ItemType Directory -Force | Out-Null
    }

    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "===| INIT  ROTATIVE  LOG "
    if (Test-Path ".\Logs\Debug\$DbgFile") {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Rotate log file......: 1000 last entries kept"
        if (-not((Get-CimInstance -ClassName Win32_OperatingSystem).Name -like "*2008*")) {
            $Backup = Get-Content ".\Logs\Debug\$DbgFile" -Tail 1000 -Encoding utf8
            $Backup | Out-File ".\Logs\Debug\$DbgFile" -Force -Encoding utf8
        }
    }
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "===| STOP  ROTATIVE  LOG "
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ****")
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T **** FUNCTION ENDS")
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ****")

    $dbgMess | Out-File ".\Logs\Debug\$DbgFile" -Append -Encoding utf8

    return (New-Object -TypeName psobject -Property @{
        ResultCode = $Result
        ResultMesg = $ResMess
        TaskExeLog = $ResMess
    })
}

Export-ModuleMember -Function *