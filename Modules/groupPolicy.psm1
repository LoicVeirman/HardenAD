##################################################################
## Writ-DebugMessage                                            ##
## -----------------                                            ##
## This function will format the log output for debug           ##
##                                                              ##
## Version: 02.00.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
function Write-DebugMessage {
    <#
        .SYNOPSIS
        Appends a timestamped line to the debug buffer of the calling task function.

        .DESCRIPTION
        The line is accumulated in $script:dbgBuffer and written to disk once, when the calling function
        ends - the convention followed by every task function of the product. The buffer is module-scoped
        because a called function cannot write into the local variables of its caller; each task runs in its
        own process, so no state is ever carried from one run to the next.
        The caller is responsible for resetting the buffer on entry and for flushing it on exit.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    $script:dbgBuffer += (Get-Date -UFormat "%Y-%m-%d %T ") + $Message
}

##################################################################
## Convert-MigrationTable                                       ##
## ----------------------                                       ##
## This function will prepare the migration table file for GPO  ##
## import                                                       ##
##                                                              ##
## Version: 02.02.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
Function Convert-MigrationTable {
    <#
        .SYNPOSIS
            This function will replace the specified name in a .migTable file to the target one.

        .DETAILS
            GPO imported from a dev domain will contains unknown principals. To remediate this when restoring parameters,
            this function search on %objectName% and replace it with the corresponding SID in the target domain.
            The function will write the date to a new file called "translated.migtable".

            Note: when the script detects that the file "translated.migtable" is present, it will firstly delete it.

            Note: this release is no more compliant with windows server 2008 R2 and younger systems.

        .PARAMETER GpoName
            GPO to be translated.

        .NOTES
            Version: 02.01
            Author.: contact@hardenad.net  - MSSEC
            Desc...: Function rewrite. Logging are no more used to ease the script analysis.

            Version: 02.02
            Author.: contact@hardenad.net  - MSSEC
            Desc...: Optimized translation section by removing "select object" which was useless.
    #>

    Param(
        [Parameter(mandatory = $true)]
        [String]
        $GpoName
    )

    #.Testing if the GPO files are reachable and if a translated file already exist and should be deleted first.
    $gpoPath = ".\Inputs\GroupPolicies\" + $GpoName

    if (Test-Path $gpoPath) {
        if (Test-Path ($gpoPath + "\translated.migtable")) {
            Remove-Item ($gpoPath + "\translated.migtable") -Force
            #.Double check for deletion
            Start-Sleep -Milliseconds 10
            if (Test-Path ($gpoPath + "\translated.migtable")) {
                #.Deletion KO
                $resultCode = $false
                $resultat = 1
            }
            Else {
                #.Deletion OK
                $resultCode = $true
                $resultat = 0
            }
        }
        Else {
            #.No prerun file
            $resultCode = $true
            $resultat = 0
        }
        #.Ensuring a migtable file is present
        if (-not(Test-Path ($gpoPath + "\HardenAD.migtable"))) {
            #.Not needed.
            $resultCode = $false
            $resultat = 0
        }
    }
    else {
        #.Data missing
        $resultCode = $false
        $resultat = 2
    }

    #.Once we have checked the GPO exists and there is no leaving trace of a previous run, we can start the translation.
    #.The whole translation process will refer to the TasksSequence.xml file to match a source ID to its target: a target is refered 
    #.as a variable stored as %xxxx% - this is the value you should find in the translation.XML file. 
    if ($resultCode) {
        # Opening the migtable file to a text format - if failed, the function stop.
        $xmlData = Get-Content ($gpoPath + "\HardenAD.migtable") -ErrorAction Stop -Encoding utf8

        #.Opening the xml data from the tasks sequence for translation then filtering to the needed data
        $xmlRefs = ([xml](Get-Content .\Configs\TasksSequence_HardenAD.xml -ErrorAction Stop)).Settings.Translation.wellKnownID
        
        # Opening the migtable file to a XML format - if failed, the function stop.
        $xmlObjs = ([xml](Get-Content ($gpoPath + "\HardenAD.migtable") -ErrorAction Stop -Encoding utf8)).MigrationTable.mapping

        #.Translating migration
        # Update each entry of the Harden.migtable file (XML file)
        foreach ($obj in $xmlObjs) {
            $Destination = $obj.Destination
            # Replace variable by the target value defined in the configuration file TasksSequence_HardenAD.xml
            # This will replace domain and name of the group during multiple loop
            if ($Destination -match "%*%") {
                foreach ($ref in $xmlRefs) {
                    $Destination = $Destination -replace $ref.translateFrom, $ref.TranslateTo
                }
            }

            # Generate the translated.migtable file (result file) 
            Try { 
                $xmlData = ($xmlData).replace($obj.Destination, $Destination)
            }
            Catch {
                #.No replace
            }
        }

        #.Once all objets in XML translation are parsed, we can save the new migration file
        $null = $xmlData | Out-File ($gpoPath + "\translated.migtable") -Encoding unicode -Force 
    }

    ## Return translated xml
    return (New-Object -TypeName psobject -Property @{ ResultCode = $resultat ; ResultMesg = "" ; TaskExeLog = "" })
}

##################################################################
## Convert-GpoPreferencesXml                                    ##
## -------------------------                                    ##
## This function will prepare the preferences.xml file for GPO  ##
## import                                                       ##
##                                                              ##
## Version: 02.00.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
Function Convert-GpoPreferencesXml {
    <#
        .SYNPOSIS
        This function will replace the specified target in a preferences.xml file to the target one.

        .DETAILS
        GPO imported from a dev domain will contains unknown principals. To remediate this when restoring parameters,
        this function search on %objectName% and replace it with the corresponding SID in the target domain.
        The function will write the date to the same new file called and provide a backup at ir first run (preferences.xml.backup).

        Note: this release is no more compliant with windows server 2008 R2 and younger systems.

        .PARAMETER GpoName
        GPO to be translated.

        .NOTES
        Version: 02.00
        Author.: contact@hardenad.net  - MSSEC
        Desc...: Function rewrite. Logging are no more used to ease the script analysis.
    #>
    Param(
        [Parameter(mandatory = $true)]
        [String]
        $GpoName
    )

    #.Testing if the GPO files are reachable. If so, looking at preferences.xml, then checking if a backup file is present (else perform one)
    $gpoPath = ".\Inputs\GroupPolicies\" + $GpoName
    $gciPath = Get-ChildItem "$gpoPath\DomainSysvol" -Recurse | Where-Object { $_.extension -eq ".xml" }

    if ($gciPath) {
        #.Loading translation data
        $xmlRefs = ([xml](Get-Content .\Configs\TasksSequence_HardenAD.xml -ErrorAction Stop -Encoding utf8)).Settings.Translation.wellKnownID
        $xmlPref = ([xml](Get-Content ($gpoPath + "\translation.xml" ) -Encoding utf8)).translation.Preferences.replace

        ForEach ($xmlObj in $gciPath) {
            $backupXml = $xmlObj.DirectoryName + "/" + $xmlObj.name + ".backup"
            if (-not(Test-Path $backupXml)) {
                Copy-Item $xmlObj.FullName $backupXml
            }

            #.From now on, we will use the backup file for modification purpose and overwrite the original file
            $xmlData = [system.io.file]::ReadAllText($backupXml)

            #.Looking for translation needs... We look at the translation.xml which in return will search for any "global translation"
            #.in the task sequences xml.
            foreach ($data in $xmlPref) {
                $findValue = $data.find
                $replValue = $data.replaceBy

                if ($replValue -match "%*%") {
                    switch -regex ($replValue) {
                        "^%SID:ID=*" {
                            $tmpDat = ($replValue -replace "%", "") -replace "SID:", ""
                            $newRep = ($xmlPref | Where-Object { $_.ID -eq ($tmpDat -split "=")[1] }).replaceBy

                            if ($newRep -match "%*%") {
                                foreach ($ref in $xmlRefs) {
                                    $newRep = $newRep -replace $ref.translateFrom, $ref.TranslateTo
                                }
                            }

                            Try {
                                $sAMAccountName = ($newRep -split "\\")[1]
                                $newRep = (Get-ADObject -filter { sAMAccountName -eq $sAMAccountName } -Properties objectSID).objectSID.Value
                            }
                            Catch {
                                #.No change
                            }
                            $xmlData = $xmlData -replace $findValue, $newRep
                            break
                        }
                        
                        Default {
                            foreach ($ref in $xmlRefs) {
                                $replValue = $replValue -replace $ref.translateFrom, $ref.TranslateTo
                            }
                            $xmlData = $xmlData -replace ($findValue -replace "\\", "\\"), $replValue
                        }
                    }
                }
            }
            [system.io.file]::WriteAllLines($xmlObj.FullName, $xmlData)
        }
    }
    ## Return translated xml
    return (New-Object -TypeName psobject -Property @{ ResultCode = 0 ; ResultMesg = "" ; TaskExeLog = "" })
}

##################################################################
## Import-WmiFilters                                            ##
## -----------------                                            ##
## This function will import wmi filters from backup files.     ##
##                                                              ##
## Version: 01.01.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
Function Import-WmiFilters {
    <#
        .SYNPOSIS
            This function import OMF files to the domain and add requiered wmi filter.

        .DETAILS
            This function import OMF files to the domain and add requiered wmi filter.

        .NOTES
            Version: 01.00
            Author.: contact@hardenad.net
            Desc...: Function creation.
            
            Version: 01.01
            Author.: contact@hardenad.net
            Desc...: modified the way wmi filter is imported. 
                     Added a check for WMI filter being present after import.

            Version: 02.00
            Author.: contact@hardenad.net
            Desc...: New release which will replace domain=xxxx.yyy by the running domain
                     No more parameters needed.
            
            Version: 02.01
            Author.: contact@hardenad.net
            Desc...: removed all debuf data.

            Version: 02.02
            Author.: contact@hardenad.net
            Desc...: added debug log file.
    #>

    Param(
    )

    ## Function Log Debug File
    $DbgFile = 'Debug_{0}.log' -f $MyInvocation.MyCommand
    $dbgMess = @()

    ## Start Debug Trace
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "****"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "**** FUNCTION STARTS"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "****"

    ## Indicates caller and options used
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Function caller..........: " + (Get-PSCallStack)[1].Command


    ## When dealing with 2008R2, we need to import AD module first
    if ((Get-WMIObject win32_operatingsystem).name -like "*2008*") {
        Try { 
            Import-Module HMAD
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> OS is 2008/R2, added AD module."    
        } 
        Catch {
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! OS is 2008/R2, but the script could not add AD module."
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        }
    }
    ## Get Current Location
    $curDir = (Get-Location).Path
    
    ## loading configuration file
    Try {
        $xmlFile = [xml](Get-Content .\Configs\TasksSequence_HardenAD.xml -Encoding utf8)
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> xml skeleton file........: loaded successfully"
        $Resultat = 0
    }
    Catch {
        $Resultat = 2
        $ErrLine = $_.InvocationInfo.ScriptLineNumber
        $ErrText = $_.InvocationInfo.Line
        if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! FAILED loading xml skeleton file "
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
    }

    if ($resultat -ne 2) {
        ## Begin WMI filter importation
        $WmiFilters = $xmlFile.settings.groupPolicies.WmiFilters
        $CurrWmiFtr = Get-ADObject -Filter { ObjectClass -eq 'msWMI-Som' } -Properties *
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Starting WMI Filter importation"

        foreach ($filterData in $WmiFilters.Filter) {
            ## Check if already exists
            ## some interesting stuff: http://woshub.com/group-policy-filtering-using-wmi-filters/
            if ($CurrWmiFtr.'msWMI-Name' -match $filterData.Name) {
                #. already exists (no additionnal step)
            }
            else {
                ## Tips really usefull from the-wabbit: 
                ## https://serverfault.com/questions/919297/importing-gpo-wmi-filter-mof-file
                $mofPath = $curDir + "\Inputs\GroupPolicies\WmiFilters\" + $filterData.Source

                #.Rewriting data to fetch to the new domain (version 2.0)
                if (Test-Path ($mofPath + ".tmp")) {
                    $null = Remove-Item ($mofPath + ".tmp") -Force
                }
                $readMof = Get-Content $mofPath
                $outData = @()
                foreach ($line in $readMof) {
                    if ($line -like "*Domain = *") {
                        $outData += ($line -split """")[0] + """" + (Get-ADDomain).DNSRoot + """;"
                    
                    }
                    else {
                        $outData += $line
                    }
                }
                $outData | Out-File ($mofPath + ".tmp") 
                $Output = $mofPath + ".tmp"

                try {
                    $noSplash = Import-PSGPOWmiFilter -Path $Output -ErrorAction Stop | Out-Null
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> WMI Filter $Output  imported successfully."

                }
                Catch {
                    $Resultat = 1
                    
                    $ResMess = "Some filter were not imported successfully."
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! WMI Filter $Output failed to be imported."
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                }
                
                Remove-Item ($Output) -Force

                #.Checking import status
                $CheckWmiFtr = Get-ADObject -Filter { ObjectClass -eq 'msWMI-Som' } -Properties *
                if ($CheckWmiFtr.'msWMI-Name' -match $filterData.Name) {
                    #. check OK - The wmi Filter is present.
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> WMI Filter " + $filterData.Name + " has been correctly found when checking the import result."
                }
                Else {
                    $Resultat = 1
                    $ResMess = "Some filter failed to be found when checking the import result."
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! WMI Filter " + $filterData.Name + " failed to be found when checking the import result."
                }
            }
        }
    }



    ## Exit
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> function return RESULT: $Resultat"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "===| INIT  ROTATIVE  LOG "
    if (Test-Path .\Logs\Debug\$DbgFile)
    {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Rotate log file......: 1000 last entries kept"
        if (-not((Get-WMIObject win32_operatingsystem).name -like "*2008*"))
        {
            $Backup = Get-Content .\Logs\Debug\$DbgFile -Tail 1000 -Encoding utf8
            $Backup | Out-File .\Logs\Debug\$DbgFile -Force -Encoding utf8
        }
    }
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "===| STOP  ROTATIVE  LOG "
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ****")
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T **** FUNCTION ENDS")
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ****")
    $DbgMess | Out-File .\Logs\Debug\$DbgFile -Append -Encoding utf8
    ## Return translated xml
    return (New-Object -TypeName psobject -Property @{ResultCode = $resultat ; ResultMesg = $ResMess ; TaskExeLog = $ResMess })
}

##################################################################
## New-GpoObject                                                ##
## -------------                                                ##
## This function will import a new gpo from a backup file.      ##
## When a GPO is added, or replaced, it will look at the        ##
## the creation of DENY Group and/or an APPLY Grou - the        ##
## attribute "<GPO Mode=...>" is used as a referal. If ommited, ##
## the script will deal a "deny and apply" mode.                ##
##                                                              ##
## Version: 02.00.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
Function New-GpoObject {
    <#
        .Synopsis
         Add all GPOs from the TasksSequence_HardenAD.xml.
        
        .Description
         The TasksSequence_HardenAD.xml file contain a section named <GPO>: this section will be readen by the script and every input will be added to the target domain.
        
        .Notes
         Version: 
            01.00 -- contact@hardenad.net 
         
         history: 
            01.00 -- Script creation
            01.01 -- Added Security Filter option
            02.00 -- Uses new functions 2.0
            02.01 -- Added Debug log
            02.02 -- Fixed bug that let unvalited GPO being imported anyway
            02.03 -- Improved parsing speed by filtering only enabled ones.
    #>
    param(
    )

    ## Function Log Debug File
    $DbgFile = 'Debug_{0}.log' -f $MyInvocation.MyCommand
    $script:dbgBuffer = @()

    ## Start Debug Trace
    Write-DebugMessage "****"
    Write-DebugMessage "**** FUNCTION STARTS"
    Write-DebugMessage "****"

    ## Indicates caller and options used
    Write-DebugMessage ("---> Function caller..........: " + (Get-PSCallStack)[1].Command)

    ## When dealing with 2008R2, we need to import AD module first
    if ((Get-WMIObject win32_operatingsystem).name -like "*2008*") {
        Import-Module HMAD -ErrorAction Stop
        Import-Module HMAD -ErrorAction Stop
        Write-DebugMessage "---> OS is 2008/R2, added AD module."
        Write-DebugMessage "---> OS is 2008/R2, added GroupPolicy module."
    }
    
    ## Get Current Location
    $curDir = (Get-Location).Path

    ## loading configuration file
    Try {
        $xmlFile = [xml](Get-Content .\Configs\TasksSequence_HardenAD.xml -Encoding utf8)
        Write-DebugMessage "---> xml skeleton file........: loaded successfully"
        $Result = 0
    }
    Catch {
        $Result = 2
        Write-DebugMessage "---! FAILED loading xml skeleton file "
        Write-DebugMessage "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
    }
    
    ## Recovering GPOs data
    #$GpoData = $xmlFile.Settings.GroupPolicies.GPO
    #Write-DebugMessage "---> Recovering GPOs data from xml file : success"
    $GpoData = Select-Xml $xmlFile -XPath "//*/GroupPolicies/GPO[@Validation='Yes']" | Select-Object -ExpandProperty Node
    Write-DebugMessage "---> Recovering GPOs data from xml file : success (validation-'Yes' only)"
    $pdc = (Get-ADDomain).PDCEmulator

    ## Counters feeding the returned message: on a single deployment run, the csv is the only recap of what
    ## the task actually did.
    $GpoTotal    = @($GpoData).Count
    $GpoCreated  = 0
    $GpoExisting = 0
    $GpoErrIdx   = 0
    Write-DebugMessage "---> $GpoTotal GPO to process"

    ## Analyzing and processing
    if ($Result -ne 2) {
        foreach ($Gpo in $GpoData) {
            #.Recovering data
            #.New attribute : overwrite - this one let the script knows if an existing GPO should be replaced or not.
            $gpName = $Gpo.Name
            $gpDesc = $Gpo.Description
            $gpVali = $Gpo.Validation
            $gpBack = $Gpo.BackupID
        
            #.Check if the GPO already exists
            $gpChek = Get-GPO -Name $gpName -ErrorAction SilentlyContinue

            if ($gpChek -or $gpVali -eq "No") 
			{
                if ($gpChek)
				{
					Write-DebugMessage "---> GPO $gpName already exists."
					$GpoExisting++
				}
				if ($gpVali -eq "No")
				{
					Write-DebugMessage "---> GPO $gpName is set to not be imported (validation=No)."
				}
				#GPO Exists - Set flag according to the overwrite attribute.
				$gpFlag = $false
				$result = 0
            }
            Else {
                #.Create empty GPO
                Write-DebugMessage " "
                Write-DebugMessage "---> Creating GPO $gpName"
                Try {
                    $null = New-Gpo -Name $gpName -Comment $gpDesc -ErrorAction Stop
                    Write-DebugMessage "---> GPO $gpName has been created."
                    $gpFlag = $true
                    $GpoCreated++
                }
                Catch {
                    $gpFlag = $false
                    Write-DebugMessage "---! Error when creating GPO $gpName "
                    Write-DebugMessage "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                    $result = 1
                    $GpoErrIdx++
                }
            }

            #.If no issue, time to import data, set deny mermission and, if needed, link the GPO
            if ($gpFlag) {
                $null = Convert-MigrationTable    -GpoName "$gpName\$gpBack"
                $null = Convert-GpoPreferencesXml -GpoName "$gpName\$gpBack"
                Write-DebugMessage "---> Trying to import datas of GPO $gpName :"

                #.Import backup
                try {
                    # Case 1 : no translated.migtable
                    $MigTableFile = "$curDir\Inputs\GroupPolicies\$gpName\$gpBack\translated.migtable"
                    if (-not(Test-Path $MigTableFile)) {
                        Write-DebugMessage "---> Importing datas of GPO without translated.migtable"
                        $null = Import-GPO -BackupId $gpBack -TargetName $gpName -Path $curDir\Inputs\GroupPolicies\$gpName -ErrorAction Stop
                        Write-DebugMessage "---> Success"
                        $importFlag = $true
                    }
                    # Case 2 : translated.migtable
                    else {
                        Write-DebugMessage "---> Importing datas of GPO with translated.migtable"
                        $null = Import-GPO -BackupId $gpBack -TargetName $gpName -MigrationTable $MigTableFile -Path $curDir\Inputs\GroupPolicies\$gpName -ErrorAction Stop
                        Write-DebugMessage "---> Success"
                        $importFlag = $true
                    }
                    Write-DebugMessage "---> Datas of GPO $gpName has been imported."
                }
                Catch {
                    $result = 1
                    $GpoErrIdx++
                    $errMess += " Failed to import at least one GPO : $Error[0]"
                    $errMess += ""
                    Write-DebugMessage "---! Failed to import Datas of GPO $gpName"
                    Write-DebugMessage "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                    $importFlag = $false
                }

                #.Assign Wmi Filter, if any
                if ($importFlag) {
                    #.check for filter data
                    $gpFilter = $Gpo.GpoFilter
                    if ($gpFilter) {
                        #.Prepare data
                        $FilterName = $gpFilter.WMI
                        $DomainName = (Get-ADDomain).DnsRoot
                        $GpoRawData = Get-GPO -Name $gpName 
                        $wmiFilter = Get-ADObject -Filter { msWMI-Name -eq $FilterName } -ErrorAction SilentlyContinue
                        $GpoDN = "CN={" + $GpoRawData.Id + "},CN=Policies,CN=System," + (Get-ADDomain).DistinguishedName
                        $wmiLinkVal = "[" + $DomainName + ";" + $wmiFilter.Name + ";0]"

                        #.Check if there is already a value
                        $hasFilter = (Get-ADObject $GpoDN -Properties gPCWQLFilter).gPCWQLFilter

                        Try {
                            if ($hasFilter) {
                                Set-ADObject $GpoDN -replace @{gPCWQLFilter = $wmiLinkVal } -ErrorAction Stop -Server $pdc
                            }
                            else {
                                Set-ADObject $GpoDN -Add @{gPCWQLFilter = $wmiLinkVal } -ErrorAction Stop -Server $pdc
                            }
                            Write-DebugMessage "---> WMI Filter of GPO $gpName has been set."
                        }
                        Catch {
                            $Result = 1
                            $GpoErrIdx++
                            Write-DebugMessage "---! Error while setting WMI Filter of GPO $gpName."
                            Write-DebugMessage "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                        }
                    } 
                }

                #.Set Deny and apply permission
                #.The if is only here for legacy compatibility with 2k8r2 and pShell 2.0.
                if (-not($Gpo.GpoMode)) {
                    $mode = "BOTH"
                    $Tier = "tier0"
                }
                else {
                    $mode = $Gpo.GpoMode.Mode
                    $Tier = $Gpo.GpoMode.Tier
                }
                
                $GrpName = $xmlFile.Settings.GroupPolicies.GlobalGpoSettings.GroupName
                $GrpName = ($GrpName -replace "%tier%", $xmlFile.Settings.GroupPolicies.GlobalGpoSettings.$Tier) -replace "%GpoName%", $GpName

                #.Cheking if any translation is requiered
                foreach ($translate in $xmlFile.Settings.Translation.wellKnownID) {
                    $GrpName = $GrpName -replace $translate.translateFrom, $translate.TranslateTo
                }

                #.Shrinking GroupName 
                #.We use space as known separator. Each word will start with an uppercase.
                #.At a final Step, keywords are reduced to abreviations. A dictionnary is involved.
                #.Shorten words...
                foreach ($keyword in $xmlFile.settings.Translation.Keyword) {
                    Try {
                        $GrpName = $GrpName -replace $keyword.longName, $keyword.shortenName
                    }
                    catch {
                        #To write
                        Write-DebugMessage "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                    }
                }
                #.Space
                $NewGrpName = $null
                foreach ($word in ($GrpName -split " ")) {
                    try {
                        $NewGrpName += $word.substring(0, 1).toupper() + $word.substring(1)
                    }
                    catch {
                        #To write
                        Write-DebugMessage "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                    }     
                }
                $SrcGrpName = $newGrpName

                #.Guessing 
                Switch ($Tier) {
                    "tier0" { $GrpPath = $xmlFile.Settings.GroupPolicies.GlobalGpoSettings.GpoTier0.OU }
                    "tier1" { $GrpPath = $xmlFile.Settings.GroupPolicies.GlobalGpoSettings.GpoTier0.OU }
                    "tier2" { $GrpPath = $xmlFile.Settings.GroupPolicies.GlobalGpoSettings.GpoTier0.OU }
                }
                
                #.Cheking if any translation is requiered
                foreach ($translate in $xmlFile.Settings.Translation.wellKnownID) {
                    $GrpPath = $GrpPath -replace $translate.translateFrom, $translate.TranslateTo
                }

                if ($mode -eq "BOTH" -or $mode -eq "DENY") {
                    $GrpName = $SrcGrpName -replace "%mode%", "DENY"
                    Try {
                        $null = Get-ADGroup $GrpName -ErrorAction stop
                        $notExist = $False
                    }
                    Catch {
                        #.Expected when group is not existing
                        $notExist = $true
                    }
                    if ($notExist) {
                        Try {
                            $null = New-ADGroup -Name $GrpName -Path $GrpPath -Description "DENY GPO: $GpName" -GroupCategory Security -GroupScope DomainLocal -ErrorAction Stop
                        }
                        Catch {
                            #.Failed Creation, set error code to Error
                            $result = 1
                    $GpoErrIdx++
                            $errMess += " Error: failed to create GPO group $grpName"
                            Write-DebugMessage "---! Error: failed to create GPO group $grpName"
                            Write-DebugMessage "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                        }
                    }

                    $NtAcct = (Get-ADDomain).NetBIOSName + "\" + $GrpName
                    $NBName = $NtAcct

                    #.Applying deny permission
                    Try {
                        $mygpo = Get-GPO -Name $GpName
                        $adgpo = "CN=`{$($mygpo.Id.guid)`},CN=Policies,CN=System," + (Get-ADDomain).DistinguishedName
                        Add-HADObjectPermission -Identity $adgpo -Sid (Get-ADGroup $GrpName).SID -Right "ExtendedRight" -RightType "Deny" -ObjectType "edacfd8f-ffb3-11d1-b41d-00a0c968f939"
                        Write-DebugMessage "---> Deny permission has been applied on GPO $GpName"
                    }
                    Catch {
                        $result = 1
                    $GpoErrIdx++
                        $errMess += " Error: could not apply the deny permission on one or more GPO"
                        Write-DebugMessage "---! Error while applying Deny permission on GPO $GpName"
                        Write-DebugMessage "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                    }
                }

                #.v1.1: added Security Filter
                if ($mode -eq "BOTH" -or $mode -eq "APPLY") {
                    $GrpName = $SrcGrpName -replace "%mode%", "APPLY"

                    Try {
                        $null = Get-ADGroup $GrpName -ErrorAction stop
                        $notExist = $False
                    }
                    Catch {
                        #.Expected when group is not existing
                        $notExist = $true
                    }
                    if ($notExist) {
                        Try {
                            $null = New-ADGroup -Name $GrpName -Path $GrpPath -Description "APPLY GPO: $GpName" -GroupCategory Security -GroupScope DomainLocal -ErrorAction Stop
                        }
                        Catch {
                            #.Failed Creation, set error code to Error
                            $result = 1
                    $GpoErrIdx++
                            $errMess += " Error: failed to create GPO group $grpName"
                            Write-DebugMessage "---! Error: failed to create GPO group $grpName"
                            Write-DebugMessage "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                        }
                    }

                    #.adding new security filter permissions
                    $NtAcct = (Get-ADDomain).NetBIOSName + "\" + $GrpName
                    $NBName = $NtAcct

                    #.Applying Security Filter
                    Try {
                        #.Adding new Security Filter
                        Set-GPPermission -Name $gpName -PermissionLevel GpoApply -TargetName $NBName -TargetType Group -Confirm:$false
                        Write-DebugMessage "---> Apply permission has been applied on $GpName"
                    }
                    Catch {
                        $result = 1
                    $GpoErrIdx++
                        $errMess += " Error: could not apply the apply permission on one or more GPO"
                        Write-DebugMessage "---! Error while setting Apply permission on $GpName"
                        Write-DebugMessage "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                    }

                    #.recover group name to adapt with AD running language
                    $AuthUsers = (Get-ADObject -LDAPFilter "(&(objectSID=S-1-5-11))" -Properties msDS-PrincipalName)."msDS-PrincipalName"
                    if (-not $AuthUsers) { $AuthUsers = "NT AUTHORITY\Authenticated Users" }

                    #.reset permission for Authenticated Users
                    Try {
                        Set-GPPermission -Name $GpName -PermissionLevel GpoRead -TargetName $AuthUsers -TargetType Group -Confirm:$false -Replace
                        Write-DebugMessage "---> Permission for authenticated users has been reset on $GpName"
                    }
                    Catch {
                        $result = 1
                    $GpoErrIdx++
                        $errMess += " Error: failed to rewrite S-1-5-11 from security filter list"
                        Write-DebugMessage "---! ERROR while resetting Permission for authenticated on $GpName"
                        Write-DebugMessage "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                    }
                }

                #.Linking to the target OU (in any case)
                if ($gpVali -eq "yes" -or $gpVali -eq "no") {
                    foreach ($gpLink in $GPO.GpoLink) {
                        $gpPath = $gpLink.Path -replace 'RootDN', ((Get-ADDomain).DistinguishedName)
                        #.Test if already linked
                        $gpLinked = Get-ADObject -Filter { DistinguishedName -eq $gpPath } -Properties gpLink | Select-Object -ExpandProperty gpLink | Where-Object { $_ -Match ("LDAP://CN={" + (Get-Gpo -Name $gpName).ID + "},") }
                        if ($gpLinked) {
                            Try {
                                $null = Set-GPLink -Name $gpName -Target $gpPath -LinkEnabled $gpLink.Enabled -Enforced $gpLink.enforced -ErrorAction Stop
                                Write-DebugMessage "---> GPO $GpName has been linked to OU $gpPath"
                            }
                            Catch {
                                $result = 1
                    $GpoErrIdx++
                                $errMess += " Error: could not link one or more GPO"
                                Write-DebugMessage "---! ERROR while linking GPO $GpName to OU $gpPath"
                                Write-DebugMessage "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                            }
                        }
                        Else {
                            Try {
                                $null = New-GPLink -Name $gpName -Target $gpPath -LinkEnabled $gpLink.Enabled -Enforced $gpLink.enforced -ErrorAction Stop
                                Write-DebugMessage "---> GPO $GpName has been linked to OU $gpPath"
                            }
                            Catch {
                                $result = 1
                    $GpoErrIdx++
                                $errMess += " Error: could not link one or more GPO"
                                Write-DebugMessage "---! ERROR while linking GPO $GpName to OU $gpPath"
                                Write-DebugMessage "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                            }
                        }
                    }
                }
            }
        }

        ## What the task actually did, for the run log and the csv.
        $errMess = "$GpoCreated GPO created, $GpoExisting already present out of $GpoTotal"
        if ($GpoErrIdx -gt 0) { $errMess += " - $GpoErrIdx error(s)" }
        Write-DebugMessage "---> Decision Metrics: $GpoCreated created / $GpoExisting present / $GpoErrIdx error(s) out of $GpoTotal"
    }
    Else {
        $errMess = "Failed to load powerShell modules - canceled."
        Write-DebugMessage "---! ERROR while loading PowerShell modules"
    }

    ## Exit
    Write-DebugMessage "---> function return RESULT: $result"
    Write-DebugMessage "===| INIT  ROTATIVE  LOG "
    if (Test-Path .\Logs\Debug\$DbgFile)
    {
        Write-DebugMessage "---> Rotate log file......: 1000 last entries kept"
        if (-not((Get-WMIObject win32_operatingsystem).name -like "*2008*"))
        {
            $Backup = Get-Content .\Logs\Debug\$DbgFile -Tail 1000 -Encoding utf8
            $Backup | Out-File .\Logs\Debug\$DbgFile -Force -Encoding utf8
        }
    }
    Write-DebugMessage "===| STOP  ROTATIVE  LOG "
    Write-DebugMessage "****"
    Write-DebugMessage "**** FUNCTION ENDS"
    Write-DebugMessage "****"
    $script:dbgBuffer | Out-File .\Logs\Debug\$DbgFile -Append -Encoding utf8

    ## Return function results
    return (New-Object -TypeName psobject -Property @{ResultCode = $result ; ResultMesg = $ErrMess ; TaskExeLog = $ErrMess })
}

## Quickfix August 2024
Function Set-GptTmplSID {
    <#
        .Synopsis
        Replace SID value per the new in GptTmpl.inf.

        .Description
        Allow to manipulate inf file within a GPO backup repository to replace SID value. Use a fixed array.

        .Notes
        Author:
            Loic VEIRMAN Mssec
        Version:
            01.00.00    Script creation
    #>
    Param(
        [Parameter(Mandatory, Position = 0)]
        [String]
        $GpoBackupID
    )
    
    ## Function Log Debug File
    $DbgFile = 'Debug_{0}.log' -f $MyInvocation.MyCommand
    $dbgMess = @()

    ## Start Debug Trace
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "****"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "**** FUNCTION STARTS"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "****"

    ## Indicates caller and options used
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Function caller..........: " + (Get-PSCallStack)[1].Command

    ## Report parameters to log
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Parameter GpoBackupID....: $($GpoBackupID)"

    # - Fixed value
    $KnownSIDs = @(
        "S-1-5-21-1646015392-45128516-3240267615-3147;%T0-Operators%",
        "S-1-5-21-1646015392-45128516-3240267615-3148;%T1-Operators%",
        "S-1-5-21-1646015392-45128516-3240267615-3157;%T2-Operators%"
    )

    ## $Bootstrapped rules whether the rewrite may happen at all: without it, a failed load leaves $gpoPath
    ## empty and the file is written to a path relative to the current directory instead of the backup.
    $Bootstrapped = $true
    $Result       = 0
    $SidRewritten = 0

    Try {
        # - Loading xmlRef file
        $xmlTS = [xml](Get-Content .\Configs\TasksSequence_HardenAD.xml -Encoding UTF8 -ErrorAction Stop)
        $xmlTranslation = $xmlTS.Settings.Translation.wellKnownID
        # - find Gpo path
        $gpoPath = (Get-ChildItem .\Inputs\GroupPolicies -Recurse -Directory | Where-Object { $_.Name -eq $GpoBackupID }).FullName
        if ([String]::IsNullOrWhiteSpace($gpoPath)) {
            Throw "No backup folder named '$GpoBackupID' under .\Inputs\GroupPolicies"
        }
        # - Loading inf file
        $GptPath = (Get-ChildItem $gpoPath -Recurse -File -Filter "GptTmpl.inf" | Select-Object -First 1).FullName
        $GptTmpl = Get-Content $GptPath -Encoding Unicode -ErrorAction Stop
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Backup folder resolved: $gpoPath"
    }
    Catch {
        $Bootstrapped = $false
        $Result  = 2
        $ResMess = "Could not load the GptTmpl.inf of backup '$GpoBackupID' - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! CONFIG FATAL at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
    }

    if ($Bootstrapped) {

    # Modus Operandi...
    $newArray = @()
    foreach ($KnowSID in $KnownSIDs) {
        # what to find and sid to find
        $TranslateIt = ($KnowSID -split ";")[0]
        $findThisSID = ($KnowSID -split ";")[1]
        # Translating
        foreach ($translation in $xmlTranslation) {
            $findThisSID = $findThisSID -replace $translation.TranslateFrom, $translation.TranslateTo
        }
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Finding $($findThisSID)..."
        # finding sid (if any)
        Try {
            $newSID = (Get-ADObject -Filter { samAccountName -eq $findThisSID } -ErrorAction Stop -Properties ObjectSID).ObjectSID
            if ([String]::IsNullOrWhiteSpace($newSID)) {
                ## No match: the placeholder is kept, and the SID of the development domain stays in the file.
                $newSID = $TranslateIt
                $Result = 1
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! '$findThisSID' not found in the domain: the original SID is left untouched"
            } Else {
                $SidRewritten++
            }
        }
        Catch {
            $newSID = $TranslateIt
            $Result = 1
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        }
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> New SID will be: $NewSID"
        #  adding to array
        $newArray += "$($TranslateIt);$($newSID)"
    }
    # rewrite file
    $newFile = @()
    foreach ($line in $GptTmpl) {
        $tmpLine = $line
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Working on: $line"
        foreach ($id in $newArray) {
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---- ----> Find........: $(($id -split ';')[0])"
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---- ----> Replace with: $(($id -split ';')[1])"
            $tmpLine = $tmpLine -replace ($id -split ';')[0], ($id -split ';')[1]
        }
        $newFile += $tmpLine
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---- ----> new line value: $($tmpLine)"
    }
    # outing file.
    Try {
        $newFile | Out-File $GptPath -Encoding unicode -Force -ErrorAction Stop
        $ResMess = "$SidRewritten SID rewritten out of $(@($KnownSIDs).Count) in the GptTmpl.inf"
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Decision Metrics: $SidRewritten SID rewritten out of $(@($KnownSIDs).Count)"
    }
    Catch {
        $Result  = 2
        $ResMess = "Could not write the GptTmpl.inf - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
    }
    }

    ## Exit
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> function return RESULT: $Result"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "===| INIT  ROTATIVE  LOG "
    if (Test-Path .\Logs\Debug\$DbgFile) {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Rotate log file......: 1000 last entries kept" 
        if (((Get-WMIObject win32_operatingsystem).name -notlike "*2008*")) {
            $Backup = Get-Content .\Logs\Debug\$DbgFile -Tail 1000 -Encoding utf8
            $Backup | Out-File .\Logs\Debug\$DbgFile -Force -Encoding utf8
        }
    }
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "===| STOP  ROTATIVE  LOG "
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ****")
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T **** FUNCTION ENDS")
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ****")
    $DbgMess | Out-File .\Logs\Debug\$DbgFile -Append -Encoding utf8

    return (New-Object -TypeName psobject -Property @{ResultCode = $Result ; ResultMesg = $ResMess ; TaskExeLog = $ResMess })
    
}

Export-ModuleMember -Function * 
