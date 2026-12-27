##################################################################
## Set-GpoCentralStore                                          ##
## -------------------                                          ##
## This function will set the GPO store within the SYSVOL share ##
##                                                              ##
## Version: 01.0Z.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
Function Set-GpoCentralStore {
    <#
        .Synopsis
         Enable the Centralized GPO repository (aka Central Store), or ensure it is so.
        
        .Description
         Will perform a query to ensure that the GPO Central Store is enable. If not, it will do so if requested.
         Return 0 if the states is as expected, else return 2.
        
        .Notes
         Version: 01.00 -- contact@hardenad.net 
                  01.01 -- contact@hardenad.net 
                  01.02 -- contact@hardenad.net
         
         history: 19.08.31 Script creation
                  21.06.06 Removed parameter DesiredState
                  24.04.18 Added bugFix for error https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/winstoreui-conflict-with-windows-10-1151-admx-file
    #>
    param(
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
    
    ## Getting existing Sysvol base path
    if (((Get-WMIObject win32_operatingsystem).name -like "*2008*")) 
    {
        Import-Module HMAD
        $sysVolBasePath = ((net share | Where-Object { $_ -like "SYSVOL*" }) -split " " | Where-Object { $_ -ne "" })[1]
    } else {
        $sysVolBasePath = (Get-SmbShare SYSVOL).path
    }

    # Getting domain name
    $domName = (Get-AdDomain).DNSRoot

    # Testing if the path is as expected (i.e. centralStore)
    if ($IsWindows) {
    if (Test-Path "$sysVolBasePath\$domName\Policies\PolicyDefinitions") 
    {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Central Store path is present"
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Central Store path is already enabled"
        $result = 0
    } else {
        # We need to enable the central store
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Central Store path is not enable yet"
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Robocopy C:\Windows\PolicyDefinitions $sysVolBasePath\$domName\Policies\PolicyDefinitions /MIR (start)"

        $NoEchoe = Robocopy "C:\Windows\PolicyDefinitions" "$sysVolBasePath\$domName\Policies\PolicyDefinitions" /MIR
            
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Robocopy C:\Windows\PolicyDefinitions $sysVolBasePath\$domName\Policies\PolicyDefinitions /MIR (finish)"

        # Test if copies sounds good.
        $SourceItemsCount = (Get-ChildItem "C:\Windows\PolicyDefinitions" -File -Recurse).count
        $TargetItemsCount = (Get-ChildItem "$sysVolBasePath\$domName\Policies\PolicyDefinitions" -File -Recurse).count
        
        if ($TargetItemsCount -eq $SourceItemsCount) 
        {
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> file copy as worked as expected ($TargetItemsCount files found in the CentralStore - same as the source repository)."
            $result = 0
        }
        else {
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Error while copying file: found $TargetITemsCount files in the centralStore but there is $SourceItemsCount files in c:\Windows\PolicyDefinitions."
            $ResMess = "Error while copying files to new location (warning)"
            $result = 1
        }
    }

    # Upgrading existing CentralStore to the latest version.
    $HardenPolicyDefinition = Get-Item $PSScriptRoot\..\Inputs\PolicyDefinitions
    $GPOCentralStore = "$sysVolBasePath\$domName\Policies"

    if (Test-Path $GPOCentralStore) 
    {
        # Rename the current repository
        $UniqueId = (Get-Date -Format yyyy-MM-yy_HHmmss)
        try {
            Rename-Item "$GPOCentralStore\PolicyDefinitions" "$GPOCentralStore\PolicyDefinitions-$UniqueId" -ErrorAction SilentlyContinue
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> PolicyDefinitions has been renamed to PolicyDefinitions-$UniqueID"
            $result = 0
        }
        catch {
            $global:err = "Error in Renaming the current repository."
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Error while renaming PolicyDefinitions folder."
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
            $ResMess = "Error while renaming PolicyDefinition to PolicyDefinitions-$UniqueId"
            $result = 1
        }
        
        # Update the central with the latest repository release
        if ($result -eq 0)
        {
            try {
                Copy-Item $HardenPolicyDefinition.FullName -Destination "$sysVolBasePath\$domName\Policies" -Recurse -Force -ErrorAction SilentlyContinue
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> PolicyDefinitions has been copied to $sysVolBasePath\$domName\Policies"
                $result = 0
            }
            catch {
                $ErrLine = $_.InvocationInfo.ScriptLineNumber
                $ErrText = $_.InvocationInfo.Line
                if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Error while copying $($HardenPolicyDefinition.Name)."
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                $ResMess = "Error while copying PolicyDefinitions to $sysVolBasePath\$domName\Policies"
                $result = 2
            }
        }

        # Add to the CentralStore any admx/adml file missing from the previous one (existing will not be overwriten).
        # Robocopy options: /E to recurse subdirs, inclunding empty ones, /XC to exclude overwriting file with a different size, XN to exclude overwriting file newer than the repo, XO to exclude overwrting file older than the repo.
        $NoEchoe = Robocopy "$GPOCentralStore\PolicyDefinitions-$UniqueId" "$GPOCentralStore\PolicyDefinitions" /E /XC /XN /XO

        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> PolicyDefinitions has been updated from any directory/files missing from PolicyDefinition-$UniqueID"
    }
    ## Fix for https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/winstoreui-conflict-with-windows-10-1151-admx-file
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> ### BUGFIX: winstoreui error message in GPMC"

    Try {
        $bugFix = Get-ChildItem $GPOCentralStore\PolicyDefinitions -File -Filter "winstoreui.adm?" -Recurse
        $bugFix | Remove-Item -Force -Confirm:$false -ErrorAction Stop
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Found $($bugFix.count) winstoreui.admx/l file(s) and removed them successfully from the central store"
    } Catch {
        $ErrLine = $_.InvocationInfo.ScriptLineNumber
        $ErrText = $_.InvocationInfo.Line
        if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Found $($bugFix.count) winstoreui.admx/l file(s) to remove from central store but failed to delete them!"
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
    }
    }
    else {
        # Linux: the same steps, through smbclient.
        Try {
            Update-HADCentralStore -Source $PSScriptRoot\..\Inputs\PolicyDefinitions | ForEach-Object { $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> $_" }
            $result = 0
        }
        Catch {
            $result = 2
            $ResMess = "Error while updating the central store: $($_.Exception.Message)"
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        }
    }

    ## A message is only supplied when no branch has set one: an error message must never be overwritten.
    if ([String]::IsNullOrWhiteSpace($ResMess)) {
        Switch ($result) {
            0       { $ResMess = "central store updated in $sysVolBasePath\$domName\Policies" }
            1       { $ResMess = "central store updated, with warnings" }
            Default { $ResMess = "central store could not be updated" }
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

    return (New-Object -TypeName psobject -Property @{ResultCode = $result ; ResultMesg = $ResMess ; TaskExeLog = $ResMess })
}

##################################################################
## New-ScheduleTasks                                            ##
## -----------------                                            ##
## This function will add a new schedule tasks from config file ##
##                                                              ##
## Version: 01.00.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
Function New-ScheduleTasks {
    <#
        .Synopsis
         Add Schedule Tasks as defined in TasksSequence_HardenAD.xml.
        
        .Description
         The tasks schedule are defined in the TasksSequence_HardenAD.xml and created (if not present) on the running system.
         The tasks files will be positionned in the directory path specified in <TaskSchedules>.BaseDir.
         The tasks will be generated from a xml backup file which contains all static data. Only the command (%command%), the attributes (%attributes%) and the description (%description%) 
         will be replaced by the config file content.
    
        .Notes
         Version: 01.00 -- contact@hardenad.net 
         
         history: 2021.08.05 Script creation

    #>
    param(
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
    
    ## Check if OS is compliant
    if ((Get-WMIObject win32_operatingsystem).name -like "*2008*") {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> OS is compliant..........: NO - Windows 2008/R2 detected."
        $result = 2
        $ResMess = "2008 or 2008 R2: not compliant."
    }
    else {
        $result = 0
    }

    ## Get xml data
    Try {
        $cfgXml = [xml](Get-Content .\Configs\TasksSequence_HardenAD.xml -Encoding utf8)
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Load xml.................: .\Configs\TasksSequence_HardenAD.xml (success)"
    }
    Catch {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Load xml.................: .\Configs\TasksSequence_HardenAD.xml (failed)" 
        $result = 2
        $ResMess = "Failed to load configuration file"
    }

    if ($result -ne 2) {
        $SchXml = $cfgXml.settings.TaskSchedules
    
        ## Get tasks base dir
        $SchDir = $SchXml.BaseDir

        ## Check if the directory exists, else create it
        if (-not(Test-Path $SchDir)) {
            try {
                $null = New-Item -Path $SchDir -ItemType Directory
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> New dir....: $SchDir (success)" 
            }
            Catch {
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> New dir....: $SchDir (Failed!)" 
                $result = 2
                $ResMess = "Failed to create the Schedule tasks base directory"
            }
        }

        ## This section will be executed only if the base directory exists.
        if ($result -ne 2) {
            ## Import data from repo
            Robocopy.exe .\Inputs\ScheduleTasks\TasksSchedulesScripts $SchDir /MIR | Out-Null
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> Repository (.\Inputs\ScheduleTasks\TasksSchedulesScripts) copied to $SchDir"

            ## Collect existing schedules
            $CurSchTasks = Get-ScheduledTask -TaskName *
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> Existing scheduled tasks recovered from system"

            ## Parsing tasks and adding if needed
            foreach ($task in $SchXml.SchedTask) {
                $TaskName = $task.Name
                $TaskBack = $task.xml
                $TaskDesc = $task.SchedDsc
                $TaskPath = $task.SchedPth
                $command = $task.SchedCmd
                $Parameters = $task.SchedArg
                $Directory = $task.SchedDir -replace '%BaseDir%', $SchDir

                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> Schedule tasks data: Name.......=$TaskName"
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> Schedule tasks data: Backup.....=$TaskBack"
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> Schedule tasks data: Description=$TaskDesc"
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> Schedule tasks data: Path.......=$TaskPath"
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> Schedule tasks data: Command....=$command"
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> Schedule tasks data: Parameters.=$Parameters"
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> Schedule tasks data: Directory..=$Directory"

                ## rewriting xml backup file with specific values
                $rawXml = Get-Content .\Inputs\ScheduleTasks\TasksSchedulesXml\$TaskBack
                $rawXml = $rawXml -replace '%description%', $TaskDesc
                $rawXml = $rawXml -replace '%command%', $command
                $rawXml = $rawXml -replace '%arguments%', $Parameters
                $rawXml = $rawXml -replace '%basePath%', $Directory
                $rawXml | Out-File .\Inputs\ScheduleTasks\TasksSchedulesXml\_$TaskBack -Encoding unicode -Force

                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> Xml rewrited with customized value in .\Inputs\ScheduleTasks\TasksSchedulesXml\_$TaskBack"

                ## Check if the tasks already exists
                if ($CurSchTasks.TaskName -match $TaskName) {
                    $FlagExists = $true
                }
                else {
                    $FlagExists = $false
                }
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> Schedule tasks already exists: $FlagExists"

                ## Importing schedule
                Try {
                    if (-not($FlagExists)) {
                        $install = Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Xml (Get-Content .\Inputs\ScheduleTasks\TasksSchedulesXml\_$TaskBack | Out-String) -Force
                    }
                    else {
                        $install = @{State = "Ready" }
                    }

                    if ($install.State -eq "Ready") { 
                        $result = 0 
                    }
                    else { 
                        $result = 1
                        $ResMess += "(failed to import: $TaskName)"
                    }
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> Task Creation result: $install"
                }
                Catch {
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> Task Creation failed: probably because it already exists."
                    $result = 1
                    $ResMess += "(failed to import: $TaskName)"
                }  
            }
        }
    }
    ## return a warning if 2k8
    if ($ResMess -eq "2008 or 2008 R2: not compliant.") {
        $result = 1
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

    return (New-Object -TypeName psobject -Property @{ResultCode = $result ; ResultMesg = $ResMess ; TaskExeLog = $ResMess })
}
#region LAPS LEGACY SETTINGS
##################################################################
## Set-LapsScripts                                              ##
## ---------------                                              ##
## This function will update scripts deployment used by LAPS.   ##
##                                                              ##
## Version: 01.01.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
Function Set-LapsScripts {
    <#
        .Synopsis
         The deployment script needs to be update to fetch with the running domain.
        
        .Description
         The deployment script needs to be update to fetch with the running domain. 
         The script will be overwritten and replace %DN% by the domain FQDN.

        .Notes
         Version: 01.00 -- contact@hardenad.net 
         Version: 01.01 -- contact@hardenad.net 
         
         history: 21.08.06 Script creation
                  21.11.21 Added admx/adml file to CentralStore repo
    #>
    param(
        [Parameter(mandatory = $true, Position = 0)]
        [String]
        $ScriptDir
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
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Parameter ScriptDir......: $ScriptDir"
    $result = 0

    ## When dealing with 2008R2, we need to import AD module first
    if ((Get-WMIObject win32_operatingsystem).name -like "*2008*") {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> is windows 2008/R2.......: True"

        Try {
            Import-Module HMAD
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> OS is 2008/R2, added AD module."
        }
        Catch {
            $noError = $false
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! OS is 2008/R2, but the script could not add AD module."
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> variable noError.........: $noError"
        }
        
    }
    else {

        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> is windows 2008/R2.......: False"
    }


    ## Get script local position
    Switch -Regex ($ScriptDir) {
        #.NETLOGON
        "NETLOGON" {
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> The target location path refers to..: NETLOGON"
            if (((Get-WMIObject win32_operatingsystem).name -like "*2008*")) {
                $NetLogonD = (Get-WmiObject -Class Win32_Share -Filter "Name='NETLOGON'").Path
            }
            else {
                $NetLogonD = (Get-SmbShare -Name NetLogon).Path
            }
            $ScriptDir = $ScriptDir -replace "NETLOGON", $NetLogonD 
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> the script files will be located to.: $ScriptDir"
        }
        #.SYSVOL
        "SYSVOL" {
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> The target location path refers to..: SYSVOL"
            if (((Get-WMIObject win32_operatingsystem).name -like "*2008*")) {
                $sysVolD = (Get-WmiObject -Class Win32_Share -Filter "Name='SYSVOL'").Path
            }
            else {
                $SysVolD = (Get-SmbShare -Name SYSVOL).Path
            }
            $ScriptDir = $ScriptDir -replace "SYSVOL", $SysVolD 
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> the script files will be located to.: $ScriptDir"
        }
        #.UNC Path
        Default {
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> The target location path refers to..: UNC PATH"
            $ScriptDir = $ScriptDir -replace "RootDN", (Get-ADDomain).DistinguishedName
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> the script files will be located to.: $ScriptDir"
        }
    }

    ## Create repository directory if needed
    if (-not(Test-Path $ScriptDir)) {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> The target location path exists.....: False"
        Try {
            New-Item -Path $ScriptDir -ItemType Directory | Out-Null
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> The target location path exists.....: created successfully"
        }
        Catch {
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> The target location path exists.....: Error! could not create the directory target!"
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
            $result = 2
            $ResMess = "Error! could not create the directory target!"
        }
    }
    Else {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> The target location path exists.....: True"
    }

    ## Duplicate file to the target destination
    if ($result -ne 2) {
        Robocopy.exe .\Inputs\LocalAdminPwdSolution\Binaries $ScriptDir /IS | Out-Null
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> binary files copied"
        Robocopy.exe .\Inputs\LocalAdminPwdSolution\LogonScripts $ScriptDir /IS | Out-Null
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> script files copied"
    }

    ## Rewriting script file
    foreach ($file in (Get-ChildItem -Path $ScriptDir | Where-Object { $_.Name -like "*.bat" })) {
        $newFile = @()
        Try {
            (Get-Content $file.fullName) -Replace '%DN%', (Get-ADDomain).DnsRoot | Set-Content $File.FullName 
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> rewritten file " + $file.Name + " (success)"
        }
        Catch {
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> rewritten file " + $file.Name + " (failed!)"
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
            $result = 1
            $ResMess += "(Failed to rewrite the file " + $file.name + ")"
        }
    }

    ## Deploying ADML and ADMX files to the Central Repository Store
    if ($result -eq 0) {
        if (((Get-WMIObject win32_operatingsystem).name -like "*2008*")) {
            Import-Module HMAD
            $sysVolBasePath = ((net share | ? { $_ -like "SYSVOL*" }) -split " " | ? { $_ -ne "" })[1]
        }
        else {
            $sysVolBasePath = (Get-SmbShare SYSVOL).path
        }

        $domName = (Get-AdDomain).DNSRoot
        
        Robocopy.exe .\Inputs\LocalAdminPwdSolution\PolicyDefinitions $sysVolBasePath\$domName\Policies\PolicyDefinitions /s | Out-Null
        
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> PolicyDefinitions files copied."
    }
    else {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "ERR ---> PolicyDefinitions files not copied due to a previous error!"
    }

    ## Linux: what has been written above is sent to the share.
    if ($result -ne 2) {
        Try { Publish-HADShare }
        Catch {
            $result = 2
            $ResMess = "Could not send the files to the share: $($_.Exception.Message)"
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        }
    }

    ## A message is only supplied when no branch has set one: an error message must never be overwritten.
    if ([String]::IsNullOrWhiteSpace($ResMess)) {
        Switch ($result) {
            0       { $ResMess = "LAPS logon scripts deployed to $ScriptDir" }
            1       { $ResMess = "LAPS logon scripts deployed, with warnings" }
            Default { $ResMess = "LAPS logon scripts could not be deployed" }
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

    return (New-Object -TypeName psobject -Property @{ResultCode = $result ; ResultMesg = $ResMess ; TaskExeLog = $ResMess })
}

##################################################################
## Install-Laps                                                 ##
## ------------                                                 ##
## This function will install LAPS and PShell add-on on the     ##
## local system.                                                ##
##                                                              ##
## Version: 01.00.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
Function Install-LAPS {
    <#
        .Synopsis
         To be deployed, LAPS need to update the AD Schema first.
        
        .Description
         The script first update the schema, then it will install the management tool.

        .Notes
         Version: 01.00 -- contact@hardenad.net 
		 Version: 01.01 -- contact@hardenad.net 
         
         history: 21.08.22 Script creation
				  16.07.22 Update to use dynamic translation - removed debug log
    #>
    param(
        [Parameter(mandatory = $true, Position = 0)]
        [ValidateSet('ForceDcIsSchemaOwner', 'IgnoreDcIsSchemaOwner')]
        [String]
        $SchemaOwnerMode
    )

    ## Function Log Debug File
    $DbgFile = 'Debug_{0}.log' -f $MyInvocation.MyCommand
    $dbgMess = @()

    ## Start Debug Trace
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "****"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "**** FUNCTION STARTS"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "****"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Function caller..........: " + (Get-PSCallStack)[1].Command
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Parameter SchemaOwnerMode: $SchemaOwnerMode"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! This task extends the AD schema: the operation is IRREVERSIBLE."

    $result = 0
    $ResMess = $null

    ## When dealing with 2008R2, we need to import AD module first
    if ((Get-WMIObject win32_operatingsystem).name -like "*2008*") {
        Try {
            Import-Module HMAD
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> OS is 2008/R2, added AD module."
        }
        Catch {
            $noError = $false
            $result = 2
            $ResMess = "AD module not available."
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        }
    }

    ## Load Task sequence. Each bootstrap step has its own handler: a missing configuration file and an
    ## unreachable directory call for different actions, and both must be told apart in the log.
    if ($result -ne 2) {
        Try {
            $xmlSkeleton   = [xml](Get-Content "$PSScriptRoot\..\Configs\TasksSequence_HardenAD.xml" -Encoding utf8 -ErrorAction Stop)
            $RootDomainDns = ($xmlSkeleton.Settings.Translation.wellKnownID | Where-Object { $_.translateFrom -eq "%Rootdomaindns%" }).translateTo
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Root domain DNS.........: $RootDomainDns"
        }
        Catch {
            $result = 2
            $ResMess = "CONFIG FATAL: could not read TasksSequence_HardenAD.xml"
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! CONFIG FATAL at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        }
    }

    ## Check prerequesite: running user must be member of the Schema Admins group and running computer should be Schema Master owner.
    if ($result -ne 2) {
        Try {
            $CurrentUser = Get-HADCurrentUser
            $isSchemaAdm = Get-ADGroupMember -Recursive ((Get-ADDomain -Server $RootDomainDns).DomainSID.value + "-518") -Server $RootDomainDns -ErrorAction Stop | Where-Object { $_.SID -eq $CurrentUser.User.Value }

            $CurrentCptr = $env:COMPUTERNAME
            $SchemaOwner = (Get-ADForest).SchemaMaster
            $isSchemaOwn = $SchemaOwner -eq ($currentCptr + "." + (Get-ADDomain).DnsRoot)

            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Running user............: $($CurrentUser.Name)"
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Schema Master owner.....: $SchemaOwner"
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Running computer........: $currentCptr"
        }
        Catch {
            $result = 2
            $ResMess = "AD BIND FATAL: could not resolve the Schema Admins membership or the Schema Master owner"
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! AD BIND FATAL at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        }
    }

    if ($result -ne 2) {
        ## Check if a bypass has been requested for the schema master owner condition
        if ($SchemaOwnerMode -eq 'IgnoreDcIsSchemaOwner') {
            $isSchemaOwn = $true
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! The Schema Master owner condition is bypassed."
        }

        ## Decision metrics: both conditions rule whether the schema may be extended at all.
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Decision Metrics: is Schema Admin = $([bool]$isSchemaAdm) / is Schema Master = $([bool]$isSchemaOwn)"
    }

    if ($result -ne 2 -and $isSchemaAdm -and $isSchemaOwn) {
        ## User has suffisant right, the script will then proceed.
        ## First, we need to install the pShell add-ons to be able to update the schema.
        Try {
            if ($IsWindows) {
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Installing LAPS management tools (laps.x64.msi)..."
            Start-Process -FilePath "$env:systemroot\system32\msiexec.exe" `
                -WorkingDirectory .\Inputs\LocalAdminPwdSolution\Binaries `
                -ArgumentList '/i laps.x64.msi ADDLOCAL=Management.UI,Management.PS,Management.ADMX /quiet /norestart' `
                -NoNewWindow `
                -Wait
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> LAPS management tools installed."
            }
        }
        Catch {
            $result = 2
            $ResMess = "ERROR! the command line has failed!"
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        }

        ## If the install is a success, then let's update the schema
        if ($result -eq 0) {
            Try {
                Import-Module HMAD -ErrorAction Stop -WarningAction Stop
                $null = Update-AdmPwdADSchema
                $ResMess = "AD schema extended for LAPS."
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> SCHEMA EXTENDED: Update-AdmPwdADSchema completed."
            }
            Catch {
                $result = 1
                $ResMess = "LAPS installed but the schema extension has failed (warning: .Net 4.0 or greater requiered)"
                $ErrLine = $_.InvocationInfo.ScriptLineNumber
                $ErrText = $_.InvocationInfo.Line
                if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
            }
        }
        Else {
            $result = 1
            $ResMess = "The schema extension has been canceled"
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! The schema extension is canceled: the management tools could not be installed."
        }
    }
    ElseIf ($result -ne 2) {
        $result = 2
        $ResMess = "The user is not a Schema Admins (group membership with recurse has failed)"
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! PREREQUISITE FAILED: is Schema Admin = $([bool]$isSchemaAdm) / is Schema Master = $([bool]$isSchemaOwn)"
    }

    ## Exit
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> function return RESULT: $result"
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
    $dbgMess | Out-File .\Logs\Debug\$DbgFile -Append -Encoding utf8

    return (New-Object -TypeName psobject -Property @{ResultCode = $result ; ResultMesg = $ResMess ; TaskExeLog = $ResMess })
}

##################################################################
## Set-LapsPermissions                                          ##
## -------------------                                          ##
## This function will configure permissions upon the domain to  ##
## allow groups to handle password secrets vault.               ##
##                                                              ##
## Version: 01.00.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
Function Set-LapsPermissions {
    <#
        .Synopsis
         Once deployed, the LAPS engine requires some additional permission to properly work.
        
        .Description
         The script will delegate permission upon target OU. It refers to TasksSequence_HardenAD.xml.

        .Notes
         Version: 01.00 -- contact@hardenad.net 
				  01.01 -- contact@hardenad.net 
				  
         history: 21.11.27 Script creation
				  22.07.16 Updated to use dynamic trnaslation. Removed log lines.
    #>
    param(
        [Parameter(mandatory = $true, Position = 0)]
        [ValidateSet('DEFAULT', 'CUSTOM')]
        [String]
        $RunMode
    )
    ## Function Log Debug File
    $DbgFile = 'Debug_{0}.log' -f $MyInvocation.MyCommand
    $dbgMess = @()

    ## Start Debug Trace
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "****"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "**** FUNCTION STARTS"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "****"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Function caller..........: " + (Get-PSCallStack)[1].Command
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Parameter RunMode........: $RunMode"

    $result = 0
    $ResMess = $null

    ## When dealing with 2008R2, we need to import AD module first
    if ((Get-WMIObject win32_operatingsystem).name -like "*2008*") {
        Try {
            Import-Module HMAD
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> OS is 2008/R2, added AD module."
        }
        Catch {
            $noError = $false
            $result = 2
            $ResMess = "AD module not available."
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        }
    }

    ## Check prerequesite: the ADMPWD.PS module has to be present.
    if (-not(Get-Module -ListAvailable -Name HMAD)) {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Module AdmPwd.PS is absent: installing laps.x64.msi..."
        try {
            Start-Process -FilePath "$env:systemroot\system32\msiexec.exe" `
                -WorkingDirectory .\Inputs\LocalAdminPwdSolution\Binaries `
                -ArgumentList '/i laps.x64.msi ADDLOCAL=Management.UI,Management.PS,Management.ADMX /quiet /norestart' `
                -NoNewWindow `
                -Wait
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> laps.x64.msi installed."
        }
        catch {
            $result = 2
            $ResMess = "AdmPwd.PS module missing."
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        }
    }
    Else {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Module AdmPwd.PS is already available."
    }

    ## Begin permissions setup, if allowed to.
    if ($result -ne 2) {
        # - Default mode
        if ($RunMode -eq "DEFAULT") {
            #.Loading module
            Try {
                Import-Module HMAD -ErrorAction Stop
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Module AdmPwd.PS loaded."
            }
            Catch {
                $result = 2
                $ResMess = "Failed to load module AdmPwd.PS."
                $ErrLine = $_.InvocationInfo.ScriptLineNumber
                $ErrText = $_.InvocationInfo.Line
                if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
            }

            #.Adding permissions at the root level. This will be the only action.
            #.All permissions belong then to native object reader/writer, such as domain admins.
            if ($result -ne 2) {
                Try {
                    $rootDN = (Get-ADDomain).DistinguishedName
                    Set-AdmPwdComputerSelfPermission -OrgUnit $rootDN -ErrorAction Stop | Out-Null
                    $ResMess = "Computer Self Permission applied at the domain root."
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> SUCCESS: Computer Self Permission applied on $rootDN"
                }
                Catch {
                    $result = 2
                    $ResMess = "Failed to apply Computer Self Permission on all Organizational Units."
                    $ErrLine = $_.InvocationInfo.ScriptLineNumber
                    $ErrText = $_.InvocationInfo.Line
                    if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR on $rootDN at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                }
            }
        }
        # - Custom mode
        Else {
            #.Loading module
            Try {
                Import-Module HMAD -ErrorAction Stop
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Module AdmPwd.PS loaded."
            }
            Catch {
                $result = 2
                $ResMess = "Failed to load module AdmPwd.PS."
                $ErrLine = $_.InvocationInfo.ScriptLineNumber
                $ErrText = $_.InvocationInfo.Line
                if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
            }

            #.If no critical issue, the following loop will proceed with fine delegation
            if ($result -ne 2) {
                #.Get xml data
                Try {
                    $cfgXml = [xml](Get-Content .\Configs\TasksSequence_HardenAD.xml -Encoding utf8 -ErrorAction Stop)
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Configuration file loaded."
                }
                Catch {
                    $ResMess = "Failed to load configuration file"
                    $result = 2
                    $ErrLine = $_.InvocationInfo.ScriptLineNumber
                    $ErrText = $_.InvocationInfo.Line
                    if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! CONFIG FATAL at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                }
            }
            if ($result -ne 2) {
                #.Granting SelfPermission
                $Translat = $cfgXml.Settings.Translation
                $Granting = $cfgXml.Settings.LocalAdminPasswordSolution.AdmPwdSelfPermission
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> SelfPermission: $(@($Granting).Count) target(s) declared."
                foreach ($Granted in $Granting) {
                    $TargetOU = $Granted.Target
                    Try {
                        foreach ($transID in $translat.wellKnownID) {
                            $TargetOU = $TargetOU -replace $TransID.translateFrom, $TransID.translateTo
                        }
                        Set-AdmPwdComputerSelfPermission -OrgUnit $TargetOU -ErrorAction Stop | Out-Null
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> SelfPermission applied on: $TargetOU"
                    }
                    Catch {
                        $result = 1
                        $ResMess = "Failed to apply Permission on one or more OU."
                        $ErrLine = $_.InvocationInfo.ScriptLineNumber
                        $ErrText = $_.InvocationInfo.Line
                        if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! SelfPermission FAILED on: $TargetOU"
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                    }
                }
                #.Getting Domain Netbios name
                $NBname = (Get-ADDomain).netBiosName

                #.Granting Password Reading Permission
                $Granting = $cfgXml.Settings.LocalAdminPasswordSolution.AdmPwdPasswordReader
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> PasswordReader: $(@($Granting).Count) delegation(s) declared."
                foreach ($Granted in $Granting) {
                    $TargetOU  = $Granted.Target
                    $GrantedId = $Granted.Id
                    Try {
                        foreach ($transID in $translat.wellKnownID) {
                            $TargetOU = $TargetOU -replace $TransID.translateFrom, $TransID.translateTo
                            $GrantedId = $GrantedId -replace $TransID.translateFrom, $TransID.translateTo
                        }
                        Set-AdmPwdReadPasswordPermission -Identity:$TargetOU -AllowedPrincipals $GrantedId
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> ReadPassword granted to '$GrantedId' on: $TargetOU"
                    }
                    Catch {
                        $result = 1
                        $ResMess = "Failed to apply Permission on one or more OU."
                        $ErrLine = $_.InvocationInfo.ScriptLineNumber
                        $ErrText = $_.InvocationInfo.Line
                        if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ReadPassword FAILED for '$GrantedId' on: $TargetOU"
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                    }
                }

                #.Granting Password Reset Permission
                $Granting = $cfgXml.Settings.LocalAdminPasswordSolution.AdmPwdPasswordReset
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> PasswordReset: $(@($Granting).Count) delegation(s) declared."
                foreach ($Granted in $Granting) {
                    $TargetOU  = $Granted.Target
                    $GrantedId = $Granted.Id
                    Try {
                        foreach ($transID in $translat.wellKnownID) {
                            $TargetOU = $TargetOU -replace $TransID.translateFrom, $TransID.translateTo
                            $GrantedId = $GrantedId -replace $TransID.translateFrom, $TransID.translateTo
                        }
                        Set-AdmPwdResetPasswordPermission -Identity:$TargetOU -AllowedPrincipals $GrantedId
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> ResetPassword granted to '$GrantedId' on: $TargetOU"
                    }
                    Catch {
                        $result = 1
                        $ResMess = "Failed to apply Permission on one or more OU."
                        $ErrLine = $_.InvocationInfo.ScriptLineNumber
                        $ErrText = $_.InvocationInfo.Line
                        if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ResetPassword FAILED for '$GrantedId' on: $TargetOU"
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                    }
                }
            }
        }
    }
    Else {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Permissions setup skipped: a prerequisite has failed."
    }

    if ($result -eq 0 -and $null -eq $ResMess) { $ResMess = "LAPS permissions applied." }

    ## Exit
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> function return RESULT: $result"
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
    $dbgMess | Out-File .\Logs\Debug\$DbgFile -Append -Encoding utf8

    return (New-Object -TypeName psobject -Property @{ResultCode = $result ; ResultMesg = $ResMess ; TaskExeLog = $ResMess })
}
#endregion

#region New Windows LAPS
##################################################################
## Install-WindowsLaps                                          ##
## -------------------                                          ##
## Updates the AD Schema for the new Windows LAPS feature.      ##
##################################################################
Function Install-WindowsLaps {
    <#
        .Synopsis
         Update the AD Schema for Windows LAPS.
    #>
    param(
        [Parameter(mandatory = $false, Position = 0)]
        [String]$Options 
    )

    $result = 0
    $ResMess = "Schema Update Success"
    
    $DbgFile = 'Debug_{0}.log' -f $MyInvocation.MyCommand
    $dbgMess = @()
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "**** FUNCTION STARTS"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Function caller..........: " + (Get-PSCallStack)[1].Command

    if (-not (Get-Module -ListAvailable -Name HMAD)) {
        return (New-Object -TypeName psobject -Property @{ResultCode = 2 ; ResultMesg = "LAPS PowerShell module is missing." ; TaskExeLog = "LAPS Module missing" })
    }

    Try {
        $RootDSE = Get-ADRootDSE
        $SchemaNamingContext = $RootDSE.schemaNamingContext
        $Forest = Get-ADForest
        $CurrentPrincipal = Get-HADCurrentUser
        $RootDomainSID = (Get-ADDomain -Identity $Forest.RootDomain).DomainSID.Value
        
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> AD Context: RootSID=$RootDomainSID"
    }
    Catch {
        $ErrLine = $_.InvocationInfo.ScriptLineNumber
        $ErrText = $_.InvocationInfo.Line
        if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
        $ErrMesg = "Failed to query AD info at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! $ErrMesg"
        $dbgMess | Out-File .\Logs\Debug\$DbgFile -Append -Encoding utf8
        return (New-Object -TypeName psobject -Property @{ResultCode = 2 ; ResultMesg = $ErrMesg ; TaskExeLog = $ErrMesg })
    }

    $SchemaAdminGroupSID = "$RootDomainSID-518"
    $IsSchemaAdmin = $false
    
    $UserSIDs = $CurrentPrincipal.Groups | Select-Object -ExpandProperty Value
    if ($UserSIDs -contains $SchemaAdminGroupSID) {
        $IsSchemaAdmin = $true
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> User is Schema Admin: YES"
    } else {
        if (Get-ADGroupMember -Identity $SchemaAdminGroupSID -Recursive | Where-Object { $_.SID -eq $CurrentPrincipal.User.Value }) {
            $IsSchemaAdmin = $true
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> User is Schema Admin: YES (Recursive)"
        }
    }

    $IsSchemaMaster = $false
    $SchemaMasterFQDN = $Forest.SchemaMaster # ex: WIN-xxx.HARDEN.AD
    $LocalComputerName = $env:COMPUTERNAME   # ex: WIN-xxx
    
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Check Master: Local='$LocalComputerName' vs Master='$SchemaMasterFQDN'"

    Try {
        $LocalObj = Get-ADComputer $LocalComputerName -Properties ObjectGUID -ErrorAction Stop
        $MasterObj = Get-ADComputer $SchemaMasterFQDN -Properties ObjectGUID -ErrorAction Stop
        
        if ($LocalObj.ObjectGUID -eq $MasterObj.ObjectGUID) {
            $IsSchemaMaster = $true
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Match Method A (GUID): YES"
        }
    }
    Catch {
        $ErrLine = $_.InvocationInfo.ScriptLineNumber
        $ErrText = $_.InvocationInfo.Line
        if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Match Method A (GUID) failed at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
    }

    if (-not $IsSchemaMaster) {
        if ($SchemaMasterFQDN -like "$LocalComputerName*") {
            $IsSchemaMaster = $true
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Match Method B (String): YES"
        } else {
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Match Method B (String): NO"
        }
    }

    # Bypass
    if ($Options -match 'IgnoreDcIsSchemaOwner') { 
        $IsSchemaMaster = $true 
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Bypass Active"
    }

    if ($IsSchemaAdmin -and $IsSchemaMaster) {
        Try {
            Import-Module HMAD -ErrorAction Stop
            
            # Check existance attribut
            $LapsAttr = Get-ADObject -SearchBase $SchemaNamingContext -Filter "lDAPDisplayName -eq 'msLAPS-Password'" -ErrorAction SilentlyContinue
            
            if ($LapsAttr) {
                 $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Schema already ready."
                 $result = 0
            }
            else {
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Updating Schema..."
                $CmdOutput = Update-LapsADSchema -Verbose -Confirm:$false -ErrorAction Stop 4>&1
                foreach ($line in $CmdOutput) { $dbgMess += "CMD> $line" }
                Start-Sleep -Seconds 5
            }

            if (Get-ADObject -SearchBase $SchemaNamingContext -Filter "lDAPDisplayName -eq 'msLAPS-Password'") {
                $result = 0
                $ResMess = "Success: LAPS Schema detected."
            } else {
                $result = 2
                $ResMess = "Error: Schema update ran but attribute not found."
            }
        }
        Catch {
            $result = 1
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $ResMess = "Critical Error: $($_.Exception.Message)"
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        }
    }
    Else {
        $result = 2
        $ResMess = "Prerequisites failed. SchemaAdmin=$IsSchemaAdmin, SchemaMaster=$IsSchemaMaster."
    }

    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> function return RESULT: $result"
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
    $dbgMess | Out-File .\Logs\Debug\$DbgFile -Append -Encoding utf8

    return (New-Object -TypeName psobject -Property @{ResultCode = $result ; ResultMesg = $ResMess ; TaskExeLog = $ResMess })
}


##################################################################
## Set-WindowsLapsPermissions                                   ##
## --------------------------                                   ##
## Configures AD permissions for Windows LAPS using existing    ##
## groups defined in the XML configuration.                     ##
##################################################################
Function Set-WindowsLapsPermissions {
    <#
        .Synopsis
         Applies permissions for Windows LAPS.
    #>
    param(
        [Parameter(mandatory = $true, Position = 0)]
        [ValidateSet('DEFAULT', 'CUSTOM')]
        [String]$RunMode
    )
    $result = 0
    $ResMess = "Permissions applied successfully"
    
    $DbgFile = 'Debug_{0}.log' -f $MyInvocation.MyCommand
    $dbgMess = @()
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "**** FUNCTION STARTS"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Function caller..........: " + (Get-PSCallStack)[1].Command

    if (-not (Get-Module -ListAvailable -Name HMAD)) {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR: LAPS Module missing."
        return (New-Object -TypeName psobject -Property @{ResultCode = 2 ; ResultMesg = "LAPS Module missing" ; TaskExeLog = "LAPS Module missing" })
    }
    
    Import-Module HMAD -ErrorAction SilentlyContinue

    if ($RunMode -eq "DEFAULT") {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> RunMode: DEFAULT (Root Self Permissions)"
        Try {
            $rootDN = (Get-ADDomain).DistinguishedName
            Set-LapsADComputerSelfPermission -Identity $rootDN -ErrorAction Stop
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Applied SelfPerm on Root: $rootDN"
        }
        Catch {
            $result = 2
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $ResMess = "Failed Default Self Permission: $($_.Exception.Message)"
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $ResMess"
        }
    }
    Else {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> RunMode: CUSTOM (Reading XML)"
        Try {
            $cfgXml = [xml](Get-Content .\Configs\TasksSequence_HardenAD.xml -Encoding utf8)
            $Translat = $cfgXml.Settings.Translation
        }
        Catch {
             $result = 2; $ResMess = "XML Load Failed"
             $ErrLine = $_.InvocationInfo.ScriptLineNumber
             $ErrText = $_.InvocationInfo.Line
             if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
             $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR: XML Load Failed at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        }

        if ($result -eq 0) {
            # Self Permissions
            $Granting = $cfgXml.Settings.LocalAdminPasswordSolution.AdmPwdSelfPermission
            foreach ($Granted in $Granting) {
                Try {
                    $TargetOU = $Granted.Target
                    foreach ($transID in $translat.wellKnownID) { $TargetOU = $TargetOU -replace $transID.translateFrom, $transID.translateTo }
                    
                    Set-LapsADComputerSelfPermission -Identity $TargetOU -ErrorAction Stop
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> SelfPerm OK: $TargetOU"
                }
                Catch {
                    $result = 1
                    $ResMess = "Error SelfPerm on $TargetOU"
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR SelfPerm on $TargetOU at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                }
            }

            # Reader Permissions
            $Granting = $cfgXml.Settings.LocalAdminPasswordSolution.AdmPwdPasswordReader
            foreach ($Granted in $Granting) {
                Try {
                    $TargetOU = $Granted.Target; $GrantedId = $Granted.Id
                    foreach ($transID in $translat.wellKnownID) { 
                        $TargetOU = $TargetOU -replace $transID.translateFrom, $transID.translateTo
                        $GrantedId = $GrantedId -replace $transID.translateFrom, $transID.translateTo
                    }
                    
                    Set-LapsADReadPasswordPermission -Identity $TargetOU -AllowedPrincipals $GrantedId -ErrorAction Stop
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> ReadPerm OK: $GrantedId on $TargetOU"
                }
                Catch {
                    $result = 1
                    $ResMess = "Error ReadPerm for $GrantedId"
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR ReadPerm for $GrantedId on $TargetOU at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                }
            }

            # Reset Permissions
            $Granting = $cfgXml.Settings.LocalAdminPasswordSolution.AdmPwdPasswordReset
            foreach ($Granted in $Granting) {
                Try {
                    $TargetOU = $Granted.Target; $GrantedId = $Granted.Id
                    foreach ($transID in $translat.wellKnownID) { 
                        $TargetOU = $TargetOU -replace $transID.translateFrom, $transID.translateTo
                        $GrantedId = $GrantedId -replace $transID.translateFrom, $transID.translateTo
                    }
                    
                    Set-LapsADResetPasswordPermission -Identity $TargetOU -AllowedPrincipals $GrantedId -ErrorAction Stop
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> ResetPerm OK: $GrantedId on $TargetOU"
                }
                Catch {
                    $result = 1
                    $ResMess = "Error ResetPerm for $GrantedId"
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR ResetPerm for $GrantedId on $TargetOU at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                }
            }
        }
    }

    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> function return RESULT: $result"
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
    $dbgMess | Out-File .\Logs\Debug\$DbgFile -Append -Encoding utf8

    return (New-Object -TypeName psobject -Property @{ResultCode = $result ; ResultMesg = $ResMess ; TaskExeLog = $ResMess })
}


##################################################################
## Set-WindowsLapsScripts                                       ##
## ----------------------                                       ##
## This function updates the Central Store with Windows LAPS    ##
## ADMX/ADML files found on the local machine.                  ##
##################################################################
Function Set-WindowsLapsScripts {
    <#
        .Synopsis
         Ensures the Windows LAPS ADMX/ADML files are in the SYSVOL Central Store.
        .Description
         Copies LAPS.admx and all localized LAPS.adml found locally to the Central Store.
    #>
    param()

    $DbgFile = 'Debug_{0}.log' -f $MyInvocation.MyCommand
    $dbgMess = @()
    $result = 0

    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "**** FUNCTION STARTS"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Function caller..........: " + (Get-PSCallStack)[1].Command

    if (((Get-WMIObject win32_operatingsystem).name -like "*2008*")) {
        Import-Module HMAD
        $sysVolBasePath = ((net share | Where-Object { $_ -like "SYSVOL*" }) -split " " | Where-Object { $_ -ne "" })[1]
    } else {
        $sysVolBasePath = (Get-SmbShare SYSVOL).path
    }

    $domName = (Get-AdDomain).DNSRoot
    $CentralStore = "$sysVolBasePath\$domName\Policies\PolicyDefinitions"
    $LocalDef = if ($IsWindows) { "$env:SystemRoot\PolicyDefinitions" } else { "$PSScriptRoot\..\Inputs\PolicyDefinitions" }

    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Central Store path...: $CentralStore"

    ## Check if Central Store exists
    if (-not (Test-Path $CentralStore)) {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Error: Central Store PolicyDefinitions directory not found."
        $result = 2
        $ResMess = "Central Store PolicyDefinitions directory missing."
    }
    
    if ($result -eq 0) {
        Try {
            # Copy LAPS.admx
            if (Test-Path "$LocalDef\LAPS.admx") {
                Copy-Item "$LocalDef\LAPS.admx" -Destination "$CentralStore\LAPS.admx" -Force -ErrorAction Stop
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Copied LAPS.admx to Central Store."
            } else {
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Warning: Local LAPS.admx not found in $LocalDef."
            }

            # Copy for ADML (All languages in local Path)
            $LangFolders = Get-ChildItem -Path $LocalDef -Directory

            foreach ($Folder in $LangFolders) {
                $SourceAdml = "$($Folder.FullName)\LAPS.adml"                
                if (Test-Path $SourceAdml) {
                    $TargetLangFolder = "$CentralStore\$($Folder.Name)"
                    if (-not (Test-Path $TargetLangFolder)) {
                        New-Item -Path $TargetLangFolder -ItemType Directory | Out-Null
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Created folder $TargetLangFolder"
                    }

                    Copy-Item $SourceAdml -Destination "$TargetLangFolder\LAPS.adml" -Force -ErrorAction Stop
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Copied $($Folder.Name)\LAPS.adml"
                }
            }
            Publish-HADShare
            $ResMess = "LAPS ADMX/ADML updated successfully."
        }
        Catch {
            $result = 1
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $ResMess = "Failed to update ADMX/ADML: $($_.Exception.Message)"
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $ResMess"
        }
    }

    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> function return RESULT: $result"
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
    $dbgMess | Out-File .\Logs\Debug\$DbgFile -Append -Encoding utf8

    return (New-Object -TypeName psobject -Property @{ResultCode = $result ; ResultMesg = $ResMess ; TaskExeLog = $ResMess })
}

#endregion


##################################################################
## Get-PingCastle                                               ##
## -------------------                                          ##
## This function will download PingCastle and                   ##
## execute an audit                                             ##
## Version: 01.00.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
Function Get-PingCastle {
    <#
        .Synopsis
         This function Download the latest release and execute and audit with PingCastle.
        
        .Description
         This function execute PingCastle with parameter --healthcheck --no-enum-limit  --level Full      
        
        .Notes
         Version: 01.01 -- contact@hardenad.net 
         
         history: 21.12.16 Add Download latest release form Github
         history: 21.12.15 Script creation
    #>
    param(
        [Parameter(mandatory = $false)]
        [String]
        $Arguments
    )

    ## Default keepass password
    if (-not($Arguments)) {
        $Arguments = '--healthcheck --no-enum-limit  --level Full'
    }
    

    ## Function Log Debug File
    $DbgFile = 'Debug_{0}.log' -f $MyInvocation.MyCommand
    $dbgMess = @()

    ## Start Debug Trace
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "****"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "**** FUNCTION STARTS"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "****"
    
    ## Indicates caller and options used
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Function caller..........: " + (Get-PSCallStack)[1].Command

    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Test Internet connectivity  " 

    $OriginalProgressPreference = $Global:ProgressPreference
    $Global:ProgressPreference = 'SilentlyContinue'
    $test = Test-NetConnection
    
    switch ($test.PingSucceeded) {
        'True' {
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Test Internet connectivity OK " 
           
            $repo = "vletoux/pingcastle"
            $file = "PingCastle.zip"
            
            $releases = "https://api.github.com/repos/$repo/releases"
           
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Define repository to  $releases " 

            $tag = (Invoke-WebRequest $releases | ConvertFrom-Json)[0].tag_name 
            
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Find latest  release to PingCastle to $tag " 

            $name = $file.Split(".")[0]
            $zip = "$name`_$tag.zip"
            
            $download = "https://github.com/$repo/releases/download/$tag/$zip"
            
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Downoad the file $zip " 

            Invoke-WebRequest $download -Out $zip
            
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Extract the File $Zip to the folder $name " 
            Expand-Archive $zip -DestinationPath $name -Force 
            
            Remove-Item $zip -Recurse -Force -ErrorAction SilentlyContinue 
            
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Cleaning the download file $Zip " 

            Start-Process -FilePath .\$name\PingCastle.exe -ArgumentList "$Arguments" -WindowStyle Minimized -Wait

            $result = 0

        }
        'False' {

            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Test Internet connectivity KO ; ( " 

            $result = 1

        }
        Default {}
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

    return (New-Object -TypeName psobject -Property @{ResultCode = $result ; ResultMesg = $ResMess ; TaskExeLog = $ResMess })

}

##################################################################
## Set-LocalAdmTaskScripts                                      ##
## -----------------------                                      ##
## This function will setup everything to let the schedule task ##
## manage the local admin groups.                               ##
## Version: 01.00.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
Function Set-LocAdmTaskScripts {
    <#
        .Synopsis
         The deployment script needs to be update to fetch with the running domain.
        
        .Description
         The deployment script needs to be update to fetch with the running domain. 
         The script will be overwritten and replace %DN% by the domain FQDN.

        .Notes
         Version: 01.00 -- contact@hardenad.net 
         Version: 01.01 -- contact@hardenad.net 
         
         history: 21.08.06 Script creation
                  21.11.21 Added admx/adml file to CentralStore repo
    #>
    param(
        [Parameter(mandatory = $true, Position = 0)]
        [String]
        $ScriptDir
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
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Parameter ScriptDir......: $ScriptDir"
    $result = 0

    ## loading configuration file
    Try {
        $xmlFile = [xml](Get-Content .\Configs\TasksSequence_HardenAD.xml -Encoding utf8)
        $Result = 0
    }
    Catch {
        $Result = 2
    }
    
    ## Recovering DomainDns Name
    $AllTranslation = $xmlFile.Settings.Translation.wellKnownID
    $DomainDns = ($AllTranslation | where-Object { $_.translateFrom -eq "%domaindns%" }).translateTo

    ## When dealing with 2008R2, we need to import AD module first
    if ((Get-WMIObject win32_operatingsystem).name -like "*2008*") {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> is windows 2008/R2.......: True"
        
        Try { 
            Import-Module HMAD
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> OS is 2008/R2, added AD module."    
        } 
        Catch {
            $noError = $false
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! OS is 2008/R2, but the script could not add AD module." 
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> variable noError.........: $noError"
        }
        
    }
    else {

        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> is windows 2008/R2.......: False"
    }


    ## Get script local position
    #.SYSVOL
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> The target location path refers to..: SYSVOL"
    if (((Get-WMIObject win32_operatingsystem).name -like "*2008*")) {
        $sysVolD = (Get-WmiObject -Class Win32_Share -Filter "Name='SYSVOL'").Path
    }
    else {
        $SysVolD = (Get-SmbShare -Name SYSVOL).Path
    }
    $ScriptDir = $ScriptDir -replace "SYSVOL", $SysVolD
    $ScriptDir = $ScriptDir -replace "%domaindns%", $DomainDns 
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> the script files will be located to.: $ScriptDir"

    ## rewriting xml backup file with specific values
    $rawXml = Get-Content .\Inputs\GroupPolicies\`{88019C86-A81F-4C38-85B9-CD62970E8201`}\DomainSysvol\GPO\Machine\Preferences\ScheduledTasks\ScheduledTasks.xml
    $rawXml = $rawXml -replace '%ScriptDir%', $ScriptDir
    $rawXml | Out-File .\Inputs\GroupPolicies\`{88019C86-A81F-4C38-85B9-CD62970E8201`}\DomainSysvol\GPO\Machine\Preferences\ScheduledTasks\ScheduledTasks.xml-Encoding unicode -Force
    $rawXml = Get-Content .\Inputs\GroupPolicies\`{88019C86-A81F-4C38-85B9-CD62970E8201`}\DomainSysvol\GPO\Machine\Preferences\ScheduledTasks\ScheduledTasks.xml.backup
    $rawXml = $rawXml -replace '%ScriptDir%', $ScriptDir
    $rawXml | Out-File .\Inputs\GroupPolicies\`{88019C86-A81F-4C38-85B9-CD62970E8201`}\DomainSysvol\GPO\Machine\Preferences\ScheduledTasks\ScheduledTasks.xml.backup -Encoding unicode -Force

    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> Xml rewrited with customized value in .\Inputs\GroupPolicies\`{88019C86-A81F-4C38-85B9-CD62970E8201`}\DomainSysvol\GPO\Machine\Preferences\ScheduledTasks\ScheduledTasks.xml"
    
    ## Create repository directory if needed
    if (-not(Test-Path $ScriptDir)) {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> The target location path exists.....: False"
        Try {
            New-Item -Path $ScriptDir -ItemType Directory | Out-Null
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> The target location path exists.....: created successfully"
        }
        Catch {
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> The target location path exists.....: Error! could not create the directory target!"
            $result = 2
            $ResMess = "Error! could not create the directory target!"
        }
    }
    Else {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> The target location path exists.....: True"
    }

    ## Duplicate file to the target destination
    if ($result -ne 2) {
        Robocopy.exe .\Inputs\GroupPolicies\`{88019C86-A81F-4C38-85B9-CD62970E8201`}\DomainSysvol\GPO\Machine\Scripts\ScheduledTasks $ScriptDir /IS | Out-Null
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--- ---> Loc Adm Script files copied"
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

    return (New-Object -TypeName psobject -Property @{ResultCode = $result ; ResultMesg = $ResMess ; TaskExeLog = $ResMess })
}

Export-ModuleMember -Function *