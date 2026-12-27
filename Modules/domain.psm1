##################################################################
## Set-msDSmachineAccountQuota                                  ##
## ---------------------------                                  ##
## This function will set the attribute msDSMachineAccountquota ##
## to the specified value.                                      ##
##                                                              ##
## Version: 01.00.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
Function Set-msDSMachineAccountQuota
{
     <#
        .Synopsis
         Unallow users to add computers to the domain.
        
        .Description
         Security Measure: please modify the Sequence File to make this happen.
        
        .Parameter DsiAgreement
         YES if the DSI is informed and agreed.

        .Notes
         Version: 02.00 -- contact@hardenad.net
         history: 12/04/2021 Script creation
                  04/06/2021 removed parameter dsiAgreement (handled by the caller).
                             added parameter newValue that specify the msDSmachineAccountQuota setings
    #>
    param(
        [Parameter(mandatory=$true,position=0)]
        [int]
        $newValue
    )

    ## Function Log Debug File
    $DbgFile = 'Debug_{0}.log' -f $MyInvocation.MyCommand
    $dbgMess = @()

    ## Start Debug Trace
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "****"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "**** FUNCTION STARTS"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "****"

    ## Indicates caller and options used
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Function caller..............: " + (Get-PSCallStack)[1].Command
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> parameter newVlaue...........: $newValue"    

    ## When dealing with 2008R2, we need to import AD module first
    if ((Get-WMIObject win32_operatingsystem).name -like "*2008*")
    {
        Try { 
            Import-Module HMAD
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> OS is 2008/R2, added AD module."    
        } Catch {
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! OS is 2008/R2, but the script could not add AD module."
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        }
    }
    ## Setting the new value
    Try   {
            Start-Sleep -Milliseconds 50
            Set-ADDomain -Identity (Get-ADDomain) -Replace @{"ms-DS-MachineAccountQuota"="$newValue"}
            $result = 0
            $ResMess = "ms-DS-MachineAccountQuota set to $newValue"
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> msDSmachineAccountQuota has been set to $newValue"
          }
    Catch {
            $result = 2
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $ResMess = "Could not set ms-DS-MachineAccountQuota to $newValue - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR: msDSmachineAccountQuota cloud not be set to $newValue!"
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
          }

    ## Checking the new value.
    if ($result -eq 0)
    {
        $checkedValue = (Get-ADObject (Get-ADDomain).distinguishedName -Properties ms-DS-MachineAccountQuota).'ms-DS-MachineAccountQuota'
        if ($checkedValue -eq $NewValue)
        { 
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> msDSmachineAccountQuota has been verified successfully and the current value is $checkedValue"    
        } else {
            $result = 1
            $ResMess = "ms-DS-MachineAccountQuota reads $checkedValue instead of $newValue"
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR: msDSmachineAccountQuota was not verified properly, the value is not $newValue but $checkedValue"
        }
    }

    ## Exit
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Function return RESULT: $result"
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

    return (New-Object -TypeName psobject -Property @{ResultCode = $result ; ResultMesg = $ResMess ; TaskExeLog = $ResMess })
}

##################################################################
## Set-ADRecycleBin                                             ##
## ----------------                                             ##
## This function will enable the AD Recycle Bin.                ##
##                                                              ##
## Version: 01.00.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
Function Set-ADRecycleBin
{
    <#
        .Synopsis
         Enable the Recycle Bin, or ensure it is so.
        
        .Description
         Will perform a query to ensure that the AD Recycle Bin is enable, then enabled it.
         Return 0 if successfull, 2 if the control indicates that the option is not activated.
        
        .Notes
         Version: 02.00 -- contact@hardenad.net
         history: 19.08.31 Script creation
                  21.06.05 Version 2.0.0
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
    
    ## When dealing with 2008R2, we need to import AD module first
    if ((Get-WMIObject win32_operatingsystem).name -like "*2008*")
    {
        Try { 
            Import-Module HMAD
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> OS is 2008/R2, added AD module."    
        } Catch {
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! OS is 2008/R2, but the script could not add AD module."
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        }
    }
    ## Test Options current settings
    if ((Get-ADOptionalFeature -Filter 'name -like "Recycle Bin Feature"').EnabledScopes) 
    {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Active Directory Recycle Bin is already enabled"
        $result = 0
        $ResMess = "Active Directory Recycle Bin was already enabled"
    }
    else
    {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Active Directory Recycle Bin is not enabled yet"
        
        Try 
        {
            $NoEchoe = Enable-ADOptionalFeature 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target (Get-ADForest).Name -WarningAction SilentlyContinue -Confirm:$false

            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Enable-ADOptionalFeature 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target " + (Get-ADForest).Name + ' -WarningAction SilentlyContinue -Confirm:$false'
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Active Directory Recycle Bin is enabled"

            $result = 0
            $ResMess = "Active Directory Recycle Bin enabled"
        }
        catch
        {
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $ResMess = "Could not enable the Active Directory Recycle Bin - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Error while configuring the active directory Recycle Bin"
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
            $result = 2
        }

        ##Ensure result is as expected
        if ($result -eq 0)
        {
            if ((Get-ADOptionalFeature -Filter 'name -like "Recycle Bin Feature"').EnabledScopes) {
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> The active directory Recycle Bin is enabled as expected."
            } else {
                $result = 2
                $ResMess = "The Active Directory Recycle Bin has not the expected status after being enabled"
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Error: the active directory Recycle Bin has not the expected status!"
            }
        }
    }    
    ## Exit
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> function return RESULT: $Result"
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

    return (New-Object -TypeName psobject -Property @{ResultCode = $result ; ResultMesg = $ResMess ; TaskExeLog = $ResMess })
}

##################################################################
## Set-SiteLinkNotify                                           ##
## ------------------                                           ##
## This function will set the Notify Option on each replication ##
## Link.                                                        ##
##                                                              ##
## Version: 01.00.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
Function Set-SiteLinkNotify
{
    <#
        .Synopsis
         Enable the Notify Option, or ensure it is so.
        
        .Description
         Enable the Notify Option, or ensure it is so.
         Return TRUE if the states is as expected, else return FALSE.
        
        .Notes
         Version: 
            01.00 -- contact@hardenad.net
            01.01 -- contact@hardenad.net
         
         history: 
            01.00 -- Script creation
            01.01 -- Fix replink auto discver
            01.02 -- Removed DesiredState parameter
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
    
    ## When dealing with 2008R2, we need to import AD module first
    if ((Get-WMIObject win32_operatingsystem).name -like "*2008*")
    {
        Try { 
            Import-Module HMAD
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> OS is 2008/R2, added AD module."    
        } Catch {
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! OS is 2008/R2, but the script could not add AD module."
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        }
    }

    #.Only if not 2008 or 2008 R2.
    if (((Get-WMIObject win32_operatingsystem).name -notlike "*2008*"))
    {
    #.List of rep link
    $RepSiteLinks = Get-ADReplicationSiteLink -Filter * 

    #.For each of them...
    foreach ($RepSiteLink in $RepSiteLinks)
        {
            #.Check if already enabled.
            if ((Get-ADReplicationSiteLink $RepSiteLink.Name -Properties *).options) 
            {
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Urgent Replication Options are already enabled with value " + (Get-ADReplicationSiteLink $RepSiteLink.Name -Properties *).options + " for " + $RepSiteLink.Name
                $Result = 0
            } 
            Else 
            {
                try
                {
                    $NoEchoe = Set-ADReplicationSiteLink $RepSiteLink -Replace @{'Options'=1} -WarningAction SilentlyContinue
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Urgent Replication Options is now enabled with value " + (Get-ADReplicationSiteLink $RepSiteLink.Name -Properties *).options + " for " + $RepSiteLink.Name
                    $Result = 1
                }
                Catch
                {
                    $ErrLine = $_.InvocationInfo.ScriptLineNumber
                    $ErrText = $_.InvocationInfo.Line
                    if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Urgent Replication failed to be enabled with value 1 for " + $RepSiteLink.Name
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                    $Result = 2
                }
            }
            #.Check if successfully enabled.
            if ($Result -eq 1)
            {
                if ((Get-ADReplicationSiteLink $RepSiteLink.Name -Properties *).options) 
                { 
                    $Result = 0
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Urgent Replication Options on "+ $RepSiteLink.Name + " is properly set"
                } else { 
                    $Result = 2
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Urgent Replication Options are already enabled with value " + (Get-ADReplicationSiteLink $RepSiteLink.Name -Properties *).options + " for " + $RepSiteLink.Name
                }
            }
        }
    } Else {
        $Result = 1
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Windows 2008 and 2008 R2 are not compliant with this function."
        $ResMess = "2008/R2 is not compliant with this function"
    }
    ## Exit
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> function return RESULT: $Result"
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

    return (New-Object -TypeName psobject -Property @{ResultCode = $result ; ResultMesg = $ResMess ; TaskExeLog = $ResMess })
}

##################################################################
## Set-DefaultObjectLocation                                    ##
## -------------------------                                    ##
## This function will relocate the default location for a       ##
## specific kind of object.                                     ##
##                                                              ##
## Version: 01.00.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
Function Set-DefaultObjectLocation
{
    <#
        .Synopsis
         Redirect default location to a specific point.
        
        .Description
         use REDIRCMP or REDIRUSR to fix default location of objects.
         Return TRUE if the states is as expected, else return FALSE.
        
        .Notes
         Version: 
            01.00 -- contact@hardenad.net
         
         history: 
            01.00 -- Script creation
    #>
    param(
        [Parameter(mandatory=$true,position=0)]
        [ValidateSet("User","Computer")]
        [String]
        $ObjectType,

        [Parameter(mandatory=$true,position=1)]
        [String]
        $OUPath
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
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Parameter ObjectType.....: " + $ObjectType
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Parameter OUPath.........: " + $OUPath

    ## When dealing with 2008R2, we need to import AD module first
    if ((Get-WMIObject win32_operatingsystem).name -like "*2008*")
    {
        Try { 
            Import-Module HMAD
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> OS is 2008/R2, added AD module."    
        } Catch {
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! OS is 2008/R2, but the script could not add AD module."
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        }
    }
    ## dynamic OU path rewriting
    $OUPath2 = $OUPath -replace 'RootDN',(Get-ADDomain).DistinguishedName

    ## Checking object class
    switch ($ObjectType)
    {
        "User"     {
                        ## User
                        Try {
                            $null = redirusr $OUPath2
                            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> REDIRUSR $OUPath2 (success)"
                            $result = 0
                            $ResMess = "default user location set to $OUPath2"
                        }
                        Catch {
                            $ErrLine = $_.InvocationInfo.ScriptLineNumber
                            $ErrText = $_.InvocationInfo.Line
                            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
                            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! REDIRUSR $OUPath2 (failure)"
                            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                            $result = 2
                            $ResMess = "REDIRUSR failed on $OUPath2 - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                        }
                   }
        "Computer" {
                        ##Computer
                        Try {
                            $null = redircmp $OUPath2
                            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> REDIRCMP $OUPath2 (success)"
                            $result = 0
                            $ResMess = "default computer location set to $OUPath2"
                        }
                        Catch {
                            $ErrLine = $_.InvocationInfo.ScriptLineNumber
                            $ErrText = $_.InvocationInfo.Line
                            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
                            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! REDIRCMP $OUPath2 (failure)"
                            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                            $result = 2
                            $ResMess = "REDIRCMP failed on $OUPath2 - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                        }
                   }
        Default    {
                        ## Bad input !
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! ObjectClass is unknown."
                        $result = 2
                        $ResMess = "unknown ObjectClass '$ObjectType': expected User or Computer"
                   }
    }
    
    ## Exit
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> function return RESULT: $Result"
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

    return (New-Object -TypeName psobject -Property @{ResultCode = $result ; ResultMesg = $ResMess ; TaskExeLog = $ResMess })
}

##################################################################
## Set-ADFunctionalLevel                                        ##
## ---------------------------                                  ##
## This function will raise Forest and Domain Functional Level  ##
## to a specific level, or the newest possible                  ##
##                                                              ##
## Version: 01.00.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
Function Set-ADFunctionalLevel
{
     <#
        .Synopsis
         Raise Foreset and Domain Functional Level, if possible
        
        .Description
         Security Measure: please modify the Sequence File to make this happen.
         Run PreRequisite checks before implementing action
        
        .Parameter DsiAgreement
         YES if the DSI is informed and agreed.
        .Notes
         Version: 01.00 -- contact@hardenad.net
         history: 
    #>
    param(
        [Parameter(mandatory=$true,position=0)]
        [ValidateSet("Domain","Forest")]
        [String]
        $TargetScope,

        [Parameter(mandatory=$true,position=1)]
        [ValidateSet("2008","2008R2","2012","2012R2","2016","2025","Last")]
        [String]
        $TargetLevel
    )

    ## Highest functional level a Domain Controller can carry, indexed on its build number.
    ## The build is the only discriminating part: Windows reports 10.0 as major.minor since 2016, so
    ## 2016, 2019, 2022 and 2025 cannot be told apart otherwise. Windows Server 2019 and 2022 carry no
    ## functional level of their own - the level that follows 2016 is 2025.
    ## Entries are sorted by descending build: the first one a DC satisfies is its ceiling.
    $OSbuildAndLevel = @(
        @{ MinBuild = 26100 ; Level = '2025'   }
        @{ MinBuild = 14393 ; Level = '2016'   }
        @{ MinBuild =  9600 ; Level = '2012R2' }
        @{ MinBuild =  9200 ; Level = '2012'   }
        @{ MinBuild =  7600 ; Level = '2008R2' }
        @{ MinBuild =  6001 ; Level = '2008'   }
    )

    ## The level actually aimed at. The parameter keeps what the caller asked for: a level computed here
    ## is never assigned back to it, because a ValidateSet is re-evaluated on every assignment and would
    ## throw on any value the list does not carry.
    $ResolvedLevel = $null

    ## Reads the build out of an OperatingSystemVersion string, "10.0 (26100)" or "10.0.26100".
    Function Get-DcBuildNumber {
        Param([String]$VersionString)
        if ([String]::IsNullOrWhiteSpace($VersionString)) { return $null }
        $BuildMatch = [regex]::Match($VersionString, '(\d{4,})')
        if ($BuildMatch.Success) { return [int]$BuildMatch.Groups[1].Value }
        return $null
    }

    ## Turns a level label such as "2016" into the matching enumeration member, using the type of the value
    ## the directory returned. Going through the instance avoids a type literal, which only resolves once
    ## the ActiveDirectory module is loaded in the session. Returns $null when the installed module does
    ## not know that level, which is how an RSAT too old to express the target is detected.
    Function Resolve-FunctionalMode {
        Param($CurrentMode, [String]$Level, [String]$Scope)
        $ModeName = "Windows" + $Level + $Scope
        $ModeType = $CurrentMode.GetType()
        if ([Enum]::GetNames($ModeType) -notcontains $ModeName) { return $null }
        return [Enum]::Parse($ModeType, $ModeName)
    }


    ## Function Log Debug File
    $DbgFile = 'Debug_{0}.log' -f $MyInvocation.MyCommand
    $dbgMess = @()

    ## Start Debug Trace
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "****"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "**** FUNCTION STARTS"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "****"

    ## Indicates caller and options used
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Function caller..............: " + (Get-PSCallStack)[1].Command
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> parameter TargetScope........: $TargetScope"    
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> parameter TargetLevel........: $TargetLevel"  

    ## When dealing with 2008R2, we need to import AD module first
    if ((Get-WMIObject win32_operatingsystem).name -like "*2008*")
    {
        Try { 
            Import-Module HMAD
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> OS is 2008/R2, added AD module."    
        } Catch {
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! OS is 2008/R2, but the script could not add AD module."
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        }
    }

    ## checking preRequisites : run on FSMO, OS newer or equal to TargetLevel, Replication OK if several DCs
    $blnPreRequisitesOK = $true
    If($TargetScope -like "Domain") {
        try {
            $DomainObj = Get-ADDomain
            $CurrentDomainLevel = [HardenAD.DomainMode]$DomainObj.DomainMode
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Current Level : $CurrentDomainLevel" 

            # Skip Upgrade from 2000 or 2003 as it may need specific manual actions
            If (($CurrentDomainLevel -like "Windows2000Domain") -or ($CurrentDomainLevel -like "Windows2003Domain") -or (($CurrentDomainLevel -like "Windows2003InterimDomain"))) {
                $blnPreRequisitesOK = $false
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! Upgrade from current Domain level is not supported by this script"
            }
        }
        catch {
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! Could not read the domain at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
            $blnPreRequisitesOK = $false
        }

        If($blnPreRequisitesOK) {
            # Check OS of all DCs of the current domain 
            [array]$AllDomainControllers = Get-ADDomainController -Filter * | Select-Object Name,HostName,OperatingSystem,OperatingSystemVersion,NTDSSettingsObjectDN
            $intLowestBuild = $null
            $TargetEntry = $OSbuildAndLevel | Where-Object { $_.Level -eq $TargetLevel }
            $AllDomainControllers | ForEach-Object {
                $DCName = $_.HostName
                $OSversion = $_.OperatingSystemVersion
                If(-not $OSversion) { $OSversion = Get-HADDCVersion -NTDSSettingsObjectDN $_.NTDSSettingsObjectDN }
                $intBuild = Get-DcBuildNumber -VersionString $OSversion
                If($null -eq $intBuild) {
                    # OperatingSystemVersion is empty or unreadable: the ceiling of this DC is unknown, and
                    # guessing it could raise the domain above what it supports.
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! No build number could be read for '$DCName' (OperatingSystemVersion = '$OSversion')"
                    $blnPreRequisitesOK = $false
                }
                Else {
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> DC: $DCName | OS: $OSversion | build: $intBuild"
                    If($TargetLevel -like "Last") {
                        If($null -eq $intLowestBuild -or $intBuild -lt $intLowestBuild) {
                            $intLowestBuild = $intBuild
                            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Lowest build so far: $intLowestBuild"
                        }
                    }
                    Else {
                        If($null -eq $TargetEntry) {
                            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! Target Domain Level '$TargetLevel' is not a level this function knows"
                            $blnPreRequisitesOK = $false
                        }
                        ElseIf($intBuild -lt $TargetEntry.MinBuild) {
                            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! OperatingSystem of '$DCName' is '$($_.OperatingSystem)' (build $intBuild), which is too low for target Domain Level $TargetLevel (build $($TargetEntry.MinBuild) required)"
                            $blnPreRequisitesOK = $false
                        }
                    }
                }
            }

            # Check AD Replication
            If($AllDomainControllers.Count -gt 1) {
                $RepFailures = Get-ADReplicationFailure -Target $DomainObj.DnsRoot -Scope Domain
                If($RepFailures) {
                    $blnPreRequisitesOK = $false
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! Some DCs have replication issues"                  
                }
            }

            # Check Current DC FSMO
            $ADServerObj = Get-ADDomainController
            If($ADServerObj.OperationMasterRoles  -notcontains "PDCEmulator") {
                $blnPreRequisitesOK = $false
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! Current DomainController is not PDCEmulator"  
            }

            # If TargetLevel is Last, resolve it to the highest level the oldest Domain Controller carries
            If($TargetLevel -like "Last") {
                foreach ($OSentry in $OSbuildAndLevel) {
                    If($null -ne $intLowestBuild -and $intLowestBuild -ge $OSentry.MinBuild) {
                        $ResolvedLevel = $OSentry.Level
                        break
                    }
                }
                If($null -eq $ResolvedLevel) {
                    $blnPreRequisitesOK = $false
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! No functional level matches the lowest Domain Controller build ($intLowestBuild)"
                }
                Else {
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> TargetLevel is Last -> resolved to $ResolvedLevel (lowest DC build is $intLowestBuild)"
                }
            }
            Else {
                $ResolvedLevel = $TargetLevel
            }

        }

    }
    Else {
        # check PreRequisites for Forest Functional Update
        try {
            $ForestObj = Get-ADForest
            $CurrentForestLevel = [HardenAD.ForestMode]$ForestObj.ForestMode
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Current Forest Functional Level : $CurrentForestLevel " 

            # Skip Upgrade from 2000 or 2003 as it may need specific manual actions
            If (($CurrentForestLevel -like "Windows2000Forest") -or ($CurrentForestLevel -like "Windows2003Forest") -or (($CurrentForestLevel -like "Windows2003InterimForest"))) {
                $blnPreRequisitesOK = $false
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! Upgrade from current Forest level is not supported by this script"
            }
        }
        catch {
            $ErrLine = $_.InvocationInfo.ScriptLineNumber
            $ErrText = $_.InvocationInfo.Line
            if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! Could not read the forest at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
            $blnPreRequisitesOK = $false
        }

        If($blnPreRequisitesOK) {
            # Check DFL of all domains of the Forest
            # If Target is 'Last' we get the lowest DFL to have the possible target. Otherwise we check if all DFL are equal or above FFL target
            # Levels are ordered on msDS-Behavior-Version, the integer the enumeration carries and the
            # directory itself uses. Comparing the labels would be a string comparison.
            $LowestDflValue = $null
            $LowestDflLevel = $null
            $TargetForestMode = Resolve-FunctionalMode -CurrentMode $CurrentForestLevel -Level $TargetLevel -Scope 'Forest'
            foreach ($DomainDns in $ForestObj.Domains) {
                Try {
                    $DflMode  = [HardenAD.DomainMode](Get-ADDomain $DomainDns).DomainMode
                    $DflValue = [int]$DflMode
                    $DflShort = (([string]$DflMode).Replace("Windows","")).Replace("Domain","")
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Domain $DomainDns : DFL = $DflMode ($DflShort, behavior version $DflValue)"
                    If($TargetLevel -like "Last") {
                        If($null -eq $LowestDflValue -or $DflValue -lt $LowestDflValue) {
                            $LowestDflValue = $DflValue
                            $LowestDflLevel = $DflShort
                        }
                    }
                    Else {
                        If($null -eq $TargetForestMode) {
                            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! The installed ActiveDirectory module does not know the Forest level '$TargetLevel'"
                            $blnPreRequisitesOK = $false
                        }
                        ElseIf($DflValue -lt [int]$TargetForestMode) {
                            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! Domain Functional Level of '$DomainDns' is '$DflMode', which is too low for target Forest Level $TargetLevel"
                            $blnPreRequisitesOK = $false
                        }
                    }
                }
                catch {
                    $ErrLine = $_.InvocationInfo.ScriptLineNumber
                    $ErrText = $_.InvocationInfo.Line
                    if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! Could not read domain $DomainDns at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                    $blnPreRequisitesOK = $false
                }
            }

            # Check Current DC FSMO
            $ADServerObj = Get-ADDomainController
            If($ADServerObj.OperationMasterRoles  -notcontains "PDCEmulator") {
                $blnPreRequisitesOK = $false
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! Current DomainController is not PDCEmulator"  
            }
            If($ADServerObj.Domain -ne $ADServerObj.Forest) {
                $blnPreRequisitesOK = $false
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! Current DomainController is not in the root domain"           
            }

            # set the level to reach if parameter is Last: a forest cannot go above its lowest domain
            If($TargetLevel -like "Last") {
                $ResolvedLevel = $LowestDflLevel
                If($null -eq $ResolvedLevel) {
                    $blnPreRequisitesOK = $false
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! No Domain Functional Level could be read from the forest"
                }
                Else {
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> TargetLevel is Last -> resolved to $ResolvedLevel (lowest DFL of the forest)"
                }
            }
            Else {
                $ResolvedLevel = $TargetLevel
            }
        }

    }

    # Process Upgrade
    If($blnPreRequisitesOK) {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> All PreRequisites OK : Upgrade $TargetScope to $ResolvedLevel Functional Level"

        If($TargetScope -like "Domain") {
            $TargetMode = Resolve-FunctionalMode -CurrentMode $CurrentDomainLevel -Level $ResolvedLevel -Scope 'Domain'

            If($null -eq $TargetMode) {
                # The installed ActiveDirectory module cannot express that level: calling the cmdlet would
                # fail on a parameter binding error, which says nothing about the real cause.
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! The installed ActiveDirectory module does not know the Domain level 'Windows$($ResolvedLevel)Domain'"
                $ResultMsg = "The installed ActiveDirectory module does not know the Domain level 'Windows$($ResolvedLevel)Domain' : a newer RSAT is required"
                $Result = 2
            }
            ElseIf([int]$TargetMode -le [int]$CurrentDomainLevel) {
                # Ordering, not equality: the directory never goes back down, so anything at or below the
                # current level is a no-op rather than something to attempt.
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> IGNORED : DFL is already at $CurrentDomainLevel, target $TargetMode is not higher (no change needed)"
                $Result = 3
                $ResultMsg = "IGNORED : DFL is already at $CurrentDomainLevel, target $TargetMode is not higher (no change needed)"
            }
            Else {
                Try {
                    Set-ADDomainMode -identity $DomainObj.DnsRoot -DomainMode $TargetMode -Confirm:$false -ErrorAction Stop | Out-Null
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> SUCCESS : DFL Updated to $TargetMode"
                    $Result = 0 
                    $ResultMsg = "SUCCESS : Domain Funtional Level Updated to $TargetMode"

                    If($AllDomainControllers.Count -gt 1) {
                        # Force Replication on All DCs of the domain
                        $DomainDN = $DomainObj.DistinguishedName
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Force Replication on All DCs of the domain"
                        $AllDomainControllers | Foreach-Object {
                            repadmin /syncall $_.HostName $DomainDN /e /A | Out-Null
                        }

                        # Check if well replicated on all DCs
                        Start-Sleep -Seconds 5
                        $FLRefNb = (Get-ADObject -Identity $DomainDN -Properties msDS-Behavior-Version -Server $ADServerObj.HostName).'msDS-Behavior-Version'
                        $AllDomainControllers | Foreach-Object {
                            $DChostName = $_.HostName
                            $FLNb = (Get-ADObject -Identity $DomainDN -Properties msDS-Behavior-Version -Server $DChostName).'msDS-Behavior-Version'
                            If($FLNb -ne $FLRefNb) {
                                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! WARNING! Domain Functional not replicated on $DChostName" 
                                $Result = 1
                            }
                        }
                    }

                }
                catch {
                    $ErrLine = $_.InvocationInfo.ScriptLineNumber
                    $ErrText = $_.InvocationInfo.Line
                    if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! Domain Functional Level upgrade Failed at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                    $ResultMsg = "DFL upgrade Failed : $($_.Exception.Message)"
                    $Result = 2
                }
            }


        }
        Else {
            $TargetMode = Resolve-FunctionalMode -CurrentMode $CurrentForestLevel -Level $ResolvedLevel -Scope 'Forest'

            If($null -eq $TargetMode) {
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! The installed ActiveDirectory module does not know the Forest level 'Windows$($ResolvedLevel)Forest'"
                $ResultMsg = "The installed ActiveDirectory module does not know the Forest level 'Windows$($ResolvedLevel)Forest' : a newer RSAT is required"
                $Result = 2
            }
            ElseIf([int]$TargetMode -le [int]$CurrentForestLevel) {
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> IGNORED : FFL is already at $CurrentForestLevel, target $TargetMode is not higher (no change needed)"
                $Result = 3
                $ResultMsg = "IGNORED : FFL is already at $CurrentForestLevel, target $TargetMode is not higher (no change needed)"
            }
            Else {
                Try {
                    Set-ADForestMode -Identity $ForestObj.RootDomain -ForestMode $TargetMode -Confirm:$false -ErrorAction Stop | Out-Null
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> SUCCESS : FFL Updated to $TargetMode"
                    $Result = 0
                    $ResultMsg = "SUCCESS : Forest Funtional Level Updated to $TargetMode"
                }
                catch {
                    $ErrLine = $_.InvocationInfo.ScriptLineNumber
                    $ErrText = $_.InvocationInfo.Line
                    if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
                    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR! Forest Functional Level upgrade Failed at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                    $ResultMsg = "FFL upgrade Failed : $($_.Exception.Message)"
                    $Result = 2
                }
            }

        }

    }
    Else {
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Some PreRequisites failed : Upgrade $TargetScope to $TargetLevel Functional Level is SKIPPED (no action done)"
        $ResultMsg = "Some PreRequisites failed : Upgrade $TargetScope to $TargetLevel Functional Level is SKIPPED (no action done)"
        $Result = 1
    }


    ## Exit
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Function return RESULT: $result"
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

    return (New-Object -TypeName psobject -Property @{ResultCode = $result ; ResultMesg = $ResultMsg ; TaskExeLog = $ResultMsg })
}

Export-ModuleMember -Function *