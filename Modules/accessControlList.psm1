##################################################################
## Set-HardenACL                                                ##
## -------------                                                ##
## This function will set ACL on a target OU                    ##
##                                                              ##
## Version: 01.00.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
Function Set-HardenACL { 
    <#
        .SYNOPSIS
        Function use to setup ACL for delegation purpose

        .DESCRIPTION
        This function has 2 modes :
        1 : We use the -inheritedObjects argument and the ACL will be inherited only by this type of object (ex : User has full controll over all child objects of type group)
        2 : We use the -ObjectType argument and the ACL will apply to this type of object (ex : User can create/delete all Child objects of type group)

        .PARAMETER TargetDN
        DN of the object on whoch we put the ACL

        .PARAMETER Trustee
        Name of the group/user which will have the ACL

        .PARAMETER Right
        Right(s) to give with the ACL

        .PARAMETER RightType
        Allow or Deny

        .PARAMETER Inheritance
        Inheritance : All / Descendents objects

        .PARAMETER InheritedObjects
        Which type of object will inherit

        .PARAMETER ObjectType
        To which type of object the acl will apply (group, user, computer, member or contact)

        .NOTES
        Version derived from Harden AD Enterprise 2.8.0
    #>
    param(
        [Parameter(Position = 1 , Mandatory = $true, HelpMessage = "DN of the object on whoch we put the ACL")]
        [ValidateNotNullOrEmpty()]
        [string]
        $TargetDN,
    
        [Parameter(Position = 2 , Mandatory = $true, HelpMessage = "Name of the group/user which will have the ACL")]
        [ValidateNotNullOrEmpty()]
        [string]
        $Trustee,
        [Parameter(Position = 3 , Mandatory = $true, HelpMessage = "Right(s) to give with the ACL")]
        [ValidateNotNullOrEmpty()]
        [string]
        $Right,
    
        [Parameter(Position = 4 , Mandatory = $true, HelpMessage = "Allow or Deny")]
        [ValidateNotNullOrEmpty()]
        [string]
        $RightType,
    
        [Parameter(Position = 5 , Mandatory = $true, HelpMessage = "Inheritance : All / Descendents objects")]
        [ValidateNotNullOrEmpty()]
        [string]
        $Inheritance,
    
        [Parameter(Position = 6  , Mandatory = $false, HelpMessage = "Which type of object will inherit")]
        [string]
        $InheritedObjects,
    
        [Parameter(Position = 7  , Mandatory = $false, HelpMessage = "To which type of object the acl will apply")]
        [ValidateSet("", "group", "user", "computer", "contact", "member", "msFVE-RecoveryInformation", "OU", "Bitlocker-Read-Right")]
        [string]
        $ObjectType,
        [Parameter(Position = 8, Mandatory = $false, HelpMessage = "Audit ACL")]
        [switch]
        $AuditSwitch
    )
    $Trustee = $Trustee.Trim()
    try {            
        if ($inheritedObjects -ne "" -and $Null -ne $inheritedObjects) {
            switch ($inheritedObjects) {
                "group"    { $inheritanceguid = New-Object Guid bf967a9c-0de6-11d0-a285-00aa003049e2 }
                "user"     { $inheritanceguid = New-Object Guid bf967aba-0de6-11d0-a285-00aa003049e2 }
                "computer" { $inheritanceguid = New-Object Guid bf967a86-0de6-11d0-a285-00aa003049e2 }
                "contact"  { $inheritanceguid = New-Object Guid 5cb41ed0-0e4c-11d0-a286-00aa003049e2 }
                "member"   { $inheritanceguid = New-Object Guid bf9679c0-0de6-11d0-a285-00aa003049e2 }
                "msFVE-RecoveryInformation"   { $inheritanceguid = New-Object Guid ea715d30-8f53-40d0-bd1e-6109186d782c }
                "OU"       { $inheritanceguid = New-Object Guid bf967aa5-0de6-11d0-a285-00aa003049e2 }
            }
        }
        else {
            $inheritanceguid = New-Object Guid 00000000-0000-0000-0000-000000000000
        }

        if ($ObjectType -ne "" -and $Null -ne $ObjectType) {
            switch ($ObjectType) {
                "group"    { $Objectguid = New-Object Guid bf967a9c-0de6-11d0-a285-00aa003049e2 }
                "user"     { $Objectguid = New-Object Guid bf967aba-0de6-11d0-a285-00aa003049e2 }
                "computer" { $Objectguid = New-Object Guid bf967a86-0de6-11d0-a285-00aa003049e2 }
                "contact"  { $Objectguid = New-Object Guid 5cb41ed0-0e4c-11d0-a286-00aa003049e2 }
                "member"   { $Objectguid = New-Object Guid bf9679c0-0de6-11d0-a285-00aa003049e2 }
                "msFVE-RecoveryInformation"   { $Objectguid = New-Object Guid ea715d30-8f53-40d0-bd1e-6109186d782c }
                "OU"       { $Objectguid = New-Object Guid bf967aa5-0de6-11d0-a285-00aa003049e2 }
                "Bitlocker-Read-Right" { $Objectguid = New-Object Guid 29957031-da96-488b-bc4c-6823996290b8 }
            }
        }
        else {
            $Objectguid = New-Object Guid 00000000-0000-0000-0000-000000000000
        }

        if ($Trustee -eq "Authenticated Users" -or $Trustee -eq "Utilisateurs authentifiés") {
            $SID = "S-1-5-11"
        }
        elseif ($Trustee -eq "Domain Users" -or $Trustee -eq "Utilisateurs du domaine") {
            $domainSid = (Get-ADDomain).DomainSID.Value
            $SID = "$domainSid-513"
        }
        else {
            try {
                $group = Get-ADGroup $Trustee -ErrorAction Stop
                $SID = $group.SID
            }
            catch {
                # The function runs inside a Start-Job: nothing written to the host is ever seen. The reason
                # goes to the buffer, and the exception is rethrown so the caller counts the ACE as failed.
                $script:dbgBuffer += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Trustee '$Trustee' not found - the ACE is skipped"
                throw
            }
        }
        
        Add-HADObjectPermission -Identity $TargetDN -Sid $SID -Right $Right -RightType $RightType -Inheritance $Inheritance -ObjectType $Objectguid -InheritedObjectType $inheritanceguid -Audit:$AuditSwitch

        $Result = $true
    }
    catch {
        $ErrLine = $_.InvocationInfo.ScriptLineNumber
        $ErrText = $_.InvocationInfo.Line
        if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
        $script:dbgBuffer += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        $Result = $False
    }

    #.Return result
    Return $Result

}

##################################################################
## Push-DelegationModel                                         ##
## --------------------                                         ##
## This function will push ACL on a domain                      ##
##                                                              ##
## Version: 01.00.000                                           ##
##  Author: Constantin Hager                                    ##
##################################################################
Function Push-DelegationModel {
    <#
        .SYNOPSIS
        Apply the delegation model to the domain.
        
        .DESCRIPTION
        Read <DelegationACEs> and apply permission.

        .NOTES
         Version: 
            01.00 -- contact@hardenad.net 
         
         history: 
            01.00 -- Script creation        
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

    ## Main action
    ## Import xml file with OU build requierment
    Try { 
        [xml]$xmlSkeleton = Get-Content (".\Configs\TasksSequence_HardenAD.xml") -ErrorAction Stop
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> xml skeleton file........: loaded successfully"
        $xmlLoaded = $true
    }
    Catch {
        $ErrLine = $_.InvocationInfo.ScriptLineNumber
        $ErrText = $_.InvocationInfo.Line
        if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! FAILED loading xml skeleton file "
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        $xmlLoaded = $false
    }

    ## If xml loaded, begining check and create...
    if ($xmlLoaded) {
        ## Log loop start
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> variable XmlLoaded.......: $xmlLoaded"
        
        ## Creating a variable to monitor failing tasks
        $noError = $true
        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> variable noError.........: $noError"
        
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

        ## if Everything run smoothly, let's begin.
        if ($noError) {
            ## Getting root DNS name
            $DomainRootDN = (Get-ADDomain).DistinguishedName
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Parameter DomainRootDN...: $DomainRootDN"

            ## Getting specified schema for ACL
            $xmlData = $xmlSkeleton.settings.DelegationACEs.ACL
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> .........................: xml data loaded (" + $xmlData.count + " ACL(s))"

            ## Both loops feed the same failure counter, so the verdict is computed once, after them, against
            ## the real total. $xmlData is reassigned for the SDDL loop: its count cannot serve as the yardstick.
            $ErrIdx   = 0
            $AceTotal = @($xmlSkeleton.settings.DelegationACEs.ACL).Count + @($xmlSkeleton.settings.DelegationACEs.SDDL).Count
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> .........................: $AceTotal ACE to process (ACL + SDDL)"

            ## if we got data, begining creation loop
            if ($xmlData) {

                #.Begin object creation loop
                foreach ($HADacl in $xmlData) {
                    $result = $false
                    #.Set-HardenACL writes its own diagnosis here: a called function cannot reach the local
                    # variables of its caller. The buffer is emptied right after the call, which keeps the
                    # journal in chronological order.
                    $script:dbgBuffer = @()
                    try {
                        Switch ($HADacl.InheritedObjects) {
                            "" {
                                if ($HADacl.Audit) {
                                    $result = Set-HardenACL -TargetDN        ($HADacl.TargetDN -replace "RootDN", $DomainRootDN) `
                                        -Trustee          $HADacl.Trustee `
                                        -Right            $HADacl.Right`
                                        -RightType        $HADacl.RightType`
                                        -Inheritance      $HADacl.Inheritance`
                                        -ObjectType       $HADacl.ObjectType `
                                        -AuditSwitch
                                }
                                else {
                                    $result = Set-HardenACL -TargetDN        ($HADacl.TargetDN -replace "RootDN", $DomainRootDN) `
                                        -Trustee          $HADacl.Trustee `
                                        -Right            $HADacl.Right`
                                        -RightType        $HADacl.RightType`
                                        -Inheritance      $HADacl.Inheritance`
                                        -ObjectType       $HADacl.ObjectType
                                }
                            }
                            Default {
                                if ($HADacl.Audit) {
                                    $result = Set-HardenACL -TargetDN        ($HADacl.TargetDN -replace "RootDN", $DomainRootDN) `
                                        -Trustee          $HADacl.Trustee `
                                        -Right            $HADacl.Right `
                                        -RightType        $HADacl.RightType `
                                        -Inheritance      $HADacl.Inheritance `
                                        -InheritedObjects $HADacl.InheritedObjects `
                                        -ObjectType       $HADacl.ObjectType`
                                        -AuditSwitch
                                }
                                else {
                                    $result = Set-HardenACL -TargetDN        ($HADacl.TargetDN -replace "RootDN", $DomainRootDN) `
                                        -Trustee          $HADacl.Trustee `
                                        -Right            $HADacl.Right`
                                        -RightType        $HADacl.RightType`
                                        -Inheritance      $HADacl.Inheritance`
                                        -ObjectType       $HADacl.ObjectType`
                                        -InheritedObjects $HADacl.InheritedObjects
                                        
                                }
                            }
                        }
                    }

                    catch {

                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! !!! FATAL ACL ERROR on Trustee '$($HADacl.Trustee)'"
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message.Trim())"
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Script will continue with the next ACL."
                    }
                    #.Collect what Set-HardenACL reported before stating the outcome of this ACE.
                    $dbgMess += $script:dbgBuffer
                    if ($result) {
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> +++ ACL added: TargetDN= " + ($HADacl.TargetDN -replace "RootDN", $DomainRootDN)
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--->                 Trustee= " + $HADacl.Trustee
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--->                   Right= " + $HADacl.Right
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--->               RightType= " + $HADacl.RightType
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--->             Inheritance= " + $HADacl.Inheritance
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--->        InheritedObjects= " + $HADacl.InheritedObjects
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--->              ObjectType= " + $HADacl.ObjectType
                    }
                    Else {
                        $ErrIdx++
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! !!! ACL ERROR: TargetDN= " + ($HADacl.TargetDN -replace "RootDN", $DomainRootDN)
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---!                 Trustee= " + $HADacl.Trustee
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---!                   Right= " + $HADacl.Right
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---!               RightType= " + $HADacl.RightType
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---!             Inheritance= " + $HADacl.Inheritance
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---!        InheritedObjects= " + $HADacl.InheritedObjects
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---!              ObjectType= " + $HADacl.ObjectType
                    }
                }

            }
            else {
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Warning: no ACL declared in the configuration file"
            }

            ## Getting specified schema for SDDL
            $xmlData = $xmlSkeleton.settings.DelegationACEs.SDDL
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> .........................: xml data loaded (" + $xmlData.count + " SDDL(s))"

            ## if we got data, begining creation loop
            if ($xmlData) {
                #.Begin object creation loop
                foreach ($HADacl in $xmlData) {
                    $result = $false
                    $script:dbgBuffer = @()
                    #.The loop carries its own error handler: an exception escaping here would end the task and
                    # the ACLs already applied would never be accounted for.
                    try {
                        # Custom Rights
                        $result = Set-HardenSDDL -TargetDN ($HADacl.TargetDN -replace "RootDN", $DomainRootDN) -Trustee $HADacl.Trustee -CustomAccessRule $HADacl.CustomAccessRule
                    }
                    catch {
                        $result = $false
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! FATAL SDDL ERROR on Trustee '$($HADacl.Trustee)'"
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $($_.InvocationInfo.ScriptLineNumber) [$(([string]$_.InvocationInfo.Line).Trim())] - $($_.Exception.GetType().FullName): $($_.Exception.Message.Trim())"
                        $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Script will continue with the next custom rule."
                    }
                    $dbgMess += $script:dbgBuffer

                    if ($result) {
                            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> +++ Cus. Rule: TargetDN= " + $HADacl.TargetDN
                            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--->                 Trustee= " + $HADacl.Trustee
                            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "--->                   Right= " + $HADacl.CustomAccessRule
                        }
                    Else {
                            $ErrIdx++
                            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Cus. Rule addition failed!"
                            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Cus. Rule: TargetDN= " + $HADacl.TargetDN
                            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---!                 Trustee= " + $HADacl.Trustee
                            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---!                   Right= " + $HADacl.CustomAccessRule
                        }
                }
            }
            else {
                $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Warning: no SDDL declared in the configuration file"
            }

            ## The verdict is computed once, after both loops, against the real number of ACE to process.
            ## A single failed ACE is a warning: it is the message, not the return code, that tells how many.
            ## Only a run where nothing at all could be applied deserves a failure.
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> Decision Metrics: $ErrIdx failure(s) out of $AceTotal ACE"
            if ($AceTotal -eq 0) {
                $result  = 1
                $ResMess = "No Data to deal with"
            }
            elseif ($ErrIdx -eq 0) {
                $result  = 0
                $ResMess = "no error"
            }
            elseif ($ErrIdx -ge $AceTotal) {
                $result  = 2
                $ResMess = "no ACE could be applied ($ErrIdx out of $AceTotal)"
            }
            else {
                $result  = 1
                $ResMess = "$ErrIdx out of $AceTotal ACE failed"
            }
        }
        else {
            $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! Error: could not proceed!"
            $result = 2
            $ResMess = "prerequesite failure"
        }   
    }

    ## Exit
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "---> function return RESULT: $Result"
    $dbgMess += (Get-Date -UFormat "%Y-%m-%d %T ") + "===| INIT  ROTATIVE  LOG "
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
    $DbgMess | Out-File .\Logs\Debug\$DbgFile -Append -Encoding utf8

    return (New-Object -TypeName psobject -Property @{ResultCode = $result ; ResultMesg = $ResMess ; TaskExeLog = $ResMess })
}

##################################################################
## New-ADDGuidMap                                               ##
## --------------                                               ##
## This function will return Standard Right guid map            ##
##                                                              ##
## Version: 01.00.000                                           ##
##  Author: Constantin Hager                                    ##
##################################################################
function New-ADDGuidMap
{
    <#
        .SYNOPSIS
            Creates a guid map for the delegation part
        .DESCRIPTION
            Creates a guid map for the delegation part
        .EXAMPLE
            PS C:\> New-ADDGuidMap
        .OUTPUTS
            Hashtable
        .NOTES
            Author: Constantin Hager
            Date: 06.08.2019
    #>
    $rootdse = Get-ADRootDSE
    $guidmap = @{ }
    $GuidMapParams = @{
        SearchBase = ($rootdse.SchemaNamingContext)
        LDAPFilter = "(schemaidguid=*)"
        Properties = ("lDAPDisplayName", "schemaIDGUID")
    }
    Get-ADObject @GuidMapParams | ForEach-Object { $guidmap[$_.lDAPDisplayName] = [System.GUID]$_.schemaIDGUID }
    return $guidmap
}

##################################################################
## New-ADDExtendedRightMap                                      ##
## -----------------------                                      ##
## This function will return extendedRight guid map             ##
##                                                              ##
## Version: 01.00.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
function New-ADDExtendedRightMap
{
    <#
        .SYNOPSIS
            Creates a extended rights map for the delegation part
        .DESCRIPTION
            Creates a extended rights map for the delegation part
        .EXAMPLE
            PS C:\> New-ADDExtendedRightsMap
        .NOTES
            Author: Constantin Hager
            Date: 06.08.2019
    #>
    $rootdse = Get-ADRootDSE
    $ExtendedMapParams = @{
        SearchBase = ($rootdse.ConfigurationNamingContext)
        LDAPFilter = "(&(objectclass=controlAccessRight)(rightsguid=*))"
        Properties = ("displayName", "rightsGuid")
    }
    $extendedrightsmap = @{ }
    Get-ADObject @ExtendedMapParams | ForEach-Object { $extendedrightsmap[$_.displayName] = [System.GUID]$_.rightsGuid }
    # Samba does not name these rights as Microsoft does. Their GUID is the same.
    @{
        'Reset Password'                            = '00299570-246d-11d0-a768-00aa006e0529'
        'Validated write to DNS host name'          = '72e39547-7b18-11d1-adef-00c04fd8d5cd'
        'Validated write to service principal name' = 'f3a64788-5306-11d1-a9c5-0000f80367c1'
    }.GetEnumerator() | Where-Object { -not $extendedrightsmap.ContainsKey($_.Key) } | ForEach-Object { $extendedrightsmap[$_.Key] = [System.GUID]$_.Value }
    return $extendedrightsmap
}

##################################################################
## Set-HardenSDDL                                               ##
## --------------                                               ##
## This function will push custom ACL on a target               ##
##                                                              ##
## Version: 01.00.000                                           ##
##  Author: contact@hardenad.net                                ##
##################################################################
Function Set-HardenSDDL {
    <#
        .SYNOPSIS
        Function use to setup ACL for delegation purpose - Custom Rules

        .DESCRIPTION
        This function will add custom rules to delegate fine tune rulset (ExtendRight). 
        Accepted value:
        > Computer_DomJoin: allow to join a system upon an existing computer object within the target OU.  

        .PARAMETER TargetDN
        DN of the object on whoch we put the ACL.

        .PARAMETER Trustee
        Name of the group which will be pushed in through SDDL.

        .PARAMETER CustomAccessRule
        Which delegation ruleset to apply to the TargetDN.

        .NOTES
        Version 01.00 - 2024/02/27
    #>
    param(
        [Parameter(Position = 1 , Mandatory = $true, HelpMessage = "DN of the object on which we put the ACL")]
        [ValidateNotNullOrEmpty()]
        [string]
        $TargetDN,
    
        [Parameter(Position = 2 , Mandatory = $true, HelpMessage = "Name of the group which will inherit the ACL granting")]
        [ValidateNotNullOrEmpty()]
        [string]
        $Trustee,

        [Parameter(Position = 3 , Mandatory = $true, HelpMessage = "Right(s) to give with the ACL")]
        [ValidateNotNullOrEmpty()]
        [ValidateSet("Computer_DomJoin")]
        [string]
        $CustomAccessRule
    )   

    # Everything below is inside the Try: the guid mappings, the ACL read and the trustee resolution can all
    # raise, and an exception escaping this function would end the whole task - the caller would lose the
    # count of the ACLs already applied.
    try {
        #.Guid mappings
        $GuidMap = New-ADDGuidMap
        $ExtendedRight = New-ADDExtendedRightMap

        Switch ($CustomAccessRule)
        {
            "Computer_DomJoin"
            {
                #.Convert Trustee to NT Account.
                $TrusteeSID = (Get-ADGroup $Trustee -ErrorAction Stop).SID

                #.Read all properties
                Add-HADObjectPermission -Identity $TargetDN -Sid $TrusteeSID -Right "ReadProperty,WriteProperty, GenericExecute" -RightType "Allow" -Inheritance "All"

                #.Reset password
                Add-HADObjectPermission -Identity $TargetDN -Sid $TrusteeSID -Right "ExtendedRight" -RightType "Allow" -Inheritance "Descendents" -ObjectType $ExtendedRight["reset password"] -InheritedObjectType $GuidMap["computer"]

                #.Write DNS HostName
                Add-HADObjectPermission -Identity $TargetDN -Sid $TrusteeSID -Right "ExtendedRight" -RightType "Allow" -Inheritance "Descendents" -ObjectType $ExtendedRight["Validated write to DNS host name"] -InheritedObjectType $GuidMap["computer"]

                #.Write SPN
                Add-HADObjectPermission -Identity $TargetDN -Sid $TrusteeSID -Right "ExtendedRight" -RightType "Allow" -Inheritance "Descendents" -ObjectType $ExtendedRight["Validated write to service principal name"] -InheritedObjectType $GuidMap["computer"]

                #.Write Account Restriction
                Add-HADObjectPermission -Identity $TargetDN -Sid $TrusteeSID -Right "ExtendedRight" -RightType "Allow" -Inheritance "Descendents" -ObjectType $ExtendedRight["Account Restrictions"] -InheritedObjectType $GuidMap["computer"]
            }
        }

        $Result = $true
    }
    catch {
        $ErrLine = $_.InvocationInfo.ScriptLineNumber
        $ErrText = $_.InvocationInfo.Line
        if ($null -ne $ErrText) { $ErrText = $ErrText.Trim() }
        $script:dbgBuffer += (Get-Date -UFormat "%Y-%m-%d %T ") + "---! ERROR at line $ErrLine [$ErrText] - $($_.Exception.GetType().FullName): $($_.Exception.Message)"
        $Result = $false
    }

    #.Return result
    Return $Result
}
Export-ModuleMember -Function *