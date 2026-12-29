#Requires -Version 7.4
##################################################################
## hmadCompat                                                   ##
## ----------                                                   ##
## Harden AD for Samba AD: PowerShell Core (Windows and Linux)  ##
## on top of the HMAD module, in place of the ActiveDirectory   ##
## and GroupPolicy modules.                                     ##
##                                                              ##
## HMAD already provides the Get-AD*, Set-AD*, *-GPO commands   ##
## under the names of Microsoft. This module only adds what is  ##
## missing from HMAD or from PowerShell Core, under the names   ##
## Harden AD calls, so that its code stays as it is.            ##
##                                                              ##
## Version: 01.00.000                                           ##
##################################################################

#region Loading
## Linux: the LDAP library asks Kerberos for the name it finds from the address of the domain controller (PTR record). Samba does
## not create the reverse zone: without this, HMAD only reads the domain controllers of /etc/hosts. $env: is not seen by the library.
if ($IsLinux) {
    if (-not ('HardenAD.Libc' -as [type])) {
        Add-Type -Namespace HardenAD -Name Libc -MemberDefinition '[DllImport("libc")] public static extern int setenv(string name, string value, int overwrite);'
    }
    $null = [HardenAD.Libc]::setenv('LDAPSASL_NOCANON', 'on', 0)
}

## HMAD is loaded for the whole session: every module and script of Harden AD calls it. It must be there before any AD
## command is called: on Windows, PowerShell would otherwise load the ActiveDirectory module of RSAT by itself.
if (-not (Get-Module -Name HMAD)) {
    if (-not (Get-Module -ListAvailable -Name HMAD)) {
        throw 'The HMAD module is missing. Install it in a folder of $env:PSModulePath (Harden Box For Samba AD Management Tools), then retry.'
    }
    Import-Module HMAD -Global -DisableNameChecking -ErrorAction Stop 6>$null
}

## Linux does not set COMPUTERNAME.
if ([String]::IsNullOrEmpty($env:COMPUTERNAME)) {
    $env:COMPUTERNAME = ([Environment]::MachineName -split '\.')[0].ToUpper()
}

## HMAD returns the functional levels as text. Harden AD orders them: same names and values as the enumerations of Microsoft.
if (-not ('HardenAD.DomainMode' -as [type])) {
    Add-Type -TypeDefinition @'
namespace HardenAD {
    public enum DomainMode {
        Windows2000Domain = 0, Windows2003InterimDomain = 1, Windows2003Domain = 2, Windows2008Domain = 3, Windows2008R2Domain = 4,
        Windows2012Domain = 5, Windows2012R2Domain = 6, Windows2016Domain = 7, Windows2025Domain = 10
    }
    public enum ForestMode {
        Windows2000Forest = 0, Windows2003InterimForest = 1, Windows2003Forest = 2, Windows2008Forest = 3, Windows2008R2Forest = 4,
        Windows2012Forest = 5, Windows2012R2Forest = 6, Windows2016Forest = 7, Windows2025Forest = 10
    }
}
'@
}

$script:HADShareStaging = @{}
$script:HADLdap         = @{}
$script:HADDomainSid    = $null
$script:HADForestSid    = $null
$script:HADDirectory    = $null
#endregion

#region System: commands that PowerShell Core no longer has
Function Get-WmiObject {
    <#
        .Synopsis
         Get-WmiObject does not exist in PowerShell Core: Get-CimInstance on Windows, the few classes Harden AD reads on Linux.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][Alias('ClassName')][String]$Class,
        [Parameter(Position = 1)][String]$Filter
    )

    if ($Class -eq 'Win32_Share' -and $Filter -match "Name\s*=\s*'([^']+)'") { return (Get-SmbShare -Name $Matches[1]) }
    if ($IsWindows) {
        if ($Filter) { return (CimCmdlets\Get-CimInstance -ClassName $Class -Filter $Filter) }
        return (CimCmdlets\Get-CimInstance -ClassName $Class)
    }
    if ($Class -ne 'Win32_OperatingSystem') { throw "The WMI class $Class does not exist on Linux." }

    $OsRelease = @{}
    if (Test-Path -LiteralPath '/etc/os-release') {
        Get-Content -LiteralPath '/etc/os-release' | Where-Object { $_ -match '^(\w+)="?([^"]*)"?$' } | ForEach-Object { $OsRelease[$Matches[1]] = $Matches[2] }
    }
    return [PSCustomObject]@{
        Name           = $OsRelease['PRETTY_NAME']
        Caption        = $OsRelease['PRETTY_NAME']
        Version        = [Environment]::OSVersion.Version.ToString()
        PSComputerName = $env:COMPUTERNAME
    }
}

if (-not $IsWindows) {
    Function Get-CimInstance {
        <#
            .Synopsis
             Get-CimInstance only exists on Windows: see Get-WmiObject.
        #>
        [CmdletBinding()]
        param(
            [Parameter(Position = 0)][String]$ClassName,
            [Parameter()][String]$Filter
        )
        return (Get-WmiObject -Class $ClassName -Filter $Filter)
    }
}

Function New-EventLog {
    <#
        .Synopsis
         New-EventLog does not exist in PowerShell Core. Nothing to declare on Linux, where syslog takes any source.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][String]$LogName,
        [Parameter(Mandatory)][String]$Source
    )
    if (-not $IsWindows) { return }
    if ([System.Diagnostics.EventLog]::SourceExists($Source)) {
        Write-Error "The '$Source' source is already registered."
        return
    }
    [System.Diagnostics.EventLog]::CreateEventSource($Source, $LogName)
}

Function Write-EventLog {
    <#
        .Synopsis
         Write-EventLog does not exist in PowerShell Core: .NET on Windows, syslog on Linux (journalctl -t <source>).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][String]$LogName,
        [Parameter(Mandatory)][String]$Source,
        [Parameter(Mandatory)][int]$EventId,
        [Parameter(Mandatory)][AllowEmptyString()][String]$Message,
        [ValidateSet('Error', 'Warning', 'Information', 'SuccessAudit', 'FailureAudit')][String]$EntryType = 'Information',
        [int]$Category = 0
    )
    if ($IsWindows) {
        [System.Diagnostics.EventLog]::WriteEntry($Source, $Message, [System.Diagnostics.EventLogEntryType]$EntryType, $EventId, $Category)
        return
    }
    $Severity = switch ($EntryType) { 'Error' { 'err' } 'FailureAudit' { 'warning' } 'Warning' { 'warning' } default { 'notice' } }
    if (Get-Command -Name logger -CommandType Application -ErrorAction Ignore) {
        # A message that cannot be written is not an error of the task which sends it.
        $PSNativeCommandUseErrorActionPreference = $false
        logger --tag $Source --priority "daemon.$Severity" -- "[$LogName] EventId=$EventId $EntryType - $($Message -replace '\s*[\r\n]+\s*', ' | ')" 2>$null
    }
}

Function Invoke-HADNative {
    <#
        .Synopsis
         Runs a command of the system and returns its output; its error is an exception.
    #>
    param(
        [Parameter(Mandatory, Position = 0)][String]$FilePath,
        [Parameter(Position = 1)][String[]]$ArgumentList
    )
    if (-not (Get-Command -Name $FilePath -CommandType Application -ErrorAction Ignore)) { throw "The command '$FilePath' is missing on this system." }
    $PSNativeCommandUseErrorActionPreference = $false
    $Output = @(& $FilePath @ArgumentList 2>&1 | ForEach-Object { [String]$_ })
    if ($LASTEXITCODE -ne 0) { throw "$FilePath failed (exit code $LASTEXITCODE): $(($Output | Select-Object -Last 5) -join ' | ')" }
    return $Output
}
#endregion

#region SYSVOL and NETLOGON
Function Invoke-HADSmbClient {
    <#
        .Synopsis
         Linux: runs smbclient on a share of the PDC emulator, with the Kerberos ticket of the session.
        .Description
         The files are written through Samba, never straight to the disk: they get the NT permissions they inherit. smbclient ends
         with 0 even when a command of the list has failed: the NT_STATUS_ messages are what tells it.
    #>
    param(
        [Parameter(Mandatory)][String]$Share,
        [Parameter(Mandatory)][String]$Command,
        [String]$LocalPath = '.',
        [String]$IgnoreStatus = '^$'
    )
    $Server = (Get-ADDomain).PDCEmulator
    Push-Location -LiteralPath $LocalPath
    try     { $Output = Invoke-HADNative smbclient @("//$Server/$Share", '--use-kerberos=required', '--command', $Command) }
    finally { Pop-Location }
    $Failure = $Output | Where-Object { $_ -match '\bNT_STATUS_\w+' -and $_ -notmatch $IgnoreStatus } | Select-Object -First 3
    if ($Failure) { throw "smbclient //$Server/$Share : $($Failure -join ' | ')" }
    return $Output
}

Function Get-SmbShare {
    <#
        .Synopsis
         Where to read and write a share of the domain controllers (SYSVOL, NETLOGON).
        .Description
         Harden AD copies its files to the local path of these shares. A Samba domain is also managed from a computer that is not a
         domain controller, hence:
         > Windows: the UNC path of the share, on the PDC emulator.
         > Linux..: a local staging folder, that Publish-HADShare then sends to the share.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][String]$Name
    )
    if ($IsWindows) { return [PSCustomObject]@{ Name = $Name ; Path = "\\$((Get-ADDomain).PDCEmulator)\$Name" } }

    if (-not $script:HADShareStaging[$Name]) {
        # Only readable by the account that runs the script.
        $Staging = "$([System.IO.Directory]::CreateTempSubdirectory('hardenad-').FullName)/$Name"
        $null    = New-Item -Path $Staging -ItemType Directory
        if ($Name -eq 'SYSVOL') {
            # The folders whose existence is tested by Harden AD.
            $Policies = "$((Get-ADDomain).DNSRoot)/Policies"
            $null = New-Item -Path "$Staging/$Policies" -ItemType Directory -Force
            if (Invoke-HADSmbClient -Share $Name -Command "ls `"$Policies/*`"" | Where-Object { $_ -match '^\s+PolicyDefinitions\s+D' }) {
                $null = New-Item -Path "$Staging/$Policies/PolicyDefinitions" -ItemType Directory -Force
            }
        }
        $script:HADShareStaging[$Name] = $Staging
    }
    return [PSCustomObject]@{ Name = $Name ; Path = $script:HADShareStaging[$Name] }
}

Function Publish-HADShare {
    <#
        .Synopsis
         Sends to the shares what has been written to the paths given by Get-SmbShare. Nothing to do on Windows (UNC path).
        .Description
         Files are added or replaced, none is deleted.
    #>
    [CmdletBinding()]
    param()
    foreach ($Name in @($script:HADShareStaging.Keys)) {
        $Staging = $script:HADShareStaging[$Name]
        try {
            if (Get-ChildItem -LiteralPath $Staging -Recurse -File -Force | Select-Object -First 1) {
                $null = Invoke-HADSmbClient -Share $Name -LocalPath $Staging -Command 'prompt OFF; recurse ON; mput *'
            }
        }
        finally {
            Remove-Item -LiteralPath (Split-Path -Path $Staging -Parent) -Recurse -Force -ErrorAction SilentlyContinue
            $script:HADShareStaging.Remove($Name)
        }
    }
}

Function Resolve-HADPath {
    <#
        .Synopsis
         Path to read a file given by its UNC path (\\domain\SYSVOL\..., \\domain\NETLOGON\...).
        .Description
         Windows: the UNC path. Linux: the local file on a Samba domain controller, else a copy fetched with smbclient.
    #>
    param(
        [Parameter(Mandatory, Position = 0)][String]$Path
    )
    if ($IsWindows -or $Path -notmatch '^[\\/]{2}[^\\/]+[\\/]([^\\/]+)[\\/](.+)$') { return $Path }
    $Share    = $Matches[1].ToLower()
    $Relative = $Matches[2] -replace '\\', '/'

    if (Get-Command -Name testparm -CommandType Application -ErrorAction Ignore) {
        $ShareRoot = testparm --suppress-prompt --section-name=$Share --parameter-name=path 2>$null | Select-Object -Last 1
        if ($ShareRoot -and (Test-Path -LiteralPath $ShareRoot)) { return "$ShareRoot/$Relative" }
    }
    $Copy = [System.IO.Directory]::CreateTempSubdirectory('hardenad-').FullName + '/' + ($Relative -split '/')[-1]
    $null = Invoke-HADSmbClient -Share $Share -Command "get `"$Relative`" `"$Copy`""
    return $Copy
}

if (-not $IsWindows) {
    Function Robocopy {
        <#
            .Synopsis
             The options of Robocopy used by Harden AD: /S, /E, /MIR (subfolders) and /XC /XN /XO (existing files are kept).
        #>
        $Source, $Target = @($args)[0, 1] | ForEach-Object { ([String]$_) -replace '\\', '/' }
        $Options = @($args | Select-Object -Skip 2)
        if (-not (Test-Path -LiteralPath $Source)) { Write-Warning "Robocopy: $Source does not exist." ; return }

        $Source  = (Resolve-Path -LiteralPath $Source).ProviderPath.TrimEnd('/')
        $Recurse = [bool]($Options | Where-Object { $_ -in '/S', '/E', '/MIR' })
        foreach ($File in (Get-ChildItem -LiteralPath $Source -File -Force -Recurse:$Recurse)) {
            $Copy = $Target.TrimEnd('/') + $File.FullName.Substring($Source.Length)
            if ('/XC' -in $Options -and (Test-Path -LiteralPath $Copy)) { continue }
            $null = New-Item -Path (Split-Path -Path $Copy -Parent) -ItemType Directory -Force
            Copy-Item -LiteralPath $File.FullName -Destination $Copy -Force -ErrorAction Stop
        }
    }
    Set-Alias -Name Robocopy.exe -Value Robocopy
}

Function Update-HADCentralStore {
    <#
        .Synopsis
         Linux: the steps of Set-GpoCentralStore, done on the server side with smbclient.
        .Description
         The current store is renamed to PolicyDefinitions-<date>, the one of Harden AD is sent, then the files only the previous store
         had (those of other products) are copied back. Returns the messages for the log.
    #>
    param(
        [Parameter(Mandatory)][String]$Source
    )
    $Policies = "$((Get-ADDomain).DNSRoot)/Policies"
    $UniqueId = Get-Date -Format yyyy-MM-dd_HHmmss
    $Previous = "PolicyDefinitions-$UniqueId"
    $Exists   = [bool](Invoke-HADSmbClient -Share SYSVOL -Command "ls `"$Policies/*`"" | Where-Object { $_ -match '^\s+PolicyDefinitions\s+D' })

    if ($Exists) {
        $null = Invoke-HADSmbClient -Share SYSVOL -Command "cd `"$Policies`"; rename PolicyDefinitions $Previous"
        "The existing central store has been renamed to $Previous"
    }
    elseif (Test-Path -LiteralPath '/usr/share/samba/admx') {
        # Once there is a central store, the consoles no longer read the local templates: those of Samba have to be in it.
        $null = Invoke-HADSmbClient -Share SYSVOL -LocalPath '/usr/share/samba/admx' -Command "prompt OFF; recurse ON; mkdir `"$Policies/PolicyDefinitions`"; cd `"$Policies/PolicyDefinitions`"; mput *"
        "The templates of Samba have been sent to $Policies/PolicyDefinitions"
    }

    $Source = (Resolve-Path -LiteralPath $Source).ProviderPath
    $null   = Invoke-HADSmbClient -Share SYSVOL -LocalPath (Split-Path -Path $Source -Parent) -Command "prompt OFF; recurse ON; cd `"$Policies`"; mput $(Split-Path -Path $Source -Leaf)"
    "$(@(Get-ChildItem -LiteralPath $Source -File -Recurse).Count) file(s) sent to $Policies/PolicyDefinitions"

    if ($Exists) {
        $Listing = @{}
        foreach ($Folder in 'PolicyDefinitions', $Previous) {
            $Listing[$Folder] = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
            $SubFolder = ''
            foreach ($Line in (Invoke-HADSmbClient -Share SYSVOL -Command "recurse ON; ls `"$Policies/$Folder/*`"")) {
                if     ($Line -match "^\\.*?\\$([regex]::Escape($Folder))(.*)$")                    { $SubFolder = $Matches[1].Trim('\') }
                elseif ($Line -match '^  (.+?)\s+([A-Z]*)\s+\d+  \w{3} \w{3}\s' -and $Matches[2] -notmatch 'D') { $null = $Listing[$Folder].Add("$SubFolder\$($Matches[1])".Trim('\')) }
            }
        }
        $Missing = @($Listing[$Previous] | Where-Object { -not $Listing['PolicyDefinitions'].Contains($_) })
        if ($Missing) {
            $Commands  = @($Missing | Where-Object { $_ -match '\\' } | ForEach-Object { ($_ -split '\\')[0] } | Sort-Object -Unique | ForEach-Object { "mkdir `"PolicyDefinitions\$_`"" })
            $Commands += $Missing | ForEach-Object { "scopy `"$Previous\$_`" `"PolicyDefinitions\$_`"" }
            # In slices: Linux limits an argument to 128 KB.
            for ($i = 0 ; $i -lt $Commands.Count ; $i += 200) {
                $null = Invoke-HADSmbClient -Share SYSVOL -Command ((@("cd `"$Policies`"") + $Commands[$i..($i + 199)]) -join '; ') -IgnoreStatus 'NT_STATUS_OBJECT_NAME_COLLISION making remote directory'
            }
        }
        "$($Missing.Count) file(s) only found in the previous store copied back"
    }

    # https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/winstoreui-conflict-with-windows-10-1151-admx-file
    $null = Invoke-HADSmbClient -Share SYSVOL -Command "recurse ON; cd `"$Policies/PolicyDefinitions`"; del winstoreui.adm*" -IgnoreStatus 'NT_STATUS_NO_SUCH_FILE'
    'winstoreui.admx/l removed from the central store, if any'
}
#endregion

#region LDAP and security descriptors
Function Use-HADLocalDC {
    <#
        .Synopsis
         The scripts started by an event must work on the domain controller which runs them, as they did with the module of
         Microsoft. Usage: $PSDefaultParameterValues = Use-HADLocalDC
        .Description
         HMAD goes to the PDC emulator by default, where the object which raised the event may not be replicated yet. On Windows,
         SYSTEM also has no rights there. On Samba, hardenad-cron.py gives the name of the domain controller.
    #>
    $Values = @{}
    $Server = $env:HARDENAD_SERVER
    if ($IsWindows) { $Server = [System.Net.Dns]::GetHostEntry([Environment]::MachineName).HostName }
    if ($Server) {
        $Values = @{ '*-AD*:Server' = $Server ; 'Set-OADUCObjectOwner:Server' = $Server ; 'Reset-HADObjectSddl:Server' = $Server }
        # For the commands called by the functions of this module.
        $script:PSDefaultParameterValues = $Values
    }
    return $Values
}

Function Get-HADLdapConnection {
    <#
        .Synopsis
         Signed LDAP connection (Kerberos), for the few attributes HMAD does not write: security descriptors.
    #>
    param(
        [String]$Server
    )
    if (-not $Server) { $Server = (Get-ADDomain).PDCEmulator }
    if (-not $script:HADLdap[$Server]) {
        Add-Type -AssemblyName System.DirectoryServices.Protocols
        $Identifier = [System.DirectoryServices.Protocols.LdapDirectoryIdentifier]::new($Server, 389, $false, $false)
        $Connection = [System.DirectoryServices.Protocols.LdapConnection]::new($Identifier)
        $Connection.AuthType = [System.DirectoryServices.Protocols.AuthType]::Negotiate
        $Connection.SessionOptions.ProtocolVersion = 3
        $Connection.SessionOptions.ReferralChasing = [System.DirectoryServices.Protocols.ReferralChasingOptions]::None
        if ($IsWindows) {
            # On Linux, the SASL layer of libldap signs and seals the Kerberos session by itself.
            $Connection.SessionOptions.Signing = $true
            $Connection.SessionOptions.Sealing = $true
        }
        $Connection.Bind()
        $script:HADLdap[$Server] = $Connection
    }
    return $script:HADLdap[$Server]
}

Function Get-HADCurrentUser {
    <#
        .Synopsis
         The running user, with the same properties as [WindowsIdentity]::GetCurrent(): Name, User (SID) and Groups (SID).
        .Description
         On Linux, the account is the one of the Kerberos ticket: its SIDs are read from the domain controller.
    #>
    if ($IsWindows) { return [System.Security.Principal.WindowsIdentity]::GetCurrent() }

    $Request  = [System.DirectoryServices.Protocols.SearchRequest]::new('', '(objectClass=*)', 'Base', [String[]]@('tokenGroups'))
    $Response = (Get-HADLdapConnection).SendRequest($Request)
    $Sids     = foreach ($Value in $Response.Entries[0].Attributes['tokenGroups'].GetValues([byte[]])) {
        $Authority = [uint64]0
        foreach ($Byte in $Value[2..7]) { $Authority = $Authority * 256 + $Byte }
        'S-{0}-{1}' -f $Value[0], ((@($Authority) + @(for ($i = 0 ; $i -lt $Value[1] ; $i++) { [BitConverter]::ToUInt32($Value, 8 + 4 * $i) })) -join '-')
    }
    # The domain controller gives the SID of the account first, then those of its groups.
    return [PSCustomObject]@{
        Name   = (Get-ADObject -Filter "objectSid -eq '$($Sids[0])'" -Properties sAMAccountName).sAMAccountName
        User   = [PSCustomObject]@{ Value = $Sids[0] }
        Groups = @($Sids | Select-Object -Skip 1 | ForEach-Object { [PSCustomObject]@{ Value = $_ } })
    }
}

Function ConvertTo-HADSidByte {
    param([Parameter(Mandatory)][String]$Sid)
    if ($Sid -notmatch '^S-1-\d+(-\d+)+$') { throw "'$Sid' is not a SID." }
    $Part      = $Sid -split '-'
    $Authority = [BitConverter]::GetBytes([uint64]$Part[2])
    [Array]::Reverse($Authority)
    $Bytes = [System.Collections.Generic.List[byte]]::new()
    $Bytes.Add(1)
    $Bytes.Add([byte]($Part.Count - 3))
    $Bytes.AddRange([byte[]]$Authority[2..7])
    foreach ($SubAuthority in $Part[3..($Part.Count - 1)]) { $Bytes.AddRange([BitConverter]::GetBytes([uint32]$SubAuthority)) }
    return , $Bytes.ToArray()
}

Function ConvertTo-HADAceByte {
    <#
        .Synopsis
         Binary form of one entry of an SDDL string: (type;flags;rights;object;inherited object;account[;condition]).
        .Description
         The classes of .NET that read SDDL only exist on Windows. The only condition supported is the one of the authentication policy
         of Harden AD: @USER.ad://ext/AuthenticationSilo == "name".
    #>
    param([Parameter(Mandatory)][String]$Ace)

    $AceType = @{ A = 0 ; D = 1 ; AU = 2 ; OA = 5 ; OD = 6 ; OU = 7 ; XA = 9 }
    $AceFlag = @{ OI = 0x1 ; CI = 0x2 ; NP = 0x4 ; IO = 0x8 ; ID = 0x10 ; SA = 0x40 ; FA = 0x80 }
    $Right   = @{
        CC = 0x1 ; DC = 0x2 ; LC = 0x4 ; SW = 0x8 ; RP = 0x10 ; WP = 0x20 ; DT = 0x40 ; LO = 0x80 ; CR = 0x100
        SD = 0x10000 ; RC = 0x20000 ; WD = 0x40000 ; WO = 0x80000 ; GA = 0x10000000 ; GX = 0x20000000 ; GW = 0x40000000 ; GR = 0x80000000L
    }

    $Part = $Ace.Trim() -replace '^\(' -replace '\)$' -split ';', 7
    if ($Part.Count -lt 6 -or $null -eq $AceType[$Part[0]]) { throw "SDDL entry not supported: $Ace" }

    [uint32]$Flags = 0
    foreach ($Token in [regex]::Matches($Part[1], '..').Value) {
        if ($null -eq $AceFlag[$Token]) { throw "SDDL flag not supported: $Token in $Ace" }
        $Flags = $Flags -bor $AceFlag[$Token]
    }
    [uint32]$Mask = 0
    if ($Part[2] -match '^0x') { $Mask = [Convert]::ToUInt32($Part[2], 16) }
    else {
        foreach ($Token in [regex]::Matches($Part[2], '..').Value) {
            if ($null -eq $Right[$Token]) { throw "SDDL right not supported: $Token in $Ace" }
            $Mask = $Mask -bor [uint32]$Right[$Token]
        }
    }

    $Body = [System.Collections.Generic.List[byte]]::new()
    $Body.AddRange([BitConverter]::GetBytes($Mask))
    if ($AceType[$Part[0]] -in 5, 6, 7) {
        $Body.AddRange([BitConverter]::GetBytes([uint32]([int][bool]$Part[3] + 2 * [int][bool]$Part[4])))
        foreach ($Guid in $Part[3, 4]) { if ($Guid) { $Body.AddRange(([Guid]$Guid).ToByteArray()) } }
    }
    $Body.AddRange([byte[]](ConvertTo-HADSidByte -Sid (Resolve-HADSddlSid -Sid $Part[5])))

    if ($Part[0] -eq 'XA') {
        if ($Part[6] -notmatch '^\(\s*@USER\.(ad://ext/AuthenticationSilo)\s*==\s*"([^"]+)"\s*\)$') { throw "SDDL condition not supported: $($Part[6])" }
        # [MS-DTYP] 2.4.4.17: 'artx', a user attribute (0xf9) and a string (0x10) in UTF-16 with their length, then == (0x80).
        $Attribute = [Text.Encoding]::Unicode.GetBytes($Matches[1])
        $Value     = [Text.Encoding]::Unicode.GetBytes($Matches[2])
        $Body.AddRange([Text.Encoding]::ASCII.GetBytes('artx'))
        $Body.Add(0xf9) ; $Body.AddRange([BitConverter]::GetBytes([uint32]$Attribute.Length)) ; $Body.AddRange($Attribute)
        $Body.Add(0x10) ; $Body.AddRange([BitConverter]::GetBytes([uint32]$Value.Length))     ; $Body.AddRange($Value)
        $Body.Add(0x80)
        while ($Body.Count % 4) { $Body.Add(0) }
    }

    $Bytes = [System.Collections.Generic.List[byte]]::new()
    $Bytes.Add([byte]$AceType[$Part[0]])
    $Bytes.Add([byte]$Flags)
    $Bytes.AddRange([BitConverter]::GetBytes([uint16]($Body.Count + 4)))
    $Bytes.AddRange($Body)
    return , $Bytes.ToArray()
}

Function Resolve-HADSddlSid {
    <#
        .Synopsis
         SID of an account of an SDDL string: a SID, or one of the two-letter names of [MS-DTYP] 2.5.1.1.
    #>
    param([Parameter(Mandatory)][String]$Sid)

    if ($Sid -match '^S-1-') { return $Sid }
    $WellKnown = @{
        WD = 'S-1-1-0'  ; CO = 'S-1-3-0'  ; CG = 'S-1-3-1'  ; OW = 'S-1-3-4'  ; NU = 'S-1-5-2'  ; IU = 'S-1-5-4' ; SU = 'S-1-5-6' ; AN = 'S-1-5-7'
        ED = 'S-1-5-9'  ; PS = 'S-1-5-10' ; AU = 'S-1-5-11' ; RC = 'S-1-5-12' ; SY = 'S-1-5-18' ; LS = 'S-1-5-19' ; NS = 'S-1-5-20'
        BA = 'S-1-5-32-544' ; BU = 'S-1-5-32-545' ; BG = 'S-1-5-32-546' ; PU = 'S-1-5-32-547' ; AO = 'S-1-5-32-548' ; SO = 'S-1-5-32-549'
        PO = 'S-1-5-32-550' ; BO = 'S-1-5-32-551' ; RE = 'S-1-5-32-552' ; RU = 'S-1-5-32-554' ; RD = 'S-1-5-32-555' ; NO = 'S-1-5-32-556'
    }
    $Domain = @{ LA = 500 ; LG = 501 ; DA = 512 ; DU = 513 ; DG = 514 ; DC = 515 ; DD = 516 ; CA = 517 ; PA = 520 ; CN = 522 ; AP = 525 ; KA = 526 ; RS = 553 }
    $Forest = @{ RO = 498 ; SA = 518 ; EA = 519 ; EK = 527 }

    if ($WellKnown[$Sid]) { return $WellKnown[$Sid] }
    if (-not $script:HADDomainSid) {
        $script:HADDomainSid = [String](Get-ADDomain).DomainSID
        $script:HADForestSid = [String](Get-ADDomain -Identity (Get-ADForest).RootDomain).DomainSID
    }
    if ($Domain[$Sid]) { return "$script:HADDomainSid-$($Domain[$Sid])" }
    if ($Forest[$Sid]) { return "$script:HADForestSid-$($Forest[$Sid])" }
    throw "SDDL account not supported: $Sid"
}

Function ConvertTo-HADAclByte {
    <#
        .Synopsis
         Binary access control list, from entries already in binary form.
    #>
    param([AllowEmptyCollection()][byte[][]]$Ace)
    $Bytes = [System.Collections.Generic.List[byte]]::new()
    $Size  = 8
    foreach ($Entry in $Ace) { $Size += $Entry.Length }
    foreach ($Value in 4, $Size, $Ace.Count, 0) { $Bytes.AddRange([BitConverter]::GetBytes([uint16]$Value)) }
    foreach ($Entry in $Ace) { $Bytes.AddRange($Entry) }
    return , $Bytes.ToArray()
}

Function ConvertTo-HADSecurityDescriptorByte {
    <#
        .Synopsis
         Binary self-relative security descriptor, from its parts.
    #>
    param([uint16]$Control, [byte[]]$Owner, [byte[]]$Group, [byte[]]$Sacl, [byte[]]$Dacl)

    if ($Sacl) { $Control = $Control -bor 0x10 }
    if ($Dacl) { $Control = $Control -bor 0x4 }
    $Body   = [System.Collections.Generic.List[byte]]::new()
    $Offset = foreach ($Part in $Owner, $Group, $Sacl, $Dacl) {
        if ($Part) { 20 + $Body.Count ; $Body.AddRange($Part) } else { 0 }
    }
    $Bytes = [System.Collections.Generic.List[byte]]::new()
    $Bytes.AddRange([byte[]](1, 0))
    $Bytes.AddRange([BitConverter]::GetBytes([uint16]($Control -bor 0x8000)))
    foreach ($Value in $Offset) { $Bytes.AddRange([BitConverter]::GetBytes([uint32]$Value)) }
    $Bytes.AddRange($Body)
    return , $Bytes.ToArray()
}

Function ConvertFrom-HADSddl {
    <#
        .Synopsis
         Binary security descriptor of an SDDL string, on Windows and Linux alike.
        .Parameter DaclOnly
         Only the permissions (D:) are kept.
    #>
    param(
        [Parameter(Mandatory)][String]$Sddl,
        [Switch]$DaclOnly
    )
    $Entries = '(?:\((?:[^()]|\([^()]*\))*\)\s*)*'
    if ($Sddl.Trim() -notmatch "^(?:O:(?<Owner>S-[\d-]+|[A-Z]{2}))?(?:G:(?<Group>S-[\d-]+|[A-Z]{2}))?(?:D:(?<DFlags>[A-Z]*)(?<Dacl>$Entries))?(?:S:(?<SFlags>[A-Z]*)(?<Sacl>$Entries))?$") {
        throw "SDDL string not supported: $Sddl"
    }
    $Found = $Matches
    $Part  = @{ Control = 0 }

    foreach ($Name in 'Owner', 'Group') {
        if ($Found[$Name] -and -not $DaclOnly) { $Part[$Name] = [byte[]](ConvertTo-HADSidByte -Sid (Resolve-HADSddlSid -Sid $Found[$Name])) }
    }
    $AclFlag = @{ DP = 0x1000 ; DAR = 0x100 ; DAI = 0x400 ; SP = 0x2000 ; SAR = 0x200 ; SAI = 0x800 }
    foreach ($Name in 'Dacl', 'Sacl') {
        if ($null -eq $Found[$Name] -or ($DaclOnly -and $Name -eq 'Sacl')) { continue }
        foreach ($Token in [regex]::Matches($Found["$($Name[0])Flags"], 'P|AR|AI').Value) { $Part.Control = $Part.Control -bor $AclFlag["$($Name[0])$Token"] }
        $Ace = [System.Collections.Generic.List[byte[]]]::new()
        foreach ($Entry in [regex]::Matches($Found[$Name], '\((?:[^()]|\([^()]*\))*\)').Value) { $Ace.Add([byte[]](ConvertTo-HADAceByte -Ace $Entry)) }
        $Part[$Name] = [byte[]](ConvertTo-HADAclByte -Ace $Ace.ToArray())
    }
    return , [byte[]](ConvertTo-HADSecurityDescriptorByte @Part)
}

Function Get-HADSdFlagsControl {
    # LDAP_SERVER_SD_FLAGS_OID: which parts of the security descriptor are read or written (4 = DACL, 8 = SACL).
    param([Parameter(Mandatory)][byte]$Part)
    return [System.DirectoryServices.Protocols.DirectoryControl]::new('1.2.840.113556.1.4.801', [byte[]](0x30, 0x03, 0x02, 0x01, $Part), $true, $true)
}

Function Set-HADSecurityDescriptor {
    <#
        .Synopsis
         Writes a part of the security descriptor of an object (4 = DACL, 8 = SACL). The others are left as they are.
    #>
    param(
        [Parameter(Mandatory)][String]$Identity,
        [Parameter(Mandatory)][byte[]]$Descriptor,
        [Parameter(Mandatory)][ValidateSet(4, 8)][int]$Part,
        [String]$Server
    )
    $Change = [System.DirectoryServices.Protocols.DirectoryAttributeModification]::new()
    $Change.Name      = 'nTSecurityDescriptor'
    $Change.Operation = [System.DirectoryServices.Protocols.DirectoryAttributeOperation]::Replace
    $null    = $Change.Add($Descriptor)
    $Request = [System.DirectoryServices.Protocols.ModifyRequest]::new()
    $Request.DistinguishedName = $Identity
    $null    = $Request.Modifications.Add($Change)
    $null    = $Request.Controls.Add((Get-HADSdFlagsControl -Part $Part))
    $null    = (Get-HADLdapConnection -Server $Server).SendRequest($Request)
}

Function Reset-HADObjectSddl {
    <#
        .Synopsis
         Replaces the permissions of an object by those of an SDDL string (the default ones of its class).
        .Description
         Stands for nTSecurityDescriptor.SetSecurityDescriptorSddlForm() followed by Set-ADObject. The domain controller adds the
         permissions inherited from the parent again.
    #>
    param(
        [Parameter(Mandatory)][String]$Identity,
        [Parameter(Mandatory)][String]$Sddl,
        [String]$Server
    )
    Set-HADSecurityDescriptor -Identity $Identity -Descriptor (ConvertFrom-HADSddl -Sddl $Sddl -DaclOnly) -Part 4 -Server $Server
}

Function Add-HADAuditRule {
    <#
        .Synopsis
         Adds an audit entry (SACL) to an object, given in SDDL: (OU;CISA;CCDC;<object>;<inherited object>;<SID>).
    #>
    param(
        [Parameter(Mandatory)][String]$Identity,
        [Parameter(Mandatory)][String]$Ace
    )
    $Request  = [System.DirectoryServices.Protocols.SearchRequest]::new($Identity, '(objectClass=*)', 'Base', [String[]]@('nTSecurityDescriptor'))
    $null     = $Request.Controls.Add((Get-HADSdFlagsControl -Part 8))
    $Response = (Get-HADLdapConnection).SendRequest($Request)
    if ($Response.Entries[0].Attributes['nTSecurityDescriptor'].Count -eq 0) { throw "The audit entries of $Identity cannot be read: the account must be an administrator of the domain." }
    $Current  = $Response.Entries[0].Attributes['nTSecurityDescriptor'].GetValues([byte[]])[0]

    # Entries already there: the new one goes first, as explicit entries come before the inherited ones.
    $New    = [byte[]](ConvertTo-HADAceByte -Ace $Ace)
    $List   = [System.Collections.Generic.List[byte[]]]::new()
    $List.Add($New)
    $Offset = [BitConverter]::ToUInt32($Current, 12)
    if ($Offset) {
        $Position = $Offset + 8
        for ($i = 0 ; $i -lt [BitConverter]::ToUInt16($Current, $Offset + 4) ; $i++) {
            $Length = [BitConverter]::ToUInt16($Current, $Position + 2)
            $Entry  = [byte[]]$Current[$Position..($Position + $Length - 1)]
            if ([Convert]::ToHexString($Entry) -eq [Convert]::ToHexString($New)) { return }
            $List.Add($Entry)
            $Position += $Length
        }
    }
    # The flags of the SACL (protected, inherited) are kept.
    $Control    = [BitConverter]::ToUInt16($Current, 2) -band 0x2a00
    $Descriptor = ConvertTo-HADSecurityDescriptorByte -Control $Control -Sacl (ConvertTo-HADAclByte -Ace $List.ToArray())
    Set-HADSecurityDescriptor -Identity $Identity -Descriptor $Descriptor -Part 8
}
#endregion

#region Objects and permissions
Function Test-HADObject {
    <#
        .Synopsis
         Tells whether an object exists, as [adsi]::Exists() does.
    #>
    param(
        [Parameter(Mandatory, Position = 0)][String]$DistinguishedName
    )
    try   { return [bool](Get-ADObject -Identity $DistinguishedName -ErrorAction Stop) }
    catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] { return $false }
}

Function Add-HADGroupMember {
    <#
        .Synopsis
         Adds to a group a member which can belong to another domain. Add-ADGroupMember of HMAD looks the members up in the domain
         of the group only: here the distinguished name is written as it is.
    #>
    param(
        [Parameter(Mandatory)]$Group,
        [Parameter(Mandatory)]$Member,
        [Parameter(Mandatory)][String]$Server,
        [PSCredential]$Credential
    )
    # With a credential, HMAD uses LDAPS: the certificate bears the name of the domain controller, not the one of the domain.
    $Target = @{ Identity = $Group.DistinguishedName ; Server = (Get-ADDomain -Server $Server).PDCEmulator ; ErrorAction = 'Stop' }
    if ($Credential) { $Target.Credential = $Credential }
    if (@((Get-ADObject @Target -Properties member).member) -contains $Member.DistinguishedName) { return }
    Set-ADObject @Target -Add @{ member = $Member.DistinguishedName }
}

Function Get-HADAccountName {
    <#
        .Synopsis
         Name of an account, from its SID.
        .Description
         Read from the directory, not translated by the computer: outside of a domain controller, a computer gives its own built-in
         groups, whose names may be in another language than those of the domain.
    #>
    param(
        [Parameter(Mandatory)][String]$Sid
    )
    # The only one Harden AD looks for that is not an account of the directory.
    if ($Sid -eq 'S-1-5-11') { return 'Authenticated Users' }

    $Domain = Get-ADDomain
    $Search = @{ Filter = "objectSid -eq '$Sid'" ; Properties = 'sAMAccountName' }
    if ($Sid -match '^S-1-5-21-' -and $Sid -notlike "$($Domain.DomainSID)-*") { $Search.Server = $Domain.Forest }
    return (Get-ADObject @Search).sAMAccountName
}

Function Add-HADObjectPermission {
    <#
        .Synopsis
         Adds a permission, or an audit entry, to an object. An entry already there is not added twice.
        .Description
         Takes the values of the .NET classes ActiveDirectoryAccessRule and ActiveDirectoryAuditRule, which only exist on Windows:
         those the configuration of Harden AD is written with.
    #>
    param(
        [Parameter(Mandatory)][String]$Identity,
        [Parameter(Mandatory)][String]$Sid,
        [Parameter(Mandatory)][String]$Right,
        [Parameter(Mandatory)][ValidateSet('Allow', 'Deny', 'Success', 'Failure')][String]$RightType,
        [ValidateSet('None', 'All', 'Descendents', 'SelfAndChildren', 'Children')][String]$Inheritance = 'None',
        [Guid]$ObjectType          = [Guid]::Empty,
        [Guid]$InheritedObjectType = [Guid]::Empty,
        [Switch]$Audit
    )
    $Rights = @($Right -split ',' | ForEach-Object { $_.Trim() } | ForEach-Object {
        switch ($_) { 'GenericExecute' { 'ReadControl', 'ListChildren' } 'ExtendedRight' { 'ControlAccess' } default { $_ } }
    })

    if ($Audit) {
        $Mask  = @{
            CreateChild  = 0x1   ; DeleteChild   = 0x2  ; ListChildren = 0x4     ; Self        = 0x8     ; ReadProperty = 0x10    ; WriteProperty = 0x20
            DeleteTree   = 0x40  ; ListObject    = 0x80 ; ControlAccess = 0x100  ; Delete      = 0x10000 ; ReadControl  = 0x20000 ; WriteDacl     = 0x40000
            WriteOwner   = 0x80000 ; GenericAll  = 0xf01ff ; GenericRead = 0x20094 ; GenericWrite = 0x20028
        }
        $Value = 0
        foreach ($Name in $Rights) {
            if (-not $Mask[$Name]) { throw "Unknown right: $Name" }
            $Value = $Value -bor $Mask[$Name]
        }
        $Flags = @{ None = '' ; All = 'CI' ; Descendents = 'CIIO' ; SelfAndChildren = 'CINP' ; Children = 'CINPIO' }[$Inheritance] + @{ Success = 'SA' ; Failure = 'FA' }[$RightType]
        $Guids = foreach ($Guid in $ObjectType, $InheritedObjectType) { if ($Guid -ne [Guid]::Empty) { "$Guid" } else { '' } }
        $Type  = if (-join $Guids) { 'OU' } else { 'AU' }
        Add-HADAuditRule -Identity $Identity -Ace ('({0};{1};0x{2:x};{3};{4};{5})' -f $Type, $Flags, $Value, $Guids[0], $Guids[1], $Sid)
        return
    }

    # What HMAD knows of the schema is read once.
    if (-not $script:HADDirectory) { $script:HADDirectory = Get-OADUCDirectory }
    $Permission = @{
        Directory = $script:HADDirectory
        Identity  = $Identity
        Principal = $Sid
        Rights    = $Rights
        Type      = $RightType
        AppliesTo = @{ None = 'This' ; All = 'ThisAndDescendants' ; Descendents = 'Descendants' ; SelfAndChildren = 'ThisAndChildren' ; Children = 'Children' }[$Inheritance]
    }
    if ($ObjectType          -ne [Guid]::Empty) { $Permission.ObjectType          = "$ObjectType" }
    if ($InheritedObjectType -ne [Guid]::Empty) { $Permission.InheritedObjectType = "$InheritedObjectType" }
    $null = Add-OADUCObjectPermission @Permission -ErrorAction Stop
}

Function New-HADPassword {
    <#
        .Synopsis
         Random password, as [System.Web.Security.Membership]::GeneratePassword(), which only exists in the .NET Framework.
    #>
    param(
        [Parameter(Mandatory)][int]$Length,
        [int]$NonAlphanumeric = 1
    )
    $Upper, $Lower, $Digit, $Symbol = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz', '0123456789', '!@#$%^&*()_-+=[{]};:>|./?'
    $Drawn  = [System.Security.Cryptography.RandomNumberGenerator]::GetString($Symbol, $NonAlphanumeric)
    # One of each, for the complexity asked by the domain.
    $Drawn += -join ($Upper, $Lower, $Digit | ForEach-Object { [System.Security.Cryptography.RandomNumberGenerator]::GetString($_, 1) })
    $Drawn += [System.Security.Cryptography.RandomNumberGenerator]::GetString($Upper + $Lower + $Digit, [Math]::Max(0, $Length - $Drawn.Length))
    return -join ($Drawn.ToCharArray() | Sort-Object { [System.Security.Cryptography.RandomNumberGenerator]::GetInt32([int]::MaxValue) })
}
#endregion

#region Domain and forest
Function Get-HADDCVersion {
    <#
        .Synopsis
         OperatingSystemVersion of a domain controller, when it is empty in the directory.
        .Description
         Samba only writes it on the domain controller which created the domain. All of them give the highest functional level they
         accept, in msDS-Behavior-Version: the same table as Samba turns it into a version of Windows.
    #>
    param(
        [Parameter(Mandatory)][String]$NTDSSettingsObjectDN
    )
    $Level = [int](Get-ADObject -Identity $NTDSSettingsObjectDN -Properties 'msDS-Behavior-Version').'msDS-Behavior-Version'
    if     ($Level -ge 10) { '10.0 (26100)' }
    elseif ($Level -ge 7)  { '10.0 (14393)' }
    elseif ($Level -eq 6)  { '6.3 (9600)' }
    elseif ($Level -eq 5)  { '6.2 (9200)' }
    elseif ($Level -eq 4)  { '6.1 (7600)' }
}

Function Invoke-HADLocalDC {
    <#
        .Synopsis
         Runs a change that Samba only accepts from its own system account, never over LDAP: as root, on the domain controller.
        .Description
         Functional levels, recycle bin and schema. Anywhere else, the error gives the command to run on the domain controller.
    #>
    param(
        [Parameter(Mandatory)][String]$FilePath,
        [Parameter(Mandatory)][String[]]$ArgumentList,
        [String]$Ldif,
        [String]$Server
    )
    if (-not $Server) { $Server = (Get-ADDomain).PDCEmulator }
    $isLocal = -not $IsWindows -and [Environment]::IsPrivilegedProcess -and ($Server -split '\.')[0] -eq $env:COMPUTERNAME
    if (-not $isLocal) {
        $Hint = if ($Ldif) { ", with this LDIF on its standard input:`n$Ldif" }
        throw "Samba only accepts this change locally. Run Harden AD as root on $Server, or run there as root: $FilePath $(($ArgumentList -replace '^.*\s.*$', "'`$0'") -join ' ')$Hint"
    }
    if (-not $Ldif) { return (Invoke-HADNative $FilePath $ArgumentList) }

    $File = [System.IO.Path]::GetTempFileName()
    try     { [System.IO.File]::WriteAllText($File, $Ldif) ; return (Invoke-HADNative $FilePath ($ArgumentList + $File)) }
    finally { Remove-Item -LiteralPath $File -Force -ErrorAction SilentlyContinue }
}

Function Get-HADSamDatabase {
    $PrivateDir = if (Get-Command -Name testparm -CommandType Application -ErrorAction Ignore) { testparm --suppress-prompt --parameter-name='private dir' 2>$null | Select-Object -Last 1 }
    if (-not $PrivateDir) { $PrivateDir = '/var/lib/samba/private' }
    return "$PrivateDir/sam.ldb"
}

Function Set-ADDomain {
    <#
        .Synopsis
         Changes attributes of the domain (-Replace).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)]$Identity,
        [Parameter(Mandatory)][Hashtable]$Replace
    )
    Set-ADObject -Identity "$($Identity.DistinguishedName)" -Replace $Replace -ErrorAction Stop
}

Function Set-ADDomainMode {
    <#
        .Synopsis
         Raises the functional level of the domain.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]$Identity,
        [Parameter(Mandatory)][HardenAD.DomainMode]$DomainMode
    )
    if ($PSCmdlet.ShouldProcess($Identity, "Raise the functional level of the domain to $DomainMode")) {
        Invoke-HADLocalDC samba-tool @('domain', 'level', 'raise', "--domain-level=$("$DomainMode" -replace 'Windows|Domain' -replace 'R2', '_R2')")
    }
}

Function Set-ADForestMode {
    <#
        .Synopsis
         Raises the functional level of the forest.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]$Identity,
        [Parameter(Mandatory)][HardenAD.ForestMode]$ForestMode
    )
    if ($PSCmdlet.ShouldProcess($Identity, "Raise the functional level of the forest to $ForestMode")) {
        Invoke-HADLocalDC samba-tool @('domain', 'level', 'raise', "--forest-level=$("$ForestMode" -replace 'Windows|Forest' -replace 'R2', '_R2')")
    }
}

Function Enable-ADOptionalFeature {
    <#
        .Synopsis
         Enables the AD Recycle Bin, the only optional feature Harden AD deals with.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, Position = 0)][ValidateSet('Recycle Bin Feature')][String]$Identity,
        [Parameter(Mandatory)][ValidateSet('ForestOrConfigurationSet')][String]$Scope,
        [Parameter(Mandatory)][String]$Target
    )
    $Partitions = "CN=Partitions,$((Get-ADRootDSE).configurationNamingContext)"
    $Ldif       = "dn:`nchangetype: modify`nadd: enableOptionalFeature`nenableOptionalFeature: ${Partitions}:766ddcd8-acd0-445e-f3b9-a7f9b6744f2a`n"
    if ($PSCmdlet.ShouldProcess($Target, "Enable $Identity")) {
        Invoke-HADLocalDC ldbmodify @('-H', (Get-HADSamDatabase)) -Ldif $Ldif
    }
}

Function Get-ADReplicationFailure {
    <#
        .Synopsis
         The replication links that are failing.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][String]$Target,
        [String]$Scope = 'Domain'
    )
    Get-ADReplicationPartnerMetadata -Target $Target -Scope $Scope -Partition * | Where-Object { $_.ConsecutiveReplicationFailures -gt 0 }
}

if (-not $IsWindows) {
    Function repadmin {
        <#
            .Synopsis
             repadmin /syncall <domain controller> <naming context>: the domain controller pulls the changes of the PDC emulator.
        #>
        $Destination, $NamingContext = @($args)[1, 2]
        $Source = (Get-ADDomain).PDCEmulator
        if ($Destination -eq $Source) { return }
        Invoke-HADNative samba-tool @('drs', 'replicate', $Destination, $Source, $NamingContext, '--use-kerberos=required')
    }
}

Function Set-HADDefaultContainer {
    <#
        .Synopsis
         Where the domain controllers create the objects without a location: what redirusr.exe and redircmp.exe do.
    #>
    param(
        [Parameter(Mandatory)][String]$Guid,
        [Parameter(Mandatory)][String]$DistinguishedName
    )
    $Domain  = Get-ADDomain
    $null    = Get-ADObject -Identity $DistinguishedName -ErrorAction Stop
    $Current = (Get-ADObject -Identity $Domain.DistinguishedName -Properties wellKnownObjects).wellKnownObjects | Where-Object { $_ -like "B:32:${Guid}:*" }
    $New     = "B:32:${Guid}:$DistinguishedName"
    if ($Current -eq $New) { return }
    Set-ADObject -Identity $Domain.DistinguishedName -Remove @{ wellKnownObjects = $Current } -Add @{ wellKnownObjects = $New } -ErrorAction Stop
}

Function redirusr { Set-HADDefaultContainer -Guid 'A9D1CA15768811D1ADED00C04FD8D5CD' -DistinguishedName $args[0] }
Function redircmp { Set-HADDefaultContainer -Guid 'AA312825768811D1ADED00C04FD8D5CD' -DistinguishedName $args[0] }
#endregion

#region Authentication policies and silos
Function Get-HADAuthNObject {
    # An authentication policy or a silo, by its filter or its identity (name, distinguished name).
    param([String]$Type, [String]$Container, [String]$Filter, [String]$Identity)

    $Base = "CN=$Container,CN=AuthN Policy Configuration,CN=Services,$((Get-ADRootDSE).configurationNamingContext)"
    if ($Identity -match '^CN=.+,') { return (Get-ADObject -Identity $Identity -Properties * -ErrorAction Stop) }
    if ($Identity) { $Filter = "Name -eq '$($Identity -replace "'", "''")'" }
    $Found = Get-ADObject -SearchBase $Base -Filter "objectClass -eq '$Type' -and ($Filter)" -Properties * -ErrorAction Stop
    if ($Identity -and -not $Found) { throw "Cannot find an object with identity: '$Identity' under: '$Base'." }
    return $Found
}

Function Get-ADAuthenticationPolicy {
    [CmdletBinding(DefaultParameterSetName = 'Filter')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Filter')][String]$Filter,
        [Parameter(Mandatory, ParameterSetName = 'Identity', Position = 0)][String]$Identity
    )
    Get-HADAuthNObject -Type 'msDS-AuthNPolicy' -Container 'AuthN Policies' @PSBoundParameters
}

Function Get-ADAuthenticationPolicySilo {
    [CmdletBinding(DefaultParameterSetName = 'Filter')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Filter')][String]$Filter,
        [Parameter(Mandatory, ParameterSetName = 'Identity', Position = 0)][String]$Identity
    )
    # Enforce: name of the property with the module of Microsoft.
    Get-HADAuthNObject -Type 'msDS-AuthNPolicySilo' -Container 'AuthN Silos' @PSBoundParameters |
        Add-Member -MemberType ScriptProperty -Name Enforce -Value { "$($this.'msDS-AuthNPolicySiloEnforced')" -eq 'True' } -Force -PassThru
}

Function New-ADAuthenticationPolicy {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][String]$Name,
        [Switch]$Enforce,
        [int]$UserTGTLifetimeMins,
        [bool]$ProtectedFromAccidentalDeletion = $true
    )
    $Attributes = @{ 'msDS-AuthNPolicyEnforced' = [bool]$Enforce }
    # In units of 100 nanoseconds.
    if ($UserTGTLifetimeMins) { $Attributes['msDS-UserTGTLifetime'] = [TimeSpan]::FromMinutes($UserTGTLifetimeMins).Ticks }
    New-ADObject -Name $Name -Type 'msDS-AuthNPolicy' -Path "CN=AuthN Policies,CN=AuthN Policy Configuration,CN=Services,$((Get-ADRootDSE).configurationNamingContext)" `
        -OtherAttributes $Attributes -ProtectedFromAccidentalDeletion $ProtectedFromAccidentalDeletion -ErrorAction Stop
}

Function Set-ADAuthenticationPolicy {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][String]$Identity,
        [Parameter(Mandatory)][String]$UserAllowedToAuthenticateFrom
    )
    $Policy = Get-ADAuthenticationPolicy -Identity $Identity
    Set-ADObject -Identity $Policy.DistinguishedName -Replace @{ 'msDS-UserAllowedToAuthenticateFrom' = [byte[]](ConvertFrom-HADSddl -Sddl $UserAllowedToAuthenticateFrom) } -ErrorAction Stop
}

Function New-ADAuthenticationPolicySilo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][String]$Name,
        [Switch]$Enforce,
        [bool]$ProtectedFromAccidentalDeletion = $true,
        [Hashtable]$OtherAttributes = @{}
    )
    New-ADObject -Name $Name -Type 'msDS-AuthNPolicySilo' -Path "CN=AuthN Silos,CN=AuthN Policy Configuration,CN=Services,$((Get-ADRootDSE).configurationNamingContext)" `
        -OtherAttributes ($OtherAttributes + @{ 'msDS-AuthNPolicySiloEnforced' = [bool]$Enforce }) -ProtectedFromAccidentalDeletion $ProtectedFromAccidentalDeletion -ErrorAction Stop
}

Function Set-ADAccountAuthenticationPolicySilo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][String]$Identity,
        [AllowNull()][AllowEmptyString()][String]$AuthenticationPolicySilo
    )
    if ($AuthenticationPolicySilo) { Set-ADObject -Identity $Identity -Replace @{ 'msDS-AssignedAuthNPolicySilo' = $AuthenticationPolicySilo } -ErrorAction Stop }
    else                           { Set-ADObject -Identity $Identity -Clear 'msDS-AssignedAuthNPolicySilo' -ErrorAction Stop }
}
#endregion

#region LAPS
Function Update-HADLapsSchema {
    <#
        .Synopsis
         Extends the schema from the LDIF files of Inputs/LocalAdminPwdSolution/SambaSchema: the attributes, then the computer class.
    #>
    param(
        [Parameter(Mandatory)][String]$Name,
        [Parameter(Mandatory)][String]$Attribute
    )
    $RootDSE = Get-ADRootDSE
    if (Get-ADObject -SearchBase $RootDSE.schemaNamingContext -Filter "lDAPDisplayName -eq '$Attribute'") { return "The schema already has $Attribute." }

    $Database = Get-HADSamDatabase
    foreach ($Step in @{ Tool = 'ldbadd' ; File = "$Name-1.ldif" }, @{ Tool = 'ldbmodify' ; File = "$Name-2.ldif" }) {
        $Ldif = (Get-Content -LiteralPath "$PSScriptRoot/../Inputs/LocalAdminPwdSolution/SambaSchema/$($Step.File)" -Raw -ErrorAction Stop) -replace '%ConfigurationDN%', $RootDSE.configurationNamingContext
        Invoke-HADLocalDC $Step.Tool @('-H', $Database, '--option=dsdb:schema update allowed=true') -Ldif $Ldif -Server (Get-ADForest).SchemaMaster
    }
}

Function Update-AdmPwdADSchema {
    <#
        .Synopsis
         Extends the schema for the legacy LAPS (ms-Mcs-AdmPwd).
    #>
    [CmdletBinding()]
    param()
    Update-HADLapsSchema -Name 'legacy-laps' -Attribute 'ms-Mcs-AdmPwd'
}

Function Update-LapsADSchema {
    <#
        .Synopsis
         Extends the schema for Windows LAPS (msLAPS-*).
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param()
    if ($PSCmdlet.ShouldProcess((Get-ADForest).SchemaMaster, 'Extend the schema for Windows LAPS')) {
        Update-HADLapsSchema -Name 'windows-laps' -Attribute 'msLAPS-Password'
    }
}

Function Add-HADLapsPermission {
    # Permission on attributes of the computers below an OU.
    param([String]$Identity, [String[]]$Principal, [String[]]$Attribute, [String[]]$Rights)
    foreach ($Account in $Principal) {
        foreach ($Name in $Attribute) {
            Add-OADUCObjectPermission -Identity $Identity -Principal $Account -Rights $Rights -ObjectType $Name -AppliesTo Descendants -InheritedObjectType computer -ErrorAction Stop
        }
    }
}

## Legacy LAPS: same permissions as the AdmPwd.PS module.
Function Set-AdmPwdComputerSelfPermission {
    [CmdletBinding()]
    param([Parameter(Mandatory)][Alias('Identity')][String]$OrgUnit)
    Add-HADLapsPermission -Identity $OrgUnit -Principal 'S-1-5-10' -Attribute 'ms-Mcs-AdmPwdExpirationTime' -Rights ReadProperty, WriteProperty
    Add-HADLapsPermission -Identity $OrgUnit -Principal 'S-1-5-10' -Attribute 'ms-Mcs-AdmPwd'               -Rights WriteProperty
}

Function Set-AdmPwdReadPasswordPermission {
    [CmdletBinding()]
    param([Parameter(Mandatory)][Alias('OrgUnit')][String]$Identity, [Parameter(Mandatory)][String[]]$AllowedPrincipals)
    Add-HADLapsPermission -Identity $Identity -Principal $AllowedPrincipals -Attribute 'ms-Mcs-AdmPwdExpirationTime' -Rights ReadProperty
    Add-HADLapsPermission -Identity $Identity -Principal $AllowedPrincipals -Attribute 'ms-Mcs-AdmPwd'               -Rights ReadProperty, ControlAccess
}

Function Set-AdmPwdResetPasswordPermission {
    [CmdletBinding()]
    param([Parameter(Mandatory)][Alias('OrgUnit')][String]$Identity, [Parameter(Mandatory)][String[]]$AllowedPrincipals)
    Add-HADLapsPermission -Identity $Identity -Principal $AllowedPrincipals -Attribute 'ms-Mcs-AdmPwdExpirationTime' -Rights ReadProperty, WriteProperty
}

## Windows LAPS: same permissions as the LAPS module. ms-LAPS-Encrypted-Password-Attributes is the property set of the encrypted attributes.
Function Set-LapsADComputerSelfPermission {
    [CmdletBinding()]
    param([Parameter(Mandatory)][String]$Identity)
    Add-HADLapsPermission -Identity $Identity -Principal 'S-1-5-10' -Attribute 'msLAPS-PasswordExpirationTime' -Rights ReadProperty, WriteProperty
    # These attributes are confidential: without ControlAccess, the computer cannot read its own password history back.
    Add-HADLapsPermission -Identity $Identity -Principal 'S-1-5-10' -Attribute 'ms-LAPS-Encrypted-Password-Attributes' -Rights ReadProperty, WriteProperty, ControlAccess
    Add-HADLapsPermission -Identity $Identity -Principal 'S-1-5-10' -Attribute 'msLAPS-Password' -Rights WriteProperty
}

Function Set-LapsADReadPasswordPermission {
    [CmdletBinding()]
    param([Parameter(Mandatory)][String]$Identity, [Parameter(Mandatory)][String[]]$AllowedPrincipals)
    Add-HADLapsPermission -Identity $Identity -Principal $AllowedPrincipals -Attribute 'msLAPS-PasswordExpirationTime' -Rights ReadProperty
    Add-HADLapsPermission -Identity $Identity -Principal $AllowedPrincipals -Attribute 'msLAPS-Password', 'ms-LAPS-Encrypted-Password-Attributes' -Rights ReadProperty, ControlAccess
}

Function Set-LapsADResetPasswordPermission {
    [CmdletBinding()]
    param([Parameter(Mandatory)][String]$Identity, [Parameter(Mandatory)][String[]]$AllowedPrincipals)
    Add-HADLapsPermission -Identity $Identity -Principal $AllowedPrincipals -Attribute 'msLAPS-PasswordExpirationTime' -Rights ReadProperty, WriteProperty
}
#endregion

#region KeePass
Function Import-HADKeePass {
    <#
        .Synopsis
         Loads KeePass.exe (.NET Framework) in PowerShell Core.
        .Description
         KeePassLib refers to two assemblies of the .NET Framework that .NET no longer has: System.Security (ProtectedMemory) and, on
         Linux, System.Windows.Forms. They are replaced by the few members it calls. It does without ProtectedMemory by itself.
    #>
    param(
        [Parameter(Mandatory)][String]$Path
    )
    if ('KeePassLib.PwDatabase' -as [type]) { return }

    $Source = @{
        'System.Security' = 'namespace System.Security.Cryptography {
            public enum MemoryProtectionScope { SameProcess, CrossProcess, SameLogon }
            public static class ProtectedMemory {
                public static void Protect(byte[] data, MemoryProtectionScope scope)   { throw new System.PlatformNotSupportedException(); }
                public static void Unprotect(byte[] data, MemoryProtectionScope scope) { throw new System.PlatformNotSupportedException(); }
            } }'
    }
    if (-not $IsWindows) {
        $Source['System.Windows.Forms'] = 'namespace System.Windows.Forms {
            public static class Application { public static void DoEvents() { } }
            public sealed class Cursor      { public static System.Drawing.Point Position { get { return System.Drawing.Point.Empty; } } } }'
    }

    # PowerShell only looks for types in the load contexts that have this very name.
    $Context = Add-Type -PassThru -TypeDefinition @'
using System.Collections.Generic; using System.IO; using System.Reflection;
namespace System.Runtime.Loader {
    public sealed class IndividualAssemblyLoadContext : AssemblyLoadContext {
        readonly IDictionary<string, byte[]> replaced;
        public IndividualAssemblyLoadContext(IDictionary<string, byte[]> replaced) : base("KeePass") { this.replaced = replaced; }
        protected override Assembly Load(AssemblyName name) {
            return replaced.ContainsKey(name.Name) ? LoadFromStream(new MemoryStream(replaced[name.Name])) : null;
        }
    }
}
'@
    # Compiled here rather than with Add-Type, which does not let the name of the assembly be chosen.
    $References = [Microsoft.CodeAnalysis.MetadataReference[]]@(
        [object].Assembly.Location, [System.Drawing.Point].Assembly.Location, [System.Reflection.Assembly]::Load('System.Runtime').Location |
            ForEach-Object { [Microsoft.CodeAnalysis.MetadataReference]::CreateFromFile($_) }
    )
    $Library  = [Microsoft.CodeAnalysis.CSharp.CSharpCompilationOptions]::new([Microsoft.CodeAnalysis.OutputKind]::DynamicallyLinkedLibrary)
    $Replaced = [System.Collections.Generic.Dictionary[String, byte[]]]::new()
    foreach ($Name in $Source.Keys) {
        $Tree   = [Microsoft.CodeAnalysis.CSharp.CSharpSyntaxTree]::ParseText($Source[$Name])
        $Stream = [System.IO.MemoryStream]::new()
        $Result = [Microsoft.CodeAnalysis.CSharp.CSharpCompilation]::Create($Name, [Microsoft.CodeAnalysis.SyntaxTree[]]@($Tree), $References, $Library).Emit($Stream)
        if (-not $Result.Success) { throw "KeePass: $($Result.Diagnostics -join ' | ')" }
        $Replaced[$Name] = $Stream.ToArray()
    }

    $Path    = (Resolve-Path -LiteralPath ($Path -replace '\\', [System.IO.Path]::DirectorySeparatorChar)).ProviderPath
    $Loader  = [Activator]::CreateInstance($Context, [object[]]@(, $Replaced))
    $KeePass = $Loader.LoadFromAssemblyPath([System.IO.Path]::Combine($Path, 'KeePass.exe'))
    $null    = $Loader.LoadFromAssemblyPath([System.IO.Path]::Combine($Path, 'KeePass.XmlSerializers.dll'))
    if (-not $IsWindows) {
        # KeePassLib would otherwise find out the platform with a process it starts through System.Windows.Forms.
        $KeePass.GetType('KeePassLib.Native.NativeLib').GetField('m_platID', 'NonPublic,Static').SetValue($null, [PlatformID]::Unix)
    }
}
#endregion

Export-ModuleMember -Function * -Alias *
