<#
    .SYNOPSIS
    Dynamic computer account generator for the HardenAD environment.

    .DESCRIPTION
    Reads the topology directly from the TaskSequence XML file and populates
    the production OUs (Servers and Workstations) with randomly generated 
    machine accounts.
#>

[CmdletBinding(SupportsShouldProcess=$true)]
param (
    [Parameter(HelpMessage="Number of computer accounts to generate")]
    [int]$ComputerCount = 100,

    [Parameter(HelpMessage="Path to the HardenAD TaskSequence XML file")]
    [string]$XmlPath = "..\..\Configs\TasksSequence_HardenAD.xml"
)

# HMAD, and what PowerShell Core does not have.
if (-not (Get-Module -Name hmadCompat)) { Import-Module "$PSScriptRoot/../../Modules/hmadCompat.psm1" }

Write-Host "======================================================" -ForegroundColor Cyan
Write-Host "   HardenAD Computer Generator (Auto-Topology)        " -ForegroundColor Cyan
Write-Host "======================================================" -ForegroundColor Cyan

if (-not (Test-Path $XmlPath)) {
    Write-Error "XML file not found at path: $XmlPath"
    exit
}

# Load Xml file
[xml]$xml = Get-Content $XmlPath -Encoding UTF8
$DomainDN = (Get-ADDomain).DistinguishedName

function Get-Translation($Key) {
    $node = $xml.Settings.Translation.wellKnownID | Where-Object { $_.TranslateFrom -eq $Key }
    if ($node) { return $node.TranslateTo }
    return $null
}

# Harden Topology Retrieval
$Prod_T0  = Get-Translation "%OU-Production-T0%"
$Prod_T1  = Get-Translation "%OU-Production-T1%"
$Prod_T2  = Get-Translation "%OU-Production-T2%"
$Prod_T1L = Get-Translation "%OU-Production-T1L%"
$Prod_T2L = Get-Translation "%OU-Production-T2L%"

$OU_Srv   = Get-Translation "%OU-ADM-Servers%"
if (-not $OU_Srv) { $OU_Srv = "Servers" }
$OU_Wks   = Get-Translation "%OU-ADM-Workstations%"
if (-not $OU_Wks) { $OU_Wks = "Workstations" }

$TopoT12 = if ($Prod_T1 -eq $Prod_T2) { "Combined ($Prod_T1)" } else { "Separated ($Prod_T1 and $Prod_T2)" }
$TopoTL  = if ($Prod_T1L -eq $Prod_T2L) { "Combined ($Prod_T1L)" } else { "Separated ($Prod_T1L and $Prod_T2L)" }

Write-Host "[INFO] XML configuration loaded: $XmlPath" -ForegroundColor Green
Write-Host "       -> T1/T2 Topology : $TopoT12" -ForegroundColor DarkGray
Write-Host "       -> Legacy Topology: $TopoTL" -ForegroundColor DarkGray
Write-Host ""

# OS lists
$ModernServers = @(
    @{ Name="Windows Server 2016 Datacenter"; Version="10.0 (14393)"; Tag="WS16" },
    @{ Name="Windows Server 2019 Standard";   Version="10.0 (17763)"; Tag="WS19" },
    @{ Name="Windows Server 2022 Standard";   Version="10.0 (20348)"; Tag="WS22" }
)

$LegacyServers = @(
    @{ Name="Windows Server 2008 R2 Standard"; Version="6.1 (7601)"; Tag="WS08" },
    @{ Name="Windows Server 2012 R2 Standard"; Version="6.3 (9600)"; Tag="WS12" }
)

$ModernClients = @(
    @{ Name="Windows 10 Pro"; Version="10.0 (19045)"; Tag="W10" },
    @{ Name="Windows 11 Pro"; Version="10.0 (26100)"; Tag="W11" }
)

$LegacyClients = @(
    @{ Name="Windows 7 Professional"; Version="6.1 (7601)"; Tag="W7" },
    @{ Name="Windows 8.1 Pro";        Version="6.3 (9600)"; Tag="W8" }
)

# Targeting Rules Creation based on Tiers
$Targets = @()

if ($Prod_T0)  { $Targets += @{ Path="OU=$OU_Srv,OU=$Prod_T0,$DomainDN"; OsList=$ModernServers; Prefix="T0S" } }
if ($Prod_T0)  { $Targets += @{ Path="OU=$OU_Wks,OU=$Prod_T0,$DomainDN"; OsList=$ModernClients; Prefix="T0W" } }

if ($Prod_T1)  { $Targets += @{ Path="OU=$OU_Srv,OU=$Prod_T1,$DomainDN"; OsList=$ModernServers; Prefix="T1S" } }
if ($Prod_T2)  { $Targets += @{ Path="OU=$OU_Wks,OU=$Prod_T2,$DomainDN"; OsList=$ModernClients; Prefix="T2W" } }

if ($Prod_T1L) { $Targets += @{ Path="OU=$OU_Srv,OU=$Prod_T1L,$DomainDN"; OsList=$LegacyServers; Prefix="T1LS" } }
if ($Prod_T2L) { $Targets += @{ Path="OU=$OU_Wks,OU=$Prod_T2L,$DomainDN"; OsList=$LegacyClients; Prefix="T2LW" } }

Write-Host "[INFO] $($Targets.Count) target OUs mapped. Starting generation..." -ForegroundColor Green
$Counters = @{ Success = 0; Failed = 0; Ignored = 0 }
$MockDescription = "Auto-generated HardenAD mock object"

# Generatae accounts
for ($i = 1; $i -le $ComputerCount; $i++) {
    
    $Target = Get-Random -InputObject $Targets
    $RndOS  = Get-Random -InputObject $Target.OsList
    $RndNum = Get-Random -Minimum 1000 -Maximum 9999
    
    $ComputerName = "HAD$($Target.Prefix)$($RndOS.Tag)$RndNum"  # 15 characters at most
    $TargetOUPath = $Target.Path

    if (Get-ADOrganizationalUnit -Filter { DistinguishedName -eq $TargetOUPath } -ErrorAction SilentlyContinue) {
        
        try {
            if ($PSCmdlet.ShouldProcess("OU: $(($TargetOUPath -split ',')[0..1] -join ',')", "Create Computer: $ComputerName (OS: $($RndOS.Name))")) {
                
                New-ADComputer -Name $ComputerName `
                               -SamAccountName "$ComputerName$" `
                               -Path $TargetOUPath `
                               -Enabled $true `
                               -Description $MockDescription `
                               -OperatingSystem $RndOS.Name `
                               -OperatingSystemVersion $RndOS.Version

                Write-Host "[+] Created : " -ForegroundColor Green -NoNewline
                Write-Host $ComputerName.PadRight(16) -ForegroundColor White -NoNewline
                Write-Host " | OS: $($RndOS.Name.PadRight(32))" -ForegroundColor DarkGray -NoNewline
                Write-Host " | Target: $(($TargetOUPath -split ',')[0..1] -join ',')" -ForegroundColor DarkYellow
                $Counters.Success++
            }
        }
        catch {
            Write-Host "[-] Failed  : Cannot create $ComputerName ($($_.Exception.Message))" -ForegroundColor Red
            $Counters.Failed++
        }
    }
    else {
        Write-Host "[!] Ignored : The OU defined in XML does not exist in AD ($TargetOUPath)" -ForegroundColor DarkRed
        $Counters.Ignored++
    }
}

Write-Host "======================================================" -ForegroundColor Cyan
Write-Host "Done! Success: $($Counters.Success) | Failed: $($Counters.Failed) | Ignored: $($Counters.Ignored)" -ForegroundColor Cyan