function Start-HADEncryption {
    [CmdletBinding()]
    param (
        [Parameter(
        )]
        [switch]
        $Pin,
        [Parameter(
        )]
        [switch]
        $OS,
        [Parameter(
        )]
        [switch]
        $Fixed,
        [Parameter(
        )]
        [switch]
        $USB,
        [string]
        $Algorithm = "256"
    )

    [LogMessage]::Initialize("$env:SystemRoot\Logs\HardenAD\Bitlocker", "Bitlocker")
    $Log = [LogMessage]::NewLogs()

    if (!(Test-ComputerSecureChannel)) {
        $Log.Fatal("Domain is not reachable.")
    }

    $Log.Success("Domain is reachable.")

    # Detect ISO (CD)
    $MountedISOs = Get-Volume | Where-Object { $_.DriveType -eq 'CD-ROM' -and $_.Size -gt 0 }
    
    if ($MountedISOs) {
        $Log.Warning("A CD/DVD or mounted ISO is present. BitLocker hardware test will fail. Aborting script to avoid loop.")
        # Waiting 15 sec (explorer.exe need to be running to show the pop up)
        Start-Sleep -Seconds 15
        
        $PopupScript = {
            Add-Type -AssemblyName System.Windows.Forms
            [System.Windows.Forms.MessageBox]::Show(
                "BitLocker encryption cannot start because a CD, DVD, or ISO file is currently mounted on the computer.`n`nPlease eject it, then restart your computer to complete the disk encryption.", 
                "Warning - BitLocker", 
                [System.Windows.Forms.MessageBoxButtons]::OK, 
                [System.Windows.Forms.MessageBoxIcon]::Warning,
                [System.Windows.Forms.MessageBoxDefaultButton]::Button1,
                [System.Windows.Forms.MessageBoxOptions]::DefaultDesktopOnly
            )
        }
    
        Invoke-AsCurrentUser -ScriptBlock $PopupScript -NonElevatedSession | Out-Null
        exit
    }

    try {
        $BLVolumes = Test-EncryptionStatus -PIN $Pin -Algorithm $Algorithm
        $Log.Success(("{0} BitLocker volume, ready for encryption, have been found." -f $BLVolumes.Count))
    }
    catch {
        $Log.Fatal(("Unable to list BitLocker volumes: {0}." -f $_.Exception.Message))
    }

    if ($BLVolumes.Count -eq 0) {
        $Log.Info("All disks are already encrypted or in the process of being encrypted.")
        exit
    }   

    $RequiresNotify = $false

    foreach ($Volume in $BLVolumes) {
        $DriveLetter = $Volume.MountPoint.Replace(":", "")
        $FlagPath = "$env:SystemRoot\Logs\HardenAD\Bitlocker\HAD_Encrypting_$DriveLetter.flag"
        $IsWrongAlgo = ($Volume.EncryptionMethod -notmatch $Algorithm)

        if (!(Test-Path $FlagPath) -and
            $Volume.ProtectionStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeProtectionStatus]::Off -and
            $Volume.VolumeStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeStatus]::EncryptionInProgress -and
            $Volume.LockStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeLockStatus]::Unlocked) {
            
            $Log.Info(("Native OEM encryption detected for volume {0}. Sending pause/resume to unblock..." -f $Volume.MountPoint))
            
            # Workaround for stuck native default encryption
            & manage-bde.exe -pause $Volume.MountPoint | Out-Null
            Start-Sleep -Seconds 5
            & manage-bde.exe -resume $Volume.MountPoint | Out-Null
            
            $Log.Info(("Waiting for native encryption to reach 100% on {0}..." -f $Volume.MountPoint))
            
            $timeoutCount = 0
            while ((Get-BitLockerVolume -MountPoint $Volume.MountPoint).VolumeStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeStatus]::EncryptionInProgress) {
                if ($timeoutCount -ge 360) {
                    $Log.Error(("Timeout reached. Aborting." -f $Volume.MountPoint))
                    break
                }
                Start-Sleep -Seconds 10
                $timeoutCount++
            }
            
            $Log.Success(("Encryption reached 100% on {0}." -f $Volume.MountPoint))
            $Volume = Get-BitLockerVolume -MountPoint $Volume.MountPoint
        }
        
        if ($Volume.VolumeStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeStatus]::FullyEncrypted -and
            ($Volume.ProtectionStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeProtectionStatus]::Off -or $IsWrongAlgo)) {
            
            if ($IsWrongAlgo) {
                $Log.Info(("Wrong encryption algorithm ({0}) detected on volume {1}. Expected AES-{2}. Forcing decryption." -f $Volume.EncryptionMethod, $Volume.MountPoint, $Algorithm))
            } else {
                $Log.Info(("Decryption in progress for volume {0}." -f $Volume.MountPoint))
            }

            Disable-BitLocker -MountPoint $Volume.MountPoint -Confirm:$false
            $timeoutCount = 0
            while ((Get-BitLockerVolume -MountPoint $Volume.MountPoint).VolumeStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeStatus]::DecryptionInProgress) {
                if ($timeoutCount -ge 360) {
                    $Log.Error(("Timeout reached while decrypting {0}. Aborting." -f $Volume.MountPoint))
                    break
                }
                Start-Sleep -Seconds 10
                $timeoutCount++
            }
            
            $Log.Info(("Volume {0} has been fully decrypted." -f $Volume.MountPoint))
        }     

        switch (Get-DriveType $Volume) {
            ([Microsoft.BitLocker.Structures.BitLockerVolumeType]::OperatingSystem) {
                if ($OS) {
                    $Log.Info(("Starting OS encryption for {0}." -f $Volume.MountPoint))
                    $RequiresNotify = $true
                    if ($PIN) {
                        $ScriptBlock = {
                            . "$env:ProgramFiles\WindowsPowerShell\Modules\HADBitlocker\Public\Get-PIN.ps1"
                            Get-PIN
                        }
                        try {
                            $CustomPin = (Invoke-AsCurrentUser -ScriptBlock $ScriptBlock -CaptureOutput -NonElevatedSession) -match "(\d){6,}"
                            $Log.Success("The PIN has been successfully chosen.")
                        }
                        catch {
                            $Log.Fatal(("The PIN could not be defined: {0}." -f $_.Exception.Message))
                        }
                        if ($Matches[0]) {
                            $null = [HADOSDrive]::new($Volume, $Matches[0])
                        }
                        else {
                            $Log.Fatal(("No PIN detected. Exiting... {0}" -f $_.Exception.Message))
                        }
                    }
                    else {
                        $null = [HADOSDrive]::new($Volume)
                    }
                }
            }

            ([System.IO.DriveType]::Fixed) {
                if ($Fixed) {
                    # SÉCURITÉ : On vérifie que le disque OS est prêt avant de toucher aux Fixed Drives
                    $OSDrive = Get-BitLockerVolume -MountPoint $env:SystemDrive
                    if ($OSDrive.VolumeStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeStatus]::FullyEncrypted -and 
                        $OSDrive.ProtectionStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeProtectionStatus]::On) {
                        
                        $Log.Info(("Starting fixed encryption for {0}." -f $Volume.MountPoint))
                        $null = [HADFixedDrive]::new($Volume)
                    }
                    else {
                        $Log.Warning(("Delaying encryption for fixed drive {0} because OS drive ({1}) is not fully protected yet. It will be encrypted on a subsequent reboot." -f $Volume.MountPoint, $env:SystemDrive))
                    }
                }
            }

            ([System.IO.DriveType]::Removable) {
                if ($USB) {
                    $Log.Info(("Starting USB encryption for {0}." -f $Volume.MountPoint))
                    $null = [HADRemovableDrive]::new($Volume)
                }
            }
            "Unknown" {
                $Log.Info(("Do nothing."))
            }
            Default {}
        }
    }

    # POP-UP reboot
    if ($RequiresNotify) {
        $Log.Info("Active encryption triggered. Launching custom reboot prompt in user session.")
        $RebootPopupScript = {
            Add-Type -AssemblyName System.Windows.Forms
            [System.Windows.Forms.MessageBox]::Show(
                "Le chiffrement BitLocker a été initialisé ou mis à jour sur votre ordinateur.`n`nUn redémarrage est nécessaire pour finaliser la protection de vos disques.`n`nVeuillez enregistrer votre travail et redémarrer votre poste.", 
                "Sécurité - Redémarrage Requis", 
                [System.Windows.Forms.MessageBoxButtons]::OK, 
                [System.Windows.Forms.MessageBoxIcon]::Information,
                [System.Windows.Forms.MessageBoxDefaultButton]::Button1,
                [System.Windows.Forms.MessageBoxOptions]::DefaultDesktopOnly
            )
        }
        Invoke-AsCurrentUser -ScriptBlock $RebootPopupScript -NonElevatedSession | Out-Null
    }
    else {
        $Log.Info("No active encryption commands were sent during this pass. Skipping reboot notification.")
    }
}