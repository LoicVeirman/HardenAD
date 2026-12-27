function Test-EncryptionStatus {
    [CmdletBinding()]
    param (
        [Parameter()]
        [bool]
        $PIN = $false,
        
        [Parameter()]
        [string]
        $Algorithm = "256"
    )

    $Log = [LogMessage]::NewLogs()

    
    [Microsoft.BitLocker.Structures.BitLockerVolume[]] $DriveWithEncryptionNeeded = @()
    [Microsoft.BitLocker.Structures.BitLockerVolume[]] $BLVolumes = Get-BitLockerVolume

    foreach ($Volume in $BLVolumes) {
        $DriveLetter = $Volume.MountPoint.Replace(":", "")
        $FlagPath = "$env:SystemRoot\Logs\HardenAD\Bitlocker\HAD_Encrypting_$DriveLetter.flag"

        if ($Volume.VolumeStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeStatus]::FullyDecrypted) {
            
            $Log.Info(("Volume {0} is fully decrypted." -f $Volume.MountPoint))
            # Remove security flag
            if (Test-Path $FlagPath) {
                    Remove-Item -Path $FlagPath -Force
                    $Log.Info(("Orphan watermark flag removed for fully decrypted volume {0}." -f $Volume.MountPoint))
            }
            $DriveWithEncryptionNeeded += $Volume
            Continue
        }

        if (Test-Path $FlagPath) {
            # If flag : Our script is encrypting Disk
            if ($Volume.VolumeStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeStatus]::EncryptionInProgress) {
                $Log.Info(("HADBitlocker watermark found. Volume {0} is currently being encrypted by our script. Ignoring." -f $Volume.MountPoint))
                continue
            }
            elseif ($Volume.VolumeStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeStatus]::FullyEncrypted) {
                $Log.Info(("Volume {0} is fully encrypted. Removing HADBitlocker watermark flag." -f $Volume.MountPoint))
                Remove-Item -Path $FlagPath -Force
            }
        }
        else {
            # No flag  : If encryption is in progress : Native encryption (not our script)
            if ($Volume.ProtectionStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeProtectionStatus]::Off -and
                $Volume.VolumeStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeStatus]::EncryptionInProgress -and
                $Volume.LockStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeLockStatus]::Unlocked) {
                
                $Log.Info(("Native OEM encryption detected for volume {0} (No watermark found). Needs unblocking & reset." -f $Volume.MountPoint))
                $DriveWithEncryptionNeeded += $Volume
                continue
            }
        }

        # detect if Algorithm is the same as defined in args
        if ($Volume.VolumeStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeStatus]::FullyEncrypted -and
            $Volume.EncryptionMethod -notmatch $Algorithm) {
            
            $Log.Info(("Volume {0} is encrypted with {1}. Needs decryption to comply with AES-{2} policy." -f $Volume.MountPoint, $Volume.EncryptionMethod, $Algorithm))
            $DriveWithEncryptionNeeded += $Volume
            continue
        }

        if ($PIN -and 
            $Volume.VolumeType -eq [Microsoft.BitLocker.Structures.BitLockerVolumeType]::OperatingSystem -and
            ($Volume.VolumeStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeStatus]::EncryptionSuspended -or 
            $Volume.VolumeStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeStatus]::FullyEncrypted) -and 
            $Volume.KeyProtector.KeyProtectorType -notcontains "TpmPin") {
            
            $Log.Info(("Volume {0} is an OS drive encrypted but doesn't have a PIN configured." -f $Volume.MountPoint))
            $DriveWithEncryptionNeeded += $Volume
            continue
        }

        if ($Volume.VolumeStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeStatus]::FullyEncrypted -and
            $Volume.ProtectionStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeProtectionStatus]::Off) {
            
            $Log.Info(("Volume {0} is encrypted but protection is off" -f $Volume.MountPoint))
            $DriveWithEncryptionNeeded += $Volume
            continue
        }
        
        if ($Volume.VolumeType -eq [Microsoft.BitLocker.Structures.BitLockerVolumeType]::Data -and 
            $Volume.VolumeStatus -eq [Microsoft.BitLocker.Structures.BitLockerVolumeStatus]::FullyEncrypted -and 
            $Volume.AutoUnlockEnabled -eq $false) {
            
            $Log.Info(("Volume {0} is encrypted but Auto-Unlock is disabled. Needs configuration." -f $Volume.MountPoint))
            $DriveWithEncryptionNeeded += $Volume
            continue
        }
    }

    return $DriveWithEncryptionNeeded

}