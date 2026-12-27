function Get-DriveType {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [Microsoft.BitLocker.Structures.BitLockerVolume] $Volume
    )

    $Log = [LogMessage]::NewLogs()

    # Use native Bitlocker detection
    if ($Volume.VolumeType -eq [Microsoft.BitLocker.Structures.BitLockerVolumeType]::OperatingSystem) {
        return [Microsoft.BitLocker.Structures.BitLockerVolumeType]::OperatingSystem
    }
    elseif ($Volume.VolumeType -eq [Microsoft.BitLocker.Structures.BitLockerVolumeType]::Data) {
        return [System.IO.DriveType]::Fixed
    }
    elseif ($Volume.VolumeType -eq [Microsoft.BitLocker.Structures.BitLockerVolumeType]::Removable) {
        return [System.IO.DriveType]::Removable
    }
    else {
        $Log.Warning(("Volume {0} has an unrecognized VolumeType: {1}." -f $Volume.MountPoint, $Volume.VolumeType))
        return "Unknown"
    }
}