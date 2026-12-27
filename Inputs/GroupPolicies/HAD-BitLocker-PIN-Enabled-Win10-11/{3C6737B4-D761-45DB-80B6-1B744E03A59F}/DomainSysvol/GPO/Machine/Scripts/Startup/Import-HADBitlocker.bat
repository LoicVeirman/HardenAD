@Echo off


FOR /F "usebackq tokens=*" %%D IN (`powershell.exe -NoProfile -NonInteractive -Command "(Get-CimInstance Win32_ComputerSystem).Domain"`) DO SET "DOMAINFQDN=%%D"


SET "SourcePath=\\%DOMAINFQDN%\NETLOGON\HardenAD\HADBitlocker"
SET "DestPath=%ProgramFiles%\WindowsPowerShell\Modules\HADBitlocker"


robocopy.exe "%SourcePath%" "%DestPath%" /MIR /R:1 /W:3 /NP /NJH /NJS

Exit