<p align="left">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://hardenad.net/wp-content/uploads/2025/11/Logo-HARDEN-AD-RVB@4x-texte-Blanc.png">
  <source media="(prefers-color-scheme: light)" srcset="https://hardenad.net/wp-content/uploads/2025/11/Logo-HARDEN-AD-RVB@4x.png">
  <img src="https://github.com/LoicVeirman/HardenAD/blob/main/Logo_hardenad.png" lign="center"/>
</picture>

This is the version **2.10** of the Hardening Active Directory project by then Harden Community: the first one that also runs on **Samba AD**. Please refer to the [changelog](Changelog.md) to review the change.

# Special Thanks
A big-Up to **Hugo SANCHEZ**, who worked a lot on this release to deliver a powerfull and efficient edition. Keep-on dude!  


# 🔐 Overview
HardenAD is an open-source toolkit designed to help system and security administrators strengthen the security of Microsoft Active Directory environments. It provides automated checks, actionable recommendations, and remediation scripts to reduce the attack surface and enforce best practices. 

# 🚀 Features
✅ Automated detection of common AD misconfigurations  
📋 Recommendations based on CIS Benchmarks and Microsoft Security Guidelines  
🛠️ Scripts for remediation and hardening  
📊 Reporting to track security improvements over time  
🔌 Modular design for easy customization and extension  

# 👥 Target Audience  
This project is intended for:
* IT administrators managing AD infrastructures  
* Security teams conducting internal audits  
* Penetration testers and red teamers assessing AD environments  
* Anyone looking to improve AD resilience against cyber threats  

# 🎯 Why HardenAD?
Active Directory is a core component of most enterprise networks. Misconfigurations or weak security practices can lead to privilege escalation and full domain compromise. HardenAD helps you proactively secure your AD before attackers exploit its weaknesses by setting a Tier Modeling delegation principle - historically known as ESAE (Enhanced Security Administrative Environment).

# 📦 Getting Started
Since version 2.10, Harden AD needs **PowerShell 7.4 or later** (`pwsh`) and the [**HMAD**](https://github.com/HardenSamba/Harden-Box-For-Samba-AD-Management-Tools) module on every domain, Windows AD included: see the [requirements](#requirements). Running from Windows is not tested yet with this version.

Download the latest stable edition from this page. Unpack on your PDC __to the root of your target drive__ - this is mandatory to avoid corruption with GPO backup folders on unzip. Once done, unblock all files before running the script:  

``PS:> Get-ChildItem c:\HAD -recurse | unblock-file``

Check the documentation for usage instructions and examples.

# 🐧 Samba AD
Version 2.10 also hardens **Samba AD** domains. It relies on the [**HMAD**](https://github.com/HardenSamba/Harden-Box-For-Samba-AD-Management-Tools) module and on **PowerShell Core** instead of the `ActiveDirectory` and `GroupPolicy` modules, and runs from Windows or Linux.

## Requirements
| Where | What |
| --- | --- |
| Computer that runs Harden AD | PowerShell 7.4 or later and the HMAD module; on Linux: `smbclient` and a Kerberos ticket of a domain and schema administrator (`kinit`) |
| Samba domain controllers | PowerShell 7.4, HMAD **installed for all users** (`/usr/local/share/powershell/Modules`), `cron`, `python3` and Samba 4.20 or later; `apply group policies = yes` in the `[global]` section of `smb.conf` |
| Windows domain controllers, if any | PowerShell 7.4 and HMAD, installed for all users |

On Linux, no reverse DNS zone is needed: Harden AD sets `LDAPSASL_NOCANON=on` for its own session. Start it in a new `pwsh` session, as below: the setting is ignored once HMAD has connected to a domain controller. To use HMAD outside Harden AD without a reverse zone, add `SASL_NOCANON on` to `ldap.conf`.

## Running it
```powershell
pwsh ./HardenAD.ps1 -EnableTask All
pwsh ./HardenAD.ps1
```
Samba only accepts functional levels, the AD Recycle Bin and the LAPS schema extension **locally**: run Harden AD **as root on the domain controller** that holds the PDC emulator role. The two LAPS tasks run on the schema master, if it is another domain controller. From another computer, the functional level and Recycle Bin tasks stop and give the command to run; the LAPS tasks only report a missing prerequisite.

**Domain already hardened by version 2.9.9 or earlier**: the default OU model has changed (one administration OU per tier, `Harden_T1` and `Harden_T2` instead of `Harden_T12`). Do not run the 2.10 sequence as it is on such a domain: it creates a second OU tree, links the existing GPOs to it, and the job that manages the local administrators groups empties the `L-S_LocalAdmins_*` and `L-S_LocalRDU_*` groups that it moves from the old OUs. First adapt `Configs/TasksSequence_HardenAD.xml` to your OU tree, and test it on a copy of the domain.

Harden AD does not import again a GPO that exists. If the domain has Windows domain controllers, delete the `HAD-TS-*` GPOs before you run the adapted sequence: they will be created again with tasks that call `pwsh.exe`.

## CRON jobs
On Samba domain controllers, the `HAD-CRON-*` GPOs replace the GPOs that create Windows scheduled tasks (see the table in the [changelog](Changelog.md)).
They are active **as soon as they are deployed**: Samba reads its GPOs every 90 to 120 minutes and writes their lines to `/etc/cron.d/gp_*`. To do it at once, run `samba-gpupdate --force` on each domain controller.

Before each job, `hardenad-cron.py` checks that the computer is a Samba domain controller and, for the jobs reserved for it, that it holds the **PDC emulator** role; otherwise the job does nothing. Keep these GPOs linked to the OU `Domain Controllers` only. Their `..._APPLY` and `..._DENY` groups have no effect on Samba.

To stop the jobs of a GPO, disable its link, then run `samba-gpupdate --force` on each Samba domain controller: until the next refresh, they keep running. To start them again, enable the link and run the same command: the normal refresh ignores a GPO that has not changed. What was created or moved during a stop of more than one day is not handled.

**Before you deploy**, check `Inputs/NetLogon/HAD_TS-PDC_Flush-admin-groups/Config/Config.xml`: if the PDC emulator is a Samba domain controller, `flush-admin-groups` empties the groups listed there every day at 11 pm, from the first evening.

| Jobs | Where they run |
| --- | --- |
| `set-local-admins`, `set-silo` (users and computers), `reset-computer-sddl` | **Every** Samba domain controller, for the objects created, changed or moved on that domain controller, like the original Windows event. `set-local-admins` starts in turn, 45 seconds after the previous domain controller, so that the same group is not created twice |
| `clear-local-admins`, `fix-local-admins`, `fix-silo`, `flush-admin-groups` | The **PDC emulator** only: the launcher checks this role, because Samba ignores WMI filters and preference targeting |
| `powershell-logs`, `smb1-audit` | Every Samba domain controller |

- The scripts are read from the **local** NETLOGON: if you have several Samba domain controllers, replicate their SYSVOL (Samba does not do it).
- The PowerShell scripts run with a temporary Kerberos ticket of the built-in Administrator account (RID 500). To use another account, set `HARDENAD_ACCOUNT=<account>` in `/etc/default/hardenad`. Samba gets this ticket with RC4: the account must not be a member of `Protected Users`, and must still have an RC4 key (`nt hash store` left at its default value in `smb.conf`). The ticket is always asked to the domain controller that runs the job, never to a Windows one.
- Logs: `journalctl -t hardenad-cron`, `/var/lib/hardenad` (script logs), `/var/log/hardenad` (PowerShell transcripts, SMBv1 sessions).

## Limits
- Tested from Linux, on Samba 4.25 domain controllers, and in a forest with two Samba 4.25 domain controllers and a Windows Server 2022 one as PDC emulator. Not tested yet: running from Windows, the scheduled tasks on the Windows domain controller of such a forest, forests with several domains, Windows LAPS clients.
- CRON does not react to security log events: new objects are looked for every 5 minutes, and the SMBv1 audit is a snapshot taken every minute.
- Samba cannot read GPOs that configure a Windows service. `HAD-Print-Spooler-Disabled`, linked to the domain root, makes `samba-gpupdate` show `Failed to apply extension System Access` and `Kerberos Policy`: the password policy and the Kerberos policy of the GPOs read after this one are ignored on its domain controllers. The cron jobs are not concerned. Set these policies with `samba-tool domain passwordsettings`, or link this GPO to OUs that hold no Samba domain controller.
- Samba does not apply WMI filters and does not encrypt Windows LAPS passwords.
- Forest with several domains: groups are added across domains over LDAPS. The computer must trust the certificate of the domain controllers.
- GPMC shows the CRON jobs as "Extra Registry Settings": they have no administrative template.
- BitLocker, `Invoke-HardenADGPO` and `Invoke-HardenADGUI` remain Windows only.

# 📚 Documentation
Detailed documentation is available in the docs/ folder. It includes:  
* Setup instructions
* Module descriptions
* Example use cases
* Contribution guidelines

The official documentation is present on the community website (https://hardenad.net).

# ?? Need Help
Use the Discussion tab or the Issue tab to ask directly the author some explanation!  

# 🤝 Contributing
We welcome contributions! Feel free to submit issues, feature requests, or pull requests. See CONTRIBUTING.md for more details.

# 📄 License
This project is licensed under the GNU GPL3 License. See LICENSE for more information.
