# 👷 Changelog
## 🗒 Date (27-12-2026) - Version 2.10 - Samba AD
### 💾 Release
La version 2.10 remplace la version publique 2.9.9 ([notes de la 2.9.9](Documentations/Changelog/2.9.9%20Change%20resume.md)). Harden AD s'exécute sur un domaine **Samba AD**, depuis **Windows ou Linux**, avec **PowerShell Core** et le module **HMAD** à la place des modules `ActiveDirectory` et `GroupPolicy`. Prérequis et limites : voir le [README](README.md).

### 📚 Ajouts et changements
1.  ***Module `hmadCompat.psm1`*** : HMAD reprend les noms de commandes de Microsoft. Ce module ajoute ce qui manque à HMAD ou à PowerShell Core (`Get-WmiObject`, `Write-EventLog`, `Robocopy`, LAPS, silos...) sous les noms déjà utilisés par Harden AD, ce qui limite les changements dans le reste du code.

2.  ***6 nouvelles GPO pour les contrôleurs de domaine Samba*** : elles créent des tâches **CRON**, équivalentes aux tâches planifiées Windows. Toutes appellent `NETLOGON\HardenAD\HAD-CRON\hardenad-cron.py`, qui exécute les mêmes scripts PowerShell que les tâches Windows ; seuls la purge des transcriptions et l'audit SMBv1 sont réécrits en Python. Les tâches sont actives **dès le déploiement** : le lanceur vérifie seulement que la machine est un contrôleur de domaine Samba et, pour les tâches réservées au PDC, qu'elle a ce rôle. Les groupes `..._APPLY` et `..._DENY` de ces GPO n'ont pas d'effet sur Samba. Comme sous Windows, les tâches `Set-*` et `Reset-*` tournent sur chaque contrôleur de domaine, les tâches `Fix-*`, `Clear-*` et `Flush` sur l'émulateur PDC seulement.

    | GPO Samba | GPO Windows équivalente | Planification | Contrôleurs |
    | --- | --- | --- | --- |
    | `HAD-CRON-Local-admins-groups` | `HAD-TS-Local-admins-groups` | Toutes les 5 minutes (nouveautés), chaque heure du lundi 6 h au mardi 5 h (nettoyage), lundi 6 h (réparation) | Tous (nouveautés), PDC (nettoyage, réparation) |
    | `HAD-CRON-PDC-Flush-admin-groups` | `HAD-TS-PDC-Flush-admin-groups` | Chaque jour à 23 h | PDC |
    | `HAD-CRON-Reset-Computer-Sddl` | `HAD-TS-Reset-Computer-Sddl` | Toutes les 5 minutes | Tous |
    | `HAD-CRON-Silo-Tier0` | `HAD-TS-Silo-Tier0` | Toutes les 5 minutes (nouveautés), chaque jour à 23 h (réparation) | Tous (nouveautés), PDC (réparation) |
    | `HAD-CRON-PowerShell-Logs` | `HAD-PowerShell-Logs` | Lundi à 19 h 15 | Tous |
    | `HAD-CRON-SMB1-Audit` | `HAD-SMB1-Audit-Enabled` | Chaque minute | Tous |

3.  ***GPO `HAD-TS-*`*** : les tâches planifiées Windows appellent `pwsh.exe` et copient `hmadCompat.psm1` à côté des scripts.

4.  ***Niveaux fonctionnels*** : Samba ne renseigne la version du système que sur le contrôleur qui a créé le domaine. Pour les autres, `domain.psm1` se fie au niveau fonctionnel que chaque contrôleur annonce (`msDS-Behavior-Version`).

5.  ***Délégations*** : `accessControlList.psm1` recherche trois droits étendus par leur GUID, car Samba ne leur donne pas le même nom que Microsoft.

6.  ***Corrections*** : défauts déjà présents, rencontrés pendant le portage :
    - `groupPolicy.psm1` : `Set-GPLink ... -ErrorAction` sans valeur ;
    - `Reset-ADComputerACLandOwner.ps1` et `Reset-adminSDholderBadObjects.ps1` : échouaient à chaque exécution ;
    - `Clean-ADComputerACL.ps1` : le groupe `Administrators` n'était jamais reconnu comme propriétaire légitime ;
    - `file.psm1` : l'option `IgnoreDcIsSchemaOwner` de la tâche LAPS était sans effet, à cause d'une faute de frappe ;
    - `Fix-LocalAdminGroups.ps1` : le code de sortie valait toujours au moins 4, même sans erreur ;
    - tâche **008** (GPO `HAD-DC-Allow-Computer-Account-ReUse`) : elle devient la tâche **081** dans `TasksSequence_HardenAD.xml` et dans les exemples `T12 - TL` et `T1&T2 - T1L&T2L`, juste après la création des groupes (tâche **080**). Elle passait avant, et la GPO gardait alors les identifiants des trois groupes `Operators` d'un autre domaine. Une GPO déjà importée n'est pas réimportée : sur un domaine existant, supprimez-la avant de relancer les tâches **081** et **110** ;
    - GPO `HAD-LocalRDU-PawT0` et `HAD-LocalRDU-PawT12L` : les groupes `L-S-T0_MgmtServersT0_Logon` et `L-S-T0_MgmtServersT12L_Logon` manquaient dans `translation.xml`, et la GPO gardait le nom et le SID d'un autre domaine ;
    - GPO `HAD-LocalRDU-T1L` : `%t1l-localRDU-servers%` désignait `L-S-T1L_LocalAdmins_Servers` au lieu de `L-S-T1L_LocalRDU_Servers`, ce qui donnait le Bureau à distance aux administrateurs locaux T1L. Comme ci-dessus, ces trois GPO sont à supprimer avant de relancer la tâche **110** sur un domaine où elles existent déjà ;
    - `hmadCompat.psm1` : sous Linux et sans zone DNS inverse, HMAD ne lisait que les contrôleurs inscrits dans `/etc/hosts`. Le déploiement échouait si l'émulateur PDC était un autre contrôleur, par exemple un Windows Server dans une forêt mixte ;
    - `hardenad-cron.py` : dans une forêt mixte, les tâches CRON échouaient quand le DNS désignait un contrôleur Windows pour le ticket Kerberos (« KDC has no support for encryption type »). Le ticket est maintenant demandé au contrôleur qui exécute la tâche. L'absence du module HMAD est signalée clairement, et les objets sont repris une fois le module installé ;
    - tâche **007** : sous Linux sans être root, `configuration-custom.xml` n'était pas mis à jour, et la tâche annonçait un succès ;
    - `HAD_Flush-groups.PS1` : une erreur ne changeait pas le code de sortie ;
    - `HardenAD.ps1` : `-EnableTask` et `-DisableTask` refusaient plusieurs tâches, dont celles des silos et de Windows LAPS.

### 🔁 Autres changements depuis la 2.9.9
1.  ***Modèle d'OU*** : une OU d'administration par Tier, et `Harden_T1` / `Harden_T2` à la place de `Harden_T12` par défaut. L'ancien regroupement T1 et T2 reste proposé dans l'exemple `T12 - TL`. Sur un domaine déjà durci, lisez d'abord le [README](README.md).
2.  ***Silo d'authentification Tier 0*** : tâches **009** et **115**, GPO `HAD-TS-Silo-Tier0`, `HAD-Silo-DC-Claim-Enabled` et `HAD-Silo-Client-Claim-Enabled`. Le silo est créé en mode audit.
3.  ***Windows LAPS*** : tâches **137**, **138** et **139** (schéma, droits, modèles d'administration).
4.  ***GPO séparées*** : `HAD-Kerberos-AES-Enabled`, `HAD-Security-Logs`, `HAD-SSL2-SSL3-Disabled` et `HAD-SSL2-SSL3-Enabled` sont remplacées par des GPO distinctes (KDC et Lsass, T0 et T12L, SSL2 et SSL3).
5.  ***GPO de retour arrière*** : NTLM, LDAP, RDP, UAC, spouleur d'impression, Kerberos, SSL et TLS.

### ❗ Limites connues
- GPO `HAD-Windows-LAPS` : le groupe autorisé à déchiffrer les mots de passe est enregistré en texte, `HARDEN\L-S-T0_LAPS-Decryptors`, quel que soit le domaine. À corriger dans la GPO après l'import.
- `Configs/TasksSequence_HardenAD_2.1.xml` et l'exemple `T1&T2 - TL` viennent de la 2.9.9 : ils sont gardés pour référence et ne fonctionnent pas avec la 2.10.
