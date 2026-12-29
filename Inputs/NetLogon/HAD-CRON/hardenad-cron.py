#!/usr/bin/env python3
"""
    Runs the scheduled tasks of Harden AD on a Samba domain controller.

    The HAD-CRON-* group policies are the counterpart of the Windows ones that create scheduled tasks. Samba writes their
    lines to /etc/cron.d (samba-gpupdate, crontab extension), and each line runs:

        python3 -I <NETLOGON>/HardenAD/HAD-CRON/hardenad-cron.py <task>

    > The PowerShell scripts are the ones of the Windows tasks, published in the same NETLOGON folders.
    > The Windows tasks started by an event of the Security log (computer created, group modified...) run on every domain
      controller. They have no equivalent with cron: the set-* and reset-* tasks look every 5 minutes at what has changed
      since their last run. As with an event, only the changes made on this very domain controller count: those which come
      from replication are handled where they were made.
    > The Windows tasks reserved for the PDC emulator (WMI filter of the policy, or targeting of the task) are the clear-*,
      fix-* and flush-* ones. Samba ignores these filters: this script checks the role itself.
    > Once its line is in the crontab, a task runs: the only conditions are the role of the computer (domain controller) and,
      for the tasks above, the PDC emulator role. Samba does not look at the right "Apply Group Policy": the groups ..._APPLY
      and ..._DENY of these policies have no effect here. To stop the tasks of a policy, disable its link, then run
      samba-gpupdate --force: the crontab only changes when Samba reads the policies again.

    Files:
        /etc/default/hardenad ................ optional: HARDENAD_ACCOUNT=<account which runs the scripts>. Default: the
                                               built-in Administrator (RID 500).
        /var/lib/hardenad .................... local copy of the scripts, with their debug logs, and last change seen.
        /var/log/hardenad/Powershell-Logs .... PowerShell transcripts, kept 7 days by the task powershell-logs.
        /var/log/hardenad/SMB ................ SMB1 sessions seen by the task smb1-audit.
"""
import csv
import datetime
import fcntl
import filecmp
import glob
import json
import os
import shutil
import socket
import subprocess
import sys
import syslog
import tempfile
import time

# Samba built from its sources: neither its commands nor its Python modules are in the default paths.
sys.path += glob.glob('/usr/local/samba/lib*/python3*/site-packages')

NETLOGON = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = '/etc/default/hardenad'
STATE = '/var/lib/hardenad'
LOGS = '/var/log/hardenad'
TRANSCRIPTS = LOGS + '/Powershell-Logs'

LOCAL_ADMINS = 'HAD-TS-Local-admins-groups/Set-LocalAdminGroups'
SILO = 'HAD-TS-Silo-Tier0/ManageSilo'

# task: folder in NETLOGON\HardenAD, scripts, then for the tasks which replace an event: the changes to look for, and the
# parameters which come before the name of each object. Without this last part, the task is reserved for the PDC emulator.
TASKS = {
    'set-local-admins':    (LOCAL_ADMINS, ['Set-LocalAdminGroups.ps1'], ('changed', '-ComputerName')),
    'clear-local-admins':  (LOCAL_ADMINS, ['Clear-LocalAdminGroups.ps1'], None),
    'fix-local-admins':    (LOCAL_ADMINS, ['Fix-LocalAdminGroups.ps1'], None),
    'flush-admin-groups':  ('HAD_TS-PDC_Flush-admin-groups', ['HAD_Flush-groups.PS1'], None),
    'reset-computer-sddl': ('HAD-TS-Reset-computer-sddl/Reset-ComputerSDDL', ['Reset-ComputerSDDL.ps1'], ('created', '-Computer')),
    # The scripts read the current state of the object: whatever the change, it is given as the member of a modified group.
    'set-silo':            (SILO, ['Set-SiloUserTier0.ps1', 'Set-SiloCmptTier0.ps1'], ('moved', '-EventID 4728 -MemberDN')),
    'fix-silo':            (SILO, ['Fix-SiloUserTier0.ps1', 'Fix-SiloCmptTier0.ps1'], None),
}


def open_directory():
    """The directory of this domain controller, opened as SYSTEM."""
    from samba.auth import system_session
    from samba.param import LoadParm
    from samba.samdb import SamDB
    lp = LoadParm()
    lp.load_default()
    return SamDB(session_info=system_session(), lp=lp)


def is_domain_controller():
    """The policies must stay linked to the OU Domain Controllers: the tasks need the directory of the computer."""
    from samba.param import LoadParm
    lp = LoadParm()
    lp.load_default()
    return lp.get('server role') == 'active directory domain controller'


def changes_since(samdb, last, change):
    """Highest change number of the directory, and the objects changed on this domain controller since the last one.

    created: account names of the new computers (event 4741).
    changed: account names of the computers created, moved or modified (4741, 4742, 5139).
    moved:   DN of the users and computers created or moved (4720, 4741, 5139), or added to or removed from a group (4728...).
    """
    import ldb
    from samba.dcerpc import drsblobs, drsuapi, misc
    from samba.ndr import ndr_pack, ndr_unpack
    now = int(samdb.search(base='', scope=0, attrs=['highestCommittedUSN'])[0]['highestCommittedUSN'][0])
    # First run, or directory restored: start from here, as a Windows task does when it is created.
    if last is None or last > now:
        return now, []
    # The replication data tell which domain controller made each change. The class is written at creation, the name at
    # creation and when the object moves. cn does not count: each domain controller writes its own when it receives an object.
    this_dc = misc.GUID(samdb.get_invocation_id())
    attribute = {'created': drsuapi.DRSUAPI_ATTID_objectClass, 'moved': drsuapi.DRSUAPI_ATTID_name}.get(change)
    objects = '(objectClass=user)' if change == 'moved' else '(objectCategory=computer)(!(primaryGroupID=516))(!(primaryGroupID=521))'
    names = []
    for entry in samdb.search(base=samdb.domain_dn(), expression=f'(&{objects}(uSNChanged>={last + 1}))',
                              attrs=['sAMAccountName', 'replPropertyMetaData']):
        metadata = ndr_unpack(drsblobs.replPropertyMetaDataBlob, entry['replPropertyMetaData'][0]).ctr.array
        if any(item.originating_invocation_id == this_dc and item.originating_usn > last and attribute in (None, item.attid)
               and item.attid != drsuapi.DRSUAPI_ATTID_cn for item in metadata):
            names.append(str(entry.dn if change == 'moved' else entry['sAMAccountName'][0]))
    if change == 'moved':
        # The members carry their own replication data, even after their removal.
        for group in samdb.search(base=samdb.domain_dn(), expression=f'(&(objectClass=group)(uSNChanged>={last + 1}))', attrs=['member'],
                                  controls=['extended_dn:1:1', 'show_deactivated_link:0', 'reveal_internals:0']):
            for value in group.get('member', ()):
                member = ldb.Dn(samdb, value.decode('utf-8'))
                if member.get_extended_component('RMD_INVOCID') != ndr_pack(this_dc) or int(member.get_extended_component('RMD_ORIGINATING_USN')) <= last:
                    continue
                # Nested groups are left to fix-silo, as on Windows. Found by GUID: the link of a removed member keeps its old DN,
                # and the account may have been moved or deleted since.
                guid = ndr_unpack(misc.GUID, member.get_extended_component('GUID'))
                try:
                    found = samdb.search(base=f'<GUID={guid}>', scope=0, expression='(objectClass=user)', attrs=['cn'])
                except ldb.LdbError as error:
                    if error.args[0] != ldb.ERR_NO_SUCH_OBJECT:
                        raise
                    continue
                if found and str(found[0].dn) not in names:
                    names.append(str(found[0].dn))
    return now, names


def wait_for_turn(samdb):
    """A computer may be created on one domain controller and modified on another one just after: they must not both create its
    groups. Each one starts 45 seconds after the previous one, time enough for the first groups to be replicated."""
    found = samdb.search(base=samdb.domain_dn(), expression='(&(objectClass=computer)(primaryGroupID=516))', attrs=['dNSHostName'])
    before = [entry for entry in found if 'dNSHostName' in entry and str(entry['dNSHostName'][0]).lower() < samdb.host_dns_name().lower()]
    # The task starts every 5 minutes: 6 turns.
    time.sleep(len(before) % 6 * 45)


def account_name(samdb):
    """Account which runs the scripts."""
    if os.path.exists(CONFIG):
        with open(CONFIG, encoding='utf-8') as config:
            for line in config:
                key, _, value = line.strip().partition('=')
                if key == 'HARDENAD_ACCOUNT' and value.strip('\'" '):
                    return value.strip('\'" ')
    administrator = samdb.search(base=f'<SID={samdb.get_domain_sid()}-500>', scope=0, attrs=['sAMAccountName'])
    return str(administrator[0]['sAMAccountName'][0])


def copy_scripts(folder):
    """Local copy of the scripts: they write their debug log next to them, which must not be in NETLOGON."""
    work = os.path.join(STATE, folder)
    files = [(os.path.join(NETLOGON, 'hmadCompat.psm1'), os.path.join(work, 'hmadCompat.psm1'))]
    for path, _, names in os.walk(os.path.join(NETLOGON, folder)):
        for name in names:
            source = os.path.join(path, name)
            # Not the logs: the ones of the deployment, published with the scripts, would replace those of this computer.
            if not name.endswith('.log'):
                files.append((source, os.path.join(work, os.path.relpath(source, os.path.join(NETLOGON, folder)))))
    for source, target in files:
        if os.path.exists(target) and filecmp.cmp(source, target, shallow=False):
            continue
        # Replaced at once: another task may be reading it.
        os.makedirs(os.path.dirname(target), exist_ok=True)
        new = f'{target}.{os.getpid()}.new'
        shutil.copyfile(source, new)
        os.replace(new, target)
    return work


def run_powershell(samdb, folder, scripts, parameters=None, names=()):
    """Runs the scripts with a Kerberos ticket that only lives for that time. Returns the last error code and the output."""
    work, account = copy_scripts(folder), account_name(samdb)
    code, output = 0, ''
    with tempfile.TemporaryDirectory(dir=STATE) as private:
        ticket = f'FILE:{private}/ticket'
        # Kerberos goes to this domain controller. The DNS may choose a Windows one, which can refuse the RC4 ticket of samba-tool.
        with open(private + '/krb5.conf', 'w', encoding='utf-8') as file:
            file.write(f'[realms]\n{samdb.domain_dns_name().upper()} = {{\n  kdc = {samdb.host_dns_name()}\n}}\n')
        environment = {**os.environ, 'KRB5_CONFIG': f'{private}/krb5.conf:{os.environ.get("KRB5_CONFIG", "/etc/krb5.conf")}'}
        # Checked here: without it, each script fails in its own way, and the objects would not be handled again.
        done = subprocess.run(['pwsh', '-NoProfile', '-NonInteractive', '-Command', 'if (-not (Get-Module -ListAvailable -Name HMAD)) { exit 3 }'],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if done.returncode == 3:
            raise RuntimeError('the HMAD module is missing: install it for all users, in /usr/local/share/powershell/Modules')
        done = subprocess.run(['samba-tool', 'user', 'get-kerberos-ticket', account, '--output-krb5-ccache=' + ticket], env=environment,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if done.returncode:
            raise RuntimeError(f'no Kerberos ticket for the account {account}: {done.stdout.strip()}')

        settings, listing = private + '/powershell.config.json', private + '/names'
        with open(settings, 'w', encoding='utf-8') as file:
            json.dump({'PowerShellPolicies': {'Transcription': {'EnableTranscripting': True, 'OutputDirectory': TRANSCRIPTS}}}, file)
        with open(listing, 'w', encoding='utf-8') as file:
            file.write('\n'.join(names))
        # Purged here too: the task powershell-logs belongs to another policy, which may not be linked.
        delete_powershell_logs()
        os.makedirs(TRANSCRIPTS, exist_ok=True)

        for script in scripts:
            command = ['pwsh', '-NoProfile', '-NonInteractive', '-SettingsFile', settings]
            if parameters:
                command += ['-Command', f'$code = 0 ; foreach ($name in (Get-Content -LiteralPath $env:HARDENAD_NAMES)) {{ '
                                        f'& ./{script} {parameters} $name ; if ($LASTEXITCODE) {{ $code = $LASTEXITCODE }} }} ; exit $code']
            else:
                command += ['-File', script]
            # HARDENAD_SERVER: the scripts work on this domain controller (Use-HADLocalDC), where the change was made.
            done = subprocess.run(command, cwd=work, env={**environment, 'KRB5CCNAME': ticket, 'HARDENAD_NAMES': listing,
                                                          'HARDENAD_SERVER': samdb.host_dns_name()},
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  encoding='utf-8', errors='replace', timeout=8 * 3600)
            output += done.stdout
            code = done.returncode or code
    return code, output


def ignored(task, reason):
    """Said to who runs the task by hand only: cron would send it by e-mail each time."""
    if sys.stdout.isatty():
        print(f'{task}: ignored, {reason}.')


def failed(task, error):
    syslog.syslog(syslog.LOG_ERR, f'{task}: {type(error).__name__}: {error}')
    print(f'{task}: {type(error).__name__}: {error}', file=sys.stderr)
    return 1


def run_task(task, samdb):
    """The tasks which run a PowerShell script of Harden AD."""
    folder, scripts, watch = TASKS[task]
    if not watch and not samdb.am_pdc():
        ignored(task, 'this domain controller is not the PDC emulator')
        return 0

    parameters, names, state, now = None, (), None, None
    if watch:
        change, parameters = watch
        state, last = os.path.join(STATE, task + '.usn'), None
        # Each run writes this file. An old one means that the task was stopped: what changed meanwhile is not handled, as on
        # Windows. This also ends the attempts of reset-computer-sddl on a computer which always fails.
        if os.path.exists(state) and time.time() - os.path.getmtime(state) < 86400:
            with open(state, encoding='ascii') as file:
                content = file.read().strip()
                last = int(content) if content.isdigit() else None
        now, names = changes_since(samdb, last, change)
    if names or not watch:
        if task == 'set-local-admins':
            wait_for_turn(samdb)
        code, output = run_powershell(samdb, folder, scripts, parameters, names)
        syslog.syslog(syslog.LOG_ERR if code else syslog.LOG_INFO,
                      f'{task}: {", ".join(scripts)} ended with code {code}' + (f', {len(names)} object(s) changed' if watch else ''))
        if code:
            # cron sends what is written here by e-mail to root.
            print(f'{task}: ended with code {code}. Debug logs: {STATE}/{folder}\n{output[-4000:]}', file=sys.stderr)
    else:
        code = 0
    # As with an event, an object is only handled once, whatever the result: the fix-* tasks check everything. There is none
    # for reset-computer-sddl: after a failure, the same computers are handled again.
    if watch and not (code and task == 'reset-computer-sddl'):
        with open(state + '.new', 'w', encoding='ascii') as file:
            file.write(str(now))
            file.flush()
            os.fsync(file.fileno())
        os.replace(state + '.new', state)
    return code


def delete_powershell_logs():
    """Counterpart of HAD_Delete_Powershell_Logs.ps1: PowerShell writes its transcripts to one folder per day (yyyyMMdd)."""
    limit = datetime.date.today() - datetime.timedelta(days=7)
    for folder in glob.glob(TRANSCRIPTS + '/*/'):
        try:
            day = datetime.datetime.strptime(os.path.basename(folder[:-1]), '%Y%m%d').date()
        except ValueError:
            continue
        if day < limit:
            # Another task may be deleting it too.
            shutil.rmtree(folder, ignore_errors=True)
    return 0


def audit_smb1():
    """Counterpart of HAD_SMB1_Audit_Enabled.ps1: one line for each computer and user connected with SMB1."""
    status = subprocess.run(['smbstatus', '--processes', '--json'], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    if status.returncode:
        raise RuntimeError(f'smbstatus: {status.stderr.strip() or status.stdout.strip()}')
    server = socket.gethostname().split('.')[0]
    path = f'{LOGS}/SMB/{server}_Get-SmbSession.csv'
    columns = ['Server', 'ID', 'ClientComputerName', 'ClientUserName', 'Dialect']
    os.makedirs(os.path.dirname(path), exist_ok=True)
    known = set()
    if os.path.exists(path):
        with open(path, encoding='utf-8', newline='') as file:
            known = {row['ID'] for row in csv.DictReader(file, delimiter=';')}
    with open(path, 'a', encoding='utf-8', newline='') as file:
        rows = csv.writer(file, delimiter=';', lineterminator='\n')
        if not file.tell():
            rows.writerow(columns)
        for session in json.loads(status.stdout).get('sessions', {}).values():
            identity = f'{session["remote_machine"]},{session["username"]}'
            if not session['session_dialect'].startswith('SMB') and identity not in known:
                known.add(identity)
                rows.writerow([server, identity, session['remote_machine'], session['username'], session['session_dialect']])
    return 0


def main():
    others = {'powershell-logs': delete_powershell_logs, 'smb1-audit': audit_smb1}
    if len(sys.argv) != 2 or sys.argv[1] not in {**TASKS, **others}:
        sys.exit(f'Usage: {os.path.basename(__file__)} {"|".join([*TASKS, *others])}')
    if os.geteuid() != 0:
        sys.exit('This script must be run by root, on a Samba domain controller.')

    task = sys.argv[1]
    syslog.openlog('hardenad-cron', facility=syslog.LOG_CRON)
    try:
        if not is_domain_controller():
            ignored(task, 'this computer is not a Samba domain controller')
            return 0
    except Exception as error:
        return failed(task, error)
    os.umask(0o077)
    os.environ['PATH'] = os.environ.get('PATH', '/usr/bin:/bin') + ':/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin:/usr/local/samba/bin'
    os.environ.setdefault('HOME', '/root')
    for folder in (STATE, LOGS):
        os.makedirs(folder, mode=0o700, exist_ok=True)

    # Same rule as the Windows tasks: a new instance is ignored while the previous one runs.
    with open(os.path.join(STATE, '+'.join(TASKS[task][1] if task in TASKS else [task]) + '.lock'), 'w', encoding='ascii') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        try:
            return run_task(task, open_directory()) if task in TASKS else others[task]()
        except Exception as error:
            return failed(task, error)


if __name__ == '__main__':
    sys.exit(main())
