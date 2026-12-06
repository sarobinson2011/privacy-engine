"""Probe the exact host operations needed for the private build and audit."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import sys
import urllib.request


def sha_file(path):
    with Path(path).open('rb') as src:
        return hashlib.file_digest(src,'sha256').hexdigest()


def save(path, content):
    path.write_text(json.dumps(content,indent=2,sort_keys=True)+'\n')


def executable(name, env):
    found=shutil.which(name,path=env['PATH'])
    return Path(found).resolve() if found else None


def probe_process():
    # Production uses pidfd_open, pidfd_send_signal, CLOCK_BOOTTIME and prctl(PR_SET_PDEATHSIG).
    # Exercise these in the caller's own short-lived processes.
    with subprocess.Popen([sys.executable,'-I','-B','-c',
            'import ctypes,signal,time; assert ctypes.CDLL(None).prctl(1,signal.SIGKILL,0,0,0)==0; '
            'assert time.clock_gettime_ns(time.CLOCK_BOOTTIME)>0']) as child:
        fd=os.pidfd_open(child.pid)
        try:
            signal.pidfd_send_signal(fd,0)
            if child.wait():raise RuntimeError('PR_SET_PDEATHSIG/CLOCK_BOOTTIME probe failed')
        finally:
            os.close(fd)


PROBE_SCRIPT="""set -eu
[ "$(id -u)" -ne 0 ]
[ "$(readlink /proc/self/ns/net)" != "$1" ]
[ "$(readlink /proc/self/ns/pid)" != "$2" ]
[ "$(readlink /proc/self/ns/mnt)" != "$3" ]
[ "$(readlink /proc/self/ns/user)" != "$4" ]
[ -z "$(sed -n '2,$p' /proc/net/route)" ]
[ "$(sed -n '3,$p' /proc/net/dev | cut -d: -f1 | tr -d '[:space:]')" = lo ]
printf '%s\\n' "$(id -u)" "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/pid)" "$(readlink /proc/self/ns/mnt)" "$(readlink /proc/self/ns/user)"
"""

# Optional host-only bootstrap for Ubuntu 24.04 where the system bwrap is absent.
# SHA and length come from Ubuntu's signed noble-updates/amd64 index of 2025-11-01.
BUBBLEWRAP={
    'file':'bubblewrap_0.9.0-1ubuntu0.1_amd64.deb',
    'url':'https://snapshot.ubuntu.com/ubuntu/20251101T000000Z/pool/main/b/bubblewrap/bubblewrap_0.9.0-1ubuntu0.1_amd64.deb',
    'bytes':50178,'sha256':'1b506492bd9c7fd0cdb4f02ac822f1d3e336b0aead5113c1239baf8db5db562a',
    'source_index_sha256':'9d79ddd5564c3f1f188f43804971e8d8fc8a3d8aa407bf88bb5de3a0190036cf'}


def optional_bwrap(work, env, evidence):
    metadata=platform.freedesktop_os_release()
    if metadata.get('ID')!='ubuntu' or metadata.get('VERSION_ID')!='24.04':
        raise RuntimeError('The original runner requires Bubblewrap. A system bwrap executable is missing.')
    package=work/BUBBLEWRAP['file']
    with urllib.request.urlopen(BUBBLEWRAP['url'],timeout=60) as source, package.open('xb') as out:
        shutil.copyfileobj(source,out)
    if package.stat().st_size!=BUBBLEWRAP['bytes'] or sha_file(package)!=BUBBLEWRAP['sha256']:
        raise ValueError('Ubuntu bootstrap Bubblewrap package digest')
    root=work/'bubblewrap-package'
    subprocess.run(['dpkg-deb','-x',str(package),str(root)],env=env,check=True)
    binary=root/'usr/bin/bwrap'
    binary.chmod(0o755)
    save(evidence/'optional-host-bootstrap.json',{**BUBBLEWRAP,'executable_sha256':sha_file(binary),
         'installation':'private temporary directory','system_installation':False})
    return binary


def preflight(work,evidence,env,host):
    if not host['linux'] or host['architecture']!='x86_64':
        raise RuntimeError('The sealed case requires Linux x86_64.')
    if os.geteuid()==0:
        raise RuntimeError('Run as an ordinary user. The sealed case requires a nonzero effective UID.')
    needs=['bash','tar','dpkg-deb','gpg','xz','gzip']
    missing=[n for n in needs if executable(n,env) is None]
    if missing:raise RuntimeError('Missing host provisioning program(s): '+', '.join(missing))
    probe_process()
    if not Path('/usr/bin').is_dir():
        raise RuntimeError('The standard Linux userland is missing.')
    direct=executable('unshare',env)
    bwrap=executable('bwrap',env) or optional_bwrap(work,env,evidence)
    bin_dir=work/'bootstrap-bin';bin_dir.mkdir()
    (bin_dir/'bwrap').symlink_to(bwrap)
    env['PATH']=str(bin_dir)+os.pathsep+env['PATH']
    parent_ns=[os.readlink('/proc/self/ns/'+n) for n in ('net','pid','mnt','user')]
    args=['--die-with-parent','--unshare-pid','--unshare-ipc','--unshare-uts','--clearenv',
          '--ro-bind','/usr','/usr','--symlink','usr/bin','/bin','--symlink','usr/lib','/lib',
          '--symlink','usr/lib64','/lib64','--proc','/proc','--dev','/dev','--tmpfs','/tmp',
          '--setenv','PATH','/usr/bin:/bin','--','/bin/sh','-c',PROBE_SCRIPT,'pe-host-probe',*parent_ns]
    attempts=[]
    def probe(name,cmd):
        result=subprocess.run(cmd,capture_output=True,text=True,env=env,timeout=20)
        attempts.append({'provider':name,'argv':list(map(str,cmd)),'exit':result.returncode,
                         'stdout':result.stdout,'stderr':result.stderr})
        save(evidence/'namespace-probes.json',attempts)
        return result.returncode==0
    if direct and probe('util-linux unshare and system Bubblewrap',[direct,'--user','--map-current-user','--net','--',bwrap,*args]):
        provider='util-linux unshare and Bubblewrap'
    elif probe('Bubblewrap namespaces',[bwrap,'--unshare-user','--unshare-net',*args]):
        provider='Bubblewrap user and network namespace creation'
        # Only the frozen runner's exact prefix is accepted. Preserve actual argv for this host's return.
        script=bin_dir/'unshare'
        log=str(evidence/'namespace-provider-invocations.jsonl')
        script.write_text('#!'+sys.executable+'\nimport json,os,sys\n'
            +"prefix=['--user','--map-current-user','--net','--','bwrap','--die-with-parent','--unshare-pid','--unshare-ipc','--unshare-uts','--clearenv']\n"
            +"if sys.argv[1:1+len(prefix)]!=prefix: raise SystemExit('unexpected namespace command')\n"
            +'actual='+repr([str(bwrap),'--unshare-user','--unshare-net'])+'+sys.argv[6:]\n'
            +'with open('+repr(log)+", 'a') as log: log.write(json.dumps({'logical':sys.argv[1:],'actual':actual})+'\\n')\n"
            +'os.execv(actual[0],actual)\n')
        script.chmod(0o700)
    else:
        errors=' | '.join(f"{x['provider']}: {x['stderr'].strip() or x['exit']}" for x in attempts)
        raise RuntimeError('The host could not create an isolated unprivileged user/network/mount/PID sandbox. '+errors)
    tools={n: {'path':str(executable(n,env)),'sha256':sha_file(executable(n,env))} for n in needs+['unshare','bwrap']}
    save(evidence/'host-preflight.json',{'namespace_provider':provider,'tools':tools,
        'pidfd_open':True,'pidfd_send_signal':True,'pr_set_pdeathsig':True,'clock_boottime':True,
        'ptrace_required':False,'caller_euid':os.geteuid(),'scratch_free_bytes_at_start':shutil.disk_usage(work).free})
