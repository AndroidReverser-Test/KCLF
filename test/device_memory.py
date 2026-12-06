#!/usr/bin/env python3
"""Allocator regression in an owned native process. Key comes from the environment."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import time
import uuid

ROOT=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--serial',required=True)
p.add_argument('--clang',required=True)
p.add_argument('--repeat',type=int,default=5)
p.add_argument('--threads',type=int,choices=range(1,5),default=4)
p.add_argument('--rounds',type=int,choices=range(1,65),default=64)
a=p.parse_args()
key=os.environ['KCLF_SUPERKEY']
assert re.fullmatch(r'[A-Za-z0-9_@.+-]+',key) and 1<=a.repeat<=100
run='kclf-memory-'+uuid.uuid4().hex[:12]
out=ROOT/'build'/run;out.mkdir(parents=True)
remote='/data/local/tmp/'+run
log=[];pid=None;loaded=False;passed=False;expand_admit=0
pte_samples=[]
def adb(*args,allow=False):
    r=subprocess.run(['adb','-s',a.serial,*map(str,args)],capture_output=True,text=True,errors='replace',timeout=40)
    text=(r.stdout+r.stderr).strip().replace(key,'<redacted>')
    if r.returncode and not allow: raise RuntimeError(f'adb rc={r.returncode}: {text}')
    return text
def root(cmd): return adb('shell',f'/data/local/tmp/kpatch {key} su -c '+shlex.quote(cmd))
def kpm(*args,allow=False):
    text=adb('shell','/data/local/tmp/kpatch',key,'kpm',*args,allow=allow)
    line=' '.join(args)+' => '+text;log.append(line);print(line,flush=True);return text
def ctl(cmd,allow=False): return kpm('ctl0','kclf',cmd,allow=allow)
def check(ok,label):
    if not ok: raise AssertionError(label)
    log.append('PASS: '+label);print(log[-1],flush=True)
def drain():
    for _ in range(60):
        ctl('reap')
        if 'ghost_bytes=0 ghost_busy=0' in ctl('probe'): return
        time.sleep(.05)
    raise AssertionError('ghost memory did not drain')
subprocess.run([a.clang,'--target=aarch64-linux-android29','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
                str(ROOT/'test/memory_payload.c'),'-o',str(out/'libmemory.so')],check=True)
try:
    check('kclf' not in kpm('list'),'no pre-existing module')
    boot=adb('shell','cat','/proc/sys/kernel/random/boot_id');mode=adb('shell','getenforce')
    before=root('dmesg');(out/'dmesg-before.txt').write_text(before,encoding='utf-8')
    adb('shell','mkdir','-p',remote)
    for path in [ROOT/'kclf.kpm',out/'libmemory.so',ROOT/'build/tls/tls-host']:
        adb('push',path,remote+'/'+path.name)
    adb('shell','chmod','755',remote+'/tls-host')
    kpm('load',remote+'/kclf.kpm');loaded=True
    check('ghost=on' in ctl('probe'),'VMA-less backend required')
    ready=root("dmesg | grep -a 'ghost ready' | tail -1")
    log.append('ghost ready: '+ready);print(log[-1],flush=True)
    expand_admit=1 if 'adjust=1' in ready else 0
    log.append(f'in-place mremap expansion admission: expand_admit={expand_admit}');print(log[-1],flush=True)
    pid=int(adb('shell',f'nohup env KCLF_TLS_DIR={remote} KCLF_MEMORY_THREADS={a.threads} KCLF_MEMORY_ROUNDS={a.rounds} KCLF_EXPAND_ADMIT={expand_admit} {remote}/tls-host >{remote}/host.log 2>&1 </dev/null & echo $!'))
    for iteration in range(a.repeat):
        adb('shell','rm','-f',remote+f'/memory-{pid}.txt')
        ctl(f'inject,{pid},{remote}/libmemory.so,manual,wake,unload')
        for _ in range(200):
            status=ctl('status')
            if 'state=failed' in status: raise AssertionError(status)
            if 'state=done' in status and 'map=' not in status and 'pending=' not in status: break
            time.sleep(.05)
        else: raise AssertionError('request timed out')
        check('unload=ok' in status,'payload finalized')
        check(adb('shell','cat',remote+f'/memory-{pid}.txt')==f'MEMORY failed=0 threads={a.threads} rounds={a.rounds}',
              f'round {iteration+1}: non-fixed hint stays at the kernel address, fixed overlap, mremap, in-place expansion admission, neighbor unmap')
        drain()
        vm=re.search(r'^VmPTE:\s+(\d+)',adb('shell','cat',f'/proc/{pid}/status'),re.M)
        if vm: pte_samples.append(int(vm[1]))
    passed=True
finally:
    try:
        # Capture diagnostics BEFORE cleanup, also when the first request hangs.
        if pid:
            snapshot=root(f'cat {remote}/host.log; cat /proc/{pid}/status; '
                f'for t in /proc/{pid}/task/*; do echo "$t"; cat "$t/wchan" "$t/syscall" "$t/stack"; done')
            (out/'target.txt').write_text(snapshot,encoding='utf-8')
        if 'before' in globals():
            (out/'dmesg-finish.txt').write_text(root('dmesg'),encoding='utf-8')
        if pid and adb('shell','readlink',f'/proc/{pid}/exe',allow=True)==remote+'/tls-host': adb('shell','kill','-KILL',str(pid))
        if loaded:
            drain()
            for _ in range(100):
                quiet=ctl('quiesce',allow=True)
                if 'quiesce=idle' in quiet: break
                time.sleep(.02)
            check('quiesce=idle' in quiet,'idle before unload');kpm('unload','kclf')
        if 'before' in globals():
            after=root('dmesg');(out/'dmesg-after.txt').write_text(after,encoding='utf-8')
            old=set(before.splitlines())
            check(not [s for s in after.splitlines() if s not in old and re.search(r'BUG:|WARNING:|Oops:|Kernel panic',s)],'no new kernel warning')
            check(adb('shell','cat','/proc/sys/kernel/random/boot_id')==boot,'boot ID unchanged')
            check(adb('shell','getenforce')==mode,'SELinux unchanged')
    except Exception:
        passed=False;raise
    finally:
        (out/'results.json').write_text(json.dumps({'passed':passed,'repeat':a.repeat,
            'threads':a.threads,'rounds':a.rounds,'expand_admit':expand_admit,
            'vm_pte_kib_after_each_round':pte_samples,
            'sha256':hashlib.sha256((ROOT/'kclf.kpm').read_bytes()).hexdigest()},indent=2),encoding='utf-8')
        (out/'results.txt').write_text('\n'.join(log),encoding='utf-8')
        print('Evidence:',out)
