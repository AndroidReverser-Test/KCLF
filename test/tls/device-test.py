#!/usr/bin/env python3
"""TLS regression against native fixtures and the installed com.kclf.apptest.

Only manages its own native processes, the test app and a KCLF instance it loads.
The superkey is read from an environment variable and never written to evidence.
"""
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

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = 'com.kclf.apptest'
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--adb', default='adb')
parser.add_argument('--serial', required=True)
parser.add_argument('--key-env', default='KCLF_SUPERKEY')
parser.add_argument('--kpm', type=Path, default=ROOT / 'kclf.kpm')
parser.add_argument('--fixtures', type=Path, default=ROOT / 'build/tls')
parser.add_argument('--repeat', type=int, default=3)
parser.add_argument('--expect-poll', action='store_true')
parser.add_argument('--expect-tls', choices=('native', 'pthread-key'), default='native',
                    help='Require this runtime; never silently accept a TLS fallback')
parser.add_argument('--root-context', default='', help='Optional SELinux context for the controller shell only')
args = parser.parse_args()
key = os.environ[args.key_env]
if not re.fullmatch(r'[A-Za-z0-9_@.+-]+', key) or not 1 <= args.repeat <= 20:
    raise SystemExit('Invalid superkey syntax or repeat count')
if args.root_context and not re.fullmatch(r'[A-Za-z0-9_:.,-]+', args.root_context):
    raise SystemExit('Invalid root context')
run_id = 'kclf-tls-' + uuid.uuid4().hex[:12]
remote = '/data/local/tmp/' + run_id
evidence = ROOT / 'build' / run_id
evidence.mkdir(parents=True)
transcript, checks = [], []
native = None
loaded = False
passed = False
app_started = False


def log(message):
    text = str(message).replace(key, '<redacted>')
    transcript.append(text)
    print(text, flush=True)


def adb(*parts, allow=False):
    result = subprocess.run([args.adb, '-s', args.serial, *map(str, parts)],
                            capture_output=True, text=True, errors='replace', timeout=45)
    output = (result.stdout + result.stderr).strip().replace(key, '<redacted>')
    if result.returncode and not allow:
        raise RuntimeError('adb failed: ' + output)
    return output


def root(command):
    context = ' -Z ' + args.root_context if args.root_context else ''
    return adb('shell', '/data/local/tmp/kpatch ' + key + ' su' + context + ' -c ' + shlex.quote(command))


def kpm(*parts, allow=False):
    result = adb('shell', '/data/local/tmp/kpatch', key, 'kpm', *parts, allow=allow)
    log(' '.join(parts) + ' => ' + result)
    return result


def ctl(command, allow=False):
    return kpm('ctl0', 'kclf', command, allow=allow)


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    checks.append(message)
    log('PASS: ' + message)


def complete(expected):
    start = time.monotonic()
    while time.monotonic() - start < 20:
        status = ctl('status')
        if re.search(r'state=(done|failed|cancelled)', status) and not re.search(r'pending=| map=', status):
            check('state=' + expected in status, 'request completes as ' + expected)
            if expected == 'done' and args.expect_poll:
                check('done=poll' in status, 'completion uses poll fallback')
            return status
        time.sleep(.1)
    raise RuntimeError('request did not drain within 20 seconds')


def drain():
    for _ in range(100):
        ctl('reap')
        if 'no manual images' in ctl('images'):
            return
        time.sleep(.1)
    raise RuntimeError('image registry did not drain')


def stop_native():
    global native
    if native:
        # Only kill the exact executable started by this run, even after PID reuse.
        if adb('shell', 'readlink', f'/proc/{native}/exe', allow=True) == remote + '/tls-host':
            adb('shell', 'kill', str(native))
        native = None


def start_native(exhaust=False):
    global native
    option = ' --exhaust-keys' if exhaust else ''
    command = (f'nohup env KCLF_TLS_DIR={remote} {remote}/tls-host{option} '
               f'>{remote}/host.log 2>&1 </dev/null & echo $!')
    native = int(adb('shell', command).splitlines()[-1])
    for _ in range(50):
        output = adb('shell', 'cat', remote + '/host.log', allow=True)
        if f'pid={native}' in output:
            check(not exhaust or 'keys=' in output, 'native fixture ready')
            return native
        time.sleep(.1)
    raise RuntimeError('native fixture startup failed')


def exercise(target, payload, marker, app=False):
    ctl(f'inject,{target},{payload},manual,wake,unload')
    check('ELF TLS requires residency' in complete('failed'), 'first unload rejected before TLS initialization')
    check('no manual images' in ctl('images'), 'rejected load rolled back both mappings')
    ctl('reap')
    ctl(f'inject,{target},{payload},manual,wake')
    complete('done')
    result = adb('shell', 'run-as', PACKAGE, 'cat', marker) if app else adb('shell', 'cat', marker)
    log(result)
    check(result == f'TLS failed=0 threads=8 tid={target}', 'relocated template, BSS, alignment and eight threads')
    images = ctl('images')
    check('nodelete=tls' in images and 'refs=1' in images, 'TLS image is resident with one reference')
    check('tls=' + args.expect_tls in images, 'TLS module uses the expected runtime')
    image_id = re.search(r'\bimage=(\d+)', images).group(1)
    ctl('reap')
    ctl(f'inject,{target},{payload},manual,wake')
    complete('done')
    check('refs=2' in ctl('images'), 'repeat load reuses image')
    after = adb('shell', 'run-as', PACKAGE, 'cat', marker) if app else adb('shell', 'cat', marker)
    check(after == result, 'reuse does not rerun the constructor')
    ctl('reap')
    ctl(f'release,{target},{image_id},wake')
    check('NODELETE' in complete('failed'), 'release rejects a live TLS image')
    check('refs=2' in ctl('images'), 'rejected release preserves references')
    check(adb('shell', 'pidof', PACKAGE) == str(target) if app else
          adb('shell', 'readlink', f'/proc/{target}/exe') == remote + '/tls-host', 'target survives')


try:
    check('kclf' not in kpm('list'), 'no pre-existing KCLF instance')
    boot = adb('shell', 'cat', '/proc/sys/kernel/random/boot_id')
    enforcing = adb('shell', 'getenforce')
    before = root('dmesg')
    (evidence / 'dmesg-before.txt').write_text(before, encoding='utf-8')
    log('KPM SHA256=' + hashlib.sha256(args.kpm.read_bytes()).hexdigest())
    adb('shell', 'mkdir', '-p', remote)
    for name in ['tls-runtime', 'tls-native', 'tls-elf', 'tls-host', 'libtls-payload.so',
                 'libtlsinspect.so', 'tls-inspect-host']:
        adb('push', args.fixtures / name, remote + '/' + name)
    adb('push', args.kpm, remote + '/kclf.kpm')
    adb('shell', 'chmod', '755', remote + '/tls-runtime', remote + '/tls-elf',
        remote + '/tls-native', remote + '/tls-host', remote + '/tls-inspect-host')
    for name in ['tls-elf', 'tls-runtime', 'tls-native']:
        result = adb('shell', remote + '/' + name)
        log(result)
        check('PASS ' in result, name + ' passed')
    kpm('load', remote + '/kclf.kpm')
    loaded = True
    probe = ctl('probe')
    if args.expect_poll:
        check('btf=0' in probe and 'nofault=0' in probe, 'fallback test build confirmed')
    # Compare against a native dlopen baseline using the explicitly requested
    # runtime contract: native keeps the key capacity; legacy owns one key.
    adb('shell', f'env KCLF_TLS_DIR={remote} {remote}/tls-inspect-host {remote}/libtlsinspect.so')
    baseline_file = adb('shell', f'ls -t {remote}/inspect-*.txt | head -1')
    baseline_report = adb('shell', 'cat', baseline_file)
    log('baseline footprint:\n' + baseline_report)
    check('perms=rw-p[anon:bionic_alloc' in baseline_report, 'baseline TLS block uses a bionic allocator VMA')
    target = start_native()
    ctl(f'inject,{target},{remote}/libtlsinspect.so,manual,wake')
    complete('done')
    check('tls=' + args.expect_tls in ctl('images'), 'inspector image reports the expected TLS runtime')
    injected_report = adb('shell', 'cat', remote + '/inspect-' + str(target) + '.txt')
    log('injected footprint:\n' + injected_report)
    check('marker=1234 tail0=0' in injected_report, 'TLS template and BSS initialized')

    def key_line(report):
        for line in report.splitlines():
            if line.startswith('keys='):
                return line
        return ''

    if args.expect_tls == 'native':
        check('perms=rw-p[anon:bionic_alloc' in injected_report, 'native TLS block uses the bionic allocator')
        check('dtls len=' in injected_report, 'libc dynamic TLS iterator sees the native module')
        check(key_line(injected_report) == key_line(baseline_report),
              'no pthread key is consumed by the native TLS module')
    else:
        baseline_keys = int(re.search(r'^keys=(\d+)', baseline_report, re.M)[1])
        fallback_keys = int(re.search(r'^keys=(\d+)', injected_report, re.M)[1])
        check(fallback_keys == baseline_keys - 1, 'pthread-key runtime owns exactly one key')
    stop_native()
    drain()
    target = start_native(exhaust=True)
    ctl(f'inject,{target},{remote}/libtls-payload.so,manual,wake')
    if args.expect_tls == 'native':
        complete('done')
        check('tls=native' in ctl('images'), 'key exhaustion does not block native TLS')
        exhausted_result = adb('shell', 'cat', remote + '/result-' + str(target))
        log(exhausted_result)
        check(exhausted_result == f'TLS failed=0 threads=8 tid={target}',
              'payload TLS works with every pthread key already allocated')
    else:
        complete('failed')
        check('no manual images' in ctl('images'), 'key exhaustion rolls back the failed TLS image')
        check(adb('shell', 'readlink', f'/proc/{target}/exe') == remote + '/tls-host',
              'key exhaustion leaves the target alive')
    stop_native()
    drain()
    for iteration in range(args.repeat):
        target = start_native()
        exercise(target, remote + '/libtls-payload.so', remote + '/result-' + str(target))
        stop_native()
        drain()
        adb('shell', 'am', 'force-stop', PACKAGE)
        adb('shell', 'am', 'start', '-W', '-n', PACKAGE + '/.MainActivity')
        app_started = True
        target = int(adb('shell', 'pidof', PACKAGE))
        package_path = adb('shell', 'pm', 'path', PACKAGE).splitlines()[0].removeprefix('package:')
        payload = package_path.rsplit('/', 1)[0] + '/lib/arm64/libkclfapp_tls.so'
        exercise(target, payload, f'files/result-{target}', app=True)
        adb('shell', 'am', 'force-stop', PACKAGE)
        app_started = False
        drain()
    passed = True
finally:
    stop_native()
    if app_started:
        adb('shell', 'am', 'force-stop', PACKAGE)
    try:
        if loaded:
            drain()
            for _ in range(100):
                quiet = ctl('quiesce', allow=True)
                if 'quiesce=idle' in quiet: break
                time.sleep(.02)
            check('quiesce=idle' in quiet, 'KCLF is idle before unload')
            kpm('unload', 'kclf')
            check('kclf' not in kpm('list'), 'KCLF unloaded')
        if 'before' in globals():
            after = root('dmesg')
            (evidence / 'dmesg-after.txt').write_text(after, encoding='utf-8')
            previous = set(before.splitlines())
            new_warnings = [line for line in after.splitlines() if line not in previous
                            and re.search(r'\b(?:BUG:|BUG at|WARNING:|Oops:|Kernel panic)', line, re.I)]
            check(not new_warnings, 'no new retained kernel warnings')
            check(adb('shell', 'cat', '/proc/sys/kernel/random/boot_id') == boot, 'boot ID unchanged')
            check(adb('shell', 'getenforce') == enforcing, 'SELinux mode unchanged')
    except Exception:
        passed = False
        raise
    finally:
        (evidence / 'results.json').write_text(json.dumps({'passed': passed, 'checks': checks,
            'expect_tls': args.expect_tls,
            'kpm_sha256': hashlib.sha256(args.kpm.read_bytes()).hexdigest()}, indent=2), encoding='utf-8')
        (evidence / 'transcript.txt').write_text('\n'.join(transcript) + '\n', encoding='utf-8')
        log('Evidence: ' + str(evidence))
if not passed:
    raise SystemExit(1)
log(f'PASS: {len(checks)} TLS device assertions')
