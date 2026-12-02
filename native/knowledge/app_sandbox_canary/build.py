"""Build and sign the synthetic XPC canary without launching it."""

import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import uuid

os.umask(0o077)
source = Path(__file__).resolve().parent
repository = source.parents[2]
build = repository / '.state' / 'd18b-xpc-canary' / uuid.uuid4().hex
unsigned = build / 'unsigned' / 'SpecRelayCanary.app'
signed = build / 'signed' / 'SpecRelayCanary.app'
app = unsigned / 'Contents'
service = app / 'XPCServices' / 'EngineCanary.xpc' / 'Contents'
for directory in (app / 'MacOS', service / 'MacOS', build / 'scratch'):
    directory.mkdir(mode=0o700, parents=True)
app_id = 'org.specrelay.canary.' + build.name
service_id = app_id + '.engine'
env = {'PATH': '/usr/bin:/bin', 'TMPDIR': str(build / 'scratch'), 'HOME': str(build / 'scratch'), 'LC_ALL': 'C'}
def run(*args):
    result = subprocess.run(args, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, check=False, timeout=60)
    if result.returncode != 0:
        raise RuntimeError(f"Build command failed: {result.stderr.decode(errors='replace')[:2000]}")
    return result
for name, output in (('host.c', app / 'MacOS' / 'CanaryHost'),
                     ('service.c', service / 'MacOS' / 'EngineCanary')):
    run('/usr/bin/clang', '-std=c11', '-fblocks', '-Wall', '-Wextra', '-Werror',
        str(source / name), '-o', str(output))
for target, data in (
    (app / 'Info.plist', {'CFBundleIdentifier': app_id, 'CFBundleExecutable': 'CanaryHost',
                          'CFBundlePackageType': 'APPL', 'CFBundleVersion': '1'}),
    (service / 'Info.plist', {'CFBundleIdentifier': service_id, 'CFBundleExecutable': 'EngineCanary',
                              'CFBundlePackageType': 'XPC!', 'CFBundleVersion': '1',
                              'XPCService': {'ServiceType': 'Application'}}),
):
    target.write_bytes(plistlib.dumps(data, sort_keys=True))
entitlements = build / 'entitlements.plist'
entitlements.write_bytes(plistlib.dumps({'com.apple.security.app-sandbox': True}, sort_keys=True))
shutil.copytree(unsigned, signed)
xpc = signed / 'Contents' / 'XPCServices' / 'EngineCanary.xpc'
host = signed / 'Contents' / 'MacOS' / 'CanaryHost'
run('/usr/bin/codesign', '--force', '--sign', '-', '--identifier', service_id,
    '--entitlements', str(entitlements), str(xpc / 'Contents/MacOS/EngineCanary'))
run('/usr/bin/codesign', '--force', '--sign', '-', '--entitlements', str(entitlements), str(xpc))
run('/usr/bin/codesign', '--force', '--sign', '-', '--identifier', app_id, str(host))
run('/usr/bin/codesign', '--force', '--sign', '-', str(signed))
run('/usr/bin/codesign', '--verify', '--deep', '--strict', str(signed))
actual = plistlib.loads(run('/usr/bin/codesign', '--display', '--entitlements', ':-', str(xpc)).stdout)
if actual != {'com.apple.security.app-sandbox': True}:
    raise RuntimeError('The canary has unexpected entitlements.')
signature = run('/usr/bin/codesign', '--display', '--verbose=4', str(xpc)).stderr.decode()
if 'Signature=adhoc' not in signature or 'TeamIdentifier=not set' not in signature:
    raise RuntimeError('The canary is not signed ad hoc.')
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def manifest(root):
    return [{'path': str(item.relative_to(root)), 'sha256': digest(item)}
            for item in sorted(root.rglob('*')) if item.is_file()]
receipt = {'app_id': app_id, 'service_id': service_id, 'signing': 'ad-hoc',
           'source_sha256': {name: digest(source / name) for name in ('host.c', 'service.c', 'build.py')},
           'entitlements': actual, 'unsigned': manifest(unsigned), 'signed': manifest(signed),
           'launched': False, 'engine_included': False, 'qualification': 'not_admitted'}
data = json.dumps(receipt, sort_keys=True, separators=(',', ':')).encode()
receipt_sha = hashlib.sha256(data).hexdigest()
(build / (receipt_sha + '.json')).write_bytes(data)
print(json.dumps({'build': str(build), 'service_id': service_id, 'receipt_sha256': receipt_sha,
                  'launched': False, 'qualification': 'not_admitted'}, sort_keys=True))
