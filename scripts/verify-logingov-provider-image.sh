#!/bin/bash
set -euo pipefail

# Verify an already-extracted /obot-providers tree. This script does not pull,
# create, start, or delete containers, nor execute the provider binary.
if [ "$#" -ne 1 ]; then
    echo 'usage: bash scripts/verify-logingov-provider-image.sh <extracted-obot-providers-directory>' >&2
    exit 1
fi
root="$1"
registry="${root}/providers"
manifest="${registry}/auth-providers/login.gov-auth-provider.yaml"

test -f "${root}/.envrc.providers.logingov"
test -x "${registry}/login.gov-auth-provider/bin/obot-provider"
test -f "${manifest}"
test -f "${registry}/auth-providers-common/templates/error.html"
grep -F 'OBOT_SERVER_PROVIDER_REGISTRIES="/obot-providers/providers"' "${root}/.envrc.providers.logingov"
grep -Fx 'command: login.gov-auth-provider/bin/obot-provider' "${manifest}"
grep -Fx 'postgresTablePrefix: logingov_' "${manifest}"
if grep -Fq 'OBOT_AUTH_PROVIDER_TOKEN_REFRESH_DURATION' "${manifest}"; then
    echo 'Login.gov manifest must not advertise unsupported token refresh' >&2
    exit 1
fi
# Enforce the isolated layer contract, including absence of other registries,
# provider binaries, manifests, and symlinks that could escape this tree.
python3 - "$root" <<'PY'
import sys
from pathlib import Path

root = Path(sys.argv[1])
expected_files = {
    '.envrc.providers.logingov',
    'providers/login.gov-auth-provider/bin/obot-provider',
    'providers/auth-providers/login.gov-auth-provider.yaml',
    'providers/auth-providers-common/templates/error.html',
}
expected_dirs = {
    parent.as_posix()
    for name in expected_files
    for parent in Path(name).parents
    if parent != Path('.')
}
if root.is_symlink() or not root.is_dir():
    raise SystemExit('Missing or symlinked provider tree')
for path in root.rglob('*'):
    relative = path.relative_to(root).as_posix()
    if path.is_symlink():
        raise SystemExit(f'Unexpected symlink: {relative}')
    allowed = expected_dirs if path.is_dir() else expected_files
    if relative not in allowed or not (path.is_dir() or path.is_file()):
        raise SystemExit(f'Unexpected Login.gov-only layer path: {relative}')
for name in expected_files:
    if not (root / name).is_file() or not (root / name).stat().st_size:
        raise SystemExit(f'Missing or empty required file: {name}')
envrc = (root / '.envrc.providers.logingov').read_text()
if envrc != 'export OBOT_SERVER_PROVIDER_REGISTRIES="/obot-providers/providers"\n':
    raise SystemExit('Unexpected Login.gov registry environment metadata')
print('Login.gov-only provider layout verified; no stock auth or model providers included.')
PY
echo 'This is not a vulnerability scan or live login/gateway test.'
