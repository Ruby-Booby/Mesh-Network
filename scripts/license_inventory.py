"""Generate review inventory from installed manifests, not a legal approval."""
import hashlib
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'docs' / 'legal'
OUT.mkdir(parents=True, exist_ok=True)

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def license_files(directory):
    return sorted(p for p in directory.iterdir() if p.is_file() and
                  p.resolve().is_relative_to(directory.resolve()) and
                  (p.name.upper().startswith(('LICENSE', 'LICENCE', 'COPYING', 'NOTICE'))))

metadata = json.loads((ROOT / '.local/audit-cargo-windows.json').read_text(encoding='utf-8-sig'))
resolved = {node['id'] for node in metadata['resolve']['nodes']}
packages = []
notices = ['DRAFT — REQUIRES REVIEW BY QUALIFIED LEGAL COUNSEL BEFORE PUBLIC RELEASE.',
           '\nAutomatically gathered installed-package license/notice text. Manifest declarations and root license files do not establish all redistribution obligations. This inventory includes Windows build/dev dependencies; it is not an exact binary bill of materials.\n']
for pkg in metadata['packages']:
    if pkg['id'] not in resolved or pkg['source'] is None:
        continue
    directory = Path(pkg['manifest_path']).parent
    files = license_files(directory)
    if pkg.get('license_file'):
        explicit = directory / pkg['license_file']
        if explicit.is_file() and explicit.resolve().is_relative_to(directory.resolve()) and explicit not in files:
            files.append(explicit)
    packages.append({'ecosystem': 'cargo', 'name': pkg['name'], 'version': pkg['version'],
                     'license': pkg['license'], 'repository': pkg['repository'],
                     'notice_files': [{'file': p.name, 'sha256': digest(p)} for p in files]})
    for file in files:
        notices.append(f"\n===== cargo {pkg['name']} {pkg['version']} / {file.name} =====\n")
        notices.append(file.read_text(encoding='utf-8', errors='replace'))

lock = json.loads((ROOT / 'package-lock.json').read_text(encoding='utf-8'))
for name, pkg in lock['packages'].items():
    if not name:
        continue
    directory = ROOT / name
    if not directory.is_dir():
        continue  # Other-platform optional dependencies are not installed here.
    manifest = json.loads((directory / 'package.json').read_text(encoding='utf-8'))
    files = license_files(directory)
    packages.append({'ecosystem': 'npm', 'name': manifest['name'], 'version': manifest['version'],
                     'license': manifest.get('license'), 'development': pkg.get('dev', False),
                     'notice_files': [{'file': p.name, 'sha256': digest(p)} for p in files]})
    for file in files:
        notices.append(f"\n===== npm {manifest['name']} {manifest['version']} / {file.name} =====\n")
        notices.append(file.read_text(encoding='utf-8', errors='replace'))

report = {'status': 'DRAFT — REQUIRES REVIEW BY QUALIFIED LEGAL COUNSEL BEFORE PUBLIC RELEASE.',
          'target': 'Windows x86_64; Cargo resolved graph and installed npm packages',
          'cargo_lock_sha256': digest(ROOT / 'Cargo.lock'),
          'npm_lock_sha256': digest(ROOT / 'package-lock.json'),
          'packages': sorted(packages, key=lambda p: (p['ecosystem'], p['name'], p['version']))}
(OUT / 'dependency-inventory.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
# Normalize trailing whitespace in the combined document only. Source license
# files and their recorded hashes remain untouched.
notice_text = '\n'.join(line.rstrip() for line in '\n'.join(notices).splitlines()) + '\n'
(OUT / 'third-party-license-texts.txt').write_text(notice_text, encoding='utf-8')
print(json.dumps({'packages': len(packages), 'licenses': dict(Counter(str(p['license']) for p in packages)),
                  'missing_license': [p['name'] for p in packages if not p['license']],
                  'missing_root_notice': [p['name'] for p in packages if not p['notice_files']]}, indent=2))
