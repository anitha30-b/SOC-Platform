"""Read-only inventory. Run as the backend service account with its normal PATH.

Does not load .env, import the application, connect to a database, start tools,
scan targets, change permissions or modify any service.
"""
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
tools = []
for path in sorted((ROOT/'backend/vapt_tools/manifests').glob('*.json')):
    manifest = json.loads(path.read_text(encoding='utf-8'))
    executable = manifest.get('executable')
    tools.append({'name': manifest.get('name'),
        'executable': executable,
        'on_service_path': bool(shutil.which(executable)) if isinstance(executable, str) and executable else None})
packages = {}
for name in ('fastapi', 'uvicorn', 'sqlalchemy', 'psycopg2-binary', 'email-validator', 'tzdata', 'websockets'):
    try: packages[name] = importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError: packages[name] = None

print(json.dumps({
    'scope': 'Read-only package, executable and configuration-presence inventory; no runtime acceptance test.',
    'os': platform.system(), 'python': sys.version.split()[0], 'packages': packages,
    'node_on_path': bool(shutil.which('node')), 'npm_on_path': bool(shutil.which('npm')),
    'tool_executables': tools,
    'quick_wordlist_bundled': (ROOT/'backend/data/subdomain/quick-250.txt').is_file(),
    'full_wordlist_at_existing_profile_path': Path('/usr/share/dnsrecon/dnsrecon/data/subdomains-top1mil-5000.txt').is_file(),
    'environment_variable_presence_only': {name: name in os.environ for name in (
        'DATABASE_URL', 'JWT_SECRET_KEY', 'ZAP_API_KEY')},
    'notes': [
        'Environment variables may be injected by the service manager. This checker does not read private .env files.',
        'Executable presence does not prove scan permissions, correct configuration, daemon availability or tool effectiveness.',
        'Services intentionally disabled for the shared server must remain disabled until the company chooses otherwise.',
    ],
}, indent=2))
