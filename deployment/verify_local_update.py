"""Verify the prepared SOC source in a separate Kali checkout; never merge/push.

Run the shared copy from /home/anitha/SOC-Platform-integration. Dependencies are
installed only in the disposable review directory. Source and test logs stay
there after the run. The private PostgreSQL/API test services are stopped by
their verifier. Existing databases, .env files and running services are not used.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

BASE = '6bd089ffcc1509f3054866f97c5b4c9e39cb67be'
BRANCH = 'integration/admin-user-20261119'
DEFAULT_PACKAGE = Path(__file__).resolve().parent / 'outputs' / 'combined_verification'


def package_manifest(package):
    manifest = json.loads((package / 'manifest.json').read_text(encoding='utf-8'))
    bundle = package / 'soc-combined-verification.bundle'
    if (manifest.get('base') != BASE or manifest.get('branch') != BRANCH
            or manifest.get('purpose') != 'verification-only'
            or manifest.get('bundle_sha256') != hashlib.sha256(bundle.read_bytes()).hexdigest()):
        raise SystemExit('Verification package integrity check failed. No project changes made.')
    commit = manifest.get('commit', '')
    if len(commit) != 40 or any(character not in '0123456789abcdef' for character in commit):
        raise SystemExit('Invalid verification snapshot identifier.')
    return manifest, bundle


def minimal_environment():
    # Do not pass company application secrets, proxy URLs, telemetry settings,
    # database settings or startup controls from the invoking shell to tests.
    env = {name: os.environ[name] for name in
           ('PATH', 'HOME', 'USER', 'LOGNAME', 'LANG', 'LC_ALL', 'TMPDIR', 'SYSTEMROOT')
           if name in os.environ}
    env.update(PYTHON_DOTENV_DISABLED='1', PYTHONNOUSERSITE='1', PYTHONUTF8='1',
               PYTHONUNBUFFERED='1', GIT_CONFIG_NOSYSTEM='1',
               GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT='0')
    return env


def git_output(root, env, *arguments):
    result = subprocess.run(['git', '--no-pager', '-c', 'core.hooksPath=' + os.devnull,
                             *arguments], cwd=root, env=env, check=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return result.stdout.strip()


def verify_candidate(candidate, manifest):
    for relative, digest in manifest['files_sha256'].items():
        path = (candidate / relative).resolve()
        if not path.is_relative_to(candidate.resolve()) or not path.is_file():
            raise RuntimeError('Missing or unsafe candidate source path.')
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise RuntimeError('Candidate source differs from the reviewed manifest: ' + relative)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package', type=Path, default=DEFAULT_PACKAGE)
    parser.add_argument('--inspect-only', action='store_true', help='Check local package hashes only; do not install or run tests.')
    args = parser.parse_args()
    package = args.package.resolve()
    manifest, bundle = package_manifest(package)
    print('REVIEW_SNAPSHOT:', manifest['commit'], flush=True)
    if args.inspect_only:
        print('PACKAGE_HASH: PASS | verification-only; no merge, commit or push actions', flush=True)
        return 0
    if os.name != 'posix' or sys.platform != 'linux':
        raise SystemExit('Run the verification in your Kali terminal. The Windows backend run is not retried.')
    if os.geteuid() == 0:
        raise SystemExit('Use your normal Kali account, without sudo.')
    root = Path.cwd().resolve()
    env = minimal_environment()
    if not shutil.which('git') or not shutil.which('node') or not shutil.which('npm'):
        raise SystemExit('Git, Node and npm must already be available on PATH. No system packages were installed.')
    if Path(git_output(root, env, 'rev-parse', '--show-toplevel')).resolve() != root:
        raise SystemExit('Run from the SOC-Platform-integration repository root.')
    if git_output(root, env, 'branch', '--show-current') != BRANCH:
        raise SystemExit('The expected integration branch is not checked out. No branch was switched.')
    if git_output(root, env, 'rev-parse', 'HEAD') != BASE:
        raise SystemExit('Local source has a different commit. Stop for review so newer work is included; nothing overwritten.')
    if git_output(root, env, 'status', '--porcelain', '--untracked-files=no'):
        raise SystemExit('Tracked/staged local edits need review first. Nothing was overwritten.')
    pg_candidates = list(Path('/usr/lib/postgresql').glob('*/bin/initdb'))
    if not shutil.which('initdb') and not pg_candidates:
        raise SystemExit('PostgreSQL test binaries are missing. No existing database was contacted.')
    os.umask(0o077)
    directory = root / '.backups' / ('combined_kali_verification_' + datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f'))
    directory.mkdir(parents=True, mode=0o700)
    candidate = directory / 'candidate'
    report = {'snapshot': manifest['commit'], 'base': BASE, 'branch': BRANCH,
              'purpose': 'verification-only', 'checks': [], 'status': 'running',
              'report_directory': str(directory), 'source_applied': False, 'github_pushed': False,
              'limits': ['Regression tests use synthetic fixtures and mocked tools.',
                        'Real startup uses only disposable loopback PostgreSQL and Uvicorn services.',
                        'Not evidence that all live tools or company server modules work.']}
    def save():
        (directory / 'summary.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    def run(name, command, *, cwd=None, command_env=None, timeout=1200):
        log = directory / (name + '.log')
        print('RUN:', name, flush=True)
        print('LOG:', log, flush=True)
        started = datetime.now(timezone.utc)
        with log.open('w', encoding='utf-8') as output:
            result = subprocess.run([str(value) for value in command], cwd=cwd or candidate,
                                    env=command_env or env, stdout=output, stderr=subprocess.STDOUT, timeout=timeout)
        row = {'name': name, 'status': 'PASS' if result.returncode == 0 else 'FAIL',
               'seconds': round((datetime.now(timezone.utc) - started).total_seconds(), 2), 'log': str(log)}
        report['checks'].append(row)
        save()
        print(row['status'] + ': ' + name, flush=True)
        if result.returncode:
            print(log.read_text(encoding='utf-8', errors='replace')[-4500:], flush=True)
            raise RuntimeError('Verification failed: ' + name)
    save()
    try:
        # Clone/fetch only from local files. The original checkout is never
        # checked out, merged, reset, committed, pushed or used to run the app.
        run('independent_source_copy', ['git', '-c', 'core.hooksPath=' + os.devnull,
            'clone', '--no-hardlinks', '--no-local', '--no-checkout', '--single-branch',
            '--branch', BRANCH, str(root), str(candidate)], cwd=directory)
        run('bundle_verification', ['git', 'bundle', 'verify', bundle])
        run('local_bundle_import', ['git', 'fetch', bundle, 'HEAD'])
        if git_output(candidate, env, 'rev-parse', 'FETCH_HEAD') != manifest['commit']:
            raise RuntimeError('Imported source snapshot mismatch.')
        run('candidate_checkout', ['git', '-c', 'core.hooksPath=' + os.devnull,
            'checkout', '--detach', manifest['commit']])
        verify_candidate(candidate, manifest)
        if (candidate / '.env').is_file() or (candidate / 'backend/.env').is_file():
            raise RuntimeError('Unexpected environment file in candidate.')
        run('fresh_python_environment', [sys.executable, '-m', 'venv', directory / 'clean-venv'])
        python = directory / 'clean-venv/bin/python'
        print('Dependency installation contacts Python/npm package registries. Existing environments stay untouched.', flush=True)
        run('clean_dependency_install', [python, '-I', '-m', 'pip', 'install', '--isolated',
            '--disable-pip-version-check', '--no-input', '-r', candidate / 'backend/requirements.txt'])
        run('dependency_consistency', [python, '-I', '-m', 'pip', 'check'])
        npm_env = dict(env, npm_config_audit='false', npm_config_fund='false',
                       npm_config_update_notifier='false', npm_config_cache=str(directory / 'npm-cache'))
        for setting in ('userconfig', 'globalconfig'):
            config = directory / ('npm-' + setting)
            config.write_text('', encoding='utf-8')
            npm_env['npm_config_' + setting] = str(config)
        run('clean_frontend_dependencies', ['npm', 'ci', '--ignore-scripts', '--no-audit', '--no-fund'],
            cwd=candidate / 'frontend', command_env=npm_env)
        guard = directory / 'network-guard'
        guard.mkdir()
        shutil.copyfile(candidate / 'deployment/verification_network_guard.py', guard / 'sitecustomize.py')
        test_env = dict(npm_env, DATABASE_URL='sqlite://',
            JWT_SECRET_KEY='disposable-local-verification-not-for-deployment',
            ZAP_URL='http://127.0.0.1:1', ZAP_API_KEY='',
            SOC_VERIFICATION_GUARD_DIR=str(guard),
            PYTHONPATH=os.pathsep.join(map(str, (guard, candidate / 'backend', candidate / 'backend/tests'))))
        for name in ('SOC_INITIALIZE_DATABASE_ON_STARTUP', 'SOC_ENABLE_FIREWALL_OPERATIONS',
                     'SOC_ENABLE_SIEM_INGESTION', 'SOC_ENABLE_SNORT_COLLECTOR',
                     'SOC_ENABLE_HOST_COLLECTORS', 'SOC_ENABLE_SERVER_MONITOR', 'SOC_ENABLE_POSTGRES_LISTENERS'):
            test_env[name] = 'false'
        run('local_prerequisite_inventory', [python, candidate / 'deployment/check_server_prerequisites.py'], command_env=test_env)
        run('reviewed_regressions_and_frontend_build', [python, candidate / 'deployment/verify_source.py'], command_env=test_env, timeout=3600)
        inner = json.loads((candidate / 'deployment/outputs/combined_verification_review/summary.json').read_text(encoding='utf-8'))
        report['regressions'] = {key: inner.get(key) for key in ('passed', 'planned_checks', 'needs_attention', 'not_run')}
        if inner.get('passed') != inner.get('planned_checks') or inner.get('needs_attention') or inner.get('not_run'):
            raise RuntimeError('The full reviewed regression batch did not complete successfully.')
        run('startup_verifier_checks', [python, candidate / 'deployment/test_backend_startup_verifier.py'], command_env=test_env)
        run('disposable_postgresql_and_real_backend_startup', [python, candidate / 'deployment/verify_backend_startup.py',
            '--diagnostics-dir', directory / 'startup-diagnostics'], command_env=test_env, timeout=None)
        verify_candidate(candidate, manifest)
        report['status'] = 'passed_local_verification'
    except (Exception, KeyboardInterrupt) as exc:
        report['status'] = 'needs_attention'
        report['failure'] = str(exc) or 'Verification interrupted'
        print('STOPPED:', report['failure'], flush=True)
    finally:
        report['finished_at'] = datetime.now(timezone.utc).isoformat()
        save()
        print('RESULT:', report['status'], flush=True)
        print('SAVED_REPORT:', directory / 'summary.json', flush=True)
        print('No source applied, live scan, company/development database use, permission change, service restart, commit or push.', flush=True)
    return 0 if report['status'] == 'passed_local_verification' else 1


if __name__ == '__main__':
    raise SystemExit(main())
