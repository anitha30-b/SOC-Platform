"""Actual credential handlers with synthetic identities/files/workers only.

JWT decoding, approved file provisioning and real tool operation remain separate
acceptance checks. No DNS request or scanner subprocess is executed here.
"""
import ast
import asyncio
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch
import uuid
from urllib.parse import urlparse

os.environ['DATABASE_URL'] = 'sqlite://'
os.environ['JWT_SECRET_KEY'] = 'isolated-credential-test-not-for-deployment'
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from fastapi import APIRouter, Depends, FastAPI, HTTPException
from fastapi.testclient import TestClient
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
import models
import rbac


class CredentialJobTests(unittest.TestCase):
    def setUp(self):
        self.identity = SimpleNamespace(id=1, client_id=10, role_id=1)
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name).resolve()
        for owner in (1, 2):
            directory = root / str(owner)
            directory.mkdir()
            (directory / 'synthetic-input.txt').write_text('synthetic-input-only\n', encoding='utf-8')
        self.environment = patch.dict(os.environ, SOC_CREDENTIAL_INPUT_ROOT=str(root))
        self.environment.start()
        self.root = root
        self.permission = Mock()
        self.target_policy = Mock(return_value=False)
        def get_db():
            yield None
        self.ns = dict(__name__='isolated_credential_http', APIRouter=APIRouter,
            Depends=Depends, HTTPException=HTTPException, BaseModel=BaseModel, Field=Field,
            Session=Session, User=models.User, get_db=get_db, get_current_user=rbac.get_current_user,
            require_user_tool_permission=self.permission, is_private_or_reserved_host=self.target_policy,
            Path=Path, os=os, re=re, time=time, urlparse=urlparse, uuid=uuid, asyncio=asyncio,
            shutil=SimpleNamespace(which=lambda name: 'synthetic-executable-never-launched'),
            HYDRA_JOBS={}, JOHN_JOBS={}, router=APIRouter(prefix='/vapt/credential'))
        source = ROOT / 'credential_realtime_router.py'
        nodes = [node for node in ast.parse(source.read_text(encoding='utf-8')).body
                 if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
        exec(compile(ast.fix_missing_locations(ast.Module(body=nodes, type_ignores=[])),
                     str(source), 'exec', flags=__import__('__future__').annotations.compiler_flag), self.ns)
        self.workers = {name: self.ns['_run_' + name] for name in ('hydra', 'john')}
        for name in ('hydra', 'john'):
            self.ns['_run_' + name] = AsyncMock()
            self.ns[name.upper() + '_JOBS']['owned'] = {
                'job_id': 'owned', 'user_id': 1, 'client_id': 10, 'status': 'completed',
                'output': 'private synthetic output', 'cancel_requested': False}
        self.app = FastAPI()
        self.app.include_router(self.ns['router'])
        self.app.dependency_overrides[get_db] = get_db
        self.app.dependency_overrides[rbac.get_current_user] = lambda: self.identity
        self.client = TestClient(self.app)

    def tearDown(self):
        self.client.close()
        self.environment.stop()
        self.temporary.cleanup()

    def payload(self, tool):
        return ({'target': 'synthetic.invalid', 'service': 'ssh', 'username': 'approved-fixture',
                 'password_list': 'synthetic-input.txt'} if tool == 'hydra'
                else {'hash_file': 'synthetic-input.txt'})

    def test_unauthenticated_start_read_and_cancel_are_rejected(self):
        self.app.dependency_overrides.pop(rbac.get_current_user)
        for tool in ('hydra', 'john'):
            self.assertIn(self.client.post(f'/vapt/credential/{tool}/run', json=self.payload(tool)).status_code, (401, 403))
            for suffix in ('progress', 'results'):
                self.assertIn(self.client.get(f'/vapt/credential/{tool}/owned/{suffix}').status_code, (401, 403))
            self.assertIn(self.client.post(f'/vapt/credential/{tool}/owned/cancel').status_code, (401, 403))
        self.permission.assert_not_called()

    def test_same_client_other_owner_and_other_client_cannot_read_or_cancel(self):
        for client_id in (10, 20):
            self.identity = SimpleNamespace(id=2, client_id=client_id, role_id=1)
            for tool in ('hydra', 'john'):
                for suffix in ('progress', 'results'):
                    response = self.client.get(f'/vapt/credential/{tool}/owned/{suffix}')
                    self.assertEqual(response.status_code, 404, response.text)
                    self.assertNotIn('private synthetic output', response.text)
                self.assertEqual(self.client.post(f'/vapt/credential/{tool}/owned/cancel').status_code, 404)
                self.assertFalse(self.ns[tool.upper() + '_JOBS']['owned']['cancel_requested'])

    def test_owner_reads_and_cancels_own_jobs(self):
        for tool in ('hydra', 'john'):
            self.assertEqual(self.client.get(f'/vapt/credential/{tool}/owned/results').status_code, 200)
            self.assertEqual(self.client.post(f'/vapt/credential/{tool}/owned/cancel').status_code, 200)
            self.assertTrue(self.ns[tool.upper() + '_JOBS']['owned']['cancel_requested'])

    def test_legacy_ownerless_jobs_fail_closed(self):
        for tool in ('hydra', 'john'):
            self.ns[tool.upper() + '_JOBS']['owned'].pop('user_id')
            self.assertEqual(self.client.get(f'/vapt/credential/{tool}/owned/progress').status_code, 404)

    def test_role_and_tool_denials_start_no_worker(self):
        for tool in ('hydra', 'john'):
            for role in (2, 99):
                self.identity.role_id = role
                self.assertEqual(self.client.post(f'/vapt/credential/{tool}/run', json=self.payload(tool)).status_code, 403)
            self.identity.role_id = 1
            self.permission.side_effect = HTTPException(status_code=403, detail='Fixture permission denied')
            self.assertEqual(self.client.post(f'/vapt/credential/{tool}/run', json=self.payload(tool)).status_code, 403)
            self.permission.side_effect = None
            self.ns['_run_' + tool].assert_not_called()
            self.assertEqual(set(self.ns[tool.upper() + '_JOBS']), {'owned'})

    def test_creation_captures_authenticated_owner_and_checks_tool_permission(self):
        for tool, catalogue in (('hydra', 'Hydra'), ('john', 'John the Ripper')):
            payload = dict(self.payload(tool), user_id=999, client_id=999)
            response = self.client.post(f'/vapt/credential/{tool}/run', json=payload)
            self.assertEqual(response.status_code, 200, response.text)
            job = self.ns[tool.upper() + '_JOBS'][response.json()['job_id']]
            self.assertEqual((job['user_id'], job['client_id']), (1, 10))
            self.assertEqual(self.permission.call_args.args[-1], catalogue)
            self.ns['_run_' + tool].assert_called_once()

    def test_missing_cross_owner_and_outside_files_rejected_before_worker(self):
        for tool in ('hydra', 'john'):
            field = 'password_list' if tool == 'hydra' else 'hash_file'
            for bad in ('missing.txt', '../2/synthetic-input.txt', str(self.root / '2/synthetic-input.txt')):
                response = self.client.post(f'/vapt/credential/{tool}/run', json=dict(self.payload(tool), **{field: bad}))
                self.assertEqual(response.status_code, 400, response.text)
            self.ns['_run_' + tool].assert_not_called()

    def test_symlink_escape_rejected(self):
        link = self.root / '1' / 'redirect.txt'
        try:
            link.symlink_to(self.root / '2' / 'synthetic-input.txt')
        except OSError:
            self.skipTest('Host does not allow symlink creation; traversal checks still run.')
        with self.assertRaises(ValueError):
            self.ns['_validate_existing_file']('redirect.txt', 'Fixture', 1)

    def test_target_policy_and_unsupported_options_are_preserved(self):
        self.target_policy.return_value = True
        response = self.client.post('/vapt/credential/hydra/run', json=self.payload('hydra'))
        self.assertEqual(response.status_code, 400)
        self.target_policy.return_value = False
        response = self.client.post('/vapt/credential/hydra/run', json=dict(self.payload('hydra'), extra_options=['-x']))
        self.assertEqual(response.status_code, 400)
        self.ns['_run_hydra'].assert_not_called()

    def test_https_validation_preserves_worker_ssl_flag(self):
        payload = dict(self.payload('hydra'), target='https://synthetic.invalid', service='http-get')
        response = self.client.post('/vapt/credential/hydra/run', json=payload)
        self.assertEqual(response.status_code, 200, response.text)
        request = self.ns['_run_hydra'].call_args.args[1]
        self.assertTrue(request.target.startswith('https://'))
        _, use_ssl = self.ns['_validate_hydra_request'](request, 1)
        self.assertTrue(use_ssl)
        self.assertEqual(request.port, 443)

    def test_nonzero_exit_keeps_output_and_is_not_completed(self):
        for tool in ('hydra', 'john'):
            request = self.ns[('Hydra' if tool == 'hydra' else 'John') + 'Request'](**self.payload(tool))
            process = SimpleNamespace(pid=123, returncode=2,
                stdout=SimpleNamespace(readline=AsyncMock(side_effect=[b'synthetic failure output\n', b''])),
                wait=AsyncMock(return_value=2))
            with patch.object(asyncio, 'create_subprocess_exec', AsyncMock(return_value=process)):
                asyncio.run(self.workers[tool]('owned', request))
            job = self.ns[tool.upper() + '_JOBS']['owned']
            self.assertEqual(job['status'], 'failed')
            self.assertEqual(job['return_code'], 2)
            self.assertIn('synthetic failure output', job['output'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
