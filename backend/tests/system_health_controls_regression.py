"""Measured health, disabled services and role checks without host operations."""
import os
from pathlib import Path
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import MagicMock, patch

os.environ['DATABASE_URL'] = 'sqlite://'
os.environ['PYTHON_DOTENV_DISABLED'] = '1'
os.environ['JWT_SECRET_KEY'] = 'isolated-system-health-controls-test'
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fastapi import FastAPI
from fastapi.testclient import TestClient
import rbac
import system_health_router as health
from startup_settings import STARTUP_VARIABLES


class SystemHealthControlsTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {key: 'false' for key in STARTUP_VARIABLES.values()})
        self.env.start()
        self.patches = [
            patch.object(health, 'engine', MagicMock()),
            patch.object(health, 'postgres_event_listener', NS(thread=None, connection=None, stop_event=NS(is_set=lambda: False))),
            patch.object(health.psutil, 'cpu_percent', return_value=5),
            patch.object(health.psutil, 'virtual_memory', return_value=NS(percent=30, total=100, used=30)),
            patch.object(health.psutil, 'disk_usage', return_value=NS(percent=20, total=100, used=20, free=80)),
        ]
        for item in self.patches: item.start()
        app = FastAPI()
        app.include_router(health.router)
        self.user = NS(id=3, role_id=3)
        app.dependency_overrides[rbac.get_current_user] = lambda: self.user
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        for item in reversed(self.patches): item.stop()
        self.env.stop()

    def test_intentionally_disabled_listener_is_not_a_failure(self):
        response = self.client.get('/system/health')
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body['postgres_event_listener']['status'], 'DISABLED')
        self.assertEqual(body['status'], 'HEALTHY')
        self.assertEqual(body['database']['status'], 'HEALTHY')

    def test_enabled_but_stopped_listener_is_critical(self):
        os.environ['SOC_ENABLE_POSTGRES_LISTENERS'] = 'true'
        body = self.client.get('/system/health').json()
        self.assertEqual(body['status'], 'CRITICAL')
        self.assertEqual(body['postgres_event_listener']['status'], 'CRITICAL')

    def test_enabled_connected_listener_is_measured_healthy(self):
        os.environ['SOC_ENABLE_POSTGRES_LISTENERS'] = 'true'
        health.postgres_event_listener.thread = NS(is_alive=lambda: True)
        health.postgres_event_listener.connection = NS(closed=False)
        self.assertEqual(self.client.get('/system/health').json()['postgres_event_listener']['status'], 'HEALTHY')

    def test_database_failure_is_not_hidden_by_disabled_collector(self):
        health.engine.connect.side_effect = RuntimeError('synthetic database failure')
        body = self.client.get('/system/health').json()
        self.assertEqual(body['database']['status'], 'CRITICAL')
        self.assertEqual(body['status'], 'CRITICAL')

    def test_disabled_collectors_never_execute_journal_command(self):
        with patch('subprocess.run') as runner, patch('pathlib.Path.is_file', return_value=False):
            body = self.client.get('/system/log-pipeline').json()
        runner.assert_not_called()
        self.assertEqual(body['components']['system_journal']['status'], 'DISABLED')
        self.assertEqual(body['components']['postgres_event_listener']['status'], 'DISABLED')
        self.assertNotEqual(body['status'], 'CRITICAL')

    def test_enabled_journal_failure_remains_visible(self):
        os.environ['SOC_ENABLE_HOST_COLLECTORS'] = 'true'
        with patch('subprocess.run', return_value=NS(returncode=1)) as runner:
            body = self.client.get('/system/log-pipeline').json()
        runner.assert_called_once()
        self.assertEqual(body['components']['system_journal']['status'], 'CRITICAL')

    def test_normal_user_cannot_access_administrator_health(self):
        self.user = NS(id=1, role_id=1)
        for route in ('/system/health', '/system/log-pipeline'):
            self.assertEqual(self.client.get(route).status_code, 403)


if __name__ == '__main__':
    unittest.main(verbosity=2)
