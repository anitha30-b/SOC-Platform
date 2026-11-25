"""Admin overview totals use persisted rows; no external service or real DB."""
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

os.environ['DATABASE_URL'] = 'sqlite://'
os.environ['PYTHON_DOTENV_DISABLED'] = '1'
os.environ['JWT_SECRET_KEY'] = 'isolated-admin-dashboard-test'
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import asset_registration_regression as support
import models
import admin
import rbac
from fastapi import FastAPI
from fastapi.testclient import TestClient

models.SecurityFinding.__table__.create(support.engine, checkfirst=True)


class AdminDashboardAccuracyTests(unittest.TestCase):
    def setUp(self):
        with support.Factory() as db:
            db.query(models.SecurityFinding).delete()
            for table in reversed(support.TABLE_MODELS): db.query(table).delete()
            for uid in (1, 2, 3): db.add(support.fixture(models.User, id=uid, client_id=None))
            for ident, owner in ((1, 1), (2, 1), (3, 2)):
                db.add(support.fixture(models.SecurityFinding, id=ident, user_id=owner, assessment_id=1))
            db.commit()
        self.user = SimpleNamespace(id=3, username='admin-fixture', role_id=3)
        app = FastAPI()
        app.include_router(admin.router)
        app.dependency_overrides[admin.get_db] = support.get_db
        app.dependency_overrides[rbac.get_current_user] = lambda: self.user
        self.client = TestClient(app)

    def tearDown(self): self.client.close()

    def test_admin_totals_count_actual_users_and_findings(self):
        response = self.client.get('/admin/dashboard')
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()['total_users'], 3)
        self.assertEqual(response.json()['total_findings'], 3)
        self.assertNotIn('security_posture', response.json())

    def test_empty_findings_are_measured_zero(self):
        with support.Factory() as db:
            db.query(models.SecurityFinding).delete()
            db.commit()
        self.assertEqual(self.client.get('/admin/dashboard').json()['total_findings'], 0)

    def test_normal_user_cannot_access_global_totals(self):
        self.user = SimpleNamespace(id=1, username='user-fixture', role_id=1)
        self.assertEqual(self.client.get('/admin/dashboard').status_code, 403)


if __name__ == '__main__': unittest.main(verbosity=2)
