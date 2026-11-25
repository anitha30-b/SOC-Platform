"""Reporting selection and saved zero-finding reports, using isolated SQLite.

No scans, production DB connections, application startup or external requests.
"""
import asyncio
from datetime import datetime
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

os.environ['DATABASE_URL'] = 'sqlite://'
os.environ['PYTHON_DOTENV_DISABLED'] = '1'
os.environ['JWT_SECRET_KEY'] = 'isolated-report-selection-test'
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import asset_registration_regression as support
import database
import models
import rbac
import vapt_reporting_router as reporting
from fastapi import FastAPI
from fastapi.testclient import TestClient

for model in (models.Assessment, models.SecurityFinding, models.RiskAssessmentRun, models.VAPTReportRun):
    model.__table__.create(support.engine, checkfirst=True)


class ReportAssessmentSelectionTests(unittest.TestCase):
    def setUp(self):
        with support.Factory() as db:
            for model in (models.VAPTReportRun, models.RiskAssessmentRun, models.SecurityFinding, models.Assessment):
                db.query(model).delete()
            for model in reversed(support.TABLE_MODELS):
                db.query(model).delete()
            db.add(support.fixture(models.Client, id=100))
            for uid, client in ((1, None), (2, None), (10, 100), (11, 100)):
                db.add(support.fixture(models.User, id=uid, client_id=client))
            for aid, uid, status, overall in (
                (1, 1, 'completed', 'completed'),
                (2, 2, 'completed', 'completed'),
                (3, 10, 'completed', 'completed'),
                (4, 11, 'completed', 'completed'),
                (5, 1, 'completed_with_errors', 'completed_with_errors'),
                (6, 1, 'running', 'running'),
                (7, 1, 'failed', 'failed'),
                (8, 1, 'not_started', 'completed'),
                (9, 1, 'running', 'completed'),
            ):
                db.add(support.fixture(models.Assessment, id=aid, user_id=uid,
                    target=f'https://scan-{aid}.invalid', vapt_status=status, overall_status=overall))
            db.commit()
        reporting.REPORT_JOBS.clear()
        self.identity = SimpleNamespace(id=1, role_id=1, client_id=None)
        app = FastAPI()
        app.include_router(reporting.router)
        app.dependency_overrides[database.get_db] = support.get_db
        app.dependency_overrides[rbac.get_current_user] = lambda: self.identity
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        reporting.REPORT_JOBS.clear()

    def selection(self, **params):
        response = self.client.get('/vapt/reporting/assessments', params=params)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_completed_zero_finding_scan_is_selectable(self):
        body = self.selection()
        self.assertEqual([row['id'] for row in body['assessments']], [8, 5, 1])
        self.assertEqual(body['total'], 3)
        self.assertEqual(body['assessments'][-1]['target'], 'https://scan-1.invalid')

    def test_same_client_users_do_not_share_assessment_selection(self):
        self.identity = SimpleNamespace(id=10, role_id=1, client_id=100)
        self.assertEqual([row['id'] for row in self.selection()['assessments']], [3])

    def test_empty_account_does_not_receive_other_users_assessments(self):
        self.identity = SimpleNamespace(id=99, role_id=1, client_id=None)
        self.assertEqual(self.selection()['assessments'], [])

    def test_pagination_is_after_ownership_and_status_filters(self):
        first = self.selection(page_size=2)
        self.assertEqual([row['id'] for row in first['assessments']], [8, 5])
        self.assertEqual(first['next_offset'], 2)
        last = self.selection(page_size=2, offset=2)
        self.assertEqual([row['id'] for row in last['assessments']], [1])
        self.assertIsNone(last['next_offset'])
        for params in ({'offset': -1}, {'page_size': 101}):
            self.assertEqual(self.client.get('/vapt/reporting/assessments', params=params).status_code, 422)

    def test_zero_finding_report_is_saved_and_visible_only_to_owner(self):
        # The actual worker consumes a completed risk snapshot without a scan.
        with support.Factory() as db:
            db.add(support.fixture(models.RiskAssessmentRun, id=1, user_id=1, assessment_id=1,
                assessment_run_id='RISK-ZERO', job_id='RISK-JOB-ZERO', status='COMPLETED',
                total_findings=0, overall_risk='NONE', average_cvss=None, highest_cvss=None,
                severity_summary='{}', risk_level_summary='{}', status_summary='{}',
                validation_summary='{}', findings_snapshot='[]', completed_at=datetime.utcnow()))
            db.commit()
        reporting.REPORT_JOBS['REPORT-ZERO'] = {'user_id': 1}
        with patch.object(database, 'SessionLocal', support.Factory):
            asyncio.run(reporting._run_report('REPORT-ZERO', reporting.ReportRequest(assessment_id=1), 1))
        job = reporting.REPORT_JOBS['REPORT-ZERO']
        self.assertEqual(job['status'], 'completed', job)
        reporting.REPORT_JOBS.clear()  # Exercise stored history and downloads after memory loss.
        body = self.client.get('/vapt/reporting/history').json()
        self.assertEqual(body['total'], 1)
        self.assertEqual(body['reports'][0]['assessment_id'], 1)
        result = self.client.get('/vapt/reporting/REPORT-ZERO/download/JSON')
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json()['findings'], [])
        self.identity = SimpleNamespace(id=2, role_id=1, client_id=None)
        self.assertEqual(self.client.get('/vapt/reporting/history').json()['reports'], [])
        self.assertEqual(self.client.get('/vapt/reporting/REPORT-ZERO/download/JSON').status_code, 404)


if __name__ == '__main__':
    unittest.main(verbosity=2)
