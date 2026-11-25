const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {pathToFileURL} = require('node:url');

(async () => {
  const {assessmentStatus, statusTone, overviewData} = await import(pathToFileURL(path.join(__dirname, '../src/adminOverview.mjs')));
  assert.equal(assessmentStatus({overall_status: 'completed', vapt_status: 'completed'}), 'completed');
  assert.equal(assessmentStatus({vapt_status: 'COMPLETED'}), 'completed');
  assert.equal(assessmentStatus({overall_status: 'completed_with_errors', status: 'completed'}), 'completed_with_errors');
  assert.equal(statusTone(assessmentStatus({})), 'gray');
  assert.equal(statusTone('completed_with_errors'), 'yellow');
  const now = Date.parse('2026-11-25T12:00:00Z');
  const rows = [
    {id: 1, target: 'one.invalid', created_at: '2026-11-25T10:00:00', overall_status: 'completed', vapt_status: 'completed'},
    {id: 2, target: 'one.invalid', created_at: '2026-11-24T13:00:00Z', overall_status: 'completed_with_errors', vapt_status: 'completed_with_errors'},
    {id: 3, target: 'two.invalid', created_at: '2026-11-20T12:00:00Z', overall_status: 'failed', qa_status: 'failed'},
    {id: 4, target: 'three.invalid', created_at: null, overall_status: 'queued'},
  ];
  const all = overviewData(rows, 'all', now);
  assert.equal(all.rows.length, 4);
  assert.equal(all.counts.completed, 1);
  assert.equal(all.counts.completed_with_errors, 1);
  assert.equal(Object.values(all.counts).reduce((a,b) => a+b,0), 4);
  assert.equal(all.active, 1);
  assert.equal(all.targets.length, 3, 'Targets must be distinct saved target strings, never a user-count fallback');
  assert.equal(all.bins.reduce((n,b) => n+b.total,0), 3);
  assert.equal(all.bins.reduce((n,b) => n+b.vapt,0), 2);
  assert.equal(all.undated, 1);
  assert.equal(overviewData(rows, '24h', now).rows.length, 2);
  assert.equal(overviewData([], 'all', now).bins.reduce((n,b) => n+b.total,0), 0);
  const app = fs.readFileSync(path.join(__dirname, '../src/App.jsx'), 'utf8');
  const overview = app.slice(app.indexOf('function AdminDashboard('), app.indexOf('\nfunction UserManagement'));
  assert.match(overview, /overviewData\(assessments, assessmentRange/);
  assert.match(overview, /<AdminOverviewHealth apiUrl=\{API_URL\}/);
  assert(!overview.includes('<AdminReferenceDonut value={100}'));
  assert(!overview.includes('a.type ||'));
  assert.match(overview, /assessmentStatus\(item\)/);
  const activity = app.slice(app.indexOf('function AdminReferenceActivityChart('), app.indexOf('function AdminRolesManagement('));
  assert(!activity.includes('Math.sin'));
  assert(!activity.includes('users.length'));
  assert.match(app, /\["Assessment Monitoring", "assessments"\]/);
  console.log('PASS: actual assessment states, partial/unknown status, counts, date filtering, recorded activity, distinct targets and measured health wiring.');
})().catch(error => {console.error(error);process.exitCode=1;});
