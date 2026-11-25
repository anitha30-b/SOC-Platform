const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

(async () => {
  const { loadReportAssessments } = await import(pathToFileURL(path.join(__dirname, '../src/reportAssessments.mjs')));
  const calls = [];
  const controller = new AbortController();
  const pages = [
    { assessments: [{id: 4, target: 'zero.invalid'}, {id: 2, target: 'older.invalid'}], next_offset: 2 },
    { assessments: [{id: 1, target: 'oldest.invalid'}], next_offset: null },
  ];
  const fetcher = async (url, options) => {
    calls.push([url, options]);
    return { ok: true, json: async () => pages.shift() };
  };
  const rows = await loadReportAssessments('/api', 'fixture-token', {fetcher, signal: controller.signal});
  assert.deepEqual(rows.map(row => row.id), [4, 2, 1]);
  assert.equal(calls[1][0], '/api/vapt/reporting/assessments?offset=2&page_size=100');
  assert.equal(calls[0][1].headers.Authorization, 'Bearer fixture-token');
  assert.equal(calls[0][1].signal, controller.signal);
  assert.equal(calls[0][1].method, undefined, 'Selection must be read-only');
  await assert.rejects(loadReportAssessments('/api', '', {fetcher}), /session has expired/);
  await assert.rejects(loadReportAssessments('/api', 'fixture', {fetcher: async () => ({ok: false, status: 401})}), /401/);
  await assert.rejects(loadReportAssessments('/api', 'fixture', {fetcher: async () => ({ok: true, json: async () => ({assessments: [], next_offset: 0})})}), /pagination/);
  controller.abort();
  await assert.rejects(loadReportAssessments('/api', 'fixture', {signal: controller.signal, fetcher: async () => {throw new DOMException('Aborted', 'AbortError');}}), {name: 'AbortError'});
  const source = fs.readFileSync(path.join(__dirname, '../src/App.jsx'), 'utf8');
  for (const name of ['RiskAssessmentResults', 'VAPTReportResults']) {
    const start = source.indexOf(`function ${name}(`);
    const end = source.indexOf('\nfunction ', start + 1);
    const body = source.slice(start, end < 0 ? undefined : end);
    assert.match(body, /loadReportAssessments\(API_URL/);
    assert(!body.includes('/security-findings'), `${name} must list assessments even without findings`);
    assert.match(body, /controller.abort\(\)/);
  }
  console.log('PASS: zero-finding assessment selection, personal API, pagination, HTTP errors, cancellation and both reporting screens.');
})().catch(error => {console.error(error); process.exitCode = 1;});
