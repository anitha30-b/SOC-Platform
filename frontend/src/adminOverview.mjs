const aliases = { complete: 'completed', success: 'completed', error: 'failed',
  in_progress: 'running', pending: 'queued', partial: 'completed_with_errors' };
const known = new Set(['completed', 'completed_with_errors', 'running', 'queued', 'active',
  'failed', 'timeout', 'cancelled', 'not_available', 'not_started', 'not_generated']);
export function normalizeAssessmentStatus(value) {
  const key = String(value ?? '').trim().toLowerCase();
  return aliases[key] || (known.has(key) ? key : 'unknown');
}
export function assessmentStatus(row) {
  for (const value of [row.overall_status, row.status, row.vapt_status, row.qa_status]) {
    const status = normalizeAssessmentStatus(value);
    if (!['unknown', 'not_started', 'not_generated'].includes(status)) return status;
  }
  return 'unknown';
}
export function statusTone(status) {
  if (status === 'completed') return 'green';
  if (['failed', 'timeout'].includes(status)) return 'red';
  if (status === 'completed_with_errors') return 'yellow';
  if (['running', 'queued', 'active'].includes(status)) return 'blue';
  return 'gray';
}
export function recordTime(value) {
  if (typeof value !== 'string' || !value) return NaN;
  // Assessment timestamps without a timezone are stored in UTC by the backend.
  return Date.parse(/(?:Z|[+-]\d{2}:?\d{2})$/i.test(value) ? value : `${value}Z`);
}
export function overviewData(assessments, range = 'all', now = Date.now()) {
  const duration = { '24h': 86400000, '7d': 604800000, '30d': 2592000000 }[range];
  const rows = assessments.filter(row => {
    if (!duration) return true;
    const at = recordTime(row.created_at);
    return Number.isFinite(at) && at >= now - duration && at <= now;
  });
  const counts = {};
  for (const row of rows) {
    const key = assessmentStatus(row);
    counts[key] = (counts[key] || 0) + 1;
  }
  const hasWorkflow = (row, field) => !['unknown', 'not_started', 'not_generated'].includes(normalizeAssessmentStatus(row[field]));
  const workflows = [ ['VAPT', 'vapt_status'], ['QA', 'qa_status'],
    ['Monitoring', 'monitoring_status'], ['Reports', 'report_status']
  ].map(([label, field]) => ({label, value: rows.filter(row => hasWorkflow(row, field)).length}));
  const validTimes = rows.map(row => recordTime(row.created_at)).filter(at => Number.isFinite(at) && at <= now);
  const from = duration ? now - duration : validTimes.reduce((first, at) => Math.min(first, at), now - 86400000);
  const bins = Array.from({length: 12}, (_, i) => ({at: from + i * (now - from) / 12, total: 0, vapt: 0, qa: 0}));
  let undated = 0;
  for (const row of rows) {
    const at = recordTime(row.created_at);
    if (!Number.isFinite(at) || at > now) { undated++; continue; }
    const index = Math.min(11, Math.max(0, Math.floor((at - from) / (now - from) * 12)));
    bins[index].total++;
    if (hasWorkflow(row, 'vapt_status')) bins[index].vapt++;
    if (hasWorkflow(row, 'qa_status')) bins[index].qa++;
  }
  return {rows, counts, workflows, bins, undated,
    active: ['running', 'queued', 'active'].reduce((sum, key) => sum + (counts[key] || 0), 0),
    targets: [...new Set(rows.map(row => String(row.target || '').trim()).filter(Boolean))]};
}
