export function severityDistribution(summary = {}) {
  const totals = new Map(['CRITICAL','HIGH','MEDIUM','LOW','INFO','NONE','UNRATED'].map(label => [label, 0]));
  for (const [key, count] of Object.entries(summary)) {
    const number = Number(count);
    if (!Number.isSafeInteger(number) || number < 0) continue;
    const source = key.toUpperCase();
    const label = source === 'INFORMATIONAL' ? 'INFO' : totals.has(source) ? source : 'UNRATED';
    totals.set(label, totals.get(label) + number);
  }
  return [...totals].filter(([, value]) => value > 0);
}

export function formatCvss(value) {
  if (value === null || value === undefined || value === '' || typeof value === 'boolean') return 'Not scored';
  const number = Number(value);
  return Number.isFinite(number) && number >= 0 && number <= 10 ? number.toFixed(2) : 'Not scored';
}

export function scoredCvss(findings) {
  const scores = (Array.isArray(findings) ? findings : []).map(row => row.cvss_score)
    .filter(value => value !== null && value !== undefined && value !== '' && typeof value !== 'boolean')
    .map(Number).filter(value => Number.isFinite(value) && value >= 0 && value <= 10);
  return {average: scores.length ? scores.reduce((sum, value) => sum + value, 0) / scores.length : null,
    highest: scores.length ? Math.max(...scores) : null};
}
