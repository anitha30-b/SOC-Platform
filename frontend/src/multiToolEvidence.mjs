export function savedAssessmentIds(scan, tools, getResult) {
  const ids = new Set();
  const add = value => {
    const number = typeof value === 'string' && /^\d+$/.test(value) ? Number(value) : value;
    if (Number.isSafeInteger(number) && number > 0) ids.add(number);
  };
  add(scan?.assessment_id);
  for (const tool of tools) {
    const row = getResult(tool);
    for (const value of [row, row?.result, row?.results, row?.persistence, row?.nmap]) add(value?.assessment_id);
  }
  return [...ids].sort((a,b) => a-b);
}

export function runtimeEvidence(scan, tools, getResult) {
  const elapsed = scan?.execution?.browser_elapsed_seconds;
  if (typeof elapsed === 'number' && Number.isFinite(elapsed) && elapsed >= 0) {
    return {label:'Browser elapsed', seconds:elapsed, detail:'Includes submission, waiting and result polling.'};
  }
  const times = tools.map(tool => {
    const row = getResult(tool);
    const value = row?.results?.elapsed_seconds ?? row?.elapsed_seconds ?? row?.duration_seconds;
    if (value === null || value === undefined || value === '' || typeof value === 'boolean') return null;
    const number = Number(value);
    return Number.isFinite(number) && number >= 0 ? number : null;
  }).filter(value => value !== null);
  return {label:'Longest reported tool time', seconds:times.length ? Math.max(...times) : null,
    detail:`${times.length}/${tools.length} tools supplied timing. Total assessment time is unavailable.`};
}
