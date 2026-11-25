import { getToolOutcome } from './toolOutcome.js';

export function toolFailureRecord(error, {tool, jobId = null, phase = 'execution'}) {
  const data = error?.response?.data;
  let reason = data?.detail ?? data?.error ?? error?.message;
  if (Array.isArray(reason)) reason = reason.map(row => row?.msg).filter(value => typeof value === 'string').join('; ');
  if (reason && typeof reason === 'object') reason = reason.message ?? reason.error ?? reason.reason;
  if (typeof reason !== 'string' || !reason.trim()) reason = 'The tool did not return a diagnostic reason.';
  // Keep a small diagnostic record, never the Axios request/config/headers.
  reason = reason.replace(/Bearer\s+[^\s,;]+/gi, 'Bearer [redacted]')
    .replace(/((?:api[_-]?key|token|password|secret)\s*[=:]\s*)[^&\s,;]+/gi, '$1[redacted]').slice(0, 4000);
  return {status:'failed', tool, job_id:jobId, phase,
    http_status:Number.isInteger(error?.response?.status) ? error.response.status : null,
    error:reason};
}

export function toolFindingState(toolName, result, fallback, records) {
  const outcome = getToolOutcome(result, fallback);
  const confirmedZero = outcome.status === 'completed' && Array.isArray(records) && records.length === 0;
  if (confirmedZero) return {...outcome, confirmedZero, tone:'success',
    title:`No findings returned by ${toolName}`, message:'The completed scan returned an empty findings collection.'};
  if (outcome.status === 'completed') return {...outcome, confirmedZero, tone:'neutral',
    title:`${toolName} findings unavailable`, message:'A usable empty findings collection was not returned with this result.'};
  if (outcome.status === 'completed_with_errors') return {...outcome, confirmedZero, tone:'warning',
    title:`${toolName}: completed with warnings`, message:'Returned findings may be incomplete. Review the job diagnostics.'};
  if (['running','queued','selected','not_started','input_required'].includes(outcome.status)) return {...outcome, confirmedZero, tone:'neutral',
    title:`${toolName}: ${outcome.label}`, message:'A completed findings result is not available.'};
  return {...outcome, confirmedZero, tone:outcome.terminal ? 'error' : 'neutral',
    title:`${toolName}: ${outcome.label}`, message:'No successful zero-finding result was confirmed. Review the returned diagnostics or ask the administrator for the existing job error.'};
}
