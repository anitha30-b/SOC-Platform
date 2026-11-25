// Read assessment metadata without starting a scan, risk run or report job.
export async function loadReportAssessments(apiUrl, token, { signal, fetcher = fetch } = {}) {
  if (!token) throw new Error("Your session has expired. Please log in again.");
  const rows = new Map();
  let offset = 0;
  do {
    const response = await fetcher(`${apiUrl}/vapt/reporting/assessments?offset=${offset}&page_size=100`, {
      headers: { Authorization: `Bearer ${token}` }, signal,
    });
    if (!response.ok) throw new Error(`Unable to load reporting assessments (HTTP ${response.status}).`);
    const data = await response.json();
    if (!Array.isArray(data.assessments)) throw new Error("Unexpected reporting assessment response.");
    for (const row of data.assessments) {
      if (!Number.isSafeInteger(row.id) || row.id <= 0 || typeof row.target !== "string") {
        throw new Error("Unexpected reporting assessment record.");
      }
      rows.set(row.id, row);
    }
    const next = data.next_offset;
    if (next === null) break;
    if (!Number.isSafeInteger(next) || next <= offset) throw new Error("Invalid reporting assessment pagination.");
    offset = next;
  } while (!signal?.aborted);
  if (signal?.aborted) throw new DOMException("Request cancelled", "AbortError");
  return [...rows.values()].sort((a, b) => b.id - a.id);
}
