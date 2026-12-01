const severityRows = (counts = {}) => [
  ["Critical", counts.critical || 0, "#ef4444"],
  ["High", counts.high || 0, "#dc2626"],
  ["Medium", counts.medium || 0, "#991b1b"],
  ["Low", counts.low || 0, "#b91c1c"],
  ["Info", counts.info || 0, "#ef4444"],
  ["Other", counts.other || 0, "#d1d5db"],
];

export default function UserOverview({ dashboard, billingStatus, loading, error, username, client, organization, updatedAt, onNavigate }) {
  const severities = severityRows(dashboard?.severity_counts);
  const totalFindings = severities.reduce((sum, [, value]) => sum + Number(value || 0), 0);
  let cursor = 0;
  const donut = totalFindings
    ? `conic-gradient(${severities.map(([, value, color]) => {
      const start = cursor;
      cursor += Number(value || 0) / totalFindings * 100;
      return `${color} ${start}% ${cursor}%`;
    }).join(", ")})`
    : "conic-gradient(#262626 0% 100%)";
  const activity = dashboard?.assessment_activity_7d || [];
  const maxActivity = Math.max(1, ...activity.map(item => Number(item.assessments || 0)));
  const cards = [
    ["Assessments", dashboard?.total_assessments ?? "—", "Saved assessment records", "#ef4444"],
    ["Open Findings", dashboard?.open_findings ?? "—", "Open or in-progress findings", "#ef4444"],
    ["Critical + High", Number(dashboard?.severity_counts?.critical || 0) + Number(dashboard?.severity_counts?.high || 0), "Recorded critical and high findings", "#dc2626"],
    ["Saved Reports", dashboard?.total_reports ?? "—", "Completed VAPT report runs", "#b91c1c"],
  ];

  return <div className="space-y-4 text-gray-200">
    <header className="flex flex-wrap items-end justify-between gap-4">
      <div><p className="text-xs uppercase tracking-[0.25em] text-red-500">Security overview</p>
        <h1 className="mt-2 text-3xl font-bold text-white">Welcome back, {username}</h1>
        <p className="mt-1 text-sm text-gray-400">Your account activity and security results at a glance.</p></div>
      <div className="text-right text-xs text-gray-500"><p>{client}{organization !== "Not assigned" ? ` · ${organization}` : ""}</p>
        <p className="mt-1">Updated {updatedAt ? updatedAt.toLocaleTimeString() : "when data loads"}</p></div>
    </header>
    {error && <div role="alert" className="rounded border border-red-600/30 bg-red-600/10 p-4 text-sm text-red-300">{error}</div>}
    {billingStatus?.can_access === false && <div className="flex flex-wrap items-center justify-between gap-3 rounded border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-200">
      <span>Subscription status: {billingStatus.status || "pending"}. Some workspace features require an active subscription.</span>
      <button onClick={() => onNavigate("billing")} className="border border-amber-400/40 px-3 py-2 text-xs font-semibold hover:bg-amber-400/10">View billing</button>
    </div>}
    {billingStatus?.status === "unavailable" && <div role="status" className="rounded border border-white/10 bg-white/5 p-4 text-sm text-gray-400">Billing status could not be loaded. Your account overview is still available.</div>}

    <section className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      {cards.map(([label, value, detail, color]) => <article key={label} className="rounded-lg border border-white/10 bg-[#0d0d0d] p-5 shadow-lg shadow-black/10">
        <div className="flex items-center justify-between"><p className="text-sm text-gray-300">{label}</p><span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: color }} /></div>
        <p className="mt-3 text-3xl font-bold text-white">{loading ? "—" : value}</p><p className="mt-2 text-xs text-gray-400">{detail}</p>
      </article>)}
    </section>

    <section className="grid gap-4 xl:grid-cols-5">
      <article className="rounded-lg border border-white/10 bg-[#0d0d0d] p-5 xl:col-span-3">
        <div className="flex items-center justify-between"><div><h2 className="font-semibold text-white">Assessment Activity</h2><p className="mt-1 text-xs text-gray-400">Your saved assessments over the last 7 days</p></div><span className="text-xs text-red-400">Personal scope</span></div>
        <div className="mt-5 grid h-44 grid-cols-7 items-end gap-3 border-b border-l border-white/10 px-3 pb-0">
          {activity.map(item => <div key={item.date} className="flex h-full flex-col items-center justify-end gap-2">
            <span className="text-[10px] text-gray-400">{item.assessments}</span>
            <div className="w-full max-w-10 rounded-t bg-gradient-to-t from-red-800 to-red-400" style={{ height: `${Math.max(5, Number(item.assessments || 0) / maxActivity * 78)}%` }} title={`${item.date}: ${item.assessments} assessment(s)`} />
            <span className="-mb-5 text-[9px] text-gray-500">{new Date(`${item.date}T00:00:00`).toLocaleDateString(undefined, { weekday: "short" })}</span>
          </div>)}
          {!activity.length && <p className="col-span-7 mb-16 w-full text-center text-sm text-gray-500">Activity data is not available yet.</p>}
        </div><p className="mt-8 text-[11px] text-gray-500">Counts come from assessment records owned by your account.</p>
      </article>
      <article className="rounded-lg border border-white/10 bg-[#0d0d0d] p-5 xl:col-span-2">
        <h2 className="font-semibold text-white">Finding Severity</h2><p className="mt-1 text-xs text-gray-400">Recorded findings by severity</p>
        <div className="mt-5 flex items-center justify-center gap-6">
          <div className="grid h-36 w-36 shrink-0 place-items-center rounded-full" style={{ background: donut }}>
            <div className="grid h-24 w-24 place-content-center rounded-full bg-[#0d0d0d] text-center"><strong className="text-2xl text-white">{totalFindings}</strong><span className="text-[10px] uppercase tracking-wide text-gray-400">Findings</span></div>
          </div>
          <div className="space-y-2">{severities.map(([label, value, color]) => <div key={label} className="flex min-w-24 items-center justify-between gap-4 text-xs"><span className="flex items-center gap-2 text-gray-400"><i className="h-2 w-2 rounded-full" style={{ backgroundColor: color }} />{label}</span><b className="text-white">{value}</b></div>)}</div>
        </div>
      </article>
    </section>

    <section className="grid gap-4 xl:grid-cols-3">
      <article className="overflow-hidden rounded-lg border border-white/10 bg-[#0d0d0d] xl:col-span-2">
        <div className="flex items-center justify-between border-b border-white/10 p-5"><div><h2 className="font-semibold text-white">Recent Assessments</h2><p className="mt-1 text-xs text-gray-400">Latest records in your account</p></div><button onClick={() => onNavigate("vapt")} className="text-xs text-red-400 hover:text-white">Open VAPT →</button></div>
        <div className="overflow-x-auto"><table className="w-full min-w-[560px] text-left text-sm"><thead className="text-xs uppercase text-gray-500"><tr>{["Target", "Status", "Created"].map(label => <th className="px-5 py-3" key={label}>{label}</th>)}</tr></thead><tbody>
          {(dashboard?.recent_assessments || []).map(row => <tr key={row.id} className="border-t border-white/10"><td className="max-w-[300px] truncate px-5 py-3 text-gray-200">{row.target}</td><td className="px-5 py-3 text-red-300">{row.status || row.vapt_status || "Recorded"}</td><td className="px-5 py-3 text-gray-400">{row.created_at ? new Date(row.created_at).toLocaleString() : "—"}</td></tr>)}
          {!dashboard?.recent_assessments?.length && <tr><td className="px-5 py-8 text-center text-gray-500" colSpan="3">No assessment records yet.</td></tr>}
        </tbody></table></div>
      </article>
      <article className="overflow-hidden rounded-lg border border-white/10 bg-[#0d0d0d]">
        <div className="flex items-center justify-between border-b border-white/10 p-5"><div><h2 className="font-semibold text-white">Recent Findings</h2><p className="mt-1 text-xs text-gray-400">Latest saved findings</p></div><button onClick={() => onNavigate("findings")} className="text-xs text-red-400 hover:text-white">View all →</button></div>
        <div className="divide-y divide-white/10">{(dashboard?.recent_findings || []).map(row => <div key={row.id} className="flex items-start justify-between gap-3 p-4"><div className="min-w-0"><p className="truncate text-sm text-gray-200">{row.title}</p><p className="mt-1 text-xs text-gray-500">{row.status || "Open"}</p></div><span className="shrink-0 rounded border border-white/10 px-2 py-1 text-[10px] uppercase text-red-300">{row.severity || "Other"}</span></div>)}
          {!dashboard?.recent_findings?.length && <p className="p-6 text-center text-sm text-gray-500">No findings recorded yet.</p>}</div>
      </article>
    </section>

    <section className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      {[["VAPT Testing", "Launch authorized security testing", "vapt"], ["Findings", "Review recorded security findings", "findings"], ["Reports", "Browse and download saved reports", "reports-security"]].map(([title, description, route]) => <button key={route} onClick={() => onNavigate(route)} className="rounded-lg border border-white/10 bg-[#0d0d0d] p-4 text-left transition hover:border-red-600/60"><span className="font-semibold text-white">{title}</span><p className="mt-2 text-xs text-gray-400">{description}</p></button>)}
    </section>
  </div>;
}
