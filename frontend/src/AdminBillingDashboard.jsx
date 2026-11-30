import { useCallback, useEffect, useState } from "react";
import axios from "axios";

const adminConfig = () => ({
  headers: { Authorization: `Bearer ${localStorage.getItem("token")}` },
});

function formatMinor(amountMinor, currency) {
  try {
    const code = String(currency || "USD").toUpperCase();
    const formatter = new Intl.NumberFormat(undefined, { style: "currency", currency: code });
    const digits = formatter.resolvedOptions().maximumFractionDigits;
    return formatter.format(Number(amountMinor || 0) / (10 ** digits));
  } catch {
    return `${amountMinor || 0} ${currency || ""}`;
  }
}

function Status({ value }) {
  const status = String(value || "unknown").toLowerCase();
  const tone = ["active", "trialing", "paid"].includes(status)
    ? "border-green-700/60 bg-green-950/30 text-green-400"
    : ["pending", "created", "authenticated", "incomplete", "past_due"].includes(status)
      ? "border-yellow-700/60 bg-yellow-950/20 text-yellow-300"
      : "border-red-800/60 bg-red-950/20 text-red-300";
  return <span className={`inline-flex rounded border px-2 py-1 text-[10px] capitalize ${tone}`}>{status.replaceAll("_", " ")}</span>;
}

function Panel({ title, children, className = "" }) {
  return <section className={`overflow-hidden border border-white/10 bg-[#0d0d0d] ${className}`}>
    <div className="border-b border-white/10 px-5 py-4"><h2 className="font-semibold text-white">{title}</h2></div>
    {children}
  </section>;
}

export default function AdminBillingDashboard({ apiUrl }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const refresh = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await axios.get(`${apiUrl}/billing/admin/overview`, adminConfig());
      setData(response.data);
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(typeof detail === "string" ? detail : "Could not load the billing dashboard.");
    } finally {
      setLoading(false);
    }
  }, [apiUrl]);

  useEffect(() => { refresh(); }, [refresh]);

  const summary = data?.summary || {};
  const statusRows = [
    ["Active / trialing", summary.active_subscriptions || 0],
    ["Pending", summary.pending_subscriptions || 0],
    ["Past due", summary.past_due_subscriptions || 0],
    ["Other / canceled", Math.max(0, (summary.billable_organizations || 0) - (summary.active_subscriptions || 0) - (summary.pending_subscriptions || 0) - (summary.past_due_subscriptions || 0))],
  ];
  const maxStatus = Math.max(...statusRows.map(([, value]) => value), 1);

  return <main className="mx-auto max-w-7xl space-y-5 p-5 text-white">
    <header className="flex flex-col justify-between gap-4 border-l-4 border-red-600 pl-4 sm:flex-row sm:items-end">
      <div>
        <p className="text-[10px] uppercase tracking-[0.28em] text-red-500">Administration - Razorpay</p>
        <h1 className="mt-2 text-3xl font-bold">Billing & Payments</h1>
        <p className="mt-1 text-sm text-gray-400">Tenant subscription status and payments confirmed by Razorpay webhooks.</p>
      </div>
      <button type="button" disabled={loading} onClick={refresh} className="border border-white/15 px-4 py-2 text-sm text-gray-200 hover:border-red-600 disabled:opacity-50">{loading ? "Refreshing…" : "Refresh data"}</button>
    </header>

    {error && <div role="alert" className="border border-red-700 bg-red-950/30 p-4 text-sm text-red-200">{error}</div>}

    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      {[
        ["Billable organizations", summary.billable_organizations],
        ["Active subscriptions", summary.active_subscriptions],
        ["Past due", summary.past_due_subscriptions],
        ["Payments recorded", summary.paid_invoices_recorded],
      ].map(([label, value]) => <article key={label} className="border border-white/10 bg-[#0d0d0d] p-5">
        <p className="text-[10px] uppercase tracking-wider text-gray-500">{label}</p>
        <p className="mt-3 text-3xl font-bold">{loading ? "—" : value ?? 0}</p>
      </article>)}
    </div>

    <div className="grid gap-4 xl:grid-cols-2">
      <Panel title="Subscription status">
        {loading ? <p className="p-5 text-sm text-gray-500">Loading subscription data…</p> : <div className="space-y-4 p-5">
          {statusRows.map(([label, value]) => <div key={label}>
            <div className="mb-2 flex justify-between text-sm"><span className="text-gray-400">{label}</span><span>{value}</span></div>
            <div className="h-2 bg-white/5"><div className="h-full bg-red-600" style={{ width: `${(value / maxStatus) * 100}%` }} /></div>
          </div>)}
          <div className="border-t border-white/10 pt-4">
            <p className="mb-2 text-[10px] uppercase tracking-wider text-gray-500">Captured payment totals</p>
            {Object.entries(summary.paid_totals_by_currency_minor || {}).length ? Object.entries(summary.paid_totals_by_currency_minor).map(([currency, amount]) => <p key={currency} className="text-lg font-semibold">{formatMinor(amount, currency)} <span className="text-xs font-normal text-gray-500">confirmed paid</span></p>) : <p className="text-sm text-gray-500">No paid payments have been recorded yet.</p>}
          </div>
        </div>}
      </Panel>

      <Panel title="Tenant subscriptions">
        {loading ? <p className="p-5 text-sm text-gray-500">Loading organizations…</p> : data?.subscriptions?.length ? <div className="max-h-[420px] overflow-auto">
          <table className="w-full min-w-[640px] text-left text-sm">
            <thead className="sticky top-0 bg-[#111] text-[10px] uppercase tracking-wider text-gray-500"><tr><th className="px-4 py-3">Organization</th><th className="px-4 py-3">Plan</th><th className="px-4 py-3">Status</th><th className="px-4 py-3">Updated</th></tr></thead>
            <tbody>{data.subscriptions.map((tenant) => <tr key={tenant.client_id} className="border-t border-white/5">
              <td className="px-4 py-3"><p>{tenant.organization}</p><p className="mt-1 text-xs text-gray-500">{tenant.email}</p></td>
              <td className="px-4 py-3 text-gray-300">{tenant.plan_key || "—"}</td>
              <td className="px-4 py-3"><Status value={tenant.status} /></td>
              <td className="px-4 py-3 text-xs text-gray-500">{tenant.updated_at ? new Date(tenant.updated_at).toLocaleString() : "—"}</td>
            </tr>)}</tbody>
          </table>
        </div> : <p className="p-5 text-sm text-gray-500">No billable organizations have been registered.</p>}
      </Panel>
    </div>

    <div className="grid gap-4 xl:grid-cols-3">
      <Panel title="Recent payments" className="xl:col-span-2">
        {loading ? <p className="p-5 text-sm text-gray-500">Loading payment records…</p> : data?.recent_payments?.length ? <div className="max-h-[430px] overflow-auto">
          <table className="w-full min-w-[680px] text-left text-sm">
            <thead className="sticky top-0 bg-[#111] text-[10px] uppercase tracking-wider text-gray-500"><tr><th className="px-4 py-3">Organization</th><th className="px-4 py-3">Payment ID</th><th className="px-4 py-3">Amount</th><th className="px-4 py-3">Status</th><th className="px-4 py-3">Paid at</th></tr></thead>
            <tbody>{data.recent_payments.map((payment) => <tr key={payment.invoice_id} className="border-t border-white/5">
              <td className="px-4 py-3">{payment.organization || "—"}</td><td className="px-4 py-3 font-mono text-xs text-gray-400">{payment.invoice_id}</td><td className="px-4 py-3">{formatMinor(payment.amount_minor, payment.currency)}</td><td className="px-4 py-3"><Status value={payment.status} /></td><td className="px-4 py-3 text-xs text-gray-500">{payment.paid_at ? new Date(payment.paid_at).toLocaleString() : "—"}</td>
            </tr>)}</tbody>
          </table>
        </div> : <p className="p-5 text-sm text-gray-500">No payment events have been received.</p>}
      </Panel>

      <Panel title="Recent Razorpay webhook events">
        {loading ? <p className="p-5 text-sm text-gray-500">Loading webhook activity…</p> : data?.recent_webhook_events?.length ? <div className="max-h-[430px] divide-y divide-white/5 overflow-auto">
          {data.recent_webhook_events.map((event) => <div key={event.event_id} className="px-4 py-3">
            <p className="text-xs font-medium text-white">{event.event_type}</p>
            <p className="mt-1 font-mono text-[10px] text-gray-500">{event.event_id}</p>
            <p className="mt-1 text-[10px] text-gray-600">{event.processed_at ? new Date(event.processed_at).toLocaleString() : "—"}</p>
          </div>)}
        </div> : <p className="p-5 text-sm text-gray-500">No Razorpay webhook events have been received.</p>}
      </Panel>
    </div>
  </main>;
}
