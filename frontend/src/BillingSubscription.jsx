import { useCallback, useEffect, useState } from "react";
import axios from "axios";

const authConfig = () => ({
  headers: { Authorization: `Bearer ${localStorage.getItem("token")}` },
});

export default function BillingSubscription({ apiUrl }) {
  const [billing, setBilling] = useState(null);
  const [loading, setLoading] = useState(true);
  const [startingPlan, setStartingPlan] = useState("");
  const [error, setError] = useState("");

  const refresh = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await axios.get(`${apiUrl}/billing/status`, authConfig());
      setBilling(response.data);
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(typeof detail === "string" ? detail : detail?.message || "Could not load billing information.");
    } finally {
      setLoading(false);
    }
  }, [apiUrl]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const startCheckout = async (planKey) => {
    setStartingPlan(planKey);
    setError("");
    try {
      const response = await axios.post(`${apiUrl}/billing/checkout`, { plan_key: planKey }, authConfig());
      window.location.assign(response.data.checkout_url);
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(typeof detail === "string" ? detail : detail?.message || "Could not start Stripe Checkout.");
      setStartingPlan("");
    }
  };

  const queryStatus = new URLSearchParams(window.location.search).get("billing");
  const showAmount = (plan) => {
    if (!Number.isFinite(Number(plan.amount_minor)) || !plan.currency) return null;
    try {
      return new Intl.NumberFormat(undefined, { style: "currency", currency: plan.currency.toUpperCase() })
        .format(Number(plan.amount_minor) / 100);
    } catch {
      return null;
    }
  };

  const formatPaymentAmount = (amountMinor, currency) => {
    try {
      const code = String(currency || "USD").toUpperCase();
      const formatter = new Intl.NumberFormat(undefined, { style: "currency", currency: code });
      const digits = formatter.resolvedOptions().maximumFractionDigits;
      return formatter.format(Number(amountMinor || 0) / (10 ** digits));
    } catch {
      return `${amountMinor || 0} ${currency || ""}`;
    }
  };

  return (
    <main className="mx-auto max-w-6xl space-y-6 p-6 text-white">
      <header className="border-l-4 border-red-600 pl-4">
        <p className="text-xs uppercase tracking-[0.25em] text-red-500">Organization billing</p>
        <h1 className="mt-2 text-3xl font-bold">Billing & Subscription</h1>
        <p className="mt-2 text-sm text-gray-400">Manage the subscription for your SOC Platform workspace through Stripe Checkout.</p>
      </header>

      {queryStatus === "success" && <div className="border border-red-700 bg-red-950/30 p-4 text-sm text-white">Checkout completed or returned. Subscription access updates after Stripe confirms the payment by webhook.</div>}
      {queryStatus === "cancelled" && <div className="border border-white/15 bg-[#101010] p-4 text-sm text-gray-300">Checkout was cancelled. You can choose a plan when you are ready.</div>}
      {error && <div role="alert" className="border border-red-700 bg-red-950/30 p-4 text-sm text-red-200">{error}</div>}

      {loading ? <div className="border border-white/10 bg-[#0d0d0d] p-6 text-sm text-gray-400">Loading billing details…</div> : billing && <>
        <section className="grid gap-4 md:grid-cols-2">
          <div className="border border-white/10 bg-[#0d0d0d] p-5">
            <p className="text-xs uppercase tracking-wider text-gray-500">Organization</p>
            <p className="mt-2 text-xl font-semibold">{billing.organization || "Workspace"}</p>
          </div>
          <div className="border border-white/10 bg-[#0d0d0d] p-5">
            <p className="text-xs uppercase tracking-wider text-gray-500">Subscription status</p>
            <p className="mt-2 text-xl font-semibold capitalize text-red-500">{billing.billing_exempt ? "Exempt" : billing.status?.replaceAll("_", " ") || "Not configured"}</p>
            <p className="mt-1 text-xs text-gray-500">{billing.can_access ? "Workspace access is enabled." : "A confirmed active subscription is required for workspace modules."}</p>
          </div>
        </section>

        <section className="border border-white/10 bg-[#0d0d0d]">
          <div className="border-b border-white/10 px-5 py-4">
            <h2 className="text-lg font-semibold">Payment history</h2>
            <p className="mt-1 text-sm text-gray-400">Invoice payments confirmed by Stripe for this organization.</p>
          </div>
          {billing.recent_payments?.length ? <div className="overflow-x-auto">
            <table className="w-full min-w-[620px] text-left text-sm">
              <thead><tr className="border-b border-white/10 text-xs uppercase tracking-wider text-gray-500"><th className="px-5 py-3">Invoice</th><th className="px-5 py-3">Amount</th><th className="px-5 py-3">Status</th><th className="px-5 py-3">Date</th></tr></thead>
              <tbody>{billing.recent_payments.map((payment) => <tr key={payment.invoice_id} className="border-b border-white/5 last:border-0">
                <td className="px-5 py-3 font-mono text-xs text-gray-300">{payment.invoice_id}</td>
                <td className="px-5 py-3 text-white">{formatPaymentAmount(payment.amount_minor, payment.currency)}</td>
                <td className="px-5 py-3"><span className={`capitalize ${payment.status === "paid" ? "text-green-400" : "text-red-400"}`}>{payment.status}</span></td>
                <td className="px-5 py-3 text-gray-400">{payment.paid_at ? new Date(payment.paid_at).toLocaleString() : "—"}</td>
              </tr>)}</tbody>
            </table>
          </div> : <p className="px-5 py-6 text-sm text-gray-500">No Stripe invoice payments have been recorded for this organization yet.</p>}
        </section>

        {!billing.billing_exempt && <section className="border border-white/10 bg-[#0d0d0d] p-5">
          <div className="mb-5 flex items-center justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold">Available plans</h2>
              <p className="mt-1 text-sm text-gray-400">Plan prices and recurring intervals are configured by the company in Stripe.</p>
            </div>
            <button type="button" onClick={refresh} className="border border-white/15 px-3 py-2 text-xs text-gray-300 hover:border-red-600">Refresh</button>
          </div>
          {!billing.configured && <p className="mb-4 border border-red-700/60 bg-red-950/20 p-3 text-sm text-gray-300">Stripe billing is not configured on this server. Ask the administrator to set the Stripe secret, webhook secret, and subscription Price IDs.</p>}
          {billing.plans?.length ? <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {billing.plans.map((plan) => <article key={plan.key} className="flex flex-col border border-white/10 bg-black p-5">
              <h3 className="text-lg font-semibold">{plan.name}</h3>
              {plan.description && <p className="mt-2 min-h-10 text-sm text-gray-400">{plan.description}</p>}
              <p className="mt-4 text-2xl font-bold">{showAmount(plan) || "See checkout"}<span className="ml-2 text-xs font-normal text-gray-500">{plan.interval ? `/ ${plan.interval}` : "subscription"}</span></p>
              <button type="button" disabled={!billing.configured || Boolean(startingPlan)} onClick={() => startCheckout(plan.key)} className="mt-5 bg-red-600 px-4 py-3 text-sm font-semibold hover:bg-red-700 disabled:cursor-not-allowed disabled:opacity-50">
                {startingPlan === plan.key ? "Opening Stripe…" : "Continue to Stripe"}
              </button>
            </article>)}
          </div> : <p className="text-sm text-gray-400">No subscription plans have been configured yet.</p>}
        </section>}
      </>}
    </main>
  );
}
