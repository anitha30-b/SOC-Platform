import { API_BASE_URL, WS_BASE_URL } from "./deploymentApi.js";

// These are modules whose current screens request result data from the API.
// Do not add navigation categories that are not yet connected to a backend.
const serverModules = [
  { name: "Authentication", roles: "Admin + User", routes: ["GET /auth/me"] },
  { name: "Admin overview", roles: "Admin", routes: ["GET /admin/dashboard", "GET /admin/users", "GET /admin/assessments"] },
  { name: "User overview", roles: "User", routes: ["GET /auth/me", "GET /client/dashboard"] },
  { name: "Asset inventory", roles: "User", routes: ["GET /client/asset-inventory", "GET /client/servers", "GET /client/endpoints"] },
  { name: "Attack surface", roles: "User", routes: ["GET /client/external-attack-surface", "GET /client/open-ports", "GET /client/exposed-services"] },
  { name: "VAPT testing and results", roles: "User", routes: ["GET /vapt/registry", "POST /vapt/registry/tools/{tool_id}/run-async", "GET /vapt/registry/tools/{tool_id}/progress/{job_id}"] },
  { name: "Security findings", roles: "User", routes: ["GET /security-findings", "GET /security-findings/stats/summary", "GET /security-findings/stats/by-severity", "GET /security-findings/stats/by-tool"] },
  { name: "Incident management", roles: "User", routes: ["GET /incidents/", "GET /incidents/{incident_id}", "GET /incidents/{incident_id}/history"] },
  { name: "SIEM logs", roles: "User", routes: ["GET /logs/access"] },
  { name: "User reports", roles: "User", routes: ["GET /vapt/reporting/history", "GET /reports/user/history", "GET /vapt/reporting/{job_id}/download/{format_name}", "GET /reports/user/{report_id}/download"] },
  { name: "Admin reports", roles: "Admin", routes: ["GET /reports/admin/summary", "GET /reports/admin/history", "GET /reports/admin/{report_id}/download"] },
];

function CopyValue({ value }) {
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      window.prompt("Copy this URL", value);
    }
  };
  return <button onClick={copy} className="shrink-0 rounded border border-white/10 px-3 py-2 text-xs text-gray-300 hover:border-red-500 hover:text-white">Copy</button>;
}

export default function DeploymentLinks({ role = "User" }) {
  const frontend = window.location.origin;
  const visibleModules = serverModules.filter(item => item.roles === "Admin + User" || item.roles === role);

  return <div className="space-y-6 text-gray-200">
    <header>
      <p className="text-xs uppercase tracking-[0.25em] text-red-500">Deployment reference</p>
      <h1 className="mt-2 text-3xl font-bold text-white">Module & Server Links</h1>
      <p className="mt-2 max-w-3xl text-sm leading-6 text-gray-400">
        These are the modules whose current screens fetch results from the backend. Share the configured service URLs and route list with your deployment teammate. Menu sections without a live backend result connection are intentionally omitted.
      </p>
    </header>

    <section className="grid gap-3 md:grid-cols-3">
      {[['Frontend', frontend], ['Backend API', API_BASE_URL], ['WebSocket', WS_BASE_URL]].map(([label, value]) =>
        <div key={label} className="rounded-lg border border-white/10 bg-[#0d0d0d] p-4">
          <p className="text-xs uppercase tracking-wider text-gray-500">{label}</p>
          <div className="mt-3 flex items-center gap-3">
            <code className="min-w-0 flex-1 break-all text-sm text-red-300">{value}</code>
            <CopyValue value={value} />
          </div>
        </div>
      )}
    </section>

    <section className="overflow-hidden rounded-lg border border-white/10 bg-[#0d0d0d]">
      <div className="border-b border-white/10 p-5">
        <h2 className="text-lg font-semibold text-white">Backend-connected modules · {role}</h2>
        <p className="mt-1 text-sm text-gray-400">Routes are relative to the Backend API URL above. Protected routes require the corresponding signed-in role. Braces mark values supplied by the screen, such as a job or report ID.</p>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[800px] text-left text-sm">
          <thead className="text-xs uppercase tracking-wider text-gray-500"><tr>
            {["Module", "Role", "Backend routes used for results"].map(label => <th key={label} className="px-5 py-3">{label}</th>)}
          </tr></thead>
          <tbody>{visibleModules.map(item => <tr key={item.name} className="border-t border-white/10">
            <td className="px-5 py-4 font-medium text-white">{item.name}</td>
            <td className="px-5 py-4 text-gray-400">{item.roles}</td>
            <td className="px-5 py-4"><ul className="space-y-2">{item.routes.map(route => <li key={route}><code className="text-red-300">{route}</code></li>)}</ul></td>
          </tr>)}</tbody>
        </table>
      </div>
    </section>
    <p className="text-xs leading-5 text-gray-500">For deployment, configure <code>VITE_API_BASE_URL</code> and, if used by your deployment, <code>VITE_WS_BASE_URL</code>. Use the HTTPS service URLs supplied by your deployment team; this page does not store credentials.</p>
  </div>;
}
