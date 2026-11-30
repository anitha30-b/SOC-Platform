SOC Platform update bundle

The user overview uses the red, black, and white platform palette. No separate Module & Server Links dashboard is included. Backend-connected modules and routes are listed here for deployment handoff:
- Admin overview: GET /admin/dashboard, GET /admin/users, GET /admin/assessments
- User overview: GET /auth/me, GET /client/dashboard
- Asset inventory: GET /client/asset-inventory, /client/servers, /client/endpoints
- Attack surface: GET /client/external-attack-surface, /client/open-ports, /client/exposed-services
- VAPT testing/results: GET /vapt/registry, POST /vapt/registry/tools/{tool_id}/run-async, GET /vapt/registry/tools/{tool_id}/progress/{job_id}
- Findings: GET /security-findings and its stats routes
- Incident management: GET /incidents/ and incident detail/history routes
- SIEM logs: GET /logs/access
- Reports: user and admin report history/download routes

VAPT Select All now includes enabled backend-registry tools (including Nuclei and Subdomain Discovery) while respecting permissions.

Apply on Kali by extracting this ZIP into the project root:
  unzip -o SOC-Platform-integration-updates.zip -d /home/anitha/SOC-Platform-integration
Restart FastAPI and Vite after applying. No database migration is included.
