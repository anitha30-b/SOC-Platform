# Verification before publishing

Publication is paused. The review changes must be verified together before a
later GitHub push and company deployment. The earlier report-only push helper
is superseded. The combined verification-only package is prepared for a Kali
run against an isolated copy before any source integration or GitHub push.
Company tool diagnostics remain pending; do not publish the report-only fix.

## Corrections prepared

- Stage 08/09 selectors use personally owned completed assessment records,
  including scans with zero findings. Nmap browser exports remain distinct
  from saved VAPT reports; the screens explain the generation steps.
- Admin overview uses the API's actual assessment status fields. Partial
  completion and unknown states retain warning/neutral styles. Counts,
  distribution, target lists and creation activity come from saved records.
- The overview period filter and refresh button work. Assessment Monitoring
  is reachable from the menu and overview links. The measured health view
  replaces the fixed 100-percent gauge and fabricated component readiness.
- Health endpoints distinguish intentionally disabled listeners/collectors
  from enabled services that have failed. Disabled collectors do not invoke
  journal commands when their health page is opened.
- Saved report severity charts accept the backend's lowercase buckets and
  preserve informational and unrated findings. Unavailable CVSS values stay
  unscored; an actual CVSS 0 remains 0.
- The batch verifier supports Windows asyncio's internal socketpair while
  blocking target sockets and tool commands. The driver import test uses
  its own controlled Python child. Failed checks can be rerun by allowlisted
  name with `--only`.

- The combined-tool view distinguishes saved assessment IDs from the browser
  run reference. New runs capture browser elapsed time; older results identify
  how many tools supplied timing instead of presenting one short tool duration
  as the total assessment duration.

- Failed or unavailable Nuclei/ZAP scans no longer show successful empty-scan
  messages or unconfirmed zero counts. Start, progress and native failure
  handlers retain compact diagnostic records and job IDs instead of discarding
  them during the combined-results redirect. Axios request configuration and
  authorization headers are excluded; partial native findings remain visible.

- The normal-user picker respects Masscan's existing administrator-only launch
  route, without changing any catalogue grant. Hydra/John no longer submit
  invented accounts or /tmp files from the URL-only form. They explain their
  approved input requirements; input-only and mixed batches finish loading.
- Credential routes now authenticate actors, enforce tool permissions on starts,
  and restrict progress/results/cancellation to the job's captured owner.
  Legacy in-memory jobs without owners are inaccessible. Input paths must remain
  under an approved per-owner directory; nonzero tool exits retain failed status.
  No credentials, inputs or permissions are created by this update.

## Local evidence and limits

The review includes 75 allowlisted checks across backend regressions, detection
engines, frontend regressions, test isolation and production build. Results
were collected across a main batch and targeted reruns after runner fixes.
The driver check's original batch failure was caused by nesting its controlled
Python child inside the general no-process guard; it passes through its
reviewed standalone path. The final review package reruns the full allowlist.

The newest full 74-check run did not finish. Automatic approval review blocked
its session after flagging an external Visual Studio telemetry request with an
unknown payload; that command was not retried. The saved summary records only
the first six passing checks. Do not represent this as a 74/74 pass. The earlier
targeted run passed credential authorization/file-scope tests (one Windows
symlink skip), catalogue permissions, failed-scan evidence, input requirements,
display callbacks and production build. Its report-count fixture was then
updated to load the new shared status helper. A separate frontend-only run
passed all 26 count/report callbacks, all 22 display callbacks and input/mixed
batch handling. The subsequently added HTTPS preservation test and final full
startup/build acceptance still need a completed verification run.

The subsequent Kali runner adds a tested Python socket guard to all verification
Python processes, allowing loopback test services while rejecting external DNS,
connect, bind and datagram operations through Python sockets. Its five stdlib
guard tests passed locally. This is not an OS sandbox for arbitrary native
binaries. Dependency installation uses package registries before that guard is
enabled. The blocked Windows full-backend command is not retried by this runner.

## Kali verification procedure

Run the shared `verify_soc_combined_update.py` from the integration repository
with its accompanying `outputs/combined_verification` package present. It
requires the reviewed base commit and a clean tracked working tree. It never
fetches GitHub or switches, merges, resets, commits or pushes the working branch.

The runner creates `.backups/combined_kali_verification_<timestamp>/` containing
an independent candidate checkout, fresh Python environment, frontend dependencies,
per-step logs and `summary.json`. It verifies the source manifest, installs pinned
Python requirements and locked npm dependencies, runs all 75 reviewed checks,
and starts/stops only its own disposable loopback PostgreSQL/Uvicorn services.
All existing firewall, collectors and monitoring controls stay disabled in tests.
It does not load a private .env or ask for real account credentials.

`RESULT: passed_local_verification` is evidence for that exact source snapshot,
not a live-tool or company-server acceptance pass. Any `needs_attention` result
stops the sequence and retains diagnostics. Send the final result and saved
report path for review. The helper never applies or publishes the candidate,
including after a passing result. Manual UI and company tool acceptance remain
separate steps before deployment.

Additional checks exercise all seven full-application startup regressions with
a fresh temporary SQLite database, three disposable PostgreSQL verifier tests,
and a built-frontend browser test with synthetic API responses. Browser checks
cover desktop/mobile layout, status colours, the creation-period filter,
measured/disabled health and assessment navigation. Synthetic browser fixtures
are not company-server acceptance evidence.

The company's PostgreSQL startup and live tools must be checked on the Linux
host. The verification-only helper creates a private disposable PostgreSQL
cluster and tests the real backend against that cluster. It never loads the
company/development database credentials or restarts their services.

## Module coverage ledger

This table covers the 23 current user navigation groups. Tests cover the
specified contracts; they do not certify every page or every endpoint in a group.

| Module | Local evidence | Company acceptance still needed |
| --- | --- | --- |
| SOC Overview | User metric/scope regressions; corrected admin totals and browser checks | Compare deployed cards with saved records after update |
| Asset Management | Registration, owner/client scope, Nmap inventory and admin discovery linkage | Owner/admin/second-account checks for each registered asset type |
| Attack Surface | Subdomain parsing, profiles, permissions, saved history and UI tests | Authorized DNS acceptance and remaining attack-surface views |
| Security Testing | Registry job authorization; Nmap/Nuclei/ZAP workflow and report contracts | Verify configured tools individually under the service account; catalogue visibility is insufficient |
| Vulnerability Management | Finding/severity/CVSS and report linkage regressions | Positive saved finding, remediation and report comparison |
| Server Security | Related asset and log scope tests | Agent/telemetry ingestion and recorded-data views; no shared-host firewall action was exercised |
| Network Security | Correlation, threshold and telemetry regressions | Authorized packet/IDS ingestion and service privileges |
| Identity Security | Identity matching and scoped event tests | Authentication evidence views; group/MFA pages currently declare unavailable functionality |
| Secrets Security | Personal authorization and filtering tests | Configured repository-scanning/provider acceptance; no live credentials inspected |
| SIEM | Log/event ownership, search, stale-response and responsiveness regressions | Actual company ingestion, WebSockets, pagination and source availability |
| Detection | Threshold, correlation, anomaly and configuration contract tests | Controlled company event-to-detection-to-alert test |
| Alerts | Detection-engine alert output and related event authorization | Acknowledge/resolve/suppress workflow with two accounts |
| Incidents | Incident authorization, eligible-event linkage and case tests | Assignment, investigation, resolution and history on company fixtures |
| Threat Intelligence | IOC matching/authorization and catalogue tests | Configured feed/provider and enrichment acceptance |
| Threat Hunting | Query authorization and identity matching tests | Queries against company-owned fixture events |
| MITRE ATT&CK | Bundled catalogue and coverage tests | Confirm reference data loading and evidence links on deployment |
| Security Configuration | Related scoped record tests and route preservation | Validate evidence views; no hardening or host configuration change performed |
| SOAR / Automation | Navigation and relevant detection/response contracts | Controlled workflow acceptance; approval view currently declares unavailable functionality |
| Risk Management | Scoped saved risk queries and actual risk/report worker contracts | Generate risk for the existing owned assessment and compare UI data |
| Security Assessment | Navigation and associated assessment/asset contracts | Exercise each intended network/configuration/audit/QA workflow |
| Reports | Ownership and download authorization; zero-finding generation/history; formats and UI regressions | Owner creates saved report; other account cannot list or download it. Scheduled reports are currently unavailable |
| Notifications | Authorization, privacy and job-event ownership tests | Real notification delivery only for company-authorized channels/recipients |
| Workspace | Support/privacy, uptime authorization and copilot regressions; route preservation | Profile/support/uptime checks and configured copilot/provider acceptance |

## Company host requirements to confirm

- Use `python deployment/check_server_prerequisites.py` under the backend
  service account and its normal PATH. This inventories packages, executable
  presence and wordlist files without starting security tools or reading .env.
- Confirm the deployed revision, Python requirements, frontend build,
  reverse-proxy `/api/` routing, WebSocket upgrade support and service restart.
- Confirm the company-approved values of the existing startup controls.
  Disabled ingestion/listeners/monitoring explain missing live observations;
  the platform must not describe those services as operational.
- HTTPS or an approved private network is still needed for the next credentialed
  remote checks. The last supplied company address used HTTP.
- Keep a single API worker until restart/multiple-worker behavior of remaining
  in-memory jobs has been accepted. Verify saved results after a controlled
  restart during a company-approved window.
- Database migration/backup procedures, TLS, tool permissions, actual live
  provider integrations and production capacity remain company acceptance work.
  This review did not deploy, scan company targets or test payment processing.

## Latest company multi-tool evidence

The screenshot from Anitha's account shows 18 selected tool outcomes: 5 completed,
4 with warnings and 9 failed/unavailable. This is a partial run, not an acceptance
pass. The failed tools include Masscan, ZAP, TShark, Wireshark, Snort, Metasploit,
Hydra, John and Nuclei. The screenshots do not include their error details, so
missing executables, service availability, permissions and input/profile problems
remain hypotheses until the existing job diagnostics are inspected. No repeat
scan is required to collect those errors.

The later expanded company screenshots also confirm a frontend contradiction:
Nuclei is marked Failed while its empty-state text claims completion. The source
error handlers discard some failures from the combined payload. Both behaviors
are corrected locally. Errors already discarded by the deployed page cannot be
recovered from the new code; existing backend/request logs are still required.

The latest raw-evidence screenshots show `{}` for both Nuclei and OWASP ZAP.
No error reason or job ID is present in those frontend payloads.

Subsequent read-only browser requests supplied by Anitha confirm `/api/auth/me`
HTTP 200 with role_id 1 and `/api/vapt/zap/status` HTTP 200 with status `offline`.
The SOC API answered; the configured ZAP version endpoint was not usable by
that backend at the time of the check. This does not identify whether the fault
is the daemon, network address, API access/key or response format. It does not
prove active scanning works if a later version request succeeds.

Console evidence: Masscan launch 403, Hydra/John launch 400, ZAP scan 502.
Masscan's source route requires role 3 even if the catalogue grants permission.
The deployed credential form submits placeholder inputs; backend response bodies
are still needed to establish each original 400 reason. Do not bypass either
restriction. Nuclei, packet/IDS, Metasploit and warning-result causes remain open.
Use existing request/worker logs and service-account readiness evidence before
any repeat scan. Browser contentScript warnings have not been attributed to SOC.

## Approved credential inputs

The URL-only VAPT form does not provision or launch credential tests. For a
separately approved credential workflow, the service administrator must stage
inputs under `SOC_CREDENTIAL_INPUT_ROOT/<authenticated user_id>/`. Empty root
configuration defaults to `backend/runtime_state/credential_inputs`. Relative
input names are resolved within that owner directory. Cross-owner, outside,
missing, empty and escaping symlink paths are rejected. Protect this directory
with service-account access controls; do not put inputs in Git. Files and job
outputs require their own retention policy. Existing private/local target
restrictions stay in force; no password-testing authorization is implied.

Local credential tests use only synthetic files and mocked workers. Windows may
skip the real symlink creation case if the OS denies it; the Linux verification
must exercise that case. Anonymous, role, same-client/other-owner, legacy-job,
permission, file traversal, nonzero-exit and HTTPS preservation checks still run.
