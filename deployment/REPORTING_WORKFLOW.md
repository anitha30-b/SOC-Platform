# Saved Security Reports

The Nmap results page's JSON, HTML and PDF buttons export the scan in the
browser. They do not create a `VAPTReportRun` and therefore do not add an entry
to Reports > Security Reports. The scan assessment and network discovery
history are saved separately.

To create a saved VAPT report, log in as the assessment's owner:

1. Open Security Testing > VAPT Testing > Stage 08 Risk Assessment.
2. Select the existing completed assessment and run its risk assessment.
3. Return to Stage 09 > VAPT Report Generator. Select the same assessment
   and click Generate VAPT Report. Wait for completed status.
4. Open Reports > Security Reports and refresh. The saved report should
   appear with its assessment ID and available download formats.

No new scan is necessary. The risk/report selectors now use the owned
assessment catalogue rather than finding rows, so completed scans with zero
findings are selectable. Partial completion remains labelled with its recorded
status. Running and failed scans are excluded from the selector.

The VAPT report contains saved risk and vulnerability-finding data. It does not
replace the Nmap port/service export. Zero reported vulnerabilities do not
establish that a target is secure or that all tools were exercised.

## Applying this correction

Deploy backend and frontend together: pull the integration branch, rebuild
the frontend with the lockfile, publish the new build through the existing
deployment process, and restart the backend service. No new dependencies,
schema migration, permission grants or scanner configuration are required.
Retain the company's existing startup controls and private environment.

After deployment, verify that the owner can select a completed zero-finding
assessment, generate the report and retrieve it from Security Reports.
Use a second normal account to verify both that the report is absent from
its list and that the owner's report download returns 404. Report access and
assessment selection remain personal, including for users in the same client.
