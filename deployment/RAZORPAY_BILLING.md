# Razorpay tenant subscriptions

The platform uses Razorpay Subscriptions and Razorpay Checkout. API credentials and webhook secrets stay on the backend. The browser receives only the public key ID and a subscription ID created by the backend.

## Set up Razorpay

1. Use a company owned and activated Razorpay account. Start with Test Mode keys while integrating.
2. Create recurring subscription plans in the Razorpay Dashboard. Copy each Razorpay Plan ID (`plan_...`) and configure it below. The amount and interval shown in the app are display labels; Razorpay's Plan ID controls billing.
3. Set the backend environment values. Never add API secrets to frontend variables or commit actual keys.
4. Apply `backend/migrations/021_razorpay_tenant_billing.sql` to the app database. Migrations 019 and 020 are historical Stripe schema migrations and must remain applied if the installation already used them.
5. In the Razorpay Dashboard, configure a webhook for `POST https://<backend-host>/billing/webhook`. Use a long random webhook secret and subscribe to subscription lifecycle events including `subscription.authenticated`, `subscription.activated`, `subscription.charged`, `subscription.pending`, `subscription.halted`, `subscription.cancelled`, `subscription.paused`, `subscription.resumed`, and `subscription.completed`. Add `payment.captured` and `payment.failed` if available for the account's subscription flow.
6. Copy the webhook signing secret into `RAZORPAY_WEBHOOK_SECRET`. Ensure the deployed backend is reachable over HTTPS from Razorpay.

## Backend configuration

```dotenv
RAZORPAY_KEY_ID=rzp_test_...
RAZORPAY_KEY_SECRET=...
RAZORPAY_WEBHOOK_SECRET=...
RAZORPAY_BILLING_PLANS_JSON=[{"key":"standard-monthly","name":"Standard","description":"SOC workspace subscription","plan_id":"plan_...","total_count":12,"amount_minor":199900,"currency":"INR","interval":"month"}]
```

`amount_minor` and `currency` are optional display labels. INR values are in paise, so `199900` displays as ₹1,999. The Razorpay Plan ID is authoritative. `total_count` is the number of billing cycles for that subscription. Use `[]` to keep checkout unavailable until approved plans are configured.

## Local integration flow

1. Apply migration 021 to the local test database.
2. Set Test Mode key ID, key secret, a Test Mode Plan ID, and a webhook secret in the backend environment.
3. Start the backend and frontend, sign in as a client linked to an organization, and open **Workspace → Billing & Subscription**.
4. Select a plan and finish the Razorpay test checkout. The backend verifies Razorpay's checkout signature and queries Razorpay for the subscription's current state. Access is enabled only when the subscription is active.
5. Use Razorpay's webhook test or a reachable HTTPS development endpoint to confirm the signed webhook updates subscription status and records payment events. Check the user's payment history and the admin **Billing & Payments → Payment Dashboard**.
6. Check cancelled, failed, halted, and resumed subscription flows before switching to Live Mode.

Webhook signatures are checked against the unmodified request body before it is parsed. Event IDs are stored to avoid processing the same webhook twice. Razorpay's webhook event is the source of truth for later payment and subscription changes.

Existing tenant billing exemptions are preserved. The migration adds Razorpay records and does not migrate historical Stripe payments. Do not use real payment credentials in local development or source control.
