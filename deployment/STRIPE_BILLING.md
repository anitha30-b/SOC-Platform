# Stripe tenant subscriptions

The platform uses Stripe Checkout in subscription mode. The browser receives only a Checkout URL; Stripe secret keys and plan Price IDs stay on the backend. Tenant access is granted only after a signed Stripe webhook confirms an active or trialing subscription.

## Prerequisites

1. The company must have an activated Stripe account. Stripe currently requires businesses in India to request an invite; India accounts also do not support local UPI or netbanking. Confirm the account and payment-method requirements with the team lead before relying on this integration.
2. In Stripe, create the recurring Products and Prices the company has approved. Do not invent plan prices in source code.
3. Add the server settings below to the backend environment. Keep both secret keys out of Git and frontend variables.
4. Apply `backend/migrations/019_stripe_tenant_billing.sql` and `backend/migrations/020_stripe_payment_dashboard.sql` to the target database before deploying this application version. If migration 019 is already applied, only migration 020 is needed.
5. In the Stripe dashboard, create a webhook endpoint for `POST https://<backend-host>/billing/webhook`. Subscribe it to at least `checkout.session.completed`, `customer.subscription.created`, `customer.subscription.updated`, `customer.subscription.deleted`, `invoice.paid`, and `invoice.payment_failed`. Copy the endpoint signing secret to `STRIPE_WEBHOOK_SECRET`.

## Backend settings

```dotenv
STRIPE_SECRET_KEY=sk_test_...   # use a restricted test key for integration checks
STRIPE_WEBHOOK_SECRET=whsec_...
FRONTEND_PUBLIC_URL=https://<frontend-host>
STRIPE_BILLING_PLANS_JSON=[{"key":"standard-monthly","name":"Standard","description":"SOC workspace subscription","price_id":"price_...","interval":"month"}]
```

`amount_minor`, `currency`, and `interval` are optional display labels. The Stripe `price_id` is authoritative for the charge. If you display a price, set the label fields to match the Stripe Price exactly. Use `[]` to keep checkout unavailable until the company has approved and configured its plans.

## Local test flow

1. Apply the migration and configure Stripe test keys, a test Price ID, and a webhook signing secret from Stripe CLI or the Stripe dashboard.
2. Register a user with an organization name. This creates a tenant in `pending` billing state.
3. Sign in and open **Workspace → Billing & Subscription**. Select the configured plan to open Stripe Checkout.
4. Complete a Stripe test payment. Confirm that the signed webhook reaches `/billing/webhook` and changes the tenant status to `active`.
5. Verify the tenant can access protected client routes after webhook confirmation. Test cancellation and failed-payment events before enabling live mode.

The **Workspace → Billing & Subscription** page shows a tenant's plan state and invoice history. Administrators can open **Billing & Payments → Payment Dashboard** to see billable organizations, subscription states, invoice records, paid totals by currency, and webhook activity. These panels only show records received from Stripe; they do not invent payments or estimates.

Never mark a tenant active based only on the browser redirect. The signed webhook is the source of truth. Existing tenants are grandfathered as billing-exempt by the migration; new registrations and admin-created client organizations require a subscription.
