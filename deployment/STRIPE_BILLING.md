# Stripe tenant subscriptions

The platform uses Stripe Checkout in subscription mode. The browser receives a hosted Checkout URL. Stripe secret keys and recurring Price IDs stay on the backend. A signed Stripe webhook is the source of truth for subscription and payment status.

## Configure Stripe

1. Use the company’s Stripe account and create approved recurring Products and Prices. Keep the Stripe secret key and webhook signing secret in the backend service environment, never in frontend variables or Git.
2. Configure `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `FRONTEND_PUBLIC_URL`, and `STRIPE_BILLING_PLANS_JSON` in the private backend environment file. Use a test key and test Price ID for integration checks.
3. Configure the Stripe webhook endpoint at `POST https://<backend-host>/billing/webhook` for `checkout.session.completed`, `customer.subscription.created`, `customer.subscription.updated`, `customer.subscription.deleted`, `invoice.paid`, and `invoice.payment_failed`.
4. Ensure the existing database has migrations 019 and 020 applied. They add the Stripe tenant billing fields and payment dashboard tables. The Razorpay migration 021 and tables may remain as historical data; do not drop them as part of switching providers.
5. Restart the backend and frontend services after deployment. Configure the same webhook URL and secret in the company Stripe account for the correct test or live mode.

Example plan configuration:

```dotenv
STRIPE_SECRET_KEY=sk_test_...
STRIPE_WEBHOOK_SECRET=whsec_...
FRONTEND_PUBLIC_URL=https://<frontend-host>
STRIPE_BILLING_PLANS_JSON=[{"key":"standard-monthly","name":"Standard","description":"SOC workspace subscription","price_id":"price_...","interval":"month"}]
```

The Stripe `price_id` controls the actual charge. `amount_minor`, `currency`, and `interval` are optional display labels; if used, match them to the Stripe Price. Keep the plan list empty until the company has approved and configured its prices.

## Verify the integration

1. Open **Workspace → Billing & Subscription** as a user linked to an organization and confirm the configured plans appear.
2. Start Checkout using test mode and complete a Stripe test payment.
3. Confirm Stripe delivers the signed webhook and the tenant status updates from the webhook event.
4. Check **Billing & Payments → Payment Dashboard** as an administrator for the subscription, invoice, and webhook records.

Do not grant workspace access based only on the browser redirect. The signed webhook updates billing status. Switching the application provider does not migrate or cancel any existing Razorpay subscriptions; the company must handle those separately in its Razorpay account.
