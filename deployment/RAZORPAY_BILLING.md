# Razorpay billing retired

Stripe is the active payment provider. Configure it using [`STRIPE_BILLING.md`](STRIPE_BILLING.md).

The historical migration `021_razorpay_tenant_billing.sql` and Razorpay tables are retained to preserve existing database history. This application version does not create Razorpay checkouts or process Razorpay webhooks. Existing Razorpay subscriptions, if any, are not automatically migrated or canceled.
