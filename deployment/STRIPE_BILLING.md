# Stripe billing retired

This project now uses Razorpay for subscription checkout and payment webhooks. Do not configure Stripe keys for the current billing routes. Follow [`RAZORPAY_BILLING.md`](RAZORPAY_BILLING.md) and apply migration `021_razorpay_tenant_billing.sql`.

The earlier Stripe migrations and database tables remain in the repository so installations that already applied them do not lose historical records. No Stripe payment history is copied into Razorpay records.
