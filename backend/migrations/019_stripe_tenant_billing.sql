-- Stripe subscription state for tenant workspaces.
-- Existing tenants remain exempt; new registrations set billing_exempt=false.
BEGIN;

ALTER TABLE clients
    ADD COLUMN IF NOT EXISTS billing_exempt BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS billing_status VARCHAR(32) NOT NULL DEFAULT 'legacy_exempt',
    ADD COLUMN IF NOT EXISTS billing_plan_key VARCHAR(80),
    ADD COLUMN IF NOT EXISTS stripe_customer_id VARCHAR(120),
    ADD COLUMN IF NOT EXISTS stripe_subscription_id VARCHAR(120),
    ADD COLUMN IF NOT EXISTS billing_updated_at TIMESTAMP;

CREATE UNIQUE INDEX IF NOT EXISTS uq_clients_stripe_customer_id
    ON clients (stripe_customer_id)
    WHERE stripe_customer_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_clients_stripe_subscription_id
    ON clients (stripe_subscription_id)
    WHERE stripe_subscription_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS stripe_webhook_events (
    id SERIAL PRIMARY KEY,
    event_id VARCHAR(120) NOT NULL UNIQUE,
    event_type VARCHAR(120) NOT NULL,
    processed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS ix_stripe_webhook_events_event_id
    ON stripe_webhook_events (event_id);

COMMIT;
