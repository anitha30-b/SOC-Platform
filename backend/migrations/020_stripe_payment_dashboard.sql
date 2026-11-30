-- Persist invoice payment events and associate received webhooks with tenants.
BEGIN;

ALTER TABLE stripe_webhook_events
    ADD COLUMN IF NOT EXISTS client_id INTEGER
        REFERENCES clients(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS ix_stripe_webhook_events_client_id
    ON stripe_webhook_events (client_id);

CREATE TABLE IF NOT EXISTS stripe_payment_records (
    id SERIAL PRIMARY KEY,
    client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    stripe_invoice_id VARCHAR(120) NOT NULL UNIQUE,
    stripe_subscription_id VARCHAR(120),
    amount_paid BIGINT NOT NULL DEFAULT 0,
    currency VARCHAR(10) NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'pending',
    paid_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS ix_stripe_payment_records_client_id
    ON stripe_payment_records (client_id);
CREATE INDEX IF NOT EXISTS ix_stripe_payment_records_invoice_id
    ON stripe_payment_records (stripe_invoice_id);
CREATE INDEX IF NOT EXISTS ix_stripe_payment_records_subscription_id
    ON stripe_payment_records (stripe_subscription_id);
CREATE INDEX IF NOT EXISTS ix_stripe_payment_records_paid_at
    ON stripe_payment_records (paid_at);

COMMIT;
