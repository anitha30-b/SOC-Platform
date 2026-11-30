-- Add Razorpay subscription identifiers, verified webhook receipts, and payments.
-- Stripe migrations remain in place for existing installations and history.
BEGIN;

ALTER TABLE clients
    ADD COLUMN IF NOT EXISTS razorpay_subscription_id VARCHAR(120);

CREATE UNIQUE INDEX IF NOT EXISTS uq_clients_razorpay_subscription_id
    ON clients (razorpay_subscription_id)
    WHERE razorpay_subscription_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS razorpay_webhook_events (
    id SERIAL PRIMARY KEY,
    event_id VARCHAR(120) NOT NULL UNIQUE,
    event_type VARCHAR(120) NOT NULL,
    client_id INTEGER REFERENCES clients(id) ON DELETE SET NULL,
    processed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS ix_razorpay_webhook_events_event_id
    ON razorpay_webhook_events (event_id);
CREATE INDEX IF NOT EXISTS ix_razorpay_webhook_events_client_id
    ON razorpay_webhook_events (client_id);

CREATE TABLE IF NOT EXISTS razorpay_payment_records (
    id SERIAL PRIMARY KEY,
    client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    razorpay_payment_id VARCHAR(120) NOT NULL UNIQUE,
    razorpay_subscription_id VARCHAR(120),
    amount_paid BIGINT NOT NULL DEFAULT 0,
    currency VARCHAR(10) NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'pending',
    paid_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS ix_razorpay_payment_records_client_id
    ON razorpay_payment_records (client_id);
CREATE INDEX IF NOT EXISTS ix_razorpay_payment_records_payment_id
    ON razorpay_payment_records (razorpay_payment_id);
CREATE INDEX IF NOT EXISTS ix_razorpay_payment_records_subscription_id
    ON razorpay_payment_records (razorpay_subscription_id);
CREATE INDEX IF NOT EXISTS ix_razorpay_payment_records_paid_at
    ON razorpay_payment_records (paid_at);

COMMIT;
