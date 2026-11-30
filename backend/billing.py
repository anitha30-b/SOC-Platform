"""Stripe Checkout and subscription status for tenant billing."""
import hashlib
import hmac
import json
import os
import time
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from database import get_db
from models import Client, StripePaymentRecord, StripeWebhookEvent, User
from rbac import get_current_user, require_role


router = APIRouter(prefix="/billing", tags=["Billing"])
STRIPE_API = "https://api.stripe.com/v1"


def _plans() -> list[dict[str, Any]]:
    raw = os.getenv("STRIPE_BILLING_PLANS_JSON", "[]")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=503, detail="Stripe billing plan configuration is invalid.") from exc
    if not isinstance(parsed, list):
        raise HTTPException(status_code=503, detail="Stripe billing plan configuration must be a JSON list.")
    return [
        item for item in parsed
        if isinstance(item, dict) and item.get("key") and item.get("name") and str(item.get("price_id", "")).startswith("price_")
    ]


def _stripe_secret() -> str:
    secret = os.getenv("STRIPE_SECRET_KEY", "").strip()
    if not secret:
        raise HTTPException(status_code=503, detail="Stripe is not configured on this server yet.")
    return secret


def _tenant_for_user(user: User, db: Session) -> Client:
    if user.role_id != 1:
        raise HTTPException(status_code=403, detail="Tenant billing is available to client accounts only.")
    if user.client_id is None:
        raise HTTPException(status_code=400, detail="This user is not linked to a customer organization.")
    tenant = db.query(Client).filter(Client.id == user.client_id).first()
    if not tenant:
        raise HTTPException(status_code=404, detail="Customer organization was not found.")
    return tenant


def _payment_payload(payment: StripePaymentRecord, organization: str | None = None) -> dict[str, Any]:
    return {
        "organization": organization,
        "invoice_id": payment.stripe_invoice_id,
        "subscription_id": payment.stripe_subscription_id,
        "amount_minor": int(payment.amount_paid or 0),
        "currency": payment.currency,
        "status": payment.status,
        "paid_at": payment.paid_at.isoformat() if payment.paid_at else None,
        "created_at": payment.created_at.isoformat() if payment.created_at else None,
    }


@router.get("/status")
def billing_status(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    tenant = _tenant_for_user(user, db)
    payments = db.query(StripePaymentRecord).filter(
        StripePaymentRecord.client_id == tenant.id
    ).order_by(StripePaymentRecord.created_at.desc()).limit(25).all()
    return {
        "provider": "stripe",
        "organization": tenant.organization or tenant.name,
        "billing_exempt": bool(tenant.billing_exempt),
        "status": tenant.billing_status,
        "plan_key": tenant.billing_plan_key,
        "can_access": tenant.billing_exempt or tenant.billing_status in {"active", "trialing"},
        "plans": [
            {key: plan.get(key) for key in ("key", "name", "description", "amount_minor", "currency", "interval") if key in plan}
            for plan in _plans()
        ],
        "configured": bool(os.getenv("STRIPE_SECRET_KEY")) and bool(_plans()),
        "recent_payments": [_payment_payload(payment) for payment in payments],
    }


@router.get("/admin/overview")
def admin_billing_overview(
    admin: User = Depends(require_role(3)),
    db: Session = Depends(get_db),
):
    tenants = db.query(Client).filter(Client.billing_exempt.is_(False)).order_by(Client.id.desc()).all()
    tenant_by_id = {tenant.id: tenant for tenant in tenants}
    statuses: dict[str, int] = {}
    for tenant in tenants:
        key = (tenant.billing_status or "unknown").lower()
        statuses[key] = statuses.get(key, 0) + 1

    payments = db.query(StripePaymentRecord).order_by(
        StripePaymentRecord.created_at.desc()
    ).limit(100).all()
    payment_totals: dict[str, int] = {}
    paid_invoice_count = db.query(func.count(StripePaymentRecord.id)).filter(
        StripePaymentRecord.status == "paid"
    ).scalar() or 0
    for currency, total_minor in db.query(
        StripePaymentRecord.currency,
        func.sum(StripePaymentRecord.amount_paid),
    ).filter(StripePaymentRecord.status == "paid").group_by(StripePaymentRecord.currency).all():
        payment_totals[str(currency or "unknown").upper()] = int(total_minor or 0)

    recent_events = db.query(StripeWebhookEvent).order_by(
        StripeWebhookEvent.processed_at.desc()
    ).limit(50).all()

    return {
        "summary": {
            "billable_organizations": len(tenants),
            "active_subscriptions": statuses.get("active", 0) + statuses.get("trialing", 0),
            "past_due_subscriptions": statuses.get("past_due", 0),
            "pending_subscriptions": statuses.get("pending", 0),
            "paid_invoices_recorded": paid_invoice_count,
            "paid_totals_by_currency_minor": payment_totals,
        },
        "subscriptions": [
            {
                "client_id": tenant.id,
                "organization": tenant.organization or tenant.name,
                "email": tenant.email,
                "plan_key": tenant.billing_plan_key,
                "status": tenant.billing_status,
                "updated_at": tenant.billing_updated_at.isoformat() if tenant.billing_updated_at else None,
            }
            for tenant in tenants
        ],
        "recent_payments": [
            _payment_payload(payment, tenant_by_id.get(payment.client_id).organization or tenant_by_id.get(payment.client_id).name
                             if tenant_by_id.get(payment.client_id) else None)
            for payment in payments
        ],
        "recent_webhook_events": [
            {
                "event_id": event.event_id,
                "event_type": event.event_type,
                "client_id": event.client_id,
                "processed_at": event.processed_at.isoformat() if event.processed_at else None,
            }
            for event in recent_events
        ],
    }


@router.post("/checkout")
async def create_checkout_session(
    body: dict[str, str],
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    tenant = _tenant_for_user(user, db)
    if tenant.billing_exempt:
        raise HTTPException(status_code=400, detail="This organization is exempt from subscription billing.")
    if tenant.billing_status in {"active", "trialing"}:
        raise HTTPException(status_code=409, detail="This organization already has an active subscription.")
    plan_key = str(body.get("plan_key", "")).strip()
    plan = next((item for item in _plans() if item.get("key") == plan_key), None)
    if not plan:
        raise HTTPException(status_code=400, detail="Choose a valid, server-configured subscription plan.")

    secret = _stripe_secret()
    frontend_url = os.getenv("FRONTEND_PUBLIC_URL", "http://127.0.0.1:5173").rstrip("/")
    form: dict[str, str] = {
        "mode": "subscription",
        "success_url": f"{frontend_url}/?billing=success",
        "cancel_url": f"{frontend_url}/?billing=cancelled",
        "client_reference_id": str(tenant.id),
        "line_items[0][price]": str(plan["price_id"]),
        "line_items[0][quantity]": "1",
        "subscription_data[metadata][client_id]": str(tenant.id),
        "subscription_data[metadata][plan_key]": plan_key,
        "metadata[client_id]": str(tenant.id),
        "metadata[plan_key]": plan_key,
    }
    if tenant.stripe_customer_id:
        form["customer"] = tenant.stripe_customer_id
    else:
        form["customer_email"] = tenant.email

    try:
        async with httpx.AsyncClient(timeout=20) as client:
            response = await client.post(
                f"{STRIPE_API}/checkout/sessions",
                data=form,
                auth=(secret, ""),
                headers={"Idempotency-Key": f"tenant-{tenant.id}-{plan_key}-{int(time.time())}"},
            )
        response.raise_for_status()
        session = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=502, detail="Stripe could not create a checkout session.") from exc

    if not session.get("url"):
        raise HTTPException(status_code=502, detail="Stripe returned no checkout URL.")
    tenant.billing_plan_key = plan_key
    tenant.billing_status = "pending"
    tenant.billing_updated_at = datetime.utcnow()
    db.commit()
    return {"checkout_url": session["url"], "session_id": session.get("id")}


def _verify_stripe_signature(payload: bytes, signature_header: str, secret: str) -> bool:
    timestamp = None
    signatures = []
    for element in signature_header.split(","):
        key, separator, value = element.partition("=")
        if not separator:
            continue
        if key == "t":
            timestamp = value
        elif key == "v1":
            signatures.append(value)
    if not timestamp or not signatures:
        return False
    try:
        timestamp_int = int(timestamp)
    except ValueError:
        return False
    if abs(int(time.time()) - timestamp_int) > 300:
        return False
    signed_payload = timestamp.encode("ascii") + b"." + payload
    expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, candidate) for candidate in signatures)


@router.post("/webhook")
async def stripe_webhook(request: Request, db: Session = Depends(get_db)):
    secret = os.getenv("STRIPE_WEBHOOK_SECRET", "").strip()
    if not secret:
        raise HTTPException(status_code=503, detail="Stripe webhook signing secret is not configured.")
    payload = await request.body()
    signature = request.headers.get("stripe-signature", "")
    if not _verify_stripe_signature(payload, signature, secret):
        raise HTTPException(status_code=400, detail="Invalid Stripe webhook signature.")
    try:
        event = json.loads(payload)
        event_id = str(event["id"])
        event_type = str(event["type"])
        obj = event["data"]["object"]
    except (ValueError, KeyError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="Malformed Stripe webhook event.") from exc

    if db.query(StripeWebhookEvent).filter(StripeWebhookEvent.event_id == event_id).first():
        return {"received": True, "duplicate": True}

    tenant = None
    metadata = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
    invoice_parent = obj.get("parent") if isinstance(obj.get("parent"), dict) else {}
    invoice_subscription_details = invoice_parent.get("subscription_details") if isinstance(invoice_parent.get("subscription_details"), dict) else {}
    if not metadata and isinstance(invoice_subscription_details.get("metadata"), dict):
        metadata = invoice_subscription_details["metadata"]
    tenant_id = obj.get("client_reference_id") or metadata.get("client_id")
    if tenant_id:
        try:
            tenant = db.query(Client).filter(Client.id == int(tenant_id)).first()
        except (ValueError, TypeError):
            tenant = None
    if tenant is None and obj.get("customer"):
        tenant = db.query(Client).filter(Client.stripe_customer_id == str(obj["customer"])).first()
    object_subscription_id = obj.get("subscription") or invoice_subscription_details.get("subscription")
    if event_type.startswith("customer.subscription."):
        object_subscription_id = obj.get("id") or object_subscription_id
    if tenant is None and object_subscription_id:
        tenant = db.query(Client).filter(Client.stripe_subscription_id == str(object_subscription_id)).first()

    if tenant:
        customer_id = obj.get("customer")
        if customer_id:
            tenant.stripe_customer_id = str(customer_id)
        if event_type == "checkout.session.completed":
            subscription_id = obj.get("subscription")
            if subscription_id:
                tenant.stripe_subscription_id = str(subscription_id)
            if obj.get("payment_status") == "paid":
                tenant.billing_status = "active"
        elif event_type.startswith("customer.subscription."):
            if obj.get("id"):
                tenant.stripe_subscription_id = str(obj["id"])
            tenant.billing_status = str(obj.get("status", "pending"))[:32]
            if metadata.get("plan_key"):
                tenant.billing_plan_key = str(metadata["plan_key"])[:80]
        elif event_type == "invoice.paid":
            tenant.billing_status = "active"
        elif event_type == "invoice.payment_failed":
            tenant.billing_status = "past_due"
        tenant.billing_updated_at = datetime.utcnow()

    if tenant and event_type in {"invoice.paid", "invoice.payment_failed"} and obj.get("id"):
        invoice_id = str(obj["id"])
        payment = db.query(StripePaymentRecord).filter(
            StripePaymentRecord.stripe_invoice_id == invoice_id
        ).first()
        if payment is None:
            payment = StripePaymentRecord(
                client_id=tenant.id,
                stripe_invoice_id=invoice_id,
                currency=str(obj.get("currency") or "usd").upper(),
            )
            db.add(payment)
        payment.client_id = tenant.id
        payment.stripe_subscription_id = str(
            obj.get("subscription") or invoice_subscription_details.get("subscription") or tenant.stripe_subscription_id or ""
        ) or None
        payment.amount_paid = int(obj.get("amount_paid") or 0)
        payment.currency = str(obj.get("currency") or "usd").upper()
        payment.status = "paid" if event_type == "invoice.paid" else "failed"
        paid_at = (obj.get("status_transitions") or {}).get("paid_at") if isinstance(obj.get("status_transitions"), dict) else None
        if paid_at:
            payment.paid_at = datetime.fromtimestamp(int(paid_at), tz=timezone.utc).replace(tzinfo=None)
        elif event_type == "invoice.paid":
            payment.paid_at = datetime.utcnow()
        else:
            payment.paid_at = None

    db.add(StripeWebhookEvent(event_id=event_id, event_type=event_type, client_id=tenant.id if tenant else None))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        return {"received": True, "duplicate": True}
    return {"received": True}
