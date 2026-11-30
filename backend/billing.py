"""Razorpay Subscriptions and tenant billing status."""
import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from database import get_db
from models import Client, RazorpayPaymentRecord, RazorpayWebhookEvent, User
from rbac import get_current_user, require_role


router = APIRouter(prefix="/billing", tags=["Billing"])
RAZORPAY_API = "https://api.razorpay.com/v1"


def _plans() -> list[dict[str, Any]]:
    raw = os.getenv("RAZORPAY_BILLING_PLANS_JSON", "[]")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=503, detail="Razorpay billing plan configuration is invalid.") from exc
    if not isinstance(parsed, list):
        raise HTTPException(status_code=503, detail="Razorpay billing plans must be a JSON list.")
    return [
        item for item in parsed
        if isinstance(item, dict)
        and item.get("key")
        and item.get("name")
        and str(item.get("plan_id", "")).startswith("plan_")
        and str(item.get("total_count", "")).isdigit()
        and int(item.get("total_count", 0)) > 0
    ]


def _razorpay_credentials() -> tuple[str, str]:
    key_id = os.getenv("RAZORPAY_KEY_ID", "").strip()
    key_secret = os.getenv("RAZORPAY_KEY_SECRET", "").strip()
    if not key_id or not key_secret:
        raise HTTPException(status_code=503, detail="Razorpay is not configured on this server yet.")
    return key_id, key_secret


def _tenant_for_user(user: User, db: Session) -> Client:
    if user.role_id != 1:
        raise HTTPException(status_code=403, detail="Tenant billing is available to client accounts only.")
    if user.client_id is None:
        raise HTTPException(status_code=400, detail="This user is not linked to a customer organization.")
    tenant = db.query(Client).filter(Client.id == user.client_id).first()
    if not tenant:
        raise HTTPException(status_code=404, detail="Customer organization was not found.")
    return tenant


def _payment_payload(payment: RazorpayPaymentRecord, organization: str | None = None) -> dict[str, Any]:
    return {
        "organization": organization,
        "invoice_id": payment.razorpay_payment_id,
        "payment_id": payment.razorpay_payment_id,
        "subscription_id": payment.razorpay_subscription_id,
        "amount_minor": int(payment.amount_paid or 0),
        "currency": payment.currency,
        "status": payment.status,
        "paid_at": payment.paid_at.isoformat() if payment.paid_at else None,
        "created_at": payment.created_at.isoformat() if payment.created_at else None,
    }


@router.get("/status")
def billing_status(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    tenant = _tenant_for_user(user, db)
    payments = db.query(RazorpayPaymentRecord).filter(
        RazorpayPaymentRecord.client_id == tenant.id
    ).order_by(RazorpayPaymentRecord.created_at.desc()).limit(25).all()
    plans = _plans()
    return {
        "provider": "razorpay",
        "organization": tenant.organization or tenant.name,
        "billing_exempt": bool(tenant.billing_exempt),
        "status": tenant.billing_status,
        "plan_key": tenant.billing_plan_key,
        "can_access": tenant.billing_exempt or tenant.billing_status in {"active", "trialing"},
        "key_id": os.getenv("RAZORPAY_KEY_ID", "").strip() or None,
        "plans": [
            {key: plan.get(key) for key in ("key", "name", "description", "amount_minor", "currency", "interval") if key in plan}
            for plan in plans
        ],
        "configured": bool(os.getenv("RAZORPAY_KEY_ID"))
        and bool(os.getenv("RAZORPAY_KEY_SECRET"))
        and bool(os.getenv("RAZORPAY_WEBHOOK_SECRET"))
        and bool(plans),
        "recent_payments": [_payment_payload(payment) for payment in payments],
    }


@router.get("/admin/overview")
def admin_billing_overview(admin: User = Depends(require_role(3)), db: Session = Depends(get_db)):
    tenants = db.query(Client).filter(Client.billing_exempt.is_(False)).order_by(Client.id.desc()).all()
    tenant_by_id = {tenant.id: tenant for tenant in tenants}
    statuses: dict[str, int] = {}
    for tenant in tenants:
        key = (tenant.billing_status or "unknown").lower()
        statuses[key] = statuses.get(key, 0) + 1

    payments = db.query(RazorpayPaymentRecord).order_by(
        RazorpayPaymentRecord.created_at.desc()
    ).limit(100).all()
    payment_totals: dict[str, int] = {}
    paid_count = db.query(func.count(RazorpayPaymentRecord.id)).filter(
        RazorpayPaymentRecord.status == "paid"
    ).scalar() or 0
    for currency, total_minor in db.query(
        RazorpayPaymentRecord.currency,
        func.sum(RazorpayPaymentRecord.amount_paid),
    ).filter(RazorpayPaymentRecord.status == "paid").group_by(RazorpayPaymentRecord.currency).all():
        payment_totals[str(currency or "unknown").upper()] = int(total_minor or 0)

    events = db.query(RazorpayWebhookEvent).order_by(
        RazorpayWebhookEvent.processed_at.desc()
    ).limit(50).all()
    return {
        "summary": {
            "billable_organizations": len(tenants),
            "active_subscriptions": statuses.get("active", 0) + statuses.get("trialing", 0),
            "past_due_subscriptions": statuses.get("past_due", 0) + statuses.get("halted", 0),
            "pending_subscriptions": statuses.get("pending", 0) + statuses.get("created", 0) + statuses.get("authenticated", 0),
            "paid_invoices_recorded": paid_count,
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
            for event in events
        ],
    }


@router.post("/checkout")
async def create_subscription_checkout(body: dict[str, str], user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    tenant = _tenant_for_user(user, db)
    if tenant.billing_exempt:
        raise HTTPException(status_code=400, detail="This organization is exempt from subscription billing.")
    if tenant.billing_status in {"active", "trialing"}:
        raise HTTPException(status_code=409, detail="This organization already has an active subscription.")
    if tenant.razorpay_subscription_id and tenant.billing_status in {"created", "authenticated", "pending", "halted", "paused"}:
        raise HTTPException(status_code=409, detail="A Razorpay subscription is already awaiting action for this organization.")
    plan_key = str(body.get("plan_key", "")).strip()
    plan = next((item for item in _plans() if item.get("key") == plan_key), None)
    if not plan:
        raise HTTPException(status_code=400, detail="Choose a valid, server-configured Razorpay subscription plan.")
    key_id, key_secret = _razorpay_credentials()
    subscription_payload = {
        "plan_id": str(plan["plan_id"]),
        "total_count": int(plan["total_count"]),
        "quantity": int(plan.get("quantity", 1)),
        "customer_notify": False,
        "notes": {"client_id": str(tenant.id), "plan_key": plan_key},
    }
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            response = await client.post(
                f"{RAZORPAY_API}/subscriptions",
                json=subscription_payload,
                auth=(key_id, key_secret),
            )
        response.raise_for_status()
        subscription = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=502, detail="Razorpay could not create the subscription.") from exc
    subscription_id = subscription.get("id")
    if not subscription_id:
        raise HTTPException(status_code=502, detail="Razorpay returned no subscription ID.")
    tenant.razorpay_subscription_id = str(subscription_id)
    tenant.billing_plan_key = plan_key
    tenant.billing_status = str(subscription.get("status") or "created")[:32]
    tenant.billing_updated_at = datetime.utcnow()
    db.commit()
    return {
        "provider": "razorpay",
        "key_id": key_id,
        "subscription_id": str(subscription_id),
        "plan_key": plan_key,
        "plan_name": str(plan.get("name") or "SOC workspace subscription"),
        "customer_name": tenant.name,
        "customer_email": tenant.email,
    }


@router.post("/verify")
async def verify_subscription_checkout(body: dict[str, str], user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    tenant = _tenant_for_user(user, db)
    secret = os.getenv("RAZORPAY_KEY_SECRET", "").strip()
    if not secret:
        raise HTTPException(status_code=503, detail="Razorpay is not configured on this server yet.")
    payment_id = str(body.get("razorpay_payment_id", "")).strip()
    subscription_id = str(body.get("razorpay_subscription_id", "")).strip()
    signature = str(body.get("razorpay_signature", "")).strip()
    if not payment_id or not subscription_id or not signature:
        raise HTTPException(status_code=400, detail="Razorpay checkout verification fields are required.")
    if not tenant.razorpay_subscription_id or not hmac.compare_digest(tenant.razorpay_subscription_id, subscription_id):
        raise HTTPException(status_code=400, detail="The subscription does not match this organization.")
    expected = hmac.new(
        secret.encode("utf-8"),
        f"{payment_id}|{subscription_id}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise HTTPException(status_code=400, detail="Invalid Razorpay checkout signature.")
    # The Checkout signature proves the callback belongs to this subscription.
    # Use Razorpay's current subscription status as the source of entitlement;
    # mandate authorization alone does not necessarily mean a charge is active.
    key_id, key_secret = _razorpay_credentials()
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            response = await client.get(
                f"{RAZORPAY_API}/subscriptions/{subscription_id}",
                auth=(key_id, key_secret),
            )
        response.raise_for_status()
        subscription = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=502, detail="Razorpay could not confirm the subscription status.") from exc
    status = str(subscription.get("status") or "authenticated").lower()
    if status not in {"created", "authenticated", "active", "pending", "halted", "cancelled", "paused", "completed"}:
        status = "authenticated"
    tenant.billing_status = status
    tenant.billing_updated_at = datetime.utcnow()
    db.commit()
    return {"verified": True, "status": tenant.billing_status, "can_access": tenant.billing_status == "active"}


def _verify_webhook_signature(payload: bytes, signature: str, secret: str) -> bool:
    if not signature:
        return False
    expected = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


@router.post("/webhook")
async def razorpay_webhook(request: Request, db: Session = Depends(get_db)):
    webhook_secret = os.getenv("RAZORPAY_WEBHOOK_SECRET", "").strip()
    if not webhook_secret:
        raise HTTPException(status_code=503, detail="Razorpay webhook signing secret is not configured.")
    payload = await request.body()
    signature = request.headers.get("x-razorpay-signature", "")
    if not _verify_webhook_signature(payload, signature, webhook_secret):
        raise HTTPException(status_code=400, detail="Invalid Razorpay webhook signature.")
    try:
        event = json.loads(payload)
        event_type = str(event["event"])
        event_id = str(request.headers.get("x-razorpay-event-id") or hashlib.sha256(payload).hexdigest())
        webhook_payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
        subscription_data = webhook_payload.get("subscription") or {}
        subscription_obj = subscription_data.get("entity") if isinstance(subscription_data, dict) else {}
        payment_data = webhook_payload.get("payment") or {}
        payment_obj = payment_data.get("entity") if isinstance(payment_data, dict) else {}
        subscription_obj = subscription_obj if isinstance(subscription_obj, dict) else {}
        payment_obj = payment_obj if isinstance(payment_obj, dict) else {}
    except (ValueError, KeyError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="Malformed Razorpay webhook event.") from exc

    if db.query(RazorpayWebhookEvent).filter(RazorpayWebhookEvent.event_id == event_id).first():
        return {"received": True, "duplicate": True}

    notes = subscription_obj.get("notes") if isinstance(subscription_obj.get("notes"), dict) else {}
    client_id = notes.get("client_id")
    tenant = None
    if client_id:
        try:
            tenant = db.query(Client).filter(Client.id == int(client_id)).first()
        except (ValueError, TypeError):
            tenant = None
    subscription_id = subscription_obj.get("id") or payment_obj.get("subscription_id")
    if tenant is None and subscription_id:
        tenant = db.query(Client).filter(Client.razorpay_subscription_id == str(subscription_id)).first()

    if tenant:
        if subscription_id:
            tenant.razorpay_subscription_id = str(subscription_id)
        mapped_status = {
            "subscription.authenticated": "authenticated",
            "subscription.activated": "active",
            "subscription.charged": "active",
            "subscription.resumed": "active",
            "subscription.pending": "pending",
            "subscription.halted": "halted",
            "subscription.cancelled": "cancelled",
            "subscription.paused": "paused",
            "subscription.completed": "completed",
            "payment.failed": "past_due",
        }.get(event_type)
        if mapped_status:
            tenant.billing_status = mapped_status
        if notes.get("plan_key"):
            tenant.billing_plan_key = str(notes["plan_key"])[:80]
        tenant.billing_updated_at = datetime.utcnow()

    payment_id = payment_obj.get("id")
    if tenant and payment_id and event_type in {"subscription.charged", "payment.captured", "payment.failed"}:
        payment = db.query(RazorpayPaymentRecord).filter(
            RazorpayPaymentRecord.razorpay_payment_id == str(payment_id)
        ).first()
        if payment is None:
            payment = RazorpayPaymentRecord(
                client_id=tenant.id,
                razorpay_payment_id=str(payment_id),
                currency=str(payment_obj.get("currency") or "INR").upper(),
            )
            db.add(payment)
        payment.client_id = tenant.id
        payment.razorpay_subscription_id = str(payment_obj.get("subscription_id") or subscription_id or tenant.razorpay_subscription_id or "") or None
        payment.amount_paid = int(payment_obj.get("amount") or 0)
        payment.currency = str(payment_obj.get("currency") or "INR").upper()
        payment.status = "failed" if event_type == "payment.failed" else "paid"
        created_at = payment_obj.get("created_at")
        if created_at:
            payment.paid_at = datetime.fromtimestamp(int(created_at), tz=timezone.utc).replace(tzinfo=None)
        elif payment.status == "paid":
            payment.paid_at = datetime.utcnow()

    db.add(RazorpayWebhookEvent(event_id=event_id, event_type=event_type, client_id=tenant.id if tenant else None))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        return {"received": True, "duplicate": True}
    return {"received": True}
