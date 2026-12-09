import stripe
from flask import request

from .client import get_client


def stripe_webhook():
    payload = request.get_data()
    sig = request.headers.get("Stripe-Signature")
    event = stripe.Webhook.construct_event(payload, sig, "whsec_test")
    if event["type"] == "invoice.paid":
        return "paid"
    elif event["type"] == "customer.subscription.deleted":
        api = get_client()
        sub = api.subscriptions.retrieve(event["data"]["object"]["id"])
        return sub.status
    return "ok"
