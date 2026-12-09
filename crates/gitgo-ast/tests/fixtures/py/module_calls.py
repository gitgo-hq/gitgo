import os

import stripe

stripe.api_key = os.environ["STRIPE_SECRET_KEY"]
stripe.api_version = "2022-08-01"


def create_intent(order_id):
    return stripe.PaymentIntent.create(
        amount=2000,
        currency="usd",
        metadata={"order_id": order_id},
        idempotency_key="key-1",
    )


def list_line_items(session_id):
    return stripe.checkout.Session.list_line_items(session_id, limit=5)
