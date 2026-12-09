from api.payments import client
import stripe as stripe_sdk
from stripe import PaymentIntent as Intent


def create_order_intent(order):
    intent = client.payment_intents.create(
        params={"amount": order.total, "currency": "usd", "metadata": {"order_id": order.id}}
    )
    return intent.client_secret


def refund_order(charge_id):
    return stripe_sdk.Refund.create(charge=charge_id, amount=100)


def load(intent_id):
    pi = Intent.retrieve(intent_id)
    return pi.charges.data[0].id
