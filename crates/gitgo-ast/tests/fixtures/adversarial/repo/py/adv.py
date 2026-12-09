import stripe as st
from stripe import PaymentIntent, StripeClient


def aliased(i):
    pi = st.PaymentIntent.retrieve(i)
    return pi.charges


def imported_class(i):
    pi = PaymentIntent.retrieve(i)
    return pi.charges


def via_getattr(i):
    pi = getattr(st, "PaymentIntent").retrieve(i)
    return pi.charges


def typed_param(client: StripeClient, i):
    pi = client.payment_intents.retrieve(i)
    return pi.charges


class Svc:
    def __init__(self):
        self._sdk = st

    def go(self, i):
        pi = self._sdk.PaymentIntent.retrieve(i)
        return pi.charges


def decoy(db, i):
    pi = db.PaymentIntent.retrieve(i)
    return pi.charges
