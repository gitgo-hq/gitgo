from stripe import StripeClient

client = StripeClient("sk_test", stripe_version="2022-08-01")


class Payments:
    def __init__(self):
        self.client = StripeClient("sk_test")

    def create(self):
        return self.client.payment_intents.create(
            params={"amount": 500, "currency": "usd", "metadata": {"plan": "pro"}}
        )


def fetch(intent_id):
    intent = client.v1.payment_intents.retrieve(intent_id, params={"expand": ["latest_charge"]})
    return intent.latest_charge
