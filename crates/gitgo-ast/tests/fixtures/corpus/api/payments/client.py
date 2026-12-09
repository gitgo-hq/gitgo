import os

import stripe
from stripe import StripeClient

stripe.api_key = os.environ["STRIPE_SECRET_KEY"]
stripe.api_version = "2022-08-01"

client = StripeClient(os.environ["STRIPE_SECRET_KEY"], stripe_version="2022-08-01")


def get_client():
    return client
