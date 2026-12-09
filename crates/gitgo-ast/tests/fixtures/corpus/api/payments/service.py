from stripe import StripeClient


class Billing:
    def __init__(self, stripe_client: StripeClient):
        self.stripe_client = stripe_client

    def cancel(self, subscription_id):
        return self.stripe_client.subscriptions.cancel(subscription_id)


def invoice_total(sc, invoice_id):
    invoice = sc.invoices.retrieve(invoice_id)
    return invoice.total


def run(key, invoice_id):
    sc = StripeClient(key)
    return invoice_total(sc, invoice_id)
