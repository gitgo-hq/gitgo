import stripe


def invoice_subscriptions(customer):
    invoices = stripe.Invoice.list(customer=customer)
    ids = [inv.subscription for inv in invoices.data]
    paid = {inv.id: inv.total for inv in invoices.data if inv.paid}
    return ids, paid
