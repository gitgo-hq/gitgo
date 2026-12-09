import stripe


def latest_charge_id(intent_id):
    pi = stripe.PaymentIntent.retrieve(intent_id)
    first = pi.charges.data[0].id
    raw = pi["charges"]["data"]
    for charge in pi.charges.data:
        print(charge.amount_refunded)
    return first, raw, pi.get("latest_charge")
