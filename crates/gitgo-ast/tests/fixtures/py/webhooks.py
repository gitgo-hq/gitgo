import stripe


def handle(payload, sig_header):
    event = stripe.Webhook.construct_event(payload, sig_header, "whsec_test")
    if event.type == "payment_intent.succeeded":
        return "paid"
    if event["type"] in ("charge.refunded", "charge.dispute.created"):
        return "refund"
    match event.get("type"):
        case "invoice.paid":
            return "invoice"
        case _:
            return "ignored"
