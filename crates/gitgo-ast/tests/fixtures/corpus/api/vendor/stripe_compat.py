import stripe

stripe.Charge.create(amount=100, currency="usd")
