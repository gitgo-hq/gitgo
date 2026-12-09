# mentions stripe
def render(theme, i):
    stripe = theme.pattern
    pi = stripe.PaymentIntent.retrieve(i)
    return pi.charges
