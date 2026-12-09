import stripe


class Customers:
    def create(self, **fields):
        return dict(fields)


customers = Customers()


def sign_up(email):
    # stripe.Customer.create(email=email) used to live here
    note = "stripe.Customer.create(email=email)"
    customers.create(email=email)
    return note


def disabled(email):
    if False:
        stripe.Customer.create(email=email)
    return None


def unreachable(email):
    raise NotImplementedError
    stripe.Customer.create(email=email)
