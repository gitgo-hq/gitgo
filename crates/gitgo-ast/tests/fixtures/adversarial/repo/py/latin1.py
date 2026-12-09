# -*- coding: latin-1 -*-
# Copyright © 2019 Acme
import stripe


def legacy(i):
    pi = stripe.PaymentIntent.retrieve(i)
    return pi.charges
