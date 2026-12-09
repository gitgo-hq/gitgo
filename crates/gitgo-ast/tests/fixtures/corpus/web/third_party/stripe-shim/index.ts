import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export const listCharges = () => stripe.charges.list({ limit: 3 });
