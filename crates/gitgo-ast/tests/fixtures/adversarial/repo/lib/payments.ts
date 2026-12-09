import Stripe from 'stripe';
export const payments = new Stripe(process.env.KEY!);
