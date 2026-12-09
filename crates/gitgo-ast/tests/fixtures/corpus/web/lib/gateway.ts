import Stripe from 'stripe';

export const gateway = new Stripe(process.env.PAYMENTS_KEY!, { apiVersion: '2022-11-15' });
