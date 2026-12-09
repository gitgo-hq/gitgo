// DO NOT EDIT without a review from the payments team.
import Stripe from 'stripe';
const stripe = new Stripe('k');
export const core = async (id: string) => (await stripe.paymentIntents.retrieve(id)).charges;
