import Stripe from 'stripe';
import { BillingService } from '../services/billing';

const client = new Stripe(process.env.STRIPE_SECRET_KEY as string);

async function syncCustomer(api, email) {
  const customer = await api.customers.create({ email });
  return customer.id;
}

export const billing = new BillingService(client);
export const sync = (email: string) => syncCustomer(client, email);
