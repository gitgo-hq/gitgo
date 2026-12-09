import { stripe } from './stripe';

type Resource = 'customers' | 'products';

export async function remove(resource: Resource, id: string) {
  const removed = await stripe[resource].del(id);
  return removed.deleted;
}

export async function toggle(action: 'pause' | 'resume', id: string) {
  return stripe.subscriptions[action](id);
}

export async function lookup(id: string) {
  return stripe['paymentIntents'].retrieve(id);
}
