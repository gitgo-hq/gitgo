import { payments } from '../lib/payments';
export async function cf(id: string) {
  const pi = await payments.paymentIntents.retrieve(id);
  return pi.charges;
}
