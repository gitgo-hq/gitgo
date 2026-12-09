import { pay } from './lib';
export async function f(id: string) {
  return (await pay.paymentIntents.retrieve(id)).charges;
}
// stripe
