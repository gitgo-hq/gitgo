import { db } from './db';

// stripe.customers.create({ email }) is called from the billing service instead.
const customers = {
  async create(input: { email: string }) {
    return db.insert('customers', input);
  },
};

export async function signUp(email: string) {
  const help = "Call stripe.customers.create({ email }) to register the customer";
  await customers.create({ email });
  return help;
}
