// talks to stripe directly
export async function get(id: string, key: string) {
  const r = await fetch(`https://api.stripe.com/v1/payment_intents/${id}`, { headers: { Authorization: `Bearer ${key}` } });
  const pi = await r.json();
  return pi.charges.data[0].id;
}
