// stripe helpers
export async function untyped(client, id) {
  const pi = await client.paymentIntents.retrieve(id);
  return pi.charges;
}
