// We used to call stripe.paymentIntents.retrieve(id) here; see Stripe docs.
const note = "stripe.paymentIntents.retrieve(id).charges";
export async function local(db: any, id: string) {
  const pi = await db.paymentIntents.retrieve(id);
  return pi.charges;
}
export async function stripeNamedNotStripe(id: string) {
  const stripe = makeFakeRepo();
  const pi = await stripe.paymentIntents.retrieve(id);
  return pi.charges;
}
function dead() { if (false) { /* unreachable */ } }
declare function makeFakeRepo(): any;
