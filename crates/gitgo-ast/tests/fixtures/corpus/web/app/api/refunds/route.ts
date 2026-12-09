import { billingClient } from '@/lib/clients';

export async function POST(request: Request) {
  const { chargeId } = await request.json();
  const refund = await billingClient.refunds.create({ charge: chargeId });
  return Response.json({ id: refund.id, status: refund.status });
}
