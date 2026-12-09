// Warehouse client for the Orders API (openapi.yaml at the repository root).
const BASE = process.env.ORDERS_API_URL ?? 'https://orders.internal.example.com/v2';

export interface Order {
  id: string;
  status: 'pending' | 'paid' | 'shipped' | 'cancelled';
  customer_id: string;
  customer_email?: string;
  total_cents: number;
  tracking_number?: string;
}

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: { 'content-type': 'application/json', authorization: `Bearer ${process.env.ORDERS_TOKEN}` },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`${method} ${path}: ${res.status}`);
  return (await res.json()) as T;
}

export async function paidOrders(): Promise<Order[]> {
  const page = await call<{ data: Order[] }>('GET', '/orders?status=paid&limit=100');
  return page.data;
}

export async function getOrder(orderId: string): Promise<Order> {
  return call<Order>('GET', `/orders/${orderId}`);
}

// Packing slip: the e-mail goes on the label so the carrier can send updates.
export async function packingSlip(orderId: string): Promise<string> {
  const order = await getOrder(orderId);
  return `${order.id} for ${order.customer_email ?? 'no email'} (${order.total_cents / 100} USD)`;
}

export async function ship(orderId: string, carrier: string, trackingNumber: string): Promise<Order> {
  const res = await fetch(`${BASE}/orders/${orderId}/ship`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ carrier, tracking_number: trackingNumber }),
  });
  const order = (await res.json()) as Order;
  return order;
}
