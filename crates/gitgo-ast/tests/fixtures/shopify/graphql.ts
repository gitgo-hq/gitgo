import { createAdminApiClient } from '@shopify/admin-api-client';
import { shopifyApi } from '@shopify/shopify-api';

const client = createAdminApiClient({ storeDomain: 'shop.myshopify.com', apiVersion: '2024-04', accessToken: 'token' });
const shopify = shopifyApi({ apiKey: 'key', apiSecretKey: 'secret' });

export async function shopName() {
  const { data } = await client.request(`query { shop { name } }`);
  return data;
}

export async function legacy(session: any) {
  const graphql = new shopify.clients.Graphql({ session });
  return graphql.query({ data: '{ shop { id } }' });
}
