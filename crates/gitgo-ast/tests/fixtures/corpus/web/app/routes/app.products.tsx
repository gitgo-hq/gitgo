import type { LoaderFunctionArgs } from '@remix-run/node';
import { json } from '@remix-run/node';
import { authenticate } from '../.server/shopify.server';

export const loader = async ({ request }: LoaderFunctionArgs) => {
  const { admin, session } = await authenticate.admin(request);
  const response = await admin.graphql(
    `#graphql
    query recentProducts($first: Int!) {
      products(first: $first) {
        nodes { id title }
      }
    }`,
    { variables: { first: 10 } },
  );
  const { data } = await response.json();
  const count = await admin.rest.resources.Product.count({ session });
  return json({ products: data.products.nodes, count });
};

export default function Products() {
  return <p>Products</p>;
}
