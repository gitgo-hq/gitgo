import { shopify } from './client';

// client.get({ path: 'products' }) is served from the storefront cache instead
const cache = new Map<string, unknown>();
const client = { get: (key: { path: string }) => cache.get(key.path) };

export function cachedProducts() {
  return client.get({ path: 'products' });
}

export const hostName = shopify.config.hostName;
