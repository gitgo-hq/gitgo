// Seal a provider's secret fields in this browser before they are sent.
//
// ECDH P-256 with the vault's public key (a throwaway key pair per seal), HKDF-SHA256 with a
// random 32-byte salt and info "gitgo/vault/v2", then AES-256-GCM with a random 12-byte IV.
// The associated data binds the organisation, provider, vault key id, the single-use challenge
// and a hash of the key's public fields (base URL, endpoint, region, model), so a sealed blob
// can't be replayed, moved to another organisation, relabelled as another provider, or paired
// with a base URL a proxy rewrote on the way. The page seals only to a vault key it has pinned.
// Plain values exist only inside `seal` and are not kept anywhere.

export interface VaultKey {
  kid: string;
  jwk: { kty: "EC"; crv: "P-256"; x: string; y: string };
  challenge: string;
  expires_at: string;
}

export interface Sealed {
  /** Vault format version; the server reads 2 only. */
  v: 2;
  kid: string;
  epk: { x: string; y: string };
  salt: string;
  iv: string;
  ct: string;
}

export const VERSION = 2;
const INFO = new TextEncoder().encode("gitgo/vault/v2");

export function b64url(bytes: ArrayBuffer | Uint8Array): string {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = "";
  for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]!);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromB64url(s: string): Uint8Array<ArrayBuffer> {
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function hex(bytes: ArrayBuffer): string {
  return Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** `name=value` lines for each non-empty public field, sorted by name (byte order), no trailing newline. */
export function canonicalPublic(pub: Record<string, string>): string {
  return Object.entries(pub)
    .filter(([, v]) => v !== "")
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");
}

/** SHA-256 of the canonical public fields, 64 lowercase hex characters. */
export async function publicHash(pub: Record<string, string>): Promise<string> {
  return hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonicalPublic(pub))));
}

export function aad(orgId: string, provider: string, kid: string, challenge: string, pubHash: string): Uint8Array<ArrayBuffer> {
  const text = new TextEncoder().encode(`gitgo/vault/v2\n${orgId}\n${provider}\n${kid}\n${challenge}\n${pubHash}`);
  const out = new Uint8Array(new ArrayBuffer(text.length));
  out.set(text);
  return out;
}

/** SHA-256 of the vault key's decoded x ‖ y, hex: the value a pin holds. */
export async function vaultKeyPin(jwk: { x: string; y: string }): Promise<string> {
  const x = fromB64url(jwk.x);
  const y = fromB64url(jwk.y);
  const both = new Uint8Array(x.length + y.length);
  both.set(x);
  both.set(y, x.length);
  return hex(await crypto.subtle.digest("SHA-256", both));
}

/**
 * The vault keys this build trusts, from VITE_VAULT_PINS ("kid:sha256hex,kid:sha256hex"). Shipped
 * with the page, so a proxy that answers GET /vault with its own key gets nothing sealed to it.
 */
export function vaultPins(raw: string | undefined = import.meta.env?.VITE_VAULT_PINS): Map<string, string> {
  const pins = new Map<string, string>();
  for (const part of (raw ?? "").split(",")) {
    const i = part.indexOf(":");
    if (i <= 0) continue;
    const kid = part.slice(0, i).trim();
    const pin = part.slice(i + 1).trim().toLowerCase();
    if (kid && /^[0-9a-f]{64}$/.test(pin)) pins.set(kid, pin);
  }
  return pins;
}

/** Development servers make a new vault key at each start, so pins are only required in production. */
const PINS_REQUIRED: boolean = !!import.meta.env?.PROD;

/** True when this browser can seal (WebCrypto needs a secure context: https or localhost). */
export function canSeal(): boolean {
  return typeof crypto !== "undefined" && !!crypto.subtle && typeof window !== "undefined" && window.isSecureContext;
}

export class SealError extends Error {}

/** Refuse a vault key this build hasn't pinned (any key while no pins are set, in production). */
export async function checkPin(vault: VaultKey, pins = vaultPins(), required = PINS_REQUIRED): Promise<void> {
  const want = pins.get(vault.kid);
  if (!want) {
    if (required || pins.size > 0)
      throw new SealError("This page doesn't recognise GitGo's encryption key, so it won't send your key. Nothing left this browser.");
    return;
  }
  if ((await vaultKeyPin(vault.jwk)) !== want)
    throw new SealError("GitGo's encryption key doesn't match the one this page trusts, so it won't send your key. Nothing left this browser.");
}

/**
 * Seal `fields` (secret fields only) for `provider` under the vault key, bound to `pub`: the exact
 * public fields sent beside it. The caller should drop its own references to the plain values as
 * soon as this resolves.
 */
export async function seal(
  vault: VaultKey,
  orgId: string,
  provider: string,
  fields: Record<string, string>,
  pub: Record<string, string>,
): Promise<Sealed> {
  if (!canSeal()) throw new SealError("This browser can't encrypt the key. Use a current browser over https.");
  if (vault.jwk.kty !== "EC" || vault.jwk.crv !== "P-256") throw new SealError("GitGo sent a vault key this page doesn't recognise.");
  // No expiry check here: this browser's clock may be off. The server refuses an expired challenge (challenge_used).
  // The server refuses control characters in public values; refuse them here before sealing.
  for (const [k, v] of Object.entries(pub))
    if (/[\u0000-\u001f\u007f]/.test(v) || !/^[a-z_]+$/.test(k)) throw new SealError(`Check the ${k.replace(/_/g, " ")} field.`);
  await checkPin(vault);

  const subtle = crypto.subtle;
  const server = await subtle.importKey(
    "jwk",
    { kty: "EC", crv: "P-256", x: vault.jwk.x, y: vault.jwk.y, ext: true },
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );
  // Not extractable: the private half never leaves WebCrypto. (A public key is always exportable.)
  const eph = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const shared = await subtle.deriveBits({ name: "ECDH", public: server }, eph.privateKey, 256);
  const ikm = await subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  new Uint8Array(shared).fill(0); // The raw ECDH secret is only needed for that import.
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const key = await subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: INFO },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const additionalData = aad(orgId, provider, vault.kid, vault.challenge, await publicHash(pub));
  const plain = new TextEncoder().encode(JSON.stringify({ fields }));
  try {
    const ct = await subtle.encrypt({ name: "AES-GCM", iv, additionalData }, key, plain);
    const epk = (await subtle.exportKey("jwk", eph.publicKey)) as JsonWebKey;
    return { v: VERSION, kid: vault.kid, epk: { x: epk.x!, y: epk.y! }, salt: b64url(salt), iv: b64url(iv), ct: b64url(ct) };
  } finally {
    // Overwrite the encoded plaintext; the strings themselves are the caller's to drop.
    plain.fill(0);
  }
}
