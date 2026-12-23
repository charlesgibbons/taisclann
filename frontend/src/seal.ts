// Sealed secrets: encrypt a password or client secret in the browser to the
// collector that will use it, so Taisclann stores only ciphertext it cannot
// open. Matches backend/internal/seal (ECIES on P-256 with HKDF-SHA256 and
// AES-256-GCM); see that package for the scheme.

export interface Envelope {
  v: 1
  alg: string
  kid: string
  epk: string
  nonce: string
  ct: string
}

const ALG = 'P256-HKDF-SHA256-A256GCM'
const enc = new TextEncoder()

function b64urlDecode(s: string): Uint8Array {
  const pad = s.length % 4 === 2 ? '==' : s.length % 4 === 3 ? '=' : ''
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

function b64urlEncode(b: Uint8Array): string {
  let s = ''
  for (const x of b) s += String.fromCharCode(x)
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length)
  out.set(a)
  out.set(b, a.length)
  return out
}

/** The short identifier Taisclann uses for a collector's sealing key. */
export async function fingerprint(raw: Uint8Array): Promise<string> {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', raw as BufferSource))
  return [...h.slice(0, 8)].map((x) => x.toString(16).padStart(2, '0')).join('')
}

/** Seal a secret to a collector's public sealing key. context is "conn:<name>/<field>". */
export async function sealSecret(recipientB64: string, context: string, secret: string): Promise<Envelope> {
  if (!crypto?.subtle) throw new Error('This browser cannot encrypt secrets here: use Taisclann over HTTPS in a current browser.')
  const rpk = b64urlDecode(recipientB64)
  const recipient = await crypto.subtle.importKey('raw', rpk as BufferSource, { name: 'ECDH', namedCurve: 'P-256' }, false, [])
  const eph = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])) as CryptoKeyPair
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: recipient }, eph.privateKey, 256))
  const epk = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey))
  const info = enc.encode('taisclann sealed secret v1\n' + context)
  const hk = await crypto.subtle.importKey('raw', shared as BufferSource, 'HKDF', false, ['deriveKey'])
  const key = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: concat(epk, rpk) as BufferSource, info: info as BufferSource },
    hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt'])
  const nonce = crypto.getRandomValues(new Uint8Array(12))
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce as BufferSource, additionalData: info as BufferSource }, key, enc.encode(secret) as BufferSource))
  return { v: 1, alg: ALG, kid: await fingerprint(rpk), epk: b64urlEncode(epk), nonce: b64urlEncode(nonce), ct: b64urlEncode(ct) }
}
