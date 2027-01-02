import { useEffect, useState, type FormEvent } from 'react'
import { get, post } from '../api'
import { useApp } from '../context'
import { ErrorNote } from './ui'

// Two-step sign-in for password accounts: an authenticator app, passkeys
// or security keys, and one-use recovery codes (backend: mfa.go).

export interface MFAStatus {
  available: boolean
  totp: boolean
  passkeys: { id: string; name: string; createdAt: string; lastUsedAt?: string }[]
  recoveryCodesLeft: number
  required: boolean
  recoveryCodes?: string[]
}

// --- WebAuthn helpers: the server sends options with base64url strings. ---

const b64 = (s: string) => {
  const t = s.replace(/-/g, '+').replace(/_/g, '/')
  const bin = atob(t + '='.repeat((4 - (t.length % 4)) % 4))
  return Uint8Array.from(bin, (c) => c.charCodeAt(0)).buffer
}
const unb64 = (b: ArrayBuffer | null | undefined) => {
  if (!b) return undefined
  let s = ''
  for (const x of new Uint8Array(b)) s += String.fromCharCode(x)
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export const passkeysSupported = () => typeof window !== 'undefined' && !!window.PublicKeyCredential

function credentialJSON(c: PublicKeyCredential) {
  const r = c.response as AuthenticatorAttestationResponse & AuthenticatorAssertionResponse
  const response: Record<string, unknown> = { clientDataJSON: unb64(r.clientDataJSON) }
  if ('attestationObject' in r && r.attestationObject) {
    response.attestationObject = unb64(r.attestationObject)
    response.transports = typeof r.getTransports === 'function' ? r.getTransports() : []
  } else {
    response.authenticatorData = unb64(r.authenticatorData)
    response.signature = unb64(r.signature)
    response.userHandle = unb64(r.userHandle)
  }
  return { id: c.id, rawId: unb64(c.rawId), type: c.type, response, clientExtensionResults: c.getClientExtensionResults(), authenticatorAttachment: c.authenticatorAttachment }
}

export async function createPasskey(options: any) {
  const pk = options.publicKey
  const publicKey: PublicKeyCredentialCreationOptions = {
    ...pk,
    challenge: b64(pk.challenge),
    user: { ...pk.user, id: b64(pk.user.id) },
    excludeCredentials: (pk.excludeCredentials ?? []).map((c: any) => ({ ...c, id: b64(c.id) })),
  }
  const c = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null
  if (!c) throw new Error('No passkey was created.')
  return credentialJSON(c)
}

export async function getPasskey(options: any) {
  const pk = options.publicKey
  const publicKey: PublicKeyCredentialRequestOptions = {
    ...pk,
    challenge: b64(pk.challenge),
    allowCredentials: (pk.allowCredentials ?? []).map((c: any) => ({ ...c, id: b64(c.id) })),
  }
  const c = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null
  if (!c) throw new Error('No passkey was used.')
  return credentialJSON(c)
}

const passkeyError = (e: any) =>
  e?.name === 'NotAllowedError' ? 'The passkey request was cancelled or timed out.' : e?.name === 'InvalidStateError' ? 'That passkey is already added.' : e?.message ?? String(e)

function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const text = codes.join('\n')
  function download() {
    const a = document.createElement('a')
    a.href = URL.createObjectURL(new Blob([`Taisclann recovery codes\nEach code works once.\n\n${text}\n`], { type: 'text/plain' }))
    a.download = 'taisclann-recovery-codes.txt'
    a.click()
    URL.revokeObjectURL(a.href)
  }
  return (
    <div className="note good recovery">
      <strong>Your recovery codes</strong>
      <p>If you lose your phone or key, each of these signs you in once. Keep them somewhere safe, such as a password manager. They are not shown again.</p>
      <ul className="codes">{codes.map((c) => <li key={c}><code>{c}</code></li>)}</ul>
      <div className="row">
        <button type="button" className="btn" onClick={() => navigator.clipboard?.writeText(text)}>Copy</button>
        <button type="button" className="btn" onClick={download}>Download</button>
        <button type="button" className="btn primary" onClick={onDone}>I have saved them</button>
      </div>
    </div>
  )
}

// TwoStepCard is the account page's section for setting up and changing
// two-step sign-in. onChange is told when the first factor is added.
export function TwoStepCard({ onChange, bare }: { onChange?: (st: MFAStatus) => void; bare?: boolean }) {
  const [st, setSt] = useState<MFAStatus | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [codes, setCodes] = useState<string[] | null>(null)
  const [app, setApp] = useState<{ secret: string; uri: string; qr?: string } | null>(null)
  const [code, setCode] = useState('')
  const [keyName, setKeyName] = useState('')
  const [ask, setAsk] = useState<null | { label: string; run: (pw: string) => Promise<MFAStatus> }>(null)
  const [pw, setPw] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    get<MFAStatus>('/api/auth/mfa').then(setSt).catch((e) => setError(e.message))
  }, [])
  if (!st) return error ? <ErrorNote error={error} /> : null
  if (!st.available) return null

  function took(next: MFAStatus) {
    setSt(next)
    if (next.recoveryCodes) setCodes(next.recoveryCodes)
    onChange?.(next)
  }
  async function run(fn: () => Promise<void>) {
    setBusy(true)
    setError(null)
    try {
      await fn()
    } catch (e: any) {
      setError(passkeyError(e))
    } finally {
      setBusy(false)
    }
  }
  const startApp = () => run(async () => setApp(await post('/api/auth/mfa/totp')))
  const confirmApp = (e: FormEvent) => {
    e.preventDefault()
    run(async () => {
      took(await post<MFAStatus>('/api/auth/mfa/totp/confirm', { code }))
      setApp(null)
      setCode('')
    })
  }
  const addKey = () =>
    run(async () => {
      const { options } = await post<{ options: any }>('/api/auth/mfa/passkeys')
      const credential = await createPasskey(options)
      took(await post<MFAStatus>('/api/auth/mfa/passkeys/finish', { name: keyName || 'Passkey', credential }))
      setKeyName('')
    })
  const confirmPw = (e: FormEvent) => {
    e.preventDefault()
    if (!ask) return
    run(async () => {
      took(await ask.run(pw))
      setAsk(null)
      setPw('')
    })
  }
  const on = st.totp || st.passkeys.length > 0

  return (
    <section className="card form-col two-step">
      {!bare && <h2>Two-step sign-in</h2>}
      <p className="muted">
        {on ? 'On.' : 'Off.'} After your password, Taisclann asks for a code from an authenticator app or for a passkey, so a stolen password is not enough.
        {st.required && ' Your organisation requires it for administrators.'}
      </p>
      <ErrorNote error={error} />
      {codes && <RecoveryCodes codes={codes} onDone={() => { setCodes(null); onChange?.({ ...st, recoveryCodes: undefined }) }} />}

      <h3>Authenticator app</h3>
      {st.totp ? (
        <div className="row between">
          <span>Set up</span>
          <button type="button" className="btn" disabled={busy} onClick={() => setAsk({ label: 'Remove the authenticator app', run: (password) => post('/api/auth/mfa/totp/remove', { password }) })}>Remove</button>
        </div>
      ) : app ? (
        <form className="form-col" onSubmit={confirmApp}>
          <p>Scan this with an authenticator app (such as Microsoft Authenticator, Google Authenticator or 1Password), then enter the code it shows.</p>
          {app.qr && <img className="qr" src={app.qr} alt="QR code for the authenticator app" width={200} height={200} />}
          <p className="small muted">Can't scan? Enter this key: <code className="secret">{app.secret.match(/.{1,4}/g)?.join(' ')}</code></p>
          <label>Code from the app<input inputMode="numeric" autoComplete="one-time-code" pattern="[0-9 ]{6,7}" value={code} onChange={(e) => setCode(e.target.value)} required autoFocus /></label>
          <div className="row end">
            <button type="button" className="btn" onClick={() => setApp(null)}>Cancel</button>
            <button className="btn primary" disabled={busy}>Turn on</button>
          </div>
        </form>
      ) : (
        <div className="row"><button type="button" className="btn" disabled={busy} onClick={startApp}>Set up an authenticator app</button></div>
      )}

      <h3>Passkeys and security keys</h3>
      {st.passkeys.length > 0 && (
        <ul className="plain keys">
          {st.passkeys.map((k) => (
            <li key={k.id} className="row between">
              <span><strong>{k.name}</strong> <span className="muted small">added {k.createdAt?.slice(0, 10)}{k.lastUsedAt ? `, last used ${k.lastUsedAt.slice(0, 10)}` : ''}</span></span>
              <button type="button" className="btn small" disabled={busy} onClick={() => setAsk({ label: `Remove ${k.name}`, run: (password) => post(`/api/auth/mfa/passkeys/${encodeURIComponent(k.id)}/remove`, { password }) })}>Remove</button>
            </li>
          ))}
        </ul>
      )}
      {passkeysSupported() ? (
        <div className="row">
          <input className="grow" placeholder="Name, such as Work laptop or YubiKey" value={keyName} maxLength={60} onChange={(e) => setKeyName(e.target.value)} />
          <button type="button" className="btn" disabled={busy} onClick={addKey}>Add a passkey</button>
        </div>
      ) : (
        <p className="muted small">This browser cannot use passkeys.</p>
      )}

      {on && (
        <>
          <h3>Recovery codes</h3>
          <div className="row between">
            <span>{st.recoveryCodesLeft} of 10 left</span>
            <button type="button" className="btn" disabled={busy} onClick={() => setAsk({ label: 'Make new recovery codes (the old ones stop working)', run: (password) => post('/api/auth/mfa/recovery-codes', { password }) })}>Make new codes</button>
          </div>
        </>
      )}

      {ask && (
        <form className="note form-col" onSubmit={confirmPw}>
          <strong>{ask.label}</strong>
          <label>Enter your password to confirm<input type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} required autoFocus /></label>
          <div className="row end">
            <button type="button" className="btn" onClick={() => { setAsk(null); setPw('') }}>Cancel</button>
            <button className="btn primary" disabled={busy}>Confirm</button>
          </div>
        </form>
      )}
    </section>
  )
}

// TwoStepRequired is the whole screen for an administrator who must set up
// two-step sign-in before doing anything else.
export function TwoStepRequired() {
  const { me, refresh } = useApp()
  const [ready, setReady] = useState(false)
  async function logout() {
    await post('/api/auth/logout').catch(() => {})
    await refresh()
  }
  return (
    <div className="auth-page">
      <div className="auth-card wide">
        <h1>Set up two-step sign-in</h1>
        <p>Your organisation requires administrators to use a second step when they sign in with a password. Set up an authenticator app or a passkey to carry on, {me?.displayName || me?.email}.</p>
        <TwoStepCard bare onChange={(st) => setReady((st.totp || st.passkeys.length > 0) && !st.recoveryCodes)} />
        <div className="row between">
          <button type="button" className="link-btn" onClick={logout}>Sign out</button>
          <button type="button" className="btn primary" disabled={!ready} onClick={() => refresh()}>Continue to Taisclann</button>
        </div>
      </div>
    </div>
  )
}
