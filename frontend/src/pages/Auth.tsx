import { useState, type FormEvent } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { post } from '../api'
import { useApp } from '../context'
import { ErrorNote } from '../components/ui'
import { getPasskey, passkeysSupported } from '../components/TwoStep'

function Brand() {
  return (
    <div className="auth-brand">
      <svg width="44" height="44" viewBox="0 0 32 32" aria-hidden><rect width="32" height="32" rx="7" fill="#16213e" /><path d="M8 10h16M8 16h16M8 22h10" stroke="#4fc3a1" strokeWidth="3" strokeLinecap="round" /><circle cx="23" cy="22" r="3" fill="#f2b134" /></svg>
      <div>
        <h1>Taisclann</h1>
        <p>The repository for your IT estate</p>
      </div>
    </div>
  )
}

const ssoErrors: Record<string, string> = {
  not_registered: 'Your single sign-on account is not registered in Taisclann. Ask an administrator to add you.',
  account_disabled: 'Your account is disabled.',
  sso_failed: 'Single sign-on failed. Try again.',
  sso_refused: 'The identity provider refused the sign-in.',
  sso_unavailable: 'Single sign-on is unavailable right now.',
  sso_state_mismatch: 'The sign-in could not be matched to this browser. Try again.',
  mfa_required: 'Taisclann needs you to sign in with more than one factor (such as an authenticator app). Your identity provider did not confirm that you did: try again, or ask your administrator.',
  no_role: 'You are not in any group that gives access to Taisclann. Ask your administrator to add you to one.',
}

export function Login() {
  const { config, refresh } = useApp()
  const [params] = useSearchParams()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(ssoErrors[params.get('error') ?? ''] ?? null)
  const [busy, setBusy] = useState(false)
  // The second step, once the password was right.
  const [step2, setStep2] = useState<{ challenge: string; methods: string[] } | null>(null)
  const [code, setCode] = useState('')
  const [useRecovery, setUseRecovery] = useState(false)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const res = await post<{ mfaRequired?: boolean; challenge?: string; methods?: string[] }>('/api/auth/login', { email, password })
      if (res.mfaRequired && res.challenge) {
        setPassword('')
        setStep2({ challenge: res.challenge, methods: res.methods ?? [] })
        setUseRecovery(!(res.methods ?? []).includes('totp') && !(res.methods ?? []).includes('passkey'))
        return
      }
      await refresh() // the router then returns to ?next= if present
    } catch (err: any) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  async function second(body: Record<string, unknown>) {
    setBusy(true)
    setError(null)
    try {
      await post('/api/auth/login/mfa', { challenge: step2?.challenge, ...body })
      await refresh()
    } catch (err: any) {
      setError(err.message)
      if (/expired/.test(err.message)) setStep2(null)
    } finally {
      setBusy(false)
    }
  }

  async function passkey() {
    setError(null)
    try {
      const { options } = await post<{ options: any }>('/api/auth/login/passkey', { challenge: step2?.challenge })
      await second({ passkey: await getPasskey(options) })
    } catch (err: any) {
      setError(err?.name === 'NotAllowedError' ? 'The passkey request was cancelled or timed out.' : err.message)
    }
  }

  const providers = config?.providers ?? (config?.oidcEnabled ? [{ id: '', name: config.oidcName }] : [])
  const ssoOnly = !!config?.ssoOnly && providers.length > 0
  const [showPassword, setShowPassword] = useState(!ssoOnly)
  const ssoButtons = providers.map((p) => (
    <a key={p.id} className={'btn wide' + (ssoOnly ? ' primary' : '')} href={'/api/auth/oidc/login' + (p.id ? '?provider=' + encodeURIComponent(p.id) : '')}>
      Sign in with {p.name}
    </a>
  ))

  if (step2) {
    const hasApp = step2.methods.includes('totp')
    const hasKey = step2.methods.includes('passkey') && passkeysSupported()
    return (
      <div className="auth-page">
        <form className="auth-card" onSubmit={(e) => { e.preventDefault(); second(useRecovery ? { recoveryCode: code } : { code }) }}>
          <Brand />
          <h2 className="center">Two-step sign-in</h2>
          <ErrorNote error={error} />
          {hasKey && !useRecovery && (
            <button type="button" className={'btn wide' + (hasApp ? '' : ' primary')} disabled={busy} onClick={passkey}>Use a passkey or security key</button>
          )}
          {(hasApp || useRecovery) && (
            <>
              {hasKey && !useRecovery && <div className="or"><span>or</span></div>}
              <label>
                {useRecovery ? 'Recovery code' : 'Code from your authenticator app'}
                <input key={useRecovery ? 'r' : 'c'} inputMode={useRecovery ? 'text' : 'numeric'} autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} required autoFocus />
              </label>
              <button className="btn wide primary" disabled={busy || !code.trim()}>{busy ? 'Checking…' : 'Sign in'}</button>
            </>
          )}
          {step2.methods.includes('recovery') && (
            <button type="button" className="link-btn center" onClick={() => { setUseRecovery(!useRecovery); setCode(''); setError(null) }}>
              {useRecovery ? 'Back' : 'Lost your phone or key? Use a recovery code'}
            </button>
          )}
          <button type="button" className="link-btn center" onClick={() => { setStep2(null); setCode(''); setError(null) }}>Start again</button>
        </form>
      </div>
    )
  }

  return (
    <div className="auth-page">
      <form className="auth-card" onSubmit={submit}>
        <Brand />
        {config?.organisationName && <p className="muted center">{config.organisationName}</p>}
        <ErrorNote error={error} />
        {ssoOnly && ssoButtons}
        {showPassword && (
          <>
            {ssoOnly && <p className="note">Emergency sign-in: only the emergency administrator can sign in with a password.</p>}
            <label>
              Email
              <input type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required autoFocus={!ssoOnly} />
            </label>
            <label>
              Password
              <input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
            </label>
            <button className={'btn wide' + (ssoOnly ? '' : ' primary')} disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
          </>
        )}
        {!ssoOnly && providers.length > 0 && (
          <>
            <div className="or"><span>or</span></div>
            {ssoButtons}
          </>
        )}
        {ssoOnly && !showPassword && (
          <button type="button" className="link-btn center" onClick={() => setShowPassword(true)}>Emergency sign-in with a password</button>
        )}
      </form>
    </div>
  )
}

export function Setup() {
  const { refresh, config } = useApp()
  const nav = useNavigate()
  const [step, setStep] = useState(1)
  const [form, setForm] = useState({ organisationName: '', displayName: '', email: '', password: '', confirm: '', loadSampleData: true, setupToken: '' })
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const set = (k: string, v: any) => setForm({ ...form, [k]: v })

  async function finish(e: FormEvent) {
    e.preventDefault()
    if (form.password !== form.confirm) {
      setError('The passwords do not match.')
      return
    }
    setBusy(true)
    setError(null)
    try {
      await post('/api/setup', form)
      await refresh()
      nav('/add?welcome=1')
    } catch (err: any) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="auth-page">
      <form className="auth-card wide" onSubmit={finish}>
        <Brand />
        <ol className="steps">
          <li className={step >= 1 ? 'on' : ''}>Organisation</li>
          <li className={step >= 2 ? 'on' : ''}>Administrator</li>
          <li className={step >= 3 ? 'on' : ''}>Start</li>
        </ol>
        <ErrorNote error={error} />
        {step === 1 && (
          <>
            <p>Welcome. Let's set up Taisclann for your organisation. This takes a minute.</p>
            {config?.setupTokenRequired && (
              <label>
                Set-up token <small>(from TAISCLANN_SETUP_TOKEN on the server)</small>
                <input type="password" value={form.setupToken} onChange={(e) => set('setupToken', e.target.value)} required />
              </label>
            )}
            <label>
              Organisation name
              <input value={form.organisationName} onChange={(e) => set('organisationName', e.target.value)} required autoFocus />
            </label>
            <button type="button" className="btn primary wide" disabled={!form.organisationName.trim() || (!!config?.setupTokenRequired && !form.setupToken)} onClick={() => setStep(2)}>Continue</button>
          </>
        )}
        {step === 2 && (
          <>
            <p>Create the first administrator account. You can add more people and connect single sign-on later.</p>
            <label>
              Your name
              <input value={form.displayName} onChange={(e) => set('displayName', e.target.value)} autoFocus />
            </label>
            <label>
              Email
              <input type="email" autoComplete="username" value={form.email} onChange={(e) => set('email', e.target.value)} required />
            </label>
            <label>
              Password <small>(at least 12 characters; a passphrase works well)</small>
              <input type="password" autoComplete="new-password" minLength={12} value={form.password} onChange={(e) => set('password', e.target.value)} required />
            </label>
            <label>
              Confirm password
              <input type="password" autoComplete="new-password" value={form.confirm} onChange={(e) => set('confirm', e.target.value)} required />
            </label>
            <div className="row">
              <button type="button" className="btn" onClick={() => setStep(1)}>Back</button>
              <button type="button" className="btn primary" disabled={!form.email || form.password.length < 12} onClick={() => setStep(3)}>Continue</button>
            </div>
          </>
        )}
        {step === 3 && (
          <>
            <p>Taisclann starts with a metamodel of fact sheet types (applications, servers, databases, environments, DNS records, licences and more). You can change it at any time.</p>
            <label className="check">
              <input type="checkbox" checked={form.loadSampleData} onChange={(e) => set('loadSampleData', e.target.checked)} />
              Load a small fictional sample estate so I can explore the graph and findings
            </label>
            <div className="note">Everything you store is encrypted at rest (AES-256-GCM) and served only over TLS.</div>
            <div className="row">
              <button type="button" className="btn" onClick={() => setStep(2)}>Back</button>
              <button className="btn primary" disabled={busy}>{busy ? 'Setting up…' : 'Finish setup'}</button>
            </div>
          </>
        )}
      </form>
    </div>
  )
}
