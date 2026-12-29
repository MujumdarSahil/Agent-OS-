// 3.4: login page, and the one-time setup page when no user exists yet.
// Setup needs the local API token (printed path in the server banner) so nobody else on the network can claim
// admin; the token is sent once and never stored by the page. Login errors are generic (no user enumeration).

// 6.4: single sign-on buttons (full-page navigation to the server, which redirects to the IdP), the sso_error shown
// after a failed SSO return, and the MFA step (TOTP code, or first-time enrolment for admins) after the password.
// The MFA pending token lives only in this component's memory.

// 2026-12-29: "Create an account" (only when an admin turned self sign-up on). A sign-up is a request: the account has
// no access until an admin approves it and picks its role, so no session is issued here.

import React, { useEffect, useState } from 'react'
import { ShieldCheck, ArrowRight, AlertCircle, Eye, EyeOff, User as UserIcon, Key, LogIn } from 'lucide-react'
import {
  getAuthStatus, isMfaChallenge, login, mfaEnrolConfirm, mfaEnrolStart, mfaVerify, setup, signup,
  SSO_OIDC_START, SSO_SAML_START, type AuthStatus, type Me, type MfaEnrolment,
} from '../api/auth'

interface AuthGateProps {
  mode: 'login' | 'setup'
  onAuthenticated: (me: Me) => void
}

const SSO_ERRORS: Record<string, string> = {
  no_account: 'There is no AgentOS account for you yet. Ask an admin.',
  no_role_mapping: 'Your groups at the identity provider do not give access to AgentOS.',
  user_disabled: 'Your AgentOS account is disabled.',
  email_not_verified: 'Your identity provider has not verified your email address.',
  oidc_disabled: 'Single sign-on is not enabled.',
  saml_disabled: 'SAML single sign-on is not enabled.',
  break_glass_account: 'This account signs in with its password.',
  sso_failed: 'Single sign-on failed. Try again, or ask an admin to check the audit log.',
}

function ssoErrorFromUrl(): string | null {
  const code = new URLSearchParams(window.location.search).get('sso_error')
  return code ? SSO_ERRORS[code] || SSO_ERRORS.sso_failed : null
}

type Step =
  | { kind: 'password' }
  | { kind: 'code'; token: string }
  | { kind: 'enrol'; token: string; enrolment: MfaEnrolment | null }
  | { kind: 'recovery'; codes: string[]; me: Me }

function errorText(err: unknown): string {
  const e = err as { response?: { status?: number; data?: { detail?: unknown } } }
  const detail = e?.response?.data?.detail
  if (typeof detail === 'string') return detail
  if (e?.response?.status === 429) return 'Too many failed logins; wait and try again'
  return 'Could not reach the AgentOS server'
}

const card: React.CSSProperties = {
  width: '100%', maxWidth: 460, padding: 36, boxShadow: '0 20px 40px rgb(var(--rgb-shadow) / 0.6)', borderRadius: 16,
  border: '1px solid var(--auth-card-border)', background: 'var(--auth-card-bg)',
}

export default function AuthGate({ mode, onAuthenticated }: AuthGateProps) {
  const [username, setUsername] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [localToken, setLocalToken] = useState('')
  const [show, setShow] = useState(false)
  const [error, setError] = useState<string | null>(() => ssoErrorFromUrl())
  const [busy, setBusy] = useState(false)
  const [status, setStatus] = useState<AuthStatus | null>(null)
  const [step, setStep] = useState<Step>({ kind: 'password' })
  const [code, setCode] = useState('')
  const [signupMode, setSignupMode] = useState(false)
  const [signupDone, setSignupDone] = useState<string | null>(null)
  const isSetup = mode === 'setup'
  const isSignup = !isSetup && signupMode
  const newPassword = isSetup || isSignup

  const switchMode = (toSignup: boolean) => {
    setSignupMode(toSignup)
    setSignupDone(null)
    setError(null)
    setPassword('')
    setConfirm('')
  }

  useEffect(() => {
    if (isSetup) return
    getAuthStatus().then(setStatus).catch(() => setStatus(null))
    if (window.location.search.includes('sso_error=')) window.history.replaceState(null, '', window.location.pathname)
  }, [isSetup])

  const onSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    if (!username.trim() || !password) return setError('Enter a username and password')
    if (newPassword && password !== confirm) return setError('The passwords do not match')
    if (isSetup && !localToken.trim()) return setError('Enter the local API token')
    setBusy(true)
    try {
      if (isSetup) {
        const res = await setup(localToken.trim(), username.trim(), displayName.trim(), password)
        setLocalToken('')
        onAuthenticated(res.me)
        return
      }
      if (isSignup) {
        const res = await signup(username.trim(), displayName.trim(), password)
        setSignupDone(res.message)
        setDisplayName('')
        return
      }
      const res = await login(username.trim(), password)
      if (isMfaChallenge(res)) {
        if (res.enrol) {
          setStep({ kind: 'enrol', token: res.mfa_token, enrolment: await mfaEnrolStart(res.mfa_token) })
        } else {
          setStep({ kind: 'code', token: res.mfa_token })
        }
        return
      }
      onAuthenticated(res.me)
    } catch (err) {
      setError(errorText(err))
    } finally {
      setPassword('')
      setConfirm('')
      setBusy(false)
    }
  }

  const onCode = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    if (!code.trim()) return setError('Enter the code from your authenticator app')
    setBusy(true)
    try {
      if (step.kind === 'code') {
        onAuthenticated((await mfaVerify(step.token, code.trim())).me)
      } else if (step.kind === 'enrol') {
        const res = await mfaEnrolConfirm(step.token, code.trim())
        setStep({ kind: 'recovery', codes: res.recovery_codes, me: res.me })
      }
    } catch (err) {
      const msg = errorText(err)
      setError(msg)
      if (/expired|log in again/i.test(msg)) setStep({ kind: 'password' })
    } finally {
      setCode('')
      setBusy(false)
    }
  }

  const sso = status?.sso
  const ssoButtons = !isSetup && !isSignup && step.kind === 'password' && sso && (sso.oidc || sso.saml)

  return (
    <div style={{ display: 'flex', minHeight: '100vh', alignItems: 'center', justifyContent: 'center',
                  background: 'var(--bg-base)', color: 'var(--text-primary)', padding: 24 }}>
      <div className="card" style={card} data-testid={isSetup ? 'setup-page' : 'login-page'}>
        <div style={{ textAlign: 'center', marginBottom: 24 }}>
          <div style={{ width: 56, height: 56, margin: '0 auto 16px', borderRadius: 14, background: 'rgb(var(--rgb-violet) / 0.15)',
                        display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'var(--accent-violet)' }}>
            <ShieldCheck size={32} />
          </div>
          <h2 style={{ fontSize: 22, fontWeight: 700, margin: '0 0 8px 0' }}>
            {isSetup ? 'Set up AgentOS'
              : isSignup ? 'Create an account'
              : <>Sign in to Agent<span style={{ color: 'var(--accent-violet)' }}>OS</span></>}
          </h2>
          <p style={{ fontSize: 13, color: 'var(--text-secondary)', margin: 0, lineHeight: 1.5 }}>
            {isSetup
              ? 'No users yet. Create the first admin account. The local API token proves you run this server.'
              : isSignup
                ? 'An admin approves new accounts and decides what you can do.'
                : 'Use your AgentOS account. Scripts keep using API tokens.'}
          </p>
        </div>

        {error && (
          <div role="alert" data-testid="auth-error" style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '10px 14px',
               marginBottom: 20, borderRadius: 8, background: 'rgb(var(--rgb-red) / 0.12)', border: '1px solid rgb(var(--rgb-red) / 0.3)',
               color: 'rgb(var(--rgb-red))', fontSize: 13 }}>
            <AlertCircle size={16} /> <span>{error}</span>
          </div>
        )}

        {ssoButtons && (
          <div data-testid="sso-buttons" style={{ display: 'grid', gap: 10, marginBottom: 20 }}>
            {sso!.oidc && (
              <a href={SSO_OIDC_START} className="btn btn-primary" data-testid="sso-oidc"
                 style={{ width: '100%', height: 42, justifyContent: 'center', fontSize: 14, fontWeight: 600 }}>
                <LogIn size={16} /> {sso!.oidc_label || 'Single sign-on'}
              </a>
            )}
            {sso!.saml && (
              <a href={SSO_SAML_START} className="btn btn-secondary" data-testid="sso-saml"
                 style={{ width: '100%', height: 42, justifyContent: 'center', fontSize: 14, fontWeight: 600 }}>
                <LogIn size={16} /> {sso!.saml_label || 'SAML single sign-on'}
              </a>
            )}
            <p style={{ fontSize: 11, color: 'var(--text-muted)', margin: '4px 0 0', textAlign: 'center' }}>
              {sso!.password_login === 'break_glass'
                ? 'Password sign-in below is for emergency (break-glass) accounts only.'
                : 'Or sign in with an AgentOS password.'}
            </p>
          </div>
        )}

        {(step.kind === 'code' || step.kind === 'enrol') && (
          <form onSubmit={onCode} data-testid={step.kind === 'code' ? 'mfa-step' : 'mfa-enrol-step'} autoComplete="off">
            {step.kind === 'enrol' && step.enrolment && (
              <div style={{ marginBottom: 16, fontSize: 13, lineHeight: 1.5 }}>
                <p style={{ margin: '0 0 8px' }}>
                  This account needs a second factor. Add this key to an authenticator app (time-based, 6 digits),
                  then enter the code it shows.
                </p>
                <code data-testid="mfa-secret" style={{ display: 'block', padding: 10, borderRadius: 8, wordBreak: 'break-all',
                      background: 'var(--bg-base)', border: '1px solid var(--auth-card-border)' }}>
                  {step.enrolment.secret}
                </code>
                <details style={{ marginTop: 8 }}>
                  <summary style={{ cursor: 'pointer', fontSize: 12 }}>Setup link (otpauth)</summary>
                  <code style={{ fontSize: 11, wordBreak: 'break-all' }}>{step.enrolment.otpauth_uri}</code>
                </details>
              </div>
            )}
            <div className="form-group" style={{ marginBottom: 20 }}>
              <label className="form-label" htmlFor="mfa-code">
                {step.kind === 'code' ? 'Authenticator code or a recovery code' : 'Code from your authenticator app'}
              </label>
              <input id="mfa-code" className="form-input" style={{ width: '100%', fontFamily: 'monospace' }} autoFocus
                     inputMode="text" autoComplete="one-time-code" value={code} onChange={e => setCode(e.target.value)} />
            </div>
            <button id="mfa-submit" type="submit" className="btn btn-primary" disabled={busy}
                    style={{ width: '100%', height: 42, justifyContent: 'center', fontSize: 14, fontWeight: 600 }}>
              {step.kind === 'code' ? 'Verify' : 'Turn on MFA and sign in'} <ArrowRight size={16} />
            </button>
          </form>
        )}

        {step.kind === 'recovery' && (
          <div data-testid="mfa-recovery-codes">
            <p style={{ fontSize: 13, lineHeight: 1.5, marginTop: 0 }}>
              Save these recovery codes somewhere safe. Each works once if you lose your authenticator. They are shown
              only now.
            </p>
            <pre style={{ padding: 12, borderRadius: 8, background: 'var(--bg-base)', fontSize: 13,
                          border: '1px solid var(--auth-card-border)', columns: 2 }}>
              {step.codes.join('\n')}
            </pre>
            <button id="mfa-continue" type="button" className="btn btn-primary" onClick={() => onAuthenticated(step.me)}
                    style={{ width: '100%', height: 42, justifyContent: 'center', fontSize: 14, fontWeight: 600 }}>
              I saved them, continue <ArrowRight size={16} />
            </button>
          </div>
        )}

        {isSignup && signupDone && (
          <div data-testid="signup-done" role="status">
            <p style={{ fontSize: 14, lineHeight: 1.5, marginTop: 0 }}>{signupDone}</p>
            <button id="signup-back" type="button" className="btn btn-primary" onClick={() => switchMode(false)}
                    style={{ width: '100%', height: 42, justifyContent: 'center', fontSize: 14, fontWeight: 600 }}>
              Back to sign in <ArrowRight size={16} />
            </button>
          </div>
        )}

        {step.kind === 'password' && !(isSignup && signupDone) && (
        <form onSubmit={onSubmit} autoComplete="on" data-testid={isSignup ? 'signup-form' : undefined}>
          {isSetup && (
            <div className="form-group" style={{ marginBottom: 16 }}>
              <label className="form-label" htmlFor="setup-token" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <Key size={14} /> Local API token
              </label>
              <input id="setup-token" type="password" className="form-input" style={{ width: '100%', fontFamily: 'monospace' }}
                     autoComplete="off" value={localToken} onChange={e => setLocalToken(e.target.value)} />
              <p style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 6, lineHeight: 1.4 }}>
                The server prints where it is stored when it starts (or run <code>agentos users create-admin</code>).
              </p>
            </div>
          )}
          <div className="form-group" style={{ marginBottom: 16 }}>
            <label className="form-label" htmlFor="auth-username" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <UserIcon size={14} /> Username
            </label>
            <input id="auth-username" className="form-input" style={{ width: '100%' }} autoComplete="username" autoFocus
                   value={username} onChange={e => setUsername(e.target.value)} />
          </div>
          {newPassword && (
            <div className="form-group" style={{ marginBottom: 16 }}>
              <label className="form-label" htmlFor="setup-display">Display name (optional)</label>
              <input id="setup-display" className="form-input" style={{ width: '100%' }} value={displayName}
                     onChange={e => setDisplayName(e.target.value)} />
            </div>
          )}
          <div className="form-group" style={{ marginBottom: newPassword ? 16 : 24 }}>
            <label className="form-label" htmlFor="auth-password">Password{newPassword ? ' (12+ characters)' : ''}</label>
            <div style={{ position: 'relative' }}>
              <input id="auth-password" type={show ? 'text' : 'password'} className="form-input" style={{ width: '100%', paddingRight: 42 }}
                     autoComplete={newPassword ? 'new-password' : 'current-password'} value={password} onChange={e => setPassword(e.target.value)} />
              <button type="button" aria-label={show ? 'Hide password' : 'Show password'} onClick={() => setShow(!show)}
                      style={{ position: 'absolute', right: 10, top: '50%', transform: 'translateY(-50%)', background: 'none',
                               border: 'none', color: 'var(--text-muted)', cursor: 'pointer', padding: 4 }}>
                {show ? <EyeOff size={16} /> : <Eye size={16} />}
              </button>
            </div>
          </div>
          {newPassword && (
            <div className="form-group" style={{ marginBottom: 24 }}>
              <label className="form-label" htmlFor="setup-confirm">Confirm password</label>
              <input id="setup-confirm" type={show ? 'text' : 'password'} className="form-input" style={{ width: '100%' }}
                     autoComplete="new-password" value={confirm} onChange={e => setConfirm(e.target.value)} />
            </div>
          )}
          <button id={isSetup ? 'setup-submit' : isSignup ? 'signup-submit' : 'login-submit'} type="submit"
                  className="btn btn-primary" disabled={busy}
                  style={{ width: '100%', height: 42, justifyContent: 'center', fontSize: 14, fontWeight: 600 }}>
            {isSetup ? 'Create admin and sign in' : isSignup ? 'Request account' : 'Sign in'} <ArrowRight size={16} />
          </button>
        </form>
        )}

        {!isSetup && step.kind === 'password' && status?.signup && (
          <p style={{ fontSize: 13, textAlign: 'center', margin: '18px 0 0', color: 'var(--text-secondary)' }}>
            {isSignup ? 'Already have an account? ' : 'New here? '}
            <button type="button" id={isSignup ? 'show-login' : 'show-signup'} onClick={() => switchMode(!isSignup)}
                    style={{ background: 'none', border: 'none', padding: 0, cursor: 'pointer', fontSize: 13,
                             color: 'var(--accent-violet)', fontWeight: 600 }}>
              {isSignup ? 'Sign in' : 'Create an account'}
            </button>
          </p>
        )}
      </div>
    </div>
  )
}
