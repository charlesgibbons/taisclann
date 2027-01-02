# Two-step sign-in

Accounts that sign in with a password can add a second step, so a stolen password is not enough on its own. Accounts that use single sign-on get this from their identity provider instead ([SSO.md](SSO.md#multi-factor-sign-in)).

- [Setting it up](#setting-it-up)
- [Signing in](#signing-in)
- [Requiring it for administrators](#requiring-it-for-administrators)
- [A lost phone or key](#a-lost-phone-or-key)
- [How it works](#how-it-works)

## Setting it up

On **Your account**, under **Two-step sign-in**:

- **Authenticator app.** Choose *Set up an authenticator app*, scan the QR code with an app such as Microsoft Authenticator, Google Authenticator or 1Password (or type the key), and enter the code it shows.
- **Passkeys and security keys.** Give the passkey a name, such as *Work laptop* or *YubiKey*, and choose *Add a passkey*. The browser asks for a fingerprint, face, PIN or touch of the key. You can add several passkeys.

With your first one, Taisclann shows **ten recovery codes**. Each signs you in once, if you lose your phone or key. Copy or download them and keep them somewhere safe, such as a password manager. They are not shown again. You can make new ones (the old ones then stop working).

To remove the app or a passkey, or to make new recovery codes, you enter your password again.

Passkeys need Taisclann to be reached at the address in `TAISCLANN_PUBLIC_URL`, over a certificate the browser trusts: a passkey is tied to that address, and browsers refuse passkeys on pages with certificate warnings.

## Signing in

After the right password, Taisclann asks for the second step:

- **Use a passkey or security key**, if you have one; or
- the **code from your authenticator app**; or
- **Lost your phone or key? Use a recovery code.**

Five wrong codes end the attempt, and ten in 15 minutes pause the account's second step for a while. Each authenticator code works once, so a code seen over someone's shoulder cannot be reused.

## Requiring it for administrators

Under **Admin → Sign-in & identity → Passwords**, turn on **Administrators must use two-step sign-in**. An administrator who signs in with a password and has no second step is then taken straight to set one up, and can do nothing else until they have (the API answers 403 with `mfaSetupRequired`). Administrators cannot remove their last second step while this is on.

When passwords are turned off, the **emergency administrator** always needs a second step, whether or not this is on: theirs is the one password left.

API tokens are not affected. They are scoped, can expire, and are revoked when their owner loses access.

## A lost phone or key

- With a recovery code left: sign in with it, then remove the old app or passkey and add a new one.
- Without: an administrator opens **Admin → Users** and chooses **Reset two-step** for the person. Their app, passkeys and recovery codes stop working and they are signed out. They sign in with their password and set up again (at once, if the rule above applies to them).
- If no administrator can sign in, run this on the server:

```
taisclann reset-mfa admin@example.org
```

Each of these is in the audit log (`mfa_added`, `mfa_removed`, `mfa_recovery_codes`, `mfa_reset`), and every sign-in records which second step was used.

## How it works

- **Authenticator codes** are time-based one-time passwords (RFC 6238): SHA-1, six digits, 30-second steps, with one step either side allowed for clock drift. The secret is kept encrypted twice: with the database, and again with the field key used for sensitive attributes ([DATA_PROTECTION.md](DATA_PROTECTION.md)).
- **Passkeys** are WebAuthn credentials. Taisclann keeps each one's public key and signature counter, and refuses a passkey whose counter goes backwards (a sign it may have been copied).
- **Recovery codes** are random, ten characters each, and kept only as hashes.
- The second step is checked against a short-lived challenge the password step gives out (five minutes). No session exists until both steps are done.

The endpoints are under `/api/auth/mfa` and `/api/auth/login/*`: see [API.md](API.md) and the OpenAPI description at `/api/openapi.yaml`.
