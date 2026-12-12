# Tarkflo Auth Toolkit

`@tarkflo/auth-toolkit` is a browser client for Tarkflo's cookie-based sign-in. It builds sign-in URLs, validates and forwards OpenID Connect (OIDC) callbacks, and sends session requests to the application's backend-for-frontend (BFF). It does not start an auth server, exchange authorization codes directly with the issuer, or store tokens in browser storage.

## How sign-in works

The browser starts sign-in by navigating to the BFF, not directly to the issuer. The BFF owns the OIDC transaction, validates the callback against that transaction, exchanges the code, and establishes the product session with cookies. The toolkit passes navigation hints back to the app; the app owns routing, sign-in UI, and loading the signed-in user.

```mermaid
sequenceDiagram
    participant App as Browser app and toolkit
    participant BFF as Product BFF
    participant Issuer as Tarkflo Auth issuer

    App->>BFF: Navigate to GET /start
    BFF-->>App: Redirect to issuer
    App->>Issuer: Open authorization flow
    Issuer-->>App: Redirect to registered app callback
    App->>App: Validate code or error, state, and issuer
    alt Malformed callback or wrong issuer
        App->>App: Report invalid_callback without a POST
    else Valid callback parameters
        App->>BFF: POST /callback with browser cookies
        opt Authorization code accepted for exchange
            BFF->>Issuer: Exchange code on the server
            Issuer-->>BFF: Token response
        end
        BFF-->>App: Session cookies and optional hints, or an error
        App->>App: Navigate on success or show retry UI
    end
```

The endpoint names in the diagram are relative to the configured prefix. Admin uses `/admin/auth/oidc` and Orbit uses `/admin/orbit/auth/oidc` for this browser callback flow. Other products may handle the issuer callback on the server and should not use `completeCallback()` unless their BFF exposes the corresponding `POST /callback` route.

## Install from this repository

Use Node.js 22 and npm to build a tarball from the toolkit checkout:

```sh
npm ci
npm pack
```

Then install the resulting tarball in your browser app:

```sh
npm install /path/to/tarkflo-auth-toolkit-0.1.0.tgz
```

The package is ESM with TypeScript declarations and no runtime dependencies. Its `prepack` script compiles `src/` to `dist/`. Tarkflo apps can also vendor the tarball under `vendor/` and reference it with a `file:` dependency.

## Browser integration

Use the URL of your product BFF and its actual OIDC route prefix. The issuer must be configured to redirect to your product's browser callback route (for example, `/auth/callback`). If the BFF is on a different origin, it must allow credentialed requests from the frontend origin, and the browser's cookie policy must permit the session cookies. The toolkit's `credentials: 'include'` does not replace that configuration.

```ts
import { createAuthToolkit, safeAuthReturnTo } from '@tarkflo/auth-toolkit'

const auth = createAuthToolkit({
  apiBase: 'https://api.example.com', // Replace with your product BFF URL.
  pathPrefix: '/admin/auth/oidc',
  sanitizeReturnTo: (value) => safeAuthReturnTo(value, '/dashboard', {
    forbiddenPaths: ['/login', '/auth/callback'],
  }),
})

// Call from the sign-in button or when a protected page needs a session.
export function beginSignIn(returnTo = '/dashboard') {
  window.location.assign(auth.startUrl(returnTo))
}

// Call once when the registered browser callback page loads.
export async function finishSignIn() {
  try {
    const { returnTo } = await auth.completeCallback(window.location.search)
    window.location.replace(returnTo ?? '/dashboard')
  } catch {
    // The login page can read this flag and display a generic retry message.
    window.location.replace('/login?auth=failed')
  }
}
```

This example is for ordinary sign-in. In a single-page app, load the current user from the product API before rendering protected content. Do not log callback query strings or treat a returned navigation hint as proof of identity.

### Configuration

| Option | What it controls |
| --- | --- |
| `apiBase` | Required absolute BFF URL. If it contains a base path, the toolkit keeps it before `pathPrefix`. |
| `pathPrefix` | Required route prefix, such as `/admin/auth/oidc`. |
| `authOrigin` | Expected issuer origin. Defaults to `https://auth.tarkflo.com`. Callback `iss` must match the normalized origin exactly. |
| `allowLocalhost` | Defaults to `false`. Set `true` for HTTP loopback development on `localhost`, `127.0.0.1`, or `[::1]`. Non-loopback service URLs require HTTPS. |
| `storageKey` | Optional per-product `sessionStorage` key for one-time return navigation. With no key, nothing is stored. |
| `sanitizeReturnTo` | Optional product rules for local sign-in destinations. The toolkit still checks that the final path stays local. |
| `sanitizeStoredReturnTo` | Optional separate allowlist for stored browser handoffs. It can approve specific HTTPS destinations but never changes what the BFF receives as `returnTo`. |

### Return navigation

The BFF handoff and optional browser storage are separate. Use ordinary in-app paths for `returnTo`; never put credentials in them. Only configure a stored cross-app handoff if your app can explicitly allowlist the destination.

```mermaid
flowchart TD
    Target[Requested destination] --> Bff[Sign-in URL or callback result]
    Bff --> Local[Apply product rules and keep a local path]

    Target --> Remember[Optional browser-only handoff]
    Remember --> Check[Check destination and reject recognized credential parameters]
    Check --> Allowed{Approved destination?}
    Allowed -- No --> Discard[Clear saved destination]
    Allowed -- Yes --> Save[Save in sessionStorage]
    Save --> Read[Read and remove on consumeReturnTo]
    Read --> Recheck[Revalidate before returning]
    Recheck --> App[App chooses whether to navigate]
```

Without `sanitizeStoredReturnTo`, storage accepts only local paths. With it, the product can allowlist an exact HTTPS origin or route. Storage is best-effort, and `consumeReturnTo()` returns `null` if there is no usable value. Stored navigation is not an authentication state and should never override a server-selected step-up destination.

## API reference

For every exported TypeScript type, parameter, default, and error, see the [full API reference](API.md) in the source repository.

| Toolkit method | Behavior |
| --- | --- |
| `authOrigin()` | Returns the normalized issuer origin. |
| `startUrl(returnTo?, options?)` | Builds a URL for browser navigation. `options.loginHint` is an optional sign-in hint. `options.reauth = { action, target }` starts a step-up flow instead; it omits `returnTo` and `loginHint` so the BFF can choose the destination. |
| `completeCallback(search, request?)` | Requires one `state`, one `iss`, and exactly one of `code` or `error`. Posts only those fields and returns `{ returnTo?, stepUp? }`. A `204` or a success response without usable JSON can return `{}`. |
| `rememberReturnTo(value)` / `consumeReturnTo()` | Saves approved browser-only navigation and reads it once. Pass `null` to clear the saved value. |
| `postSessionAction(action, request?)` | Posts `refresh`, `logout`, or `global-logout`. Returns a raw `Response` even for non-2xx HTTP statuses; the app handles status, response body, and any subsequent navigation. |

`stepUp` is an action label, not proof that re-authentication succeeded or a grant to perform the action. The BFF decides the outcome and enforces authorization. The browser app should recognize the action and validate its expected return route before using the hint.

### Callback errors

`completeCallback()` uses `AuthCallbackError` with these `code` values:

| Code | Meaning |
| --- | --- |
| `invalid_callback` | Required parameters are malformed, missing or duplicated, or the issuer does not match. No request is sent. |
| `callback_failed` | The BFF returned a non-success HTTP status. |
| `callback_unavailable` | The callback request failed to return a response, for example due to a network error, timeout, or cancellation. |

### Refresh and logout

The toolkit does not refresh automatically. If multiple components can request a refresh at once, reuse one `createSingleFlight()` helper so they share the same in-flight request for that key:

```ts
import { createSingleFlight } from '@tarkflo/auth-toolkit'

const runOnce = createSingleFlight<'refresh', Response>()

export async function refreshSession() {
  const response = await runOnce('refresh', () => auth.postSessionAction('refresh'))
  if (!response.ok) throw new Error('Session refresh did not succeed')
}
```

Use `logout` to end the product session or `global-logout` to ask the BFF to end the central session as well. Tarkflo's BFF can return a `logoutUrl` for global sign-out; the toolkit does not open it. The app is responsible for validating that destination against its logout policy and navigating.

Both callback and session POSTs include browser-managed cookies, disable caching, omit the referrer, and reject redirect responses. They accept `fetcher`, `signal`, and `timeoutMs`; the default deadline is 15 seconds. Session actions also accept `headers`, but the toolkit removes manually supplied authorization and cookie headers. Use a browser with `fetch`, `AbortSignal.timeout()` and, when passing a caller signal, `AbortSignal.any()`.

### Standalone helpers

- `safeAuthReturnTo(value, fallback?, rules?)` normalizes a local destination or falls back to `/` if neither the value nor the fallback passes. `rules` supports `forbiddenPaths` and `forbiddenPathPrefixes`.
- `clearLegacyCredential(key)` removes one named `localStorage` entry during migrations. It does not log out the user.
- `boundedAuthSignal(signal?, timeoutMs?)` combines a request deadline with optional caller cancellation. `DEFAULT_AUTH_REQUEST_TIMEOUT_MS` is `15_000`.
- `createSingleFlight<Key, Result>()` shares an in-flight promise per key and helper instance. Once the promise settles, a later call can run again.

## Develop and test

```sh
npm ci
npm test           # Builds the package, then runs the Node.js test suite.
npm run build      # Emits JavaScript and type declarations into dist/.
npm pack --dry-run # Checks the contents of the package tarball.
```

| File | Responsibility |
| --- | --- |
| [`src/index.ts`](src/index.ts) | Public toolkit, endpoint construction, callback validation, and session actions. |
| [`src/navigation.ts`](src/navigation.ts) | Local return paths, optional browser handoffs, and legacy storage cleanup. |
| [`src/request.ts`](src/request.ts) | Cookie-backed POST requests, deadlines, and single-flight coordination. |
| [`test/auth-toolkit.test.mjs`](test/auth-toolkit.test.mjs) | Tests for callback validation, request behavior, and navigation rules. |
