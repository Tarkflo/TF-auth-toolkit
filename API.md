# Auth Toolkit API reference

This document describes the public API of `@tarkflo/auth-toolkit`. Import from the package root; the individual source modules are not public entry points. For installation and the browser-to-server flow, see the [README](README.md).

- [Factory and configuration](#factory-and-configuration)
- [Sign-in and callback](#sign-in-and-callback)
- [Session requests](#session-requests)
- [Return navigation and storage](#return-navigation-and-storage)
- [Request utilities](#request-utilities)

## Factory and configuration

`createAuthToolkit(options: AuthToolkitOptions)` creates a toolkit for one product. It validates configuration but makes no network request. The returned object provides `authOrigin`, `startUrl`, `completeCallback`, `postSessionAction`, `rememberReturnTo`, and `consumeReturnTo`. There is no exported client type; use `ReturnType<typeof createAuthToolkit>` if you need to name it.

### `AuthToolkitOptions`

```ts
interface AuthToolkitOptions {
  apiBase: string
  pathPrefix: string
  authOrigin?: string
  allowLocalhost?: boolean
  storageKey?: string
  sanitizeReturnTo?: (value: string | null | undefined) => string
  sanitizeStoredReturnTo?: (value: string | null | undefined) => string | null
}
```

| Field | Required or default | What it does |
| --- | --- | --- |
| `apiBase` | Required | Absolute URL of the product backend-for-frontend (BFF). A base path is preserved: `https://api.example.com/core` with `/admin/auth/oidc` yields `https://api.example.com/core/admin/auth/oidc/start` for sign-in. |
| `pathPrefix` | Required | BFF route prefix, such as `/admin/auth/oidc`. It starts with `/` and contains one or more segments made of ASCII letters, digits, `_`, or `-`. A trailing slash is optional. A non-root `apiBase` path follows the same rules. |
| `authOrigin` | `https://auth.tarkflo.com` | Expected identity issuer. The toolkit uses its URL origin (scheme, host, and port), not its path or trailing slash. |
| `allowLocalhost` | `false` | Explicitly allows HTTP service URLs on `localhost`, `127.0.0.1`, and `[::1]` for development. Otherwise the API and issuer must both use HTTPS. |
| `storageKey` | Unset | Key for one-time browser return navigation in `sessionStorage`. Omit it or pass an empty string to disable storage. |
| `sanitizeReturnTo` | Built-in local path validation | Product-specific function for ordinary sign-in destinations. It receives the input path or a missing value on sign-in, and the BFF's string `returnTo` on callback. The toolkit checks its output again and falls back to `/` if it is not a valid local path. |
| `sanitizeStoredReturnTo` | Unset | Separate policy for browser-only storage. It receives an already checked and normalized destination. Return an approved path or HTTPS URL, or `null` to reject it. When set, this replaces `sanitizeReturnTo` **for storage only**. The BFF never uses this policy. |

Invalid service URLs or path prefixes throw `TypeError`. Do not include URL credentials, query strings, or fragments in service URLs. `authOrigin(): string` returns the normalized issuer origin, which is used to match the callback's `iss` value.

## Sign-in and callback

### `startUrl(returnTo?: string, options?: AuthStartOptions): string`

Builds the BFF's `/start` URL. It does not send a request or navigate. For ordinary sign-in, pass a local destination such as `/reports?view=mine`. If `returnTo` is omitted or rejected, the toolkit uses `/` unless your `sanitizeReturnTo` supplies another valid local path. Pass the returned URL to the browser's navigation API.

```ts
interface AuthStartOptions {
  loginHint?: string
  reauth?: { action: string; target: string }
}
```

| Field | What it does |
| --- | --- |
| `loginHint` | Optional identifier, such as an email address, sent as `login_hint`. It is trimmed and omitted if empty, over 320 characters, or containing ASCII control characters after trimming. It is a hint, not a credential or account selector enforced by the toolkit. |
| `reauth.action` | A BFF-supported action that requires a fresh identity check. The toolkit accepts labels matching `^[a-z][a-z0-9_:-]{0,63}$`; the BFF decides which are supported. |
| `reauth.target` | The identifier for the action's target, as defined by the BFF. Must be 1–256 printable ASCII characters, excluding spaces. |

When `reauth` is set, the toolkit sends `reauthAction` and `reauthTarget` instead of `returnTo` and `login_hint`. An invalid action or target throws `TypeError`. The BFF selects the destination and decides whether the user may perform the action.

### `completeCallback(search: string, request?: AuthRequestOptions): Promise<AuthCallbackResult>`

Pass the query string from the registered browser callback route, typically `window.location.search`, not the entire URL. The leading `?` is optional. The query must contain exactly one `state`, one `iss`, and either one `code` or one `error`. The issuer must exactly match `authOrigin()`. Decoded `state`, `code`, and `error` values must be 1–2,048 printable ASCII characters, excluding spaces. Other query parameters are not forwarded. The optional [`request`](#authrequestoptions-and-authsessionrequestoptions) configures the POST.

```ts
interface AuthCallbackResult {
  returnTo?: string
  stepUp?: string
}
```

| Result field | Meaning |
| --- | --- |
| `returnTo` | Optional local path derived from the BFF's `returnTo` string. An unsafe value falls back to `/`; a missing or non-string value is omitted. |
| `stepUp` | Optional action label matching the same format as `reauth.action`. It is not proof of success or a permission grant. Check the action and its expected destination according to your product's rules. |

The result contains no tokens or user profile. A `204` or a successful response without usable hints can resolve to `{}`. To determine the signed-in user, use the product's session or profile API. The toolkit does not perform navigation or retry the exchange.

### `AuthCallbackError` and `AuthCallbackErrorCode`

```ts
type AuthCallbackErrorCode = 'invalid_callback' | 'callback_failed' | 'callback_unavailable'

declare class AuthCallbackError extends Error {
  readonly code: AuthCallbackErrorCode
  constructor(code: AuthCallbackErrorCode)
}
```

Catch errors from `completeCallback()` with `error instanceof AuthCallbackError` and inspect `error.code`. The object's `name` is `AuthCallbackError` and its `message` is the code, not a message from the BFF.

| Code | When it happens |
| --- | --- |
| `invalid_callback` | The callback query failed validation. No request is sent. |
| `callback_failed` | The BFF responded with a non-2xx HTTP status. |
| `callback_unavailable` | The POST could not complete because request setup or fetch failed, for example because of an invalid timeout, a network error, or an abort. |

If your own `sanitizeReturnTo` function throws while processing the result, that error propagates unchanged.

## Session requests

### `postSessionAction(action: AuthSessionAction, request?: AuthSessionRequestOptions): Promise<Response>`

Sends a POST to `/<action>` under the configured API base and prefix. The toolkit returns the original Fetch `Response`, including non-2xx responses: check `response.ok` before using the result. Network, cancellation, or invalid request configuration rejects the promise. An unsupported `action` rejects with `TypeError`.

```ts
type AuthSessionAction = 'refresh' | 'logout' | 'global-logout'
```

| Action | What it asks the BFF to do |
| --- | --- |
| `refresh` | Renew the product session. There is no automatic refresh or retry. |
| `logout` | End the current product session. |
| `global-logout` | End the central sign-in session as well. Tarkflo's BFF can return a `logoutUrl`; the toolkit does not parse the body or navigate. Validate any destination against your product's logout policy before navigating. |

### `AuthRequestOptions` and `AuthSessionRequestOptions`

```ts
interface AuthRequestOptions {
  fetcher?: typeof fetch
  signal?: AbortSignal
  timeoutMs?: number
}

interface AuthSessionRequestOptions extends AuthRequestOptions {
  headers?: HeadersInit
}
```

| Field | Default | What it does |
| --- | --- | --- |
| `fetcher` | `globalThis.fetch` | Optional Fetch-compatible function, useful for tests or a product-specific wrapper. It receives the endpoint URL and the request options set by the toolkit. |
| `signal` | No caller signal | Lets the caller cancel the request, for example when a view unmounts. The toolkit combines it with the timeout signal. |
| `timeoutMs` | `15_000` milliseconds | Request deadline. Must be an integer from 1 to 4,294,967,295 inclusive. |
| `headers` | None | Session actions only. Accepts a `Headers` object, a header record, or name-value pairs. The toolkit copies the headers and removes `Authorization`, `Proxy-Authorization`, `Cookie`, and `Cookie2`, ignoring case. |

Both callback and session POSTs use `credentials: 'include'`, `cache: 'no-store'`, `redirect: 'error'`, and `referrerPolicy: 'no-referrer'`. The callback sends a JSON body containing the validated callback fields. Session actions do not take a custom body; if you supply `Content-Type: application/json` (with or without media type parameters), they send `{}`. Otherwise they send no body. The product BFF and browser still control whether cookies can be sent and accepted.

## Return navigation and storage

### `safeAuthReturnTo(value: string | null | undefined, fallback?: string, rules?: AuthReturnToRules): string`

Use this helper to keep return navigation within your product. `value` is the candidate path, `fallback` defaults to `/`, and `rules` adds route restrictions. It keeps a normalized local path, including safe path syntax with a query or fragment, and rejects absolute URLs, protocol-relative URLs, malformed paths, and destinations longer than 2,048 characters. If `value` fails, the helper validates `fallback` with the same rules. If both fail it returns `/`.

```ts
interface AuthReturnToRules {
  forbiddenPaths?: readonly string[]
  forbiddenPathPrefixes?: readonly string[]
}
```

| Field | What it does |
| --- | --- |
| `forbiddenPaths` | Rejects exact matches against the decoded, normalized pathname, ignoring case and trailing slashes. Useful for preventing redirects back to sign-in or callback pages. |
| `forbiddenPathPrefixes` | Rejects any decoded, normalized pathname that starts with a listed prefix, ignoring case. It is a literal prefix match, not a segment match: `/auth` also matches `/author`. |

The route rules do not inspect the query or fragment. `safeAuthReturnTo()` is not a credential filter; do not place secrets in navigation URLs.

### `rememberReturnTo(value: string | null): void` and `consumeReturnTo(): string | null`

- `rememberReturnTo(value)` saves one approved destination under `storageKey`. Pass `null` to clear it. A rejected destination also clears the previous value when storage is available.
- `consumeReturnTo()` reads and removes the saved entry, then revalidates it. It returns `null` if nothing usable is available. Neither method requires browser storage to be available for sign-in to work.

Storage accepts local paths by default. With `sanitizeStoredReturnTo`, the browser app may also approve specific HTTPS destinations, such as an exact allowlisted origin. Inputs and sanitizer outputs are checked on write and read, including checks for recognized credential parameters in the query or fragment. A stored destination is only a navigation hint: it never widens the BFF's local `returnTo` policy and should not override a server-selected step-up destination.

### `clearLegacyCredential(key: string): void`

Best-effort removal of a single `localStorage` entry by key. Use it when migrating away from a known legacy credential key. It does not clear cookies, call the server, or log the user out.

## Request utilities

### `boundedAuthSignal(signal?: AbortSignal | null, timeoutMs?: number): AbortSignal`

Returns a signal that aborts when the caller's `signal` aborts or the deadline is reached, whichever comes first. Omit `signal` or pass `null` for a deadline-only signal. `timeoutMs` follows the same bounds as `AuthRequestOptions.timeoutMs`, and an invalid value throws `RangeError`. The exported `DEFAULT_AUTH_REQUEST_TIMEOUT_MS` constant is `15_000`. The runtime needs `AbortSignal.timeout()` and, when combining a caller signal, `AbortSignal.any()`.

### `createSingleFlight<Key, Result>(): (key: Key, run: () => Promise<Result>) => Promise<Result>`

Creates a helper that deduplicates concurrent work. `Key` identifies the operation and `Result` is the resolved type. For a given helper instance and `key`, the first caller's `run` function executes; concurrent callers receive the exact same promise. After it resolves or rejects, the next call can run again. Different keys run independently. This is opt-in and does not share state across helper instances or browser tabs.

```ts
import { createAuthToolkit, createSingleFlight } from '@tarkflo/auth-toolkit'

const auth = createAuthToolkit({
  apiBase: 'https://api.example.com',
  pathPrefix: '/admin/auth/oidc',
})
const runOnce = createSingleFlight<'refresh', boolean>()

export function refreshSession(): Promise<boolean> {
  return runOnce('refresh', async () => {
    const response = await auth.postSessionAction('refresh')
    return response.ok
  })
}
```

Return a reusable value from `run` if several callers need the result. For example, when callers need a response body, parse it inside `run` rather than sharing a raw `Response` body that can be consumed only once.
