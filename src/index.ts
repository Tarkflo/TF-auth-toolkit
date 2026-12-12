import { createReturnToStorage, normalizeAuthReturnTo } from './navigation.js'
import { postAuth, type AuthRequestOptions, type AuthSessionRequestOptions } from './request.js'

export { clearLegacyCredential, safeAuthReturnTo, type AuthReturnToRules } from './navigation.js'
export { boundedAuthSignal, createSingleFlight, DEFAULT_AUTH_REQUEST_TIMEOUT_MS, type AuthRequestOptions, type AuthSessionRequestOptions } from './request.js'

const DEFAULT_AUTH_ORIGIN = 'https://auth.tarkflo.com'
const MAX_OAUTH_PARAMETER_LENGTH = 2_048
const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]'])
const PATH_PREFIX = /^\/(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\/?$/
const AUTH_TASK = /^[a-z][a-z0-9-]{0,63}$/
const AUTH_PRODUCTS = new Set(['admin', 'hire', 'orbit'])

export interface AuthToolkitOptions {
  apiBase: string
  pathPrefix: string
  authOrigin?: string
  /** Registered product destination after a hosted Auth task succeeds. */
  taskFallbackUrl?: string
  allowLocalhost?: boolean
  storageKey?: string
  sanitizeReturnTo?: (value: string | null | undefined) => string
  /** Optional product allowlist for browser-only handoffs. Never used by the OAuth BFF. */
  sanitizeStoredReturnTo?: (value: string | null | undefined) => string | null
}

export interface AuthStartOptions {
  loginHint?: string
  reauth?: { action: string; target: string }
}

/** Context passed to first-party Auth task pages (password reset, recovery, etc.). */
export interface AuthTaskOptions {
  product?: 'admin' | 'hire' | 'orbit'
  loginHint?: string
  /** Overrides the default task destination with another registered product URL. */
  fallbackUrl?: string
  /** Only accepted for the password-reset task; callers cannot supply arbitrary query fields. */
  token?: string
}

export interface AuthNavigation {
  assign(url: string): void
}

export interface AuthCallbackResult {
  returnTo?: string
  stepUp?: string
}

export type AuthSessionAction = 'refresh' | 'logout' | 'global-logout'
export type AuthCallbackErrorCode = 'invalid_callback' | 'callback_failed' | 'callback_unavailable'

export class AuthCallbackError extends Error {
  constructor(public readonly code: AuthCallbackErrorCode) {
    super(code)
    this.name = 'AuthCallbackError'
  }
}

function serviceUrl(value: string, allowLocalhost: boolean): URL {
  const url = new URL(value)
  if (url.protocol !== 'https:' && !(allowLocalhost && url.protocol === 'http:' && LOCAL_HOSTS.has(url.hostname))) {
    throw new TypeError('Authentication services must use HTTPS')
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new TypeError('Invalid authentication service URL')
  }
  return url
}

function validCallbackValue(value: string | null): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= MAX_OAUTH_PARAMETER_LENGTH
    && /^[\x21-\x7e]+$/.test(value)
}

function parseCallback(search: string, expectedIssuer: string) {
  const params = new URLSearchParams(search)
  const [codes, errors, states, issuers] = ['code', 'error', 'state', 'iss'].map(name => params.getAll(name))
  const [code] = codes
  const [error] = errors
  const [state] = states
  const [iss] = issuers
  if (codes.length + errors.length !== 1 || states.length !== 1 || issuers.length !== 1
    || iss !== expectedIssuer || !validCallbackValue(state)) throw new AuthCallbackError('invalid_callback')
  if (validCallbackValue(code)) return { code, state, iss }
  if (validCallbackValue(error)) return { error, state, iss }
  throw new AuthCallbackError('invalid_callback')
}

export function createAuthToolkit(options: AuthToolkitOptions) {
  const allowLocalhost = options.allowLocalhost === true
  const api = serviceUrl(options.apiBase, allowLocalhost)
  const issuer = serviceUrl(options.authOrigin ?? DEFAULT_AUTH_ORIGIN, allowLocalhost).origin
  if (!PATH_PREFIX.test(options.pathPrefix)
    || (api.pathname !== '/' && !PATH_PREFIX.test(api.pathname))) throw new TypeError('Invalid authentication path prefix')
  const prefix = `${api.pathname.replace(/\/$/, '')}${options.pathPrefix.replace(/\/$/, '')}`
  const endpoint = (operation: 'start' | 'callback' | AuthSessionAction): string => `${api.origin}${prefix}/${operation}`
  const sanitizeReturnTo = (value: string | null | undefined) => normalizeAuthReturnTo(value, options.sanitizeReturnTo)
  const storage = createReturnToStorage(options.storageKey, options.sanitizeReturnTo, options.sanitizeStoredReturnTo)

  function startUrl(returnTo?: string, { loginHint, reauth }: AuthStartOptions = {}): string {
    const url = new URL(endpoint('start'))
    if (reauth) {
      if (!/^[a-z][a-z0-9_:-]{0,63}$/.test(reauth.action) || !validCallbackValue(reauth.target) || reauth.target.length > 256) {
        throw new TypeError('Invalid authentication step-up action or target')
      }
      // The BFF binds the actor and chooses the step-up return destination.
      url.searchParams.set('reauthAction', reauth.action)
      url.searchParams.set('reauthTarget', reauth.target)
    } else {
      url.searchParams.set('returnTo', sanitizeReturnTo(returnTo))
      const hint = loginHint?.trim()
      if (hint && hint.length <= 320 && !/[\x00-\x1f\x7f]/.test(hint)) url.searchParams.set('login_hint', hint)
    }
    return url.href
  }

  /** Build a URL for a task hosted by the central Auth service, not a product app. */
  function taskUrl(task: string, { product, loginHint, token, fallbackUrl = options.taskFallbackUrl }: AuthTaskOptions = {}): string {
    if (!AUTH_TASK.test(task)) throw new TypeError('Invalid authentication task')
    if (product !== undefined && !AUTH_PRODUCTS.has(product)) throw new TypeError('Invalid authentication product')
    if (token !== undefined && (task !== 'password-reset' || !/^[a-f0-9]{64}$/.test(token))) {
      throw new TypeError('Invalid authentication task token')
    }
    const url = new URL(`/tasks/${task}`, issuer)
    if (product) url.searchParams.set('product', product)
    const hint = loginHint?.trim()
    if (hint && hint.length <= 320 && !/[\x00-\x1f\x7f]/.test(hint)) url.searchParams.set('login_hint', hint)
    if (token) url.searchParams.set('token', token)
    if (fallbackUrl !== undefined) {
      const target = serviceUrl(fallbackUrl, allowLocalhost)
      if (target.href !== fallbackUrl || target.href.length > MAX_OAUTH_PARAMETER_LENGTH
        || (target.pathname !== '/' && !PATH_PREFIX.test(target.pathname))
        || (options.taskFallbackUrl && target.origin !== new URL(options.taskFallbackUrl).origin)) {
        throw new TypeError('Invalid authentication task fallback URL')
      }
      url.searchParams.set('fallback_url', target.href)
    }
    return url.href
  }

  function startTask(task: string, navigation: AuthNavigation = window.location, options: AuthTaskOptions = {}): void {
    navigation.assign(taskUrl(task, options))
  }

  function passwordResetUrl(options: Omit<AuthTaskOptions, 'token'> & { token?: string } = {}): string {
    return taskUrl('password-reset', options)
  }

  function startPasswordReset(
    navigation: AuthNavigation = window.location,
    options: Omit<AuthTaskOptions, 'token'> & { token?: string } = {},
  ): void {
    startTask('password-reset', navigation, options)
  }

  function reauthUrl(action: string, target: string): string {
    return startUrl(undefined, { reauth: { action, target } })
  }

  function startReauth(action: string, target: string, navigation: AuthNavigation = window.location): void {
    navigation.assign(reauthUrl(action, target))
  }

  async function completeCallback(search: string, request: AuthRequestOptions = {}): Promise<AuthCallbackResult> {
    const input = parseCallback(search, issuer)
    let response: Response
    try {
      response = await postAuth(endpoint('callback'), request, {
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(input),
      })
    } catch { throw new AuthCallbackError('callback_unavailable') }
    if (!response.ok) throw new AuthCallbackError('callback_failed')
    if (response.status === 204) return {}
    const value: unknown = await response.json().catch(() => null)
    if (!value || typeof value !== 'object' || Array.isArray(value)) return {}
    const { returnTo, stepUp } = value as Record<string, unknown>
    return {
      ...(typeof returnTo === 'string' ? { returnTo: sanitizeReturnTo(returnTo) } : {}),
      ...(typeof stepUp === 'string' && /^[a-z][a-z0-9_:-]{0,63}$/.test(stepUp) ? { stepUp } : {}),
    }
  }

  async function postSessionAction(action: AuthSessionAction, request: AuthSessionRequestOptions = {}): Promise<Response> {
    if (action !== 'refresh' && action !== 'logout' && action !== 'global-logout') throw new TypeError('Invalid authentication session action')
    if (!request.headers) return postAuth(endpoint(action), request)
    const headers = new Headers(request.headers)
    for (const header of ['authorization', 'proxy-authorization', 'cookie', 'cookie2']) headers.delete(header)
    // Preserve existing JSON callers without issuing an empty JSON request body.
    const jsonContent = headers.get('content-type')?.split(';', 1)[0]?.trim().toLowerCase() === 'application/json'
    return postAuth(endpoint(action), request, { headers, ...(jsonContent ? { body: '{}' } : {}) })
  }

  return {
    authOrigin: () => issuer,
    startUrl,
    taskUrl,
    startTask,
    passwordResetUrl,
    startPasswordReset,
    reauthUrl,
    startReauth,
    ...storage,
    completeCallback,
    postSessionAction,
  }
}
