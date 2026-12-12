import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  AuthCallbackError,
  boundedAuthSignal,
  clearLegacyCredential,
  createAuthToolkit,
  createSingleFlight,
  safeAuthReturnTo,
} from '../dist/index.js'

const ISSUER = 'https://auth.tarkflo.com'
const API = 'https://api.example.test'
const options = { apiBase: API, pathPrefix: '/admin/auth/oidc' }
const query = (values = {}) => new URLSearchParams({ code: 'test-code', state: 'test-state', iss: ISSUER, ...values }).toString()

test('uses a fixed HTTPS BFF URL and only the intended login or step-up parameters', () => {
  const toolkit = createAuthToolkit({ ...options, apiBase: `${API}/subpath/` })
  const start = new URL(toolkit.startUrl('/settings?tab=security#details', { loginHint: ' Person@Example.test ' }))
  assert.equal(toolkit.authOrigin(), ISSUER)
  assert.equal(start.origin, API)
  assert.equal(start.pathname, '/subpath/admin/auth/oidc/start')
  assert.deepEqual([...start.searchParams], [
    ['returnTo', '/settings?tab=security#details'], ['login_hint', 'Person@Example.test'],
  ])

  const reauth = new URL(toolkit.startUrl('/untrusted', {
    loginHint: 'someone@example.test', reauth: { action: 'force_company_delete', target: 'team-id' },
  }))
  assert.deepEqual([...reauth.searchParams], [['reauthAction', 'force_company_delete'], ['reauthTarget', 'team-id']])
  assert.throws(() => toolkit.startUrl('/', { reauth: { action: 'force_company_delete', target: '' } }), TypeError)
})

test('routes reusable auth tasks to the central service and constrains task context', () => {
  const toolkit = createAuthToolkit(options)
  const reset = new URL(toolkit.passwordResetUrl({
    product: 'hire', loginHint: ' person@example.test ', token: 'a'.repeat(64),
  }))
  assert.equal(reset.origin, ISSUER)
  assert.equal(reset.pathname, '/tasks/password-reset')
  assert.deepEqual([...reset.searchParams], [
    ['product', 'hire'], ['login_hint', 'person@example.test'], ['token', 'a'.repeat(64)],
  ])
  assert.equal(new URL(toolkit.taskUrl('account-security', { product: 'admin' })).pathname, '/tasks/account-security')
  assert.throws(() => toolkit.taskUrl('../logout'), TypeError)
  assert.throws(() => toolkit.taskUrl('password-reset', { product: 'unexpected' }), TypeError)
  assert.throws(() => toolkit.taskUrl('account-security', { token: 'secret' }), TypeError)
  assert.throws(() => toolkit.passwordResetUrl({ token: 'not-a-reset-token' }), TypeError)

  const assign = []
  toolkit.startPasswordReset({ assign: value => assign.push(value) }, { product: 'hire' })
  assert.equal(new URL(assign[0]).href, `${ISSUER}/tasks/password-reset?product=hire`)
})

test('supplies a product fallback to hosted tasks without changing OAuth navigation', () => {
  const taskFallbackUrl = 'https://hire.example.test/login'
  const toolkit = createAuthToolkit({ ...options, taskFallbackUrl })
  const assign = value => assert.equal(new URL(value).searchParams.get('fallback_url'), taskFallbackUrl)
  toolkit.startPasswordReset({ assign }, { product: 'hire', token: 'a'.repeat(64) })
  const fallbackUrl = 'https://hire.example.test/account/security'
  assert.equal(new URL(toolkit.taskUrl('account-security', { fallbackUrl })).searchParams.get('fallback_url'), fallbackUrl)
  assert.equal(new URL(toolkit.startUrl('/')).searchParams.has('fallback_url'), false)
  for (const url of ['//evil.test/login', 'https://evil.test/login', 'javascript:alert(1)',
    'https://user@hire.example.test/login', 'http://hire.example.test/login', taskFallbackUrl + '?token=secret',
    taskFallbackUrl + '#secret', taskFallbackUrl + '/..//evil.test']) {
    assert.throws(() => toolkit.passwordResetUrl({ fallbackUrl: url }), TypeError)
  }
  const local = 'http://localhost:5178/login'
  assert.throws(() => createAuthToolkit(options).passwordResetUrl({ fallbackUrl: local }), TypeError)
  assert.equal(new URL(createAuthToolkit({ ...options, allowLocalhost: true }).passwordResetUrl({ fallbackUrl: local })).searchParams.get('fallback_url'), local)
})

test('exposes re-auth as a first-party task on the product BFF without changing its contract', () => {
  const toolkit = createAuthToolkit(options)
  const reauth = new URL(toolkit.reauthUrl('force_company_delete', 'team-id'))
  assert.equal(reauth.origin, API)
  assert.equal(reauth.pathname, '/admin/auth/oidc/start')
  assert.deepEqual([...reauth.searchParams], [
    ['reauthAction', 'force_company_delete'], ['reauthTarget', 'team-id'],
  ])
  const assign = []
  toolkit.startReauth('force_company_delete', 'team-id', { assign: value => assign.push(value) })
  assert.equal(assign[0], reauth.href)
})

test('rejects unsafe service configuration and permits explicit HTTP loopback development', () => {
  for (const override of [
    { apiBase: 'http://example.test', allowLocalhost: true },
    { authOrigin: 'ftp://localhost', allowLocalhost: true },
    { authOrigin: 'https://someone:secret@auth.example.test/' },
    { apiBase: 'https://api.example.test/#fragment' },
    { pathPrefix: '//attacker.example/x' },
    { pathPrefix: '/admin/../callback' },
    { pathPrefix: '/admin/%2f..%2flogout' },
  ]) assert.throws(() => createAuthToolkit({ ...options, ...override }), TypeError)
  assert.throws(() => createAuthToolkit({ ...options, apiBase: 'http://localhost:3000' }), TypeError)
  const toolkit = createAuthToolkit({ ...options, apiBase: 'http://127.0.0.1:3000', authOrigin: 'http://localhost:3100/', allowLocalhost: true })
  assert.equal(toolkit.authOrigin(), 'http://localhost:3100')
  assert.equal(new URL(toolkit.startUrl()).origin, 'http://127.0.0.1:3000')
})

test('normalizes local return paths and cannot be widened by a product sanitizer', () => {
  assert.equal(safeAuthReturnTo('/a/../reports?filter=latest#view'), '/reports?filter=latest#view')
  for (const destination of [
    ' https://evil.test', '//evil.test/path', '/\\evil.test', '/%2f%2fexample.test', '/a/..//evil.test',
    '/%255cevil.test', '/%00title', '/bad%GGpath', `/${'x'.repeat(2_048)}`,
  ]) assert.equal(safeAuthReturnTo(destination, '/home'), '/home')
  const rules = { forbiddenPaths: ['/login'], forbiddenPathPrefixes: ['/auth/callback'] }
  assert.equal(safeAuthReturnTo('/LOGIN/', '/home', rules), '/home')
  assert.equal(safeAuthReturnTo('/%61uth/callback-convenience', '/home', rules), '/home')
  assert.equal(safeAuthReturnTo('https://evil.test', '//evil.test'), '/')
  const toolkit = createAuthToolkit({ ...options, sanitizeReturnTo: () => 'https://evil.test' })
  assert.equal(new URL(toolkit.startUrl('/reports')).searchParams.get('returnTo'), '/')
})

test('requires a single issuer, state and either a code or OAuth error before sending a request', async () => {
  const toolkit = createAuthToolkit(options)
  const unexpectedFetch = () => assert.fail('invalid callback must not make a network request')
  for (const search of [
    '', 'code=missing-everything', query({ iss: `${ISSUER}/` }), query({ iss: 'https://other.example.test' }),
    query({ code: '' }), query({ code: 'two words' }), query({ state: '\0bad' }), query({ state: 'x'.repeat(2_049) }),
    `${query()}&code=`, `${query()}&state=test-state`, `${query()}&iss=${encodeURIComponent(ISSUER)}`,
    `${query()}&error=access_denied`, `error=access_denied&error=access_denied&state=state&iss=${encodeURIComponent(ISSUER)}`,
  ]) {
    await assert.rejects(toolkit.completeCallback(search, { fetcher: unexpectedFetch }), {
      name: 'AuthCallbackError', code: 'invalid_callback', message: 'invalid_callback',
    })
  }
})

test('forwards only validated OAuth fields and returns bounded BFF hints, not credentials', async () => {
  const toolkit = createAuthToolkit(options)
  const events = []
  const fetcher = async (...args) => {
    events.push(args)
    return Response.json({
      returnTo: '/companies/team-id?tab=security', stepUp: 'force_company_delete', access_token: 'ignore-me',
    })
  }
  assert.deepEqual(await toolkit.completeCallback(`?${query()}&client_secret=ignored`, { fetcher }), {
    returnTo: '/companies/team-id?tab=security', stepUp: 'force_company_delete',
  })
  assert.deepEqual(await toolkit.completeCallback(
    new URLSearchParams({ error: 'access_denied', state: 'test-state', iss: ISSUER, error_description: 'never forwarded' }).toString(), { fetcher },
  ), { returnTo: '/companies/team-id?tab=security', stepUp: 'force_company_delete' })
  for (const [url, init] of events) {
    assert.equal(url, `${API}/admin/auth/oidc/callback`)
    assert.equal(init.method, 'POST')
    assert.equal(init.credentials, 'include')
    assert.equal(init.cache, 'no-store')
    assert.equal(init.redirect, 'error')
    assert.equal(init.referrerPolicy, 'no-referrer')
    assert.equal(init.headers['Content-Type'], 'application/json')
    assert.ok(init.signal instanceof AbortSignal)
  }
  assert.deepEqual(JSON.parse(events[0][1].body), { code: 'test-code', state: 'test-state', iss: ISSUER })
  assert.deepEqual(JSON.parse(events[1][1].body), { error: 'access_denied', state: 'test-state', iss: ISSUER })
  assert.deepEqual(await toolkit.completeCallback(query(), {
    fetcher: async () => Response.json({ returnTo: '//evil.test', stepUp: 'bad step up' }),
  }), { returnTo: '/' })
})

test('classifies failed and unavailable callback requests while keeping empty success backward-compatible', async () => {
  const toolkit = createAuthToolkit(options)
  await assert.rejects(toolkit.completeCallback(query(), {
    fetcher: async () => new Response(null, { status: 401 }),
  }), error => error instanceof AuthCallbackError && error.code === 'callback_failed')
  await assert.rejects(toolkit.completeCallback(query(), {
    fetcher: async () => { throw new Error('private failure details') },
  }), { code: 'callback_unavailable', message: 'callback_unavailable' })
  assert.deepEqual(await toolkit.completeCallback(query(), { fetcher: async () => new Response(null, { status: 204 }) }), {})
  assert.deepEqual(await toolkit.completeCallback(query(), { fetcher: async () => new Response('not JSON') }), {})
})

test('posts session actions as cookie-only requests and honors an abort', async () => {
  const toolkit = createAuthToolkit({ ...options, pathPrefix: '/admin/orbit/auth/oidc' })
  const end = new AbortController()
  end.abort()
  const fetcher = async (url, init) => {
    const headers = new Headers(init.headers)
    assert.equal(url, `${API}/admin/orbit/auth/oidc/global-logout`)
    assert.equal(init.method, 'POST')
    assert.equal(init.credentials, 'include')
    assert.equal(init.cache, 'no-store')
    assert.equal(init.redirect, 'error')
    assert.ok(init.signal.aborted)
    assert.equal(init.body, '{}')
    assert.equal(headers.get('x-diagnostic'), 'frontend')
    assert.equal(headers.get('Authorization'), null)
    assert.equal(headers.get('Cookie'), null)
    return new Response(null, { status: 204 })
  }
  const result = await toolkit.postSessionAction('global-logout', {
    fetcher, signal: end.signal, timeoutMs: 50,
    headers: { 'content-type': 'application/json', authorization: 'Bearer never', cookie: 'manual=never', 'x-diagnostic': 'frontend' },
  })
  assert.equal(result.status, 204)
  await assert.rejects(toolkit.postSessionAction('../callback', { fetcher }), TypeError)
})

test('retains only approved credential-free destinations and keeps browser-only handoffs out of the BFF', async () => {
  const previousSessionStorage = Object.getOwnPropertyDescriptor(globalThis, 'sessionStorage')
  const previousLocalStorage = Object.getOwnPropertyDescriptor(globalThis, 'localStorage')
  const values = new Map()
  const store = { getItem: key => values.get(key) ?? null, setItem: (key, value) => values.set(key, value), removeItem: key => values.delete(key) }
  Object.defineProperty(globalThis, 'sessionStorage', { configurable: true, value: store })
  Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: store })
  try {
    const toolkit = createAuthToolkit({ ...options, storageKey: 'next' })
    const noStorageToolkit = createAuthToolkit(options)
    noStorageToolkit.rememberReturnTo('/reports')
    assert.equal(noStorageToolkit.consumeReturnTo(), null)
    toolkit.rememberReturnTo('/reports?filter=active')
    assert.equal(toolkit.consumeReturnTo(), '/reports?filter=active')
    assert.equal(toolkit.consumeReturnTo(), null)
    for (const target of [
      'credential', '//unsafe.test', '/reports?accessToken=never', '/reports#result?%72efresh_token=never', `/callback?${query()}`,
      '/auth/callback?code=never', 'https://orbit.example.test/overview',
    ]) {
      toolkit.rememberReturnTo(target)
      assert.equal(values.has('next'), false)
    }
    values.set('next', '/reports?token=old')
    assert.equal(toolkit.consumeReturnTo(), null)
    assert.equal(values.has('next'), false)
    values.set('legacy', 'old-credential')
    clearLegacyCredential('legacy')
    assert.equal(values.has('legacy'), false)

    const orbitOrigin = 'https://orbit.example.test'
    const orbitDestination = `${orbitOrigin}/accounts?view=mine#selected`
    const externalToolkit = createAuthToolkit({
      ...options, storageKey: 'next',
      sanitizeStoredReturnTo: value => new URL(value, API).origin === orbitOrigin ? value : null,
    })
    externalToolkit.rememberReturnTo(orbitDestination)
    assert.equal(externalToolkit.consumeReturnTo(), orbitDestination)
    assert.equal(externalToolkit.consumeReturnTo(), null)
    assert.equal(new URL(externalToolkit.startUrl(orbitDestination)).searchParams.get('returnTo'), '/')
    assert.deepEqual(await externalToolkit.completeCallback(query(), {
      fetcher: async () => Response.json({ returnTo: orbitDestination }),
    }), { returnTo: '/' })
    for (const target of [
      'https://malicious.example.test/overview', 'http://orbit.example.test/overview', '//orbit.example.test/overview',
      'https://user:secret@orbit.example.test/overview', `${orbitOrigin}/overview?refresh_token=never`,
      `${orbitOrigin}/callback?code=never`, `${orbitOrigin}/overview#token=never`,
    ]) {
      externalToolkit.rememberReturnTo(target)
      assert.equal(values.has('next'), false)
      values.set('next', target)
      assert.equal(externalToolkit.consumeReturnTo(), null)
    }
    const invalidSanitizer = createAuthToolkit({
      ...options, storageKey: 'next', sanitizeStoredReturnTo: () => `${orbitOrigin}/overview?password=never`,
    })
    invalidSanitizer.rememberReturnTo('/reports')
    assert.equal(values.has('next'), false)
  } finally {
    if (previousSessionStorage) Object.defineProperty(globalThis, 'sessionStorage', previousSessionStorage)
    else delete globalThis.sessionStorage
    if (previousLocalStorage) Object.defineProperty(globalThis, 'localStorage', previousLocalStorage)
    else delete globalThis.localStorage
  }
})

test('works without Web Storage and bounds cancellation deadlines', async () => {
  const toolkit = createAuthToolkit({ ...options, storageKey: 'next' })
  toolkit.rememberReturnTo('/reports')
  assert.equal(toolkit.consumeReturnTo(), null)
  clearLegacyCredential('legacy')
  assert.throws(() => boundedAuthSignal(null, -1), RangeError)
  const caller = new AbortController()
  const combined = boundedAuthSignal(caller.signal, 1000)
  const why = new Error('cancelled by caller')
  caller.abort(why)
  assert.equal(combined.reason, why)
  const timeout = boundedAuthSignal(null, 5)
  await new Promise(resolve => setTimeout(resolve, 30))
  assert.equal(timeout.reason.name, 'TimeoutError')
})

test('coalesces an in-flight promise by key and lets settled success or failure retry', async () => {
  const run = createSingleFlight()
  let finish
  const refresh = () => new Promise(resolve => { finish = resolve })
  const first = run('refresh', refresh)
  assert.equal(run('refresh', () => assert.fail('refresh ran twice')), first)
  assert.equal(await run('logout', async () => 'separate request'), 'separate request')
  finish('done')
  assert.equal(await first, 'done')
  await assert.rejects(run('refresh', () => { throw new Error('refresh failed') }), /refresh failed/)
  assert.equal(await run('refresh', async () => 'retry'), 'retry')
})
