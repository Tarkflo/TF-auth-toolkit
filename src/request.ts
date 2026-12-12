export const DEFAULT_AUTH_REQUEST_TIMEOUT_MS = 15_000

export interface AuthRequestOptions {
  fetcher?: typeof fetch
  signal?: AbortSignal
  timeoutMs?: number
}

export interface AuthSessionRequestOptions extends AuthRequestOptions {
  headers?: HeadersInit
}

/** Combine caller cancellation with the authentication request deadline. */
export function boundedAuthSignal(
  signal?: AbortSignal | null,
  timeoutMs = DEFAULT_AUTH_REQUEST_TIMEOUT_MS,
): AbortSignal {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > 0xFFFFFFFF) {
    throw new RangeError('Invalid authentication timeout')
  }
  const timeout = AbortSignal.timeout(timeoutMs)
  return signal ? AbortSignal.any([signal, timeout]) : timeout
}

export function postAuth(
  url: string,
  options: AuthRequestOptions,
  init: Pick<RequestInit, 'headers' | 'body'> = {},
): Promise<Response> {
  const fetcher = options.fetcher ?? globalThis.fetch
  return fetcher.call(globalThis, url, {
    ...init,
    method: 'POST',
    credentials: 'include',
    cache: 'no-store',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
    signal: boundedAuthSignal(options.signal, options.timeoutMs),
  })
}

/** Share the exact promise while a given session operation is in progress. */
export function createSingleFlight<Key, Result>(): (key: Key, run: () => Promise<Result>) => Promise<Result> {
  const pending = new Map<Key, Promise<Result>>()
  return (key, run) => {
    const existing = pending.get(key)
    if (existing) return existing
    const operation = Promise.resolve().then(run).finally(() => { pending.delete(key) })
    pending.set(key, operation)
    return operation
  }
}
