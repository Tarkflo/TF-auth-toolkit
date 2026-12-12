const LOCAL_BASE = 'https://tarkflo-return.invalid'
const MAX_RETURN_LENGTH = 2_048
const UNSAFE_PATH_CHARS = /[\\\x00-\x1f\x7f]/
const SENSITIVE_PARAMETER = /^(?:access[_-]?token|id[_-]?token|refresh[_-]?token|session[_-]?token|code[_-]?verifier|authorization[_-]?code|client[_-]?secret|token|password)$/i

export interface AuthReturnToRules {
  forbiddenPaths?: readonly string[]
  forbiddenPathPrefixes?: readonly string[]
}

function withoutTrailingSlash(value: string): string {
  return value.replace(/\/+$/, '') || '/'
}

function localPath(value: string | null | undefined, rules?: AuthReturnToRules): string | null {
  if (typeof value !== 'string' || value.length > MAX_RETURN_LENGTH || !value.startsWith('/')
    || value.startsWith('//') || UNSAFE_PATH_CHARS.test(value)) return null
  try {
    const url = new URL(value, LOCAL_BASE)
    const decodedPath = decodeURIComponent(url.pathname)
    if (url.origin !== LOCAL_BASE || url.pathname.startsWith('//') || decodedPath.startsWith('//')
      || UNSAFE_PATH_CHARS.test(decodedPath) || /%(?:2f|5c)/i.test(decodedPath)) return null
    const lowerPath = decodedPath.toLowerCase()
    if (rules?.forbiddenPaths?.some(path => withoutTrailingSlash(path.toLowerCase()) === withoutTrailingSlash(lowerPath))
      || rules?.forbiddenPathPrefixes?.some(prefix => lowerPath.startsWith(prefix.toLowerCase()))) return null
    const destination = `${url.pathname}${url.search}${url.hash}`
    return destination.length <= MAX_RETURN_LENGTH ? destination : null
  } catch {
    return null
  }
}

/** Keep only a product-local application path, never a URL or protocol-relative destination. */
export function safeAuthReturnTo(
  value: string | null | undefined,
  fallback = '/',
  rules?: AuthReturnToRules,
): string {
  return localPath(value, rules) ?? localPath(fallback, rules) ?? '/'
}

export function normalizeAuthReturnTo(
  value: string | null | undefined,
  sanitize?: (value: string | null | undefined) => string,
): string {
  // A product may narrow navigation, but its custom sanitizer cannot make a
  // remote path a valid handoff or bypass the common path checks.
  return safeAuthReturnTo(sanitize ? sanitize(value) : value)
}

function hasCredentialParameters(params: URLSearchParams): boolean {
  return [...params.keys()].some(key => SENSITIVE_PARAMETER.test(key))
    || ((params.has('code') || params.has('error')) && params.has('state') && params.has('iss'))
}

function isCredentialFree(url: URL): boolean {
  const fragment = url.hash.slice(1)
  const fragmentQuery = fragment.includes('?') ? fragment.slice(fragment.indexOf('?') + 1) : fragment
  const params = [url.searchParams, new URLSearchParams(fragmentQuery)]
  const callbackPath = /(?:^|\/)callback(?:\/|$)/i.test(decodeURIComponent(url.pathname))
  return !params.some(params => hasCredentialParameters(params)
    || (callbackPath && (params.has('code') || params.has('state'))))
}

function safeStoredDestination(value: string | null, allowExternal: boolean): string | null {
  if (typeof value !== 'string' || value.length > MAX_RETURN_LENGTH || value !== value.trim()
    || UNSAFE_PATH_CHARS.test(value)) return null
  try {
    const local = localPath(value)
    if (local) return isCredentialFree(new URL(local, LOCAL_BASE)) ? local : null
    if (!allowExternal || !/^https:\/\//i.test(value)) return null
    const url = new URL(value)
    return url.protocol === 'https:' && !url.username && !url.password && url.href.length <= MAX_RETURN_LENGTH
      && isCredentialFree(url) ? url.href : null
  } catch {
    return null
  }
}

export function createReturnToStorage(
  key: string | undefined,
  sanitize?: (value: string | null | undefined) => string,
  sanitizeStored?: (value: string | null | undefined) => string | null,
) {
  const safeValue = (value: string | null): string | null => {
    const allowExternal = sanitizeStored !== undefined
    const destination = safeStoredDestination(value, allowExternal)
    if (!destination) return null
    if (sanitizeStored) return safeStoredDestination(sanitizeStored(destination), true)
    return safeStoredDestination(normalizeAuthReturnTo(destination, sanitize), false)
  }
  return {
    rememberReturnTo(value: string | null): void {
      if (!key) return
      try {
        const destination = safeValue(value)
        if (destination) globalThis.sessionStorage.setItem(key, destination)
        else globalThis.sessionStorage.removeItem(key)
      } catch { /* Browser storage is a navigation convenience only. */ }
    },
    consumeReturnTo(): string | null {
      if (!key) return null
      try {
        const stored = globalThis.sessionStorage.getItem(key)
        globalThis.sessionStorage.removeItem(key)
        return safeValue(stored)
      } catch { return null }
    },
  }
}

export function clearLegacyCredential(key: string): void {
  try { globalThis.localStorage.removeItem(key) }
  catch { /* Authentication does not depend on legacy storage. */ }
}
