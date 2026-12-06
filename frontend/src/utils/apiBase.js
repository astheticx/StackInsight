const LOCAL_API_BASE_URL = 'http://localhost:8000'

export function resolveApiBaseUrl(env = import.meta.env) {
  const configuredUrl = env?.VITE_API_BASE_URL
  const apiBaseUrl =
    typeof configuredUrl === 'string' && configuredUrl.trim()
      ? configuredUrl.trim()
      : LOCAL_API_BASE_URL

  return apiBaseUrl.replace(/\/+$/, '')
}

export const API_BASE_URL = resolveApiBaseUrl()
