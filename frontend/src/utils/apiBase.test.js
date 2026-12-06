import assert from 'node:assert/strict'
import test from 'node:test'
import { resolveApiBaseUrl } from './apiBase.js'

test('API base URL defaults to the local backend when unset', () => {
  assert.equal(resolveApiBaseUrl({}), 'http://localhost:8000')
})

test('API base URL uses the configured deployment URL', () => {
  assert.equal(
    resolveApiBaseUrl({ VITE_API_BASE_URL: ' https://api.stackinsight.example/ ' }),
    'https://api.stackinsight.example',
  )
})
