import assert from 'node:assert/strict'
import test from 'node:test'
import { calculateRiskScore } from './riskScore.js'

test('INFO findings do not dilute the severity-weighted risk score', () => {
  assert.equal(
    calculateRiskScore({
      CRITICAL: 0,
      HIGH: 11,
      MEDIUM: 26,
      LOW: 2,
      INFO: 79,
    }),
    49,
  )
})

test('risk score is zero when every finding is informational', () => {
  assert.equal(
    calculateRiskScore({
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      INFO: 79,
    }),
    0,
  )
})
