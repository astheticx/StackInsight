const SEVERITY_POINTS = { CRITICAL: 100, HIGH: 75, MEDIUM: 40, LOW: 15 }

export function calculateRiskScore(counts) {
  const scoredTotal = counts.CRITICAL + counts.HIGH + counts.MEDIUM + counts.LOW
  if (scoredTotal === 0) return 0

  const weightedTotal =
    counts.CRITICAL * SEVERITY_POINTS.CRITICAL +
    counts.HIGH * SEVERITY_POINTS.HIGH +
    counts.MEDIUM * SEVERITY_POINTS.MEDIUM +
    counts.LOW * SEVERITY_POINTS.LOW

  return Math.round(weightedTotal / scoredTotal)
}
