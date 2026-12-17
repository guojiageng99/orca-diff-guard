import { generateSharedMarkdownReport } from '../../src/report-shared.mjs'
import { redactAllSecrets } from './redaction.mjs'

/**
 * Generate a redacted, coverage-honest Markdown security audit report from a scan snapshot.
 * Runs a final defense-in-depth redaction pass across the rendered report text.
 */
export function generateMarkdownReport(snapshot, options = {}) {
  const rendered = generateSharedMarkdownReport(snapshot, options)
  return redactAllSecrets(rendered)
}
