import assert from 'node:assert/strict'
import test from 'node:test'

import {
  formatScanHistoryTime,
  mergeScanHistorySnapshots,
  scanHistoryChanged,
  shouldConnectToScanEvents,
  shouldNavigateToReport,
  shouldRecoverScanReport,
} from '../src/scanHistory.js'

const record = {
  scan_id: 'scan-1',
  session_id: 'session-1',
  target: 'http://127.0.0.1:8085',
  scan_mode: 'standard',
  status: 'running',
  created_at: '2026-12-13T10:00:00+00:00',
  updated_at: '2026-12-13T10:00:01+00:00',
  stages: [{ stage: 'Discovery', status: 'running' }],
}

test('scan history formats a valid creation time and ignores invalid values', () => {
  assert.match(formatScanHistoryTime(record.created_at), /\d{2}\/\d{2}\/\d{4}/)
  assert.equal(formatScanHistoryTime('not-a-date'), '')
  assert.equal(formatScanHistoryTime(''), '')
})

test('scan history changes only when summary metadata changes', () => {
  assert.equal(
    scanHistoryChanged([record], [{
      ...record,
      updated_at: '2026-12-13T10:00:02+00:00',
      stages: [{ stage: 'Discovery', status: 'completed' }],
    }]),
    false,
  )
  assert.equal(
    scanHistoryChanged([record], [{ ...record, status: 'completed' }]),
    true,
  )
  assert.equal(scanHistoryChanged([record], []), true)
})

test('history polling preserves a report already received for that scan', () => {
  const report = { findings: [{ name: 'Finding' }] }
  const incoming = { ...record, status: 'completed', updated_at: 'newer' }
  const [merged] = mergeScanHistorySnapshots(
    [incoming],
    new Map([['scan-1', { ...record, report }]]),
  )

  assert.equal(merged.updated_at, 'newer')
  assert.equal(merged.report, report)
})

test('history polling preserves live stages omitted from the summary snapshot', () => {
  const stages = [
    { stage: 'API Discovery', status: 'completed' },
    { stage: 'File Discovery', status: 'running' },
  ]
  const incoming = { ...record, status: 'running' }
  delete incoming.stages
  const [merged] = mergeScanHistorySnapshots(
    [incoming],
    new Map([['scan-1', { ...record, stages }]]),
  )

  assert.deepEqual(merged.stages, stages)
})

test('scan event reconnect waits for the initial scan stream and deduplicates watchers', () => {
  const watchers = new Map([['scan-1', {}]])
  assert.equal(shouldConnectToScanEvents('scan-1', true, new Map()), false)
  assert.equal(shouldConnectToScanEvents('scan-1', false, watchers), false)
  assert.equal(shouldConnectToScanEvents('scan-1', false, new Map()), true)
})

test('new scans stay on live progress until a terminal event', () => {
  assert.equal(shouldNavigateToReport('started', true), false)
  assert.equal(shouldNavigateToReport('progress', true), false)
  assert.equal(shouldNavigateToReport('complete', true), true)
  assert.equal(shouldNavigateToReport('error', true), true)
  assert.equal(shouldNavigateToReport('complete', false), false)
})

test('terminal reports recover only for the selected scan when no terminal was handled', () => {
  const completed = { ...record, status: 'completed' }
  assert.equal(shouldRecoverScanReport(completed, 'scan-1', false), true)
  assert.equal(shouldRecoverScanReport(completed, 'scan-2', false), false)
  assert.equal(shouldRecoverScanReport(completed, 'scan-1', true), false)
  assert.equal(
    shouldRecoverScanReport({ ...completed, report: { results: [] } }, 'scan-1', false),
    false,
  )
})
