const historyFields = [
  'scan_id',
  'session_id',
  'target',
  'scan_mode',
  'status',
  'created_at',
  'error',
  'status_code',
]

export function scanHistoryChanged(current, incoming) {
  if (current.length !== incoming.length) return true
  return incoming.some((record, index) => {
    const previous = current[index]
    return !previous || historyFields.some((field) => previous[field] !== record[field])
  })
}

export function mergeScanHistorySnapshots(incoming, previousRecords) {
  return incoming.map((record) => {
    const previous = previousRecords.get(record.scan_id)
    return {
      ...record,
      ...(previous?.stages ? { stages: previous.stages } : {}),
      ...(previous?.report ? { report: previous.report } : {}),
    }
  })
}

export function shouldConnectToScanEvents(scanId, primaryRequestPending, watchers) {
  return Boolean(scanId) && !primaryRequestPending && !watchers.has(scanId)
}

export function shouldRecoverScanReport(record, selectedScanId, terminalEventHandled) {
  return record?.scan_id === selectedScanId
    && ['completed', 'failed', 'cancelled'].includes(record.status)
    && !record.report
    && !terminalEventHandled
}

export function shouldNavigateToReport(eventType, newScan) {
  return newScan && ['complete', 'error'].includes(eventType)
}
