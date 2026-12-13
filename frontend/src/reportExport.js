import {
  localizeReportFinding,
  localizeReportPriority,
  localizeReportText,
} from './reportLocalization.js'

const sensitiveKeyPattern =
  /(^|_)(password|passwd|secret|credential|credentials|api_key|private_key|access_token|refresh_token|id_token|cookie|set_cookie|authorization|bearer_token|session_token|token)(_|$)/i

function isSensitiveKey(key) {
  const normalized = key
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
  if (
    normalized === 'token_or_session_detected' ||
    normalized.endsWith('_token_detected') ||
    normalized.endsWith('_token_available') ||
    normalized.endsWith('_token_status') ||
    normalized.endsWith('_token_count')
  ) {
    return false
  }
  return sensitiveKeyPattern.test(normalized)
}

function redactText(value) {
  return value
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/gi, '[REDACTED PRIVATE KEY]')
    .replace(/(\b(?:authorization|cookie|set-cookie|password|passwd|token|api[_-]?key|private[_-]?key|secret|credential)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|Bearer\s+[^\s,;]+|[^\s,;]+)/gi, '$1[REDACTED]')
    .replace(/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer [REDACTED]')
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^/@\s:]+(?::[^/@\s]*)?@/gi, '$1[REDACTED]@')
    .replace(/([?&](?:password|passwd|token|access[_-]?token|refresh[_-]?token|api[_-]?key|client[_-]?secret|secret|authorization|cookie)=)[^&#\s]*/gi, '$1[REDACTED]')
}

export function sanitizeReportData(value) {
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeReportData(item))
  }
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value).map(([key, child]) => [
        key,
        isSensitiveKey(key) ? '[REDACTED]' : sanitizeReportData(child),
      ]),
    )
  }
  return typeof value === 'string' ? redactText(value) : value
}

export function getEndpointCoveragePresentation(summary = {}, endpointModuleAssessments) {
  const eligible = Number.isInteger(summary.security_eligible_endpoint_count)
    ? summary.security_eligible_endpoint_count
    : 0
  const tested = Number.isInteger(summary.security_actually_tested_endpoint_count)
    ? summary.security_actually_tested_endpoint_count
    : 0
  const assessments = Array.isArray(endpointModuleAssessments)
    ? endpointModuleAssessments
    : []
  const eligibleAssessments = assessments.filter((item) => item?.eligible === true)
  const testedAssessments = assessments.filter((item) => item?.actually_tested === true)
  const comparable =
    eligible > 0 &&
    eligibleAssessments.length === eligible &&
    testedAssessments.length === tested &&
    testedAssessments.every((item) => item.eligible === true)

  return { eligible, tested, comparable }
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function formatValue(value) {
  const localizeSelectionMode = (item) => {
    if (Array.isArray(item)) return item.map(localizeSelectionMode)
    if (!item || typeof item !== 'object') return item
    return Object.fromEntries(
      Object.entries(item).map(([key, child]) => [
        key,
        key === 'jwt_selection_mode' || key === 'mode'
          ? localizeReportText(child)
          : localizeSelectionMode(child),
      ]),
    )
  }
  return escapeHtml(JSON.stringify(localizeSelectionMode(value), null, 2) ?? String(value))
}

function renderRecords(records, emptyMessage) {
  if (!Array.isArray(records) || records.length === 0) {
    return `<p>${escapeHtml(emptyMessage)}</p>`
  }
  return `<table><thead><tr><th>#</th><th>Dữ liệu</th></tr></thead><tbody>${records
    .map(
      (record, index) =>
        `<tr><th scope="row">${index + 1}</th><td><pre>${formatValue(record)}</pre></td></tr>`,
    )
    .join('')}</tbody></table>`
}

function renderEndpointModuleAssessments(assessments) {
  const moduleNames = [
    ['jwt_authentication', 'JWT / Xác thực'],
    ['bola', 'BOLA'],
    ['rate_limit', 'Giới hạn số yêu cầu'],
    ['gateway_bypass', 'Gateway Bypass'],
  ]
  if (!Array.isArray(assessments) || assessments.length === 0) {
    return '<p>Chưa có dữ liệu trạng thái module theo Endpoint.</p>'
  }
  return `<table><thead><tr><th>Endpoint</th>${moduleNames
    .map(([, label]) => `<th>${escapeHtml(label)}</th>`)
    .join('')}</tr></thead><tbody>${assessments
    .map((endpoint) => {
      const location = `${endpoint.method ?? 'Không rõ'} ${endpoint.path ?? '/'}`
      const cells = moduleNames.map(([name]) => {
        const state = endpoint.module_assessments?.[name] ?? {}
        const status = localizeReportText(state.status ?? 'not_tested')
        const requests = state.request_count > 0
          ? ` · ${state.request_count} request(s)`
          : ''
        const execution = state.execution_status
          ? `<br><small>Thực thi: ${escapeHtml(localizeReportText(state.execution_status))}</small>`
          : ''
        const reason = state.reason
          ? `<br><small>${escapeHtml(localizeReportText(state.reason))}</small>`
          : ''
        const activeStatus = state.active_status
          ? `<br><small>Active BOLA: ${escapeHtml(localizeReportText(state.active_status))}${state.active_reason ? ` · ${escapeHtml(localizeReportText(state.active_reason))}` : ''}</small>`
          : ''
        return `<td>${escapeHtml(status + requests)}${execution}${reason}${activeStatus}</td>`
      })
      return `<tr><th scope="row">${escapeHtml(location)}${endpoint.origin ? `<br><small>${escapeHtml(endpoint.origin)}</small>` : ''}</th>${cells.join('')}</tr>`
    })
    .join('')}</tbody></table>`
}

function renderSummary(summary) {
  const entries = Object.entries(summary ?? {}).filter(
    ([key]) => key !== 'coverage_limitations',
  )
  if (entries.length === 0) return '<p>Chưa có dữ liệu tóm tắt.</p>'
  return `<table><thead><tr><th>Trường</th><th>Giá trị</th></tr></thead><tbody>${entries
    .map(([key, value]) => {
      const displayedValue = key === 'jwt_selection_mode'
        ? localizeReportText(value)
        : value
      return `<tr><th scope="row">${escapeHtml(key)}</th><td><pre>${formatValue(displayedValue)}</pre></td></tr>`
    })
    .join('')}</tbody></table>`
}

function getPlainConclusion(summary = {}) {
  const conclusion = summary.overall_conclusion
  const confirmed = summary.confirmed_findings ?? 0
  const potential = summary.potential_findings ?? 0
  const messages = {
    vulnerabilities_confirmed: `Đã xác nhận ${confirmed} vấn đề. Xem bên dưới để biết Endpoint nào bị ảnh hưởng.`,
    potential_vulnerabilities_found: `Có ${potential} lỗ hổng tiềm ẩn. Kết quả này chưa được xác nhận là lỗ hổng.`,
    scan_failed: 'Lượt quét gặp lỗi giữa chừng nên kết quả chưa đầy đủ.',
    scan_cancelled: 'Lượt quét đã dừng trước khi xong.',
    inconclusive: 'Phần đã quét chưa thấy vấn đề. Còn phần chưa quét thì chưa thể kết luận.',
    no_vulnerabilities_detected_in_tested_scope: 'Chưa thấy vấn đề ở phần đã quét. Phần chưa quét thì chưa thể kết luận.',
  }
  return messages[conclusion?.code] ??
    localizeReportText(conclusion?.message) ??
    'Xem danh sách kết quả bên dưới.'
}

const findingStatusLabels = {
  confirmed: 'Lỗ hổng đã xác nhận',
  potential: 'Lỗ hổng tiềm ẩn',
  inconclusive: 'Chưa đủ bằng chứng đánh giá',
  not_detected: 'Không phát hiện lỗ hổng trong phạm vi kiểm thử',
}

function groupFindings(findings) {
  const groups = new Map()
  for (const finding of Array.isArray(findings) ? findings : []) {
    const name = finding?.name ?? 'Vấn đề cần xem xét'
    if (!groups.has(name)) groups.set(name, [])
    groups.get(name).push(finding)
  }
  return groups
}

function renderFindingSummaryTable(findings) {
  const groups = groupFindings(findings)
  if (groups.size === 0) {
    return '<p>Không ghi nhận lỗ hổng trong phạm vi đã kiểm thử.</p>'
  }
  const statuses = ['confirmed', 'potential', 'inconclusive', 'not_detected']
  const rows = [...groups.entries()].map(([name, records]) => {
    const counts = Object.fromEntries(statuses.map((status) => [
      status,
      records.filter((finding) => (finding.finding_status ?? finding.status) === status).length,
    ]))
    return `<tr><th scope="row">${escapeHtml(localizeReportText(name))}</th>${statuses
      .map((status) => `<td>${counts[status]}</td>`)
      .join('')}<td>${records.length}</td></tr>`
  })
  return `<table><thead><tr><th>Loại lỗ hổng</th><th>Đã xác nhận</th><th>Tiềm ẩn</th><th>Chưa đủ bằng chứng</th><th>Không phát hiện</th><th>Tổng</th></tr></thead><tbody>${rows.join('')}</tbody></table>`
}

function renderList(items) {
  if (!Array.isArray(items) || items.length === 0) {
    return '<p>Chưa có thông tin.</p>'
  }
  return `<ul>${items.map((item) => `<li>${escapeHtml(localizeReportText(item))}</li>`).join('')}</ul>`
}

function uniqueTextValues(values) {
  return [...new Set(values
    .filter((value) => typeof value === 'string' && value.trim())
    .map((value) => value.trim()))]
}

function renderGuidance(label, values) {
  const uniqueValues = uniqueTextValues(values)
  return uniqueValues.length
    ? `<h4>${escapeHtml(label)}:</h4>${renderList(uniqueValues)}`
    : ''
}

function summarizeEvidence(evidence) {
  const fieldSummary = (record) => {
    const keys = Object.keys(record).slice(0, 6)
    if (keys.length === 0) return 'Chưa ghi nhận bằng chứng.'
    const suffix = Object.keys(record).length > keys.length
      ? ` và ${Object.keys(record).length - keys.length} trường khác`
      : ''
    return `Chi tiết đã ghi nhận ở phụ lục (${keys.join(', ')}${suffix}).`
  }
  if (!evidence || typeof evidence !== 'object') {
    return 'Chưa ghi nhận bằng chứng dạng có cấu trúc.'
  }
  if (Array.isArray(evidence)) {
    if (evidence.length === 0) return 'Chưa ghi nhận bằng chứng.'
    return evidence.map((item) => {
      if (!item || typeof item !== 'object') return String(item)
      const values = [
        item.status_code != null ? `Mã trạng thái ${item.status_code}` : null,
        item.content_type ? `Nội dung ${item.content_type}` : null,
        item.request_count != null ? `Số request ${item.request_count}` : null,
        item.test_duration_ms != null ? `Thời lượng ${item.test_duration_ms} ms` : null,
        item.outcome ? `Kết quả ${item.outcome}` : null,
      ].filter(Boolean)
      return values.join('; ') || fieldSummary(item)
    }).join(' | ')
  }
  const values = [
    evidence.status_code != null ? `Mã trạng thái ${evidence.status_code}` : null,
    evidence.content_type ? `Nội dung ${evidence.content_type}` : null,
    evidence.outcome ? `Kết quả ${evidence.outcome}` : null,
    evidence.baseline_status ? `Trạng thái Baseline ${evidence.baseline_status}` : null,
    evidence.status_codes?.length ? `Mã trạng thái đã ghi nhận: ${evidence.status_codes.join(', ')}` : null,
  ].filter(Boolean)
  return values.length ? values.join('; ') : fieldSummary(evidence)
}

function renderFindingDetails(findings) {
  const groups = groupFindings(findings)
  if (groups.size === 0) {
    return '<p>Không có finding để hiển thị chi tiết.</p>'
  }
  return [...groups.entries()].map(([name, records]) => {
    const descriptions = uniqueTextValues(records.map((finding) => finding.description))
    const guidance = [
      renderGuidance('Nguyên nhân có thể', records.map((finding) => finding.remediation?.root_cause)),
      renderGuidance('Hướng dẫn tổng quát', records.map((finding) => finding.recommendation)),
      renderGuidance('Hành động đề xuất', records.flatMap((finding) => finding.remediation?.actions ?? [])),
      renderGuidance('Các bước kiểm thử lại', records.flatMap((finding) => finding.remediation?.retest_steps ?? [])),
      renderGuidance('Các bước xác minh thủ công', records.flatMap((finding) => finding.manual_verification_steps ?? [])),
      renderGuidance('Tiêu chí xác nhận', records.flatMap((finding) => finding.confirmation_criteria ?? [])),
      renderGuidance('Tiêu chí bác bỏ nghi vấn', records.flatMap((finding) => finding.rejection_criteria ?? [])),
      renderGuidance('Giới hạn', records.map((finding) => finding.remediation?.limitation)),
      renderGuidance(
        'Mức ưu tiên xử lý',
        records.map((finding) => finding.remediation?.suggested_priority
          ? localizeReportPriority(finding.remediation.suggested_priority)
          : null),
      ),
    ].join('')
    const rows = records.map((finding) => {
      const status = finding.finding_status ?? finding.status
      const endpoint = `${finding.method ?? 'Chưa ghi nhận'} ${finding.endpoint ?? 'Chưa ghi nhận'}`
      const statusLabel = findingStatusLabels[status] ??
        localizeReportText(status ?? 'Chưa đủ bằng chứng')
      const severity = finding.severity
        ? localizeReportText(finding.severity)
        : 'Chưa xác định'
      const severityStatus = finding.severity_assessment_status === 'assessed'
        ? 'Mức độ đã được đánh giá.'
        : 'Chưa có căn cứ xác nhận mức độ.'
      const confidence = finding.confidence
        ? localizeReportText(finding.confidence)
        : 'Chưa xác định'
      const evidenceDetails = [
        finding.reason ? `Kết quả: ${localizeReportText(finding.reason)}` : null,
        finding.request_condition
          ? `Điều kiện: ${localizeReportText(finding.request_condition)}`
          : null,
        typeof finding.unverified === 'string' && finding.unverified
          ? `Chưa xác minh: ${localizeReportText(finding.unverified)}`
          : finding.unverified === true
            ? 'Kết quả này chưa được xác minh.'
            : null,
        `Bằng chứng: ${summarizeEvidence(finding.evidence)}`,
      ].filter(Boolean)
      return `<tr><td>${escapeHtml(endpoint)}</td><td>${escapeHtml(statusLabel)}<br><small>Thực thi: ${escapeHtml(localizeReportText(finding.execution_status ?? 'completed'))}<br>Phạm vi: ${escapeHtml(localizeReportText(finding.coverage_status ?? 'tested'))}</small></td><td>${escapeHtml(severity)}<br><small>${escapeHtml(severityStatus)} Độ tin cậy: ${escapeHtml(confidence)}</small></td><td>${evidenceDetails.map((detail) => `<p>${escapeHtml(detail)}</p>`).join('')}</td></tr>`
    })
    return `<article class="finding-group"><h3>${escapeHtml(localizeReportText(name))}</h3>${descriptions.map((description) => `<p><strong>Mô tả:</strong> ${escapeHtml(localizeReportText(description))}</p>`).join('')}<table><thead><tr><th>Endpoint</th><th>Trạng thái</th><th>Mức độ / độ tin cậy</th><th>Kết quả và bằng chứng</th></tr></thead><tbody>${rows.join('')}</tbody></table>${guidance}</article>`
  }).join('')
}

function renderGatewayBypass(report = {}) {
    const services = Array.isArray(report.services) ? report.services : []
    const endpoints = services.flatMap((service) =>
      (Array.isArray(service.endpoints) ? service.endpoints : []).map((endpoint) => ({
        service,
        endpoint,
      })),
    )
    const endpointRows = endpoints.length
      ? `<table><thead><tr><th>Endpoint dịch vụ</th><th>Endpoint kiểm tra</th><th>Kết quả</th><th>Lý do</th><th>Bằng chứng qua API Gateway</th><th>Bằng chứng truy cập trực tiếp</th><th>So sánh</th></tr></thead><tbody>${endpoints
        .map(({ service, endpoint }) =>
          `<tr><td>${escapeHtml(service.origin ?? 'Chưa có thông tin')}<br>Cổng ${escapeHtml(service.port ?? '-')}</td><td>${escapeHtml(endpoint.method ?? 'GET')} ${escapeHtml(endpoint.path ?? '/')}</td><td>${escapeHtml(localizeReportText(endpoint.status ?? 'inconclusive'))}</td><td>${escapeHtml(localizeReportText(endpoint.reason ?? 'Chưa có lý do.'))}</td><td><pre>${formatValue(endpoint.gateway ?? {})}</pre></td><td><pre>${formatValue(endpoint.direct ?? {})}</pre></td><td><pre>${formatValue(endpoint.comparison ?? {})}</pre></td></tr>`,
        )
        .join('')}</tbody></table>`
      : '<p>Không có kết quả so sánh truy cập qua API Gateway và truy cập trực tiếp.</p>'
    const serviceRows = services.length
      ? `<table><thead><tr><th>Endpoint dịch vụ</th><th>Cổng</th><th>Bằng chứng xác minh</th></tr></thead><tbody>${services
        .map(
          (service) =>
            `<tr><td>${escapeHtml(service.origin ?? 'Chưa có thông tin')}</td><td>${escapeHtml(service.port ?? '-')}</td><td><pre>${formatValue(service.verification_evidence ?? service.verification_status ?? {})}</pre></td></tr>`,
        )
        .join('')}</tbody></table>`
      : '<p>Không có dịch vụ nào được xác minh.</p>'

    return `<section><h2>Kiểm tra khả năng truy cập bỏ qua API Gateway</h2><p>Trạng thái: ${escapeHtml(localizeReportText(report.status ?? 'Chưa có thông tin'))}${report.reason ? ` - ${escapeHtml(localizeReportText(report.reason))}` : ''}</p><p>Số cổng đã kiểm tra: ${escapeHtml(report.ports_scanned ?? '-')}; ứng viên đang mở: ${escapeHtml(report.open_ports_found ?? '-')}; số Endpoint được so sánh: ${endpoints.length}.</p><h3>Endpoint API Gateway</h3>${renderRecords(report.gateway_origins, 'Không ghi nhận Endpoint API Gateway.')}<h3>Dịch vụ đã xác minh</h3>${serviceRows}<h3>So sánh truy cập qua API Gateway và truy cập trực tiếp</h3>${endpointRows}<h3>Các Endpoint dịch vụ bị loại trừ</h3>${renderRecords(report.excluded_service_origins, 'Không loại trừ Endpoint dịch vụ nào.')}<h3>Endpoint đã bỏ qua</h3>${renderRecords(report.skipped_endpoints, 'Không bỏ qua Endpoint nào.')}</section>`
}

function renderCoverageLimitations(summary, fileDiscoveryError) {
  const limitations = Array.isArray(summary.coverage_limitations)
    ? summary.coverage_limitations
    : []
  const discoveryErrors = Object.values(summary.discovery_errors ?? {})
    .filter((message) => typeof message === 'string' && message.trim())
    .map((message) => `Lỗi Discovery: ${message}`)
  const messages = uniqueTextValues([
    ...limitations,
    summary.failure_reason ? `Lý do lượt quét gặp lỗi: ${summary.failure_reason}` : null,
    ...discoveryErrors,
    fileDiscoveryError ? `Lỗi tìm kiếm tệp: ${fileDiscoveryError}` : null,
    summary.security_module_coverage_complete === false &&
    limitations.length === 0 &&
    !summary.failure_reason &&
    discoveryErrors.length === 0
      ? 'Một số kiểm tra bảo mật chưa hoàn tất; xem phụ lục kỹ thuật để biết chi tiết.'
      : null,
  ])
  return messages.length
    ? renderList(messages)
    : '<p>Không ghi nhận giới hạn bổ sung. Kết luận chỉ áp dụng cho phạm vi đã kiểm thử.</p>'
}

export function createReportHtml(report) {
  const safe = sanitizeReportData(report)
  const findings = Array.isArray(safe.findings) ? safe.findings : []
  const localizedFindings = findings.map(localizeReportFinding)
  const target = safe.target || 'Chưa có thông tin'
  const summary = safe.summary ?? {}
  const coverage = getEndpointCoveragePresentation(
    summary,
    safe.endpointModuleAssessments,
  )
  const coverageSummary = coverage.comparable
    ? `<p><strong>Endpoint đã kiểm thử / đủ điều kiện:</strong> ${coverage.tested} / ${coverage.eligible}</p>`
    : `<p><strong>Endpoint đã kiểm thử:</strong> ${coverage.tested}</p><p><strong>Endpoint đủ điều kiện kiểm thử:</strong> ${coverage.eligible}</p>`
  const scanMode = summary.scan_mode === 'full'
    ? 'Quét đầy đủ'
    : summary.scan_mode
      ? 'Quét tiêu chuẩn'
      : 'Chưa có thông tin'
  const scanStatus = summary.scan_status
    ? localizeReportText(summary.scan_status)
    : 'Chưa có thông tin'
  return `<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Báo cáo kết quả kiểm tra MicroScan</title>
  <style>
    :root { color-scheme: light; font-family: Arial, Helvetica, sans-serif; color: #202124; background: #fff; }
    body { max-width: 900px; margin: 0 auto; padding: 24px; line-height: 1.5; background: #fff; }
    h1, h2, h3 { color: #202124; }
    h1 { margin-bottom: .35rem; }
    h2 { margin: 1.6rem 0 .6rem; border-bottom: 1px solid #b8bec5; padding-bottom: .25rem; font-size: 1.2rem; }
    h3 { margin: 1.2rem 0 .4rem; font-size: 1.05rem; }
    h4 { margin: .8rem 0 .2rem; font-size: .95rem; }
    p { margin: .35rem 0; }
    table { width: 100%; border-collapse: collapse; margin: .6rem 0 1rem; table-layout: fixed; font-size: .92rem; }
    th, td { border-bottom: 1px solid #c9cdd2; padding: .45rem; text-align: left; vertical-align: top; overflow-wrap: anywhere; word-break: break-word; }
    thead { border-bottom: 1px solid #8a9097; }
    th { font-weight: 700; }
    pre { white-space: pre-wrap; overflow-wrap: anywhere; word-break: break-word; margin: 0; font: .8rem/1.4 Consolas, monospace; }
    .report-meta, .report-note { color: #4b5563; }
    .report-section { margin-top: 1.2rem; }
    .finding-group { margin: 1rem 0 1.4rem; }
    .finding-group td p { margin: .1rem 0 .35rem; }
    .technical-details { margin-top: 1.5rem; border-top: 1px solid #b8bec5; padding-top: .75rem; }
    .technical-details > summary { cursor: pointer; font-weight: 700; }
    details > summary { cursor: pointer; }
    @media print {
      body { max-width: none; padding: 0; font-size: 9.5pt; }
      h1, h2, h3, thead { break-after: avoid; page-break-after: avoid; }
      tr { break-inside: avoid; page-break-inside: avoid; }
      table { page-break-inside: auto; }
      thead { display: table-header-group; }
      a { color: inherit; text-decoration: none; }
      details > summary { display: none; }
      details:not([open]) > :not(summary) { display: block; }
    }
    @page { size: A4 portrait; margin: 16mm; }
  </style>
</head>
<body>
  <header>
    <h1>Báo cáo kết quả kiểm tra</h1>
    <p class="report-meta">Mục tiêu quét: ${escapeHtml(target)}</p>
    <p class="report-meta">Số lần kiểm tra trong phiên: ${escapeHtml(safe.scanCount ?? 0)}</p>
  </header>
  <main>
    <section class="report-section" id="overview">
      <h2>1. Tổng quan và phạm vi kiểm thử</h2>
      <p><strong>Kết luận:</strong> ${escapeHtml(getPlainConclusion(summary))}</p>
      <p><strong>Phạm vi:</strong> ${escapeHtml(localizeReportText(summary.scope ?? 'Chưa có thông tin.'))}</p>
      <p><strong>Chế độ:</strong> ${escapeHtml(scanMode)}; <strong>Trạng thái:</strong> ${escapeHtml(scanStatus)}.</p>
      ${coverageSummary}
      <p class="report-note">Các trường hợp chưa đủ bằng chứng: ${escapeHtml(summary.inconclusive_findings ?? summary.inconclusive_tests ?? 0)}. Chi tiết giới hạn được trình bày ở mục 4.</p>
    </section>
    <section class="report-section" id="finding-summary">
      <h2>2. Bảng tổng hợp kết quả theo loại lỗ hổng</h2>
      ${renderFindingSummaryTable(findings)}
    </section>
    <section class="report-section" id="finding-details">
      <h2>3. Chi tiết phát hiện</h2>
      ${renderFindingDetails(findings)}
    </section>
    <section class="report-section" id="testing-limitations">
      <h2>4. Giới hạn kiểm thử</h2>
      ${renderCoverageLimitations(summary, safe.fileDiscoveryError)}
    </section>
    <details class="technical-details" id="technical-appendix">
      <summary>5. Phụ lục kỹ thuật — mở để xem dữ liệu và bằng chứng đã redact</summary>
      <section><h2>Tổng quan và thông tin lần kiểm tra</h2>${renderSummary(summary)}</section>
      <section><h2>Các bước kiểm tra và thông tin chẩn đoán</h2>${renderRecords(safe.scanStages, 'Không có thông tin về các bước kiểm tra.')}${safe.fileDiscoveryError ? `<p><strong>Lỗi tìm kiếm tệp:</strong> ${escapeHtml(safe.fileDiscoveryError)}</p>` : ''}</section>
      <section><h2>Discovery candidate và bằng chứng</h2><p><strong>Candidate records:</strong> ${escapeHtml(summary.discovery_candidate_count ?? summary.discovery_inventory_records ?? summary.discovery_inventory_endpoints ?? 0)}; <strong>Identity duy nhất:</strong> ${escapeHtml(summary.unique_discovery_endpoints ?? 0)}; <strong>API đã xác minh:</strong> ${escapeHtml(summary.verified_api_endpoint_count ?? 0)}.</p>${renderRecords(safe.discoveryResults, 'Không có thông tin khám phá.')}</section>
      <section><h2>Các trường hợp kiểm tra Endpoint và bằng chứng</h2>${renderRecords((safe.endpointAssessments ?? []).map((endpoint) => Object.fromEntries(Object.entries(endpoint).filter(([key]) => key !== 'module_assessments'))), 'Không có thông tin kiểm tra Endpoint.')}</section>
      <section><h2>Trạng thái từng module trên từng Endpoint</h2>${renderEndpointModuleAssessments(safe.endpointModuleAssessments)}</section>
      <section><h2>Kiểm tra giới hạn số lượng yêu cầu</h2><p>Tổng số yêu cầu đã dùng: ${escapeHtml(summary.rate_limit_request_count ?? 0)}. Giới hạn cấu hình: tối đa ${escapeHtml(summary.rate_limit_request_budget ?? 20)} request cho mỗi Endpoint.</p>${renderRecords(safe.rateLimitAssessments, 'Không có Endpoint GET phù hợp được kiểm tra giới hạn yêu cầu.')}</section>
      <section><h2>Thống kê BOLA</h2><p>Ứng viên detail: ${escapeHtml(summary.bola_detail_candidate_count ?? 0)}; đủ điều kiện gửi: ${escapeHtml(summary.bola_expected_detail_request_count ?? 0)}; baseline đã gửi: ${escapeHtml(summary.bola_baseline_request_count ?? 0)}; detail đã gửi: ${escapeHtml(summary.bola_detail_request_count ?? 0)} / ${escapeHtml(summary.bola_configured_detail_request_budget ?? 10)}; tổng request thực tế: ${escapeHtml(summary.bola_total_request_count ?? 0)}; ứng viên chưa kiểm tra: ${escapeHtml(summary.bola_detail_candidates_not_tested ?? 0)}.</p><p>Không gửi được do hạn mức: ${escapeHtml(summary.bola_detail_candidates_skipped_by_budget ?? 0)}; thiếu phiên xác thực: ${escapeHtml(summary.bola_detail_candidates_not_tested_without_auth ?? 0)}; Baseline không khả dụng: ${escapeHtml(summary.bola_detail_candidates_not_tested_without_baseline ?? 0)}; bị hủy: ${escapeHtml(summary.bola_detail_candidates_not_tested_due_to_cancellation ?? 0)}.</p><p>Collection chạm giới hạn candidate: ${escapeHtml(summary.bola_detail_candidate_cap_endpoints ?? 0)}; số candidate bổ sung chưa liệt kê tối thiểu: ${escapeHtml(summary.bola_detail_candidates_beyond_per_endpoint_cap_minimum ?? 0)}.</p><p>Phân bổ detail theo collection: <pre>${formatValue(summary.bola_detail_request_count_by_endpoint ?? {})}</pre></p></section>
      <section><h2>Đánh giá quyền truy cập đối tượng thụ động và Baseline</h2>${renderRecords(safe.bolaBaselines, 'Không có Baseline.')}${renderRecords(safe.bolaAssessments, 'Không có đánh giá thụ động.')}</section>
      <section><h2>Kiểm tra quyền truy cập đối tượng chủ động</h2>${renderRecords(safe.bolaActiveTests, 'Không có kiểm tra chủ động.')}</section>
      <section><h2>Finding records và JSON evidence đã redact</h2>${renderRecords(localizedFindings, 'Không có finding record.')}</section>
      ${renderGatewayBypass(safe.gatewayBypass)}
    </details>
  </main>
</body>
</html>`
}

export function downloadReport(report, filename, environment = {}) {
  const documentRef = environment.documentRef ?? document
  const urlRef = environment.urlRef ?? URL
  const BlobCtor = environment.BlobCtor ?? Blob
  const setTimeoutFn = environment.setTimeoutFn ?? setTimeout
  const blob = new BlobCtor([createReportHtml(report)], {
    type: 'text/html;charset=utf-8',
  })
  const objectUrl = urlRef.createObjectURL(blob)
  const link = documentRef.createElement('a')
  link.href = objectUrl
  link.download = filename
  link.style.display = 'none'
  documentRef.body.appendChild(link)
  try {
    link.click()
  } finally {
    link.remove()
    setTimeoutFn(() => urlRef.revokeObjectURL(objectUrl), 0)
  }
}
