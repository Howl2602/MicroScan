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

function renderPlainFindings(findings) {
  if (!Array.isArray(findings) || findings.length === 0) {
    return '<p>Lượt quét chưa phát hiện vấn đề nào. Kết quả chỉ áp dụng cho phần đã quét.</p>'
  }
  const statusLabels = {
    confirmed: 'Lỗ hổng đã xác nhận',
    potential: 'Lỗ hổng tiềm ẩn',
    inconclusive: 'Chưa đủ bằng chứng đánh giá',
    not_detected: 'Không phát hiện lỗ hổng trong phạm vi kiểm thử',
  }
  const executionLabels = {
    completed: 'Đã hoàn tất',
    error: 'Gặp lỗi',
    skipped: 'Bị bỏ qua',
    not_implemented: 'Chưa triển khai',
    not_attempted: 'Chưa thực hiện',
  }
  const coverageLabels = {
    tested: 'Đã kiểm tra',
    partial: 'Kiểm tra một phần',
    complete: 'Đã kiểm tra đầy đủ',
    not_tested: 'Chưa kiểm tra',
    inconclusive: 'Chưa đủ thông tin',
  }
  return `<table><thead><tr><th>Vấn đề</th><th>Mức xác nhận</th><th>Thực thi</th><th>Phạm vi</th><th>Mức độ nghiêm trọng</th><th>Độ tin cậy</th><th>Vị trí</th></tr></thead><tbody>${findings
    .map((finding) => {
      const record = finding && typeof finding === 'object' ? finding : {}
      const location = [record.method, record.endpoint].filter(Boolean).join(' ')
      const findingStatus = record.finding_status ?? record.status
      const executionStatus = record.execution_status ?? 'completed'
      const coverageStatus = record.coverage_status ?? 'tested'
      const findingStatusLabel = statusLabels[findingStatus] ??
        (findingStatus ? localizeReportText(findingStatus) : 'Cần xem xét')
      return `<tr><td>${escapeHtml(localizeReportText(record.name ?? 'Vấn đề cần xem xét'))}</td><td>${escapeHtml(findingStatusLabel)}</td><td>${escapeHtml(executionLabels[executionStatus] ?? localizeReportText(executionStatus))}</td><td>${escapeHtml(coverageLabels[coverageStatus] ?? localizeReportText(coverageStatus))}</td><td>${escapeHtml(record.severity ? localizeReportText(record.severity) : 'Chưa xác định')}</td><td>${escapeHtml(record.confidence ? localizeReportText(record.confidence) : 'Chưa xác định')}</td><td>${escapeHtml(location || 'Chưa có thông tin')}</td></tr>`
    })
    .join('')}</tbody></table>`
}

function renderList(items) {
  if (!Array.isArray(items) || items.length === 0) {
    return '<p>Chưa có thông tin.</p>'
  }
  return `<ul>${items.map((item) => `<li>${escapeHtml(localizeReportText(item))}</li>`).join('')}</ul>`
}

function summarizeEvidence(evidence) {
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
      return values.join('; ') || 'Ghi nhận bằng chứng kỹ thuật có cấu trúc.'
    }).join(' | ')
  }
  const values = [
    evidence.status_code != null ? `Mã trạng thái ${evidence.status_code}` : null,
    evidence.content_type ? `Nội dung ${evidence.content_type}` : null,
    evidence.outcome ? `Kết quả ${evidence.outcome}` : null,
    evidence.baseline_status ? `Trạng thái Baseline ${evidence.baseline_status}` : null,
    evidence.status_codes?.length ? `Mã trạng thái đã ghi nhận: ${evidence.status_codes.join(', ')}` : null,
  ].filter(Boolean)
  return values.length ? values.join('; ') : 'Đã ghi nhận bằng chứng kỹ thuật có cấu trúc; xem JSON chi tiết nếu cần.'
}

function renderFindingDetails(findings) {
  if (!Array.isArray(findings) || findings.length === 0) {
    return '<p>Không có finding để hiển thị chi tiết.</p>'
  }
  return findings.map((finding, index) => {
    const status = finding.finding_status ?? finding.status
    const statusLabels = {
      confirmed: 'Lỗ hổng đã xác nhận',
      potential: 'Lỗ hổng tiềm ẩn',
      inconclusive: 'Chưa đủ bằng chứng đánh giá',
      not_detected: 'Không phát hiện lỗ hổng trong phạm vi kiểm thử',
    }
    const severity = finding.severity
      ? localizeReportText(finding.severity)
      : 'Chưa xác định'
    const severityNote = finding.severity_assessment_status === 'assessed'
      ? 'Mức độ nghiêm trọng đã đánh giá.'
      : 'Chưa có căn cứ đủ mạnh để gán mức độ nghiêm trọng đã xác nhận.'
    return `<article><h3>${index + 1}. ${escapeHtml(localizeReportText(finding.name ?? 'Finding'))}</h3>
      <p><strong>Endpoint:</strong> ${escapeHtml(finding.method ?? 'Chưa ghi nhận')} ${escapeHtml(finding.endpoint ?? 'Chưa ghi nhận')}</p>
      <p><strong>Mô tả:</strong> ${escapeHtml(localizeReportText(finding.description ?? finding.reason ?? 'Finding mô tả dấu hiệu bảo mật đã được ghi nhận.'))}</p>
      <p><strong>Mức xác nhận:</strong> ${escapeHtml(statusLabels[status] ?? localizeReportText(status ?? 'Chưa đủ bằng chứng'))}</p>
      <p><strong>Mức độ nghiêm trọng:</strong> ${escapeHtml(severity)}. ${escapeHtml(severityNote)}</p>
      <p><strong>Độ tin cậy:</strong> ${escapeHtml(finding.confidence ? localizeReportText(finding.confidence) : 'Chưa xác định')}</p>
      <p><strong>Bằng chứng phát hiện:</strong> ${escapeHtml(summarizeEvidence(finding.evidence))}</p>
      <p><strong>Điều kiện kiểm thử đã sử dụng:</strong> ${escapeHtml(localizeReportText(finding.request_condition ?? 'Chưa ghi nhận điều kiện request cụ thể.'))}</p>
      <p><strong>Trạng thái thực thi:</strong> ${escapeHtml(localizeReportText(finding.execution_status ?? 'completed'))}; <strong>Phạm vi kiểm thử:</strong> ${escapeHtml(localizeReportText(finding.coverage_status ?? 'tested'))}</p>
      <p><strong>Các bước tái hiện và xác minh thủ công:</strong></p>${renderList(finding.manual_verification_steps)}
      <p><strong>Tiêu chí xác nhận lỗ hổng:</strong></p>${renderList(finding.confirmation_criteria)}
      <p><strong>Tiêu chí bác bỏ nghi vấn:</strong></p>${renderList(finding.rejection_criteria)}
      ${finding.recommendation ? `<p><strong>Hướng dẫn tổng quát:</strong> ${escapeHtml(localizeReportText(finding.recommendation))}</p>` : ''}
      ${finding.remediation ? `<p><strong>Nguyên nhân có thể:</strong> ${escapeHtml(localizeReportText(finding.remediation.root_cause ?? 'Cần đối chiếu chính sách Endpoint.'))}</p>` : ''}
      <p><strong>Khuyến nghị khắc phục:</strong></p>${finding.remediation ? `<p><strong>Hành động đề xuất:</strong></p>${renderList(finding.remediation.actions)}<p><strong>Danh sách kiểm thử lại:</strong></p>${renderList(finding.remediation.retest_steps)}<p><strong>Mức ưu tiên xử lý:</strong> ${escapeHtml(localizeReportPriority(finding.remediation.suggested_priority))}</p><p><strong>Giới hạn:</strong> ${escapeHtml(localizeReportText(finding.remediation.limitation ?? 'Cần xác minh với ứng dụng.'))}</p>` : `<p>${escapeHtml(localizeReportText(finding.recommendation ?? 'Cần đối chiếu chính sách với đơn vị vận hành.'))}</p>`}
      ${finding.evidence ? `<details><summary>Mở chi tiết JSON kỹ thuật của bằng chứng</summary><pre>${formatValue(finding.evidence)}</pre></details>` : ''}
    </article>`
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

function renderRemediations(findings) {
  const withGuidance = Array.isArray(findings)
    ? findings.filter((finding) => finding?.remediation)
    : []
  if (withGuidance.length === 0) {
    return '<p>Chưa có hướng dẫn khắc phục cho kết quả này.</p>'
  }
  return withGuidance.map((finding) => {
    const remediation = finding.remediation
    const renderList = (items) => (
      Array.isArray(items) && items.length
        ? `<ul>${items.map((item) => `<li>${escapeHtml(localizeReportText(item))}</li>`).join('')}</ul>`
        : '<p>Chưa có thông tin.</p>'
    )
    return `<article><h3>${escapeHtml(localizeReportText(finding.name ?? 'Phát hiện'))} - ${escapeHtml(finding.method ?? '')} ${escapeHtml(finding.endpoint ?? '')}</h3><p><strong>Nguyên nhân có thể:</strong> ${escapeHtml(localizeReportText(remediation.root_cause ?? 'Chưa có thông tin.'))}</p><p><strong>Hành động đề xuất:</strong></p>${renderList(remediation.actions)}<p><strong>Danh sách kiểm thử lại:</strong></p>${renderList(remediation.retest_steps)}<p><strong>Mức ưu tiên xử lý:</strong> ${escapeHtml(localizeReportPriority(remediation.suggested_priority))}</p><p><strong>Giới hạn:</strong> ${escapeHtml(localizeReportText(remediation.limitation ?? 'Hãy đối chiếu khuyến nghị với ứng dụng.'))}</p></article>`
  }).join('') + `<p><strong>Lưu ý chung:</strong> ${escapeHtml(localizeReportText(withGuidance[0]?.remediation?.note ?? 'Offline, rule-based guidance; validate before applying.'))}</p>`
}

export function createReportHtml(report) {
  const safe = sanitizeReportData(report)
  const findings = Array.isArray(safe.findings)
    ? safe.findings.map(localizeReportFinding)
    : safe.findings
  const target = safe.target || 'Chưa có thông tin'
  const summary = safe.summary ?? {}
  const discovered =
    summary.security_discovered_endpoint_count ??
    summary.discovered_endpoints ??
    summary.total_endpoints ??
    0
  const tested =
    summary.security_actually_tested_endpoint_count ??
    summary.tested_endpoints ??
    0
  const eligible =
    summary.security_eligible_endpoint_count ??
    summary.security_input_endpoints ??
    0
  return `<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Báo cáo kết quả kiểm tra MicroScan</title>
  <style>
    :root { color-scheme: light; font-family: Arial, Helvetica, sans-serif; color: #172033; }
    body { max-width: 1100px; margin: 0 auto; padding: 32px; line-height: 1.5; }
    h1, h2 { color: #123b5d; }
    h2 { margin-top: 2rem; border-bottom: 1px solid #cbd5e1; padding-bottom: .35rem; }
    table { width: 100%; border-collapse: collapse; margin: 1rem 0; table-layout: fixed; }
    th, td { border: 1px solid #cbd5e1; padding: .6rem; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
    thead { background: #e8f1f8; }
    pre { white-space: pre-wrap; overflow-wrap: anywhere; margin: 0; font: .85rem/1.45 Consolas, monospace; }
    .report-meta { color: #475569; }
    .plain-summary { padding: 1rem 1.25rem; border: 1px solid #cbd5e1; border-radius: .5rem; background: #f8fafc; }
    .technical-details { margin-top: 2rem; }
    .technical-details > summary { cursor: pointer; font-weight: 700; color: #123b5d; }
    @media print {
      body { max-width: none; padding: 0; font-size: 10pt; }
      h2, tr { break-inside: avoid; }
      table { page-break-inside: auto; }
      thead { display: table-header-group; }
      a { color: inherit; text-decoration: none; }
    }
    @page { margin: 16mm; }
  </style>
</head>
<body>
  <header>
    <h1>Báo cáo kết quả kiểm tra</h1>
    <p class="report-meta">Mục tiêu quét: ${escapeHtml(target)}</p>
    <p class="report-meta">Số lần kiểm tra trong phiên: ${escapeHtml(safe.scanCount ?? 0)}</p>
  </header>
  <main>
    <section class="plain-summary">
      <h2>Kết luận chung</h2>
      <p><strong>Kết luận:</strong> ${escapeHtml(getPlainConclusion(summary))}</p>
      <p><strong>Tổng phát hiện bảo mật:</strong> ${escapeHtml(summary.total_security_findings ?? ((summary.confirmed_findings ?? 0) + (summary.potential_findings ?? 0)))}</p>
      <p><strong>Lỗ hổng đã xác nhận:</strong> ${escapeHtml(summary.confirmed_findings ?? 0)}; <strong>Lỗ hổng tiềm ẩn:</strong> ${escapeHtml(summary.potential_findings ?? 0)}; <strong>Chưa đủ bằng chứng:</strong> ${escapeHtml(summary.inconclusive_findings ?? summary.inconclusive_tests ?? 0)}.</p>
      <p><strong>Endpoint đã kiểm tra:</strong> ${escapeHtml(tested)} / ${escapeHtml(discovered)} Endpoint tìm thấy.</p>
      <p><strong>Endpoint đủ điều kiện:</strong> ${escapeHtml(eligible)}; <strong>Endpoint có ít nhất một request kiểm tra bảo mật:</strong> ${escapeHtml(tested)}.</p>
      <p><strong>Tổng request module bảo mật:</strong> ${escapeHtml(summary.security_module_request_count ?? 0)}.</p>
      <p><strong>Discovery candidate records:</strong> ${escapeHtml(summary.discovery_candidate_count ?? discovered)}; <strong>Unique Discovery identities:</strong> ${escapeHtml(summary.unique_discovery_endpoints ?? 0)}; <strong>API đã xác minh:</strong> ${escapeHtml(summary.verified_api_endpoint_count ?? 0)}; <strong>Endpoint đủ điều kiện bảo mật:</strong> ${escapeHtml(summary.security_eligible_endpoint_count ?? eligible)}.</p>
      <p>Đã quét ${escapeHtml(tested)} trên ${escapeHtml(discovered)} Endpoint tìm thấy. Phần chưa quét không nằm trong kết quả.</p>
      <p><strong>BOLA requests:</strong> Candidate detail ${escapeHtml(summary.bola_detail_candidate_count ?? 0)}; đủ điều kiện gửi ${escapeHtml(summary.bola_expected_detail_request_count ?? 0)}; baseline ${escapeHtml(summary.bola_baseline_request_count ?? 0)}; detail đã gửi ${escapeHtml(summary.bola_detail_request_count ?? 0)} / ${escapeHtml(summary.bola_configured_detail_request_budget ?? 10)}; tổng thực tế ${escapeHtml(summary.bola_total_request_count ?? 0)}; candidate chưa kiểm tra ${escapeHtml(summary.bola_detail_candidates_not_tested ?? 0)} (do hạn mức: ${escapeHtml(summary.bola_detail_candidates_skipped_by_budget ?? 0)}; thiếu phiên xác thực: ${escapeHtml(summary.bola_detail_candidates_not_tested_without_auth ?? 0)}; baseline bị từ chối/không khả dụng: ${escapeHtml(summary.bola_detail_candidates_not_tested_without_baseline ?? 0)}; do hủy: ${escapeHtml(summary.bola_detail_candidates_not_tested_due_to_cancellation ?? 0)}). Per-collection safety cap reached on ${escapeHtml(summary.bola_detail_candidate_cap_endpoints ?? 0)} Endpoint(s); at least ${escapeHtml(summary.bola_detail_candidates_beyond_per_endpoint_cap_minimum ?? 0)} extra candidate(s) were not enumerated.</p>
      <p><strong>Phân bổ BOLA detail theo collection thực tế:</strong> ${escapeHtml(JSON.stringify(summary.bola_detail_request_count_by_endpoint ?? {}))}</p>
    </section>
    <section><h2>Các finding bảo mật</h2>${renderPlainFindings(findings)}</section>
    <section><h2>Chi tiết từng finding và hướng dẫn xác minh</h2>${renderFindingDetails(findings)}</section>
    <details class="technical-details">
      <summary>Xem chi tiết kỹ thuật và bằng chứng</summary>
      <section><h2>Tổng quan và thông tin lần kiểm tra</h2>${renderSummary(summary)}</section>
      <section><h2>Các bước kiểm tra và thông tin chẩn đoán</h2>${renderRecords(safe.scanStages, 'Không có thông tin về các bước kiểm tra.')}${safe.fileDiscoveryError ? `<p><strong>Lỗi tìm kiếm tệp:</strong> ${escapeHtml(safe.fileDiscoveryError)}</p>` : ''}</section>
      <section><h2>Danh sách Endpoint được tìm thấy và bằng chứng</h2>${renderRecords(safe.discoveryResults, 'Không có thông tin khám phá.')}</section>
      <section><h2>Các trường hợp kiểm tra Endpoint và bằng chứng</h2>${renderRecords((safe.endpointAssessments ?? []).map((endpoint) => Object.fromEntries(Object.entries(endpoint).filter(([key]) => key !== 'module_assessments'))), 'Không có thông tin kiểm tra Endpoint.')}</section>
      <section><h2>Trạng thái từng module trên từng Endpoint</h2>${renderEndpointModuleAssessments(safe.endpointModuleAssessments)}</section>
      <section><h2>Kiểm tra giới hạn số lượng yêu cầu</h2><p>Tổng số yêu cầu đã dùng: ${escapeHtml(summary.rate_limit_request_count ?? 0)}. Giới hạn cấu hình: tối đa ${escapeHtml(summary.rate_limit_request_budget ?? 20)} request cho mỗi Endpoint.</p>${renderRecords(safe.rateLimitAssessments, 'Không có Endpoint GET phù hợp được kiểm tra giới hạn yêu cầu.')}</section>
      <section><h2>Đánh giá quyền truy cập đối tượng thụ động và Baseline</h2>${renderRecords(safe.bolaBaselines, 'Không có Baseline.')}${renderRecords(safe.bolaAssessments, 'Không có đánh giá thụ động.')}</section>
      <section><h2>Kiểm tra quyền truy cập đối tượng chủ động</h2>${renderRecords(safe.bolaActiveTests, 'Không có kiểm tra chủ động.')}</section>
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
