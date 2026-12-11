import assert from 'node:assert/strict'
import test from 'node:test'
import {
  createReportHtml,
  downloadReport,
  sanitizeReportData,
} from '../src/reportExport.js'
import { localizeReportText } from '../src/reportLocalization.js'

test('exports all report sections and keeps the original report unchanged', () => {
  const report = {
    target: 'https://example.test',
    scanCount: 1,
    summary: {
      scan_mode: 'full',
      overall_conclusion: {
        code: 'potential_vulnerabilities_found',
        label: 'Potential Vulnerabilities Found',
      },
      confirmed_findings: 0,
      potential_findings: 1,
      discovered_endpoints: 4,
      tested_endpoints: 3,
      scope: 'Authorized endpoints',
      rate_limit_request_count: 11,
      rate_limit_request_budget: 100,
      rate_limit_request_budget_remaining: 89,
      coverage_limitations: [
        'Some discovered endpoints were not actually tested.',
        'One or more test cases were skipped.',
        'Some JWT test cases are not implemented.',
        'Gateway Bypass did not complete with comparable service evidence.',
      ],
    },
    findings: [{
      name: 'Authorization issue',
      status: 'potential',
      finding_status: 'potential',
      execution_status: 'completed',
      coverage_status: 'tested',
      severity: 'high',
      confidence: 'medium',
      evidence: { response_body: 'Dữ liệu minh chứng' },
      remediation: {
        root_cause: 'Authorization is missing.',
        actions: ['Enforce object-level authorization.'],
        retest_steps: ['Verify another user cannot access this object.'],
        suggested_priority: 'high',
        limitation: 'Confirm the intended policy.',
        note: 'Offline, rule-based guidance.',
      },
    }],
    scanStages: [{ stage: 'API Discovery', status: 'completed' }],
    discoveryResults: [{ url: '/api/items', verification_status: 'verified' }],
    endpointAssessments: [{
      path: '/api/items',
      test_cases: [{ status: 'skipped', reason: 'Ngoài phạm vi kiểm thử' }],
    }],
    rateLimitAssessments: [{
      method: 'GET',
      path: '/api/items',
      assessment: 'Potential gap in tested burst',
      status: 'potential',
      request_count: 11,
      status_codes: [200, 200, 429],
      retry_after: ['5'],
      rate_limit_headers: { 'x-ratelimit-limit': '10' },
      reason: 'No limit observed in the tested window.',
    }],
    bolaBaselines: [{ baseline_status: 'captured' }],
    bolaAssessments: [{ assessment: 'potential', evidence_summary: 'Bằng chứng đầy đủ' }],
    bolaActiveTests: [{ status: 'inconclusive', reason: 'Không đủ dữ liệu' }],
    gatewayBypass: {
      status: 'completed',
      gateway_origins: [{ origin: 'http://localhost:8085', port: 8085 }],
      excluded_service_origins: [],
      services: [{
        origin: 'http://localhost:8081',
        port: 8081,
        verification_status: 'verified',
        verification_evidence: {
          method: 'GET',
          path: '/api/',
          source: 'repeated_route_prefix',
          status_code: 200,
        },
        endpoints: [{
          status: 'confirmed',
          method: 'GET',
          path: '/api/orders/1',
          reason: 'Gateway denied; direct service returned structured data.',
          gateway: { response: { status_code: 403 } },
          direct: { response: { status_code: 200 } },
          comparison: { status_changed: true },
        }],
      }],
      skipped_endpoints: [],
    },
    fileDiscoveryError: '',
  }
  const original = structuredClone(report)
  const html = createReportHtml(report)

  assert.match(html, /charset="utf-8"/)
  assert.match(html, /Kết luận chung/)
  assert.match(html, /<th>Dữ liệu<\/th>/)
  assert.match(html, /Có 1 kết quả cần xem lại\. Chưa thể khẳng định đây là lỗ hổng\./)
  assert.match(html, /Endpoint đã kiểm tra:<\/strong> 3 \/ 4 Endpoint tìm thấy/)
  assert.match(html, /Các kết quả cần xem lại/)
  assert.match(html, /Xem chi tiết kỹ thuật và bằng chứng/)
  assert.doesNotMatch(html, /<details class="technical-details" open/)
  assert.match(html, /Cần kiểm tra lại/)
  assert.match(html, /Dữ liệu minh chứng/)
  assert.match(html, /Khuyến nghị khắc phục/)
  assert.match(html, /Lưu ý chung/)
  assert.match(html, /Mức xác nhận/)
  assert.match(html, /Thực thi/)
  assert.match(html, /Phạm vi/)
  assert.match(html, /Mức độ nghiêm trọng/)
  assert.match(html, /Độ tin cậy/)
  assert.match(html, /Enforce object-level authorization\./)
  assert.match(html, /Verify another user cannot access this object\./)
  assert.match(html, /Ngoài phạm vi kiểm thử/)
  assert.match(html, /Kiểm tra giới hạn số lượng yêu cầu/)
  assert.match(html, /Potential gap in tested burst/)
  assert.match(html, /x-ratelimit-limit/)
  assert.match(html, /Số yêu cầu đã dùng: 11/)
  assert.match(html, /Bằng chứng đầy đủ/)
  assert.match(html, /Kiểm tra quyền truy cập đối tượng chủ động/)
  assert.match(html, /Kiểm tra khả năng truy cập bỏ qua API Gateway/)
  assert.match(html, /http:\/\/localhost:8085/)
  assert.match(html, /http:\/\/localhost:8081/)
  assert.match(html, /So sánh truy cập qua API Gateway và truy cập trực tiếp/)
  assert.match(html, /\/api\/orders\/1/)
  assert.match(html, /Gateway denied; direct service returned structured data\./)
  assert.match(html, /repeated_route_prefix/)
  assert.match(html, /status_changed/)
  assert.match(html, /Authorized endpoints/)
  assert.doesNotMatch(html, /Report data|<th>Field<\/th>|No summary data was reported|No offline remediation guidance was reported/)
  assert.doesNotMatch(html, /coverage_limitations|Some discovered endpoints were not actually tested|One or more test cases were skipped|Some JWT test cases are not implemented|Gateway Bypass did not complete with comparable service evidence/)
  assert.deepEqual(report, original)
})

test('localizes known recommendations and remediation guidance without changing report data', () => {
  const report = {
    findings: [{
      test_case: 'active_bola_detail',
      name: 'Potential authorization weakness',
      method: 'GET',
      endpoint: '/api/items/1',
      recommendation: "Review the endpoint's authorization policy.",
      remediation: {
        root_cause: 'An authenticated request returned data for an identifier outside the captured collection baseline; verify object-level authorization.',
        actions: ['Constrain resource lookups by owner, tenant, or an explicit access policy.'],
        retest_steps: ["With two test accounts, confirm account A cannot read account B's object."],
        suggested_priority: 'high',
        limitation: 'An out-of-baseline response alone does not establish ownership or intended access policy.',
        note: 'Offline, rule-based guidance. Suggested priority is triage assistance, not a severity assessment; validate recommendations against the application.',
      },
    }],
  }
  const original = structuredClone(report)
  const html = createReportHtml(report)

  assert.match(html, /Khả năng có điểm yếu trong phân quyền/)
  assert.doesNotMatch(html, /Khuyến nghị:/)
  assert.match(html, /Rà soát chính sách phân quyền của Endpoint\./)
  assert.match(html, /Nguyên nhân có thể:/)
  assert.match(html, /Hành động đề xuất:/)
  assert.match(html, /Giới hạn:/)
  assert.match(html, /Mức ưu tiên xử lý:<\/strong> cao/)
  assert.match(html, /Giới hạn truy vấn tài nguyên theo chủ sở hữu/)
  assert.match(html, /Dùng hai tài khoản kiểm thử/)
  assert.doesNotMatch(html, /An authenticated request returned data/)
  assert.deepEqual(report, original)
})

test('localizes JWT report details and dynamic evidence reasons', () => {
  assert.equal(
    localizeReportText('No Authorization header.'),
    'Không có Header Authorization.',
  )
  assert.equal(
    localizeReportText('Whether this endpoint is intended to require authentication.'),
    'Chưa xác định Endpoint này có cần xác thực hay không.',
  )
  assert.equal(
    localizeReportText('Structurally valid JWT with an intentionally random, invalid HS256 signature sent as a Bearer token; token value is omitted.'),
    'Gửi JWT có cấu trúc hợp lệ nhưng chữ ký HS256 sai ngẫu nhiên, dùng scheme Bearer; không hiển thị giá trị Token.',
  )
  assert.equal(
    localizeReportText('Expired-token probing is not implemented; MicroScan will not infer a signing key or forge an expired token.'),
    'Chưa triển khai kiểm tra Token hết hạn; MicroScan không suy đoán khóa ký hoặc tạo Token hết hạn.',
  )
  assert.match(
    localizeReportText('Up to 3 record-like resource object(s) with identifiable business fields were present in the response for this request condition. This is a potential unauthorized-data exposure; intended policy and ownership of the returned records remain unverified.'),
    /Có tới 3 đối tượng tài nguyên/,
  )
  assert.match(
    localizeReportText('Up to 3 record-like resource object(s) with identifiable business fields were present in the response for this request condition. This is a potential unauthorized-data exposure; intended policy and ownership of the returned records remain unverified. The response summary is partial.'),
    /Tóm tắt phản hồi chưa đầy đủ/,
  )
})

test('localizes active BOLA report details', () => {
  assert.equal(
    localizeReportText('An authenticated request for an identifier absent from the observed collection baseline returned a JSON resource object whose owner field differs from the consistent owner identity in the authenticated collection baseline.'),
    'Yêu cầu đã xác thực trả về đối tượng JSON cho mã định danh không có trong Baseline đã quan sát; trường chủ sở hữu của đối tượng khác với danh tính chủ sở hữu nhất quán trong Baseline đã xác thực.',
  )
  assert.equal(
    localizeReportText('Authenticated GET for an observed identifier outside the captured collection baseline.'),
    'Gửi GET đã xác thực cho mã định danh được quan sát nhưng nằm ngoài Baseline đã thu thập.',
  )
  assert.equal(
    localizeReportText('Verify the intended access policy and enforce object-level authorization for every resource request.'),
    'Xác nhận chính sách truy cập dự kiến và thực thi phân quyền ở cấp đối tượng cho mọi yêu cầu tài nguyên.',
  )
})

test('keeps technical finding names in English', () => {
  assert.equal(
    localizeReportText('Potential missing rate limit in tested burst'),
    'Potential missing rate limit in tested burst',
  )
  assert.equal(
    localizeReportText('Missing JWT'),
    'Missing JWT',
  )
  assert.equal(
    localizeReportText('Invalid JWT signature accepted'),
    'Invalid JWT signature accepted',
  )
  assert.equal(
    localizeReportText('Unauthenticated access to a resource'),
    'Missing JWT',
  )
  assert.equal(
    localizeReportText('Protected data returned for an invalid-token probe'),
    'Invalid JWT signature accepted',
  )
  assert.equal(
    localizeReportText('Confirmed Broken Object Level Authorization (BOLA)'),
    'Confirmed Broken Object Level Authorization (BOLA)',
  )
  assert.equal(
    localizeReportText('Potential direct backend access bypasses Gateway control'),
    'Potential direct backend access bypasses Gateway control',
  )
})

test('redacts sensitive values and embedded credentials without dropping safe report details', () => {
  const safe = sanitizeReportData({
    findings: [{
      status: 'confirmed',
      token: 'access-token-value',
      password: 'pass-value',
      refreshToken: 'camelcase-token-value',
      privateKey: 'private-key-value',
      headers: { Authorization: 'Bearer header-token', Cookie: 'session=secret' },
      note: 'Authorization: Bearer abc.def; password=hunter2',
      bearerNote: 'Plain Bearer raw-bearer-value',
      url: 'https://alice:secret@example.test/path?access_token=query-secret',
    }],
    summary: { token_or_session_detected: true },
  })
  const output = JSON.stringify(safe)

  assert.match(output, /confirmed/)
  assert.match(output, /token_or_session_detected/)
  assert.equal(safe.findings[0].bearerNote, 'Plain Bearer [REDACTED]')
  for (const secret of [
    'access-token-value',
    'pass-value',
    'camelcase-token-value',
    'private-key-value',
    'header-token',
    'session=secret',
    'abc.def',
    'hunter2',
    'alice:secret',
    'query-secret',
  ]) {
    assert.equal(output.includes(secret), false, `${secret} should be redacted`)
  }
})

test('downloads a standalone UTF-8 HTML file and cleans up the temporary link', () => {
  const calls = []
  const link = {
    style: {},
    click: () => calls.push('click'),
    remove: () => calls.push('remove'),
  }
  const documentRef = {
    body: { appendChild: () => calls.push('append') },
    createElement: (tag) => {
      assert.equal(tag, 'a')
      return link
    },
  }
  const urlRef = {
    createObjectURL: (blob) => {
      calls.push(blob.type)
      return 'blob:report'
    },
    revokeObjectURL: (url) => calls.push(`revoke:${url}`),
  }

  downloadReport({ summary: {}, findings: [] }, 'microscan-report.html', {
    documentRef,
    urlRef,
    BlobCtor: Blob,
    setTimeoutFn: (callback) => callback(),
  })
  assert.equal(link.download, 'microscan-report.html')
  assert.equal(link.href, 'blob:report')
  assert.deepEqual(calls, [
    'text/html;charset=utf-8',
    'append',
    'click',
    'remove',
    'revoke:blob:report',
  ])
})

test('escapes report values before embedding them in HTML', () => {
  const html = createReportHtml({
    summary: { note: '<script>alert("x")</script>' },
  })

  assert.match(html, /&lt;script&gt;/)
  assert.match(html, /&lt;\/script&gt;/)
  assert.doesNotMatch(html, /<script>/)
})
