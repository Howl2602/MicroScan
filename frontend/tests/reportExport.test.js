import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { fileURLToPath } from 'node:url'
import { createServer } from 'vite'
import {
  createReportHtml,
  downloadReport,
  sanitizeReportData,
} from '../src/reportExport.js'
import {
  localizeReportFinding,
  localizeReportText,
} from '../src/reportLocalization.js'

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
      request_condition: 'GET /api/items không có credential',
      execution_status: 'completed',
      coverage_status: 'tested',
      manual_verification_steps: ['Đối chiếu chính sách phân quyền của Endpoint.'],
      confirmation_criteria: ['Hai tài khoản độc lập xác nhận truy cập trái phép.'],
      rejection_criteria: ['Tài nguyên được chia sẻ hợp lệ.'],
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

  assert.match(html, /Lỗ hổng tiềm ẩn/)
  assert.match(html, /charset="utf-8"/)
  assert.match(html, /Kết luận chung/)
  assert.match(html, /<th>Dữ liệu<\/th>/)
  assert.match(html, /Có 1 lỗ hổng tiềm ẩn\. Kết quả này chưa được xác nhận là lỗ hổng\./)
  assert.match(html, /Endpoint đã kiểm tra:<\/strong> 3 \/ 4 Endpoint tìm thấy/)
  assert.match(html, /Các finding bảo mật/)
  assert.match(html, /Xem chi tiết kỹ thuật và bằng chứng/)
  assert.doesNotMatch(html, /<details class="technical-details" open/)
  assert.match(html, /Lỗ hổng tiềm ẩn/)
  assert.match(html, /Dữ liệu minh chứng/)
  assert.match(html, /Khuyến nghị khắc phục/)
  assert.match(html, /Mức xác nhận/)
  assert.match(html, /Thực thi/)
  assert.match(html, /Phạm vi/)
  assert.match(html, /Mức độ nghiêm trọng/)
  assert.match(html, /Độ tin cậy/)
  assert.match(html, /Chi tiết từng finding và hướng dẫn xác minh/)
  assert.match(html, /Các bước tái hiện và xác minh thủ công/)
  assert.match(html, /Tiêu chí xác nhận lỗ hổng/)
  assert.match(html, /Tiêu chí bác bỏ nghi vấn/)
  assert.match(html, /Enforce object-level authorization\./)
  assert.match(html, /Verify another user cannot access this object\./)
  assert.match(html, /Ngoài phạm vi kiểm thử/)
  assert.match(html, /Kiểm tra giới hạn số lượng yêu cầu/)
  assert.match(html, /Potential gap in tested burst/)
  assert.match(html, /x-ratelimit-limit/)
  assert.match(html, /Tổng số yêu cầu đã dùng: 11/)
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

test('exports module coverage and the Full Scan BOLA request counts', () => {
  const html = createReportHtml({
    summary: {
      security_discovered_endpoint_count: 3,
      security_eligible_endpoint_count: 2,
      security_actually_tested_endpoint_count: 1,
      bola_baseline_request_count: 2,
      bola_detail_request_count: 2,
      bola_detail_candidate_count: 6,
      bola_expected_detail_request_count: 6,
      bola_configured_detail_request_budget: 100,
      bola_total_request_count: 4,
      bola_detail_candidates_skipped_by_budget: 4,
      bola_detail_candidates_not_tested: 4,
      bola_detail_candidate_cap_endpoints: 1,
      bola_detail_candidates_beyond_per_endpoint_cap_minimum: 1,
    },
    endpointModuleAssessments: [{
      origin: 'http://127.0.0.1:8085',
      method: 'GET',
      path: '/api/orders',
      actually_tested: true,
      module_assessments: {
        jwt_authentication: {
          status: 'not_tested',
          reason: 'JWT / Authentication module was not enabled.',
          request_count: 0,
          enabled: false,
        },
        bola: {
          status: 'passive_only',
          reason: 'Only passive evidence was analyzed; no BOLA request was sent.',
          request_count: 0,
          enabled: true,
        },
        rate_limit: {
          status: 'not_applicable',
          reason: 'Endpoint does not match Rate Limit applicability criteria.',
          request_count: 0,
          enabled: true,
        },
        gateway_bypass: {
          status: 'tested',
          reason: 'Gateway and direct-backend comparison requests were sent.',
          request_count: 2,
          enabled: true,
        },
      },
    }],
  })

  assert.match(html, /Endpoint đủ điều kiện:<\/strong> 2/)
  assert.match(html, /Endpoint có ít nhất một request kiểm tra bảo mật:<\/strong> 1/)
  assert.match(html, /Candidate detail 6; đủ điều kiện gửi 6; baseline 2; detail đã gửi 2 \/ 100; tổng thực tế 4/)
  assert.match(html, /Per-collection safety cap reached on 1 Endpoint\(s\); at least 1 extra candidate\(s\) were not enumerated/)
  assert.match(html, /Trạng thái từng module trên từng Endpoint/)
  assert.match(html, /Chỉ đánh giá thụ động/)
  assert.match(html, /Không áp dụng/)
  assert.match(html, /Gateway Bypass/)
})

test('finding detail renders one remediation heading for the section', async () => {
  const server = await createServer({
    configFile: fileURLToPath(new URL('../vite.config.js', import.meta.url)),
    server: { middlewareMode: true },
    appType: 'custom',
    logLevel: 'silent',
  })

  try {
    const { FindingDetail } = await server.ssrLoadModule('/src/App.jsx')
    const html = renderToStaticMarkup(createElement(FindingDetail, {
      findings: [{
        test_case: 'without_token',
        name: 'Missing JWT',
        method: 'GET',
        endpoint: '/v1/orders',
        status: 'potential',
        finding_status: 'potential',
        execution_status: 'completed',
        coverage_status: 'tested',
        evidence: { status_code: 200 },
        remediation: {
          root_cause: 'Review whether the endpoint is intended to be public.',
          actions: ['Confirm the intended access policy.'],
          retest_steps: ['Repeat the request.'],
          suggested_priority: 'review',
          limitation: 'Validate against the application.',
        },
      }],
      endpointAssessments: [],
      target: 'https://example.test',
      onClose: () => {},
    }))

    assert.equal((html.match(/Khuyến nghị khắc phục/g) ?? []).length, 1)
  } finally {
    await server.close()
  }
})

test('localizes known recommendations and remediation guidance without changing report data', () => {
  const report = {
    findings: [{
      test_case: 'active_bola_detail',
      name: 'Potential unauthorized object access',
      method: 'GET',
      endpoint: '/api/items/1',
      recommendation: "Review the endpoint's authorization policy.",
      remediation: {
        root_cause: 'An authenticated request returned data for an identifier outside the captured collection baseline, and an observed owner-like field differed from that baseline. This is a signal to verify object-level authorization, not evidence that authentication failed or that access was unauthorized; the applicable policy, ownership, and sharing permissions remain unverified.',
        actions: ['If the policy does not permit the observed access, constrain resource lookups by the applicable owner, tenant, or access policy.'],
        retest_steps: ['Confirm the intended policy for ownership, tenant membership, roles, and explicitly shared resources before treating cross-account access as unauthorized.'],
        suggested_priority: 'high',
        limitation: 'An out-of-baseline response or owner-like field alone does not establish unauthorized access; verify the applicable ownership, sharing, and access policy.',
        note: 'Offline, rule-based guidance. Suggested priority is triage assistance, not a severity assessment; validate recommendations against the application.',
      },
    }],
  }
  const original = structuredClone(report)
  const html = createReportHtml(report)

  assert.match(html, /Potential Broken Object Level Authorization \(BOLA\)/)
  assert.doesNotMatch(html, /Khuyến nghị:/)
  assert.match(html, /Rà soát chính sách phân quyền của Endpoint\./)
  assert.match(html, /Nguyên nhân có thể:/)
  assert.match(html, /Hành động đề xuất:/)
  assert.match(html, /Giới hạn:/)
  assert.match(html, /Mức ưu tiên xử lý:<\/strong> cao/)
  assert.match(html, /Nếu chính sách không cho phép truy cập đã quan sát/)
  assert.match(html, /trước khi xem truy cập giữa các tài khoản là trái phép/)
  assert.match(html, /chính sách sở hữu, chia sẻ và truy cập áp dụng/)
  assert.match(html, /không phải bằng chứng lỗi xác thực/)
  assert.doesNotMatch(html, /An authenticated request returned data/)
  assert.deepEqual(report, original)
})

test('localizes legacy BOLA remediation text in previously generated reports', () => {
  const html = createReportHtml({
    findings: [{
      name: 'Potential unauthorized object access',
      status: 'potential',
      finding_status: 'potential',
      method: 'GET',
      endpoint: '/api/orders/2',
      remediation: {
        root_cause: 'An authenticated request returned data for an identifier outside the captured collection baseline, and an observed owner-like field differed from that baseline. These observations do not establish authorization policy or actual resource ownership.',
        actions: [
          'Derive the caller identity from the authenticated server-side principal.',
          'Constrain resource lookups by owner, tenant, or an explicit access policy.',
          'Deny access when the caller lacks permission; do not rely on unguessable IDs.',
          'Apply the authorization check consistently to every operation on the object.',
        ],
        retest_steps: [
          "With two test accounts, confirm account A cannot read account B's object.",
          'Confirm each account can still access objects it is authorized to use.',
        ],
        suggested_priority: 'high',
        limitation: 'An out-of-baseline response alone does not establish ownership or intended access policy.',
        note: 'Offline, rule-based guidance; validate before applying.',
      },
    }],
  })

  assert.match(html, /Xác định danh tính người gọi từ principal đã xác thực ở phía máy chủ\./)
  assert.match(html, /Giới hạn truy vấn tài nguyên theo chủ sở hữu, Tenant hoặc chính sách truy cập cụ thể\./)
  assert.match(html, /không dựa vào ID khó đoán/)
  assert.match(html, /Áp dụng kiểm tra phân quyền nhất quán cho mọi thao tác trên đối tượng\./)
  assert.match(html, /Dùng hai tài khoản kiểm thử để xác nhận tài khoản A không thể đọc đối tượng của tài khoản B\./)
  assert.match(html, /Chỉ riêng phản hồi khác Baseline chưa đủ xác định quyền sở hữu hoặc chính sách truy cập dự kiến\./)
  assert.doesNotMatch(html, /Derive the caller identity|With two test accounts|An out-of-baseline response alone/)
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
    localizeReportText('Potential unauthorized object access'),
    'Potential Broken Object Level Authorization (BOLA)',
  )
  assert.equal(
    localizeReportText('Authorization policy and resource ownership were not established.'),
    'Chính sách phân quyền và quyền sở hữu tài nguyên chưa được xác định.',
  )
  assert.equal(
    localizeReportText('Confirmed Broken Object Level Authorization (BOLA)'),
    'Confirmed Broken Object Level Authorization (BOLA)',
  )
  assert.equal(
    localizeReportText('An authenticated request for an identifier absent from the observed collection baseline returned a JSON resource object with an observed owner-like field that differs from the authenticated collection baseline. This is potential evidence only; the field comparison and baseline do not establish authorization policy or actual resource ownership.'),
    'Yêu cầu đã xác thực trả về đối tượng JSON cho mã định danh không có trong Baseline đã quan sát, kèm trường có vẻ liên quan đến chủ sở hữu khác với Baseline xác thực. Đây chỉ là bằng chứng tiềm năng; việc so sánh trường và Baseline không xác lập chính sách phân quyền hoặc quyền sở hữu thực tế.',
  )
  assert.equal(
    localizeReportText('An authenticated request returned data for an identifier outside the captured collection baseline, and an observed owner-like field differed from that baseline. These observations do not establish authorization policy or actual resource ownership.'),
    'Yêu cầu đã xác thực trả về dữ liệu của mã định danh nằm ngoài Baseline đã thu thập, đồng thời trường có vẻ liên quan đến chủ sở hữu khác với Baseline. Những quan sát này không xác lập chính sách phân quyền hoặc quyền sở hữu tài nguyên thực tế.',
  )
  assert.equal(
    localizeReportText('Authenticated GET for an observed identifier outside the captured collection baseline.'),
    'Gửi GET đã xác thực cho mã định danh được quan sát nhưng nằm ngoài Baseline đã thu thập.',
  )
  assert.equal(
    localizeReportText('Verify the intended access policy, including legitimate sharing; if the observed access is not permitted, enforce object-level authorization for every resource request.'),
    'Xác minh chính sách truy cập dự kiến, bao gồm cả việc chia sẻ hợp lệ; nếu chính sách không cho phép truy cập đã quan sát, hãy thực thi phân quyền ở cấp đối tượng cho mọi yêu cầu tài nguyên.',
  )
  assert.equal(
    localizeReportText('With two test accounts, verify that an account cannot access another account\'s object when it is neither shared nor otherwise authorized.'),
    'Dùng hai tài khoản kiểm thử để xác minh một tài khoản không thể truy cập đối tượng của tài khoản kia khi đối tượng không được chia sẻ hoặc cấp quyền theo cách khác.',
  )
})

test('keeps technical finding names in English', () => {
  assert.equal(
    localizeReportText('Potential authorization weakness'),
    'Potential authorization weakness',
  )
  assert.equal(
    localizeReportText('Authorization issue'),
    'Authorization issue',
  )
  assert.equal(
    localizeReportText('Potential unauthorized object access'),
    'Potential Broken Object Level Authorization (BOLA)',
  )
  assert.equal(
    localizeReportText('Potential missing rate limit in tested burst'),
    'Potential missing rate limit in tested burst',
  )
  assert.equal(
    localizeReportText('Potential direct backend access bypasses Gateway control'),
    'Potential direct backend access bypasses Gateway control',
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
    'Unauthenticated access to a resource',
  )
  assert.equal(
    localizeReportText('Protected data returned for an invalid-token probe'),
    'Protected data returned for an invalid-token probe',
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

test('localizes finding status, confidence and narrative fields while preserving evidence', () => {
  assert.equal(localizeReportText('high'), 'cao')
  assert.equal(localizeReportText('medium'), 'trung bình')
  assert.equal(localizeReportText('low'), 'thấp')
  assert.equal(localizeReportText('not_attempted'), 'Chưa thực hiện')
  assert.equal(localizeReportText('not_implemented'), 'Chưa triển khai')
  assert.equal(localizeReportText('complete'), 'Đã kiểm tra đầy đủ')
  assert.equal(
    localizeReportText('No discovered detail-route template matched this collection.'),
    'Không có mẫu route chi tiết được tìm thấy khớp với nhóm tài nguyên này.',
  )
  assert.equal(
    localizeReportText('Scanned 1 of 2 non-Gateway ports on localhost.'),
    'Đã kiểm tra 1 trên 2 cổng ngoài API Gateway trên localhost.',
  )
  assert.equal(
    localizeReportText('Could not resolve local host(s): host-a, host-b; their ports were not checked.'),
    'Không thể phân giải hostname nội bộ: host-a, host-b; các cổng của hostname này chưa được kiểm tra.',
  )

  const evidence = {
    response_body: '{"owner":"raw-value"}',
    status_code: 200,
  }
  const finding = {
    name: 'Potential unauthorized object access',
    status: 'potential',
    finding_status: 'potential',
    execution_status: 'completed',
    coverage_status: 'tested',
    severity: 'high',
    reason: 'Authenticated session is unavailable; no detail request was sent.',
    request_condition: 'Authenticated GET for an observed identifier outside the captured collection baseline.',
    unverified: 'Authorization policy and resource ownership were not established.',
    confidence: 'medium',
    evidence,
  }
  const localized = localizeReportFinding(finding)

  assert.equal(localized.name, 'Potential Broken Object Level Authorization (BOLA)')
  assert.equal(localized.status, 'Lỗ hổng tiềm ẩn')
  assert.equal(localized.finding_status, 'Lỗ hổng tiềm ẩn')
  assert.equal(localized.execution_status, 'Đã hoàn tất')
  assert.equal(localized.coverage_status, 'Đã kiểm tra')
  assert.equal(localized.severity, 'cao')
  assert.equal(localized.reason, 'Không có phiên xác thực; chưa gửi yêu cầu đến route chi tiết.')
  assert.equal(localized.request_condition, 'Gửi GET đã xác thực cho mã định danh được quan sát nhưng nằm ngoài Baseline đã thu thập.')
  assert.equal(localized.unverified, 'Chính sách phân quyền và quyền sở hữu tài nguyên chưa được xác định.')
  assert.equal(localized.confidence, 'trung bình')
  assert.equal(finding.status, 'potential')
  assert.equal(finding.confidence, 'medium')
  assert.equal(localized.evidence, evidence)
})

test('hides internal JWT selection mode identifiers in the exported report', () => {
  const html = createReportHtml({
    summary: {
      jwt_selection_mode: 'automatic',
      jwt_selection_budgets: [{ mode: 'automatic', used: 2 }],
    },
    testResults: [{
      jwt_selection_mode: 'automatic',
    }],
  })

  assert.match(html, /Tự động chọn Endpoint phù hợp/)
  assert.doesNotMatch(html, /automatic_local_lab|automatic/)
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
