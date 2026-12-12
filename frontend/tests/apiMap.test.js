import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { fileURLToPath } from 'node:url'
import { createServer } from 'vite'

import {
  buildApiTree,
  filterDiscoveryResults,
  getApiMapPath,
  getDiscoveryCategory,
  getUnscannedOrigins,
} from '../src/apiMap.js'

function flattenTree(node, values = []) {
  Object.values(node).forEach((item) => {
    values.push(...item.endpoints)
    flattenTree(item.children, values)
  })
  return values
}

test('API Map groups initial and seeded discovery inventory records by path', () => {
  const inventory = [
    {
      url: 'http://localhost:8085/api/users',
      method: 'GET',
      status_code: 200,
      sources: ['kiterunner'],
    },
    {
      url: 'http://localhost:8085/api/orders',
      method: 'GET',
      sources: ['kiterunner_seeded', 'javascript'],
    },
    {
      url: 'http://localhost:8085/api/orders/42',
      method: 'GET',
      status_code: 403,
      sources: ['javascript'],
      verification_status: 'blocked',
    },
  ]

  const tree = buildApiTree(inventory)

  assert.deepEqual(
    flattenTree(tree).map((endpoint) => getApiMapPath(endpoint)).sort(),
    ['/api/orders', '/api/orders/42', '/api/users'],
  )
  assert.deepEqual(
    flattenTree(tree).find((endpoint) => endpoint.sources.includes('kiterunner_seeded'))
      .sources,
    ['kiterunner_seeded', 'javascript'],
  )
})

test('API Map accepts partial records and preserves different methods', () => {
  const tree = buildApiTree([
    { url: 'http://localhost:8085/api/items', method: 'GET' },
    { path: '/api/items', method: 'POST', sources: ['javascript'] },
    { method: 'GET' },
    null,
  ])

  const endpoints = flattenTree(tree)
  assert.equal(endpoints.length, 2)
  assert.deepEqual(
    endpoints.map((endpoint) => endpoint.method).sort(),
    ['GET', 'POST'],
  )
})

test('API Map builds a 24-result inventory with unresolved endpoints and evidence', () => {
  const inventory = Array.from({ length: 24 }, (_, index) => ({
    url: `http://localhost:${index % 2 ? 3000 : 8085}/api/resource-${index}`,
    method: index % 2 ? 'GET' : 'POST',
    status_code: index % 3 === 0 ? null : 200,
    verification_status: index % 3 === 0 ? 'discovered' : 'verified',
    security_status: index % 4 === 0 ? 'skipped' : 'tested',
    sources: index % 5 === 0 ? null : ['javascript'],
    evidence: index % 6 === 0
      ? null
      : [{ source_url: 'http://localhost:3000/assets/app.js', snippet: `fetch('/api/resource-${index}')` }],
  }))
  inventory.push({
    url: null,
    template: '/api/orders/${encodeURIComponent(id)}',
    method: 'GET',
    verification_status: 'discovered',
    resolution_status: 'unresolved',
    sources: ['javascript'],
    evidence: [{ source_url: 'http://localhost:3000/assets/app.js', snippet: 'dynamic path' }],
  })

  const tree = buildApiTree(inventory)
  const endpoints = flattenTree(tree)

  assert.equal(endpoints.length, 25)
  assert.equal(endpoints.filter((endpoint) => endpoint.method === 'POST').length, 12)
  assert.ok(endpoints.some((endpoint) => getApiMapPath(endpoint) === '/api/orders/${encodeURIComponent(id)}'))
  assert.ok(endpoints.some((endpoint) => endpoint.security_status === 'skipped'))
})

test('API Map component renders the 24-result inventory after scan completion', async () => {
  const server = await createServer({
    configFile: fileURLToPath(new URL('../vite.config.js', import.meta.url)),
    server: { middlewareMode: true },
    appType: 'custom',
    logLevel: 'silent',
  })

  try {
    const { ApiTreeNode } = await server.ssrLoadModule('/src/App.jsx')
    const inventory = Array.from({ length: 24 }, (_, index) => ({
      url: `http://localhost:${index % 2 ? 3000 : 8085}/api/resource-${index}`,
      method: index % 2 ? 'GET' : 'POST',
      verification_status: index % 3 ? 'verified' : 'discovered',
      security_status: index % 4 ? 'tested' : 'skipped',
      sources: index % 5 ? ['javascript'] : null,
      evidence: index % 6
        ? [{ source_url: 'http://localhost:3000/assets/app.js', snippet: 'fetch(...)' }]
        : null,
    }))
    const html = renderToStaticMarkup(
      createElement(ApiTreeNode, { node: buildApiTree(inventory) }),
    )

    assert.equal((html.match(/>GET</g) ?? []).length, 12)
    assert.equal((html.match(/>POST</g) ?? []).length, 12)
    assert.ok((html.match(/<details/g) ?? []).length >= 26)
    assert.match(html, /<summary[^>]*>.*?api.*?<\/summary>/s)
    assert.match(html, /Bấm để xem chi tiết/)
    assert.match(html, /\(\d+ Endpoint\)/)
    assert.match(html, /\/api\/resource-23/)
    assert.match(html, /Xác minh: Đã tìm thấy/)
    assert.match(html, /Bảo mật: Bị bỏ qua/)
  } finally {
    await server.close()
  }
})

test('API Map ignores malformed URLs and non-array results without throwing', () => {
  const tree = buildApiTree([
    { url: 'http://[invalid' },
    { url: 'javascript:alert(1)' },
    { url: null },
    null,
  ])

  assert.equal(Object.keys(tree).length, 0)
  assert.equal(Object.keys(buildApiTree(null)).length, 0)
  assert.equal(getApiMapPath({ url: 'http://[invalid' }), null)
})

test('follow-up scan candidates include only discovered origins on other hostnames', () => {
  assert.deepEqual(
    getUnscannedOrigins(
      [
        {
          stage: 'API Origin Candidates',
          ignored_candidates: [
            'https://api.example.test',
            'https://api.example.test',
            'http://localhost:8085',
            'not a URL',
          ],
        },
      ],
      'http://localhost:5000',
    ),
    ['https://api.example.test'],
  )
})
test('API Map retains unresolved dynamic URL templates as display paths', () => {
  const template = '/api/orders/${encodeURIComponent(id)}'
  assert.equal(getApiMapPath({ url: null, template }), template)
  assert.equal(getApiMapPath({ url: 'http://[invalid', template }), template)
})

test('API Map returns an empty tree for empty or unusable inventory', () => {
  assert.equal(Object.keys(buildApiTree([])).length, 0)
  assert.equal(Object.keys(buildApiTree([{ method: 'GET' }, { url: null }])).length, 0)
})

test('API Map excludes normalized not-found records by default and exposes audit filters', () => {
  const inventory = [
    { url: 'http://localhost:8085/api/missing', method: 'GET', status_code: '404' },
    {
      url: 'http://localhost:8085/api/fallback',
      method: 'GET',
      status_code: 200,
      verification_status: 'not_found',
      verification_reason: 'Frontend HTML fallback',
    },
    { url: 'http://localhost:8085/api/inventory', method: 'GET', status_code: 401 },
    { url: 'http://localhost:8085/api/admin', method: 'GET', status_code: 403 },
    { url: 'http://localhost:8085/api/auth/login', method: 'GET', status_code: 405 },
    {
      url: 'http://localhost:8085/api/known',
      method: 'GET',
      status_code: 404,
      verification_status: 'inconclusive',
    },
  ]

  assert.deepEqual(
    filterDiscoveryResults(inventory).map((endpoint) => getApiMapPath(endpoint)).sort(),
    ['/api/admin', '/api/auth/login', '/api/inventory', '/api/known'],
  )
  assert.equal(filterDiscoveryResults(inventory, 'not_found').length, 2)
  assert.equal(filterDiscoveryResults(inventory, 'blocked').length, 2)
  assert.equal(filterDiscoveryResults(inventory, 'inconclusive').length, 2)
  assert.equal(getDiscoveryCategory(inventory[5]), 'inconclusive')
  assert.equal(
    flattenTree(buildApiTree(inventory)).some((endpoint) => getApiMapPath(endpoint) === '/api/missing'),
    false,
  )
  assert.equal(
    flattenTree(buildApiTree(inventory, 'not_found')).length,
    2,
  )
})

test('Introduction navigation selects and opens the documentation page', async () => {
  const server = await createServer({
    configFile: fileURLToPath(new URL('../vite.config.js', import.meta.url)),
    server: { middlewareMode: true },
    appType: 'custom',
    logLevel: 'silent',
  })

  try {
    const { SidebarNavigation } = await server.ssrLoadModule('/src/App.jsx')
    let selectedPage
    const navigation = SidebarNavigation({
      activePage: 'Dashboard',
      onNavigate: (page) => { selectedPage = page },
    })
    const containsIntroductionLabel = (element) => {
      if (!element || typeof element !== 'object') return false
      if (Array.isArray(element)) return element.some(containsIntroductionLabel)
      return element.props?.primary === 'Hướng dẫn' ||
        containsIntroductionLabel(element.props?.children)
    }
    const findIntroductionButton = (element) => {
      if (!element || typeof element !== 'object') return null
      if (Array.isArray(element)) {
        return element.map(findIntroductionButton).find(Boolean) ?? null
      }
      if (
        typeof element.props?.onClick === 'function' &&
        containsIntroductionLabel(element.props?.children)
      ) return element
      return findIntroductionButton(element.props?.children)
    }

    const introductionButton = findIntroductionButton(navigation)
    assert.ok(introductionButton)
    introductionButton.props.onClick()
    assert.equal(selectedPage, 'Introduction')
    const selectedNavigation = renderToStaticMarkup(createElement(SidebarNavigation, {
      activePage: 'Introduction',
      onNavigate: () => {},
    }))
    assert.match(selectedNavigation, /Mui-selected/)
    assert.match(selectedNavigation, /Hướng dẫn/)

    const { default: IntroductionPage } = await server.ssrLoadModule('/src/IntroductionPage.jsx')
    const html = renderToStaticMarkup(createElement(IntroductionPage))
    assert.match(html, /Xác thực bị lỗi \/ JWT/)
    assert.match(html, /BOLA/)
    assert.match(html, /Giới hạn tốc độ/)
    assert.match(html, /Kiểm tra truy cập qua API Gateway/)
    assert.match(html, /Cách đọc kết quả/)
    assert.match(html, /Top 10 bảo mật API 2023/)
    assert.match(html, /Mức độ nghiêm trọng/)
    assert.match(html, /Độ tin cậy/)
  } finally {
    await server.close()
  }
})

test('Gateway Bypass finding uses its own scope instead of an unrelated endpoint assessment', async () => {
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
        name: 'Potential direct backend access bypasses Gateway control',
        method: 'GET',
        endpoint: '/api/orders/debug/forwarded',
        status: 'potential',
        test_case: 'gateway_bypass',
        reason: 'The Gateway denied the anonymous request while the direct service returned non-empty structured data.',
        request_condition: 'Anonymous GET with identical headers through the Gateway and directly to the discovered local service.',
        recommendation: 'Restrict direct access to backend services and enforce the intended authentication and authorization policy at the service.',
      }],
      endpointAssessments: [{
        method: 'GET',
        path: '/api/orders/debug/forwarded',
        assessment: 'Untested / skipped',
        reason: 'Discovery did not identify a protected-resource candidate or a 401/403 response.',
      }],
      target: 'localhost:3000',
      onClose: () => {},
    }))

    assert.match(html, /Mức xác nhận finding: Endpoint cần xác minh/)
    assert.match(html, /API Gateway từ chối yêu cầu không đăng nhập/)
    assert.match(html, /Loại kiểm tra: Kiểm tra truy cập qua API Gateway/)
    assert.doesNotMatch(html, /Untested \/ skipped/)
  } finally {
    await server.close()
  }
})

test('BOLA finding displays identifier and owner-mismatch evidence', async () => {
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
        name: 'Confirmed Broken Object Level Authorization (BOLA)',
        method: 'GET',
        endpoint: '/api/orders/2',
        status: 'confirmed',
        finding_status: 'confirmed',
        execution_status: 'completed',
        coverage_status: 'tested',
        test_case: 'active_bola_detail',
        evidence: {
          identifier_comparison: 'out_of_observed_baseline',
          owner_identity_evidence: {
            comparison: 'differs_from_authenticated_baseline',
          },
        },
      }],
      endpointAssessments: [{
        method: 'GET',
        path: '/api/orders/2',
        coverage_status: 'not_tested',
        assessment: 'Untested / skipped',
      }],
      target: 'localhost:3000',
      onClose: () => {},
    }))

    assert.match(html, /out_of_observed_baseline/)
    assert.match(html, /differs_from_authenticated_baseline/)
    assert.match(html, /Phạm vi kiểm thử Endpoint: Chưa kiểm tra/)
  } finally {
    await server.close()
  }
})

test('Potential BOLA keeps its English finding name and shows Vietnamese verification text', async () => {
  const server = await createServer({
    configFile: fileURLToPath(new URL('../vite.config.js', import.meta.url)),
    server: { middlewareMode: true },
    appType: 'custom',
    logLevel: 'silent',
  })

  try {
    const { FindingDetail, FindingGroups } = await server.ssrLoadModule('/src/App.jsx')
    const finding = {
      name: 'Potential unauthorized object access',
      method: 'GET',
      endpoint: '/api/orders/2',
      status: 'potential',
      finding_status: 'potential',
      execution_status: 'completed',
      coverage_status: 'tested',
      test_case: 'active_bola_detail',
      evidence: { response_body: 'original evidence' },
    }
    const detailHtml = renderToStaticMarkup(createElement(FindingDetail, {
      findings: [finding],
      endpointAssessments: [],
      target: 'localhost:3000',
      onClose: () => {},
    }))
    const groupsHtml = renderToStaticMarkup(createElement(FindingGroups, {
      findings: [finding],
      onSelect: () => {},
      onCollapse: () => {},
      selectedFinding: null,
    }))

    assert.match(detailHtml, /Potential Broken Object Level Authorization \(BOLA\)/)
    assert.match(detailHtml, /Endpoint có dấu hiệu cho phép người dùng đã xác thực truy cập đối tượng mà họ có thể không được cấp quyền\./)
    assert.match(detailHtml, /Endpoint cần xác minh/)
    assert.match(groupsHtml, /1 Endpoint cần xác minh/)
    assert.doesNotMatch(groupsHtml, /Endpoint bị ảnh hưởng/)
  } finally {
    await server.close()
  }
})

test('Rate-limit finding uses its own scope and localizes the evidence', async () => {
  const server = await createServer({
    configFile: fileURLToPath(new URL('../vite.config.js', import.meta.url)),
    server: { middlewareMode: true },
    appType: 'custom',
    logLevel: 'silent',
  })

  test('Finding group collapse closes its selected detail', async () => {
    const server = await createServer({
      configFile: fileURLToPath(new URL('../vite.config.js', import.meta.url)),
      server: { middlewareMode: true },
      appType: 'custom',
      logLevel: 'silent',
    })

    try {
      const { FindingGroups } = await server.ssrLoadModule('/src/App.jsx')
      let collapsedName = null
      const tree = FindingGroups({
        findings: [{
          name: 'Potential direct backend access bypasses Gateway control',
          method: 'GET',
          endpoint: '/api/inventory',
          status: 'confirmed',
          test_case: 'gateway_bypass',
        }],
        selectedFinding: {
          name: 'Potential direct backend access bypasses Gateway control',
          method: 'GET',
          endpoint: '/api/inventory',
          test_case: 'gateway_bypass',
        },
        onSelect: () => {},
        onCollapse: (name) => { collapsedName = name },
      })
      const details = tree.props.children[0]
      details.props.onToggle({ currentTarget: { open: false } })
      assert.equal(collapsedName, 'Potential direct backend access bypasses Gateway control')
    } finally {
      await server.close()
    }
  })

  test('Opening another finding group closes the previous group', async () => {
    const server = await createServer({
      configFile: fileURLToPath(new URL('../vite.config.js', import.meta.url)),
      server: { middlewareMode: true },
      appType: 'custom',
      logLevel: 'silent',
    })

    try {
      const { FindingGroups } = await server.ssrLoadModule('/src/App.jsx')
      const current = { tagName: 'DETAILS', open: true }
      const previous = { tagName: 'DETAILS', open: true }
      current.parentElement = { children: [previous, current] }
      let collapsedName = null
      const tree = FindingGroups({
        findings: [{
          name: 'Potential direct backend access bypasses Gateway control',
          method: 'GET',
          endpoint: '/api/inventory',
          status: 'confirmed',
          test_case: 'gateway_bypass',
        }],
        selectedFinding: {
          name: 'Previous finding',
          method: 'GET',
          endpoint: '/api/orders',
          test_case: 'controlled_burst',
        },
        onSelect: () => {},
        onCollapse: (name) => { collapsedName = name },
      })
      const details = tree.props.children[0]
      details.props.onToggle({ currentTarget: current })

      assert.equal(previous.open, false)
      assert.equal(collapsedName, 'Previous finding')
    } finally {
      await server.close()
    }
  })

  try {
    const { FindingDetail } = await server.ssrLoadModule('/src/App.jsx')
    const html = renderToStaticMarkup(createElement(FindingDetail, {
      findings: [{
        name: 'Potential missing rate limit in tested burst',
        method: 'GET',
        endpoint: '/api/orders',
        status: 'potential',
        test_case: 'controlled_burst',
        reason: 'No HTTP 429 or Retry-After response was observed across the complete baseline and burst in the tested scope; this does not prove that no rate limit exists outside this test window.',
        request_condition: 'controlled baseline and burst',
        unverified: true,
        recommendation: 'Implement and verify a server-side rate-limit policy appropriate for the endpoint and caller identity; the tested request window is limited and cannot establish the absence of limits at other thresholds.',
      }],
      endpointAssessments: [{
        method: 'GET',
        path: '/api/orders',
        assessment: 'Untested / skipped',
        reason: 'Automatic selection is limited to 1 endpoint groups per scan; higher-priority candidates were selected first.',
      }],
      target: 'localhost:3000',
      onClose: () => {},
    }))

    assert.match(html, /Mức xác nhận finding: Endpoint cần xác minh/)
    assert.match(html, /không thấy HTTP 429 hoặc phản hồi Retry-After/)
    assert.match(html, /Lưu ý: Kết quả này chưa được xác nhận/)
    assert.match(html, /Loại kiểm tra: Kiểm tra giới hạn số yêu cầu/)
    assert.doesNotMatch(html, /Untested \/ skipped/)
  } finally {
    await server.close()
  }
})
