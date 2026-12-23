import { Component, memo, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  buildApiTree,
  filterDiscoveryResults,
  getApiMapPath,
  getUnscannedOrigins,
} from './apiMap.js'
import {
  createReportHtml,
  downloadReport,
  getEndpointCoveragePresentation,
  sanitizeReportData,
} from './reportExport.js'
import { localizeReportPriority, localizeReportText } from './reportLocalization.js'
import {
  formatScanHistoryTime,
  mergeScanHistorySnapshots,
  scanHistoryChanged,
  shouldConnectToScanEvents,
  shouldNavigateToReport,
  shouldRecoverScanReport,
} from './scanHistory.js'
import IntroductionPage from './IntroductionPage.jsx'

import {
  Box,
  Drawer,
  List,
  ListItem,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  Toolbar,
  Typography,
  Card,
  CardContent,
  Collapse,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Chip,
  Alert,
  Button,
  CircularProgress,
  Checkbox,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControl,
  FormControlLabel,
  InputLabel,
  MenuItem,
  Select,
  TextField,
} from '@mui/material'

const drawerWidth = 240
const apiBaseUrl = '/api'
const defaultWordlistFile = 'httparchive_apiroutes_2026_02_27.txt'
const legacyDefaultWordlistFile = 'api_wordlist.txt'

function localizeErrorText(value) {
  const localized = localizeReportText(value)
  if (typeof localized !== 'string' || localized !== value) return localized
  return /[A-Za-z]/.test(value) ? 'Không thể hoàn tất thao tác. Hãy kiểm tra lại.' : value
}

function getStoredNumber(key, fallback, min, max) {
  if (typeof window === 'undefined') return fallback
  const value = Number(window.localStorage.getItem(key))
  return Number.isInteger(value) && value >= min && value <= max ? value : fallback
}

function getStoredKiterunnerLimit() {
  if (typeof window === 'undefined') return 200
  const currentKey = 'microscan-kiterunner-limit-v3'
  const legacyKey = 'microscan-kiterunner-limit-v2'
  const current = window.localStorage.getItem(currentKey)
  if (current !== null) {
    const value = Number(current)
    return Number.isInteger(value) && value >= 1 && value <= 500000 ? value : 200
  }

  const legacy = window.localStorage.getItem(legacyKey)
  const value = Number(legacy)
  if (!Number.isInteger(value) || value < 1 || value > 500000 || value === 5000) {
    return 200
  }
  return value
}

function getStoredWordlist() {
  if (typeof window === 'undefined') return defaultWordlistFile
  const stored = window.localStorage.getItem('microscan-wordlist')
  return !stored || stored === legacyDefaultWordlistFile
    ? defaultWordlistFile
    : stored
}

function mergeScanStage(stages, incoming) {
  const index = stages.findIndex((stage) => stage.stage === incoming.stage)
  if (index < 0) return [...stages, incoming]
  return stages.map((stage, stageIndex) =>
    stageIndex === index ? incoming : stage
  )
}

function getScanStatusLabel(status) {
  return {
    running: 'Đang chạy',
    completed: 'Hoàn tất',
    failed: 'Thất bại',
    cancelled: 'Đã hủy',
  }[status] ?? status
}

async function consumeScanEvents(response, onEvent) {
  const reader = response.body?.getReader()
  if (!reader) throw new Error('Không nhận được luồng tiến trình quét.')
  const decoder = new TextDecoder()
  let buffer = ''
  const handleBlock = (block) => {
    const dataLine = block.split('\n').find((line) => line.startsWith('data: '))
    if (dataLine) onEvent(JSON.parse(dataLine.slice(6)))
  }

  while (true) {
    const { done, value } = await reader.read()
    buffer += decoder.decode(value ?? new Uint8Array(), { stream: !done })
    const blocks = buffer.split('\n\n')
    buffer = blocks.pop() ?? ''
    blocks.forEach(handleBlock)
    if (done) break
  }
  if (buffer.trim()) handleBlock(buffer)
}

function applyScanRecord(record, setters) {
  const payload = record.report ?? null
  const target = record.target || payload?.target || ''
  const stages = payload?.discovery_stages ?? record.stages ?? []
  setters.setSelectedScanId(record.scan_id)
  setters.setScanResults(payload?.results ?? [])
  setters.setScanResultsTarget(target)
  setters.setScanDiscoveryResults(payload?.discovery_results ?? [])
  setters.setFileDiscoveryResults(payload?.discovery_results ?? [])
  setters.setFileDiscoverySummary(payload?.discovery_summary ?? {})
  setters.setFileDiscoveryError(payload?.discovery_errors?.file_discovery ?? '')
  setters.setScanStages(stages)
  setters.setUnscannedOrigins(getUnscannedOrigins(stages, target))
  setters.setSelectedUnscannedOrigin('')
  setters.setFindings(payload?.findings ?? [])
  setters.setSelectedFinding(null)
  setters.setEndpointAssessments(payload?.endpoint_assessments ?? [])
  setters.setEndpointModuleAssessments(payload?.endpoint_module_assessments ?? [])
  setters.setRateLimitAssessments(payload?.rate_limit_assessments ?? [])
  setters.setBolaAssessments(payload?.bola_assessments ?? [])
  setters.setBolaBaselines(payload?.bola_baselines ?? [])
  setters.setBolaActiveTests(payload?.bola_active_tests ?? [])
  setters.setGatewayBypass(payload?.gateway_bypass ?? {
    status: record.status === 'cancelled' ? 'cancelled' : 'not_run',
    services: [],
  })
  setters.setSummary(payload?.summary ?? (
    record.status === 'running' ? { scan_status: 'running' } : {}
  ))
  setters.setLoading(record.status === 'running')
  setters.setError(record.error
    ? localizeErrorText(record.error)
    : record.status === 'cancelled'
      ? 'Lượt quét đã dừng trước khi có báo cáo đầy đủ.'
      : '')
}

export function SidebarNavigation({ activePage, onNavigate }) {
  return (
    <List sx={{ px: 1 }}>
      {[
        ['Dashboard', 'Tổng quan'],
        ['Scan', 'Khám phá'],
        ['API Map', 'Sơ đồ API'],
        ['Reports', 'Báo cáo'],
        ['Settings', 'Cài đặt'],
        ['Introduction', 'Hướng dẫn'],
      ].map(([page, label]) => (
        <ListItem key={page} disablePadding>
          <ListItemButton
            selected={activePage === page}
            onClick={() => onNavigate(page)}
            sx={{
              borderRadius: 1,
              mb: 0.5,
              '&.Mui-selected': {
                backgroundColor: '#1E293B',
                color: '#38BDF8',
              },
              '&.Mui-selected:hover': {
                backgroundColor: '#334155',
              },
            }}
          >
            {page === 'Introduction' && (
              <ListItemIcon sx={{ minWidth: 34, color: 'inherit' }}>
                <span aria-hidden="true">ⓘ</span>
              </ListItemIcon>
            )}
            <ListItemText primary={label} />
          </ListItemButton>
        </ListItem>
      ))}
    </List>
  )
}

class ApiMapErrorBoundary extends Component {
  state = { hasError: false }

  static getDerivedStateFromError() {
    return { hasError: true }
  }

  componentDidCatch(error, info) {
    console.error('API Map rendering failed.', error, info.componentStack)
  }

  render() {
    if (this.state.hasError) {
      return (
        <Alert severity="error">
          Không thể hiển thị sơ đồ API từ dữ liệu tìm thấy. Kết quả quét vẫn có ở mục Báo cáo.
        </Alert>
      )
    }
    return this.props.children
  }
}

function normalizeOrigin(value) {
  try {
    return new URL(value.includes('://') ? value : `http://${value}`).origin
  } catch {
    return null
  }
}

function mergeDiscoveryResults(fileResults, kiterunnerResults, scanTarget, scanResultsTarget) {
  const merged = new Map()
  fileResults.forEach((item) => {
    const method =
      typeof item?.method === 'string' && item.method ? item.method.toUpperCase() : null
    if (typeof item?.url !== 'string' || !item.url) return
    merged.set(`${method ?? 'UNKNOWN'} ${item.url}`, {
      ...item,
      sources: [...new Set(item.sources ?? [])],
    })
  })

  const targetOrigin = normalizeOrigin(scanTarget)
  if (!targetOrigin || targetOrigin !== normalizeOrigin(scanResultsTarget)) {
    return [...merged.values()]
  }

  kiterunnerResults.forEach((item) => {
    const path = item.path ?? item.target
    if (!path) return

    let url
    try {
      url = new URL(path, `${targetOrigin}/`)
      if (url.origin !== targetOrigin) return
      url.search = ''
      url.hash = ''
    } catch {
      return
    }

    const method =
      typeof item.method === 'string' && item.method ? item.method.toUpperCase() : null
    const key = `${method ?? 'UNKNOWN'} ${url.href}`
    const statusCode = item.responses?.[0]?.sc ?? item.status ?? item.status_code ?? null
    const verificationStatus =
      statusCode === 401 || statusCode === 403
        ? 'blocked'
        : statusCode === 404
          ? 'not_found'
          : 'inconclusive'
    const existing = merged.get(key)
    if (existing) {
      existing.sources = [...new Set([...existing.sources, 'kiterunner'])]
      return
    }

    merged.set(key, {
      url: url.href,
      method,
      status_code: statusCode,
      content_type: null,
      verification_status: verificationStatus,
      sources: ['kiterunner'],
      evidence: [],
    })
  })

  return [...merged.values()]
}

export function ApiTreeNode({ node, depth = 0 }) {
  const countEndpoints = (item) => {
    const directCount = Array.isArray(item?.endpoints) ? item.endpoints.length : 0
    const childCount = Object.values(item?.children ?? {})
      .reduce((total, child) => total + countEndpoints(child), 0)
    return directCount + childCount
  }

  return (
    <>
      {Object.entries(node).map(([name, item]) => (
        <Box
          component="details"
          key={name}
          sx={{ ml: depth * 2, mt: 1 }}
        >
          <Box
            component="summary"
            sx={{
              cursor: 'pointer',
              color: '#38BDF8',
              fontWeight: 700,
              px: 1.5,
              py: 1,
              border: '1px solid #334155',
              borderRadius: 1,
              backgroundColor: '#111827',
              listStyle: 'none',
              '&::-webkit-details-marker': { display: 'none' },
            }}
          >
            {name === 'Tên máy chủ chưa xác định' || /^https?:\/\//i.test(name)
              ? `🌐 ${name}`
              : `📁 /${name}`}
            {' '}({countEndpoints(item)} Endpoint)
          </Box>

          {(Array.isArray(item.endpoints) ? item.endpoints : []).map((endpoint, index) => {
            if (!endpoint || typeof endpoint !== 'object') return null
            const rawStatus =
              endpoint.status_code ?? endpoint.responses?.[0]?.sc ?? endpoint.status
            const status =
              typeof rawStatus === 'number' || typeof rawStatus === 'string'
                ? rawStatus
                : null
            const path = getApiMapPath(endpoint) ?? '/'
            const method =
              typeof endpoint.method === 'string' && endpoint.method
                ? endpoint.method
                : 'Không rõ'
            const sources = Array.isArray(endpoint.sources)
              ? endpoint.sources
              : Array.isArray(endpoint.discovery_sources)
                ? endpoint.discovery_sources
                : []
            const evidence = Array.isArray(endpoint.evidence) ? endpoint.evidence : []

            return (
              <Box
                component="details"
                key={`${method}-${path}-${index}`}
                sx={{
                  ml: 3,
                  mt: 1,
                  borderLeft: '2px solid #334155',
                  pl: 1.5,
                }}
              >
                <Box
                  component="summary"
                  sx={{
                    cursor: 'pointer',
                    display: 'flex',
                    gap: 1,
                    alignItems: 'center',
                    listStyle: 'none',
                    '&::-webkit-details-marker': { display: 'none' },
                  }}
                >
                  <Chip label={method} size="small" color="primary" />
                  <Typography variant="body2" sx={{ fontWeight: 600 }}>{path}</Typography>
                  <Typography variant="caption" color="text.secondary">
                    Bấm để xem chi tiết
                  </Typography>
                </Box>
                <Box sx={{ display: 'flex', gap: 1, alignItems: 'center', flexWrap: 'wrap', mt: 1 }}>
                {status != null && (
                  <Chip
                    label={status}
                    size="small"
                    variant="outlined"
                    color={
                      status >= 500 ? 'error' : status >= 400 ? 'warning' : 'success'
                    }
                  />
                )}
                {sources.filter((source) => typeof source === 'string').map((source) => (
                  <Chip key={source} label={source} size="small" variant="outlined" />
                ))}
                {typeof endpoint.verification_status === 'string' && endpoint.verification_status && (
                  <Chip
                    label={`Xác minh: ${localizeReportText(endpoint.verification_status)}`}
                    size="small"
                    variant="outlined"
                  />
                )}
                {typeof endpoint.original_url === 'string' &&
                  endpoint.original_url !== endpoint.verification_url && (
                    <Typography color="text.secondary" variant="caption">
                      URL đã tìm thấy: {endpoint.original_url}
                    </Typography>
                  )}
                {typeof endpoint.security_status === 'string' && endpoint.security_status && (
                  <Chip
                    label={`Bảo mật: ${localizeReportText(endpoint.security_status)}`}
                    size="small"
                    variant="outlined"
                  />
                )}
                {endpoint.security_status === 'skipped' &&
                  typeof endpoint.security_reason === 'string' &&
                  endpoint.security_reason && (
                  <Typography color="text.secondary" variant="caption">
                    {localizeReportText(endpoint.security_reason)}
                  </Typography>
                )}
                {typeof endpoint.classification === 'string' && endpoint.classification && (
                  <Chip label={localizeReportText(endpoint.classification)} size="small" variant="outlined" />
                )}
                {endpoint.resolution_status === 'unresolved' && (
                  <Chip label="Chưa xác định tên máy chủ" size="small" variant="outlined" />
                )}
                {typeof endpoint.resolved_url === 'string' &&
                  endpoint.resolved_url !== endpoint.original_url && (
                  <Typography color="text.secondary" variant="caption">
                    URL API đã xác định: {endpoint.resolved_url}
                  </Typography>
                )}
                {evidence.length > 0 && (
                  <Box component="details" sx={{ flexBasis: '100%', ml: 3 }}>
                    <Box component="summary" sx={{ cursor: 'pointer' }}>
                      Bằng chứng tìm thấy ({evidence.length})
                    </Box>
                    {evidence.map((item, evidenceIndex) => (
                      <Box key={`${item?.source_url ?? 'source'}-${evidenceIndex}`} sx={{ mt: 1 }}>
                        {item?.source_url && (
                          typeof item.source_url === 'string' &&
                          <Typography variant="caption" display="block">
                            {item.source_url}
                          </Typography>
                        )}
                        {typeof item?.snippet === 'string' && item.snippet && (
                          <Typography variant="body2" sx={{ overflowWrap: 'anywhere' }}>
                            {item.snippet}
                          </Typography>
                        )}
                      </Box>
                    ))}
                  </Box>
                )}
                </Box>
              </Box>
            )
          })}

          {item.children && Object.keys(item.children).length > 0 && (
            <ApiTreeNode node={item.children} depth={depth + 1} />
          )}
        </Box>
      ))}
    </>
  )
}

function DiscoveryProgress({ stages, loading }) {
  const [expandedStage, setExpandedStage] = useState(null)
  if (stages.length === 0) return null
  const runningStages = stages.filter((stage) => stage.status === 'running')

  return (
    <>
    {runningStages.length > 0 && (
      <Typography color="primary" variant="body2" sx={{ mt: 2 }}>
        Đang thực hiện: {runningStages.map((stage) => localizeReportText(stage.stage)).join(', ')}
      </Typography>
    )}
    <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', mt: 2 }} aria-live="polite">
      {stages.map((stage) => {
        const detailExpanded = expandedStage === stage.stage
        const stageLabel = localizeReportText(stage.stage)
        const statusLabel = localizeReportText(stage.status)

        return (
          <Box key={stage.stage}>
            <Chip
              label={`${stageLabel}: ${statusLabel}`}
              size="small"
              color={
                stage.status === 'error' || stage.status === 'failed'
                  ? 'error'
                  : stage.status === 'completed'
                    ? 'success'
                    : stage.status === 'running'
                      ? 'primary'
                      : 'default'
              }
              variant={stage.status === 'running' ? 'filled' : 'outlined'}
              onClick={stage.detail
                ? () => setExpandedStage(detailExpanded ? null : stage.stage)
                : undefined}
              aria-expanded={stage.detail ? detailExpanded : undefined}
              title={stage.detail ? 'Bấm để xem chi tiết bước này' : undefined}
            />
            {stage.detail && (
              <Collapse in={detailExpanded} timeout="auto" unmountOnExit>
                <Typography
                  color="text.secondary"
                  variant="caption"
                  sx={{ display: 'block', mt: 0.5 }}
                >
                  {stage.detail}
                </Typography>
              </Collapse>
            )}
          </Box>
        )
      })}
      {loading && <CircularProgress size={18} aria-label="Đang quét" />}
    </Box>
    </>
  )
}

function DiscoveryResultsTable({ results }) {
  return (
    <Card sx={{ overflowX: 'auto' }}>
      <Table size="small">
        <TableHead>
          <TableRow>
            <TableCell>Đường dẫn / URL</TableCell>
            <TableCell>Phương thức</TableCell>
            <TableCell>Tên miền</TableCell>
            <TableCell>Trạng thái</TableCell>
            <TableCell>Nguồn</TableCell>
            <TableCell>Xác minh</TableCell>
            <TableCell>Bằng chứng / quan sát</TableCell>
          </TableRow>
        </TableHead>
        <TableBody>
          {results.length === 0 ? (
            <TableRow><TableCell colSpan={7} align="center">Lượt quét này chưa tìm thấy Endpoint nào.</TableCell></TableRow>
          ) : results.map((item, index) => (
            <TableRow key={`${item.method}-${item.url}-${index}`}>
              <TableCell sx={{ maxWidth: 360, overflowWrap: 'anywhere' }}>
                {item.discovered_path ?? item.url ?? item.template ?? '-'}
                {item.resolved_url && item.resolved_url !== item.url && (
                  <Typography display="block" variant="caption" color="text.secondary">
                    Endpoint đầy đủ: {item.resolved_url}
                  </Typography>
                )}
              </TableCell>
              <TableCell>{item.method ?? 'Không rõ'}</TableCell>
              <TableCell sx={{ maxWidth: 220, overflowWrap: 'anywhere' }}>
                {(() => {
                  try {
                    return item.resolved_url
                      ? new URL(item.resolved_url).origin
                      : item.url
                        ? new URL(item.url).origin
                        : 'Chưa xác định'
                  } catch {
                    return 'Chưa xác định'
                  }
                })()}
              </TableCell>
              <TableCell>{item.status_code ?? '-'}</TableCell>
              <TableCell>{(Array.isArray(item.sources) ? item.sources : [])
                .filter((source) => typeof source === 'string')
                .map((source) => <Chip key={source} label={localizeReportText(source)} size="small" sx={{ mr: 0.5, mb: 0.5 }} />)}</TableCell>
              <TableCell>
                {localizeReportText(item.verification_status ?? 'discovered')}
                {item.verification_reason && (
                  <Typography display="block" variant="caption" color="text.secondary">
                    {localizeReportText(item.verification_reason)}
                  </Typography>
                )}
              </TableCell>
              <TableCell>
                {((Array.isArray(item.evidence) ? item.evidence.length : 0) > 0 ||
                  (Array.isArray(item.discovery_observations) ? item.discovery_observations.length : 0) > 0) ? (
                  <Box component="details">
                    <Box component="summary" sx={{ cursor: 'pointer' }}>
                      Xem bằng chứng ({(Array.isArray(item.evidence) ? item.evidence.length : 0) + (Array.isArray(item.discovery_observations) ? item.discovery_observations.length : 0)})
                    </Box>
                    {(Array.isArray(item.discovery_observations) ? item.discovery_observations : []).map((observation, observationIndex) => (
                      observation && typeof observation === 'object' ? (
                      <Typography
                        key={`observation-${observationIndex}`}
                        display="block"
                        variant="caption"
                        color="text.secondary"
                      >
                        {observation.method ?? 'Không rõ'} {observation.url ?? 'Không có URL'}
                        {observation.status_code != null ? ` · HTTP ${observation.status_code}` : ''}
                        {observation.allow ? ` · Allow: ${observation.allow}` : ''}
                        {observation.source ? ` · ${observation.source}` : ''}
                      </Typography>
                      ) : null
                    ))}
                    {(Array.isArray(item.evidence) ? item.evidence : []).map((evidence, evidenceIndex) => (
                      evidence && typeof evidence === 'object' ? (
                      <Box key={`evidence-${evidenceIndex}`} sx={{ mt: 1 }}>
                        {typeof evidence.source_url === 'string' && (
                          <Typography display="block" variant="caption">
                            {evidence.source_url}
                          </Typography>
                        )}
                        {typeof evidence.snippet === 'string' && (
                          <Typography display="block" variant="caption" color="text.secondary">
                            {evidence.snippet}
                          </Typography>
                        )}
                      </Box>
                      ) : null
                    ))}
                  </Box>
                ) : '-'}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </Card>
  )
}

function DiscoveryCategoryFilter({ id, value, onChange }) {
  return (
    <FormControl size="small" sx={{ minWidth: 190 }}>
      <InputLabel id={`${id}-label`}>Nhóm Endpoint</InputLabel>
      <Select
        labelId={`${id}-label`}
        value={value}
        label="Nhóm Endpoint"
        onChange={(event) => onChange(event.target.value)}
      >
        <MenuItem value="all">Tất cả</MenuItem>
        <MenuItem value="actionable">Có thể kiểm tra</MenuItem>
        <MenuItem value="not_found">Không tìm thấy</MenuItem>
        <MenuItem value="blocked">Bị chặn</MenuItem>
        <MenuItem value="inconclusive">Chưa kết luận</MenuItem>
      </Select>
    </FormControl>
  )
}

function EndpointAssessments({ assessments, findings = [] }) {
  if (assessments.length === 0) {
    return (
      <Typography color="text.secondary" sx={{ mt: 2 }}>
        Lượt quét này chưa có kết quả kiểm tra Endpoint.
      </Typography>
    )
  }

  return assessments.map((endpoint, index) => (
    <Box
      component="details"
      key={`${endpoint.method}-${endpoint.path}-${index}`}
      sx={{ mt: 1.5, border: '1px solid #334155', borderRadius: 1, px: 1.5, py: 1 }}
    >
      <Box component="summary" sx={{ cursor: 'pointer', fontWeight: 600 }}>
        {endpoint.method ?? 'Không rõ'} {endpoint.path} · {localizeReportText(endpoint.assessment)}
      </Box>
      <Typography color="text.secondary" variant="body2" sx={{ mt: 1 }}>
        Kết quả: {localizeReportText(endpoint.assessment)}
      </Typography>
      <Typography color="text.secondary" variant="body2">
        Lý do: {localizeReportText(endpoint.reason)}
      </Typography>
      {endpoint.rate_limit_selection_mode && (
        <Typography color="text.secondary" variant="caption" display="block">
          Chọn kiểm tra giới hạn số yêu cầu:{' '}
          {endpoint.rate_limit_selected ? 'đã chọn' : 'chưa chọn'} (
          {localizeReportText(endpoint.rate_limit_selection_mode)}) · {localizeReportText(endpoint.rate_limit_selection_reason)}
        </Typography>
      )}
      {endpoint.rate_limit_assessment && (
        <Box sx={{ mt: 1, p: 1, border: '1px solid #334155', borderRadius: 1 }}>
          <Typography variant="body2" sx={{ fontWeight: 600 }}>
            Kiểm tra giới hạn số yêu cầu: {localizeReportText(endpoint.rate_limit_assessment.status)}
          </Typography>
          <Typography color="text.secondary" variant="body2">
            {localizeReportText(endpoint.rate_limit_assessment.reason)}
          </Typography>
          <Typography color="text.secondary" variant="caption" display="block">
            Số yêu cầu: {endpoint.rate_limit_assessment.request_count} · Mã HTTP:{' '}
            {(endpoint.rate_limit_assessment.status_codes ?? []).join(', ') || 'không có'}
            {endpoint.rate_limit_assessment.retry_after?.length
              ? ` · Retry-After: ${endpoint.rate_limit_assessment.retry_after.join(', ')}`
              : ''}
          </Typography>
        </Box>
      )}
      {endpoint.test_cases.length === 0 ? (
        <Typography color="text.secondary" variant="body2" sx={{ mt: 1 }}>
          Chưa ghi nhận trường hợp kiểm tra nào.
        </Typography>
      ) : (
        <Table size="small" sx={{ mt: 1 }}>
          <TableHead>
            <TableRow>
              <TableCell>Phép thử</TableCell>
              <TableCell>Mã HTTP</TableCell>
              <TableCell>Kết quả</TableCell>
              <TableCell>Bằng chứng</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {endpoint.test_cases.map((testCase, caseIndex) => (
              <TableRow key={`${testCase.test_case}-${caseIndex}`}>
                <TableCell>
                  {localizeReportText(testCase.test_case)}
                  <Typography color="text.secondary" variant="caption" display="block">
                    {localizeReportText(testCase.request_condition)}
                  </Typography>
                </TableCell>
                <TableCell>{testCase.evidence?.status_code ?? '-'}</TableCell>
                <TableCell>
                  {testCase.status === 'not_vulnerable_in_test' ||
                  testCase.status === 'not_detected_in_this_test'
                    ? 'Chưa phát hiện trong lần kiểm tra này'
                    : testCase.status === 'potential'
                      ? 'Cần kiểm tra lại'
                      : testCase.status === 'confirmed'
                        ? 'Đã xác nhận'
                        : testCase.status === 'skipped' &&
                            testCase.implementation_status === 'not_implemented'
                          ? 'Chưa được triển khai'
                          : localizeReportText(testCase.status)}
                  {testCase.reason && (
                    <Typography color="text.secondary" variant="caption" display="block">
                      {localizeReportText(testCase.reason)}
                    </Typography>
                  )}
                </TableCell>
                <TableCell>
                  {testCase.evidence && findings.some(
                    (finding) =>
                      finding.method === endpoint.method &&
                      finding.endpoint === endpoint.path &&
                      finding.test_case === testCase.test_case,
                  ) ? (
                    'Bằng chứng đã có trong phần chi tiết của kết quả được chọn.'
                  ) : testCase.evidence ? (
                    <Box component="details">
                      <Box component="summary" sx={{ cursor: 'pointer' }}>
                        Xem bằng chứng
                      </Box>
                      <Box
                        component="pre"
                        sx={{
                          mt: 1,
                          p: 1.5,
                          borderRadius: 1,
                          backgroundColor: '#0B1120',
                          color: '#CBD5E1',
                          whiteSpace: 'pre-wrap',
                          overflowWrap: 'anywhere',
                          fontSize: '0.8rem',
                        }}
                      >
                        {JSON.stringify(testCase.evidence, null, 2)}
                      </Box>
                    </Box>
                  ) : (
                    '-'
                  )}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </Box>
  ))
}

function EndpointModuleAssessments({ assessments }) {
  const modules = [
    ['jwt_authentication', 'JWT / Xác thực'],
    ['bola', 'BOLA'],
    ['rate_limit', 'Giới hạn số yêu cầu'],
    ['gateway_bypass', 'Gateway Bypass'],
  ]
  if (!assessments.length) {
    return (
      <Typography color="text.secondary" sx={{ mt: 2 }}>
        Chưa có dữ liệu trạng thái module theo Endpoint.
      </Typography>
    )
  }
  return (
    <Table size="small" sx={{ mt: 1 }}>
      <TableHead>
        <TableRow>
          <TableCell>Endpoint</TableCell>
          {modules.map(([, label]) => <TableCell key={label}>{label}</TableCell>)}
        </TableRow>
      </TableHead>
      <TableBody>
        {assessments.map((endpoint, index) => (
          <TableRow key={`${endpoint.origin}-${endpoint.method}-${endpoint.path}-${index}`}>
            <TableCell sx={{ minWidth: 180 }}>
              {endpoint.method} {endpoint.path}
              {endpoint.origin && (
                <Typography color="text.secondary" variant="caption" display="block">
                  {endpoint.origin}
                </Typography>
              )}
            </TableCell>
            {modules.map(([name]) => {
              const status = endpoint.module_assessments?.[name]
              return (
                <TableCell key={name} sx={{ minWidth: 180 }}>
                  <Typography variant="body2">
                    {localizeReportText(status?.status ?? 'not_tested')}
                    {status?.request_count > 0 ? ` · ${status.request_count} request(s)` : ''}
                  </Typography>
                  {status?.execution_status && (
                    <Typography color="text.secondary" variant="caption" display="block">
                      Thực thi: {localizeReportText(status.execution_status)}
                    </Typography>
                  )}
                  {status?.reason && (
                    <Typography color="text.secondary" variant="caption">
                      {localizeReportText(status.reason)}
                    </Typography>
                  )}
                  {status?.active_status && (
                    <Typography color="text.secondary" variant="caption" display="block">
                      Active BOLA: {localizeReportText(status.active_status)}
                      {status.active_reason
                        ? ` · ${localizeReportText(status.active_reason)}`
                        : ''}
                    </Typography>
                  )}
                  {status?.candidate_cap_reached && (
                    <Typography color="warning.main" variant="caption" display="block">
                        Giới hạn 100 candidate/Endpoint đã đạt; ít nhất một candidate khác chưa được liệt kê.
                    </Typography>
                  )}
                </TableCell>
              )
            })}
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

function RateLimitResults({ assessments, summary }) {
  const items = Array.isArray(assessments) ? assessments : []

  return (
    <Box sx={{ mt: 3 }}>
      <Typography variant="subtitle1" sx={{ fontWeight: 700 }}>
        Kiểm tra giới hạn số yêu cầu
      </Typography>
      <Typography color="text.secondary" variant="body2" sx={{ mt: 0.5 }}>
        Tổng request đã gửi: {summary?.rate_limit_request_count ?? 0}. {' '}
        Tối đa {summary?.rate_limit_request_budget ?? 20} request cho mỗi Endpoint.
      </Typography>
      {items.length === 0 ? (
        <Typography color="text.secondary" variant="body2" sx={{ mt: 1 }}>
          Không có Endpoint GET phù hợp được kiểm tra giới hạn số yêu cầu.
        </Typography>
      ) : (
        <Table size="small" sx={{ mt: 1 }}>
          <TableHead>
            <TableRow>
              <TableCell>Endpoint</TableCell>
              <TableCell>Đánh giá</TableCell>
              <TableCell>Yêu cầu / mã HTTP</TableCell>
              <TableCell>Tiêu đề giới hạn số yêu cầu</TableCell>
              <TableCell>Lý do</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {items.map((item, index) => (
              <TableRow key={`${item.method}-${item.path}-${index}`}>
                <TableCell>{item.method ?? 'GET'} {item.path}</TableCell>
                <TableCell>
                  {localizeReportText(item.assessment ?? item.status ?? 'inconclusive')}
                  <Typography display="block" variant="caption" color="text.secondary">
                    {localizeReportText(item.authentication_context ?? 'unauthenticated')}
                  </Typography>
                </TableCell>
                <TableCell>
                  <Typography variant="body2">
                    {item.request_count ?? 0} yêu cầu
                  </Typography>
                  <Typography display="block" variant="caption" color="text.secondary">
                    Mã HTTP: {(item.status_codes ?? []).join(', ') || 'Không có phản hồi'}
                  </Typography>
                  {item.retry_after?.length > 0 && (
                    <Typography display="block" variant="caption" color="text.secondary">
                      Retry-After: {item.retry_after.join(', ')}
                    </Typography>
                  )}
                </TableCell>
                <TableCell>
                  {Object.keys(item.rate_limit_headers ?? {}).length > 0
                    ? JSON.stringify(item.rate_limit_headers)
                    : 'Chưa ghi nhận'}
                </TableCell>
                <TableCell>{localizeReportText(item.reason ?? 'No reason reported.')}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </Box>
  )
}

function BolaCorrelationResults({ assessments, baselines, activeTests, summary }) {
  return (
    <Box sx={{ mt: 3 }}>
      <Typography variant="subtitle1" sx={{ fontWeight: 700 }}>
        Đối chiếu BOLA thụ động
      </Typography>
      <Typography color="text.secondary" variant="body2" sx={{ mb: 1 }}>
        Chỉ dùng bằng chứng phản hồi đã được ẩn thông tin nhạy cảm từ lượt quét. Bước này không gửi thêm yêu cầu và không xác nhận chính sách phân quyền.
      </Typography>
      <Typography variant="body2">
        Bộ dữ liệu đối chiếu: {baselines.length} · Tài nguyên được so sánh: {assessments.length} · Kết quả cần kiểm tra lại: {assessments.filter((item) => item.assessment === 'potential').length}
      </Typography>
      {summary?.jwt_selection_budgets?.map((budget, index) => (
        <Typography key={`jwt-budget-${index}`} color="text.secondary" variant="body2">
          Hạn mức chọn JWT ({localizeReportText(budget.mode ?? 'unknown')}): đã dùng {budget.used ?? '-'} / {budget.configured ?? 'không áp dụng'} nhóm
          {budget.remaining != null ? ` · còn ${budget.remaining}` : ''}
        </Typography>
      ))}
      {baselines.map((baseline, index) => (
        <Box
          key={`baseline-${baseline.method}-${baseline.collection_endpoint}-${index}`}
          sx={{ mt: 1, pl: 1.5, borderLeft: '2px solid #475569' }}
        >
          <Typography variant="body2">
            Dữ liệu đối chiếu {baseline.method ?? 'Không rõ'} {baseline.collection_endpoint}: {localizeReportText(baseline.baseline_status)}
            {baseline.identifiers?.length ? ` · ${baseline.identifiers.length} mã định danh` : ''}
          </Typography>
          {baseline.response_diagnostic && (
            <Typography color="text.secondary" variant="caption" display="block">
              Kiểm tra JWT: {localizeReportText(baseline.response_diagnostic.request_outcome ?? 'unknown')}
              {' '}· Xác thực: {baseline.response_diagnostic.authentication_available == null
                ? 'chưa rõ'
                : baseline.response_diagnostic.authentication_available
                  ? 'có'
                  : 'không'}
              {baseline.response_diagnostic.http_status != null
                ? ` · HTTP ${baseline.response_diagnostic.http_status}`
                : ''}
              {baseline.response_diagnostic.content_type
                ? ` · ${baseline.response_diagnostic.content_type}`
                : ''}
              {baseline.response_diagnostic.skip_reason
                ? ` · ${localizeReportText(baseline.response_diagnostic.skip_reason)}`
                : ''}
            </Typography>
          )}
          <Typography color="text.secondary" variant="caption">
            {localizeReportText(baseline.evidence_summary)}
          </Typography>
        </Box>
      ))}
      {assessments.map((assessment, index) => (
        <Box
          key={`assessment-${assessment.method}-${assessment.resource_endpoint}-${index}`}
          sx={{ mt: 1, pl: 1.5, borderLeft: '2px solid #475569' }}
        >
          <Typography variant="body2">
            {assessment.method ?? 'Không rõ'} {assessment.resource_endpoint}: {assessment.assessment === 'not_tested'
              ? 'Chưa kiểm tra'
              : assessment.assessment === 'inconclusive'
                ? 'Chưa đủ thông tin'
                : assessment.assessment === 'potential'
                  ? 'Cần kiểm tra lại'
                  : assessment.assessment === 'confirmed'
                    ? 'Đã xác nhận'
                    : localizeReportText(assessment.assessment)}
            {' '}· {localizeReportText(assessment.correlation_status)}
          </Typography>
          {assessment.response_diagnostic && (
            <Typography color="text.secondary" variant="body2" sx={{ mt: 0.5 }}>
              Kiểm tra JWT: {localizeReportText(assessment.response_diagnostic.request_outcome ?? 'unknown')}
              {' '}· Xác thực: {assessment.response_diagnostic.authentication_available == null
                ? 'chưa rõ'
                : assessment.response_diagnostic.authentication_available
                  ? 'có'
                  : 'không'}
              {assessment.response_diagnostic.http_status != null
                ? ` · HTTP ${assessment.response_diagnostic.http_status}`
                : ''}
              {assessment.response_diagnostic.content_type
                ? ` · ${assessment.response_diagnostic.content_type}`
                : ''}
              {assessment.response_diagnostic.jwt_selected === false
                ? ' · Chưa kiểm tra riêng'
                : ''}
              {assessment.response_diagnostic.skip_reason
                ? ` · ${localizeReportText(assessment.response_diagnostic.skip_reason)}`
                : ''}
              {assessment.response_diagnostic.selection_reason
                ? ` - ${localizeReportText(assessment.response_diagnostic.selection_reason)}`
                : ''}
            </Typography>
          )}
          <Typography color="text.secondary" variant="caption">
            {localizeReportText(assessment.evidence_summary)}
            {assessment.baseline_status ? ` Dữ liệu đối chiếu: ${localizeReportText(assessment.baseline_status)}.` : ''}
          </Typography>
        </Box>
      ))}
      {assessments.length === 0 && baselines.length === 0 && (
        <Typography color="text.secondary" variant="body2" sx={{ mt: 1 }}>
          Không có bằng chứng phản hồi để đối chiếu thụ động.
        </Typography>
      )}
      <Typography variant="subtitle1" sx={{ mt: 3, fontWeight: 700 }}>
        Kiểm tra BOLA chủ động (cần bật khi quét)
      </Typography>
      <Typography color="text.secondary" variant="body2" sx={{ mb: 1 }}>
        Chỉ gửi một số lượng giới hạn yêu cầu GET đã xác thực đến các đường dẫn chi tiết được tìm thấy, dùng mã định danh lấy từ phản hồi. Kết quả cần kiểm tra lại chưa đủ để kết luận về quyền truy cập hoặc chủ sở hữu tài nguyên.
      </Typography>
      <Typography variant="body2">
        Candidate detail: {summary?.bola_detail_candidate_count ?? 0}
        {' '}· Dự kiến có thể gửi: {summary?.bola_expected_detail_request_count ?? 0}
        {' '}· Hạn mức: {summary?.bola_configured_detail_request_budget ?? 10}
        {' '}· Đã gửi: {summary?.bola_detail_request_count ?? 0}
        {' '}· Baseline: {summary?.bola_baseline_request_count ?? 0}
        {' '}· Tổng BOLA request thực tế: {summary?.bola_total_request_count ?? 0}
      </Typography>
      {summary?.bola_detail_budget_warning && (
        <Alert severity="warning" sx={{ mt: 1 }}>
          Candidate detail vượt ngân sách; {summary.bola_detail_candidates_skipped_by_budget ?? 0} candidate chưa được chọn do giới hạn request.
        </Alert>
      )}
      {(summary?.bola_detail_candidate_cap_endpoints ?? 0) > 0 && (
        <Alert severity="info" sx={{ mt: 1 }}>
          {summary.bola_detail_candidate_cap_endpoints} collection Endpoint đạt giới hạn 100 candidate; ít nhất {summary.bola_detail_candidates_beyond_per_endpoint_cap_minimum} candidate bổ sung chưa được liệt kê để giữ giới hạn xử lý.
        </Alert>
      )}
      {summary?.bola_request_budgets?.map((budget, index) => (
        <Typography key={`bola-budget-${index}`} color="text.secondary" variant="body2">
          Hạn mức yêu cầu BOLA: đã dùng {budget.used} / {budget.configured} · còn {budget.remaining}
        </Typography>
      ))}
      {activeTests.map((test, index) => (
        <Box
          key={`active-bola-${test.method}-${test.path}-${index}`}
          sx={{ mt: 1, pl: 1.5, borderLeft: '2px solid #475569' }}
        >
          <Typography variant="body2">
            {test.method ?? 'GET'} {test.path}: {localizeReportText(test.assessment ?? test.outcome)}
            {' '}· {test.selected ? 'đã chọn' : 'chưa chọn'}
            {' '}· {test.sent ? 'đã gửi' : 'chưa gửi'}
            {' '}· {test.response_received ? 'đã nhận phản hồi' : 'không có phản hồi'}
            {test.http_status != null ? ` · HTTP ${test.http_status}` : ''}
            {test.content_type ? ` · ${test.content_type}` : ''}
          </Typography>
          <Typography color="text.secondary" variant="caption">
            {localizeReportText(test.reason ?? test.outcome)}
            {test.baseline_status ? ` Dữ liệu đối chiếu: ${localizeReportText(test.baseline_status)}.` : ''}
            {test.baseline_limitation ? ` ${localizeReportText(test.baseline_limitation)}` : ''}
          </Typography>
        </Box>
      ))}
      {activeTests.length === 0 && (
        <Typography color="text.secondary" variant="body2" sx={{ mt: 1 }}>
          Không ghi nhận yêu cầu kiểm tra BOLA chủ động nào. Cần bật bước kiểm tra này, đồng thời phải có phản hồi đã xác thực, mã định danh và đường dẫn chi tiết được tìm thấy.
        </Typography>
      )}
    </Box>
  )
}

function GatewayBypassResults({ report }) {
  const services = Array.isArray(report?.services) ? report.services : []

  return (
    <Box sx={{ mt: 2 }}>
      <Typography variant="subtitle1" sx={{ fontWeight: 700 }}>
        Kiểm tra truy cập qua API Gateway
      </Typography>
      {report?.reason && (
        <Typography color="text.secondary" variant="body2" sx={{ mt: 1 }}>
          {localizeReportText(report.reason)}
        </Typography>
      )}
      {report?.gateway_origins?.length > 0 && (
        <Typography color="text.secondary" variant="body2" sx={{ mt: 1 }}>
          Các Endpoint đầu vào và Endpoint tìm thấy được xem là API Gateway:{' '}
          {report.gateway_origins
            .map((origin) => `${origin.origin} (cổng ${origin.port})`)
            .join(', ')}
        </Typography>
      )}
      {report?.port_range && (
        <Typography color="text.secondary" variant="body2" sx={{ mt: 1 }}>
          Phạm vi cổng {report.port_range.start}-{report.port_range.end}; đã quét{' '}
          {report.ports_scanned ?? 0} cổng dịch vụ không phải API Gateway.
        </Typography>
      )}
      {report?.excluded_service_origins?.length > 0 && (
        <Box component="details" sx={{ mt: 1 }}>
          <Box component="summary" sx={{ cursor: 'pointer' }}>
            Các Endpoint dịch vụ bị loại trừ ({report.excluded_service_origins.length})
          </Box>
          <Box component="pre" sx={technicalEvidenceStyle}>
            {JSON.stringify(report.excluded_service_origins, null, 2)}
          </Box>
        </Box>
      )}
      {services.length === 0 ? (
        <Typography color="text.secondary" variant="body2" sx={{ mt: 1 }}>
          Không tìm thấy Endpoint dịch vụ nào được xác minh từ các đường dẫn đã khám phá.
        </Typography>
      ) : (
        services.map((service) => (
          <Box
            key={`${service.origin}-${service.port}`}
            component="details"
            sx={{ mt: 1.5, border: '1px solid #334155', borderRadius: 1, px: 1.5, py: 1 }}
          >
            <Box component="summary" sx={{ cursor: 'pointer', fontWeight: 600 }}>
              {service.origin} · cổng {service.port} · {localizeReportText(service.verification_status)}
            </Box>
            <Typography color="text.secondary" variant="body2" sx={{ mt: 1 }}>
              Xác minh bằng {service.verification_evidence?.method}{' '}
              {service.verification_evidence?.path} · HTTP{' '}
              {service.verification_evidence?.status_code ?? '-'} ·{' '}
              {service.verification_evidence?.content_type ?? 'không rõ loại nội dung'}
              {service.verification_evidence?.source === 'repeated_route_prefix'
                ? ' · tiền tố đường dẫn dùng chung'
                : ''}
            </Typography>
            {(service.endpoints ?? []).map((endpoint, index) => (
              <Box
                key={`${endpoint.method}-${endpoint.path}-${index}`}
                component="details"
                sx={{ mt: 1, p: 1, borderTop: '1px solid #334155' }}
              >
                <Box component="summary" sx={{ cursor: 'pointer' }}>
                  {endpoint.method} {endpoint.path} · {localizeReportText(endpoint.status)}
                </Box>
                <Typography color="text.secondary" variant="body2" sx={{ mt: 1 }}>
                  {localizeReportText(endpoint.reason)}
                </Typography>
                <Box component="pre" sx={technicalEvidenceStyle}>
                  {JSON.stringify({
                    comparison: endpoint.comparison,
                    gateway: endpoint.gateway,
                    direct: endpoint.direct,
                  }, null, 2)}
                </Box>
              </Box>
            ))}
          </Box>
        ))
      )}
      {report?.skipped_endpoints?.length > 0 && (
        <Typography color="text.secondary" variant="body2" sx={{ mt: 1 }}>
          Endpoint bị bỏ qua: {report.skipped_endpoints
            .map((endpoint) => `${endpoint.method} ${endpoint.path}: ${localizeReportText(endpoint.reason)}`)
            .join(' · ')}
        </Typography>
      )}
    </Box>
  )
}

function findingDescription(name = '') {
  const normalized = localizeReportText(name).toLowerCase()
  if (normalized.includes('bola') || normalized.includes('object level')) {
    return 'Endpoint có dấu hiệu cho phép người dùng đã xác thực truy cập đối tượng mà họ có thể không được cấp quyền.'
  }
  if (normalized.includes('jwt') || normalized.includes('authentication') || normalized.includes('auth') || normalized.includes('token') || normalized.includes('unauthenticated')) {
    return 'Endpoint này có thể trả dữ liệu được bảo vệ dù thông tin đăng nhập chưa được kiểm tra đúng cách.'
  }
  if (normalized.includes('rate limit') || normalized.includes('throttl')) {
    return 'Endpoint này có thể chưa giới hạn số yêu cầu trong điều kiện đã kiểm tra.'
  }
  if (normalized.includes('gateway')) {
    return 'Có thể truy cập dịch vụ trực tiếp mà không đi qua API Gateway.'
  }
  return 'Lượt quét ghi nhận dấu hiệu có thể liên quan đến vấn đề bảo mật tại Endpoint này.'
}

export function FindingDetail({ findings, endpointAssessments, target, onClose }) {
  if (findings.length === 0) return null
  const finding = findings[0]
  const endpoint = endpointAssessments.find(
    (item) => item.method === finding.method && item.path === finding.endpoint,
  )
  const statuses = [...new Set(findings.map((item) => item.status))]
  const statusLabel = statuses.length > 1
    ? 'Có kết quả đã xác nhận và cần xác minh'
    : statuses[0] === 'confirmed'
      ? 'Đã xác nhận'
      : statuses[0] === 'potential'
        ? 'Lỗ hổng tiềm ẩn'
        : 'Chưa đủ thông tin'
  const isGatewayBypass = findings.some((item) => item.test_case === 'gateway_bypass')
  const isRateLimit = findings.some((item) => item.test_case === 'controlled_burst')
  const findingStatus = finding.finding_status ?? finding.status
  const executionStatus = finding.execution_status ?? 'completed'
  const coverageStatus = finding.coverage_status ?? 'tested'
  const findingStatusLabel = findingStatus === 'confirmed'
    ? 'Đã xác nhận'
    : findingStatus === 'potential'
      ? 'Lỗ hổng tiềm ẩn'
      : findingStatus === 'not_detected'
        ? 'Không phát hiện lỗ hổng trong phạm vi kiểm thử'
      : localizeReportText(findingStatus)
  const executionStatusLabel = executionStatus === 'completed'
    ? 'Đã hoàn tất'
    : executionStatus === 'error'
      ? 'Gặp lỗi'
      : executionStatus === 'not_implemented'
        ? 'Chưa triển khai'
        : localizeReportText(executionStatus)
  const coverageStatusLabel = coverageStatus === 'tested'
    ? 'Đã kiểm tra'
    : coverageStatus === 'partial'
      ? 'Kiểm tra một phần'
      : coverageStatus === 'not_tested'
        ? 'Chưa kiểm tra'
        : localizeReportText(coverageStatus)

  return (
    <Card id="finding-detail" sx={{ mt: 3, scrollMarginTop: 16 }}>
      <CardContent>
        <Box sx={{ display: 'flex', justifyContent: 'space-between', gap: 2, alignItems: 'flex-start' }}>
          <Box>
            <Typography color="text.secondary" variant="body2" aria-label="Đường dẫn điều hướng">
              Báo cáo › {localizeReportText(finding.name)} › {finding.method} {finding.endpoint}
            </Typography>
            <Typography variant="h6" sx={{ mt: 1 }}>
              {finding.method} {finding.endpoint}
            </Typography>
          </Box>
          <Chip
            label={statusLabel}
            color={statuses.includes('confirmed') ? 'error' : 'warning'}
            size="small"
          />
        </Box>
        <Typography variant="subtitle2" sx={{ mt: 2 }}>Ý nghĩa</Typography>
        <Typography variant="body2" color="text.secondary">
          {findingDescription(finding.name)}
        </Typography>
        <Typography variant="subtitle2" sx={{ mt: 2 }}>Vì sao cần chú ý?</Typography>
        {findings.map((item, index) => (
          <Box key={`${item.test_case}-${index}`} sx={{ mb: 0.75 }}>
            <Typography variant="body2" color="text.secondary">
              {localizeReportText(item.reason || 'The report contains evidence for this finding.')}
            </Typography>
            {item.request_condition && (
              <Typography variant="body2" color="text.secondary">
                Điều kiện kiểm tra: {localizeReportText(item.request_condition)}
              </Typography>
            )}
            {typeof item.unverified === 'string' && item.unverified && (
              <Typography variant="body2" color="text.secondary">
                Lưu ý: {localizeReportText(item.unverified)}
              </Typography>
            )}
            {item.unverified === true && (
              <Typography variant="body2" color="text.secondary">
                Lưu ý: Kết quả này chưa được xác nhận.
              </Typography>
            )}
          </Box>
        ))}
        <Typography variant="subtitle2" sx={{ mt: 2 }}>Trạng thái kiểm thử và phạm vi</Typography>
        <Typography variant="body2" color="text.secondary">
          Mức xác nhận finding: {findingStatusLabel}. Trạng thái thực thi: {executionStatusLabel}. Phạm vi kiểm thử finding: {coverageStatusLabel}.
        </Typography>
        {!isGatewayBypass && !isRateLimit && (
          <Typography variant="body2" color="text.secondary">
            Phạm vi kiểm thử Endpoint: {localizeReportText(endpoint?.coverage_status ?? endpoint?.assessment ?? 'Not reported')}.
            {endpoint?.reason ? ` ${localizeReportText(endpoint.reason)}` : ''}
          </Typography>
        )}
        <Typography variant="body2" color="text.secondary">
          Mức độ nghiêm trọng: {finding.severity ? localizeReportText(finding.severity) : 'Chưa xác định'}.
          {finding.severity_assessment_status === 'assessed'
            ? ' Đây là mức độ nghiêm trọng đã đánh giá.'
            : ' Chưa có căn cứ đủ mạnh để gán mức độ nghiêm trọng đã xác nhận; không mặc định mức dự kiến là mức xác nhận.'}
          {' '}Độ tin cậy: {finding.confidence ? localizeReportText(finding.confidence) : 'Chưa xác định'}.
        </Typography>
        <Typography variant="body2" color="text.secondary">
          Loại kiểm tra:{' '}
          {[...new Set(findings.map((item) => item.test_case).filter(Boolean))]
            .map((testCase) => localizeReportText(testCase))
            .join(', ') || 'Chưa có thông tin'}
        </Typography>
        <Typography variant="subtitle2" sx={{ mt: 2 }}>Các bước tái hiện và xác minh thủ công</Typography>
        {findings.map((item, index) => (
          <Box key={`${item.test_case}-manual-${index}`} sx={{ mb: 1 }}>
            {(item.manual_verification_steps ?? []).length > 0 ? (
              <Box component="ol" sx={{ mt: 0.5, mb: 0, pl: 3 }}>
                {item.manual_verification_steps.map((step, stepIndex) => (
                  <li key={`${stepIndex}-${step}`}>
                    <Typography variant="body2" color="text.secondary">
                      {localizeReportText(step)}
                    </Typography>
                  </li>
                ))}
              </Box>
            ) : (
              <Typography variant="body2" color="text.secondary">
                Khách hàng cần bổ sung điều kiện request/response, tài khoản kiểm thử hoặc chính sách Endpoint để thực hiện xác minh chính xác.
              </Typography>
            )}
          </Box>
        ))}
        {findings.some((item) => (item.confirmation_criteria ?? []).length || (item.rejection_criteria ?? []).length) && (
          <Box sx={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 1.5, mt: 1 }}>
            {findings.some((item) => (item.confirmation_criteria ?? []).length) && (
              <Box>
                <Typography variant="subtitle2">Tiêu chí xác nhận</Typography>
                <Box component="ul" sx={{ mt: 0.5, mb: 0, pl: 3 }}>
                  {findings.flatMap((item) => item.confirmation_criteria ?? []).filter((criterion, index, all) =>
                    all.indexOf(criterion) === index
                  ).map((criterion, index) => (
                    <li key={`${index}-${criterion}`}>
                      <Typography variant="body2" color="text.secondary">{criterion}</Typography>
                    </li>
                  ))}
                </Box>
              </Box>
            )}
            {findings.some((item) => (item.rejection_criteria ?? []).length) && (
              <Box>
                <Typography variant="subtitle2">Tiêu chí bác bỏ nghi vấn</Typography>
                <Box component="ul" sx={{ mt: 0.5, mb: 0, pl: 3 }}>
                  {findings.flatMap((item) => item.rejection_criteria ?? []).filter((criterion, index, all) =>
                    all.indexOf(criterion) === index
                  ).map((criterion, index) => (
                    <li key={`${index}-${criterion}`}>
                      <Typography variant="body2" color="text.secondary">{criterion}</Typography>
                    </li>
                  ))}
                </Box>
              </Box>
            )}
          </Box>
        )}
        {findings.some((item) => item.evidence) && (
          <Box component="details" sx={{ mt: 2 }}>
            <Box component="summary" sx={{ cursor: 'pointer', fontWeight: 600 }}>
              Xem bằng chứng yêu cầu / phản hồi đã ẩn thông tin nhạy cảm
            </Box>
            {findings.filter((item) => item.evidence).map((item, index) => (
              <Box key={`${item.test_case}-${index}`} component="pre" sx={technicalEvidenceStyle}>
                {JSON.stringify(item.evidence, null, 2)}
              </Box>
            ))}
          </Box>
        )}
        <Typography variant="subtitle2" sx={{ mt: 2 }}>Khuyến nghị khắc phục</Typography>
        {findings.map((item, index) => (
          <Box key={`${item.test_case}-recommendation-${index}`} sx={{ mb: 1.5 }}>
            {item.remediation && (
              <Box sx={{ mt: 1, p: 1.5, border: '1px solid #334155', borderRadius: 1 }}>
                <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5 }}>
                  {localizeReportText(item.remediation.root_cause)}
                </Typography>
                <Box component="ul" sx={{ mt: 0.75, mb: 0, pl: 3 }}>
                  {(item.remediation.actions ?? []).map((action, actionIndex) => (
                    <li key={`${actionIndex}-${action}`}>
                      <Typography variant="body2">{localizeReportText(action)}</Typography>
                    </li>
                  ))}
                </Box>
                <Typography variant="subtitle2" sx={{ mt: 1 }}>
                  Kiểm thử lại
                </Typography>
                <Box component="ul" sx={{ mt: 0.5, mb: 0, pl: 3 }}>
                  {(item.remediation.retest_steps ?? []).map((step, stepIndex) => (
                    <li key={`${stepIndex}-${step}`}>
                      <Typography variant="body2">{localizeReportText(step)}</Typography>
                    </li>
                  ))}
                </Box>
                <Typography color="text.secondary" variant="caption" display="block" sx={{ mt: 1 }}>
                  Mức ưu tiên xử lý: {localizeReportPriority(item.remediation.suggested_priority)}.{' '}
                  {localizeReportText(item.remediation.limitation)}
                </Typography>
              </Box>
            )}
            {!item.remediation && item.recommendation && (
              <Typography variant="body2">
                {localizeReportText(item.recommendation)}
              </Typography>
            )}
          </Box>
        ))}
        {findings.some((item) => item.remediation?.note) && (
          <Typography color="text.secondary" variant="caption" display="block" sx={{ mt: 1 }}>
            Lưu ý chung: {localizeReportText(findings.find((item) => item.remediation?.note)?.remediation.note)}
          </Typography>
        )}
        {target && (
          <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 2 }}>
            Hệ thống được kiểm tra: {target}
          </Typography>
        )}
        <Box component="button" type="button" onClick={onClose} sx={reportButtonStyle}>
          Đóng chi tiết
        </Box>
      </CardContent>
    </Card>
  )
}

const technicalEvidenceStyle = {
  mt: 1,
  p: 1.5,
  borderRadius: 1,
  backgroundColor: '#0B1120',
  color: '#CBD5E1',
  whiteSpace: 'pre-wrap',
  overflowWrap: 'anywhere',
  fontSize: '0.8rem',
}

const reportButtonStyle = {
  mt: 2,
  px: 1.5,
  py: 0.75,
  border: '1px solid #475569',
  borderRadius: 1,
  color: 'inherit',
  backgroundColor: 'transparent',
  cursor: 'pointer',
  font: 'inherit',
  '&:focus-visible': { outline: '2px solid #38BDF8', outlineOffset: 2 },
}

export function FindingGroups({ findings, onSelect, onCollapse, selectedFinding }) {
  if (findings.length === 0) {
    return (
      <Alert severity="info" sx={{ mt: 2 }}>
        Không ghi nhận vấn đề nào trong lượt quét này.
      </Alert>
    )
  }

  const groups = new Map()
  findings.forEach((finding, index) => {
    const name = finding.name || 'Other security finding'
    if (!groups.has(name)) groups.set(name, [])
    groups.get(name).push({ finding, index })
  })

  return (
    <Box sx={{ mt: 2 }}>
      {[...groups.entries()].map(([name, entries]) => {
        const statuses = [...new Set(entries.map(({ finding }) => finding.status))]
        const groupStatus = statuses.length > 1
          ? 'Nhiều trạng thái'
          : statuses[0] === 'confirmed'
            ? 'Đã xác nhận'
            : statuses[0] === 'potential'
              ? 'Lỗ hổng tiềm ẩn'
              : 'Chưa đủ thông tin'
        const endpoints = new Set(entries.map(({ finding }) => `${finding.method} ${finding.endpoint}`))
        const assessedSeverity = entries
          .map(({ finding }) => finding.severity)
          .find((severity) => typeof severity === 'string' && severity.trim())

        return (
          <Box
            component="details"
            key={name}
            onToggle={(event) => {
              if (event.currentTarget.open) {
                Array.from(event.currentTarget.parentElement?.children ?? [])
                  .filter((sibling) =>
                    sibling !== event.currentTarget &&
                    sibling.tagName === 'DETAILS',
                  )
                  .forEach((sibling) => {
                    sibling.open = false
                  })
                if (selectedFinding && selectedFinding.name !== name) {
                  onCollapse?.(selectedFinding.name)
                }
              } else if (selectedFinding?.name === name) {
                onCollapse?.(name)
              }
            }}
            sx={{ mb: 1, border: '1px solid #334155', borderRadius: 1, px: 1.5, py: 1 }}
          >
            <Box
              component="summary"
              sx={{ cursor: 'pointer', '&:focus-visible': { outline: '2px solid #38BDF8' } }}
            >
              <Box sx={{ display: 'inline-flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                <Typography component="span" variant="subtitle1" sx={{ fontWeight: 600 }}>{localizeReportText(name)}</Typography>
                <Chip
                  label={groupStatus}
                  size="small"
                  color={statuses.includes('confirmed') ? 'error' : 'warning'}
                  variant="outlined"
                />
                {assessedSeverity && <Chip label={localizeReportPriority(assessedSeverity)} size="small" variant="outlined" />}
                <Typography component="span" variant="body2" color="text.secondary">
                  {endpoints.size} Endpoint {statuses.length === 1 && statuses[0] === 'confirmed' ? 'bị ảnh hưởng' : statuses.length === 1 && statuses[0] === 'potential' ? 'có lỗ hổng tiềm ẩn' : 'chưa đủ bằng chứng đánh giá'}
                </Typography>
              </Box>
              <Typography display="block" variant="body2" color="text.secondary" sx={{ mt: 0.75 }}>
                {findingDescription(name)}
              </Typography>
            </Box>
            <Box sx={{ display: 'grid', gap: 0.75, mt: 1.5 }}>
              {entries.map(({ finding, index }) => (
                <Box
                  component="button"
                  type="button"
                  key={finding.finding_id ?? `${finding.method}-${finding.endpoint}-${finding.test_case}-${index}`}
                  onClick={() => onSelect(finding)}
                  sx={{
                    ...reportButtonStyle,
                    mt: 0,
                    textAlign: 'left',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 1,
                  }}
                >
                  <span>{finding.method} {finding.endpoint}</span>
                  <Chip
                    label={finding.status === 'confirmed' ? 'Đã xác nhận' : finding.status === 'potential' ? 'Lỗ hổng tiềm ẩn' : finding.status === 'not_detected' ? 'Không phát hiện lỗ hổng trong phạm vi kiểm thử' : 'Chưa đủ thông tin'}
                    size="small"
                    color={finding.status === 'confirmed' ? 'error' : 'warning'}
                  />
                </Box>
              ))}
            </Box>
          </Box>
        )
      })}
    </Box>
  )
}

export function ReportOverview({
  summary,
  target,
  findings,
  fileDiscoveryError,
  endpointModuleAssessments,
}) {
  const limitations = Array.isArray(summary.coverage_limitations)
    ? summary.coverage_limitations
    : []
  const discovered =
    summary.security_discovered_endpoint_count ??
    summary.discovered_endpoints ??
    summary.total_endpoints
  const tested =
    summary.security_actually_tested_endpoint_count ??
    summary.tested_endpoints
  const endpointCoverage = getEndpointCoveragePresentation(
    summary,
    endpointModuleAssessments,
  )
  const inconclusiveCount =
    summary.inconclusive_findings ?? summary.inconclusive_tests ?? 0
  const confirmed = summary.confirmed_findings ??
    findings.filter((item) => item.status === 'confirmed').length
  const potential = summary.potential_findings ??
    findings.filter((item) => item.status === 'potential').length
  const detectedFindings = confirmed + potential
  const endpointCoverageIncomplete =
    typeof discovered === 'number' && typeof tested === 'number' && tested < discovered
  const discoveryErrors = Object.values(summary.discovery_errors ?? {}).filter(
    (message) => typeof message === 'string' && message,
  )
  const shortLimitation =
    limitations[0] ?? discoveryErrors[0] ?? fileDiscoveryError
  const moduleCoverageAvailable =
    typeof summary.security_module_coverage_complete === 'boolean'
  const incomplete = moduleCoverageAvailable
    ? !summary.security_module_coverage_complete ||
      summary.overall_conclusion?.code === 'scan_failed' ||
      summary.overall_conclusion?.code === 'scan_cancelled' ||
      summary.scan_status === 'failed' ||
      summary.scan_status === 'cancelled' ||
      discoveryErrors.length > 0 ||
      Boolean(fileDiscoveryError)
    : summary.coverage_complete === false ||
      summary.overall_conclusion?.code === 'scan_failed' ||
      summary.overall_conclusion?.code === 'scan_cancelled' ||
      summary.scan_status === 'failed' ||
      summary.scan_status === 'cancelled' ||
      limitations.length > 0 ||
      endpointCoverageIncomplete ||
      discoveryErrors.length > 0 ||
      Boolean(fileDiscoveryError)
  const conclusion = summary.overall_conclusion
  const conclusionLabels = {
    vulnerabilities_confirmed: 'Đã phát hiện vấn đề',
    potential_vulnerabilities_found: 'Đã phát hiện vấn đề',
    scan_failed: 'Lượt quét gặp lỗi',
    scan_cancelled: 'Lượt quét đã dừng',
    inconclusive: 'Chưa đủ dữ liệu',
    no_vulnerabilities_detected_in_tested_scope:
      'Chưa thấy vấn đề',
  }
  const conclusionSeverity =
    conclusion?.code === 'scan_failed'
      ? 'error'
      : detectedFindings > 0 || incomplete
        ? 'warning'
        : conclusion?.code === 'no_vulnerabilities_detected_in_tested_scope'
          ? 'success'
          : 'info'
  const conclusionText = {
    vulnerabilities_confirmed:
      `Đã ghi nhận ${detectedFindings} vấn đề trong phép thử. Xem danh sách bên dưới.`,
    potential_vulnerabilities_found:
      `Đã ghi nhận ${detectedFindings} vấn đề trong phép thử. Xem danh sách bên dưới.`,
    scan_failed:
      'Lượt quét gặp lỗi giữa chừng nên kết quả chưa đầy đủ.',
    scan_cancelled:
      'Lượt quét đã dừng trước khi xong.',
    inconclusive:
      'Phần đã quét chưa thấy vấn đề. Còn phần chưa quét thì chưa thể kết luận.',
    no_vulnerabilities_detected_in_tested_scope:
      'Chưa thấy vấn đề ở phần đã quét. Phần chưa quét thì chưa thể kết luận.',
  }[conclusion?.code] ?? localizeReportText(conclusion?.message) ??
    'Xem danh sách kết quả bên dưới.'

  return (
    <Box>
      <Alert severity={conclusionSeverity} sx={{ mb: 2 }}>
        <Typography variant="subtitle1" sx={{ fontWeight: 700 }}>
          {conclusionLabels[conclusion?.code] ??
            (incomplete ? 'Chưa đủ thông tin để kết luận' : 'Tóm tắt kết quả')}
        </Typography>
        <Typography variant="body2">{conclusionText}</Typography>
      </Alert>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>
        Mục tiêu quét: {target || 'Chưa có thông tin'}.
        {' '}Phạm vi: {localizeReportText(summary.scope ?? 'Chưa có thông tin.')}
      </Typography>
      <Box sx={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(175px, 1fr))', gap: 2, mt: 2 }}>
        <Card variant="outlined" aria-label="Phát hiện vấn đề">
          <CardContent sx={{ p: 1.5, '&:last-child': { pb: 1.5 } }}>
            <Typography color="text.secondary" variant="body2">Phát hiện vấn đề</Typography>
            <Typography variant="h5">{detectedFindings}</Typography>
          </CardContent>
        </Card>
        <Card variant="outlined" aria-label="Phạm vi Endpoint">
          <CardContent sx={{ p: 1.5, '&:last-child': { pb: 1.5 } }}>
            <Typography color="text.secondary" variant="body2">
              {endpointCoverage.comparable
                ? 'Endpoint đã kiểm thử / đủ điều kiện'
                : 'Phạm vi Endpoint'}
            </Typography>
            {endpointCoverage.comparable ? (
              <Typography variant="h5">
                {endpointCoverage.tested} / {endpointCoverage.eligible}
              </Typography>
            ) : (
              <Box sx={{ display: 'flex', gap: 2, mt: 0.25 }}>
                <Typography variant="body2">
                  Đã kiểm thử: <strong>{endpointCoverage.tested}</strong>
                </Typography>
                <Typography variant="body2">
                  Đủ điều kiện: <strong>{endpointCoverage.eligible}</strong>
                </Typography>
              </Box>
            )}
          </CardContent>
        </Card>
      </Box>
      <Typography variant="body2" color="text.secondary" sx={{ mt: 1.5 }}>
        Chưa đủ bằng chứng: {inconclusiveCount} trường hợp.
        {shortLimitation && (
          <> Giới hạn kiểm thử: {localizeReportText(shortLimitation)}
            {limitations.length > 1 ? `; còn ${limitations.length - 1} giới hạn khác trong Thống kê phạm vi quét.` : ''}
          </>
        )}
      </Typography>
    </Box>
  )
}

function ExecutiveSummary({ summary }) {
  const metrics = [
    ['Discovery candidate records', summary.discovery_candidate_count ?? summary.discovery_inventory_records ?? summary.discovery_inventory_endpoints ?? 0],
    ['Unique Discovery identities', summary.unique_discovery_endpoints ?? 0],
    ['API đã xác minh', summary.verified_api_endpoint_count ?? 0],
    ['Endpoint được chọn cho JWT', summary.selected_endpoints ?? 0],
    ['Endpoint đã gửi yêu cầu kiểm tra', summary.attempted_endpoints ?? 0],
    ['Tổng request từ module bảo mật', summary.security_module_request_count ?? 0],
    ['Endpoint đã kiểm tra JWT', summary.jwt_actually_tested_endpoints ?? summary.tested_endpoints ?? 0],
    ['Endpoint bị bỏ qua khi tìm kiếm', summary.discovery_skipped_endpoints ?? 0],
    ['Endpoint mới kiểm tra một phần', summary.partially_tested_endpoints ?? 0],
    ['Endpoint chưa đủ thông tin', summary.inconclusive_endpoints ?? 0],
    ['Endpoint chưa kiểm tra / bị bỏ qua', summary.untested_endpoints ?? 0],
    ['Phép thử đã thực hiện', summary.test_cases_attempted ?? 0],
    ['Request kiểm tra JWT đã gửi', summary.request_count ?? 0],
    ['BOLA baseline requests', summary.bola_baseline_request_count ?? 0],
    ['BOLA detail requests', `${summary.bola_detail_request_count ?? 0} / ${summary.bola_configured_detail_request_budget ?? 10}`],
    ['BOLA tổng request thực tế', summary.bola_total_request_count ?? 0],
    ['BOLA detail candidate chưa kiểm tra', summary.bola_detail_candidates_not_tested ?? 0],
    ['BOLA candidate thiếu phiên xác thực', summary.bola_detail_candidates_not_tested_without_auth ?? 0],
    ['BOLA candidate thiếu baseline khả dụng', summary.bola_detail_candidates_not_tested_without_baseline ?? 0],
    ['BOLA collection đạt giới hạn 100 candidate', summary.bola_detail_candidate_cap_endpoints ?? 0],
    ['Không phát hiện vấn đề trong phép thử', summary.not_detected_test_cases ?? 0],
    ['Phép thử xác nhận có vấn đề', summary.confirmed_test_cases ?? 0],
    ['Phép thử cần kiểm tra lại', summary.potential_test_cases ?? 0],
    ['Phép thử chưa đủ thông tin', summary.inconclusive_tests ?? 0],
    ['Phép thử gặp lỗi', summary.error_tests ?? 0],
    ['Phép thử bị bỏ qua', summary.skipped_tests ?? 0],
    ['Phép thử chưa được triển khai', summary.not_implemented_test_cases ?? 0],
  ]

  return (
    <Box sx={{ mt: 2 }}>
      {summary.failure_reason && (
        <Typography color="text.secondary" variant="body2" sx={{ mb: 1 }}>
          Lý do lỗi: {localizeReportText(summary.failure_reason)}
        </Typography>
      )}
      <Box sx={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(230px, 1fr))', columnGap: 2, rowGap: 0.5 }}>
        {metrics.map(([label, value]) => (
          <Box
            key={label}
            sx={{ display: 'flex', justifyContent: 'space-between', gap: 1, py: 0.4 }}
          >
            <Typography color="text.secondary" variant="body2" sx={{ minWidth: 0 }}>
              {label}
            </Typography>
            <Typography variant="body2" sx={{ fontWeight: 600, flexShrink: 0 }}>{value}</Typography>
          </Box>
        ))}
      </Box>
      <Typography color="text.secondary" variant="body2" sx={{ mt: 2 }}>
        Phạm vi: {localizeReportText(summary.scope ?? 'Not reported.')}
      </Typography>
      <Typography color="text.secondary" variant="body2">
        Số yêu cầu: {localizeReportText(summary.request_count_scope ?? 'Request scope not reported.')}
      </Typography>
      <Typography color="text.secondary" variant="body2">
        {localizeReportText(summary.test_case_count_note ?? 'Skipped and not-implemented cases are separate counts.')}
      </Typography>
      {summary.jwt_authentication_workflow && (
        <Box
          sx={{
            mt: 2,
            pt: 1,
            borderTop: '1px solid',
            borderColor: 'divider',
          }}
        >
          <Typography variant="subtitle2">Quy trình xác thực JWT</Typography>
          <Typography color="text.secondary" variant="body2">
            Tìm đường dẫn đăng nhập: {localizeReportText(summary.jwt_authentication_workflow.login_discovery_status)}.
            {' '}Đường dẫn được chọn: {summary.jwt_authentication_workflow.selected_login_route
              ? `${summary.jwt_authentication_workflow.selected_login_method} ${summary.jwt_authentication_workflow.selected_login_route}`
              : 'không có'}.
            {' '}Kết quả gửi yêu cầu: {localizeReportText(summary.jwt_authentication_workflow.login_attempt_status)}.
            {' '}Kết quả xác thực: {localizeReportText(summary.jwt_authentication_workflow.authentication_result)}.
            {' '}            Tìm thấy Token/phiên đăng nhập: {summary.jwt_authentication_workflow.token_or_session_detected ? 'có' : 'không'}.
          </Typography>
          {summary.jwt_authentication_workflow.selected_login_evidence_source?.length > 0 && (
            <Typography color="text.secondary" variant="body2">
              Nguồn bằng chứng: {summary.jwt_authentication_workflow.selected_login_evidence_source.join(', ')}
            </Typography>
          )}
          <Typography color="text.secondary" variant="body2">
            Phạm vi kiểm tra JWT: đủ điều kiện {summary.jwt_authentication_workflow.eligible_endpoints}, đã chọn{' '}
            {summary.jwt_authentication_workflow.selected_endpoints}, đã kiểm tra{' '}
            {summary.jwt_authentication_workflow.actually_tested_endpoints}; đã gửi{' '}
            {summary.jwt_authentication_workflow.request_count} yêu cầu.
          </Typography>
          {summary.jwt_authentication_workflow.login_attempts?.map((attempt, index) => (
            <Typography
              key={`${attempt.method}-${attempt.path}-${index}`}
              color="text.secondary"
              variant="body2"
            >
              {attempt.method} {attempt.path}: {localizeReportText(attempt.status)}
              {attempt.http_status ? ` (HTTP ${attempt.http_status})` : ''}
              {attempt.reason ? ` - ${localizeReportText(attempt.reason)}` : ''}
            </Typography>
          ))}
        </Box>
      )}
    </Box>
  )
}

const MemoizedReportOverview = memo(ReportOverview)
const MemoizedFindingGroups = memo(FindingGroups)
const MemoizedDiscoveryResultsTable = memo(DiscoveryResultsTable)
const MemoizedExecutiveSummary = memo(ExecutiveSummary)
const MemoizedEndpointAssessments = memo(EndpointAssessments)
const MemoizedEndpointModuleAssessments = memo(EndpointModuleAssessments)
const MemoizedRateLimitResults = memo(RateLimitResults)
const MemoizedBolaCorrelationResults = memo(BolaCorrelationResults)
const MemoizedGatewayBypassResults = memo(GatewayBypassResults)

function App() {
  const [target, setTarget] = useState(() =>
    typeof window === 'undefined'
      ? ''
      : window.localStorage.getItem('microscan-target') || '',
  )
  const [scanMode, setScanMode] = useState(() =>
    typeof window === 'undefined'
      ? 'standard'
      : window.localStorage.getItem('microscan-scan-mode') || 'standard',
  )
  const [selectedModules, setSelectedModules] = useState(() => {
    if (typeof window === 'undefined') {
      return { jwt_authentication: false, bola: false, rate_limit: false, gateway_bypass: false }
    }
    try {
      return {
        jwt_authentication: false,
        bola: false,
        rate_limit: false,
        gateway_bypass: false,
        ...JSON.parse(window.localStorage.getItem('microscan-selected-modules') || '{}'),
      }
    } catch {
      return { jwt_authentication: false, bola: false, rate_limit: false, gateway_bypass: false }
    }
  })
  const [jwtAllowlistText, setJwtAllowlistText] = useState(() =>
    typeof window === 'undefined'
      ? ''
      : window.localStorage.getItem('microscan-jwt-allowlist') || '',
  )
  const [jwtEndpointBudget, setJwtEndpointBudget] = useState(() =>
    getStoredNumber('microscan-jwt-endpoint-budget', 5, 1, 100),
  )
  const [bolaRequestBudget, setBolaRequestBudget] = useState(() =>
    getStoredNumber('microscan-bola-request-budget', 10, 1, 100),
  )
  const [fullBolaRequestBudget, setFullBolaRequestBudget] = useState(() =>
    getStoredNumber('microscan-full-bola-request-budget', 100, 1, 100),
  )
  const [rateLimitRequestBudget, setRateLimitRequestBudget] = useState(() =>
    getStoredNumber('microscan-rate-limit-request-budget', 20, 1, 1000),
  )
  const [gatewayBypassPortStart, setGatewayBypassPortStart] = useState('8000')
  const [gatewayBypassPortEnd, setGatewayBypassPortEnd] = useState('8100')
  const scanSessionRef = useRef(null)
  const selectedScanRef = useRef(null)
  const activeScanRef = useRef(null)
  const primaryScanRequestPendingRef = useRef(false)
  const scanRecordsRef = useRef(new Map())
  const scanWatchersRef = useRef(new Map())
  const scanHistoryRef = useRef([])
  const handledTerminalEventsRef = useRef(new Set())
  const pendingScanDetailsRef = useRef(new Set())
  const [searchQuery, setSearchQuery] = useState('')
  const [scanResults, setScanResults] = useState([])
  const [scanResultsTarget, setScanResultsTarget] = useState('')
  const [scanDiscoveryResults, setScanDiscoveryResults] = useState([])
  const [scanStages, setScanStages] = useState([])
  const [unscannedOrigins, setUnscannedOrigins] = useState([])
  const [selectedUnscannedOrigin, setSelectedUnscannedOrigin] = useState('')
  const [findings, setFindings] = useState([])
  const [endpointAssessments, setEndpointAssessments] = useState([])
  const [endpointModuleAssessments, setEndpointModuleAssessments] = useState([])
  const [rateLimitAssessments, setRateLimitAssessments] = useState([])
  const [bolaAssessments, setBolaAssessments] = useState([])
  const [bolaBaselines, setBolaBaselines] = useState([])
  const [bolaActiveTests, setBolaActiveTests] = useState([])
  const [gatewayBypass, setGatewayBypass] = useState({ status: 'not_run', services: [] })
  const [summary, setSummary] = useState({})
  const [selectedFinding, setSelectedFinding] = useState(null)
  const [scanCount, setScanCount] = useState(0)
  const [scanHistory, setScanHistory] = useState([])
  const [selectedScanId, setSelectedScanId] = useState('')
  const [reportDownloadError, setReportDownloadError] = useState('')
  const [reportEmailError, setReportEmailError] = useState('')
  const [reportEmailSuccess, setReportEmailSuccess] = useState('')
  const [reportEmailSending, setReportEmailSending] = useState(false)
  const [reportEmailDialogOpen, setReportEmailDialogOpen] = useState(false)
  const [reportEmailRecipients, setReportEmailRecipients] = useState('')
  const [activePage, setActivePage] = useState('Dashboard')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [selectedWordlist, setSelectedWordlist] = useState(getStoredWordlist)
  const [useCustomWordlist, setUseCustomWordlist] = useState(false)
  const [customWordlist, setCustomWordlist] = useState('')
  const [wordlists, setWordlists] = useState([])
  const [wordlistLoading, setWordlistLoading] = useState(false)
  const [wordlistError, setWordlistError] = useState('')
  const [fileWordlistLimit, setFileWordlistLimit] = useState(() =>
    getStoredNumber('microscan-file-wordlist-limit', 100, 1, 1000),
  )
  const [kiterunnerLimit, setKiterunnerLimit] = useState(() =>
    getStoredKiterunnerLimit(),
  )
  const [requestsPerSecond, setRequestsPerSecond] = useState(2)
  const [fileTimeout, setFileTimeout] = useState(5)
  const [fileConcurrency, setFileConcurrency] = useState(2)
  const [verifyEndpoints, setVerifyEndpoints] = useState(false)
  const [includeKiterunner, setIncludeKiterunner] = useState(false)
  const [fileDiscoveryResults, setFileDiscoveryResults] = useState([])
  const [fileDiscoverySummary, setFileDiscoverySummary] = useState({})
  const [fileDiscoveryError, setFileDiscoveryError] = useState('')
  const [fileDiscoveryLoading, setFileDiscoveryLoading] = useState(false)
  const [sourceFilter, setSourceFilter] = useState('all')
  const [verificationFilter, setVerificationFilter] = useState('all')
  const [discoveryCategoryFilter, setDiscoveryCategoryFilter] = useState('actionable')
  const [apiMapCategory, setApiMapCategory] = useState('actionable')
  const [statusFilter, setStatusFilter] = useState('')

  const scanReportSetters = useMemo(() => ({
    setSelectedScanId,
    setScanResults,
    setScanResultsTarget,
    setScanDiscoveryResults,
    setFileDiscoveryResults,
    setFileDiscoverySummary,
    setFileDiscoveryError,
    setScanStages,
    setUnscannedOrigins,
    setSelectedUnscannedOrigin,
    setFindings,
    setSelectedFinding,
    setEndpointAssessments,
    setEndpointModuleAssessments,
    setRateLimitAssessments,
    setBolaAssessments,
    setBolaBaselines,
    setBolaActiveTests,
    setGatewayBypass,
    setSummary,
    setLoading,
    setError,
  }), [])

  const refreshWordlists = useCallback(async () => {
    try {
      const response = await fetch(`${apiBaseUrl}/file-discovery/wordlists`)
      const payload = await response.json()
      if (!response.ok) {
        throw new Error(payload?.detail || `HTTP ${response.status}`)
      }
      const available = Array.isArray(payload.wordlists) ? payload.wordlists : []
      setWordlistError('')
      setWordlists(available)
      setSelectedWordlist((current) => {
        if (available.some((item) => item.id === current)) {
          return current
        }
        return available.some((item) => item.id === payload.default)
          ? payload.default
          : available[0]?.id || defaultWordlistFile
      })
    } catch (caughtError) {
      setWordlistError(localizeErrorText(caughtError.message) || 'Không tải được danh sách đường dẫn.')
    } finally {
      setWordlistLoading(false)
    }
  }, [])

  useEffect(() => {
    window.localStorage.setItem('microscan-wordlist', selectedWordlist)
  }, [selectedWordlist])

  useEffect(() => {
    window.localStorage.setItem('microscan-file-wordlist-limit', String(fileWordlistLimit))
  }, [fileWordlistLimit])

  useEffect(() => {
    window.localStorage.setItem('microscan-kiterunner-limit-v3', String(kiterunnerLimit))
  }, [kiterunnerLimit])

  useEffect(() => {
    window.localStorage.setItem('microscan-jwt-allowlist', jwtAllowlistText)
  }, [jwtAllowlistText])

  useEffect(() => {
    window.localStorage.setItem('microscan-jwt-endpoint-budget', String(jwtEndpointBudget))
  }, [jwtEndpointBudget])

  useEffect(() => {
    window.localStorage.setItem('microscan-bola-request-budget', String(bolaRequestBudget))
  }, [bolaRequestBudget])

  useEffect(() => {
    window.localStorage.setItem(
      'microscan-full-bola-request-budget',
      String(fullBolaRequestBudget),
    )
  }, [fullBolaRequestBudget])

  useEffect(() => {
    window.localStorage.setItem(
      'microscan-rate-limit-request-budget',
      String(rateLimitRequestBudget),
    )
  }, [rateLimitRequestBudget])

  useEffect(() => {
    window.localStorage.setItem('microscan-target', target)
  }, [target])

  useEffect(() => {
    window.localStorage.setItem('microscan-scan-mode', scanMode)
  }, [scanMode])

  useEffect(() => {
    window.localStorage.setItem('microscan-selected-modules', JSON.stringify(selectedModules))
  }, [selectedModules])

  useEffect(() => {
    if (selectedFinding) {
      document.getElementById('finding-detail')?.scrollIntoView({ block: 'nearest' })
    }
  }, [selectedFinding])

  useEffect(() => {
    window.scrollTo({ top: 0, left: 0, behavior: 'auto' })
  }, [activePage])

  const clearSelectedScan = useCallback(() => {
    selectedScanRef.current = null
    activeScanRef.current = null
    setSelectedScanId('')
    setScanResults([])
    setScanResultsTarget('')
    setScanDiscoveryResults([])
    setFileDiscoveryResults([])
    setFileDiscoverySummary({})
    setFileDiscoveryError('')
    setScanStages([])
    setUnscannedOrigins([])
    setSelectedUnscannedOrigin('')
    setFindings([])
    setSelectedFinding(null)
    setEndpointAssessments([])
    setEndpointModuleAssessments([])
    setRateLimitAssessments([])
    setBolaAssessments([])
    setBolaBaselines([])
    setBolaActiveTests([])
    setGatewayBypass({ status: 'not_run', services: [] })
    setSummary({})
    setLoading(false)
  }, [])

  const updateScanHistoryRecord = useCallback((record, updateVisibleHistory = true) => {
    scanRecordsRef.current.set(record.scan_id, record)
    if (updateVisibleHistory) {
      const next = scanHistoryRef.current.filter((item) => item.scan_id !== record.scan_id)
      next.push(record)
      next.sort((left, right) => right.created_at.localeCompare(left.created_at))
      if (scanHistoryChanged(scanHistoryRef.current, next)) {
        scanHistoryRef.current = next
        setScanHistory(next)
      }
    }
    setScanCount((current) =>
      current === scanRecordsRef.current.size ? current : scanRecordsRef.current.size,
    )
  }, [])

  const handleScanEvent = useCallback((event, newScan = false) => {
    if (event.session_id) {
      if (scanSessionRef.current && scanSessionRef.current !== event.session_id) {
        if (event.type !== 'started') return
        scanWatchersRef.current.forEach((controller) => controller.abort())
        scanWatchersRef.current.clear()
        scanRecordsRef.current.clear()
        scanHistoryRef.current = []
        handledTerminalEventsRef.current.clear()
        setScanHistory([])
        setScanCount(0)
        clearSelectedScan()
      }
      scanSessionRef.current = event.session_id
    }

    if (event.type === 'started') {
      const existing = scanRecordsRef.current.get(event.scan_id) ?? {}
      const record = {
        ...existing,
        scan_id: event.scan_id,
        session_id: event.session_id,
        target: event.target ?? existing.target ?? '',
        status: 'running',
        created_at: existing.created_at ?? new Date().toISOString(),
        updated_at: new Date().toISOString(),
        stages: existing.stages ?? [],
      }
      updateScanHistoryRecord(record)
      selectedScanRef.current = event.scan_id
      activeScanRef.current = event.scan_id
      setSelectedScanId(event.scan_id)
      applyScanRecord(record, scanReportSetters)
      return
    }

    const existing = scanRecordsRef.current.get(event.scan_id)
    if (!existing) return
    if (event.type === 'progress') {
      const record = {
        ...existing,
        updated_at: new Date().toISOString(),
        stages: mergeScanStage(existing.stages ?? [], event),
      }
      updateScanHistoryRecord(record, false)
      if (selectedScanRef.current === event.scan_id) {
        setScanStages(record.stages)
      }
      return
    }

    if (event.type === 'complete') {
      const status = event.payload?.summary?.scan_status === 'cancelled'
        ? 'cancelled'
        : event.status_code === 200 ? 'completed' : 'failed'
      const record = {
        ...existing,
        status,
        status_code: event.status_code,
        updated_at: new Date().toISOString(),
        report: event.payload,
        stages: event.payload?.discovery_stages ?? existing.stages ?? [],
      }
      updateScanHistoryRecord(record)
      handledTerminalEventsRef.current.add(event.scan_id)
      if (activeScanRef.current === event.scan_id) activeScanRef.current = null
      if (selectedScanRef.current === event.scan_id) {
        applyScanRecord(record, scanReportSetters)
      }
      if (shouldNavigateToReport(event.type, newScan)) setActivePage('Reports')
      if (status === 'failed') {
        setError(localizeErrorText(event.payload?.detail || `HTTP ${event.status_code}`))
      }
      return
    }

    if (event.type === 'error') {
      const record = {
        ...existing,
        status: 'failed',
        status_code: event.status_code,
        error: event.detail,
        updated_at: new Date().toISOString(),
      }
      updateScanHistoryRecord(record)
      handledTerminalEventsRef.current.add(event.scan_id)
      if (activeScanRef.current === event.scan_id) activeScanRef.current = null
      if (selectedScanRef.current === event.scan_id) {
        applyScanRecord(record, scanReportSetters)
      }
      if (shouldNavigateToReport(event.type, newScan)) setActivePage('Reports')
    }
  }, [clearSelectedScan, scanReportSetters, updateScanHistoryRecord])

  const connectToScan = useCallback(async (scanId) => {
    if (!shouldConnectToScanEvents(
      scanId,
      primaryScanRequestPendingRef.current,
      scanWatchersRef.current,
    )) return
    const controller = new AbortController()
    scanWatchersRef.current.set(scanId, controller)
    try {
      const response = await fetch(
        `${apiBaseUrl}/scans/${encodeURIComponent(scanId)}/events`,
        { signal: controller.signal },
      )
      if (!response.ok) {
        const payload = await response.json().catch(() => null)
        throw new Error(payload?.detail || `HTTP ${response.status}`)
      }
      await consumeScanEvents(response, (event) => handleScanEvent(event))
    } catch (caughtError) {
      if (caughtError.name !== 'AbortError' && selectedScanRef.current === scanId) {
        setError(localizeErrorText(caughtError.message) || 'Không thể khôi phục tiến trình scan.')
      }
    } finally {
      if (scanWatchersRef.current.get(scanId) === controller) {
        scanWatchersRef.current.delete(scanId)
      }
    }
  }, [handleScanEvent])

  const selectScan = useCallback(async (scanId, navigate = false) => {
    if (!scanId || pendingScanDetailsRef.current.has(scanId)) return
    pendingScanDetailsRef.current.add(scanId)
    selectedScanRef.current = scanId
    setSelectedScanId(scanId)
    try {
      const response = await fetch(`${apiBaseUrl}/scans/${encodeURIComponent(scanId)}`)
      const record = await response.json()
      if (!response.ok) throw new Error(record?.detail || `HTTP ${response.status}`)
      if (
        record.session_id !== scanSessionRef.current
        || selectedScanRef.current !== scanId
      ) return
      updateScanHistoryRecord({
        ...scanRecordsRef.current.get(scanId),
        ...record,
      })
      if (record.status === 'running') {
        activeScanRef.current = scanId
      } else {
        handledTerminalEventsRef.current.add(scanId)
      }
      applyScanRecord(record, scanReportSetters)
      if (navigate) setActivePage('Reports')
      if (record.status === 'running') connectToScan(scanId)
    } catch (caughtError) {
      setError(localizeErrorText(caughtError.message) || 'Không thể tải báo cáo scan.')
    } finally {
      pendingScanDetailsRef.current.delete(scanId)
    }
  }, [connectToScan, scanReportSetters, updateScanHistoryRecord])

  useEffect(() => {
    let active = true
    let sessionInitialized = false
    const scanWatchers = scanWatchersRef.current

    const refreshScanHistory = async () => {
      try {
        const response = await fetch(`${apiBaseUrl}/scans?include_stages=false`)
        const payload = await response.json()
        if (!response.ok) throw new Error(payload?.detail || `HTTP ${response.status}`)
        if (!active) return

        const sessionChanged = scanSessionRef.current !== null
          && scanSessionRef.current !== payload.session_id
        if (sessionChanged) {
          scanWatchersRef.current.forEach((controller) => controller.abort())
          scanWatchersRef.current.clear()
          clearSelectedScan()
          selectedScanRef.current = null
          activeScanRef.current = null
          scanHistoryRef.current = []
          handledTerminalEventsRef.current.clear()
          setScanHistory([])
          sessionInitialized = false
        }
        scanSessionRef.current = payload.session_id
        const scans = Array.isArray(payload.scans) ? payload.scans : []
        const historyRecords = mergeScanHistorySnapshots(scans, scanRecordsRef.current)
        scanRecordsRef.current = new Map(
          historyRecords.map((record) => [record.scan_id, record]),
        )
        if (scanHistoryChanged(scanHistoryRef.current, historyRecords)) {
          scanHistoryRef.current = historyRecords
          setScanHistory(historyRecords)
        }
        setScanCount((current) =>
          current === scans.length ? current : scans.length,
        )
        setError('')

        if (
          !sessionInitialized
          || (selectedScanRef.current && !scanRecordsRef.current.has(selectedScanRef.current))
          || (!selectedScanRef.current && scans.length > 0)
        ) {
          sessionInitialized = true
          if (scans[0]) {
            const latestId = scans[0].scan_id
            const latestAlreadyLoaded = selectedScanRef.current === latestId
              && Boolean(scanRecordsRef.current.get(latestId)?.report)
            const latestIsPrimaryStream = primaryScanRequestPendingRef.current
              && scans[0].status === 'running'
            if (!latestAlreadyLoaded && !latestIsPrimaryStream) {
              await selectScan(latestId, true)
            }
          } else {
            clearSelectedScan()
          }
        } else if (selectedScanRef.current) {
          const selected = scanRecordsRef.current.get(selectedScanRef.current)
          if (selected?.status === 'running') {
            connectToScan(selected.scan_id)
          } else if (shouldRecoverScanReport(
            selected,
            selectedScanRef.current,
            handledTerminalEventsRef.current.has(selectedScanRef.current),
          )) {
            selectScan(selected.scan_id, true)
          }
        }
      } catch (caughtError) {
        if (active) {
          setError(localizeErrorText(caughtError.message) || 'Không thể tải lịch sử scan.')
        }
      }
    }

    refreshScanHistory()
    const interval = window.setInterval(refreshScanHistory, 3000)
    return () => {
      active = false
      window.clearInterval(interval)
      scanWatchers.forEach((controller) => controller.abort())
      scanWatchers.clear()
    }
  }, [clearSelectedScan, connectToScan, selectScan])

  const navigateToPage = (page) => {
    setActivePage(page)
    if (page === 'Settings') {
      setWordlistLoading(true)
      setWordlistError('')
      refreshWordlists()
    }
  }

  const toggleSelectedFinding = useCallback((finding) => {
    setSelectedFinding((current) =>
      current?.method === finding.method &&
      current?.endpoint === finding.endpoint &&
      current?.name === finding.name &&
      current?.test_case === finding.test_case
        ? null
        : finding,
    )
  }, [])

  const collapseFindingGroup = useCallback((name) => {
    setSelectedFinding((current) => current?.name === name ? null : current)
  }, [])

  const selectedWordlistInfo = wordlists.find((item) => item.id === selectedWordlist)
  const selectedWordlistLineCount = selectedWordlistInfo?.line_count ?? 0
  const fileWordlistLimitMax = selectedWordlistLineCount
    ? Math.min(1000, selectedWordlistLineCount)
    : 1000
  const kiterunnerLimitMax = selectedWordlistLineCount
    ? selectedWordlistLineCount
    : 500000
  const effectiveFileWordlistLimit = Math.min(fileWordlistLimit, fileWordlistLimitMax)
  const effectiveKiterunnerLimit = Math.min(kiterunnerLimit, kiterunnerLimitMax)

  const endpointSummary = useMemo(() => {
    const discovered = scanResults.filter((item) => item.discovered !== false)
    const total = discovered.length
    const auth = discovered.filter((item) => item.classification === 'authentication').length
    const resource = discovered.filter((item) => item.classification === 'resource_by_id' || item.classification === 'resource_collection').length
    return { total, auth, resource }
  }, [scanResults])

  const runScan = async (targetOverride = null) => {
    const scanTarget = targetOverride || target.trim()
    const isFollowupScan = Boolean(targetOverride)
    if (!scanTarget) {
      setError('Hãy nhập URL HTTP(S) hợp lệ, ví dụ https://api.example.com.')
      return
    }
    if (
      !isFollowupScan
      && scanMode === 'standard'
      && selectedModules.gateway_bypass
      && Boolean(gatewayBypassPortStart.trim()) !== Boolean(gatewayBypassPortEnd.trim())
    ) {
      setError('Hãy nhập cả cổng bắt đầu và cổng kết thúc, hoặc để trống cả hai để dùng khoảng mặc định.')
      return
    }
    let jwtAllowlist = null
    if (selectedModules.jwt_authentication && jwtAllowlistText.trim()) {
      try {
        jwtAllowlist = JSON.parse(jwtAllowlistText)
        if (!Array.isArray(jwtAllowlist)) {
          throw new Error('Danh sách Endpoint JWT phải là một mảng JSON.')
        }
        const invalid = jwtAllowlist.find((entry) =>
          !entry
          || typeof entry !== 'object'
          || !String(entry.path || '').startsWith('/')
          || !['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].includes(
            String(entry.method || 'GET').toUpperCase(),
          ),
        )
        if (invalid) {
          throw new Error('Mỗi mục trong danh sách JWT phải dùng phương thức HTTP được hỗ trợ và bắt đầu bằng /.')
        }
      } catch (caughtError) {
        setError(localizeErrorText(caughtError.message) || 'Danh sách Endpoint JWT không phải JSON hợp lệ.')
        return
      }
    }

    setLoading(true)
    setError('')
    setScanStages([])
    let scanId = null
    primaryScanRequestPendingRef.current = true

    try {
      const scanParams = new URLSearchParams({
        target: scanTarget,
        num: '200',
        kiterunner_limit: String(effectiveKiterunnerLimit),
        auto_jwt_local_lab: String(
          selectedModules.jwt_authentication || selectedModules.bola,
        ),
        scan_mode: scanMode,
        stream: 'true',
        jwt_testing: String(selectedModules.jwt_authentication),
        bola_testing: String(selectedModules.bola),
        rate_limit_testing: String(selectedModules.rate_limit),
        gateway_bypass_testing: String(selectedModules.gateway_bypass),
      })
      scanParams.set('wordlist_name', selectedWordlist)
      scanParams.set('wordlist_limit', String(effectiveFileWordlistLimit))
      if (jwtAllowlist) {
        scanParams.set('jwt_allowlist', JSON.stringify(jwtAllowlist))
      }
      scanParams.set('jwt_endpoint_budget', String(jwtEndpointBudget))
      scanParams.set(
        'bola_request_budget',
        String(scanMode === 'full' ? fullBolaRequestBudget : bolaRequestBudget),
      )
      scanParams.set('rate_limit_request_budget', String(rateLimitRequestBudget))
      if (
        !isFollowupScan
        && selectedModules.gateway_bypass
        && gatewayBypassPortStart.trim()
        && gatewayBypassPortEnd.trim()
      ) {
        scanParams.set('gateway_bypass_port_start', gatewayBypassPortStart.trim())
        scanParams.set('gateway_bypass_port_end', gatewayBypassPortEnd.trim())
      }
      const response = await fetch(
        `${apiBaseUrl}/scan?${scanParams.toString()}`,
      )

      if (!response.ok) {
        const payload = await response.json().catch(() => null)
        throw new Error(payload?.detail || `HTTP ${response.status}`)
      }

      let completed = null
      let streamError = null
      await consumeScanEvents(response, (event) => {
        if (event.type === 'started') scanId = event.scan_id
        handleScanEvent(event, true)
        if (event.type === 'complete') completed = event
        if (event.type === 'error') {
          streamError = new Error(event.detail || `HTTP ${event.status_code}`)
        }
      })
      if (streamError) throw streamError
      if (!completed) throw new Error('Lượt quét kết thúc trước khi trả về báo cáo.')

      if (completed.status_code !== 200) {
        setError(localizeErrorText(
          completed.payload?.detail || `HTTP ${completed.status_code}`,
        ))
      }
    } catch (caughtError) {
      setError(localizeErrorText(caughtError.message) || 'Không thể hoàn tất lượt quét.')
    } finally {
      primaryScanRequestPendingRef.current = false
      const current = scanId ? scanRecordsRef.current.get(scanId) : null
      setLoading(current?.status === 'running')
    }
  }

  const cancelScan = async () => {
    const scanId = activeScanRef.current
    if (!scanId) return
    try {
      const response = await fetch(
        `${apiBaseUrl}/scans/${encodeURIComponent(scanId)}/cancel`,
        { method: 'POST' },
      )
      const record = await response.json()
      if (!response.ok) throw new Error(record?.detail || `HTTP ${response.status}`)
      updateScanHistoryRecord(record)
    } catch (caughtError) {
      setError(localizeErrorText(caughtError.message) || 'Không thể dừng lượt quét.')
    }
  }

  const buildCurrentReport = () => ({
    target: scanResultsTarget || target,
    scanCount,
    summary,
    findings,
    scanStages,
    discoveryResults: scanDiscoveryResults,
    endpointAssessments,
    endpointModuleAssessments,
    rateLimitAssessments,
    bolaAssessments,
    bolaBaselines,
    bolaActiveTests,
    gatewayBypass,
    fileDiscoveryError,
  })

  const handleDownloadReport = () => {
    try {
      const report = buildCurrentReport()
      downloadReport(
        report,
        `microscan-report-${new Date().toISOString().slice(0, 10)}.html`,
      )
      setReportDownloadError('')
    } catch (caughtError) {
      console.error('Report download failed.', caughtError)
      setReportDownloadError('Không tải được báo cáo. Vui lòng thử lại.')
    }
  }

  const handleEmailReport = async () => {
    const recipients = reportEmailRecipients.trim()
      ? reportEmailRecipients.split(/[,\s;]+/).filter(Boolean)
      : []
    if (recipients.length > 10) {
      setReportEmailError('Tối đa 10 địa chỉ email nhận mỗi lần gửi.')
      return
    }

    setReportEmailSending(true)
    setReportEmailError('')
    setReportEmailSuccess('')

    try {
      const report = sanitizeReportData(buildCurrentReport())
      const reportSummary = report.summary ?? {}
      const reportFindings = Array.isArray(report.findings)
        ? report.findings.filter((finding) =>
          finding &&
          typeof finding === 'object' &&
          ['confirmed', 'potential'].includes(finding.status),
        )
        : []
      const response = await fetch(`${apiBaseUrl}/email/report`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target: String(report.target ?? 'Không xác định'),
          scan_mode: String(reportSummary.scan_mode ?? 'unknown'),
          scan_status: String(reportSummary.scan_status ?? 'unknown'),
          finding_count:
            reportSummary.total_security_findings ?? reportFindings.length,
          recipients,
          tested_endpoints:
            reportSummary.security_actually_tested_endpoint_count ??
            reportSummary.tested_endpoints ??
            0,
          eligible_endpoints:
            reportSummary.security_eligible_endpoint_count ??
            reportSummary.eligible_endpoints ??
            0,
          report_html: createReportHtml(report),
        }),
      })
      const result = await response.json()
      if (!response.ok) {
        throw new Error(result?.detail || `HTTP ${response.status}`)
      }
      setReportEmailSuccess(
        result?.message || 'Đã gửi báo cáo thành công.',
      )
      setReportEmailDialogOpen(false)
      setReportEmailRecipients('')
    } catch (caughtError) {
      setReportEmailError(
        caughtError instanceof Error
          ? caughtError.message
          : 'Không thể gửi báo cáo qua email.',
      )
    } finally {
      setReportEmailSending(false)
    }
  }

  const runFileDiscovery = async () => {
    const scanTarget = target.trim()
    if (!scanTarget) {
      setFileDiscoveryError('Hãy nhập URL HTTP(S) hợp lệ ở trang Khám phá trước.')
      return
    }

    setFileDiscoveryLoading(true)
    setFileDiscoveryError('')

    try {
      const response = await fetch(`${apiBaseUrl}/file-discovery`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target: scanTarget,
          wordlist: useCustomWordlist ? customWordlist : null,
          wordlist_name: useCustomWordlist ? null : selectedWordlist,
          wordlist_limit: effectiveFileWordlistLimit,
          requests_per_second: Number(requestsPerSecond),
          timeout: Number(fileTimeout),
          concurrency: Number(fileConcurrency),
          analyze_javascript: true,
          verify_endpoints: verifyEndpoints,
          gateway_target: verifyEndpoints ? scanTarget : null,
        }),
      })
      const payload = await response.json()
      if (!response.ok) {
        throw new Error(payload?.detail || `HTTP ${response.status}`)
      }

      setFileDiscoveryResults(payload.results ?? [])
      setFileDiscoverySummary(payload.summary ?? {})
    } catch (caughtError) {
      setFileDiscoveryError(localizeErrorText(caughtError.message) || 'Không thể hoàn tất bước tìm tệp.')
    } finally {
      setFileDiscoveryLoading(false)
    }
  }

  const totalPotentialFindings =
    summary.potential_findings ??
    findings.filter((item) => item.status === 'potential').length
  const selectedModuleCount = Object.values(selectedModules).filter(Boolean).length
  const apiMapResults = (Array.isArray(scanDiscoveryResults) ? scanDiscoveryResults : [])
    .filter((item) => getApiMapPath(item))
  const notFoundDiscoveryResults = filterDiscoveryResults(scanDiscoveryResults, 'not_found')
  const mergedFileResults = mergeDiscoveryResults(
    fileDiscoveryResults,
    includeKiterunner ? scanResults : [],
    target,
    scanResultsTarget,
  )
  const visibleFileResults = filterDiscoveryResults(
    mergedFileResults,
    discoveryCategoryFilter,
  ).filter((item) => {
    const sourceMatches = sourceFilter === 'all' || item.sources?.includes(sourceFilter)
    const verificationMatches =
      verificationFilter === 'all' || item.verification_status === verificationFilter
    const statusMatches =
      !statusFilter || String(item.status_code ?? '').startsWith(statusFilter)
    return sourceMatches && verificationMatches && statusMatches
  })
  const visibleScanDiscoveryResults = filterDiscoveryResults(
    scanDiscoveryResults,
    discoveryCategoryFilter,
  ).filter((item) => {
    const sourceMatches = sourceFilter === 'all' || item.sources?.includes(sourceFilter)
    const verificationMatches =
      verificationFilter === 'all' || item.verification_status === verificationFilter
    const statusMatches =
      !statusFilter || String(item.status_code ?? '').startsWith(statusFilter)
    const searchable = [
      item.url,
      item.resolved_url,
      item.template,
      item.method,
      ...(Array.isArray(item.sources) ? item.sources : []),
    ].filter(Boolean).join(' ').toLowerCase()
    return sourceMatches && verificationMatches && statusMatches &&
      searchable.includes(searchQuery.trim().toLowerCase())
  })

  return (
    <Box sx={{ display: 'flex', minHeight: '100vh' }}>
      <Drawer
        variant="permanent"
        sx={{
          width: drawerWidth,
          '& .MuiDrawer-paper': {
            width: drawerWidth,
            boxSizing: 'border-box',
            backgroundColor: '#0F172A',
            borderRight: '1px solid #1E293B',
          },
        }}
      >
        <Toolbar>
          <Typography variant="h6" sx={{ fontWeight: 700, color: 'primary.main', letterSpacing: 1 }}>
            ◈ MICROSCAN
          </Typography>
        </Toolbar>

        <SidebarNavigation activePage={activePage} onNavigate={navigateToPage} />
      </Drawer>

      <Box
        component="main"
        sx={{
          flexGrow: 1,
          p: 3,
          minWidth: 0,
          backgroundColor: 'background.default',
          color: 'text.primary',
        }}
      >
        <Typography variant="h4" sx={{ fontWeight: 700, mb: 1, color: '#E5E7EB' }}>
          {activePage === 'Dashboard' && 'Tổng quan bảo mật'}
          {activePage === 'Scan' && 'Khám phá Endpoint'}
          {activePage === 'File Discovery' && 'Khám phá file'}
          {activePage === 'API Map' && 'Sơ đồ Endpoint API'}
          {activePage === 'Reports' && 'Báo cáo quét'}
          {activePage === 'Settings' && 'Cài đặt'}
          {activePage === 'Introduction' && 'Hướng dẫn'}
        </Typography>

        <Typography sx={{ mb: 4, color: '#94A3B8' }}>
          {activePage === 'Dashboard' && 'Máy quét bảo mật web và vi dịch vụ'}
          {activePage === 'Scan' && 'Khám phá Endpoint API bằng Kiterunner'}
          {activePage === 'File Discovery' && 'Tìm file phổ biến và phân tích JavaScript'}
          {activePage === 'API Map' && 'Trực quan hóa Endpoint theo đường dẫn và phương thức'}
          {activePage === 'Reports' && 'Xem lại các kết quả quét'}
          {activePage === 'Settings' && 'Cấu hình máy quét'}
          {activePage === 'Introduction' && 'Tìm hiểu bảo mật API và cách đọc kết quả'}
        </Typography>

        {error && (
          <Alert severity="error" sx={{ mb: 3 }}>
            {error}
          </Alert>
        )}

        {activePage === 'Introduction' && <IntroductionPage />}

        {activePage === 'Dashboard' && (
          <>
            <Box sx={{ display: 'flex', gap: 3, flexWrap: 'wrap' }}>
              <Card sx={{ flex: '1 1 180px' }}>
                <CardContent>
                  <Typography color="text.secondary">Endpoint API</Typography>
                  <Typography variant="h3" sx={{ mt: 1, fontWeight: 700 }}>
                    {endpointSummary.total}
                  </Typography>
                </CardContent>
              </Card>

              <Card sx={{ flex: '1 1 180px' }}>
                <CardContent>
                  <Typography color="text.secondary">Kết quả cần xem lại</Typography>
                  <Typography variant="h3" sx={{ mt: 1, fontWeight: 700 }}>
                    {totalPotentialFindings}
                  </Typography>
                  <Typography color="text.secondary" variant="body2">
                    Từ các phép thử đã chạy; còn {summary.untested_endpoints ?? 0} Endpoint tìm thấy chưa được kiểm tra.
                  </Typography>
                </CardContent>
              </Card>

              <Card sx={{ flex: '1 1 180px' }}>
                <CardContent>
                  <Typography color="text.secondary">Lượt quét</Typography>
                  <Typography variant="h3" sx={{ mt: 1, fontWeight: 700 }}>
                    {scanCount}
                  </Typography>
                </CardContent>
              </Card>
            </Box>

            <Card sx={{ mt: 4 }}>
              <CardContent>
                <Typography variant="h6" sx={{ mb: 1 }}>
                  Tóm tắt tìm kiếm
                </Typography>
                <Typography color="text.secondary">
                  Tìm thấy {endpointSummary.auth} Endpoint xác thực, {endpointSummary.resource} Endpoint tài nguyên và tổng cộng {endpointSummary.total} Endpoint.
                </Typography>
              </CardContent>
            </Card>
          </>
        )}

        {activePage === 'Scan' && (
          <>
            <Typography variant="h6" sx={{ mb: 2 }}>
              Mục tiêu quét
            </Typography>

            <Box sx={{ display: 'flex', gap: 2, flexWrap: 'wrap' }}>
              <Box
                component="input"
                placeholder="https://api.example.com"
                value={target}
                onChange={(event) => setTarget(event.target.value)}
                sx={{
                  flex: '1 1 250px',
                  minWidth: 0,
                  px: 2,
                  py: 1.5,
                  borderRadius: 1,
                  border: '1px solid #334155',
                  backgroundColor: '#111827',
                  color: '#E5E7EB',
                  fontSize: '1rem',
                }}
              />

              <Box component="details" sx={{ flex: '1 1 100%', mt: 1 }}>
                <Box component="summary" sx={{ cursor: 'pointer', fontWeight: 600 }}>
                  Tùy chọn quét - {scanMode === 'full' ? 'Quét đầy đủ' : 'Quét tiêu chuẩn'} ·{' '}
                  {selectedModuleCount > 0
                    ? `${selectedModuleCount} nhóm kiểm tra`
                    : 'Chỉ tìm Endpoint'}
                </Box>
                <Box sx={{ display: 'flex', gap: 2, flexWrap: 'wrap', mt: 1 }}>
                  <FormControl sx={{ minWidth: 180 }}>
                    <InputLabel id="scan-mode-label">Chế độ quét</InputLabel>
                    <Select
                      labelId="scan-mode-label"
                      id="scan-mode"
                      value={scanMode}
                      label="Chế độ quét"
                      onChange={(event) => setScanMode(event.target.value)}
                      disabled={loading}
                    >
                      <MenuItem value="standard">Quét tiêu chuẩn</MenuItem>
                      <MenuItem value="full">Quét đầy đủ</MenuItem>
                    </Select>
                  </FormControl>
                  <Box sx={{ flex: '1 1 100%' }}>
                    <Typography variant="subtitle1" sx={{ mb: 0.5 }}>
                      Nhóm kiểm tra bảo mật
                    </Typography>
                    <Typography color="text.secondary" variant="body2" sx={{ mb: 0.5 }}>
                      Chọn các phép thử phù hợp với mục tiêu đã được phép kiểm tra.
                    </Typography>
                    <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
                      {[
                        ['jwt_authentication', 'JWT / Xác thực'],
                        ['bola', 'BOLA'],
                        ['rate_limit', 'Giới hạn số yêu cầu'],
                        ['gateway_bypass', 'Kiểm tra truy cập qua API Gateway'],
                      ].map(([module, label]) => (
                        <FormControlLabel
                          key={module}
                          disabled={loading}
                          control={(
                            <Checkbox
                              checked={selectedModules[module]}
                              onChange={(event) => {
                                const checked = event.target.checked
                                setSelectedModules((current) => ({
                                  ...current,
                                  [module]: checked,
                                }))
                              }}
                            />
                          )}
                          label={label}
                        />
                      ))}
                    </Box>
                    <Typography color="text.secondary" variant="caption">
                      Bước tìm Endpoint luôn được chạy. Đăng nhập và phiên dùng chung khi cần.
                    </Typography>
                  </Box>
                </Box>
              </Box>
              <Box
                component="button"
                disabled={loading}
                onClick={() => runScan()}
                sx={{
                  px: 3,
                  py: 1.5,
                  border: 'none',
                  borderRadius: 1,
                  backgroundColor: loading ? '#475569' : 'primary.main',
                  color: '#0B1120',
                  fontWeight: 700,
                  cursor: loading ? 'default' : 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: 1,
                }}
              >
                {loading && <CircularProgress size={16} color="inherit" />}
                {loading ? 'ĐANG QUÉT...' : 'BẮT ĐẦU QUÉT'}
              </Box>
              {loading && (
                <Box
                  component="button"
                  onClick={cancelScan}
                  sx={{
                    px: 2,
                    py: 1.5,
                    border: '1px solid #64748B',
                    borderRadius: 1,
                    backgroundColor: 'transparent',
                    color: 'text.primary',
                    fontWeight: 600,
                    cursor: 'pointer',
                  }}
                >
                  DỪNG QUÉT
                </Box>
              )}
            </Box>
            <DiscoveryProgress stages={scanStages} loading={loading} />
            {scanCount > 0 && (
              <>
              <Card sx={{ mt: 3 }}>
                <CardContent>
                  <MemoizedReportOverview
                    summary={summary}
                    target={scanResultsTarget || target}
                    findings={findings}
                    fileDiscoveryError={fileDiscoveryError}
                    endpointModuleAssessments={endpointModuleAssessments}
                  />
                  <Box component="details" sx={{ mt: 2 }}>
                    <Box component="summary" sx={{ cursor: 'pointer', fontWeight: 700 }}>
                      Kết quả ({findings.length}) - chọn một kết quả để xem chi tiết
                    </Box>
                    <MemoizedFindingGroups
                      findings={findings}
                      onSelect={toggleSelectedFinding}
                      onCollapse={collapseFindingGroup}
                      selectedFinding={selectedFinding}
                    />
                    {selectedFinding && (
                      <FindingDetail
                        findings={findings.filter(
                          (finding) =>
                            finding.method === selectedFinding.method &&
                            finding.endpoint === selectedFinding.endpoint &&
                            finding.name === selectedFinding.name,
                        )}
                        endpointAssessments={endpointAssessments}
                        target={scanResultsTarget || target}
                        onClose={() => setSelectedFinding(null)}
                      />
                    )}
                  </Box>
                </CardContent>
              </Card>

            <Box component="details" sx={{ mt: 3 }}>
              <Box component="summary" sx={{ cursor: 'pointer', fontWeight: 700 }}>
                Thống kê phạm vi quét
              </Box>
              <Box sx={{ mt: 2 }}>
                <Typography variant="h6" sx={{ mb: 2 }}>
                  Chi tiết phạm vi
                </Typography>
              <Box sx={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(230px, 1fr))', columnGap: 2, rowGap: 0.25, mb: 2 }}>
                {[
                  ['Chế độ quét', summary.scan_mode === 'full' ? 'Quét đầy đủ' : 'Quét tiêu chuẩn'],
                  ['Nhóm kiểm tra', (summary.enabled_modules ?? [])
                    .map((module) => ({
                      jwt_authentication: 'JWT / Xác thực',
                      bola: 'BOLA',
                      rate_limit: 'Giới hạn số yêu cầu',
                      gateway_bypass: 'Kiểm tra truy cập qua API Gateway',
                    })[module] ?? module)
                    .join(', ') || 'Chỉ tìm Endpoint'],
                  ['Discovery candidate records', summary.discovery_candidate_count ?? summary.discovery_inventory_records ?? summary.discovery_inventory_endpoints ?? scanDiscoveryResults.length],
                  ['Unique Discovery identities', summary.unique_discovery_endpoints ?? 0],
                  ['API đã xác minh', summary.verified_api_endpoint_count ?? 0],
                  ['Bản ghi API đủ điều kiện', summary.security_input_endpoints ?? 0],
                  ['Endpoint đủ điều kiện bảo mật', summary.security_eligible_endpoint_count ?? 0],
                  ['Endpoint đủ điều kiện JWT', summary.jwt_eligible_endpoints ?? 0],
                  ['Endpoint có thể kiểm tra', summary.actionable_discovery_endpoints ?? 0],
                  ['Loại bỏ vì không tìm thấy', summary.excluded_not_found_discovery_endpoints ?? 0],
                  ['Endpoint được chọn', summary.selected_endpoints ?? 0],
                  ['Endpoint đã kiểm tra', summary.tested_endpoints ?? 0],
                  ['Endpoint bị bỏ qua hoặc loại', summary.skipped_endpoints ?? 0],
                  ['Phép thử đã gửi', summary.test_cases_attempted ?? 0],
                  ['Endpoint đã kiểm tra giới hạn số yêu cầu', rateLimitAssessments.length],
                  ['Yêu cầu giới hạn số yêu cầu', summary.rate_limit_request_count ?? 0],
                  ['Phép thử đã hoàn tất', summary.test_cases_completed ?? 0],
                  ['Phép thử chưa đủ thông tin', summary.inconclusive_tests ?? 0],
                  ['Phép thử gặp lỗi', summary.error_tests ?? 0],
                  ['Chưa triển khai', summary.not_implemented_test_cases ?? 0],
                  ['Route mới', (summary.discovery_rounds ?? []).reduce((total, round) => total + (round.new_results ?? 0), 0)],
                  ['Kết quả trùng', (summary.discovery_rounds ?? []).reduce((total, round) => total + (round.duplicate_results ?? 0), 0)],
                  ['Bước gặp lỗi / bị bỏ qua', scanStages.filter((stage) => ['failed', 'error', 'skipped'].includes(stage.status)).length],
                ].map(([label, value]) => (
                  <Box key={label} sx={{ display: 'flex', justifyContent: 'space-between', gap: 1, py: 0.4 }}>
                    <Typography color="text.secondary" variant="body2" sx={{ minWidth: 0 }}>{label}</Typography>
                    <Typography variant="body2" sx={{ fontWeight: 600, flexShrink: 0 }}>{value}</Typography>
                  </Box>
                ))}
              </Box>
              {Array.isArray(summary.coverage_limitations) && summary.coverage_limitations.length > 0 && (
                <Box sx={{ mt: 2 }}>
                  <Typography variant="subtitle2">Giới hạn kiểm thử</Typography>
                  <Box component="ul" sx={{ mt: 0.5, mb: 0, pl: 2.5 }}>
                    {summary.coverage_limitations.map((limitation, index) => (
                      <Typography component="li" key={`${limitation}-${index}`} variant="body2" color="text.secondary">
                        {localizeReportText(limitation)}
                      </Typography>
                    ))}
                  </Box>
                </Box>
              )}
              </Box>
            </Box>

            <Box component="details" sx={{ mt: 2 }}>
              <Box component="summary" sx={{ cursor: 'pointer', fontWeight: 700 }}>
                Endpoint đã tìm thấy ({visibleScanDiscoveryResults.length})
              </Box>
              <Typography color="text.secondary" variant="body2" sx={{ mt: 1, mb: 2 }}>
                Tìm và lọc danh mục API đã tìm trong lượt quét này.
              </Typography>
            <Box
              component="input"
              aria-label="Tìm endpoint đã khám phá"
              placeholder="Tìm theo đường dẫn, tên máy chủ, phương thức hoặc nguồn"
              value={searchQuery}
              onChange={(event) => setSearchQuery(event.target.value)}
              sx={{
                boxSizing: 'border-box',
                width: '100%',
                maxWidth: 520,
                px: 1.5,
                py: 1,
                mb: 2,
                borderRadius: 1,
                border: '1px solid #334155',
                backgroundColor: '#111827',
                color: '#E5E7EB',
              }}
            />
            <Box sx={{ display: 'flex', gap: 2, flexWrap: 'wrap', mb: 2 }}>
              <DiscoveryCategoryFilter
                id="scan-discovery-category"
                value={discoveryCategoryFilter}
                onChange={setDiscoveryCategoryFilter}
              />
            </Box>
            <MemoizedDiscoveryResultsTable results={visibleScanDiscoveryResults} />
            <Box component="details" sx={{ mt: 2 }}>
              <Box component="summary" sx={{ cursor: 'pointer' }}>
                Loại bỏ / Không tìm thấy ({notFoundDiscoveryResults.length})
              </Box>
              <Typography color="text.secondary" variant="body2" sx={{ my: 1 }}>
                Các kết quả tìm kiếm và mã trạng thái gốc được giữ lại để xem lại; các route này không dùng để kiểm tra bảo mật.
              </Typography>
              <MemoizedDiscoveryResultsTable results={notFoundDiscoveryResults} />
            </Box>
            </Box>

            <Box component="details" sx={{ mt: 2 }}>
              <Box component="summary" sx={{ cursor: 'pointer', fontWeight: 700 }}>
                Kết quả kiểm tra bảo mật chi tiết
              </Box>
              <Card sx={{ mt: 2 }}>
                <CardContent>
                  <Box component="details">
                    <Box component="summary" sx={{ cursor: 'pointer' }}>
                      Tóm tắt và phạm vi
                    </Box>
                    <MemoizedExecutiveSummary summary={summary} />
                  </Box>
                  <Box component="details" sx={{ mt: 2 }}>
                    <Box component="summary" sx={{ cursor: 'pointer' }}>
                      Đánh giá từng Endpoint và phép thử
                    </Box>
                    <MemoizedEndpointAssessments assessments={endpointAssessments} findings={findings} />
                  </Box>
                  <Box component="details" sx={{ mt: 2 }}>
                    <Box component="summary" sx={{ cursor: 'pointer' }}>
                      Kết quả giới hạn số yêu cầu ({rateLimitAssessments.length})
                    </Box>
                    <MemoizedRateLimitResults assessments={rateLimitAssessments} summary={summary} />
                  </Box>
                  <Box component="details" sx={{ mt: 2 }}>
                    <Box component="summary" sx={{ cursor: 'pointer' }}>
                      Kết quả BOLA
                    </Box>
                    <MemoizedBolaCorrelationResults
                      assessments={bolaAssessments}
                      baselines={bolaBaselines}
                      activeTests={bolaActiveTests}
                      summary={summary}
                    />
                  </Box>
                  <Box component="details" sx={{ mt: 2 }}>
                    <Box component="summary" sx={{ cursor: 'pointer' }}>
                      Kết quả kiểm tra truy cập qua API Gateway
                    </Box>
                    <MemoizedGatewayBypassResults report={gatewayBypass} />
                  </Box>
                </CardContent>
              </Card>
            </Box>
              </>
            )}
          </>
        )}

        {activePage === 'File Discovery' && (
          <>
            <Alert severity="info" sx={{ mb: 2 }}>
              Việc tìm Endpoint đã nằm trong quy trình quét chính. Trang này dùng để chạy một lượt tìm Endpoint riêng.
            </Alert>
            <Card>
              <CardContent>
                <Typography variant="h6" sx={{ mb: 2 }}>
                  Phạm vi và giới hạn tìm kiếm
                </Typography>
                <Typography color="text.secondary" variant="body2" sx={{ mb: 2 }}>
                  URL mục tiêu dùng để tìm Endpoint và xác minh. Tìm tệp hiện chỉ
                  chấp nhận mục tiêu nội bộ trên máy đang chạy MicroScan. Các URL cùng tên máy chủ
                  có thể được kiểm tra trên scheme hoặc cổng khác; tên máy chủ khác sẽ bị loại.
                  Không theo dõi chuyển hướng.
                </Typography>

                <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))' }}>
                  <Box>
                    <Typography variant="body2" sx={{ mb: 0.5 }}>Tốc độ yêu cầu (mỗi giây, tối đa 5)</Typography>
                    <Box component="input" type="number" min="0.5" max="5" step="0.5" value={requestsPerSecond} onChange={(event) => setRequestsPerSecond(event.target.value)} sx={{ width: '100%', boxSizing: 'border-box', px: 1.5, py: 1.2, borderRadius: 1, border: '1px solid #334155', backgroundColor: '#111827', color: '#E5E7EB' }} />
                  </Box>
                  <Box>
                    <Typography variant="body2" sx={{ mb: 0.5 }}>Thời gian chờ (giây, tối đa 15)</Typography>
                    <Box component="input" type="number" min="1" max="15" value={fileTimeout} onChange={(event) => setFileTimeout(event.target.value)} sx={{ width: '100%', boxSizing: 'border-box', px: 1.5, py: 1.2, borderRadius: 1, border: '1px solid #334155', backgroundColor: '#111827', color: '#E5E7EB' }} />
                  </Box>
                  <Box>
                    <Typography variant="body2" sx={{ mb: 0.5 }}>Yêu cầu cùng lúc (tối đa 5)</Typography>
                    <Box component="input" type="number" min="1" max="5" value={fileConcurrency} onChange={(event) => setFileConcurrency(event.target.value)} sx={{ width: '100%', boxSizing: 'border-box', px: 1.5, py: 1.2, borderRadius: 1, border: '1px solid #334155', backgroundColor: '#111827', color: '#E5E7EB' }} />
                  </Box>
                </Box>

                <FormControlLabel
                  sx={{ display: 'flex', mt: 1 }}
                  control={(
                    <Checkbox
                      checked={useCustomWordlist}
                      onChange={(event) => setUseCustomWordlist(event.target.checked)}
                    />
                  )}
                  label="Dùng đường dẫn tự nhập thay vì danh sách mặc định"
                />
                {useCustomWordlist && (
                  <Box
                    component="textarea"
                    aria-label="Danh sách đường dẫn tùy chỉnh"
                    placeholder={'robots.txt\nsitemap.xml\napi/v1'}
                    value={customWordlist}
                    onChange={(event) => setCustomWordlist(event.target.value)}
                    sx={{ width: '100%', boxSizing: 'border-box', mt: 2, minHeight: 120, p: 1.5, borderRadius: 1, border: '1px solid #334155', backgroundColor: '#111827', color: '#E5E7EB', fontFamily: 'monospace' }}
                  />
                )}

                <FormControlLabel
                  sx={{ display: 'flex', mt: 1 }}
                  control={<Checkbox checked={verifyEndpoints} onChange={(event) => setVerifyEndpoints(event.target.checked)} />}
                  label="Xác minh Endpoint tìm thấy trên mục tiêu quét (chỉ GET)"
                />

                <FormControlLabel
                  sx={{ display: 'flex', mt: 1 }}
                  control={<Checkbox checked={includeKiterunner} onChange={(event) => setIncludeKiterunner(event.target.checked)} />}
                  label="Dùng kết quả từ lượt Kiterunner hiện tại"
                />
                <Box component="button" disabled={fileDiscoveryLoading} onClick={runFileDiscovery} sx={{ mt: 2, px: 3, py: 1.5, border: 'none', borderRadius: 1, backgroundColor: fileDiscoveryLoading ? '#475569' : 'primary.main', color: '#0B1120', fontWeight: 700, cursor: fileDiscoveryLoading ? 'default' : 'pointer', display: 'flex', alignItems: 'center', gap: 1 }}>
                  {fileDiscoveryLoading && <CircularProgress size={16} color="inherit" />}
                  {fileDiscoveryLoading ? 'ĐANG TÌM...' : 'BẮT ĐẦU TÌM TỆP'}
                </Box>
                {fileDiscoveryLoading && (
                  <Typography role="status" color="text.secondary" variant="body2" sx={{ mt: 1 }}>
                    Đang duyệt danh sách đường dẫn đã giới hạn và phân tích JavaScript cùng nguồn. Sau khi gửi, lượt này không thể dừng.
                  </Typography>
                )}
              </CardContent>
            </Card>

            {fileDiscoveryError && <Alert severity="error" sx={{ mt: 2 }}>{fileDiscoveryError}</Alert>}

            <Card sx={{ mt: 3 }}>
              <CardContent>
                <Typography variant="h6" sx={{ mb: 2 }}>
                  Tất cả kết quả tìm kiếm ({visibleFileResults.length})
                </Typography>
                {fileDiscoverySummary.requests_made !== undefined && (
                  <Typography color="text.secondary" variant="body2" sx={{ mb: 2 }}>
                    Đã phân tích {fileDiscoverySummary.scripts_analyzed} tệp JavaScript
                    {' · OpenAPI/Swagger: '}
                    {fileDiscoverySummary.openapi_documents_parsed ?? 0} tài liệu,{' '}
                    {fileDiscoverySummary.openapi_endpoint_count ?? 0} Endpoint
                    {' · đã gửi '}{fileDiscoverySummary.requests_made} yêu cầu
                    {fileDiscoverySummary.wordlist_name ? ` · Danh sách: ${fileDiscoverySummary.wordlist_name}` : ''}
                    {fileDiscoverySummary.wordlist_truncated ? ` · chỉ dùng ${fileDiscoverySummary.wordlist_paths} đường dẫn đầu` : ''}
                    {fileDiscoverySummary.execution_time_limited ? ' · hết thời gian chạy; phần còn lại chưa đủ dữ liệu' : ''}
                  </Typography>
                )}
                <Box sx={{ display: 'flex', gap: 2, flexWrap: 'wrap', mb: 2 }}>
                  <DiscoveryCategoryFilter
                    id="file-discovery-category"
                    value={discoveryCategoryFilter}
                    onChange={setDiscoveryCategoryFilter}
                  />
                  <FormControl size="small" sx={{ minWidth: 190 }}>
                    <InputLabel id="file-source-label">Nguồn</InputLabel>
                    <Select labelId="file-source-label" value={sourceFilter} label="Nguồn" onChange={(event) => setSourceFilter(event.target.value)}>
                      <MenuItem value="all">Tất cả nguồn</MenuItem>
                      <MenuItem value="wordlist">Danh sách đường dẫn</MenuItem>
                      <MenuItem value="html">HTML</MenuItem>
                      <MenuItem value="javascript">JavaScript</MenuItem>
                      <MenuItem value="gateway_verification">Xác minh API Gateway</MenuItem>
                      <MenuItem value="kiterunner">Kiterunner</MenuItem>
                    </Select>
                  </FormControl>
                  <FormControl size="small" sx={{ minWidth: 190 }}>
                    <InputLabel id="file-verification-label">Xác minh</InputLabel>
                    <Select labelId="file-verification-label" value={verificationFilter} label="Xác minh" onChange={(event) => setVerificationFilter(event.target.value)}>
                      <MenuItem value="all">Tất cả trạng thái</MenuItem>
                      <MenuItem value="discovered">Đã khám phá</MenuItem>
                      <MenuItem value="verified">Đã xác minh</MenuItem>
                      <MenuItem value="inconclusive">Chưa kết luận</MenuItem>
                      <MenuItem value="blocked">Bị chặn</MenuItem>
                      <MenuItem value="not_found">Không tìm thấy</MenuItem>
                    </Select>
                  </FormControl>
                  <Box component="input" type="number" aria-label="Lọc theo mã trạng thái" placeholder="Tiền tố mã trạng thái" value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)} sx={{ width: 180, px: 1.5, borderRadius: 1, border: '1px solid #334155', backgroundColor: '#111827', color: '#E5E7EB' }} />
                </Box>
                <Card sx={{ overflowX: 'auto' }}>
                  <Table size="small">
                    <TableHead>
                      <TableRow>
                        <TableCell>URL</TableCell>
                        <TableCell>Phương thức</TableCell>
                        <TableCell>Trạng thái</TableCell>
                        <TableCell>Loại nội dung</TableCell>
                        <TableCell>Nguồn</TableCell>
                        <TableCell>Xác minh</TableCell>
                        <TableCell>Bằng chứng</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {visibleFileResults.length === 0 ? (
                        <TableRow><TableCell colSpan={7} align="center">Không có kết quả tìm kiếm phù hợp.</TableCell></TableRow>
                      ) : visibleFileResults.map((item, index) => (
                        <TableRow key={`${item.method}-${item.url}-${index}`}>
                          <TableCell sx={{ maxWidth: 360, overflowWrap: 'anywhere' }}>{item.url}</TableCell>
                          <TableCell>{item.method ?? 'Không rõ'}</TableCell>
                          <TableCell>{item.status_code ?? '-'}</TableCell>
                          <TableCell>{item.content_type ?? '-'}</TableCell>
                          <TableCell>{(item.sources ?? []).map((source) => <Chip key={source} label={localizeReportText(source)} size="small" sx={{ mr: 0.5, mb: 0.5 }} />)}</TableCell>
                          <TableCell>{localizeReportText(item.verification_status ?? 'discovered')}</TableCell>
                          <TableCell>
                            {item.evidence?.length ? (
                              <Box component="details">
                                <Box component="summary" sx={{ cursor: 'pointer' }}>Xem ({item.evidence.length})</Box>
                                {item.evidence.map((evidence, evidenceIndex) => (
                                  <Box key={`${evidence.source_url}-${evidenceIndex}`} sx={{ mt: 1, maxWidth: 360, overflowWrap: 'anywhere' }}>
                                    <Typography variant="caption" display="block">{evidence.source_url}</Typography>
                                    <Box component="pre" sx={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', fontSize: '0.75rem' }}>{evidence.snippet}</Box>
                                  </Box>
                                ))}
                              </Box>
                            ) : '-'}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </Card>
              </CardContent>
            </Card>
          </>
        )}

        {activePage === 'API Map' && (
          <ApiMapErrorBoundary>
            <Card>
              <CardContent>
                <Typography variant="h6" sx={{ mb: 1 }}>
                  Cấu trúc API đã tìm thấy
                </Typography>

                <Typography color="text.secondary" sx={{ mb: 3 }}>
                  Mục tiêu: {target || 'Chưa chọn mục tiêu'}
                </Typography>

                {apiMapResults.length === 0 ? (
                  <Typography color="text.secondary">
                    Chưa có danh mục Endpoint. Hãy chạy quét trước; các mẫu động trong
                    JavaScript sẽ nằm trong bằng chứng tìm thấy cho đến khi có đường dẫn cụ thể.
                  </Typography>
                ) : (
                  <>
                    <Box sx={{ display: 'flex', gap: 2, flexWrap: 'wrap', mb: 2 }}>
                      <DiscoveryCategoryFilter
                        id="api-map-category"
                        value={apiMapCategory}
                        onChange={setApiMapCategory}
                      />
                      <Typography color="text.secondary" variant="body2">
                        {filterDiscoveryResults(apiMapResults, 'actionable').length} có thể kiểm tra ·{' '}
                        {filterDiscoveryResults(apiMapResults, 'not_found').length} không tìm thấy ·{' '}
                        {filterDiscoveryResults(apiMapResults, 'blocked').length} bị chặn ·{' '}
                        {filterDiscoveryResults(apiMapResults, 'inconclusive').length} chưa đủ dữ liệu
                      </Typography>
                    </Box>
                    <ApiTreeNode
                      node={buildApiTree(apiMapResults, apiMapCategory)}
                    />
                  </>
                )}
                <Box component="details" sx={{ mt: 2 }}>
                  <Box component="summary" sx={{ cursor: 'pointer' }}>
                    Loại bỏ / Không tìm thấy ({notFoundDiscoveryResults.length})
                  </Box>
                  <Typography color="text.secondary" variant="body2" sx={{ my: 1 }}>
                    Trạng thái, phương thức, nguồn và bằng chứng gốc được giữ lại để xem lại.
                    Các bản ghi này không đưa vào sơ đồ API mặc định và dữ liệu kiểm tra bảo mật.
                  </Typography>
                  <MemoizedDiscoveryResultsTable results={notFoundDiscoveryResults} />
                </Box>
              </CardContent>
            </Card>
          </ApiMapErrorBoundary>
        )}

        {activePage === 'Reports' && (
          <Box>
            {scanHistory.length > 0 && (
              <FormControl size="small" fullWidth sx={{ mb: 2 }}>
                <InputLabel id="scan-history-label">Lịch sử scan trong phiên Backend</InputLabel>
                <Select
                  labelId="scan-history-label"
                  value={selectedScanId}
                  label="Lịch sử scan trong phiên Backend"
                  onChange={(event) => selectScan(event.target.value)}
                >
                  {scanHistory.map((record) => (
                    <MenuItem key={record.scan_id} value={record.scan_id}>
                      {record.target} · {getScanStatusLabel(record.status)}
                      {formatScanHistoryTime(record.created_at)
                        ? ` · ${formatScanHistoryTime(record.created_at)}`
                        : ''}
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>
            )}
            <Box sx={{ display: 'flex', justifyContent: 'flex-end', gap: 1, mb: 2 }}>
              <Box
                component="button"
                type="button"
                onClick={handleDownloadReport}
                disabled={scanCount === 0}
                sx={{
                  ...reportButtonStyle,
                  mt: 0,
                  backgroundColor: scanCount === 0 ? 'transparent' : '#0F4C75',
                  '&:disabled': { cursor: 'not-allowed', opacity: 0.55 },
                }}
              >
                Tải báo cáo
              </Box>
              <Box
                component="button"
                type="button"
                onClick={() => {
                  setReportEmailError('')
                  setReportEmailSuccess('')
                  setReportEmailRecipients('')
                  setReportEmailDialogOpen(true)
                }}
                disabled={scanCount === 0 || reportEmailSending}
                sx={{
                  ...reportButtonStyle,
                  mt: 0,
                  backgroundColor:
                    scanCount === 0 || reportEmailSending
                      ? 'transparent'
                      : '#0F4C75',
                  '&:disabled': { cursor: 'not-allowed', opacity: 0.55 },
                }}
              >
                {reportEmailSending ? 'Đang gửi...' : 'Gửi qua email'}
              </Box>
            </Box>
            {reportDownloadError && (
              <Alert severity="error" sx={{ mb: 2 }}>
                {reportDownloadError}
              </Alert>
            )}
            {reportEmailSuccess && (
              <Alert severity="success" sx={{ mb: 2 }}>
                {reportEmailSuccess}
              </Alert>
            )}
            <Dialog
              open={reportEmailDialogOpen}
              onClose={() => {
                if (reportEmailSending) return
                setReportEmailDialogOpen(false)
                setReportEmailError('')
              }}
              fullWidth
              maxWidth="sm"
            >
              <DialogTitle>Gửi báo cáo qua email</DialogTitle>
              <DialogContent>
                <Typography color="text.secondary" variant="body2" sx={{ mb: 1.5 }}>
                  Nhập một hoặc nhiều địa chỉ, phân cách bằng dấu phẩy, dấu chấm phẩy
                  hoặc xuống dòng. Để trống để gửi về Gmail đã cấu hình.
                </Typography>
                <TextField
                  autoFocus
                  fullWidth
                  multiline
                  minRows={2}
                  label="Email người nhận"
                  placeholder={'ban@example.com, nhom@example.com'}
                  value={reportEmailRecipients}
                  onChange={(event) => setReportEmailRecipients(event.target.value)}
                  disabled={reportEmailSending}
                  helperText="Tối đa 10 địa chỉ; để trống sẽ gửi cho chính bạn."
                />
                {reportEmailError && (
                  <Alert severity="error" sx={{ mt: 2 }}>
                    {reportEmailError}
                  </Alert>
                )}
              </DialogContent>
              <DialogActions>
                <Button
                  onClick={() => {
                    setReportEmailDialogOpen(false)
                    setReportEmailError('')
                  }}
                  disabled={reportEmailSending}
                >
                  Hủy
                </Button>
                <Button
                  onClick={handleEmailReport}
                  disabled={reportEmailSending}
                  variant="contained"
                >
                  {reportEmailSending ? 'Đang gửi...' : 'Gửi báo cáo'}
                </Button>
              </DialogActions>
            </Dialog>
            <Card>
              <CardContent>
                <Typography color="text.secondary" variant="body2">
                  Số lượt quét trong phiên này: {scanCount}
                </Typography>
                {scanCount === 0 ? (
                  <Typography color="text.secondary" sx={{ mt: 2 }}>
                    Chưa có lượt quét nào. Hãy chạy quét ở mục Khám phá endpoint trước.
                  </Typography>
                ) : (
                  <MemoizedReportOverview
                    summary={summary}
                    target={scanResultsTarget || target}
                    findings={findings}
                    fileDiscoveryError={fileDiscoveryError}
                    endpointModuleAssessments={endpointModuleAssessments}
                  />
                )}
              </CardContent>
            </Card>

            {scanCount > 0 && unscannedOrigins.length > 0 && (
              <Card sx={{ mt: 2 }}>
                <CardContent>
                  <Typography variant="h6" sx={{ mb: 1 }}>
                    Các Endpoint khác tìm thấy ({unscannedOrigins.length})
                  </Typography>
                  <Alert severity="info" sx={{ mb: 2 }}>
                    Các Endpoint này được tìm thấy nhưng chưa quét vì tên máy chủ khác với mục tiêu.
                    Chỉ chọn Endpoint bạn được phép kiểm tra. Lượt quét mới sẽ tạo báo cáo riêng;
                    mục tiêu đã nhập sẽ không đổi.
                  </Alert>
                  <Box sx={{ display: 'flex', gap: 2, alignItems: 'center', flexWrap: 'wrap' }}>
                    <FormControl size="small" sx={{ minWidth: 280, flex: '1 1 280px' }}>
                      <InputLabel id="followup-origin-label">Endpoint tìm thấy</InputLabel>
                      <Select
                        labelId="followup-origin-label"
                        value={selectedUnscannedOrigin}
                        label="Endpoint tìm thấy"
                        onChange={(event) => setSelectedUnscannedOrigin(event.target.value)}
                        disabled={loading}
                      >
                        <MenuItem value="">
                          <em>Chọn Endpoint</em>
                        </MenuItem>
                        {unscannedOrigins.map((origin) => (
                          <MenuItem key={origin} value={origin}>{origin}</MenuItem>
                        ))}
                      </Select>
                    </FormControl>
                    <Box
                      component="button"
                      type="button"
                      disabled={loading || !selectedUnscannedOrigin}
                      onClick={() => runScan(selectedUnscannedOrigin)}
                      sx={{
                        px: 2,
                        py: 1.25,
                        border: 'none',
                        borderRadius: 1,
                        backgroundColor: loading || !selectedUnscannedOrigin ? '#475569' : 'primary.main',
                        color: '#0B1120',
                        fontWeight: 700,
                        cursor: loading || !selectedUnscannedOrigin ? 'default' : 'pointer',
                      }}
                    >
                      {loading ? 'ĐANG QUÉT...' : 'QUÉT ENDPOINT ĐÃ CHỌN'}
                    </Box>
                  </Box>
                </CardContent>
              </Card>
            )}

            {scanCount > 0 && (
              <>
                <Typography variant="h5" sx={{ mt: 4, mb: 1 }}>Phát hiện</Typography>
                <MemoizedFindingGroups
                  findings={findings}
                  onSelect={toggleSelectedFinding}
                  onCollapse={collapseFindingGroup}
                  selectedFinding={selectedFinding}
                />
                {selectedFinding && (
                  <FindingDetail
                    findings={findings.filter(
                      (finding) =>
                        finding.method === selectedFinding.method &&
                        finding.endpoint === selectedFinding.endpoint &&
                        finding.name === selectedFinding.name,
                    )}
                    endpointAssessments={endpointAssessments}
                    target={scanResultsTarget || target}
                    onClose={() => setSelectedFinding(null)}
                  />
                )}

                <Box component="details" sx={{ mt: 4, borderTop: '1px solid #334155', pt: 2 }}>
                  <Box component="summary" sx={{ cursor: 'pointer', fontWeight: 700 }}>
                    Chi tiết kỹ thuật
                  </Box>
                  <Typography color="text.secondary" variant="body2" sx={{ mt: 1 }}>
                    Phần này hiển thị thông tin kỹ thuật của lượt quét. Các giới hạn kiểm tra được nêu ở phần kết quả phía trên.
                  </Typography>
                  {fileDiscoveryError && (
                    <Alert severity="warning" sx={{ mt: 2 }}>
                      Bước tìm kiếm tệp gặp lỗi; các bước tìm API và kiểm tra còn lại vẫn tiếp tục. {fileDiscoveryError}
                    </Alert>
                  )}
                  {summary.discovery_errors?.api_discovery && (
                    <Alert severity="warning" sx={{ mt: 2 }}>
                      Bước tìm API gặp lỗi. {summary.discovery_errors.api_discovery}
                    </Alert>
                  )}
                  {summary.discovery_errors?.kiterunner_seed_discovery && (
                    <Alert severity="warning" sx={{ mt: 2 }}>
                      Bước tìm API theo danh sách gợi ý gặp lỗi. {summary.discovery_errors.kiterunner_seed_discovery}
                    </Alert>
                  )}

                  <Box component="details" sx={{ mt: 2 }}>
                    <Box component="summary" sx={{ cursor: 'pointer' }}>
                      Các bước tìm kiếm và thông tin chẩn đoán
                    </Box>
                    {!loading && <DiscoveryProgress stages={scanStages} loading={loading} />}
                    {scanStages.map((stage, index) => (
                      <Typography key={`${stage.stage}-${index}`} display="block" variant="body2" color="text.secondary" sx={{ mt: 1 }}>
                        {localizeReportText(stage.stage)}: {localizeReportText(stage.status)}{stage.detail ? ` - ${localizeReportText(stage.detail)}` : ''}
                      </Typography>
                    ))}
                  </Box>

                  <Box component="details" sx={{ mt: 2 }}>
                    <Box component="summary" sx={{ cursor: 'pointer' }}>
                      Dữ liệu tìm kiếm chi tiết ({visibleScanDiscoveryResults.length})
                    </Box>
                    <Box sx={{ display: 'flex', gap: 2, flexWrap: 'wrap', my: 2 }}>
                      <DiscoveryCategoryFilter
                        id="report-discovery-category"
                        value={discoveryCategoryFilter}
                        onChange={setDiscoveryCategoryFilter}
                      />
                      <FormControl size="small" sx={{ minWidth: 190 }}>
                        <InputLabel id="report-source-label">Nguồn khám phá</InputLabel>
                        <Select labelId="report-source-label" value={sourceFilter} label="Nguồn khám phá" onChange={(event) => setSourceFilter(event.target.value)}>
                          <MenuItem value="all">Tất cả nguồn</MenuItem>
                          <MenuItem value="kiterunner">Kiterunner</MenuItem>
                          <MenuItem value="kiterunner_seeded">Kiterunner theo danh sách gợi ý</MenuItem>
                          <MenuItem value="wordlist">Tìm kiếm tệp</MenuItem>
                          <MenuItem value="html">HTML</MenuItem>
                          <MenuItem value="javascript">JavaScript</MenuItem>
                          <MenuItem value="gateway_verification">Xác minh API Gateway</MenuItem>
                        </Select>
                      </FormControl>
                      <FormControl size="small" sx={{ minWidth: 190 }}>
                        <InputLabel id="report-verification-label">Xác minh</InputLabel>
                        <Select labelId="report-verification-label" value={verificationFilter} label="Xác minh" onChange={(event) => setVerificationFilter(event.target.value)}>
                          <MenuItem value="all">Tất cả trạng thái</MenuItem>
                          <MenuItem value="discovered">Đã khám phá</MenuItem>
                          <MenuItem value="verified">Đã xác minh</MenuItem>
                          <MenuItem value="inconclusive">Chưa kết luận</MenuItem>
                          <MenuItem value="blocked">Bị chặn</MenuItem>
                          <MenuItem value="not_found">Không tìm thấy</MenuItem>
                        </Select>
                      </FormControl>
                      <Box component="input" type="number" aria-label="Lọc khám phá theo mã trạng thái" placeholder="Tiền tố mã trạng thái" value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)} sx={{ width: 180, px: 1.5, borderRadius: 1, border: '1px solid #334155', backgroundColor: '#111827', color: '#E5E7EB' }} />
                    </Box>
                    <MemoizedDiscoveryResultsTable results={visibleScanDiscoveryResults} />
                  </Box>

                  <Box component="details" sx={{ mt: 2 }}>
                    <Box component="summary" sx={{ cursor: 'pointer' }}>
                      Endpoint bị loại / không tìm thấy ({notFoundDiscoveryResults.length})
                    </Box>
                    <Typography color="text.secondary" variant="body2" sx={{ my: 1 }}>
                      Các đường dẫn này không được đưa vào bước kiểm tra bảo mật.
                    </Typography>
                    <MemoizedDiscoveryResultsTable results={notFoundDiscoveryResults} />
                  </Box>

                  <Box component="details" sx={{ mt: 2 }}>
                    <Box component="summary" sx={{ cursor: 'pointer' }}>
                      Lựa chọn và hạn mức kiểm tra JWT
                    </Box>
                    <Typography sx={{ mt: 1 }} variant="body2">
                      Cách chọn JWT: {localizeReportText(summary.jwt_selection_mode ?? 'not_confirmed')}
                    </Typography>
                    {summary.jwt_selection_budgets?.map((budget, index) => (
                      <Typography key={`jwt-budget-${index}`} color="text.secondary" variant="body2">
                        Hạn mức chọn JWT ({localizeReportText(budget.mode ?? 'unknown')}): đã dùng {budget.used ?? '-'} / {budget.configured ?? 'không áp dụng'} nhóm
                        {budget.remaining != null ? ` · còn ${budget.remaining}` : ''}
                      </Typography>
                    ))}
                  </Box>

                  <Box component="details" sx={{ mt: 2 }}>
                    <Box component="summary" sx={{ cursor: 'pointer' }}>
                      Endpoint bị bỏ qua ({summary.skipped_endpoint_reasons?.length ?? 0})
                    </Box>
                    {summary.skipped_endpoint_reasons?.map((endpoint, index) => (
                      <Typography key={`${endpoint.method}-${endpoint.path}-${index}`} color="text.secondary" variant="body2" sx={{ mt: 1 }}>
                        {endpoint.method} {endpoint.path}: {localizeReportText(endpoint.reason)}
                      </Typography>
                    ))}
                  </Box>

                  <Box component="details" sx={{ mt: 2 }}>
                    <Box component="summary" sx={{ cursor: 'pointer' }}>
                      Các phép thử trên từng Endpoint và bằng chứng
                    </Box>
                    <MemoizedEndpointAssessments assessments={endpointAssessments} findings={findings} />
                  </Box>

                  <Box component="details" sx={{ mt: 2 }}>
                    <Box component="summary" sx={{ cursor: 'pointer' }}>
                      Trạng thái từng module trên từng Endpoint ({endpointModuleAssessments.length})
                    </Box>
                    <Typography color="text.secondary" variant="body2" sx={{ mt: 1 }}>
                      “Đã kiểm tra” cần có request của module; “Chỉ đánh giá thụ động” không được tính là request kiểm tra Endpoint.
                    </Typography>
                    <MemoizedEndpointModuleAssessments assessments={endpointModuleAssessments} />
                  </Box>

                  <Box component="details" sx={{ mt: 2 }}>
                    <Box component="summary" sx={{ cursor: 'pointer' }}>
                      Kết quả kiểm tra giới hạn số yêu cầu ({rateLimitAssessments.length})
                    </Box>
                    <MemoizedRateLimitResults
                      assessments={rateLimitAssessments}
                      summary={summary}
                    />
                  </Box>

                  <Box component="details" sx={{ mt: 2 }}>
                    <Box component="summary" sx={{ cursor: 'pointer' }}>
                      Chi tiết kiểm tra BOLA thụ động và chủ động
                    </Box>
                    <MemoizedBolaCorrelationResults
                      assessments={bolaAssessments}
                      baselines={bolaBaselines}
                      activeTests={bolaActiveTests}
                      summary={summary}
                    />
                  </Box>

                  <Box component="details" sx={{ mt: 2 }}>
                    <Box component="summary" sx={{ cursor: 'pointer' }}>
                      Chi tiết kiểm tra truy cập qua API Gateway
                    </Box>
                    <MemoizedGatewayBypassResults report={gatewayBypass} />
                  </Box>
                </Box>
              </>
            )}
          </Box>
        )}

        {activePage === 'Settings' && (
          <Box sx={{ display: 'grid', gap: 2, maxWidth: 1000 }}>
            <Card component="section">
              <CardContent>
                <Typography variant="h6" sx={{ mb: 0.5 }}>Mục tiêu quét</Typography>
                <Box
                  component="input"
                  aria-label="URL mục tiêu quét"
                  value={target}
                  placeholder="https://api.example.com"
                  onChange={(event) => setTarget(event.target.value)}
                  sx={{
                    boxSizing: 'border-box',
                    width: '100%',
                    maxWidth: 560,
                    px: 2,
                    py: 1.5,
                    borderRadius: 1,
                    border: '1px solid #334155',
                    backgroundColor: '#111827',
                    color: '#E5E7EB',
                    fontSize: '1rem',
                  }}
                />
              </CardContent>
            </Card>

            <Card component="section">
              <CardContent>
                <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 2, flexWrap: 'wrap' }}>
                  <Typography variant="h6">JWT / Xác thực</Typography>
                  <FormControlLabel
                    disabled={loading}
                    control={<Checkbox checked={selectedModules.jwt_authentication} onChange={(event) => setSelectedModules((current) => ({ ...current, jwt_authentication: event.target.checked }))} />}
                    label="Bật trong lượt quét"
                  />
                </Box>
                <Box sx={{ maxWidth: 260, mb: 2 }}>
                  <Typography variant="body2" sx={{ mb: 0.5 }}>Ngân sách Endpoint JWT</Typography>
                  <Box component="input" type="number" min="1" max="100" aria-label="Ngân sách Endpoint JWT" value={jwtEndpointBudget} onChange={(event) => { const value = Number(event.target.value); if (Number.isInteger(value) && value >= 1 && value <= 100) setJwtEndpointBudget(value) }} sx={{ boxSizing: 'border-box', width: '100%', px: 2, py: 1.5, borderRadius: 1, border: '1px solid #334155', backgroundColor: '#111827', color: '#E5E7EB', fontSize: '1rem' }} />
                  <Typography color="text.secondary" variant="caption" sx={{ display: 'block', mt: 0.75 }}>
                    1-100; mặc định 5
                  </Typography>
                </Box>
                <Typography variant="subtitle1" sx={{ mb: 0.5 }}>Danh sách Endpoint được phép</Typography>
                <Box component="textarea"                 aria-label="Danh sách Endpoint JWT được phép" value={jwtAllowlistText} placeholder={'[\n  {"method":"GET","path":"/api/orders"}\n]'} onChange={(event) => setJwtAllowlistText(event.target.value)} sx={{ boxSizing: 'border-box', width: '100%', maxWidth: 560, minHeight: 110, px: 2, py: 1.5, borderRadius: 1, border: '1px solid #334155', backgroundColor: '#111827', color: '#E5E7EB', fontFamily: 'monospace', fontSize: '0.9rem', resize: 'vertical' }} />
              </CardContent>
            </Card>

            <Card component="section">
              <CardContent>
                <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 2, flexWrap: 'wrap' }}>
                  <Typography variant="h6">BOLA</Typography>
                  <FormControlLabel disabled={loading} control={<Checkbox checked={selectedModules.bola} onChange={(event) => setSelectedModules((current) => ({ ...current, bola: event.target.checked }))} />} label="Bật trong lượt quét" />
                </Box>
                <Box sx={{ maxWidth: 260 }}>
                  <Typography variant="body2" sx={{ mb: 0.5 }}>Ngân sách detail request BOLA trong một lượt quét</Typography>
                  <Box component="input" type="number" min="1" max="100" aria-label="Ngân sách detail request BOLA" value={scanMode === 'full' ? fullBolaRequestBudget : bolaRequestBudget} onChange={(event) => { const value = Number(event.target.value); if (Number.isInteger(value) && value >= 1 && value <= 100) { if (scanMode === 'full') setFullBolaRequestBudget(value); else setBolaRequestBudget(value) } }} sx={{ boxSizing: 'border-box', width: '100%', px: 2, py: 1.5, borderRadius: 1, border: '1px solid #334155', backgroundColor: '#111827', color: '#E5E7EB', fontSize: '1rem' }} />
                  <Typography color="text.secondary" variant="caption" sx={{ display: 'block', mt: 0.75 }}>
                    1-100 detail request; mặc định {scanMode === 'full' ? 100 : 10}. Baseline request được thống kê riêng.
                  </Typography>
                </Box>
              </CardContent>
            </Card>

            <Card component="section">
              <CardContent>
                <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 2, flexWrap: 'wrap' }}>
                  <Typography variant="h6">Giới hạn số yêu cầu</Typography>
                  <FormControlLabel disabled={loading} control={<Checkbox checked={selectedModules.rate_limit} onChange={(event) => setSelectedModules((current) => ({ ...current, rate_limit: event.target.checked }))} />} label="Bật trong lượt quét" />
                </Box>
                <Box sx={{ maxWidth: 260 }}>
                  <Typography variant="body2" sx={{ mb: 0.5 }}>Số yêu cầu tối đa cho mỗi Endpoint</Typography>
                  <Box component="input" type="number" min="1" max="1000" aria-label="Số yêu cầu giới hạn số yêu cầu tối đa" value={rateLimitRequestBudget} onChange={(event) => { const value = Number(event.target.value); if (Number.isInteger(value) && value >= 1 && value <= 1000) setRateLimitRequestBudget(value) }} sx={{ boxSizing: 'border-box', width: '100%', px: 2, py: 1.5, borderRadius: 1, border: '1px solid #334155', backgroundColor: '#111827', color: '#E5E7EB', fontSize: '1rem' }} />
                  <Typography color="text.secondary" variant="caption" sx={{ display: 'block', mt: 0.75 }}>
                    1-1.000; mặc định 20
                  </Typography>
                </Box>
              </CardContent>
            </Card>

            <Card component="section">
              <CardContent>
                <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 2, flexWrap: 'wrap' }}>
                  <Typography variant="h6">Kiểm tra truy cập qua API Gateway</Typography>
                  <FormControlLabel
                    disabled={loading}
                    control={(
                      <Checkbox
                        checked={selectedModules.gateway_bypass}
                        onChange={(event) => setSelectedModules((current) => ({
                          ...current,
                          gateway_bypass: event.target.checked,
                        }))}
                      />
                    )}
                    label="Bật trong lượt quét"
                  />
                </Box>
                <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 260px))' }}>
                  <Box>
                    <Typography variant="body2" sx={{ mb: 0.5 }}>Cổng bắt đầu</Typography>
                    <Box
                      component="input"
                      type="number"
                      min="1"
                      aria-label="Cổng bắt đầu kiểm tra truy cập qua API Gateway"
                      value={gatewayBypassPortStart}
                      placeholder="Tự động"
                      disabled={scanMode === 'full'}
                      onChange={(event) => setGatewayBypassPortStart(event.target.value)}
                      sx={{ boxSizing: 'border-box', width: '100%', px: 2, py: 1.5, borderRadius: 1, border: '1px solid #334155', backgroundColor: '#111827', color: '#E5E7EB', fontSize: '1rem' }}
                    />
                  </Box>
                  <Box>
                    <Typography variant="body2" sx={{ mb: 0.5 }}>Cổng kết thúc</Typography>
                    <Box
                      component="input"
                      type="number"
                      min="1"
                      aria-label="Cổng kết thúc kiểm tra truy cập qua API Gateway"
                      value={gatewayBypassPortEnd}
                      placeholder="Tự động"
                      disabled={scanMode === 'full'}
                      onChange={(event) => setGatewayBypassPortEnd(event.target.value)}
                      sx={{ boxSizing: 'border-box', width: '100%', px: 2, py: 1.5, borderRadius: 1, border: '1px solid #334155', backgroundColor: '#111827', color: '#E5E7EB', fontSize: '1rem' }}
                    />
                  </Box>
                </Box>
                <Typography color="text.secondary" variant="body2" sx={{ mt: 1.5 }}>
                </Typography>
              </CardContent>
            </Card>

            <Card component="section">
              <CardContent>
                <Typography variant="h6" sx={{ mb: 0.5 }}>Khám phá API</Typography>
                <Typography color="text.secondary" variant="body2" sx={{ mb: 2 }}>
                </Typography>
                <Box sx={{ display: 'grid', gap: 2, gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))' }}>
                  <Box>
                    <Typography variant="body2" sx={{ mb: 0.5 }}>
                      Danh sách đường dẫn mặc định
                    </Typography>
                    <FormControl fullWidth size="small">
                      <Select
                        id="settings-wordlist"
                        value={selectedWordlist}
                        inputProps={{ 'aria-label': 'Danh sách đường dẫn mặc định' }}
                        onChange={(event) => setSelectedWordlist(event.target.value)}
                        disabled={wordlistLoading || wordlists.length === 0}
                      >
                        {wordlists.map((wordlist) => (
                          <MenuItem key={wordlist.id} value={wordlist.id}>
                            {wordlist.name} ({Number(wordlist.line_count ?? 0).toLocaleString()} đường dẫn)
                            {wordlist.id === defaultWordlistFile ? ' (mặc định)' : ''}
                          </MenuItem>
                        ))}
                      </Select>
                    </FormControl>
                    <Typography color="text.secondary" variant="caption" sx={{ display: 'block', mt: 0.75 }}>
                    </Typography>
                  </Box>
                  <Box>
                    <Typography variant="body2" sx={{ mb: 0.5 }}>
                      Giới hạn đường dẫn tìm tệp
                    </Typography>
                    <Box
                      component="input"
                      type="number"
                      min="1"
                      max={fileWordlistLimitMax}
                      aria-label="Giới hạn đường dẫn tìm tệp"
                      value={effectiveFileWordlistLimit}
                      onChange={(event) => {
                        const value = Number(event.target.value)
                        if (Number.isInteger(value) && value >= 1 && value <= fileWordlistLimitMax) {
                          setFileWordlistLimit(value)
                        }
                      }}
                      sx={{
                        boxSizing: 'border-box',
                        width: '100%',
                        px: 2,
                        py: 1.5,
                        borderRadius: 1,
                        border: '1px solid #334155',
                        backgroundColor: '#111827',
                        color: '#E5E7EB',
                        fontSize: '1rem',
                      }}
                    />
                    <Typography color="text.secondary" variant="caption" sx={{ display: 'block', mt: 0.75 }}>
                      1-{fileWordlistLimitMax.toLocaleString()}; mặc định 100
                    </Typography>
                  </Box>
                  <Box>
                    <Typography variant="body2" sx={{ mb: 0.5 }}>
                      Giới hạn đường dẫn Kiterunner
                    </Typography>
                    <Box
                      component="input"
                      type="number"
                      min="1"
                      max={kiterunnerLimitMax}
                      aria-label="Giới hạn đường dẫn Kiterunner"
                      value={effectiveKiterunnerLimit}
                      onChange={(event) => {
                        const value = Number(event.target.value)
                        if (Number.isInteger(value) && value >= 1 && value <= kiterunnerLimitMax) {
                          setKiterunnerLimit(value)
                        }
                      }}
                      sx={{
                        boxSizing: 'border-box',
                        width: '100%',
                        px: 2,
                        py: 1.5,
                        borderRadius: 1,
                        border: '1px solid #334155',
                        backgroundColor: '#111827',
                        color: '#E5E7EB',
                        fontSize: '1rem',
                      }}
                    />
                    <Typography color="text.secondary" variant="caption" sx={{ display: 'block', mt: 0.75 }}>
                      1-{kiterunnerLimitMax.toLocaleString()}; mặc định 200
                    </Typography>
                  </Box>
                </Box>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, flexWrap: 'wrap', mt: 2 }}>
                  <Box
                    component="button"
                    type="button"
                    onClick={() => {
                      setWordlistLoading(true)
                      refreshWordlists()
                    }}
                    disabled={wordlistLoading}
                    sx={{
                      px: 1.75,
                      py: 0.875,
                      border: '1px solid #334155',
                      borderRadius: 1,
                      backgroundColor: 'transparent',
                      color: 'text.primary',
                      cursor: wordlistLoading ? 'default' : 'pointer',
                    }}
                  >
                    {wordlistLoading ? 'Đang tải...' : 'Làm mới danh sách'}
                  </Box>
                </Box>
                {wordlistError && (
                  <Alert severity="error" sx={{ mt: 2 }}>{wordlistError}</Alert>
                )}
              </CardContent>
            </Card>

          </Box>
        )}
      </Box>
    </Box>
  )
}

export default App