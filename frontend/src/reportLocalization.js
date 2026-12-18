const reportTranslations = {
  automatic: 'Tự động chọn Endpoint phù hợp',
  automatic_local_lab: 'Tự động chọn Endpoint phù hợp',
  'Automatic JWT selection is disabled for this scan; enable the JWT authentication module to test eligible endpoints automatically.':
    'Cách chọn Endpoint tự động đang tắt trong lượt quét này; hãy bật module JWT / Xác thực để kiểm tra các Endpoint đủ điều kiện.',
  confirmed: 'Đã xác nhận',
  potential: 'Lỗ hổng tiềm ẩn',
  inconclusive: 'Chưa đủ thông tin',
  not_detected: 'Không phát hiện lỗ hổng trong phạm vi kiểm thử',
  not_tested: 'Chưa kiểm tra',
  tested: 'Đã kiểm tra',
  passive_only: 'Chỉ đánh giá thụ động',
  complete: 'Đã kiểm tra đầy đủ',
  partial: 'Kiểm tra một phần',
  'Partially tested': 'Đã kiểm tra một phần',
  'Not tested': 'Chưa kiểm tra',
  protected: 'Đã được bảo vệ',
  completed: 'Đã hoàn tất',
  failed: 'Gặp lỗi',
  error: 'Gặp lỗi',
  cancelled: 'Đã dừng',
  running: 'Đang chạy',
  skipped: 'Bị bỏ qua',
  discovered: 'Đã tìm thấy',
  verified: 'Đã xác minh',
  blocked: 'Bị chặn',
  not_found: 'Không tìm thấy',
  not_confirmed: 'Chưa xác nhận',
  not_attempted: 'Chưa thực hiện',
  not_run: 'Chưa chạy',
  not_implemented: 'Chưa triển khai',
  unknown: 'Chưa rõ',
  UNKNOWN: 'Không rõ',
  unavailable: 'Không có',
  unauthenticated: 'Chưa đăng nhập',
  authenticated: 'Đã đăng nhập',
  authentication: 'Xác thực',
  resource_by_id: 'Tài nguyên theo ID',
  resource_collection: 'Nhóm tài nguyên',
  found: 'Đã tìm thấy',
  succeeded: 'Thành công',
  success: 'Thành công',
  selected: 'Đã chọn',
  not_selected: 'Chưa chọn',
  sent: 'Đã gửi',
  not_sent: 'Chưa gửi',
  request_sent: 'Đã gửi yêu cầu',
  request_timeout: 'Yêu cầu hết thời gian chờ',
  request_error: 'Yêu cầu gặp lỗi',
  not_applicable: 'Không áp dụng',
  without_token: 'Không có Token',
  invalid_token: 'Token không hợp lệ',
  valid_token: 'Token hợp lệ',
  expired_token: 'Token hết hạn',
  active_bola_detail: 'Kiểm tra quyền truy cập chi tiết',
  jwt_authentication: 'JWT / Xác thực',
  bola: 'BOLA',
  rate_limit: 'Giới hạn số yêu cầu',
  gateway_bypass: 'Kiểm tra truy cập qua API Gateway',
  controlled_burst: 'Kiểm tra giới hạn số yêu cầu',
  'API Discovery': 'Tìm kiếm API',
  'File Discovery': 'Tìm kiếm tệp',
  'Gateway Bypass': 'Kiểm tra truy cập qua API Gateway',
  'Gateway Bypass diagnostics': 'Chi tiết kiểm tra truy cập qua API Gateway',
  'JWT / Authentication': 'JWT / Xác thực',
  'Rate Limit': 'Giới hạn số yêu cầu',
  kiterunner_seeded: 'Kiterunner theo danh sách gợi ý',
  gateway_verification: 'Xác minh API Gateway',
  wordlist: 'Danh sách đường dẫn',
  'Discovery only': 'Chỉ tìm kiếm Endpoint',
  'No target selected': 'Chưa chọn mục tiêu',
  'Other security finding': 'Other security finding',
  'Active BOLA requests': 'Yêu cầu kiểm tra BOLA chủ động',
  'not_vulnerable_in_test': 'Không phát hiện vấn đề trong phép thử',
  'not_detected_in_this_test': 'Không phát hiện vấn đề trong phép thử',
  'http_success': 'HTTP thành công',
  'out_of_baseline': 'Khác dữ liệu đối chiếu',
  'matched_baseline': 'Khớp dữ liệu đối chiếu',
  'not_correlated': 'Chưa đối chiếu được',
  'captured': 'Đã ghi nhận',
  'login_succeeded': 'Đăng nhập thành công',
  'login_failed': 'Đăng nhập thất bại',
  'request_failed': 'Gửi yêu cầu thất bại',
  'no_token': 'Không có Token',
  'no_session': 'Không có phiên đăng nhập',
  'timeout': 'Hết thời gian chờ',
  'round_robin': 'Lần lượt',
  'top_n': 'Chọn các mục đầu danh sách',
  'all_eligible': 'Tất cả mục đủ điều kiện',
  'HTTP status': 'Mã HTTP',
  'Rate Limit Testing': 'Kiểm tra giới hạn số yêu cầu',
  'BOLA Budget Preview': 'Dự kiến ngân sách BOLA',
  'JWT / Authentication module was not enabled.': 'Module JWT / Xác thực chưa được bật.',
  'Rate Limit module was not enabled.': 'Module giới hạn số yêu cầu chưa được bật.',
  'BOLA module was not enabled.': 'Module BOLA chưa được bật.',
  'Gateway Bypass module was not enabled.': 'Module Gateway Bypass chưa được bật.',
  'Gateway and direct-backend comparison requests were sent.':
    'Đã gửi request đối chiếu qua Gateway và trực tiếp đến Backend.',
  'JWT / Authentication request(s) were sent.': 'Đã gửi request kiểm tra JWT / Xác thực.',
  'Rate Limit request(s) were sent.': 'Đã gửi request kiểm tra giới hạn số yêu cầu.',
  'BOLA baseline/detail request(s) were sent.': 'Đã gửi request Baseline hoặc request detail để kiểm tra BOLA.',
  'Only passive evidence was analyzed; no BOLA request was sent.':
    'Chỉ phân tích bằng chứng thụ động; không gửi request BOLA.',
  'Endpoint path does not match a supported BOLA resource type.':
    'Đường dẫn Endpoint không khớp loại tài nguyên BOLA được hỗ trợ.',
  'BOLA analysis applies to discovered GET endpoints only.':
    'Phân tích BOLA chỉ áp dụng cho Endpoint GET được phát hiện.',
  'Gateway Bypass applies to static GET endpoints only.':
    'Gateway Bypass chỉ áp dụng cho Endpoint GET tĩnh.',
  'No comparable Gateway and backend result was recorded for this Endpoint.':
    'Không ghi nhận kết quả đối chiếu Gateway và Backend cho Endpoint này.',
  'Endpoint did not meet JWT protected-resource criteria.':
    'Endpoint không đáp ứng tiêu chí tài nguyên cần xác thực của JWT.',
  'Endpoint does not match Rate Limit applicability criteria.':
    'Endpoint không đáp ứng tiêu chí áp dụng của kiểm tra giới hạn số yêu cầu.',
  'Endpoint was discovered but was not included in the resolved security-test inventory.':
    'Đã phát hiện Endpoint nhưng không đưa vào danh sách kiểm thử bảo mật đã phân giải.',
  'Endpoint was excluded from the security test inventory.':
    'Endpoint bị loại khỏi danh sách kiểm thử bảo mật.',
  'Endpoint is outside the explicitly configured JWT allowlist.':
    'Endpoint nằm ngoài danh sách JWT allowlist được cấu hình rõ ràng.',
  'BOLA endpoint-group selection limit was reached.':
    'Endpoint chưa được kiểm tra do giới hạn nhóm Endpoint của chế độ quét này.',
  'BOLA endpoint was not selected for this scan mode.':
    'Endpoint BOLA chưa được chọn trong chế độ quét này.',
  'Active BOLA detail checks are limited to local loopback targets; authenticated credentials do not override this guardrail.':
    'Kiểm tra BOLA chủ động chỉ áp dụng cho mục tiêu loopback nội bộ; thông tin đăng nhập không thể bỏ qua giới hạn an toàn này.',
  'BOLA analysis used collected evidence only; no BOLA request was sent.':
    'Phân tích BOLA chỉ sử dụng bằng chứng đã thu thập; không gửi request BOLA.',
  'Scan cancelled before the authenticated BOLA baseline request.':
    'Lượt quét bị hủy trước khi gửi request Baseline BOLA đã xác thực.',
  'Scan cancelled before the BOLA detail request was sent.':
    'Lượt quét bị hủy trước khi gửi request detail BOLA.',
  'Gateway Bypass did not complete with comparable service evidence.':
    'Bước kiểm tra API Gateway chưa có đủ bằng chứng để so sánh.',
  'Some discovered endpoints were not actually tested.':
    'Một số Endpoint tìm thấy chưa được kiểm tra.',
  'One or more test cases were skipped.':
    'Có phép thử đã bị bỏ qua.',
  'One or more test cases were inconclusive.':
    'Có phép thử chưa đủ thông tin để kết luận.',
  'One or more test cases had request errors.':
    'Có phép thử gặp lỗi khi gửi yêu cầu.',
  'Some JWT test cases are not implemented.':
    'Một số phép thử JWT chưa được triển khai.',
  'Scan failed before evidence collection completed.':
    'Lượt quét gặp lỗi trước khi thu thập đủ thông tin.',
  'unknown content type': 'Không rõ loại nội dung',
  'No response': 'Không có phản hồi',
  Confirmed: 'Đã xác nhận',
  Potential: 'Lỗ hổng tiềm ẩn',
  Inconclusive: 'Chưa đủ thông tin',
  'Not detected in this test': 'Chưa phát hiện trong lần kiểm tra này',
  'Not implemented': 'Chưa được triển khai',
  'Not reported': 'Chưa có thông tin',
  'No reason reported.': 'Chưa có lý do.',
  'Untested / skipped': 'Chưa kiểm tra / bị bỏ qua',
  'Not reported.': 'Chưa có thông tin.',
  critical: 'nghiêm trọng',
  high: 'cao',
  medium: 'trung bình',
  low: 'thấp',
  'Request scope not reported.': 'Chưa có thông tin về phạm vi yêu cầu.',
  'No eligible discovered GET endpoints were tested for rate limiting.':
    'Không có Endpoint GET phù hợp được kiểm tra giới hạn số yêu cầu.',
  'The endpoint returned HTTP 429, indicating throttling in the tested burst.':
    'Endpoint trả HTTP 429, cho thấy yêu cầu bị giới hạn trong đợt đã kiểm tra.',
  'The complete bounded burst returned HTTP 401 to every probe. No throttling response was observed for unauthenticated requests; authenticated rate-limit behavior remains untested.':
    'Toàn bộ đợt yêu cầu có giới hạn đều nhận HTTP 401. Không quan sát thấy phản hồi giới hạn đối với yêu cầu chưa xác thực; hành vi giới hạn khi đã xác thực chưa được kiểm tra.',
  'The complete authenticated burst returned HTTP 401 to every probe; the supplied session was not accepted, so rate limiting could not be assessed for this endpoint.':
    'Toàn bộ đợt yêu cầu đã xác thực đều nhận HTTP 401; phiên được cung cấp không được chấp nhận nên chưa thể đánh giá giới hạn số yêu cầu của Endpoint.',
  'The endpoint denied the probe with HTTP 401/403 before the complete burst; no rate-limit conclusion is supported.':
    'Endpoint từ chối yêu cầu bằng HTTP 401/403 trước khi hoàn tất đợt kiểm tra; chưa đủ cơ sở kết luận về giới hạn số yêu cầu.',
  'One or more probes failed or timed out.':
    'Một hoặc nhiều yêu cầu kiểm tra gặp lỗi hoặc hết thời gian chờ.',
  'Rate-limit headers were observed, but the tested burst did not trigger a throttling response.':
    'Đã quan sát Header giới hạn số yêu cầu, nhưng đợt kiểm tra chưa kích hoạt phản hồi điều tiết.',
  'The response pattern was not sufficient to classify rate-limit behavior.':
    'Mẫu phản hồi chưa đủ để phân loại hành vi giới hạn số yêu cầu.',
  'The per-Endpoint rate-limit request limit or cancellation stopped the endpoint test before the complete baseline and burst.':
    'Giới hạn request theo từng Endpoint hoặc thao tác dừng đã kết thúc phép thử Endpoint trước khi hoàn tất Baseline và đợt yêu cầu.',
  'HTTP request failed.': 'Yêu cầu HTTP gặp lỗi.',
  'HTTP client could not complete the test.':
    'HTTP client không thể hoàn tất phép thử.',
  'Active Gateway and service checks require the exact target origin or an explicitly authorized origin on the same hostname.':
    'Kiểm tra chủ động API Gateway và dịch vụ yêu cầu đúng origin mục tiêu hoặc origin cùng hostname đã được cho phép rõ ràng.',
  'Discovery did not verify this endpoint as a found route.':
    'Discovery chưa xác minh Endpoint này là một route đã tìm thấy.',
  'Only static discovered GET endpoints can be checked.':
    'Chỉ có thể kiểm tra các Endpoint GET tĩnh được Discovery tìm thấy.',
  'Discovery did not provide local Gateway origins to compare.':
    'Discovery không cung cấp origin API Gateway nội bộ để so sánh.',
  'Standard Scan omits repeated resource-ID variants; Full Scan includes them.':
    'Standard Scan bỏ qua các biến thể lặp lại của ID tài nguyên; Full Scan có bao gồm các biến thể này.',
  'No eligible static GET endpoints were found in Discovery.':
    'Discovery không tìm thấy Endpoint GET tĩnh phù hợp.',
  'The port appears in the input URL or a discovered Gateway origin and is excluded from service candidates.':
    'Cổng này có trong URL đầu vào hoặc origin API Gateway đã tìm thấy nên bị loại khỏi danh sách ứng viên dịch vụ.',
  'The local hostname could not be resolved; its ports were not checked.':
    'Không thể phân giải hostname nội bộ; các cổng của hostname này chưa được kiểm tra.',
  'No HTTP-listening ports were found in the selected local port range after excluding Gateway ports.':
    'Không tìm thấy cổng lắng nghe HTTP trong dải cổng nội bộ đã chọn sau khi loại trừ các cổng API Gateway.',
  'This candidate port did not return an HTTP/API response for the discovered endpoints or their repeated route prefixes.':
    'Cổng ứng viên này không trả phản hồi HTTP/API cho các Endpoint đã tìm thấy hoặc tiền tố route lặp lại của chúng.',
  'A service origin was verified, but no eligible discovered endpoints remained for Gateway/direct comparison.':
    'Đã xác minh origin dịch vụ nhưng không còn Endpoint phù hợp được Discovery tìm thấy để so sánh qua API Gateway và truy cập trực tiếp.',
  'No non-Gateway port returned an HTTP/API response for the discovered endpoints or their repeated route prefixes.':
    'Không có cổng ngoài API Gateway nào trả phản hồi HTTP/API cho các Endpoint đã tìm thấy hoặc tiền tố route lặp lại của chúng.',
  'Gateway response was unavailable.': 'Không có phản hồi từ API Gateway.',
  'Direct service response was unavailable.':
    'Không có phản hồi từ dịch vụ trực tiếp.',
  'The direct response did not identify an HTTP/API service.':
    'Phản hồi trực tiếp không xác định được dịch vụ HTTP/API.',
  'The direct service also enforced an access-denial response.':
    'Dịch vụ trực tiếp cũng trả phản hồi từ chối truy cập.',
  'The observed responses did not establish a Gateway-only access control.':
    'Các phản hồi quan sát được chưa chứng minh cơ chế kiểm soát truy cập chỉ có tại API Gateway.',
  'No endpoint assessments are available for this scan.':
    'Lượt quét này chưa có kết quả kiểm tra Endpoint.',
  'No test cases recorded.': 'Chưa ghi nhận trường hợp kiểm tra nào.',
  'Skipped and not-implemented cases are separate counts.':
    'Các phép thử bị bỏ qua và chưa triển khai được tính riêng.',
  'No Authorization header.': 'Không có Header Authorization.',
  'Whether this endpoint is intended to require authentication.':
    'Chưa xác định Endpoint này có cần xác thực hay không.',
  'Structurally valid JWT with an intentionally random, invalid HS256 signature sent as a Bearer token; token value is omitted.':
    'Gửi JWT có cấu trúc hợp lệ nhưng chữ ký HS256 sai ngẫu nhiên, dùng scheme Bearer; không hiển thị giá trị Token.',
  'Expired-token probing is not implemented; MicroScan will not infer a signing key or forge an expired token.':
    'Chưa triển khai kiểm tra Token hết hạn; MicroScan không suy đoán khóa ký hoặc tạo Token hết hạn.',
  'The response summary is partial.':
    'Tóm tắt phản hồi chưa đầy đủ.',
  'The same response also indicated authorization denial. Sanitized record-field evidence is retained; verify whether these are resource records or an error-envelope artifact.':
    'Cùng phản hồi cũng cho thấy bị từ chối phân quyền. Bằng chứng trường dữ liệu đã ẩn thông tin nhạy cảm; hãy xác minh đây là dữ liệu tài nguyên hay phần lỗi của phản hồi.',
  'The same response also indicated authorization denial. Sanitized record-shaped evidence is retained, but the conflict requires verification.':
    'Cùng phản hồi cũng cho thấy bị từ chối phân quyền. Bằng chứng dữ liệu giống tài nguyên đã ẩn thông tin nhạy cảm, nhưng cần xác minh mâu thuẫn này.',
  'The same response also indicated authorization denial, and its evidence summary is partial or truncated. Sanitized record-shaped evidence is retained, but the conflict requires verification.':
    'Cùng phản hồi cũng cho thấy bị từ chối phân quyền, đồng thời tóm tắt bằng chứng chưa đầy đủ hoặc bị cắt. Bằng chứng dữ liệu giống tài nguyên đã ẩn thông tin nhạy cảm, nhưng cần xác minh mâu thuẫn này.',
  'Sanitized record-shaped resource evidence was observed, but the response evidence summary is partial or truncated.':
    'Đã quan sát bằng chứng dữ liệu tài nguyên đã ẩn thông tin nhạy cảm, nhưng tóm tắt bằng chứng phản hồi chưa đầy đủ hoặc bị cắt.',
  'The response returned structured data, but explicit endpoint policy metadata marks the resource as public; no JWT weakness was detected in this test.':
    'Phản hồi trả dữ liệu có cấu trúc, nhưng metadata chính sách của Endpoint xác định tài nguyên công khai; phép thử này không phát hiện điểm yếu JWT.',
  'The server returned an authentication challenge and no protected data was observed. This result applies only to this test case.':
    'Máy chủ trả yêu cầu xác thực nhưng không quan sát thấy dữ liệu được bảo vệ. Kết quả này chỉ áp dụng cho phép thử này.',
  'The available response evidence indicated an authorization denial and no protected data was observed. This result applies only to this test case.':
    'Bằng chứng phản hồi cho thấy bị từ chối phân quyền và không quan sát thấy dữ liệu được bảo vệ. Kết quả này chỉ áp dụng cho phép thử này.',
  'Authorization denial was indicated, but the response body was unavailable, non-JSON, or only partially summarized; resource disclosure could not be reliably excluded.':
    'Có dấu hiệu bị từ chối phân quyền, nhưng phần thân phản hồi không có, không phải JSON hoặc chỉ được tóm tắt một phần; chưa thể loại trừ khả năng lộ dữ liệu.',
  'The successful HTTP response contained no observable resource data or explicit authorization decision; the available body is insufficient to assess this case.':
    'Phản hồi HTTP thành công không có dữ liệu tài nguyên quan sát được hoặc quyết định phân quyền rõ ràng; phần thân hiện có chưa đủ để đánh giá.',
  'The response did not establish the endpoint\'s expected authorization policy or provide enough evidence to assess this test case.':
    'Phản hồi chưa xác định chính sách phân quyền dự kiến của Endpoint hoặc chưa cung cấp đủ bằng chứng để đánh giá phép thử này.',
  'The configured-token response did not contain resource data or an explicit authorization decision; this case is inconclusive.':
    'Phản hồi với Token đã cấu hình không có dữ liệu tài nguyên hoặc quyết định phân quyền rõ ràng; trường hợp này chưa đủ dữ liệu.',
  'The configured token returned structured resource data. This is a positive-control result and is assessed independently of other cases.':
    'Token đã cấu hình trả dữ liệu tài nguyên có cấu trúc. Đây là kết quả kiểm soát dương và được đánh giá độc lập với các phép thử khác.',
  'The endpoint denied the configured token; token validity or endpoint authorization requirements could not be established.':
    'Endpoint từ chối Token đã cấu hình; chưa thể xác định Token có hợp lệ hay Endpoint có yêu cầu phân quyền.',
  'The authenticated response contains conflicting denial and resource-data signals; the valid-token outcome cannot be determined reliably.':
    'Phản hồi đã xác thực có cả dấu hiệu từ chối và dữ liệu tài nguyên; chưa thể xác định chắc chắn kết quả với Token hợp lệ.',
  'One or more independent JWT test cases could not be assessed from sufficient response evidence.':
    'Một hoặc nhiều phép thử JWT độc lập chưa có đủ bằng chứng phản hồi để đánh giá.',
  'No-token and invalid-token requests were denied without resource records, and the configured-token request returned resource records. This is limited to these cases; expired-token coverage may remain incomplete.':
    'Yêu cầu không có Token và yêu cầu Token không hợp lệ bị từ chối, không trả dữ liệu tài nguyên; yêu cầu với Token đã cấu hình trả dữ liệu tài nguyên. Kết quả này chỉ áp dụng cho các trường hợp trên; phạm vi kiểm tra Token hết hạn có thể còn thiếu.',
  'The endpoint\'s authorization behavior and expected access policy could not be established from the available independent test-case evidence.':
    'Chưa thể xác định cách phân quyền và chính sách truy cập dự kiến của Endpoint từ bằng chứng của các phép thử độc lập hiện có.',
  'Request timed out.': 'Yêu cầu hết thời gian chờ.',
  'Request failed to reach the configured target.':
    'Yêu cầu không kết nối được đến mục tiêu đã cấu hình.',
  'No suitable discovered GET endpoint was available; MicroScan will not invent a probe path.':
    'Không tìm thấy Endpoint GET phù hợp; MicroScan không tự tạo đường dẫn kiểm tra.',
  'No eligible login candidate was found; valid-token testing was skipped.':
    'Không tìm thấy đường dẫn đăng nhập phù hợp; đã bỏ qua kiểm tra Token hợp lệ.',
  'Automatic login failed or could not run for all eligible candidates; no token or session was available.':
    'Đăng nhập tự động thất bại hoặc không thể chạy với tất cả ứng viên phù hợp; không có Token hoặc phiên đăng nhập.',
  'No user-provided login configuration is available; unauthenticated checks ran, but authenticated coverage is unavailable.':
    'Không có cấu hình đăng nhập do người dùng cung cấp; đã chạy kiểm tra không xác thực nhưng chưa có phạm vi xác thực.',
  'Authenticated request attempted but no response was available.':
    'Đã gửi yêu cầu xác thực nhưng không nhận được phản hồi.',
  'Token obtained using the configured login flow; token value omitted.':
    'Token lấy từ luồng đăng nhập đã cấu hình; không hiển thị giá trị Token.',
  'No valid token request sent.': 'Chưa gửi yêu cầu với Token hợp lệ.',
  'No request sent.': 'Chưa gửi yêu cầu.',
  'All recorded test cases completed.': 'Tất cả phép thử đã ghi nhận đều đã hoàn tất.',
  'The request did not complete.': 'Yêu cầu chưa hoàn tất.',
  'The response body explicitly indicated an authorization denial despite the HTTP status. No protected data was observed; this result applies only to this test case.':
    'Phần thân phản hồi cho thấy bị từ chối phân quyền dù mã HTTP khác. Không quan sát thấy dữ liệu được bảo vệ; kết quả này chỉ áp dụng cho phép thử này.',
  'The server returned HTTP 401/403 and no protected data was observed.':
    'Máy chủ trả HTTP 401/403 và không quan sát thấy dữ liệu được bảo vệ.',
  'Authentication Setup': 'Thiết lập xác thực',
  'BOLA Testing': 'Kiểm tra BOLA',
  'Security Testing': 'Kiểm tra bảo mật',
  'Completed with findings': 'Hoàn tất với kết quả',
  'No active BOLA requests were recorded. Active checks require an opted-in scan, an authenticated collection response, observed identifiers, and a discovered detail route.':
    'Không có yêu cầu kiểm tra BOLA chủ động. Để chạy, cần bật kiểm tra khi quét, có phản hồi đã xác thực, mã định danh và đường dẫn chi tiết.',
  'Direct service access bypasses Gateway control':
    'Direct service access bypasses Gateway control',
  'The Gateway denied the anonymous request while the direct service returned non-empty structured data.':
    'API Gateway từ chối yêu cầu không đăng nhập, nhưng dịch vụ trực tiếp trả dữ liệu có cấu trúc không rỗng.',
  'The Gateway denied the anonymous request while the direct service returned non-empty structured data. This was observed from the scanner environment; external reachability and authorization impact remain unverified.':
    'API Gateway từ chối yêu cầu không đăng nhập, nhưng dịch vụ trực tiếp trả dữ liệu có cấu trúc không rỗng. Kết quả này chỉ quan sát được từ môi trường scanner; khả năng truy cập từ bên ngoài và ảnh hưởng phân quyền vẫn chưa xác minh.',
  'The Gateway denied the anonymous request while the direct service returned a successful API response; authorization impact needs review.':
    'API Gateway từ chối yêu cầu không đăng nhập, nhưng dịch vụ trực tiếp trả phản hồi API thành công; cần xem lại ảnh hưởng đến phân quyền.',
  'No HTTP 429 or Retry-After response was observed across the complete baseline and burst in the tested scope; this does not prove that no rate limit exists outside this test window.':
    'Trong cả nhóm Baseline và đợt yêu cầu đã kiểm tra, không thấy HTTP 429 hoặc phản hồi Retry-After. Điều này không chứng minh Endpoint không có giới hạn ở ngoài cửa sổ kiểm tra.',
  'controlled baseline and burst':
    'Nhóm Baseline và đợt yêu cầu có kiểm soát',
  'Implement and verify a server-side rate-limit policy appropriate for the endpoint and caller identity; the tested request window is limited and cannot establish the absence of limits at other thresholds.':
    'Thiết lập và kiểm tra chính sách giới hạn số yêu cầu ở phía máy chủ, phù hợp với Endpoint và danh tính người gọi. Cửa sổ yêu cầu đã kiểm tra còn hạn chế nên không thể xác nhận không có giới hạn ở ngưỡng khác.',
  'Automatic selection is limited to 1 endpoint groups per scan; higher-priority candidates were selected first.':
    'Chọn tự động chỉ lấy 1 nhóm Endpoint mỗi lượt quét; các ứng viên ưu tiên cao hơn đã được chọn trước.',
  'The direct service enforced an access-denial response.':
    'Dịch vụ trực tiếp đã trả phản hồi từ chối truy cập.',
  'The observed responses did not establish a Gateway-only access control.':
    'Các phản hồi quan sát được chưa đủ để xác nhận kiểm soát truy cập chỉ có ở API Gateway.',
  'Anonymous GET with identical headers through the Gateway and directly to the discovered local service.':
    'Gửi GET không đăng nhập với cùng Header, một lần qua API Gateway và một lần trực tiếp đến dịch vụ nội bộ đã tìm thấy.',
  'Restrict direct access to backend services and enforce the intended authentication and authorization policy at the service.':
    'Hạn chế truy cập trực tiếp đến dịch vụ phía máy chủ và thực thi chính sách xác thực, phân quyền dự kiến tại dịch vụ.',
  'Discovery did not identify a protected-resource candidate or a 401/403 response.':
    'Bước tìm Endpoint chưa nhận ra Endpoint tài nguyên cần bảo vệ hoặc phản hồi 401/403.',
  'No rate limit detected in tested burst':
    'No rate limit detected in tested burst',
  'The authorization impact of the direct API response needs review.':
    'Cần xem lại ảnh hưởng phân quyền của phản hồi API trực tiếp.',
  'Direct backend access was observed from the scanner environment. External reachability and authorization impact remain unverified.':
    'Đã quan sát truy cập Backend trực tiếp từ môi trường scanner. Khả năng truy cập từ bên ngoài và ảnh hưởng phân quyền vẫn chưa được xác minh.',
  'All authentication removed: Authorization, Cookie, API Key and configured authentication mechanisms.':
    'Đã loại bỏ toàn bộ xác thực: Authorization, Cookie, API Key và cơ chế xác thực đã cấu hình.',
  'The report contains evidence for this finding.':
    'Báo cáo có bằng chứng liên quan đến kết quả này.',
  'The scan recorded evidence that may indicate a security issue at this endpoint.':
    'Lượt quét ghi nhận dấu hiệu có thể liên quan đến vấn đề bảo mật tại Endpoint này.',
  'An object may be accessible without confirming that the requester is authorized to access it.':
    'Có thể truy cập một đối tượng mà chưa xác nhận người gửi yêu cầu có quyền hay không.',
  'The endpoint may return protected data without successfully enforcing the expected authentication checks.':
    'Endpoint này có thể trả dữ liệu được bảo vệ mà chưa kiểm tra xác thực đúng cách.',
  'Vulnerabilities Confirmed': 'Đã xác nhận lỗ hổng',
  'Potential Vulnerabilities Found': 'Có dấu hiệu cần kiểm tra lại',
  'Scan Failed': 'Lượt quét gặp lỗi',
  'Inconclusive — Further Testing Required': 'Chưa đủ thông tin để kết luận',
  'No Vulnerabilities Detected in Tested Scope': 'Chưa thấy lỗ hổng trong phần đã kiểm tra',
  'At least one vulnerability was confirmed by the collected evidence.':
    'Bằng chứng cho thấy có ít nhất một lỗ hổng.',
  'Evidence indicates potential vulnerabilities, but further validation is needed before confirmation.':
    'Có dấu hiệu về lỗ hổng, nhưng cần kiểm tra thêm trước khi kết luận.',
  'The scan failed before sufficient evidence could be collected.':
    'Lượt quét gặp lỗi trước khi thu thập đủ bằng chứng.',
  'No vulnerabilities were confirmed in the completed checks. However, coverage is incomplete, so the system cannot be concluded free of vulnerabilities.':
    'Các phép thử đã hoàn tất chưa xác nhận lỗ hổng. Nhưng phạm vi còn thiếu nên chưa thể nói hệ thống không có lỗ hổng.',
  'No vulnerabilities were detected in the fully completed tested scope. This does not establish that the system is secure outside that scope.':
    'Phần đã quét đầy đủ không thấy lỗ hổng. Kết quả này không chứng minh các phần ngoài phạm vi an toàn.',
  'JWT authentication checks for scoped discovered HTTP endpoints; findings apply to the individual endpoint and request condition.':
    'Kiểm tra xác thực JWT trên các Endpoint HTTP được chọn. Kết quả áp dụng cho từng Endpoint và điều kiện gửi yêu cầu cụ thể.',
  'Anonymous GET checks for static endpoints from Discovery and verified local service ports only.':
    'Chỉ kiểm tra GET không cần đăng nhập trên các Endpoint tĩnh và cổng dịch vụ nội bộ đã xác minh.',
  'JWT endpoint GET probes only; excludes Discovery, login, and rate-limit module requests.':
    'Chỉ tính các yêu cầu GET kiểm tra JWT; không tính yêu cầu tìm Endpoint, đăng nhập và kiểm tra giới hạn số yêu cầu.',
  "Summary skipped_tests excludes not_implemented_test_cases. Both have raw status 'skipped'; these displayed summary buckets are mutually exclusive.":
    'Số phép thử bị bỏ qua không tính các phép thử chưa được triển khai. Hai nhóm được tách riêng để không đếm trùng.',
  'The scan was cancelled before all tests completed.':
    'Lượt quét đã dừng trước khi hoàn tất các phép thử.',
  'The scan was cancelled before completion.':
    'Lượt quét đã dừng trước khi hoàn tất.',
  'Scan Cancelled': 'Đã dừng lượt quét',
  'Scan completed': 'Đã hoàn tất lượt quét',
  'Inconclusive - Further Testing Required': 'Chưa đủ thông tin để kết luận',
  'JWT endpoint requests sent': 'Số yêu cầu JWT đã gửi',
  'JWT endpoint coverage': 'Phạm vi kiểm tra JWT',
  'Authentication available': 'Có xác thực',
  'Not individually checked': 'Chưa kiểm tra riêng',
  'No verified service origins were found from Discovery routes or their shared prefixes.':
    'Không tìm thấy Endpoint dịch vụ nào được xác minh từ các đường dẫn đã khám phá.',
  'No active BOLA requests were recorded.':
    'Không ghi nhận yêu cầu kiểm tra BOLA chủ động nào.',
  'No vulnerabilities detected in tested scope':
    'Chưa thấy lỗ hổng trong phần đã kiểm tra',
  'Rate limiting detected': 'Đã phát hiện giới hạn số yêu cầu',
  'Gateway Bypass did not run.': 'Không chạy bước kiểm tra API Gateway.',
  'No vulnerabilities were detected in the tested scope.':
    'Chưa phát hiện lỗ hổng trong phạm vi đã kiểm tra.',
  'Potential authorization weakness': 'Potential authorization weakness',
  'Authorization issue': 'Authorization issue',
  'Missing JWT': 'Missing JWT',
  'Invalid JWT signature accepted': 'Invalid JWT signature accepted',
  'Unauthenticated access to a resource': 'Unauthenticated access to a resource',
  'Protected data returned for an invalid-token probe':
    'Protected data returned for an invalid-token probe',
  'Invalid JWT accepted': 'Invalid JWT accepted',
  'Expired JWT accepted': 'Expired JWT accepted',
  'Confirmed Broken Object Level Authorization (BOLA)':
    'Confirmed Broken Object Level Authorization (BOLA)',
  'Potential unauthorized object access':
    'Potential Broken Object Level Authorization (BOLA)',
  'Protected data returned for an expired-token probe':
    'Protected data returned for an expired-token probe',
  'Potential missing rate limit in tested burst':
    'Potential missing rate limit in tested burst',
  'Potential direct backend access bypasses Gateway control':
    'Potential direct backend access bypasses Gateway control',
  "Review the endpoint's authorization policy.":
    'Rà soát chính sách phân quyền của Endpoint.',
  'Review and enforce the intended authorization policy.':
    'Rà soát và thực thi chính sách phân quyền dự kiến.',
  'Review whether this resource is intended to be public. If it is protected, enforce authentication and authorization on the server for every request.':
    'Xác nhận tài nguyên này có được phép truy cập công khai hay không. Nếu cần bảo vệ, hãy yêu cầu xác thực và phân quyền ở máy chủ cho mọi yêu cầu.',
  "Verify JWT signature, issuer, audience, expiry, and required claims before authorizing access; confirm the route's intended access policy.":
    'Kiểm tra chữ ký JWT, đơn vị phát hành, đối tượng nhận, thời hạn và các Claim bắt buộc trước khi cấp quyền truy cập; xác nhận chính sách truy cập dự kiến của đường dẫn.',
  'Enforce JWT expiration and reject expired tokens before authorizing access.':
    'Bắt buộc kiểm tra thời hạn JWT và từ chối Token hết hạn trước khi cấp quyền truy cập.',
  'The response contained resource-shaped data without a token. Confirm whether the endpoint is intended to be public before changing its behavior.':
    'Phản hồi có dữ liệu giống tài nguyên dù yêu cầu không có Token. Hãy xác nhận Endpoint có được phép công khai trước khi thay đổi hành vi.',
  'Document whether this endpoint is public or requires authentication.':
    'Ghi rõ Endpoint này được truy cập công khai hay yêu cầu xác thực.',
  'If protected, require an authenticated principal on every request.':
    'Nếu Endpoint cần bảo vệ, hãy yêu cầu danh tính đã xác thực trong mọi yêu cầu.',
  'Enforce resource, tenant, and role authorization in the service layer.':
    'Thực thi phân quyền theo tài nguyên, Tenant và vai trò ở tầng dịch vụ.',
  'Return a denial response without resource data when access is not allowed.':
    'Trả về phản hồi từ chối và không kèm dữ liệu tài nguyên khi không được phép truy cập.',
  'Repeat the request without credentials and confirm only intended public data is returned.':
    'Gửi lại yêu cầu không có thông tin xác thực và xác nhận chỉ dữ liệu được phép công khai mới được trả về.',
  'Confirm an authorized user can still access permitted data.':
    'Xác nhận người dùng được cấp quyền vẫn truy cập được dữ liệu phù hợp.',
  "Confirm the endpoint's intended access policy; public data is not a vulnerability by itself.":
    'Xác nhận chính sách truy cập dự kiến của Endpoint; dữ liệu công khai tự nó không phải là lỗ hổng.',
  'Resource-shaped data was returned for an invalid-token probe. Review whether the service validates the token before returning protected data.':
    'Dữ liệu giống tài nguyên đã được trả về khi kiểm tra Token không hợp lệ. Hãy rà soát việc dịch vụ xác thực Token trước khi trả dữ liệu được bảo vệ.',
  'Verify token signatures using a server-configured allowlist of algorithms.':
    'Xác minh chữ ký Token bằng danh sách thuật toán được cấu hình phía máy chủ.',
  'Validate issuer, audience, expiry, and required claims.':
    'Kiểm tra đơn vị phát hành, đối tượng nhận, thời hạn và các Claim bắt buộc.',
  'Reject invalid credentials before loading or returning protected resources.':
    'Từ chối thông tin xác thực không hợp lệ trước khi tải hoặc trả về tài nguyên được bảo vệ.',
  'Apply authorization checks to the requested resource after authentication.':
    'Kiểm tra quyền đối với tài nguyên được yêu cầu sau khi xác thực.',
  'Confirm missing, malformed, and invalid-signature tokens are denied.':
    'Xác nhận Token bị thiếu, sai định dạng hoặc có chữ ký không hợp lệ đều bị từ chối.',
  'Confirm a valid authorized token can access permitted data.':
    'Xác nhận Token hợp lệ và được cấp quyền có thể truy cập dữ liệu phù hợp.',
  "Use the endpoint's intended authentication policy to interpret the observed response.":
    'Dựa trên chính sách xác thực dự kiến của Endpoint để đánh giá phản hồi quan sát được.',
  'If an expired-token probe is supported, the service must reject expired credentials before returning protected data.':
    'Nếu có kiểm tra Token hết hạn, dịch vụ phải từ chối thông tin xác thực hết hạn trước khi trả dữ liệu được bảo vệ.',
  'Validate the token expiration claim on every authenticated request.':
    'Kiểm tra Claim thời hạn Token trong mọi yêu cầu đã xác thực.',
  'Reject expired tokens and require the documented re-authentication flow.':
    'Từ chối Token hết hạn và yêu cầu thực hiện quy trình xác thực lại đã được quy định.',
  'Keep token refresh handling separate from resource authorization.':
    'Tách riêng việc làm mới Token khỏi quy trình phân quyền tài nguyên.',
  'Confirm an expired token is denied and does not return protected data.':
    'Xác nhận Token hết hạn bị từ chối và không trả dữ liệu được bảo vệ.',
  'Confirm a valid, unexpired token retains its intended access.':
    'Xác nhận Token hợp lệ, chưa hết hạn vẫn có quyền truy cập như dự kiến.',
  'Expired-token probing is not currently implemented by MicroScan.':
    'MicroScan hiện chưa triển khai kiểm tra Token hết hạn.',
  'An authenticated request returned data for an identifier outside the captured collection baseline; verify object-level authorization.':
    'Yêu cầu đã xác thực trả về dữ liệu của mã định danh nằm ngoài Baseline đã thu thập; hãy kiểm tra phân quyền ở cấp đối tượng.',
  'An authenticated request returned data for an identifier outside the captured collection baseline, and an observed owner-like field differed from that baseline. These observations do not establish authorization policy or actual resource ownership.':
    'Yêu cầu đã xác thực trả về dữ liệu của mã định danh nằm ngoài Baseline đã thu thập, đồng thời trường có vẻ liên quan đến chủ sở hữu khác với Baseline. Những quan sát này không xác lập chính sách phân quyền hoặc quyền sở hữu tài nguyên thực tế.',
  'An authenticated request returned data for an identifier outside the captured collection baseline, and an observed owner-like field differed from that baseline. This is a signal to verify object-level authorization, not evidence that authentication failed or that access was unauthorized; the applicable policy, ownership, and sharing permissions remain unverified.':
    'Yêu cầu đã xác thực trả về dữ liệu của mã định danh nằm ngoài Baseline đã thu thập, đồng thời trường có vẻ liên quan đến chủ sở hữu khác với Baseline. Đây là dấu hiệu cần xác minh phân quyền ở cấp đối tượng, không phải bằng chứng lỗi xác thực hoặc truy cập trái phép; chính sách áp dụng, quyền sở hữu và quyền chia sẻ vẫn chưa được xác minh.',
  'An authenticated request for an identifier absent from the observed collection baseline returned a JSON resource object with an observed owner-like field that differs from the authenticated collection baseline. This is potential evidence only; the field comparison and baseline do not establish authorization policy or actual resource ownership.':
    'Yêu cầu đã xác thực trả về đối tượng JSON cho mã định danh không có trong Baseline đã quan sát, kèm trường có vẻ liên quan đến chủ sở hữu khác với Baseline xác thực. Đây chỉ là bằng chứng tiềm năng; việc so sánh trường và Baseline không xác lập chính sách phân quyền hoặc quyền sở hữu thực tế.',
  'An authenticated request for an identifier absent from the observed collection baseline returned a JSON resource object. This is potential evidence only; authorization policy and resource ownership were not established.':
    'Yêu cầu đã xác thực trả về đối tượng JSON cho mã định danh không có trong Baseline đã quan sát. Đây chỉ là dấu hiệu cần xem lại; chính sách phân quyền và quyền sở hữu tài nguyên chưa được xác định.',
  'Authenticated GET for an observed identifier outside the captured collection baseline.':
    'Gửi GET đã xác thực cho mã định danh được quan sát nhưng nằm ngoài Baseline đã thu thập.',
  'Authenticated BOLA evidence uses GET endpoints only.':
    'Bằng chứng BOLA đã xác thực chỉ sử dụng Endpoint GET.',
  'Authenticated endpoint request timed out.':
    'Yêu cầu đã xác thực đến Endpoint hết thời gian chờ.',
  'Authenticated endpoint request failed to reach the configured target.':
    'Yêu cầu đã xác thực đến Endpoint không kết nối được mục tiêu đã cấu hình.',
  'Authenticated session was used for the discovered GET endpoint.':
    'Đã sử dụng phiên xác thực cho Endpoint GET được tìm thấy.',
  'Authenticated session is unavailable; no detail request was sent.':
    'Không có phiên xác thực; chưa gửi yêu cầu đến route chi tiết.',
  'The authenticated collection baseline is unavailable.':
    'Không có Baseline của nhóm tài nguyên đã xác thực.',
  'Authenticated collection baseline is unavailable; comparison would not be reliable.':
    'Không có Baseline của nhóm tài nguyên đã xác thực nên phép so sánh sẽ không đáng tin cậy.',
  'No identifiers were observed in captured responses.':
    'Không quan sát thấy mã định danh trong các phản hồi đã ghi nhận.',
  'No discovered detail-route template matched this collection.':
    'Không có mẫu route chi tiết được tìm thấy khớp với nhóm tài nguyên này.',
  'The BOLA-specific request budget is exhausted.':
    'Đã dùng hết ngân sách yêu cầu dành cho BOLA.',
  'Authenticated detail request timed out.':
    'Yêu cầu xác thực đến route chi tiết hết thời gian chờ.',
  'Authenticated detail request failed to reach the local target.':
    'Yêu cầu xác thực đến route chi tiết không kết nối được mục tiêu nội bộ.',
  'Authenticated request attempted but no response was available.':
    'Đã gửi yêu cầu xác thực nhưng không có phản hồi.',
  'The response did not establish unauthorized object access.':
    'Phản hồi chưa chứng minh được việc truy cập đối tượng khi chưa được cấp quyền.',
  'Configured login established a session for selected modules.':
    'Đăng nhập đã cấu hình tạo được phiên cho các module đã chọn.',
  'Verify the intended access policy, including legitimate sharing; if the observed access is not permitted, enforce object-level authorization for every resource request.':
    'Xác minh chính sách truy cập dự kiến, bao gồm cả việc chia sẻ hợp lệ; nếu chính sách không cho phép truy cập đã quan sát, hãy thực thi phân quyền ở cấp đối tượng cho mọi yêu cầu tài nguyên.',
  'Verify how the server derives the caller identity from the authenticated principal.':
    'Xác minh cách máy chủ xác định danh tính người gọi từ principal đã xác thực.',
  'Derive the requester\'s identity from the authenticated principal, for example through the sub claim in a JWT.':
    'Xác định danh tính người gửi yêu cầu từ principal đã được xác thực, chẳng hạn thông qua claim sub trong JWT.',
  'Check ownership or access permission for each resource before returning data.':
    'Kiểm tra quyền sở hữu hoặc quyền truy cập đối với từng resource trước khi trả về dữ liệu.',
  'Correlate the user\'s identity, tenant, and authorization policy with the corresponding resource information.':
    'Đối chiếu định danh người dùng, tenant và chính sách phân quyền với thông tin tương ứng của resource.',
  'Prefer owner- or tenant-constrained queries when they fit the data model.':
    'Ưu tiên thực hiện truy vấn có điều kiện theo owner hoặc tenant khi phù hợp với mô hình dữ liệu.',
  'Do not rely on the unpredictability of IDs instead of authorization checks.':
    'Không dựa vào tính khó đoán của ID để thay thế cơ chế kiểm tra phân quyền.',
  'Test cross-account access to verify that unauthorized access is prevented.':
    'Kiểm thử quyền truy cập chéo giữa các tài khoản để xác minh việc ngăn chặn truy cập trái phép.',
  'Derive the caller identity from the authenticated server-side principal.':
    'Xác định danh tính người gọi từ principal đã xác thực ở phía máy chủ.',
  'Constrain resource lookups by owner, tenant, or an explicit access policy.':
    'Giới hạn truy vấn tài nguyên theo chủ sở hữu, Tenant hoặc chính sách truy cập cụ thể.',
  'Deny access when the caller lacks permission; do not rely on unguessable IDs.':
    'Từ chối truy cập khi người gọi không có quyền; không dựa vào ID khó đoán.',
  'Apply the authorization check consistently to every operation on the object.':
    'Áp dụng kiểm tra phân quyền nhất quán cho mọi thao tác trên đối tượng.',
  "Confirm the resource's owner, tenant, role, and explicit-sharing policy for the caller.":
    'Xác nhận chính sách về chủ sở hữu, Tenant, vai trò và chia sẻ cụ thể của tài nguyên đối với người gọi.',
  'If the policy does not permit the observed access, constrain resource lookups by the applicable owner, tenant, or access policy.':
    'Nếu chính sách không cho phép truy cập đã quan sát, hãy giới hạn truy vấn tài nguyên theo chủ sở hữu, Tenant hoặc chính sách truy cập áp dụng.',
  'If access is denied by policy, enforce the authorization check consistently for every operation; do not rely on unguessable IDs.':
    'Nếu chính sách yêu cầu từ chối truy cập, hãy thực thi kiểm tra phân quyền nhất quán cho mọi thao tác; không dựa vào mã định danh khó đoán.',
  'Confirm the intended policy for ownership, tenant membership, roles, and explicitly shared resources before treating cross-account access as unauthorized.':
    'Xác nhận chính sách về quyền sở hữu, tư cách thành viên Tenant, vai trò và tài nguyên được chia sẻ cụ thể trước khi xem truy cập giữa các tài khoản là trái phép.',
  'With two test accounts, verify that an account cannot access another account\'s object when it is neither shared nor otherwise authorized.':
    'Dùng hai tài khoản kiểm thử để xác minh một tài khoản không thể truy cập đối tượng của tài khoản kia khi đối tượng không được chia sẻ hoặc cấp quyền theo cách khác.',
  'Confirm each account can still access its own objects and objects explicitly shared with it.':
    'Xác nhận mỗi tài khoản vẫn truy cập được đối tượng của mình và các đối tượng được chia sẻ cụ thể với tài khoản đó.',
  "With two test accounts, confirm account A cannot read account B's object.":
    'Dùng hai tài khoản kiểm thử để xác nhận tài khoản A không thể đọc đối tượng của tài khoản B.',
  'Confirm each account can still access objects it is authorized to use.':
    'Xác nhận mỗi tài khoản vẫn truy cập được các đối tượng mà tài khoản đó được phép sử dụng.',
  'An out-of-baseline response or owner-like field alone does not establish unauthorized access; verify the applicable ownership, sharing, and access policy.':
    'Chỉ riêng phản hồi khác Baseline hoặc trường có vẻ liên quan đến chủ sở hữu chưa đủ chứng minh truy cập trái phép; cần xác minh chính sách sở hữu, chia sẻ và truy cập áp dụng.',
  'An out-of-baseline response alone does not establish ownership or intended access policy.':
    'Chỉ riêng phản hồi khác Baseline chưa đủ xác định quyền sở hữu hoặc chính sách truy cập dự kiến.',
  'Authorization policy and resource ownership were not established.':
    'Chính sách phân quyền và quyền sở hữu tài nguyên chưa được xác định.',
  'No throttling response was observed in the tested request window; review whether this endpoint needs a server-side rate-limit policy.':
    'Không quan sát thấy phản hồi giới hạn tốc độ trong khoảng yêu cầu đã kiểm tra; hãy đánh giá Endpoint có cần chính sách giới hạn số yêu cầu ở phía máy chủ hay không.',
  'Define limits appropriate to endpoint cost and caller identity.':
    'Xác định giới hạn phù hợp với chi phí xử lý của Endpoint và danh tính người gọi.',
  'Enforce limits server-side, considering account, IP, and relevant resource keys.':
    'Thực thi giới hạn ở phía máy chủ, xét theo tài khoản, IP và các khóa tài nguyên liên quan.',
  'Return HTTP 429 and a suitable Retry-After value when the limit is exceeded.':
    'Trả về HTTP 429 cùng giá trị Retry-After phù hợp khi vượt giới hạn.',
  'Ensure proxy configuration does not let callers spoof their source identity.':
    'Đảm bảo cấu hình Proxy không cho phép người gọi giả mạo danh tính nguồn.',
  'Repeat a controlled burst below and above the configured limit.':
    'Thực hiện lại một đợt yêu cầu có kiểm soát ở cả dưới và trên giới hạn đã cấu hình.',
  'Confirm excess requests are throttled and normal traffic recovers as expected.':
    'Xác nhận yêu cầu vượt giới hạn bị điều tiết và lưu lượng bình thường phục hồi như dự kiến.',
  'A bounded burst cannot establish the absence of limits at other thresholds or time windows.':
    'Một đợt yêu cầu có giới hạn không thể xác nhận rằng không có giới hạn ở ngưỡng hoặc khoảng thời gian khác.',
  'Direct service access produced structured data while the Gateway response differed; verify that intended Gateway controls cannot be bypassed.':
    'Truy cập trực tiếp dịch vụ trả về dữ liệu có cấu trúc khác với phản hồi từ API Gateway; hãy xác minh các biện pháp kiểm soát dự kiến của API Gateway không thể bị vượt qua.',
  'Restrict network access so only approved Gateway components can reach backend services.':
    'Giới hạn truy cập mạng để chỉ các thành phần API Gateway được phê duyệt mới có thể kết nối dịch vụ phía máy chủ.',
  'Enforce authentication and authorization at the service as well as the Gateway.':
    'Thực thi xác thực và phân quyền ở cả dịch vụ lẫn API Gateway.',
  'Review service bindings, firewall rules, and deployment exposure.':
    'Rà soát cấu hình lắng nghe dịch vụ, quy tắc tường lửa và phạm vi phơi lộ khi triển khai.',
  'Avoid relying on Gateway-only controls for sensitive operations.':
    'Không chỉ dựa vào kiểm soát tại API Gateway đối với các thao tác nhạy cảm.',
  'Confirm direct unauthenticated access to the service is blocked or equivalently protected.':
    'Xác nhận truy cập trực tiếp không xác thực đến dịch vụ bị chặn hoặc được bảo vệ tương đương.',
  'Confirm intended requests through the Gateway continue to work.':
    'Xác nhận các yêu cầu hợp lệ qua API Gateway vẫn hoạt động.',
  'Review the compared evidence and intended architecture before treating a potential result as confirmed.':
    'Rà soát bằng chứng so sánh và kiến trúc dự kiến trước khi xác nhận kết quả tiềm ẩn.',
  "Review the endpoint's intended authentication and authorization policy.":
    'Rà soát chính sách xác thực và phân quyền dự kiến của Endpoint.',
  'Confirm the expected access policy with the service owner.':
    'Xác nhận chính sách truy cập mong muốn với chủ sở hữu dịch vụ.',
  'Enforce authentication and resource-level authorization on the server where required.':
    'Thực thi xác thực và phân quyền ở cấp tài nguyên trên máy chủ khi cần.',
  'Repeat the same request condition after the change.':
    'Lặp lại cùng điều kiện yêu cầu sau khi thay đổi.',
  'Confirm both permitted and denied access cases behave as intended.':
    'Xác nhận cả trường hợp được phép và bị từ chối đều hoạt động đúng dự kiến.',
  'This guidance is generic because no specific remediation template matches this test case.':
    'Hướng dẫn này mang tính tổng quát vì chưa có mẫu khắc phục cụ thể cho trường hợp kiểm tra này.',
  'Offline, rule-based guidance. Suggested priority is triage assistance, not a severity assessment; validate recommendations against the application.':
    'Đây là gợi ý ngoại tuyến dựa trên luật. Mức ưu tiên chỉ để sắp xếp việc xử lý, không phải đánh giá độ nghiêm trọng. Hãy đối chiếu với ứng dụng trước khi áp dụng.',
  'Offline, rule-based guidance; validate before applying.':
    'Đây là gợi ý ngoại tuyến dựa trên luật; hãy kiểm tra trước khi áp dụng.',
}

const priorityTranslations = {
  critical: 'nghiêm trọng',
  high: 'cao',
  medium: 'trung bình',
  low: 'thấp',
  review: 'cần rà soát',
}

export function localizeReportText(value) {
  if (typeof value !== 'string') return value
  if (Object.hasOwn(reportTranslations, value)) return reportTranslations[value]

  const recordLikeMatch = value.match(
    /^Up to (\d+) record-like resource object\(s\) with identifiable business fields were present in the response for this request condition\. This is a potential unauthorized-data exposure; intended policy and ownership of the returned records remain unverified\.(.*)$/,
  )
  if (recordLikeMatch) {
    const suffix = recordLikeMatch[2].trim()
    return `Có tới ${recordLikeMatch[1]} đối tượng tài nguyên giống dữ liệu có trường nghiệp vụ nhận diện được trong phản hồi. Đây là dấu hiệu có thể lộ dữ liệu trái phép; chính sách dự kiến và quyền sở hữu các bản ghi vẫn chưa được xác minh.${suffix ? ` ${localizeReportText(suffix)}` : ''}`
  }

  const httpStatusMatch = value.match(
    /^The server returned HTTP (\d+) and no protected resource records were identified in the JSON body\. This is evidence that this request condition was rejected, limited to this test case\.$/,
  )
  if (httpStatusMatch) {
    return `Máy chủ trả HTTP ${httpStatusMatch[1]} và không nhận ra dữ liệu tài nguyên được bảo vệ trong phần thân JSON. Đây là bằng chứng điều kiện yêu cầu này bị từ chối, chỉ áp dụng cho phép thử này.`
  }

  const structuredDataMatch = value.match(
    /^Structured resource data was returned for the (.+) request, and explicit endpoint policy metadata states that authentication is required; this confirms (.+) in this test\.$/,
  )
  if (structuredDataMatch) {
    const testCase = reportTranslations[structuredDataMatch[1]] ?? structuredDataMatch[1]
    const vulnerability = reportTranslations[structuredDataMatch[2]] ?? structuredDataMatch[2]
    return `Phản hồi trả dữ liệu tài nguyên có cấu trúc cho phép thử ${testCase}, đồng thời metadata chính sách Endpoint xác định cần xác thực; điều này xác nhận ${vulnerability} trong phép thử này.`
  }

  const requiredCasesMatch = value.match(/^Required test cases have no result: (.+)$/)
  if (requiredCasesMatch) {
    return `Các phép thử bắt buộc chưa có kết quả: ${requiredCasesMatch[1]}`
  }

  const automaticSelectionMatch = value.match(
    /^Automatic selection is limited to (\d+) endpoint groups per scan; higher-priority candidates were selected first\.$/,
  )
  if (automaticSelectionMatch) {
    return `Chọn tự động chỉ lấy ${automaticSelectionMatch[1]} nhóm Endpoint mỗi lượt quét; các ứng viên ưu tiên cao hơn đã được chọn trước.`
  }

  const unresolvedHostsMatch = value.match(
    /^Could not resolve local host\(s\): (.+); their ports were not checked\.$/,
  )
  if (unresolvedHostsMatch) {
    return `Không thể phân giải hostname nội bộ: ${unresolvedHostsMatch[1]}; các cổng của hostname này chưa được kiểm tra.`
  }

  const scannedPortsMatch = value.match(
    /^Scanned (\d+) of (\d+) non-Gateway ports on (.+)\.$/,
  )
  if (scannedPortsMatch) {
    return `Đã kiểm tra ${scannedPortsMatch[1]} trên ${scannedPortsMatch[2]} cổng ngoài API Gateway trên ${scannedPortsMatch[3]}.`
  }

  return value
}

export function localizeReportPriority(value) {
  return priorityTranslations[value] ?? value ?? 'cần rà soát'
}

export function localizeReportFinding(finding) {
  if (!finding || typeof finding !== 'object') return finding
  const remediation = finding.remediation
  return {
    ...finding,
    name: localizeReportText(finding.name),
    status: localizeReportText(finding.status),
    finding_status: localizeReportText(finding.finding_status),
    execution_status: localizeReportText(finding.execution_status),
    coverage_status: localizeReportText(finding.coverage_status),
    severity: localizeReportText(finding.severity),
    confidence: localizeReportText(finding.confidence),
    reason: localizeReportText(finding.reason),
    request_condition: localizeReportText(finding.request_condition),
    unverified: localizeReportText(finding.unverified),
    recommendation: localizeReportText(finding.recommendation),
    ...(remediation && typeof remediation === 'object'
      ? {
          remediation: {
            ...remediation,
            root_cause: localizeReportText(remediation.root_cause),
            actions: Array.isArray(remediation.actions)
              ? remediation.actions.map(localizeReportText)
              : remediation.actions,
            retest_steps: Array.isArray(remediation.retest_steps)
              ? remediation.retest_steps.map(localizeReportText)
              : remediation.retest_steps,
            suggested_priority: localizeReportPriority(remediation.suggested_priority),
            limitation: localizeReportText(remediation.limitation),
            note: localizeReportText(remediation.note),
          },
        }
      : {}),
  }
}
