const reportTranslations = {
  confirmed: 'Đã xác nhận',
  potential: 'Cần kiểm tra lại',
  inconclusive: 'Chưa đủ thông tin',
  not_tested: 'Chưa kiểm tra',
  tested: 'Đã kiểm tra',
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
  unknown: 'Chưa rõ',
  UNKNOWN: 'Không rõ',
  unavailable: 'Không có',
  unauthenticated: 'Chưa đăng nhập',
  authenticated: 'Đã đăng nhập',
  authentication: 'Xác thực',
  resource_by_id: 'Tài nguyên theo mã',
  resource_collection: 'Nhóm tài nguyên',
  found: 'Đã tìm thấy',
  succeeded: 'Thành công',
  success: 'Thành công',
  selected: 'Đã chọn',
  not_selected: 'Chưa chọn',
  sent: 'Đã gửi',
  not_sent: 'Chưa gửi',
  not_applicable: 'Không áp dụng',
  without_token: 'Không có mã',
  invalid_token: 'Mã không hợp lệ',
  valid_token: 'Mã hợp lệ',
  expired_token: 'Mã hết hạn',
  active_bola_detail: 'Kiểm tra quyền truy cập chi tiết',
  gateway_bypass: 'Kiểm tra truy cập qua cổng trung gian',
  controlled_burst: 'Kiểm tra giới hạn số yêu cầu',
  'API Discovery': 'Tìm kiếm API',
  'File Discovery': 'Tìm kiếm tệp',
  'Gateway Bypass': 'Kiểm tra truy cập qua cổng trung gian',
  'Gateway Bypass diagnostics': 'Chi tiết kiểm tra truy cập qua cổng trung gian',
  'JWT / Authentication': 'JWT / Xác thực',
  'Rate Limit': 'Giới hạn số yêu cầu',
  kiterunner_seeded: 'Kiterunner theo danh sách gợi ý',
  gateway_verification: 'Xác minh cổng trung gian',
  wordlist: 'Danh sách đường dẫn',
  'Discovery only': 'Chỉ tìm kiếm địa chỉ',
  'No target selected': 'Chưa chọn mục tiêu',
  'Other security finding': 'Vấn đề bảo mật khác',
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
  'no_token': 'Không có mã',
  'no_session': 'Không có phiên đăng nhập',
  'timeout': 'Hết thời gian chờ',
  'round_robin': 'Lần lượt',
  'top_n': 'Chọn các mục đầu danh sách',
  'all_eligible': 'Tất cả mục đủ điều kiện',
  'HTTP status': 'Mã HTTP',
  'Rate Limit Testing': 'Kiểm tra giới hạn số yêu cầu',
  'Gateway Bypass did not complete with comparable service evidence.':
    'Bước kiểm tra cổng trung gian chưa có đủ bằng chứng để so sánh.',
  'Some discovered endpoints were not actually tested.':
    'Một số địa chỉ tìm thấy chưa được kiểm tra.',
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
  Potential: 'Cần kiểm tra lại',
  Inconclusive: 'Chưa đủ thông tin',
  'Not detected in this test': 'Chưa phát hiện trong lần kiểm tra này',
  'Not implemented': 'Chưa được triển khai',
  'Not reported': 'Chưa có thông tin',
  'No reason reported.': 'Chưa có lý do.',
  'Untested / skipped': 'Chưa kiểm tra / bị bỏ qua',
  'Not reported.': 'Chưa có thông tin.',
  'Request scope not reported.': 'Chưa có thông tin về phạm vi yêu cầu.',
  'No eligible discovered GET endpoints were tested for rate limiting.':
    'Không có địa chỉ GET phù hợp được kiểm tra giới hạn số yêu cầu.',
  'No endpoint assessments are available for this scan.':
    'Lượt quét này chưa có kết quả kiểm tra địa chỉ.',
  'No test cases recorded.': 'Chưa ghi nhận trường hợp kiểm tra nào.',
  'Skipped and not-implemented cases are separate counts.':
    'Các phép thử bị bỏ qua và chưa triển khai được tính riêng.',
  'No active BOLA requests were recorded. Active checks require an opted-in scan, an authenticated collection response, observed identifiers, and a discovered detail route.':
    'Không có yêu cầu kiểm tra BOLA chủ động. Để chạy, cần bật kiểm tra khi quét, có phản hồi đã xác thực, mã định danh và đường dẫn chi tiết.',
  'Direct service access bypasses Gateway control':
    'Truy cập trực tiếp dịch vụ bỏ qua kiểm soát của cổng trung gian',
  'The Gateway denied the anonymous request while the direct service returned non-empty structured data.':
    'Cổng trung gian từ chối yêu cầu không đăng nhập, nhưng dịch vụ trực tiếp trả dữ liệu có cấu trúc không rỗng.',
  'The Gateway denied the anonymous request while the direct service returned a successful API response; authorization impact needs review.':
    'Cổng trung gian từ chối yêu cầu không đăng nhập, nhưng dịch vụ trực tiếp trả phản hồi API thành công; cần xem lại ảnh hưởng đến phân quyền.',
  'No HTTP 429 or Retry-After response was observed across the complete baseline and burst in the tested scope; this does not prove that no rate limit exists outside this test window.':
    'Trong cả nhóm dữ liệu nền và đợt yêu cầu đã kiểm tra, không thấy HTTP 429 hoặc phản hồi Retry-After. Điều này không chứng minh địa chỉ không có giới hạn ở ngoài cửa sổ kiểm tra.',
  'controlled baseline and burst':
    'Nhóm dữ liệu nền và đợt yêu cầu có kiểm soát',
  'Implement and verify a server-side rate-limit policy appropriate for the endpoint and caller identity; the tested request window is limited and cannot establish the absence of limits at other thresholds.':
    'Thiết lập và kiểm tra chính sách giới hạn số yêu cầu ở phía máy chủ, phù hợp với địa chỉ và danh tính người gọi. Cửa sổ yêu cầu đã kiểm tra còn hạn chế nên không thể xác nhận không có giới hạn ở ngưỡng khác.',
  'Automatic selection is limited to 1 endpoint groups per scan; higher-priority candidates were selected first.':
    'Chọn tự động chỉ lấy 1 nhóm địa chỉ mỗi lượt quét; các ứng viên ưu tiên cao hơn đã được chọn trước.',
  'The direct service enforced an access-denial response.':
    'Dịch vụ trực tiếp đã trả phản hồi từ chối truy cập.',
  'The observed responses did not establish a Gateway-only access control.':
    'Các phản hồi quan sát được chưa đủ để xác nhận kiểm soát truy cập chỉ có ở cổng trung gian.',
  'Anonymous GET with identical headers through the Gateway and directly to the discovered local service.':
    'Gửi GET không đăng nhập với cùng phần đầu, một lần qua cổng trung gian và một lần trực tiếp đến dịch vụ nội bộ đã tìm thấy.',
  'Restrict direct access to backend services and enforce the intended authentication and authorization policy at the service.':
    'Hạn chế truy cập trực tiếp đến dịch vụ phía máy chủ và thực thi chính sách xác thực, phân quyền dự kiến tại dịch vụ.',
  'Discovery did not identify a protected-resource candidate or a 401/403 response.':
    'Bước tìm địa chỉ chưa nhận ra địa chỉ tài nguyên cần bảo vệ hoặc phản hồi 401/403.',
  'No rate limit detected in tested burst':
    'Chưa thấy giới hạn số yêu cầu trong lượt kiểm tra',
  'The authorization impact of the direct API response needs review.':
    'Cần xem lại ảnh hưởng phân quyền của phản hồi API trực tiếp.',
  'The report contains evidence for this finding.':
    'Báo cáo có bằng chứng liên quan đến kết quả này.',
  'The scan recorded evidence that may indicate a security issue at this endpoint.':
    'Lượt quét ghi nhận dấu hiệu có thể liên quan đến vấn đề bảo mật tại địa chỉ này.',
  'An object may be accessible without confirming that the requester is authorized to access it.':
    'Có thể truy cập một đối tượng mà chưa xác nhận người gửi yêu cầu có quyền hay không.',
  'The endpoint may return protected data without successfully enforcing the expected authentication checks.':
    'Địa chỉ này có thể trả dữ liệu được bảo vệ mà chưa kiểm tra xác thực đúng cách.',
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
    'Kiểm tra xác thực JWT trên các địa chỉ HTTP được chọn. Kết quả áp dụng cho từng địa chỉ và điều kiện gửi yêu cầu cụ thể.',
  'Anonymous GET checks for static endpoints from Discovery and verified local service ports only.':
    'Chỉ kiểm tra GET không cần đăng nhập trên các địa chỉ tĩnh và cổng dịch vụ nội bộ đã xác minh.',
  'JWT endpoint GET probes only; excludes Discovery, login, and rate-limit module requests.':
    'Chỉ tính các yêu cầu GET kiểm tra JWT; không tính yêu cầu tìm địa chỉ, đăng nhập và kiểm tra giới hạn số yêu cầu.',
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
    'Không tìm thấy địa chỉ dịch vụ nào được xác minh từ các đường dẫn đã khám phá.',
  'No active BOLA requests were recorded.':
    'Không ghi nhận yêu cầu kiểm tra BOLA chủ động nào.',
  'No vulnerabilities detected in tested scope':
    'Chưa thấy lỗ hổng trong phần đã kiểm tra',
  'Rate limiting detected': 'Đã phát hiện giới hạn số yêu cầu',
  'Gateway Bypass did not run.': 'Không chạy bước kiểm tra cổng trung gian.',
  'No vulnerabilities were detected in the tested scope.':
    'Chưa phát hiện lỗ hổng trong phạm vi đã kiểm tra.',
  'Unauthenticated access to a resource': 'Truy cập tài nguyên không cần xác thực',
  'Protected data returned for an invalid-token probe':
    'Dữ liệu được bảo vệ đã được trả về khi kiểm tra mã không hợp lệ',
  'Protected data returned for an expired-token probe':
    'Dữ liệu được bảo vệ đã được trả về khi kiểm tra mã hết hạn',
  'Potential authorization weakness': 'Khả năng có điểm yếu trong phân quyền',
  'Authorization issue': 'Vấn đề phân quyền',
  'Confirmed Broken Object Level Authorization (BOLA)':
    'Đã xác nhận lỗi phân quyền ở cấp đối tượng (BOLA)',
  'Potential unauthorized object access':
    'Có thể truy cập trái phép vào đối tượng',
  "Review the endpoint's authorization policy.":
    'Rà soát chính sách phân quyền của địa chỉ.',
  'Review and enforce the intended authorization policy.':
    'Rà soát và thực thi chính sách phân quyền dự kiến.',
  'Review whether this resource is intended to be public. If it is protected, enforce authentication and authorization on the server for every request.':
    'Xác nhận tài nguyên này có được phép truy cập công khai hay không. Nếu cần bảo vệ, hãy yêu cầu xác thực và phân quyền ở máy chủ cho mọi yêu cầu.',
  "Verify JWT signature, issuer, audience, expiry, and required claims before authorizing access; confirm the route's intended access policy.":
    'Kiểm tra chữ ký JWT, đơn vị phát hành, đối tượng nhận, thời hạn và các mệnh đề bắt buộc trước khi cấp quyền truy cập; xác nhận chính sách truy cập dự kiến của đường dẫn.',
  'Enforce JWT expiration and reject expired tokens before authorizing access.':
    'Bắt buộc kiểm tra thời hạn JWT và từ chối mã hết hạn trước khi cấp quyền truy cập.',
  'The response contained resource-shaped data without a token. Confirm whether the endpoint is intended to be public before changing its behavior.':
    'Phản hồi có dữ liệu giống tài nguyên dù yêu cầu không có mã. Hãy xác nhận địa chỉ có được phép công khai trước khi thay đổi hành vi.',
  'Document whether this endpoint is public or requires authentication.':
    'Ghi rõ địa chỉ này được truy cập công khai hay yêu cầu xác thực.',
  'If protected, require an authenticated principal on every request.':
    'Nếu địa chỉ cần bảo vệ, hãy yêu cầu danh tính đã xác thực trong mọi yêu cầu.',
  'Enforce resource, tenant, and role authorization in the service layer.':
    'Thực thi phân quyền theo tài nguyên, khách thuê và vai trò ở tầng dịch vụ.',
  'Return a denial response without resource data when access is not allowed.':
    'Trả về phản hồi từ chối và không kèm dữ liệu tài nguyên khi không được phép truy cập.',
  'Repeat the request without credentials and confirm only intended public data is returned.':
    'Gửi lại yêu cầu không có thông tin xác thực và xác nhận chỉ dữ liệu được phép công khai mới được trả về.',
  'Confirm an authorized user can still access permitted data.':
    'Xác nhận người dùng được cấp quyền vẫn truy cập được dữ liệu phù hợp.',
  "Confirm the endpoint's intended access policy; public data is not a vulnerability by itself.":
    'Xác nhận chính sách truy cập dự kiến của địa chỉ; dữ liệu công khai tự nó không phải là lỗ hổng.',
  'Resource-shaped data was returned for an invalid-token probe. Review whether the service validates the token before returning protected data.':
    'Dữ liệu giống tài nguyên đã được trả về khi kiểm tra mã không hợp lệ. Hãy rà soát việc dịch vụ xác thực mã trước khi trả dữ liệu được bảo vệ.',
  'Verify token signatures using a server-configured allowlist of algorithms.':
    'Xác minh chữ ký mã bằng danh sách thuật toán được cấu hình phía máy chủ.',
  'Validate issuer, audience, expiry, and required claims.':
    'Kiểm tra đơn vị phát hành, đối tượng nhận, thời hạn và các mệnh đề bắt buộc.',
  'Reject invalid credentials before loading or returning protected resources.':
    'Từ chối thông tin xác thực không hợp lệ trước khi tải hoặc trả về tài nguyên được bảo vệ.',
  'Apply authorization checks to the requested resource after authentication.':
    'Kiểm tra quyền đối với tài nguyên được yêu cầu sau khi xác thực.',
  'Confirm missing, malformed, and invalid-signature tokens are denied.':
    'Xác nhận mã bị thiếu, sai định dạng hoặc có chữ ký không hợp lệ đều bị từ chối.',
  'Confirm a valid authorized token can access permitted data.':
    'Xác nhận mã hợp lệ và được cấp quyền có thể truy cập dữ liệu phù hợp.',
  "Use the endpoint's intended authentication policy to interpret the observed response.":
    'Dựa trên chính sách xác thực dự kiến của địa chỉ để đánh giá phản hồi quan sát được.',
  'If an expired-token probe is supported, the service must reject expired credentials before returning protected data.':
    'Nếu có kiểm tra mã hết hạn, dịch vụ phải từ chối thông tin xác thực hết hạn trước khi trả dữ liệu được bảo vệ.',
  'Validate the token expiration claim on every authenticated request.':
    'Kiểm tra mệnh đề thời hạn mã trong mọi yêu cầu đã xác thực.',
  'Reject expired tokens and require the documented re-authentication flow.':
    'Từ chối mã hết hạn và yêu cầu thực hiện quy trình xác thực lại đã được quy định.',
  'Keep token refresh handling separate from resource authorization.':
    'Tách riêng việc làm mới mã khỏi quy trình phân quyền tài nguyên.',
  'Confirm an expired token is denied and does not return protected data.':
    'Xác nhận mã hết hạn bị từ chối và không trả dữ liệu được bảo vệ.',
  'Confirm a valid, unexpired token retains its intended access.':
    'Xác nhận mã hợp lệ, chưa hết hạn vẫn có quyền truy cập như dự kiến.',
  'Expired-token probing is not currently implemented by MicroScan.':
    'MicroScan hiện chưa triển khai kiểm tra mã hết hạn.',
  'An authenticated request returned data for an identifier outside the captured collection baseline; verify object-level authorization.':
    'Yêu cầu đã xác thực trả về dữ liệu của mã định danh nằm ngoài dữ liệu nền đã thu thập; hãy kiểm tra phân quyền ở cấp đối tượng.',
  'Derive the caller identity from the authenticated server-side principal.':
    'Lấy danh tính người gọi từ danh tính đã xác thực ở phía máy chủ.',
  'Constrain resource lookups by owner, tenant, or an explicit access policy.':
    'Giới hạn truy vấn tài nguyên theo chủ sở hữu, khách thuê hoặc chính sách truy cập cụ thể.',
  'Deny access when the caller lacks permission; do not rely on unguessable IDs.':
    'Từ chối truy cập khi người gọi không có quyền; không dựa vào mã định danh khó đoán.',
  'Apply the authorization check consistently to every operation on the object.':
    'Áp dụng kiểm tra phân quyền nhất quán cho mọi thao tác trên đối tượng.',
  "With two test accounts, confirm account A cannot read account B's object.":
    'Dùng hai tài khoản kiểm thử để xác nhận tài khoản A không thể đọc đối tượng của tài khoản B.',
  'Confirm each account can still access objects it is authorized to use.':
    'Xác nhận mỗi tài khoản vẫn truy cập được các đối tượng mà tài khoản đó được phép sử dụng.',
  'An out-of-baseline response alone does not establish ownership or intended access policy.':
    'Chỉ riêng phản hồi khác dữ liệu nền chưa đủ để xác định quyền sở hữu hoặc chính sách truy cập dự kiến.',
  'No throttling response was observed in the tested request window; review whether this endpoint needs a server-side rate-limit policy.':
    'Không quan sát thấy phản hồi giới hạn tốc độ trong khoảng yêu cầu đã kiểm tra; hãy đánh giá địa chỉ có cần chính sách giới hạn số yêu cầu ở phía máy chủ hay không.',
  'Define limits appropriate to endpoint cost and caller identity.':
    'Xác định giới hạn phù hợp với chi phí xử lý của địa chỉ và danh tính người gọi.',
  'Enforce limits server-side, considering account, IP, and relevant resource keys.':
    'Thực thi giới hạn ở phía máy chủ, xét theo tài khoản, IP và các khóa tài nguyên liên quan.',
  'Return HTTP 429 and a suitable Retry-After value when the limit is exceeded.':
    'Trả về HTTP 429 cùng giá trị Retry-After phù hợp khi vượt giới hạn.',
  'Ensure proxy configuration does not let callers spoof their source identity.':
    'Đảm bảo cấu hình máy chuyển tiếp không cho phép người gọi giả mạo danh tính nguồn.',
  'Repeat a controlled burst below and above the configured limit.':
    'Thực hiện lại một đợt yêu cầu có kiểm soát ở cả dưới và trên giới hạn đã cấu hình.',
  'Confirm excess requests are throttled and normal traffic recovers as expected.':
    'Xác nhận yêu cầu vượt giới hạn bị điều tiết và lưu lượng bình thường phục hồi như dự kiến.',
  'A bounded burst cannot establish the absence of limits at other thresholds or time windows.':
    'Một đợt yêu cầu có giới hạn không thể xác nhận rằng không có giới hạn ở ngưỡng hoặc khoảng thời gian khác.',
  'Direct service access produced structured data while the Gateway response differed; verify that intended Gateway controls cannot be bypassed.':
    'Truy cập trực tiếp dịch vụ trả về dữ liệu có cấu trúc khác với phản hồi từ cổng trung gian; hãy xác minh các biện pháp kiểm soát dự kiến của cổng trung gian không thể bị vượt qua.',
  'Restrict network access so only approved Gateway components can reach backend services.':
    'Giới hạn truy cập mạng để chỉ các thành phần cổng trung gian được phê duyệt mới có thể kết nối dịch vụ phía máy chủ.',
  'Enforce authentication and authorization at the service as well as the Gateway.':
    'Thực thi xác thực và phân quyền ở cả dịch vụ lẫn cổng trung gian.',
  'Review service bindings, firewall rules, and deployment exposure.':
    'Rà soát cấu hình lắng nghe dịch vụ, quy tắc tường lửa và phạm vi phơi lộ khi triển khai.',
  'Avoid relying on Gateway-only controls for sensitive operations.':
    'Không chỉ dựa vào kiểm soát tại cổng trung gian đối với các thao tác nhạy cảm.',
  'Confirm direct unauthenticated access to the service is blocked or equivalently protected.':
    'Xác nhận truy cập trực tiếp không xác thực đến dịch vụ bị chặn hoặc được bảo vệ tương đương.',
  'Confirm intended requests through the Gateway continue to work.':
    'Xác nhận các yêu cầu hợp lệ qua cổng trung gian vẫn hoạt động.',
  'Review the compared evidence and intended architecture before treating a potential result as confirmed.':
    'Rà soát bằng chứng so sánh và kiến trúc dự kiến trước khi xác nhận kết quả tiềm ẩn.',
  "Review the endpoint's intended authentication and authorization policy.":
    'Rà soát chính sách xác thực và phân quyền dự kiến của địa chỉ.',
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
  return typeof value === 'string' ? reportTranslations[value] ?? value : value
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
