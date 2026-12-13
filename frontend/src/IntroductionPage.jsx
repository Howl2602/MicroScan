import { Box, Card, CardContent, Chip, Link, Typography } from '@mui/material'

const sections = [
  ['api-security', 'Tổng quan bảo mật API'],
  ['authentication-jwt', 'Xác thực JWT'],
  ['bola', 'BOLA'],
  ['rate-limiting', 'Giới hạn tốc độ'],
  ['gateway-bypass', 'Kiểm tra truy cập qua API Gateway'],
  ['settings-guide', 'Hướng dẫn cài đặt'],
  ['reading-results', 'Cách đọc kết quả'],
  ['glossary', 'Thuật ngữ'],
  ['references', 'Tài liệu tham khảo'],
]

const glossaryGroups = [
  {
    title: 'API và kiến trúc',
    terms: [
      ['API', 'Giao diện lập trình ứng dụng', 'Quy tắc để các phần mềm trao đổi dữ liệu và yêu cầu.', 'Ứng dụng gọi API để lấy danh sách đơn hàng.'],
      ['Endpoint', 'Điểm cuối API', 'Endpoint và phương thức mà máy khách dùng để gọi một chức năng.', 'GET /api/orders là ví dụ minh họa.'],
      ['HTTP Method', 'Phương thức HTTP', 'Cho biết loại thao tác của yêu cầu, như GET, POST, PUT hoặc DELETE.', 'GET thường dùng để đọc dữ liệu.'],
      ['Request', 'Yêu cầu', 'Thông điệp máy khách gửi đến máy chủ.'],
      ['Response', 'Phản hồi', 'Thông điệp máy chủ gửi lại sau khi xử lý yêu cầu.'],
      ['Header', 'Header', 'Thông tin đi kèm yêu cầu hoặc phản hồi, thường chứa kiểu nội dung hay thông tin xác thực.'],
      ['Body', 'Phần thân', 'Nội dung dữ liệu của yêu cầu hoặc phản hồi.'],
      ['Status Code', 'Mã trạng thái', 'Mã HTTP mô tả kết quả xử lý, chẳng hạn 200, 401, 403 hoặc 429.'],
      ['Microservice', 'Vi dịch vụ', 'Dịch vụ nhỏ đảm nhiệm một phần chức năng và giao tiếp với dịch vụ khác qua API.'],
      ['API Gateway', 'Cổng API', 'Thành phần nhận và định tuyến yêu cầu; thường áp dụng xác thực, chính sách và kiểm soát truy cập.'],
      ['Backend Service', 'Dịch vụ phía máy chủ', 'Dịch vụ phía máy chủ thực hiện xử lý nghiệp vụ và truy cập dữ liệu.'],
      ['OpenAPI', 'Đặc tả OpenAPI', 'Định dạng mô tả các đường dẫn, phương thức và schema của API.'],
    ],
  },
  {
    title: 'Danh tính và quyền truy cập',
    terms: [
      ['Authentication', 'Xác thực', 'Kiểm tra danh tính của người dùng hoặc dịch vụ.'],
      ['Authorization', 'Phân quyền', 'Kiểm tra danh tính đã xác thực có được phép thực hiện hành động cụ thể hay không.'],
      ['Access Control', 'Kiểm soát truy cập', 'Các quy tắc quyết định ai được truy cập tài nguyên nào và trong điều kiện nào.'],
      ['Ownership', 'Quyền sở hữu', 'Mối liên hệ giữa người dùng và đối tượng dữ liệu; dịch vụ phía máy chủ phải kiểm tra quyền với từng đối tượng.'],
      ['Protected Resource', 'Tài nguyên được bảo vệ', 'Dữ liệu hoặc chức năng chỉ người gọi có quyền phù hợp mới được truy cập.'],
      ['JWT', 'Token JWT', 'Token JWT có Header, phần nội dung và chữ ký; phần nội dung thường chỉ được mã hóa Base64URL, không mặc định được mã hóa bảo mật.'],
      ['Claim', 'Claim trong Token JWT', 'Trường thông tin trong JWT, ví dụ exp (hạn dùng), iss (bên phát hành) hoặc aud (đối tượng nhận).'],
      ['Signature', 'Chữ ký', 'Giá trị mật mã giúp kiểm tra Token JWT không bị sửa đổi và được phát hành hợp lệ.'],
      ['Access Token', 'Token truy cập', 'Thông tin xác thực ngắn hạn thường được gửi khi gọi API được bảo vệ.'],
      ['Refresh Token', 'Token làm mới', 'Thông tin xác thực dùng để xin Token truy cập mới; cần được bảo vệ chặt chẽ.'],
      ['Expiration (exp)', 'Thời điểm hết hạn', 'Claim quy định thời điểm Token JWT không còn được chấp nhận.'],
    ],
  },
  {
    title: 'Lỗ hổng và kiểm soát yêu cầu',
    terms: [
      ['BOLA', 'Lỗi phân quyền cấp đối tượng', 'Người dùng đã xác thực truy cập được một đối tượng không thuộc quyền của mình.'],
      ['IDOR', 'Tham chiếu đối tượng trực tiếp không an toàn', 'Lỗi truy cập đối tượng qua một mã tham chiếu mà máy chủ không kiểm tra quyền phù hợp; thường liên quan BOLA.'],
      ['Broken Authentication', 'Xác thực bị lỗi', 'Lỗi trong xác minh danh tính hoặc vòng đời thông tin xác thực có thể cho phép truy cập trái phép.'],
      ['Rate Limit', 'Giới hạn tần suất', 'Số yêu cầu tối đa được phép trong một khoảng thời gian nhất định.'],
      ['Throttling', 'Điều tiết lưu lượng', 'Giảm tốc độ hoặc từ chối yêu cầu khi vượt chính sách sử dụng.'],
      ['HTTP 429', 'Quá nhiều yêu cầu', 'Mã trạng thái máy chủ thường dùng khi máy khách gửi yêu cầu vượt giới hạn.'],
      ['Retry-After', 'Thời gian chờ trước khi thử lại', 'Header có thể cho biết khi nào máy khách nên gửi yêu cầu tiếp theo.'],
      ['Route Discovery', 'Khám phá đường dẫn', 'Quá trình tìm các đường dẫn API tiềm năng trong nguồn hoặc phản hồi được phép kiểm tra.'],
      ['Endpoint Inventory', 'Danh mục Endpoint', 'Tập hợp các Endpoint được ghi nhận trong phạm vi khám phá; không đồng nghĩa tất cả đã được kiểm thử.'],
      ['Scan Profile', 'Chế độ cấu hình quét', 'Tập hợp lựa chọn và phạm vi kiểm thử được áp dụng cho lần quét.'],
      ['Standard Scan', 'Quét tiêu chuẩn', 'Chế độ quét có phạm vi kiểm thử được giới hạn theo lựa chọn của công cụ.'],
      ['Full Scan', 'Quét đầy đủ', 'Chế độ quét mở rộng hơn theo cấu hình hiện tại; tên chế độ không đảm bảo mọi Endpoint đều được thử.'],
    ],
  },
  {
    title: 'Kết quả và phạm vi',
    terms: [
      ['Finding', 'Phát hiện', 'Kết quả của phép thử có bằng chứng về vấn đề bảo mật; hãy đọc trạng thái và bằng chứng kèm theo.'],
      ['Evidence', 'Bằng chứng', 'Yêu cầu, phản hồi hoặc dữ liệu quan sát hỗ trợ kết luận của một phép thử.'],
      ['Severity', 'Mức độ nghiêm trọng', 'Mức độ tác động tiềm tàng nếu vấn đề được khai thác. Mức độ nghiêm trọng không phải độ chắc chắn của kết luận.'],
      ['Confidence', 'Độ tin cậy', 'Mức độ bằng chứng hỗ trợ kết luận; không phải mức độ tác động.'],
      ['False Positive', 'Dương tính giả', 'Kết quả bị báo là vấn đề nhưng xác minh thêm cho thấy không có lỗ hổng tương ứng.'],
      ['False Negative', 'Âm tính giả', 'Lỗ hổng tồn tại nhưng phép thử không phát hiện được.'],
      ['Inconclusive', 'Chưa thể kết luận', 'Bằng chứng chưa đủ để xác nhận hoặc bác bỏ vấn đề.'],
      ['Skipped', 'Bị bỏ qua', 'Phép thử tương ứng chưa được thực hiện; điều này không có nghĩa Endpoint an toàn.'],
      ['In-scope', 'Trong phạm vi', 'Mục tiêu được cho phép và cấu hình để kiểm thử.'],
      ['Out-of-scope', 'Ngoài phạm vi', 'Mục tiêu không được phép hoặc không được cấu hình để kiểm thử.'],
      ['Discovered', 'Được phát hiện', 'Endpoint được ghi nhận qua bước tìm kiếm; chưa nói liệu Endpoint có thể được kiểm thử hay không.'],
      ['Eligible', 'Đủ điều kiện', 'Endpoint phù hợp với tiêu chí và phạm vi của một loại phép thử.'],
      ['Selected', 'Được chọn', 'Endpoint được đưa vào lựa chọn thực thi; chưa khẳng định yêu cầu kiểm thử đã chạy.'],
      ['Tested', 'Đã kiểm thử', 'Có phép thử đã thực sự được thực hiện; xem trạng thái từng phép thử để hiểu độ bao phủ.'],
    ],
  },
]

const referenceLinks = [
  {
    href: 'https://owasp.org/API-Security/editions/2023/en/0x11-t10/',
    label: 'OWASP - Top 10 bảo mật API 2023',
    note: 'Tham khảo các nhóm rủi ro API, bao gồm xác thực bị lỗi (API2) và sử dụng tài nguyên không giới hạn (API4).',
  },
  {
    href: 'https://owasp.org/www-project-api-security/',
    label: 'Dự án bảo mật API OWASP',
    note: 'Tổng quan dự án và tài liệu bảo mật API của OWASP.',
  },
  {
    href: 'https://learn.microsoft.com/en-us/azure/api-management/mitigate-owasp-api-threats',
    label: 'Microsoft Learn - Giảm thiểu rủi ro bảo mật API OWASP',
    note: 'Hướng dẫn giảm thiểu các mối đe dọa bảo mật API.',
  },
]

function SectionCard({ id, title, children }) {
  return (
    <Card component="section" id={id} sx={{ mb: 2, scrollMarginTop: 24 }}>
      <CardContent sx={{ p: { xs: 2, sm: 3 }, '&:last-child': { pb: { xs: 2, sm: 3 } } }}>
        <Typography variant="h5" component="h2" sx={{ mb: 2, fontWeight: 700 }}>
          {title}
        </Typography>
        {children}
      </CardContent>
    </Card>
  )
}

function BulletList({ items }) {
  return (
    <Box component="ul" sx={{ listStyle: 'none', p: 0, m: 0 }}>
      {items.map((item) => (
        <Box
          component="li"
          key={item}
          sx={{ display: 'flex', alignItems: 'flex-start', gap: 1, mb: 1, color: 'text.primary' }}
        >
          <Box component="span" aria-hidden="true" sx={{ flexShrink: 0 }}>
            -
          </Box>
          <Box component="span" sx={{ color: 'text.primary' }}>
            {item}
          </Box>
        </Box>
      ))}
    </Box>
  )
}

export default function IntroductionPage() {
  return (
    <Box sx={{ maxWidth: 1200, mx: 'auto', pb: 4 }}>
      <Box sx={{ mb: 3 }}>
        <Chip label="HƯỚNG DẪN MICROSCAN" color="primary" variant="outlined" size="small" sx={{ mb: 1.5 }} />
        <Typography variant="h4" component="h1" sx={{ fontWeight: 700, mb: 1 }}>
          Giới thiệu
        </Typography>
        <Typography color="text.secondary">
          Hướng dẫn đọc các khái niệm bảo mật API, phạm vi kiểm thử và bằng chứng trong báo cáo MicroScan.
          Đây là tài liệu tham khảo trong ứng dụng, không phải kết quả kiểm thử mục tiêu.
        </Typography>
      </Box>

      <Card component="nav" aria-label="Mục lục hướng dẫn" sx={{ mb: 3 }}>
        <CardContent>
          <Typography variant="subtitle1" sx={{ fontWeight: 700, mb: 1.5 }}>Mục lục</Typography>
          <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
            {sections.map(([id, title]) => (
              <Link key={id} href={`#${id}`} underline="hover" sx={{ px: 1.25, py: 0.75, border: '1px solid', borderColor: 'divider', borderRadius: 1 }}>
                {title}
              </Link>
            ))}
          </Box>
        </CardContent>
      </Card>

      <SectionCard id="api-security" title="A. Tổng quan về bảo mật API">
        <Typography color="text.secondary" sx={{ mb: 1.5 }}>
          API (Application Programming Interface) là giao diện để ứng dụng trao đổi dữ liệu và yêu cầu.
          Trong kiến trúc vi dịch vụ, các dịch vụ thường gọi API của nhau để phối hợp một luồng nghiệp vụ.
          API cần xác thực danh tính, phân quyền cho từng hành động và giới hạn tài nguyên để giảm nguy cơ
          truy cập trái phép, lạm dụng hoặc làm suy giảm dịch vụ.
        </Typography>
        <BulletList items={[
          'Xác thực: kiểm tra bạn là ai, ví dụ xác minh thông tin đăng nhập hoặc Token truy cập.',
          'Phân quyền: kiểm tra bạn có quyền thực hiện hành động này trên tài nguyên cụ thể hay không.',
          'Xác thực thành công không tự động đồng nghĩa với được phép đọc mọi dữ liệu; dịch vụ phía máy chủ cần kiểm tra quyền tại mỗi lần truy cập.',
        ]} />
      </SectionCard>

      <SectionCard id="authentication-jwt" title="B. Xác thực bị lỗi / JWT">
        <Typography color="text.secondary" sx={{ mb: 1.5 }}>
          Xác thực bị lỗi là lỗi trong cách hệ thống kiểm tra danh tính hoặc quản lý thông tin xác thực.
          Hậu quả có thể là truy cập trái phép hoặc chiếm dụng phiên. JWT (JSON Web Token) thường gồm
          Header (kiểu Token/thuật toán), phần nội dung (các Claim) và chữ ký (xác minh tính toàn vẹn).
          JWT không mặc định được mã hóa; payload thường có thể đọc được, nên không đặt bí mật vào đó.
        </Typography>
        <BulletList items={[
          'Token truy cập dùng để gọi API; Token làm mới có thể dùng để xin Token truy cập mới và cần được bảo vệ.',
          'exp quy định thời điểm hết hạn; iss xác định bên phát hành; aud xác định đối tượng nhận dự kiến.',
          'Các tình huống cần xem xét: Token hết hạn vẫn được chấp nhận; chữ ký không được xác minh; thuật toán hoặc cấu hình xác minh sai; Endpoint được cho là bảo vệ vẫn truy cập được khi thiếu Token hoặc dùng Token không hợp lệ.',
          'Phòng ngừa: xác minh chữ ký và Claim cần thiết, kiểm tra thời hạn, cấu hình thuật toán được phép một cách rõ ràng, và bảo vệ thông tin đăng nhập/Token.',
          'Một HTTP 200 đơn lẻ không đủ chứng minh lỗ hổng. Cần xem phản hồi, nội dung, trạng thái xác thực, đối chứng và bằng chứng cụ thể; lỗi cấu hình JWT khác nhau cũng không nên gộp thành một loại.',
        ]} />
        <Typography color="text.secondary" variant="body2" sx={{ mt: 2 }}>
          Tham khảo: <Link href={referenceLinks[0].href} target="_blank" rel="noreferrer">OWASP - Top 10 bảo mật API 2023 - API2 Xác thực bị lỗi</Link>.
        </Typography>
      </SectionCard>

      <SectionCard id="bola" title="C. BOLA - Phân quyền cấp đối tượng bị lỗi">
        <Typography color="text.secondary" sx={{ mb: 1.5 }}>
          BOLA xảy ra khi người dùng đã xác thực có thể truy cập một đối tượng mà họ không có quyền.
          Nếu dịch vụ phía máy chủ chỉ kiểm tra danh tính mà không kiểm tra quyền trên đối tượng được yêu cầu,
          việc thay đổi mã định danh trong yêu cầu có thể làm lộ hoặc cho phép sửa dữ liệu của người khác.
        </Typography>
        <Box component="pre" sx={{ p: 2, overflowX: 'auto', bgcolor: 'background.default', border: '1px solid', borderColor: 'divider', borderRadius: 1, color: 'primary.main' }}>
          {'GET /api/orders/1\nGET /api/orders/2'}
        </Box>
        <Typography color="text.secondary" sx={{ mt: 1.5 }}>
          Đây chỉ là ví dụ minh họa, không khẳng định các Endpoint này tồn tại trong mục tiêu. Nếu người dùng
          có thể đọc đơn hàng của người khác mà không có quyền, đó có thể là BOLA. Phòng ngừa bằng cách kiểm tra
          quyền sở hữu hoặc quyền truy cập ở dịch vụ phía máy chủ cho từng đối tượng; không dựa vào mã khó đoán để thay thế kiểm soát truy cập.
        </Typography>
        <Typography color="text.secondary" variant="body2" sx={{ mt: 2 }}>
          Tham khảo: <Link href={referenceLinks[0].href} target="_blank" rel="noreferrer">OWASP - Top 10 bảo mật API 2023 - API1 Phân quyền cấp đối tượng bị lỗi</Link>.
        </Typography>
      </SectionCard>

      <SectionCard id="rate-limiting" title="D. Giới hạn tốc độ / Sử dụng tài nguyên không giới hạn">
        <Typography color="text.secondary" sx={{ mb: 1.5 }}>
          Giới hạn số yêu cầu đặt ngưỡng trong một khoảng thời gian để bảo vệ tính sẵn sàng và tài nguyên.
          Tốc độ yêu cầu là số yêu cầu gửi trong thời gian; giới hạn số yêu cầu là ngưỡng cho phép.
          Điều tiết là làm chậm hoặc từ chối khi vượt ngưỡng. HTTP 429 Quá nhiều yêu cầu thường báo vượt giới hạn;
          Retry-After có thể cho biết khi nào nên thử lại.
        </Typography>
        <BulletList items={[
          'Thiếu giới hạn phù hợp có thể cho phép lạm dụng API, làm suy giảm hiệu năng hoặc phát sinh chi phí tài nguyên.',
          'Phòng ngừa: giới hạn theo người dùng, khóa API hoặc IP tùy ngữ cảnh; đặt ngưỡng riêng cho Endpoint nhạy cảm; giám sát mức tiêu thụ.',
          '“Không phát hiện giới hạn số yêu cầu trong phạm vi thử nghiệm” chỉ mô tả quan sát trong phạm vi đó, không tự xác nhận lỗ hổng. Trang tài liệu này không thực hiện kiểm thử tải.',
        ]} />
        <Typography color="text.secondary" variant="body2" sx={{ mt: 2 }}>
          Tham khảo: <Link href={referenceLinks[0].href} target="_blank" rel="noreferrer">OWASP - Top 10 bảo mật API 2023 - API4 Sử dụng tài nguyên không giới hạn</Link>.
        </Typography>
      </SectionCard>

      <SectionCard id="gateway-bypass" title="E. Kiểm tra truy cập qua API Gateway">
        <Typography color="text.secondary" sx={{ mb: 1.5 }}>
          Cổng API nhận và định tuyến yêu cầu, đồng thời thường áp dụng xác thực, chính sách và kiểm soát truy cập.
          Truy cập qua API Gateway là tình huống có thể gửi yêu cầu đến dịch vụ phía máy chủ bằng một đường
          không được bảo vệ tương đương với đường qua cổng.
        </Typography>
        <Box component="pre" sx={{ p: 2, overflowX: 'auto', bgcolor: 'background.default', border: '1px solid', borderColor: 'divider', borderRadius: 1, color: 'primary.main' }}>
          {'Client → API Gateway → Backend Service\nClient ───────────────→ Backend Service (nếu bị phơi bày ngoài ý muốn)'}
        </Box>
        <Typography color="text.secondary" sx={{ mt: 1.5 }}>
          Nếu dịch vụ phía máy chủ mặc định tin rằng cổng đã làm mọi kiểm tra, đường truy cập khác có thể bỏ qua chính sách dự kiến.
          Phòng ngừa bằng cách hạn chế truy cập trực tiếp đến dịch vụ phía máy chủ, áp dụng kiểm soát phù hợp tại dịch vụ
          và chỉ tin các Header do thành phần đáng tin cậy thiết lập. Đây là tình huống kiến trúc cần bằng chứng;
          không mặc định mọi dịch vụ hoặc Endpoint đều có thể truy cập trực tiếp. Kiểm tra truy cập qua API Gateway
          không được trình bày ở đây như một mục riêng của OWASP - Top 10 bảo mật API 2023.
        </Typography>
      </SectionCard>

      <SectionCard id="settings-guide" title="G. Hướng dẫn cài đặt">
        <Typography color="text.secondary" sx={{ mb: 1.5 }}>
          Các cài đặt giúp kiểm soát mức độ bao phủ và số yêu cầu của từng nhóm kiểm tra.
          Các giá trị này là giới hạn quét, không thay đổi phạm vi được phép hoặc làm cho mục tiêu an toàn hơn.
        </Typography>
        <BulletList items={[
          'JWT / Xác thực: ngân sách Endpoint JWT giới hạn số nhóm Endpoint được ưu tiên khi quét tiêu chuẩn. Danh sách cho phép có thể giới hạn theo phương thức và đường dẫn. Quét đầy đủ không dùng ngưỡng này.',
          'BOLA: ngân sách yêu cầu bổ sung giới hạn số yêu cầu dùng để xem quan hệ đối tượng. Kết quả thụ động chỉ là dấu hiệu, chưa phải lỗ hổng.',
          'Giới hạn số yêu cầu: giá trị cấu hình là số yêu cầu tối đa áp dụng cho mỗi Endpoint được kiểm thử. Mỗi Endpoint dùng giá trị cấu hình riêng, mặc định 20 request. Không thấy HTTP 429 trong giới hạn thử nghiệm không chứng minh hệ thống không có giới hạn.',
          'Kiểm tra truy cập qua API Gateway: khoảng cổng chỉ dùng cho quét tiêu chuẩn. Quét đầy đủ quét cổng 1-65.535. Chọn khoảng nhỏ, chỉ trong phạm vi được phép; quét nhiều cổng sẽ lâu hơn.',
          'Tìm API: Tìm tệp giới hạn số đường dẫn trong danh sách và số yêu cầu/lưu lượng. Kiterunner mặc định quét 200 đường dẫn và có thể giới hạn theo danh sách đang chọn. Khi mục tiêu nội bộ tìm thấy nguồn API khác, nguồn mục tiêu dùng đường dẫn tích hợp sẵn của Kiterunner; danh sách cài đặt vẫn dùng cho nguồn API. Thêm hoặc sửa file .txt trong thư mục tìm kiếm/danh sách rồi nhấn Làm mới danh sách.',
          'Chỉ quét mục tiêu mà tổ chức đã cấp phép. Cài đặt không thay đổi phạm vi được phép.',
        ]} />
      </SectionCard>

      <SectionCard id="reading-results" title="F. Cách đọc kết quả MicroScan">
        <Typography color="text.secondary" sx={{ mb: 1.5 }}>
          Báo cáo tách riêng Endpoint được tìm thấy, đủ điều kiện, được chọn và đã kiểm tra.
          Bước tìm Endpoint cũng có trạng thái xác minh; danh mục có thể ghi trạng thái bảo mật là đã kiểm tra hoặc bị bỏ qua.
        </Typography>
        <BulletList items={[
          'Được tìm thấy: Endpoint đã ghi nhận trong danh mục; việc tìm thấy không đồng nghĩa có lỗ hổng.',
          'Đủ điều kiện: Endpoint phù hợp với tiêu chí của phép thử và phạm vi hiện tại. Đủ điều kiện chưa có nghĩa đã được chọn hoặc đã gửi yêu cầu.',
          'Được chọn: Endpoint đã đưa vào danh sách chạy. Có thể bị giới hạn theo nhóm, Endpoint hoặc chính sách quét; được chọn không tự chứng minh yêu cầu đã chạy.',
          'Đã kiểm tra: có phép thử thực sự đã chạy. Hãy xem số phép thử hoàn tất, bị bỏ qua, chưa đủ dữ liệu, gặp lỗi và trạng thái từng phép thử để đánh giá phạm vi.',
          'Kết quả: mỗi kết quả có trạng thái và bằng chứng riêng. Báo cáo phân biệt đã xác nhận và cần xem lại. Endpoint được tìm thấy hoặc được chọn không tự trở thành kết quả.',
          'Endpoint có thể chưa được thử vì ngoài phạm vi, đường dẫn động chưa giải quyết, thiếu điều kiện, không phù hợp tiêu chí, bị giới hạn lựa chọn hoặc bị bỏ qua theo chính sách an toàn.',
          'HTTP 401/403 không tự chứng minh Endpoint an toàn hoặc không tồn tại. Chúng chỉ là phản hồi cần được hiểu cùng ngữ cảnh và bằng chứng.',
          'Chưa đủ dữ liệu nghĩa là chưa đủ bằng chứng để kết luận. Bị bỏ qua nghĩa là phép thử chưa chạy, không phải Endpoint an toàn.',
          'Kết luận chỉ dựa trên phép thử đã chạy và bằng chứng thu được. Không phát hiện trong phần đã kiểm tra không chứng minh toàn bộ hệ thống an toàn.',
        ]} />
      </SectionCard>

      <SectionCard id="glossary" title="Thuật ngữ bảo mật">
        <Typography color="text.secondary" sx={{ mb: 2 }}>
          Các định nghĩa dưới đây giải thích thuật ngữ chung; trạng thái và phạm vi cụ thể cần được đọc theo dữ liệu của từng báo cáo.
        </Typography>
        {glossaryGroups.map((group) => (
          <Box component="details" key={group.title} sx={{ mb: 1.5 }}>
            <Box component="summary" sx={{ cursor: 'pointer', fontWeight: 700, color: 'primary.main', mb: 1 }}>
              {group.title}
            </Box>
            <Box sx={{ overflowX: 'auto' }}>
              <Box component="table" sx={{ width: '100%', borderCollapse: 'collapse', minWidth: 560, '& th, & td': { textAlign: 'left', verticalAlign: 'top', borderBottom: '1px solid', borderColor: 'divider', p: 1 } }}>
                <thead>
                  <tr><th>Thuật ngữ</th><th>Giải thích / ví dụ</th></tr>
                </thead>
                <tbody>
                  {group.terms.map(([term, translation, description, example]) => (
                    <tr key={term}>
                      <td><Typography variant="body2" color="text.secondary">{translation}</Typography></td>
                      <td>
                        <Typography variant="body2" color="text.secondary">{description}</Typography>
                        {example && <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5 }}>{example}</Typography>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Box>
            </Box>
          </Box>
        ))}
      </SectionCard>

      <SectionCard id="references" title="Nguồn tham khảo">
        <Box component="ul" sx={{ pl: 3, mb: 0, '& li': { mb: 1.5 } }}>
          {referenceLinks.map((reference) => (
            <li key={reference.href}>
              <Link href={reference.href} target="_blank" rel="noreferrer">{reference.label}</Link>
              <Typography color="text.secondary" variant="body2">{reference.note}</Typography>
            </li>
          ))}
        </Box>
      </SectionCard>
    </Box>
  )
}
