"""Tạo file Word giải thích các kỹ thuật (technique) bảo mật dùng trong hệ thống SOC/UEBA.

Số liệu lấy từ kết quả đã chạy thật (README, ml/reports, soc/reports) – không gõ ước lượng.
Chạy (từ gốc repo):  python report/make_techniques_docx.py   →  report/SOC_UEBA_Techniques.docx
"""
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

OUT = Path(__file__).resolve().parent / "SOC_UEBA_Techniques.docx"
FONT = "Arial"
INK, MUTED, ACCENT = RGBColor(0x1D, 0x23, 0x30), RGBColor(0x5B, 0x64, 0x75), RGBColor(0x2C, 0x5F, 0xD6)
HEAD_BG, BOX_BG = "EEF1F6", "E6EEFC"

doc = Document()
sec = doc.sections[0]
sec.page_height, sec.page_width = Cm(29.7), Cm(21.0)
for side in ("left_margin", "right_margin"):
    setattr(sec, side, Cm(2.2))
sec.top_margin = sec.bottom_margin = Cm(2.0)


def set_font(style, size, bold=False, color=INK, italic=False):
    style.font.name = FONT
    style.font.size = Pt(size)
    style.font.bold = bold
    style.font.italic = italic
    style.font.color.rgb = color
    rpr = style.element.get_or_add_rPr()
    fonts = rpr.find(qn("w:rFonts"))
    if fonts is None:
        fonts = OxmlElement("w:rFonts")
        rpr.append(fonts)
    for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        fonts.set(qn(a), FONT)
    for a in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):   # heading dùng font theme
        fonts.attrib.pop(qn(a), None)


st = doc.styles
set_font(st["Normal"], 11)
st["Normal"].paragraph_format.space_after = Pt(5)
st["Normal"].paragraph_format.line_spacing = 1.2
set_font(st["Title"], 22, bold=True)
st["Title"].paragraph_format.space_after = Pt(4)
for name, size, before, after, color in (("Heading 1", 15, 16, 6, ACCENT), ("Heading 2", 12, 10, 4, INK)):
    set_font(st[name], size, bold=True, color=color)
    pf = st[name].paragraph_format
    pf.space_before, pf.space_after, pf.keep_with_next = Pt(before), Pt(after), True
set_font(st["List Bullet"], 11)
st["List Bullet"].paragraph_format.space_after = Pt(3)


def shade(el, fill):
    pr = el.get_or_add_tcPr() if el.tag.endswith("tc") else el.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    pr.append(shd)


def runs(p, text):
    """**đậm** trong chuỗi → run đậm."""
    for i, part in enumerate(text.split("**")):
        if part:
            p.add_run(part).bold = i % 2 == 1
    return p


def para(text, style=None):
    return runs(doc.add_paragraph(style=style), text)


def bullets(items):
    for t in items:
        para(t, "List Bullet")


def label(text):
    """Nhãn nhỏ đầu đoạn: 'Là gì', 'Trong dự án', 'Kết quả'."""
    p = doc.add_paragraph()
    p.paragraph_format.space_before, p.paragraph_format.space_after = Pt(6), Pt(2)
    p.paragraph_format.keep_with_next = True
    r = p.add_run(text.upper())
    r.bold, r.font.size, r.font.color.rgb = True, Pt(8.5), MUTED
    return p


def box(text):
    p = runs(doc.add_paragraph(), text)
    shade(p._p, BOX_BG)
    p.paragraph_format.space_before = p.paragraph_format.space_after = Pt(6)
    p.paragraph_format.left_indent = p.paragraph_format.right_indent = Cm(0.2)
    return p


def table(rows, widths_cm):
    t = doc.add_table(rows=len(rows), cols=len(rows[0]))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    for i, row in enumerate(rows):
        for j, val in enumerate(row):
            c = t.cell(i, j)
            c.width = Cm(widths_cm[j])
            c.paragraphs[0].paragraph_format.space_after = Pt(1)
            p = runs(c.paragraphs[0], val)
            for r in p.runs:
                r.font.size = Pt(9.5)
                if i == 0:
                    r.bold = True
            if i == 0:
                shade(c._tc, HEAD_BG)
    for j, w in enumerate(widths_cm):           # Word đọc độ rộng theo cột (gridCol)
        t.columns[j].width = Cm(w)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)
    return t


def section(title, what, how, result=None, extra=None):
    doc.add_heading(title, level=1)
    label("Là gì")
    para(what)
    label("Dùng trong dự án thế nào")
    if isinstance(how, list):
        bullets(how)
    else:
        para(how)
    if extra:
        extra()
    if result:
        label("Kết quả")
        bullets(result) if isinstance(result, list) else para(result)


# ── Trang đầu ───────────────────────────────────────────────────────────
doc.add_paragraph("Các kỹ thuật bảo mật trong hệ thống SOC/UEBA", style="Title")
p = doc.add_paragraph()
r = p.add_run("Đồ án tốt nghiệp SOC/UEBA · giải thích từng kỹ thuật: là gì, dùng ở đâu trong dự án, đạt kết quả gì")
r.font.size, r.font.color.rgb, r.italic = Pt(10), MUTED, True

para("Hệ thống là một SOC (Security Operations Center – trung tâm giám sát an ninh) thu nhỏ có UEBA "
     "(User and Entity Behavior Analytics – phân tích hành vi người dùng và thực thể). Dữ liệu là log thật "
     "của mạng Los Alamos (LANL, có đợt tấn công red team) và bộ dữ liệu nội gián CERT của Carnegie Mellon. "
     "Tài liệu này đi theo đúng thứ tự log chảy qua hệ thống.")
box("**Tóm gọn một câu:** log vào Elasticsearch → Sigma bắt cái đã biết → UEBA bắt cái bất thường → điểm "
    "rủi ro lọc ra cái đáng xem → playbook dựng lại câu chuyện tấn công và đề xuất ứng phó theo D3FEND → "
    "con người duyệt → quyết định quay lại thành luật mới.")

doc.add_heading("Bản đồ nhanh", level=2)
table([
    ["#", "Kỹ thuật", "Vai trò", "Mã nguồn chính"],
    ["1", "Elasticsearch + Kibana (SIEM)", "Lưu, tìm kiếm, hiển thị; chạy luật trên SIEM thật", "soc/elastic/"],
    ["2", "Chuẩn hoá log (ECS)", "Một tên trường chung cho mọi nguồn log", "soc/elastic/ingest.py"],
    ["3", "Luật Sigma + MITRE ATT&CK", "Bắt mẫu tấn công đã biết", "soc/rules/"],
    ["4", "UEBA – ML không giám sát", "Bắt hành vi bất thường, kể cả kiểu chưa biết", "ml/src/"],
    ["5", "Điểm rủi ro + gộp cảnh báo", "Lọc ra thực thể đáng điều tra, chống ngập cảnh báo", "soc/risk/"],
    ["6", "Playbook SOAR", "Tự dựng chuỗi tấn công / dòng thời gian nội gián", "soc/graph/, soc/playbooks/"],
    ["7", "MITRE D3FEND", "Gắn mỗi hành động ứng phó với kỹ thuật phòng thủ chuẩn", "soc/mitre/"],
    ["8", "Vòng phản hồi IOC", "Quyết định của con người thành luật phát hiện", "soc/rules/, soc/replay.py"],
    ["9", "Bảo mật chính hệ thống", "RBAC, CSRF, CSP, băm mật khẩu, kiểm toán", "soc/api/"],
    ["10", "Chỉ số SOC (MTTD/MTTA/MTTR)", "Đo tốc độ phát hiện và phản ứng", "soc/metrics.py"],
], [0.8, 4.6, 6.6, 4.6])

# ── 1. Elasticsearch ───────────────────────────────────────────────────
def es_extra():
    table([
        ["Index", "Chứa gì"],
        ["soc-events-lanl, soc-events-cert", "Log thô đã chuẩn hoá theo ECS"],
        ["soc-alerts", "Cảnh báo từ luật Sigma và ML"],
        ["soc-incidents", "Incident kèm playbook, kết luận của analyst, lượt duyệt của lead"],
        ["soc-ioc", "Danh sách máy bị chặn (IOC)"],
        ["soc-audit", "Nhật ký kiểm toán – chỉ được ghi thêm, không sửa, không xoá"],
    ], [5.6, 11.0])
    box("**Lưu ý khi trình bày:** việc phát hiện (luật Sigma, ML, điểm rủi ro, playbook) chạy bằng Python. "
        "Elasticsearch lưu, tìm kiếm và hiển thị; Kibana chạy lại cùng bộ luật để chứng minh luật dùng được "
        "trên SIEM công nghiệp.")


section("1. Elasticsearch và Kibana – nền tảng SIEM",
        "Elasticsearch là cơ sở dữ liệu chuyên để **lưu và tìm kiếm cực nhanh trên lượng log rất lớn**. Mỗi "
        "sự kiện là một văn bản JSON, nhóm vào các index (gần giống bảng); truy vấn kiểu “mọi đăng nhập của "
        "U66 trong ngày 21 từ máy lạ” trả về trong vài phần nghìn giây dù có hàng chục triệu dòng. **Kibana** "
        "là giao diện web đi kèm; mục **Elastic Security** của nó là một SIEM thật với Detection Engine (chạy "
        "luật phát hiện) và trang Alerts. Elasticsearch + Kibana là bộ SIEM phổ biến trong các SOC.",
        ["Đóng vai **kho dữ liệu trung tâm** (Elasticsearch / Kibana 9.5.5): mọi thành phần khác đọc và ghi "
         "vào đây – xem bảng index bên dưới.",
         "**Web SOC** (FastAPI) đọc từ đây để hiện dashboard, hàng đợi incident, hồ sơ người dùng.",
         "**Kibana Detection Engine** chạy 11 luật Sigma (đã chuyển sang ES|QL) trực tiếp trên log.",
         "**Bảo mật:** bật xpack.security, HTTPS với CA tự sinh, chỉ nghe 127.0.0.1. Mỗi thành phần một tài "
         "khoản quyền tối thiểu: web dùng soc_app, pipeline dùng soc_pipeline; tài khoản quản trị elastic chỉ "
         "dùng lúc cài đặt. Kibana nối vào Elasticsearch bằng service account token."],
        extra=es_extra)

# ── 2. ECS ─────────────────────────────────────────────────────────────
section("2. Chuẩn hoá log theo ECS",
        "ECS (Elastic Common Schema) là bộ tên trường chuẩn cho log bảo mật: ai (user.name), từ đâu "
        "(source.host), tới đâu (destination.host), loại log (event.dataset)…",
        ["Log LANL (đăng nhập) và CERT (logon, USB, file, email, web) có định dạng hoàn toàn khác nhau; khi "
         "nạp, cả hai được đổi về cùng tên trường ECS.",
         "Nhờ vậy một luật, một truy vấn hay một màn hình dùng được cho cả hai bộ dữ liệu.",
         "Sự kiện được làm giàu như pipeline ingest của SIEM: loại tài khoản (người / máy), nguồn khác đích, "
         "ngoài giờ, độ phổ biến của domain, danh mục URL."])

# ── 3. Sigma ───────────────────────────────────────────────────────────
section("3. Luật Sigma gắn MITRE ATT&CK",
        "**Sigma** là chuẩn mở để viết luật phát hiện bằng YAML: viết một lần, chạy được trên nhiều SIEM. "
        "**MITRE ATT&CK** là bộ từ điển các kỹ thuật tấn công (ví dụ T1550.002 Pass-the-Hash). Luật "
        "**tương quan** (correlation) đếm sự kiện theo cửa sổ thời gian, ví dụ “một tài khoản đăng nhập NTLM "
        "tới nhiều máy trong 1 giờ”.",
        ["**22 luật** (11 luật nền + 11 luật tương quan): Pass-the-Hash, lateral movement, brute force, password "
         "spraying, rò dữ liệu qua USB / web, cài keylogger, nhân viên sắp nghỉ chép dữ liệu, máy đã xác nhận "
         "là của kẻ tấn công (IOC).",
         "Luật viết từ kiến thức tấn công công khai, **không** soi sự kiện red team / insider. Ngưỡng chọn chỉ "
         "theo lưu lượng cảnh báo ở giai đoạn train (≤ 3 cảnh báo/ngày/luật), không dùng nhãn.",
         "Engine Python tự viết dùng để đánh giá offline; **pySigma** (công cụ chính thức của SigmaHQ) chuyển "
         "cùng bộ luật sang ES|QL để chạy trong Kibana."],
        ["Bắt rất chính xác mẫu đã biết: hai luật CERT có precision 1,00 (mọi cảnh báo đều đúng insider).",
         "Nhưng gần như bất lực với LANL giai đoạn cuối (kẻ tấn công dùng lại tài khoản đã chiếm, 1–2 đăng "
         "nhập/ngày): luật một mình chỉ bắt 1/26 tài khoản → cần thêm UEBA."])

# ── 4. UEBA ────────────────────────────────────────────────────────────
section("4. UEBA – học máy không giám sát",
        "UEBA không tìm mẫu tấn công cụ thể mà so **mỗi người với chính họ** (và với nhóm cùng vai trò): hôm "
        "nay đăng nhập bao nhiêu máy, có máy lạ không, có chép USB ngoài giờ không… Mô hình **không giám sát** "
        "học “bình thường” từ dữ liệu, không cần nhãn tấn công, nên bắt được cả kiểu tấn công **chưa biết**.",
        ["Tiền xử lý: gom log thành vector hành vi **người-ngày** (và máy-ngày cho LANL), so với 30 ngày trước "
         "của chính người đó.",
         "**LANL:** ECOD + Isolation Forest; thêm mô hình mức máy để tìm máy bàn đạp (nhiều tài khoản đăng "
         "nhập NTLM từ một máy mà với họ là lạ).",
         "**CERT:** Isolation Forest + Autoencoder; peer group theo vai trò LDAP.",
         "Chia theo thời gian train → validation → test; chọn mô hình trên validation, chấm một lần trên test."],
        ["CERT r4.2: bắt 42/52 insider ở ngưỡng 0,99.",
         "Kiểm chứng ngoài trên CERT r5.2 (công ty mô phỏng khác, đông gấp đôi, chạy nguyên pipeline không "
         "chỉnh): 66/83 insider, kể cả kịch bản 4 chưa từng gặp 19/29."])

# ── 5. Risk ────────────────────────────────────────────────────────────
section("5. Điểm rủi ro theo thực thể và gộp cảnh báo",
        "Thay vì đẩy từng cảnh báo lẻ cho analyst (dễ “ngập cảnh báo”), SOC hiện đại cộng dồn bằng chứng theo "
        "**thực thể** (người dùng / máy) – cách làm của risk-based alerting.",
        ["Công thức: **R(ngày) = R(hôm trước) × decay + Σ điểm phát hiện**. Điểm luật = trọng số theo mức độ × "
         "**hệ số độ ồn** (luật bắn nhiều ở train bị giảm, luật hiếm được tăng – không dùng nhãn); điểm ML theo "
         "alert_score.",
         "Mỗi ngày lấy **top-K** thực thể rủi ro nhất thành incident (LANL: 20 tài khoản + 5 máy + máy đang "
         "theo dõi; CERT: 5 nhân viên).",
         "**Gộp cảnh báo lặp:** cùng luật, cùng thực thể, cùng máy, cùng ngày → một dòng ×N."],
        ["CERT (5 incident/ngày): chỉ luật 12/52, chỉ ML 33/52, luật + ML **35/52**. Bỏ hệ số độ ồn thì chỉ "
         "còn 16/52.",
         "LANL: hai hàng đợi (tài khoản + máy bàn đạp) và theo dõi máy đã bị nghi 7 ngày → **26/26** tài khoản "
         "bị chiếm ở giai đoạn test."])

# ── 6. SOAR ────────────────────────────────────────────────────────────
section("6. Playbook SOAR – dựng lại câu chuyện tấn công",
        "SOAR (Security Orchestration, Automation and Response) tự động hoá phần điều tra và phản ứng. Ở đây "
        "mỗi incident tự chạy một playbook **tất định** (không dùng LLM – mô hình chạy cục bộ chỉ đúng 9/20 và "
        "không kiểm chứng được), giải thích được từng bước.",
        ["**LANL – tái dựng chuỗi tấn công trên đồ thị đăng nhập:** từ incident, lần theo các cặp (tài khoản → "
         "máy) không quen để tìm **máy bàn đạp** (ví dụ C17693), các tài khoản bị chiếm, các máy bị chạm tới, "
         "**bán kính ảnh hưởng** (máy kẻ tấn công có thể nhảy tới tiếp). **Độ tin cậy** = chuỗi lớn hơn bao "
         "nhiêu phần trăm các chuỗi gặp ở giai đoạn train; chỉ đề xuất chặn khi ≥ 0,8 và ≥ 3 tài khoản.",
         "**CERT – dòng thời gian nội gián 4 pha:** Access → Preparation → Installation → Exfiltration, đánh "
         "dấu bước **MỚI** so với 30 ngày trước của chính nhân viên đó.",
         "Chỉ dùng dữ liệu tới ngày của incident; không thấy nhãn đánh giá."],
        ["Chuỗi tấn công LANL tìm đúng **98,8%** tài khoản bị chiếm (test).",
         "Incident insider thật có bước đánh cắp MỚI ở 59%, incident lành tính chỉ 9,5%.",
         "Incident lành tính bị đề xuất chặn giảm từ 54/77 xuống 22/77 nhờ ngưỡng độ tin cậy."])

# ── 7. D3FEND ──────────────────────────────────────────────────────────
def d3_extra():
    table([
        ["Hành động đề xuất", "Mã D3FEND", "Tên kỹ thuật phòng thủ"],
        ["Chặn máy nguồn (thêm IOC)", "D3-NTF", "Network Traffic Filtering"],
        ["Khoá và cấp lại mật khẩu", "D3-AL", "Account Locking"],
        ["Theo dõi sát các máy bị chạm", "D3-RTSD", "Remote Terminal Session Detection"],
        ["Tiếp tục theo dõi tài khoản", "D3-DAM", "Domain Account Monitoring"],
        ["Chặn cổng USB", "D3-IOPR", "IO Port Restriction"],
        ["Chặn gửi dữ liệu ra ngoài", "D3-OTF", "Outbound Traffic Filtering"],
        ["Thu hẹp quyền tài khoản", "D3-UAP", "User Account Permissions"],
    ], [6.0, 2.6, 8.0])


section("7. MITRE D3FEND – ứng phó theo chuẩn",
        "Nếu ATT&CK trả lời “kẻ tấn công làm gì” thì **D3FEND** trả lời “phòng thủ bằng cách nào”. MITRE công "
        "bố bảng ánh xạ chính thức: kỹ thuật tấn công nào được kỹ thuật phòng thủ nào chống lại.",
        ["Mỗi hành động playbook đề xuất gắn một mã D3FEND (bảng dưới).",
         "Mã được **kiểm tra** có nằm trong ánh xạ ATT&CK → D3FEND chính thức (lấy từ API d3fend.mitre.org) "
         "của kỹ thuật tấn công tương ứng; gán sai thì chương trình báo lỗi."],
        extra=d3_extra)

# ── 8. IOC ─────────────────────────────────────────────────────────────
section("8. Vòng phản hồi IOC",
        "IOC (Indicator of Compromise) là dấu hiệu đã xác nhận bị xâm nhập – ở đây là tên máy của kẻ tấn công.",
        ["Lead duyệt hành động “Block source host” → máy vào danh sách IOC thật trong Elasticsearch.",
         "Luật Sigma “Activity from a host confirmed as attacker (IOC)” dùng ngay danh sách này: từ hôm sau mọi "
         "đăng nhập từ máy đó bị bắt, kể cả khi kẻ tấn công chỉ dùng lại một tài khoản cũ – loại hành vi mà luật "
         "thường và ML khó thấy.",
         "Ý nghĩa: **quyết định của con người trở thành luật phát hiện** – đúng vòng học của một SOC thật."])

# ── 9. Bảo mật hệ thống ────────────────────────────────────────────────
def sec_extra():
    table([
        ["Thành phần", "Biện pháp"],
        ["Đăng nhập", "Băm PBKDF2-SHA256 310.000 vòng + salt; so sánh hằng thời gian; khoá 15 phút sau 5 lần "
                      "sai; đổi phiên khi đăng nhập (chống session fixation)"],
        ["Phân quyền (RBAC)", "Analyst: xem, kết luận. Lead: thêm duyệt hành động, quản lý IOC, xem kiểm toán, "
                              "chạy demo, chế độ đánh giá"],
        ["Web", "CSRF token cho mọi POST; CSP default-src 'self' (không script/style inline, không CDN); "
                "X-Frame-Options DENY; nosniff; cookie HttpOnly + SameSite=Strict"],
        ["Playbook", "Không tự thực thi – mọi hành động cần lead duyệt"],
        ["Kiểm toán", "Mọi đăng nhập, kết luận, duyệt, IOC, demo → soc-audit (chỉ ghi thêm)"],
        ["Bí mật", "Mật khẩu trong .env, không commit; dữ liệu và mô hình nằm ngoài repo"],
    ], [3.6, 13.0])


section("9. Bảo mật chính hệ thống SOC",
        "Một hệ thống giám sát an ninh cũng là mục tiêu tấn công, nên phải tự bảo vệ theo nguyên tắc quyền tối "
        "thiểu và phòng thủ nhiều lớp.",
        ["Hai vai trò theo quy trình SOC thật: analyst điều tra; hành động có tác động (chặn máy, khoá tài "
         "khoản) phải do lead duyệt – nguyên tắc **four-eyes**.",
         "Các biện pháp cụ thể ở bảng dưới; 17 kiểm thử tự động (smoke test) kiểm tra đăng nhập, phân quyền, "
         "CSRF, header bảo mật và khoá tài khoản."],
        extra=sec_extra)

# ── 10. Metrics ────────────────────────────────────────────────────────
section("10. Chỉ số vận hành SOC",
        "Ba chỉ số chuẩn để đo một SOC: **MTTD** (Mean Time To Detect – bao lâu thì phát hiện), **MTTA** (Mean "
        "Time To Acknowledge – bao lâu thì có người xử lý), **MTTR** (Mean Time To Respond – bao lâu thì ứng phó "
        "xong).",
        ["MTTD tính từ lúc tấn công / hành vi nội gián bắt đầu tới incident đầu tiên.",
         "MTTA / MTTR tính từ lúc tạo incident tới lúc analyst ghi kết luận / lead duyệt hành động; hiện trên "
         "trang Overview."],
        ["LANL: MTTD 0,23 ngày, bắt 26/26 tài khoản bị chiếm.",
         "CERT: MTTD 4,39 ngày, 33/52 insider có incident."])

# ── Kết ────────────────────────────────────────────────────────────────
doc.add_heading("Hạn chế cần nói rõ", level=1)
bullets(["Kịch bản 2 của CERT (tìm việc rồi lấy dữ liệu) chỉ bắt tốt ở ngưỡng 0,99.",
         "Máy tấn công phụ C19932 (chỉ 1 tài khoản bị chiếm) không tìm ra – mở rộng chuỗi cần ≥ 3 tài khoản chung.",
         "CERT là dữ liệu mô phỏng; thực thi playbook là mô phỏng, riêng chặn máy → IOC là thật.",
         "Tập test nhỏ (26 tài khoản LANL, 52 insider CERT r4.2) – nên đã kiểm chứng thêm trên CERT r5.2."])

for s in doc.sections:                           # số trang ở chân trang
    fp = s.footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    r = fp.add_run()
    for tag, txt in (("begin", None), (None, "PAGE"), ("end", None)):
        if tag:
            el = OxmlElement("w:fldChar")
            el.set(qn("w:fldCharType"), tag)
        else:
            el = OxmlElement("w:instrText")
            el.set(qn("xml:space"), "preserve")
            el.text = txt
        r._r.append(el)
    r.font.size, r.font.color.rgb = Pt(8.5), MUTED

doc.core_properties.title = "Các kỹ thuật bảo mật trong hệ thống SOC/UEBA"
doc.save(OUT)
print("->", OUT)
