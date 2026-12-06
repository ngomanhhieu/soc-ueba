"""Tạo PDF HƯỚNG DẪN DEMO từng bước (người trình bày: chủ đồ án).

Mọi kết quả mong đợi trong file đã chạy thử thật trên máy demo ngày 02/12/2026 (ngày 20 → 21 của
LANL, incident U66@DOM1 / host:C17693, incident CERT JLM0364, 11 luật Kibana).
Chạy (từ gốc repo):  python report/make_demo_pdf.py   →  report/SOC_UEBA_Demo_Guide.pdf
"""
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (KeepTogether, PageBreak, Paragraph, Preformatted, SimpleDocTemplate,
                                Spacer, Table, TableStyle)

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "report" / "SOC_UEBA_Demo_Guide.pdf"

pdfmetrics.registerFont(TTFont("Arial", "C:/Windows/Fonts/arial.ttf"))
pdfmetrics.registerFont(TTFont("Arial-Bold", "C:/Windows/Fonts/arialbd.ttf"))
pdfmetrics.registerFont(TTFont("Arial-Italic", "C:/Windows/Fonts/ariali.ttf"))
pdfmetrics.registerFont(TTFont("Consolas", "C:/Windows/Fonts/consola.ttf"))
pdfmetrics.registerFontFamily("Arial", normal="Arial", bold="Arial-Bold", italic="Arial-Italic")
INK, MUTED, ACCENT = colors.HexColor("#1d2330"), colors.HexColor("#5b6475"), colors.HexColor("#2c5fd6")
LINE, HEAD_BG, HL = colors.HexColor("#d5d9e0"), colors.HexColor("#eef1f6"), colors.HexColor("#e6eefc")
WARN = colors.HexColor("#fff4e0")
S = {
    "title": ParagraphStyle("t", fontName="Arial-Bold", fontSize=18, leading=22, textColor=INK, spaceAfter=2),
    "sub": ParagraphStyle("s", fontName="Arial", fontSize=9.5, leading=13, textColor=MUTED, spaceAfter=8),
    "h1": ParagraphStyle("h1", fontName="Arial-Bold", fontSize=13.5, leading=17, textColor=ACCENT,
                         spaceBefore=10, spaceAfter=5),
    "h2": ParagraphStyle("h2", fontName="Arial-Bold", fontSize=10.8, leading=14, textColor=INK,
                         spaceBefore=8, spaceAfter=3),
    "p": ParagraphStyle("p", fontName="Arial", fontSize=9.5, leading=13.2, textColor=INK, spaceAfter=4),
    "box": ParagraphStyle("b", fontName="Arial", fontSize=9, leading=12.5, textColor=INK,
                          backColor=HL, borderPadding=6, spaceBefore=4, spaceAfter=8),
    "warn": ParagraphStyle("w", fontName="Arial", fontSize=9, leading=12.5, textColor=INK,
                           backColor=WARN, borderPadding=6, spaceBefore=4, spaceAfter=8),
    "cell": ParagraphStyle("c", fontName="Arial", fontSize=8.4, leading=10.8, textColor=INK),
    "cellb": ParagraphStyle("cb", fontName="Arial-Bold", fontSize=8.4, leading=10.8, textColor=INK),
    "say": ParagraphStyle("say", fontName="Arial-Italic", fontSize=8.4, leading=10.8, textColor=INK),
    "code": ParagraphStyle("code", fontName="Consolas", fontSize=8.3, leading=10.8, textColor=INK,
                           backColor=HEAD_BG, borderPadding=5, spaceBefore=3, spaceAfter=7,
                           leftIndent=4),
}


def P(t, st="p"):
    return Paragraph(t, S[st])


def code(t):
    return Preformatted(t.strip("\n"), S["code"])


def table(rows, widths, styles=None):
    """rows[0] = tiêu đề; cột 'Nói gì' in nghiêng."""
    data = []
    for i, r in enumerate(rows):
        cells = []
        for j, c in enumerate(r):
            st = "cellb" if i == 0 or j == 0 else (styles[j] if styles else "cell")
            cells.append(P(c, st) if isinstance(c, str) else c)
        data.append(cells)
    t = Table(data, colWidths=[w * mm for w in widths], repeatRows=1)
    t.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.4, LINE), ("BACKGROUND", (0, 0), (-1, 0), HEAD_BG),
        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4), ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
    return t


def step(no, title, minutes, do, say, expect):
    """Một bước demo: thao tác – nói gì – thấy gì."""
    rows = [[f"Bước {no} · {title}  ({minutes})", ""],
            ["Làm", do], ["Nói", say], ["Phải thấy", expect]]
    data = [[P(rows[0][0], "cellb"), P(rows[0][1], "cellb")]] + [
        [P(k, "cellb"), P(v, "say" if k == "Nói" else "cell")] for k, v in rows[1:]]
    t = Table(data, colWidths=[20 * mm, 150 * mm])
    t.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.4, LINE), ("SPAN", (0, 0), (1, 0)),
        ("BACKGROUND", (0, 0), (-1, 0), HL), ("BACKGROUND", (0, 2), (-1, 2), colors.HexColor("#f7f8fa")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5), ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
    return KeepTogether([t, Spacer(1, 6)])


story = [
    P("Hướng dẫn demo SOC/UEBA – từng bước", "title"),
    P("Demo Chủ nhật 06/12/2026 · thời lượng ~20 phút · máy demo: laptop của bạn (repo "
      "<b>E:\\Project 3\\soc-ueba</b>, dữ liệu <b>F:\\soc-ueba-data</b>). Mọi kết quả “Phải thấy” "
      "dưới đây đã được chạy thử thật trên máy này ngày 02/12.", "sub"),

    P("Câu chuyện của buổi demo (nhớ 4 ý này)", "h2"),
    P("1. <b>Kẻ tấn công dùng tài khoản bị đánh cắp</b> (LANL): hệ thống tự lần ra máy bàn đạp C17693 "
      "và cả chuỗi 29 tài khoản bị chiếm.<br/>"
      "2. <b>Con người quyết định, máy thực thi</b>: lead duyệt “Block source host” → C17693 vào danh sách "
      "IOC → ngày hôm sau luật Sigma IOC tự bắt mọi đăng nhập từ máy đó (vòng phản hồi).<br/>"
      "3. <b>Nội gián</b> (CERT): dòng thời gian 4 pha Access → Preparation → Installation → Exfiltration, "
      "bước MỚI được tô sáng, đề xuất chặn USB.<br/>"
      "4. <b>Chạy trên SIEM thật</b>: cùng luật Sigma được chuyển sang Kibana (Elastic Security) bằng pySigma; "
      "hệ thống có phân quyền, CSRF, nhật ký kiểm toán.", "box"),

    P("Tài khoản", "h2"),
    table([["Ở đâu", "Đăng nhập", "Vai trò"],
           ["Web SOC http://127.0.0.1:8000", "<b>hieu / 1</b>", "SOC lead: xem, kết luận, duyệt hành động, "
            "IOC, demo replay, nhật ký kiểm toán, Evaluation mode"],
           ["Web SOC", "<b>khoa / 2</b>", "Analyst: xem, kết luận; KHÔNG duyệt hành động, không replay"],
           ["Kibana http://127.0.0.1:5601", "<b>elastic</b> / mật khẩu ở dòng ELASTIC_PASSWORD trong file "
            "<b>.env</b> (gốc repo)", "Quản trị Elastic – chỉ để mở trang Security"]],
          [52, 50, 68]),

    # ------------------------------------------------------------------
    P("Phần A – Chuẩn bị (trước giờ demo ít nhất 30 phút)", "h1"),
    P("A1. Máy", "h2"),
    P("• Cắm sạc, tắt app nặng (máy 14 GB RAM; Elasticsearch + Kibana dùng ~3,5 GB). Không chạy máy ảo.<br/>"
      "• Không cần Internet: web chạy cục bộ, font chữ đã nằm sẵn trong repo.<br/>"
      "• Opera: tắt <i>Force dark mode</i> (Settings → Appearance) – nếu không, 2 theme sáng/tối trông giống nhau. "
      "Zoom trình duyệt 100–110% khi chiếu."),

    P("A2. Bật hệ thống", "h2"),
    P("Mở PowerShell, chạy (không cần activate venv):"),
    code('cd "E:\\Project 3\\soc-ueba"\n'
         '& .\\ml\\.venv\\Scripts\\python.exe -m soc.start'),
    P("Lệnh bật lần lượt Elasticsearch → Kibana → web. <b>Kibana trên máy này mất 5–10 phút</b> (thử ngày "
      "02/12: bật lúc 21:37, web lên lúc 21:47). Xong khi cửa sổ hiện "
      "<font face='Consolas'>Uvicorn running on http://127.0.0.1:8000</font>."),
    P("<b>Không đóng / không bấm Ctrl+C cửa sổ PowerShell này</b> trong suốt buổi demo – web chạy trong đó.",
      "warn"),

    P("A3. Đưa demo về trạng thái xuất phát", "h2"),
    P("Trạng thái chuẩn: <b>LANL đã xử lý tới ngày 20</b>, <b>CERT để “full data”</b>, danh sách IOC không có "
      "mục nào đang bật. Máy đã được để sẵn đúng trạng thái này ngày 02/12. Nếu sau đó bạn có bấm thử, làm lại:"),
    P("Đăng nhập <b>hieu / 1</b> → menu <b>Day-by-day demo</b> → khung <b>LANL – stolen accounts</b> → "
      "<b>Reset to start</b> (chờ trạng thái về <i>Idle</i>, vài giây) → <b>Next day →</b> (≈1 phút) → khung "
      "hiện <i>processed up to day 20</i>. Reset LANL tự xoá luôn danh sách IOC (C17693 đã duyệt chặn khi "
      "thử) – không cần dọn tay."),
    P("Kiểm tra nhanh: trang <b>Overview</b> có dòng <i>Demo running · LANL test day 20</i>; "
      "<i>Incidents</i> lọc LANL có 33 incident."),

    P("A4. Mở sẵn các tab", "h2"),
    P("1) http://127.0.0.1:8000 – đăng nhập hieu / 1, để ở Overview.<br/>"
      "2) http://127.0.0.1:5601 – đăng nhập elastic → menu chính (góc trái trên) → <b>Security → Rules → Detection rules (SIEM)</b>, "
      "gõ ô tìm kiếm <i>SOC/UEBA</i>.<br/>"
      "3) Tab Kibana thứ hai: <b>Security → Alerts</b>, chọn khoảng thời gian <i>Last 90 days</i>."),

    PageBreak(),
    # ------------------------------------------------------------------
    P("Phần B – Kịch bản demo (~20 phút)", "h1"),
    P("Mỗi bước gồm: <b>Làm</b> (bấm gì), <b>Nói</b> (gợi ý lời thoại), <b>Phải thấy</b> (kết quả đã chạy thử). "
      "Hai lần bấm <i>Next day</i> mỗi lần mất ~1–1,5 phút – lời thoại trong lúc chờ đã ghi sẵn."),

    step(1, "Giới thiệu kiến trúc", "1 phút",
         "Đang ở trang Overview (chưa bấm gì).",
         "“Hệ thống là một SOC thu nhỏ có UEBA. Log đăng nhập (LANL) và log hoạt động nhân viên (CERT) được nạp "
         "vào Elasticsearch. Hai lớp phát hiện chạy song song: 22 luật Sigma gắn MITRE ATT&amp;CK và mô hình học máy "
         "so mỗi người với chính họ của 30 ngày trước. Điểm được cộng dồn thành điểm rủi ro theo thực thể, rủi ro "
         "cao thành incident. Mỗi incident tự chạy một playbook SOAR: tái dựng chuỗi tấn công hoặc dòng thời gian "
         "nội gián, rồi đề xuất ứng phó gắn MITRE D3FEND. Con người duyệt.”",
         "—"),
    step(2, "Overview", "2 phút",
         "Chỉ lần lượt: ô <b>Open incidents</b> → <b>Time to detect (MTTD)</b> → <b>Critical right now</b> → "
         "biểu đồ <b>Detections per day</b> → <b>Attack stages over time</b>.",
         "“Đây là màn hình đầu ca của analyst. MTTD trên LANL 0,2 ngày, bắt 26/26 tài khoản bị chiếm ở giai đoạn "
         "test; CERT 4,4 ngày. Biểu đồ tách phát hiện từ luật và từ ML. Bản đồ nhiệt là các giai đoạn ATT&amp;CK "
         "theo thời gian. Ô Time to respond đang trống vì chưa ai kết luận incident nào – lát nữa sẽ có.”",
         "<i>Demo running · LANL test day 20</i>; MTTD <b>0.2 d</b> (LANL 26/26) và CERT 4.4 d, 33/52; "
         "<i>Time to respond: Not started</i>."),
    step(3, "Incident U66@DOM1 – trước khi có đủ bằng chứng", "1,5 phút",
         "Menu <b>Incidents</b> → lọc dataset <b>LANL</b> → mở <b>U66@DOM1</b> (Critical). Cuộn qua "
         "<b>Why it was flagged</b> → cột phải <b>Response plan</b>.",
         "“Tài khoản U66 bị ML và luật lateral movement cùng gắn cờ. Nhưng ở ngày 20, playbook chưa tìm ra máy "
         "nguồn lạ nào – độ tin cậy thấp – nên hệ thống chỉ đề xuất <b>theo dõi</b>, không chặn vội. Chặn sai "
         "một máy chủ thật còn tệ hơn bỏ sót một ngày.”",
         "Why it was flagged: 2 loại phát hiện (ML + Lateral movement, T1550.002 / T1021). "
         "Response plan: <i>Keep watching U66@DOM1</i> – D3-DAM; “Small chain (0 accounts …)”."),
    step(4, "Cho SOC chạy sang ngày 21", "~1,5 phút",
         "Menu <b>Day-by-day demo</b> → khung LANL → <b>Next day →</b>. Trang tự cập nhật log; chờ trạng thái "
         "về <i>Idle</i>.",
         "(Trong lúc chờ) “Mỗi bước giống một ngày vận hành thật: nạp log ngày mới (~64 nghìn sự kiện), chạy luật "
         "Sigma, chấm điểm ML, cập nhật điểm rủi ro và incident, chạy lại playbook, rồi đẩy tất cả vào "
         "Elasticsearch. Dữ liệu là log thật của Los Alamos, có nhãn red team để chấm điểm – nhưng mô hình và "
         "playbook không nhìn thấy nhãn.”",
         "Log cuối: <font face='Consolas'>Day 21: 23 new rule detections (0 from the IOC rule), 161 detections "
         "today, 35 active incidents, 63,578 events loaded</font>; khung LANL: <i>processed up to day 21</i>. "
         "(Thử ngày 02/12: 1 phút 28 giây.)"),
    step(5, "Chuỗi tấn công lộ ra", "3 phút",
         "<b>Incidents</b> → LANL → mở lại <b>U66@DOM1</b>. Chỉ: câu tóm tắt đầu trang → đồ thị chuỗi tấn công → "
         "<b>Response plan</b> (Chain confidence, Blast radius, Proposed actions). "
         "Có thể mở thêm incident <b>C17693</b> (host) – cùng chuỗi.",
         "“Sang ngày 21, lần theo các đăng nhập không quen của U66, playbook tìm ra máy C17693: 29 tài khoản lần "
         "đầu đăng nhập từ máy này, chủ yếu bằng NTLM, chạm tới 26 máy – dấu hiệu Pass-the-Hash. Độ tin cậy được "
         "tính không cần nhãn: chuỗi này lớn hơn 88% các chuỗi gặp trong giai đoạn train, vượt ngưỡng 80% nên "
         "giờ hệ thống mới đề xuất chặn. Mỗi hành động gắn một kỹ thuật phòng thủ MITRE D3FEND đã kiểm chứng với "
         "ánh xạ chính thức ATT&amp;CK → D3FEND.”",
         "“…the trail leads to C17693, a likely jump host used by 29 accounts to reach 26 hosts mostly over "
         "NTLM…”; <i>Chain confidence medium – … 88% …</i>; <i>Blast radius 202</i>; Proposed actions: "
         "<b>Block source host (add IOC) host:C17693</b> – D3-NTF; <b>Lock &amp; reset passwords 29 accounts</b> – "
         "D3-AL; theo dõi các máy bị chạm – D3-RTSD."),
    step(6, "Lead duyệt + kết luận", "1 phút",
         "Ở hành động <b>Block source host (add IOC)</b> bấm <b>Approve</b>. Ở khung <b>Your verdict</b> chọn "
         "<b>Real attack</b> → <b>Save verdict</b>. Mở menu <b>Blocked hosts (IOC)</b>.",
         "“Hệ thống không tự chặn – lead duyệt. Duyệt xong, C17693 vào danh sách IOC thật, và luật Sigma "
         "‘Activity from a host confirmed as attacker’ dùng ngay danh sách này. Kết luận incident cũng bắt đầu "
         "đồng hồ MTTA / MTTR.”",
         "Hành động hiện <i>Approved by hieu</i>; trang IOC có <b>C17693</b> đang bật, người tạo hieu."),
    step(7, "Vòng phản hồi IOC – ngày 22", "~1,5 phút",
         "<b>Day-by-day demo</b> → <b>Next day →</b>, chờ <i>Idle</i>. Đọc dòng log cuối. Sau đó "
         "<b>Incidents</b> → LANL để thấy phát hiện từ luật IOC; quay lại <b>Overview</b> xem ô "
         "<b>Time to respond</b>.",
         "“Quyết định của con người hôm qua trở thành luật phát hiện hôm nay: mọi đăng nhập từ C17693 giờ bị bắt "
         "ngay, kể cả khi kẻ tấn công chỉ dùng lại một tài khoản cũ – loại hành vi mà luật thường và ML khó thấy.”",
         "Log <font face='Consolas'>Day 22: … (<b>N from the IOC rule</b>) …</font> với N &gt; 0 "
         "(bước này cần bạn tự duyệt ở Bước 6 nên chưa chạy thử trước – xem Phần D nếu N = 0). "
         "Overview: ô Time to respond có số liệu."),
    step(8, "Nội gián – CERT", "2,5 phút",
         "<b>Incidents</b> → lọc <b>CERT</b> → mở <b>JLM0364</b> (Critical). Chỉ: câu tóm tắt → <b>Attack story</b> "
         "(4 pha, bước NEW tô sáng) → <b>Response plan</b>. Bấm <b>JLM0364 · employee profile</b> để thấy "
         "“Normal vs …”.",
         "“CERT là dữ liệu nội gián mô phỏng của Carnegie Mellon. Nhân viên JLM0364 bắt đầu vào các trang web "
         "cực hiếm, chép file .exe ra USB – có thể là keylogger – rồi chép dữ liệu ra USB. Playbook dựng dòng "
         "thời gian theo pha, đánh dấu bước mới so với 30 ngày trước của chính người đó, và đề xuất chặn cổng "
         "USB trên đúng 2 máy liên quan, thu hẹp quyền tài khoản.”",
         "Câu: “Employee JLM0364 started doing new things ending in data theft: visited very rare domains → copied "
         "an .exe to USB (possible keylogger) → connected a USB device → copied files to USB.” "
         "Playbook: 14 bước, 4 NEW; Preparation → Installation → Exfiltration; "
         "<b>Block USB ports PC-3791, PC-8486</b> – D3-IOPR; <b>Restrict access rights</b> – D3-UAP. "
         "(JLM0364 là insider thật, kịch bản 3.)"),
    step(9, "Chạy trên SIEM công nghiệp – Kibana", "2 phút",
         "Tab Kibana <b>Detection rules</b> (đã tìm <i>SOC/UEBA</i>) → mở 1 luật LANL, chỉ truy vấn ES|QL. "
         "Sang tab <b>Alerts</b>.",
         "“Luật được viết một lần theo chuẩn Sigma. Engine Python dùng để đánh giá offline; còn ở đây cùng các "
         "luật đó được pySigma – công cụ chính thức của SigmaHQ – chuyển sang ES|QL và chạy trong Detection "
         "Engine của Elastic Security. 6 luật LANL đang bật; 5 luật CERT được tạo nhưng để tắt vì log CERT là "
         "năm 2010.”",
         "11 luật “[SOC/UEBA] …”, 6 Enabled, trạng thái lần chạy cuối <i>Succeeded</i>; trang Alerts có alert "
         "từ các luật này (130 alert lúc thử ngày 02/12)."),
    step(10, "Phân quyền + nhật ký kiểm toán", "2 phút",
         "Web: <b>Sign out</b> → đăng nhập <b>khoa / 2</b>. Chỉ menu (không có Day-by-day demo, Audit log); mở "
         "U66@DOM1. <b>Sign out</b> → đăng nhập lại <b>hieu / 1</b> → <b>Audit log</b>.",
         "“Hai vai trò theo đúng quy trình SOC: analyst điều tra và kết luận; hành động có tác động như chặn "
         "máy, khoá tài khoản phải do lead duyệt – nguyên tắc four-eyes. Mọi đăng nhập, kết luận, duyệt, chạy "
         "demo đều ghi vào nhật ký chỉ-thêm trong Elasticsearch. Mật khẩu băm PBKDF2, có CSRF, CSP, khoá tài "
         "khoản sau 5 lần sai.”",
         "Với khoa: ở Response plan hiện <i>waiting for a lead to approve</i> thay vì nút Approve. "
         "Audit log có các dòng login, approve, replay_lanl_next của hieu."),
    step(11, "Evaluation mode", "1 phút",
         "Bấm nút <b>Evaluation mode: off</b> ở thanh trên (chỉ lead thấy) → mở lại Incidents.",
         "“Khi vận hành thật không có đáp án. Chế độ này chỉ để chấm điểm: hiện nhãn red team / insider của "
         "bộ dữ liệu để thầy cô kiểm tra hệ thống bắt đúng hay sai. Mặc định tắt, analyst không bật được.”",
         "Nút thành <i>Evaluation mode: ON</i>; incident hiện nhãn ground truth. Bấm lần nữa để tắt."),
    step(12, "Kết quả & kết luận", "1,5 phút",
         "Quay lại Overview (hoặc mở PDF report/SOC_UEBA_Data_ML.pdf).",
         "“Trên giai đoạn test chưa từng dùng khi thiết kế: LANL bắt 26/26 tài khoản bị chiếm, tái dựng chuỗi "
         "đúng 98,8% tài khoản. CERT r4.2 bắt 42/52 insider. Kiểm chứng ngoài trên CERT r5.2 – công ty mô phỏng "
         "khác, đông gấp đôi, chạy nguyên pipeline không chỉnh – bắt 66/83, kể cả kịch bản 4 chưa từng gặp "
         "19/29. Hệ thống có 32 unit test và 17 kiểm thử bảo mật web.”",
         "—"),

    # ------------------------------------------------------------------
    P("Phần C – Câu hỏi có thể gặp", "h1"),
    table([["Câu hỏi", "Trả lời ngắn"],
           ["Sao không dùng AI/LLM làm agent?", "Đã thử: mô hình chạy cục bộ chỉ đúng 9/20 và không kiểm chứng "
            "được. Thay bằng playbook tất định trên đồ thị xác thực: giải thích được từng bước, đo được (recall "
            "98,8%), không bịa."],
           ["Có dùng nhãn khi train không?", "Không. ML không giám sát; ngưỡng luật chọn theo lưu lượng cảnh báo "
            "ở train; nhãn chỉ dùng để chọn tham số trên tập val và chấm điểm trên test."],
           ["Vì sao demo bằng replay?", "Không có mạng doanh nghiệp thật; replay phát lại log thật theo đúng thứ tự "
            "thời gian, mỗi bước = 1 ngày, hệ thống chỉ thấy dữ liệu tới ngày đang xử lý."],
           ["Tại sao Elastic mà không Wazuh?", "Wazuh mạnh ở agent thu log trên máy; ở đây log đã có sẵn từ dataset, "
            "cần nơi lưu/tìm kiếm + Detection Engine chạy Sigma (ES|QL). Wazuh cũng dựa trên OpenSearch – cùng họ."],
           ["Báo động giả nhiều không?", "CERT ~5,4 cảnh báo/ngày cho 1.000 người ở ngưỡng 0,99. LANL có ngày "
            "nhiều cảnh báo brute force → đã gộp cảnh báo lặp (×N) theo luật, thực thể, máy, ngày."],
           ["Độ tin cậy chuỗi tính thế nào?", "Percentile số máy bị chạm so với các chuỗi dựng ở train (không nhãn). "
            "Chỉ đề xuất chặn khi ≥ 0,8 và ≥ 3 tài khoản."],
           ["Hạn chế?", "Kịch bản 2 CERT (tìm việc rồi lấy dữ liệu) chỉ bắt tốt ở ngưỡng 0,99; máy tấn công phụ "
            "C19932 (1 tài khoản) không tìm ra; CERT là dữ liệu mô phỏng; thực thi playbook là mô phỏng "
            "(trừ IOC)."]],
          [48, 122]),

    P("Phần D – Sự cố & cách xử lý", "h1"),
    table([["Hiện tượng", "Làm gì"],
           ["Web chưa lên sau 10 phút", "Mở PowerShell thứ hai trong repo: "
            "<font face='Consolas'>& .\\ml\\.venv\\Scripts\\python.exe -m soc.elastic.elastic_ctl status</font>. "
            "Kibana thường là bước chậm – chờ thêm."],
           ["Kibana không bật được (báo đang chạy nhưng không vào được)", "<font face='Consolas'>… -m "
            "soc.elastic.elastic_ctl stop</font>, xoá file F:\\soc-ueba-data\\elastic\\kibana.pid, chạy lại "
            "<font face='Consolas'>-m soc.start</font>."],
           ["Next day báo <i>Elasticsearch holds the full data – press Reset first</i>",
            "Lỡ bấm Restore. Bấm <b>Reset to start</b> rồi <b>Next day</b> 2 lần (về ngày 21)."],
           ["<i>A task is already running</i>", "Đang chạy bước trước – chờ trạng thái Idle (tải lại trang)."],
           ["Bước 7: N = 0 từ luật IOC", "Kiểm tra trang Blocked hosts (IOC) có C17693 <b>đang bật</b> (Bước 6 "
            "đã Approve đúng hành động Block source host). Nếu đúng mà vẫn 0, bấm Next day thêm 1 ngày."],
           ["Trang tải chậm / máy đơ", "Không bấm Next day liên tục; đóng tab Kibana không dùng."],
           ["Hỏng hẳn", "Kế hoạch B: mở 2 PDF trong report/ và video quay sẵn (khuyên quay 1 lần chạy thử "
            "toàn bộ kịch bản vào thứ 7)."]],
          [52, 118]),

    P("Phần E – Sau demo", "h1"),
    P("• Muốn đưa về trạng thái demo cho lần sau: Day-by-day demo → LANL → <b>Reset to start</b> → "
      "<b>Next day</b> (về ngày 20); danh sách IOC được xoá cùng lúc.<br/>"
      "• Tắt hệ thống: Ctrl+C ở cửa sổ web, rồi "
      "<font face='Consolas'>& .\\ml\\.venv\\Scripts\\python.exe -m soc.elastic.elastic_ctl stop</font>."),

    P("Mẹo: in trang 2–4 (Phần B) ra giấy để cầm khi trình bày; luyện thử toàn bộ một lần vào thứ 7 "
      "(~25 phút kể cả 2 lần chờ Next day), sau đó làm lại A3.", "box"),
]


def footer(c, doc):
    c.saveState()
    c.setFont("Arial", 7.5)
    c.setFillColor(MUTED)
    c.drawString(20 * mm, 10 * mm, "Đồ án SOC/UEBA – Hướng dẫn demo")
    c.drawRightString(190 * mm, 10 * mm, f"Trang {doc.page}")
    c.restoreState()


doc = SimpleDocTemplate(str(OUT), pagesize=A4, leftMargin=20 * mm, rightMargin=20 * mm,
                        topMargin=16 * mm, bottomMargin=16 * mm,
                        title="SOC/UEBA – Hướng dẫn demo", author="SOC/UEBA")
doc.build(story, onFirstPage=footer, onLaterPages=footer)
print("→", OUT)
