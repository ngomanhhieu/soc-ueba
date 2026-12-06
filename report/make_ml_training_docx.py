"""Tạo file Word: tiền xử lý và workflow huấn luyện ML (LANL + CERT), có sơ đồ workflow.

Số liệu lấy từ code ml/src và kết quả đã chạy ml/reports – không gõ ước lượng.
Chạy (từ gốc repo):  python report/make_ml_training_docx.py
  →  report/SOC_UEBA_ML_Training.docx  (+ report/figures/workflow_lanl.png, workflow_cert.png)
"""
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

OUT = Path(__file__).resolve().parent / "SOC_UEBA_ML_Training.docx"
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



# ── Sơ đồ workflow (matplotlib → PNG, nhúng vào Word) ─────────────────
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

FIG_DIR = Path(__file__).resolve().parent / "figures"
PHASE = {"pre": ("#E6EEFC", "#2C5FD6", "TIỀN XỬ LÝ"), "train": ("#FCEFE6", "#C2571A", "HUẤN LUYỆN"),
         "eval": ("#E8F5EC", "#2E7D4F", "ĐÁNH GIÁ")}


def workflow_png(steps, name):
    """steps: [(phase, tiêu đề, mô tả ngắn, đầu ra)] → sơ đồ dọc, mỗi bước 1 hộp, mũi tên nối."""
    plt.rcParams["font.family"] = "Arial"
    n, H, gap = len(steps), 0.78, 0.32
    fig_h = n * (H + gap) + 0.3
    fig, ax = plt.subplots(figsize=(8.6, fig_h * 0.62))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, fig_h)
    ax.axis("off")
    y = fig_h - 0.2
    prev_phase, band_top = None, None
    bands = []
    for i, (ph, title, desc, out) in enumerate(steps, 1):
        fill, edge, _ = PHASE[ph]
        top = y
        y -= H
        if ph != prev_phase:
            if prev_phase:
                bands.append((prev_phase, band_top, top + gap / 2))
            band_top, prev_phase = top + 0.1, ph
        ax.add_patch(FancyBboxPatch((1.55, y), 5.55, H, boxstyle="round,pad=0.02,rounding_size=0.08",
                                    fc=fill, ec=edge, lw=1.2))
        ax.text(1.75, y + H * 0.66, f"{i}. {title}", fontsize=10.5, weight="bold", color="#1D2330",
                va="center")
        ax.text(1.75, y + H * 0.27, desc, fontsize=8.6, color="#3C4454", va="center")
        ax.add_patch(FancyBboxPatch((7.35, y + 0.12), 2.55, H - 0.24,
                                    boxstyle="round,pad=0.02,rounding_size=0.06", fc="white", ec="#B8BFCC",
                                    lw=0.8, ls="--"))
        ax.text(8.62, y + H / 2, out, fontsize=7.8, color="#3C4454", ha="center", va="center")
        ax.annotate("", xy=(7.33, y + H / 2), xytext=(7.12, y + H / 2),
                    arrowprops=dict(arrowstyle="-|>", color="#8A93A3", lw=0.9))
        if i < n:
            ax.annotate("", xy=(4.3, y - gap + 0.02), xytext=(4.3, y - 0.02),
                        arrowprops=dict(arrowstyle="-|>", color="#5B6475", lw=1.3))
        y -= gap
    bands.append((prev_phase, band_top, y + gap - 0.1))
    for ph, t, b in bands:
        _, edge, lab = PHASE[ph]
        ax.add_patch(FancyBboxPatch((0.08, b), 1.25, t - b, boxstyle="round,pad=0,rounding_size=0.08",
                                    fc=edge, ec="none", alpha=0.92))
        ax.text(0.705, (t + b) / 2, lab, rotation=90, fontsize=min(9.5, (t - b) * 5.8), weight="bold", color="white",
                ha="center", va="center")
    FIG_DIR.mkdir(exist_ok=True)
    path = FIG_DIR / f"{name}.png"
    fig.savefig(path, dpi=200, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return path


def figure(path, caption, width_cm=16.0):
    doc.add_picture(str(path), width=Cm(width_cm))
    doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    p = doc.add_paragraph(caption)
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.runs[0].italic, p.runs[0].font.size, p.runs[0].font.color.rgb = True, Pt(9), MUTED


def h1(t):
    doc.add_heading(t, level=1)


def h2(t):
    doc.add_heading(t, level=2)


def formula(text):
    """Công thức / lệnh: font đơn cách, nền nhạt."""
    p = doc.add_paragraph()
    r = p.add_run(text)
    r.font.name, r.font.size = "Consolas", Pt(9.5)
    r._r.get_or_add_rPr().get_or_add_rFonts().set(qn("w:ascii"), "Consolas")
    shade(p._p, "F3F4F7")
    p.paragraph_format.left_indent = Cm(0.3)
    p.paragraph_format.space_before = p.paragraph_format.space_after = Pt(4)
    return p


def step(n, title, io, items=(), fml=None, note=None):
    """Một bước của workflow: tiêu đề, dòng Vào → Ra · File, các ý, công thức, ghi chú."""
    h2(f"Bước {n}. {title}")
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(3)
    for i, (k, v) in enumerate(io):
        if i:
            p.add_run("   ·   ").font.color.rgb = MUTED
        r = p.add_run(k + ": ")
        r.bold, r.font.size, r.font.color.rgb = True, Pt(9.5), MUTED
        r = p.add_run(v)
        r.font.size = Pt(9.5)
    bullets(items)
    if fml:
        formula(fml)
    if note:
        box(note)


# ══ Trang đầu ═════════════════════════════════════════════════════════
doc.add_paragraph("Tiền xử lý và workflow huấn luyện ML", style="Title")
p = para("Đồ án SOC/UEBA · hai bộ dữ liệu LANL (xác thực Windows) và CERT r4.2 (insider threat). "
         "Mọi con số lấy từ code ml/src và kết quả đã chạy trong ml/reports.")
p.runs[0].font.color.rgb = MUTED

box("**Ý tưởng chung:** mỗi tài khoản/nhân viên được tóm thành **1 dòng feature cho mỗi ngày**. Mô hình "
    "**không giám sát** học \"bình thường\" từ các ngày đầu, rồi cho mỗi ngày mới một điểm **percentile 0–1** "
    "(0,99 = lạ hơn 99% user-ngày lúc train). Nhãn tấn công **chỉ dùng để chấm điểm**, không dùng để train.")

h1("Workflow chung")
para("Hai bộ dữ liệu đi qua cùng một khung 3 giai đoạn; khác nhau ở loại log, feature và mô hình:")
table([
    ["Giai đoạn", "Việc", "LANL", "CERT r4.2"],
    ["Tiền xử lý", "Đọc log thô, lọc, gắn nhãn", "auth.txt.gz 7,2 GB → parquet theo ngày",
     "5 file CSV (http 14 GB) → bảng gọn"],
    ["", "Tạo feature user × ngày", "37 feature + 4 độ hiếm", "26 feature + cửa sổ 7/30 ngày + xu hướng"],
    ["", "Làm sạch, biến đổi", "bỏ cột trùng, log1p, chỉ tài khoản người", "bỏ cột trùng, log1p, warmup 30 ngày"],
    ["Huấn luyện", "Chia theo thời gian", "train 1–7 · val 8–19 · test 20–29", "train 02–06/2010 · val 07–08 · test từ 09/2010"],
    ["", "Thử nhiều phương án, chọn trên val", "ECOD + Isolation Forest lateral", "IF + Autoencoder (bagging 3 seed)"],
    ["", "Chấm điểm", "online từng ngày + cách ly", "một lần trên toàn bộ ngày"],
    ["Đánh giá & xuất", "Đo trên test, xuất điểm", "lanl_scores.parquet (ngưỡng 0,99)", "cert_scores.parquet (ngưỡng 0,995)"],
], [2.6, 4.4, 4.9, 4.7])

# ══ LANL ═════════════════════════════════════════════════════════════
h1("A. LANL – workflow từ log tới điểm")
lanl_png = workflow_png([
    ("pre", "Đọc log & gắn nhãn", "gzip theo luồng · lọc ngày · khớp redteam.txt", "auth_dayNN.parquet\n(57 ngày)"),
    ("pre", "Gom theo tài khoản × ngày", "khối lượng · kiểu xác thực · giờ · nhịp · fan-in", "bảng ngày\n+ bảng cặp"),
    ("pre", "Feature so với lịch sử", "máy/giờ/cạnh mới · độ hiếm suy giảm 7 ngày", "+13 feature\nUEBA"),
    ("pre", "Làm sạch & biến đổi", "chỉ tài khoản người · bỏ cột trùng · log1p", "bảng feature\n1,57 triệu dòng"),
    ("train", "Chia theo thời gian", "ngày 0 lịch sử · 1–7 train · 8–19 val · 20–29 test", "4 tập +\nlive 30–56"),
    ("train", "So sánh phương án", "stat · ECOD · IF · AE · ensemble → PR-AUC val", "chọn ECOD\n+ IF lateral"),
    ("train", "Fit mô hình", "ECOD (22 cột) + IF lateral (18 cột) trên ngày 1–7", "lanl_online_\nscorer.joblib"),
    ("eval", "Chấm điểm online từng ngày", "feature → điểm → cách ly ≥ 0,99 → học lịch sử", "điểm 0–1\n+ top_reasons"),
    ("eval", "Đánh giá & xuất", "ROC · PR-AUC · tài khoản bắt được · ngân sách", "lanl_scores\n.parquet"),
], "workflow_lanl")
figure(lanl_png, "Hình 1. Workflow LANL – 4 bước tiền xử lý, 3 bước huấn luyện, 2 bước chấm điểm và đánh giá.")

step(1, "Đọc log và gắn nhãn",
     [("Vào", "auth.txt.gz, redteam.txt.gz"), ("Ra", "auth_day00 … auth_day56.parquet"),
      ("File", "lanl_load_auth.py")],
     ["Đọc **thẳng file gzip theo luồng** bằng pyarrow, mỗi khối 64 MB → RAM ~1–2 GB, không giải nén ra đĩa.",
      "9 cột: time, src_user, dst_user, src_comp, dst_comp, auth_type, logon_type, orientation, result. "
      "time là int64 (giây tính từ 1), còn lại là chuỗi.",
      "Ngày = time // 86400. File sắp theo thời gian nên **dừng đọc ngay** khi vượt ngày cuối.",
      "**Gắn nhãn**: dòng là red team nếu (time, user, máy nguồn, máy đích) trùng một dòng redteam.txt; lọc nhanh "
      "theo time trước, chỉ so đủ 4 trường trên dòng ứng viên. 702/749 sự kiện red team khớp được với log.",
      "Ghi **1 parquet nén zstd mỗi ngày**. Ngày cuối nếu file nguồn bị cắt giữa chừng thì xoá để không có ngày thiếu."])

step(2, "Gom theo tài khoản × ngày",
     [("Vào", "parquet 1 ngày"), ("Ra", "lanl_daily/dayNN_*.parquet"), ("File", "features.py – giai đoạn 1")],
     ["Mỗi ngày xử lý độc lập, **song song 3 tiến trình**; nhóm theo src_user.",
      "**Khối lượng / đa dạng**: n_events, n_logon, n_fail, n_src_comp, n_dst_comp, n_dst_user.",
      "**Kiểu xác thực** (tỉ lệ): fail, remote (nguồn ≠ đích), NTLM, Kerberos, auth không rõ, 9 loại logon.",
      "**Giờ**: số giờ hoạt động, entropy phân bố giờ (−Σ p·log₂p), giờ đầu, giờ cuối.",
      "**Nhịp**: gap_mean, gap_cv (độ đều giữa 2 sự kiện), max_per_minute – script rất đều, người thì không.",
      "**Fan-in máy nguồn** src_max_fanin: số tài khoản người dùng máy nguồn đó trong ngày (máy cá nhân 1–2).",
      "Lưu thêm **bảng cặp** của tài khoản người cho bước 3: (user, máy nguồn), (user, máy đích), (user, giờ), "
      "cạnh nguồn → đích."],
     fml="tỉ_lệ_mượt = (tỉ_lệ × n + prior × 20) / (n + 20)     prior = tỉ lệ chung cả ngày",
     note="**Làm mượt tỉ lệ**: tài khoản chỉ có 1–2 sự kiện sẽ có tỉ lệ 0% hoặc 100% do mẫu nhỏ → báo động giả. "
          "Kéo mọi tỉ lệ về trung bình toàn mạng bằng 20 \"sự kiện ảo\".")

step(3, "Feature so với lịch sử (UEBA)",
     [("Vào", "bảng cặp các ngày"), ("Ra", "+9 feature mới lạ, +4 độ hiếm"),
      ("File", "features.py (NoveltyState), lanl_rarity.py")],
     ["Đi **tuần tự** từng ngày; feature ngày d chỉ so với lịch sử **trước** d, tính xong mới cập nhật lịch sử. "
      "Lịch sử lưu dạng hash uint64 đã sắp xếp.",
      "**Mới lạ**: n_new_src_comp, n_new_dst_comp, new_dst_ratio, unusual_hour_ratio, n_new_src_events, "
      "new_src_ntlm_events.",
      "new_src_max_fanin: máy lạ + NTLM + nhiều tài khoản dùng → **mẫu Pass-the-Hash (T1550.002)**.",
      "n_new_edge, n_new_edge_src_new: cạnh nguồn → đích **chưa ai trong mạng dùng** → di chuyển ngang.",
      "**Độ hiếm suy giảm**: thay cờ \"đã thấy\" bằng số đếm bán rã 7 ngày, lấy **max trong ngày**:"],
     fml="rare_src_max   = max −log((H_u(src) + 0,1) / (H_u + 1))   nguồn lạ với user\n"
         "rare_dst_max   = max −log((H_u(dst) + 0,1) / (H_u + 1))   đích lạ với user\n"
         "rare_edge_max  = max −log((H(edge) + 0,1) / (D + 0,1))    cạnh hiếm toàn mạng\n"
         "rare_combo_max = max (độ hiếm nguồn + độ hiếm cạnh)",
     note="**Vì sao cần độ hiếm và cách ly:** máy C17693 bị dùng một lần ở ngày 8 thì với cờ \"mới\" nó \"đã thấy\" "
          "mãi mãi – 57/60 sự kiện red team ở test dùng lại đúng cặp (tài khoản, C17693). Độ hiếm suy giảm giữ "
          "C17693 vẫn hiếm ở ngày 26; **cách ly** (bước 8) không cho user-ngày bị cảnh báo được học vào lịch sử.")

step(4, "Làm sạch và biến đổi",
     [("Vào", "bảng feature 57 ngày"), ("Ra", "lanl_user_day_features.parquet (1.572.865 dòng)"),
      ("File", "features.py, data_quality.py, models.py")],
     ["**Loại tài khoản theo tên**: chứa \"$@\" → máy; bắt đầu bằng U → người; SYSTEM@, LOCAL SERVICE@… → hệ "
      "thống. Ngày 0–29: 301.462 user-ngày người, 295.751 máy, 232.400 hệ thống.",
      "**Chỉ phát hiện trên tài khoản người.** Nhãn is_redteam = có ≥ 1 sự kiện red team: 181 / 301.462 = 0,06%.",
      "**Kiểm tra chất lượng**: không thiếu giá trị, không cột hằng; cặp tương quan > 0,95: n_events ~ n_logon "
      "(0,97), n_new_dst_comp ~ n_new_edge (0,989). Bỏ n_logon và lt_newcredentials_ratio (gần như luôn 0).",
      "**log1p** cho cột đếm (lệch nặng: vài tài khoản dịch vụ có hàng triệu sự kiện); thiếu → 0.",
      "EDA: feature khác biệt nhất là new_src_ntlm_events (52,6 so với 0,9 – gấp 58 lần), n_new_edge_src_new "
      "(gấp 28), n_new_edge (gấp 25), n_new_src_comp (gấp 17)."])


h2("Ví dụ: trước và sau tiền xử lý (LANL)")
para("Tài khoản **U9763@DOM1, ngày 8** – một tài khoản bị red team chiếm. Cả ngày chỉ có 24 dòng log; dưới đây là "
     "12 dòng tiêu biểu (cột src_user = dst_user = U9763@DOM1 bỏ cho gọn).")
label("Trước – log thô trong auth.txt.gz (sau bước 1 chỉ thêm cột is_redteam)")
table([
    ["time", "src_comp", "dst_comp", "auth", "logon", "orientation", "result", "is_redteam"],
    ["743733", "C17693", "C353", "NTLM", "Network", "LogOn", "Success", "**True**"],
    ["743733", "C353", "C353", "?", "Network", "LogOff", "Success", "False"],
    ["743867", "C17693", "C100", "NTLM", "Network", "LogOn", "Fail", "False"],
    ["743881", "C17693", "C21579", "NTLM", "Network", "LogOn", "Fail", "False"],
    ["743965", "C17693", "C14319", "NTLM", "Network", "LogOn", "Success", "False"],
    ["753274", "C14319", "C14319", "NTLM", "Network", "LogOn", "Success", "False"],
    ["753275", "C14319", "C14319", "?", "Network", "LogOff", "Success", "False"],
    ["770222", "C17693", "C11178", "NTLM", "Network", "LogOn", "Success", "**True**"],
    ["771340", "C17693", "C353", "NTLM", "Network", "LogOn", "Success", "**True**"],
    ["771380", "C17693", "C1089", "NTLM", "Network", "LogOn", "Success", "**True**"],
    ["771393", "C17693", "C2057", "NTLM", "Network", "LogOn", "Success", "**True**"],
    ["771401", "C17693", "C1503", "NTLM", "Network", "LogOn", "Success", "**True**"],
], [1.7, 2.1, 2.1, 1.4, 1.9, 2.3, 1.9, 2.4])
para("Đọc bằng mắt khó thấy gì: chỉ là các dòng đăng nhập. Ngày = 743733 // 86400 = 8. Điểm chung đáng ngờ là "
     "máy nguồn **C17693** – máy bàn đạp của red team.")
label("Sau – 1 dòng feature của U9763@DOM1 ngày 8 (so với trung vị 12.985 tài khoản người cùng ngày)")
table([
    ["Feature", "U9763 ngày 8", "Trung vị", "Từ log thô ra sao"],
    ["n_events", "24", "273", "đếm số dòng – ít hơn bình thường"],
    ["ntlm_ratio", "0,342", "0,015", "thô 14/24 = 0,583 → làm mượt: (0,583·24 + prior·20)/44"],
    ["fail_ratio", "0,094", "0,001", "thô 4/24 = 0,167 → làm mượt kéo về 0,094"],
    ["kerberos_ratio", "0,157", "0,301", "tài khoản này hầu như không dùng Kerberos"],
    ["first_hour / last_hour", "14 / 22", "6 / 17", "hoạt động lệch về chiều tối"],
    ["src_max_fanin", "135", "1", "C17693 được 135 tài khoản người dùng làm máy nguồn trong ngày"],
    ["n_new_src_comp", "4", "0", "4 máy nguồn chưa từng thấy với tài khoản này"],
    ["n_new_dst_comp / new_dst_ratio", "6 / 0,67", "0 / 0", "2/3 máy đích là mới"],
    ["unusual_hour_ratio", "0,67", "0", "2/3 sự kiện rơi vào giờ chưa từng hoạt động"],
    ["new_src_ntlm_events", "14", "0", "14 lần NTLM từ máy nguồn lạ"],
    ["new_src_max_fanin", "135", "0", "máy lạ + NTLM + fan-in 135 → mẫu Pass-the-Hash"],
    ["n_new_edge", "9", "0", "9 cạnh nguồn → đích chưa ai trong mạng dùng"],
    ["is_redteam (nhãn, chỉ để chấm)", "True", "—", "có 6 dòng red team trong ngày"],
], [4.4, 2.4, 1.8, 8.0])
box("**Kết quả chấm điểm (bước 8):** ECOD 0,991 · IF di chuyển ngang 0,996 → **điểm cuối 0,9957** (trung vị cả ngày "
    "0,42) → vượt ngưỡng 0,99 thành cảnh báo. top_reasons = rare_edge_max, new_src_max_fanin, new_src_ntlm_events "
    "→ MITRE T1021 Remote Services. 24 dòng log đã được nén thành 1 dòng feature mà mô hình đọc được.")

step(5, "Chia dữ liệu theo thời gian",
     [("Vào", "bảng feature"), ("Ra", "train / val / test / live"), ("File", "run_pipeline.py")],
     ["**Không xáo trộn** – học quá khứ, phát hiện tương lai, giống triển khai thật."])
table([
    ["Tập", "Ngày", "User-ngày người", "Red team", "Dùng để"],
    ["Lịch sử", "0", "11.069", "—", "chỉ khởi tạo lịch sử"],
    ["Train", "1–7", "69.205", "—", "fit mô hình (không nhìn nhãn)"],
    ["Validation", "8–19", "110.807", "134 (97 tài khoản)", "**chọn** phương án"],
    ["Test", "20–29", "110.381", "34 (26 tài khoản)", "chỉ báo cáo – chưa từng nhìn khi thiết kế"],
    ["Live", "30–56", "281.541", "không có nhãn", "chấm điểm cho demo replay"],
], [2.6, 1.8, 3.2, 3.4, 5.6])

step(6, "So sánh phương án, chọn trên validation",
     [("Vào", "train + val"), ("Ra", "phương án được chọn"), ("File", "experiments_lanl.py")],
     ["Mỗi phương án fit trên train, chấm val; tiêu chí chọn là **PR-AUC trên validation** (dữ liệu rất lệch nên "
      "không dùng accuracy). Test chỉ in ra để tham khảo."])
table([
    ["Phương án", "Val ROC", "Val PR-AUC", "Test PR-AUC"],
    ["Thống kê self + peer z-score", "0,935", "0,042", "0,002"],
    ["ECOD", "0,944", "0,148", "0,008"],
    ["Isolation Forest (mọi feature)", "0,900", "0,027", "0,001"],
    ["Autoencoder (mọi feature)", "0,857", "0,027", "0,001"],
    ["IF chỉ trên feature di chuyển ngang", "0,965", "0,117", "0,007"],
    ["Ensemble cũ (stat + IF + AE)", "0,924", "0,082", "0,001"],
    ["**ECOD + IF di chuyển ngang (chọn)**", "**0,962**", "**0,158**", "0,010"],
], [7.6, 2.6, 2.8, 2.8])
para("Gộp 3 mô hình (ensemble cũ) còn thua ECOD đơn lẻ – gộp nhiều mô hình không phải lúc nào cũng tốt hơn. "
     "Autoencoder không dùng cho LANL.")

step(7, "Fit mô hình",
     [("Vào", "user-ngày người ngày 1–7"), ("Ra", "lanl_online_scorer.joblib"), ("File", "lanl_online.py – Scorer")],
     ["**ECOD** trên 22 cột: 15 cột thống kê + 2 cạnh mới + fan-in + 4 độ hiếm. Không có tham số: lưu bảng giá "
      "trị train đã sắp xếp theo từng cột.",
      "**Isolation Forest** trên 18 cột di chuyển ngang (máy nguồn/đích, máy lạ, NTLM, cạnh mới, fan-in, độ hiếm): "
      "300 cây, mỗi cây 4.096 mẫu, random_state 42.",
      "Lưu phân bố điểm train của từng mô hình để quy đổi percentile."],
     fml="ECOD(x) = Σ_j −log((#{train_j ≥ x_j} + 1) / (n + 1))       tổng xác suất đuôi phải\n"
         "IF(x)   = −score_samples(x)                                bị cô lập càng nhanh càng lạ\n"
         "percentile(s) = (số điểm train ≤ s) / n_train")

step(8, "Chấm điểm online từng ngày",
     [("Vào", "feature từng ngày 8–56"), ("Ra", "điểm + top_reasons"), ("File", "lanl_online.py, run_pipeline.py")],
     ["Mỗi ngày, theo đúng thứ tự: tính feature so với lịch sử → chấm điểm → **cách ly** user-ngày có điểm ≥ 0,99 "
      "→ học phần còn lại vào lịch sử (novelty + độ hiếm).",
      "**top_reasons**: các feature có xác suất đuôi ECOD < 1% → ánh xạ sang MITRE ATT&CK khi tạo cảnh báo.",
      "Chấm tuần tự nên thêm ngày live 30–56 **không làm đổi** điểm train/val/test."],
     fml="score = percentile( (percentile(ECOD) + percentile(IF)) / 2 )   cảnh báo ≥ 0,99")

step(9, "Đánh giá và xuất",
     [("Vào", "điểm val/test"), ("Ra", "lanl_scores.parquet, lanl_summary.json"), ("File", "evaluate.py")])
table([
    ["Biến thể (cùng ECOD + IF)", "Val PR-AUC", "Test ROC", "Test PR-AUC", "TK bắt ở 0,99", "TK @25/ngày"],
    ["Cách ly + fan-in", "0,165", "0,901", "0,036", "4/26", "3/26"],
    ["Fan-in + độ hiếm", "0,165", "0,953", "0,018", "5/26", "2/26"],
    ["**Cách ly + fan-in + độ hiếm (dùng)**", "**0,170**", "**0,971**", "**0,087**", "**13/26**", "**4/26**"],
], [5.6, 2.0, 2.0, 2.2, 2.4, 2.4])
para("Ở ngưỡng 0,99 bắt 13/26 tài khoản nhưng ~115 cảnh báo/ngày; ở cùng 25 cảnh báo/ngày còn 4/26 – vì vậy lớp "
     "SOC phía sau thêm chấm rủi ro, ML mức máy và vòng phản hồi IOC.")
label("Hai thành phần phụ")
bullets([
    "**Mức máy** (lanl_hosts.py): không train – tính độ bất ngờ Poisson của số tài khoản đăng nhập NTLM từ máy mà "
    "với họ là lạ, chuẩn hoá theo tỉ lệ toàn mạng; xem 5 máy/ngày bắt 95/97 tài khoản ở val, 22/26 ở test.",
    "**Người / máy** (human_bot.py): HistGradientBoosting học nhãn yếu từ tên tài khoản, chỉ dùng 23 feature nhịp "
    "hành vi; accuracy 0,988, ROC-AUC 0,999. Không bắt được tài khoản bị chiếm (ROC 0,33–0,45) nên is_human_prob "
    "chỉ là ngữ cảnh trong cảnh báo.",
])

# ══ CERT ═════════════════════════════════════════════════════════════
h1("B. CERT r4.2 – workflow từ log tới điểm")
cert_png = workflow_png([
    ("pre", "Kiểm tra dữ liệu thô", "số dòng · id trùng · ngày lỗi · giá trị rỗng", "dữ liệu sạch\n(1000 nhân viên)"),
    ("pre", "Rút gọn web log 14 GB", "url → tên miền · gom (user, ngày, domain)", "http_user_day_\ndomain.parquet"),
    ("pre", "Feature theo nhân viên × ngày", "logon · USB · file · email · web · độ hiếm domain", "26 feature\nngày"),
    ("pre", "Cửa sổ, xu hướng, nhãn", "tổng 7/30 ngày · trend 30 vs 60 · answers/", "+33 cột\n+ is_malicious"),
    ("pre", "Làm sạch & biến đổi", "bỏ cột trùng · log1p · self z-score · warmup", "112 cột\nđầu vào"),
    ("train", "Chia theo thời gian", "warmup 01 · train 02–06 · val 07–08 · test 09/2010→", "4 tập"),
    ("train", "Chọn phương án trên val", "stat · IF · AE · ensemble × 3 seed → PR-AUC", "chọn IF + AE"),
    ("train", "Train lại trên toàn bộ train", "IF + AE × 3 seed (bagging) → trung bình", "cert_anomaly\n.joblib / .pt"),
    ("eval", "Chấm điểm & đánh giá", "percentile · ngưỡng 0,995 · theo kịch bản", "cert_scores\n.parquet"),
], "workflow_cert")
figure(cert_png, "Hình 2. Workflow CERT – 5 bước tiền xử lý, 3 bước huấn luyện, 1 bước chấm điểm và đánh giá.")

step(1, "Kiểm tra dữ liệu thô",
     [("Vào", "r4.2/*.csv"), ("Ra", "cert_data_quality.json"), ("File", "data_quality.py cert")],
     ["Không có giá trị rỗng, không id trùng, không ngày lỗi; thời gian 02/01/2010 → 17/05/2011."])
table([
    ["File", "Số dòng", "Dòng trùng", "Số user"],
    ["logon.csv", "854.859", "0", "1000"],
    ["device.csv (USB)", "405.380", "6", "265"],
    ["file.csv", "445.581", "0", "264"],
    ["email.csv", "2.629.979", "0", "1000"],
], [5.0, 3.6, 3.0, 3.0])

step(2, "Rút gọn web log 14 GB",
     [("Vào", "http.csv"), ("Ra", "http_user_day_domain.parquet"), ("File", "cert_http_domains.py")],
     ["Đọc theo luồng, chỉ 3 cột date, user, url (bỏ nội dung trang).",
      "Chuẩn hoá URL về **tên miền**: chữ thường, bỏ \"www.\", bỏ cổng và đường dẫn.",
      "Gom thành (user, ngày, domain, số lượt) – ~3 phút; là đầu vào cho độ hiếm domain."])

step(3, "Feature theo nhân viên × ngày",
     [("Vào", "logon, device, file, email, bảng domain"), ("Ra", "26 feature/ngày"), ("File", "cert_features.py")],
     ["Giờ hành chính 8h–18h; ngoài khoảng đó là \"ngoài giờ\"; thứ 7, CN là cuối tuần."])
table([
    ["Nguồn", "Feature", "Ghi chú"],
    ["logon", "logon_n, logoff_n, logon_offhours, logon_weekend, logon_pcs, first_logon_hour, last_activity_hour",
     "logon_pcs = số máy đã dùng"],
    ["device", "usb_n, usb_offhours", "số lần cắm USB"],
    ["file", "file_n, file_offhours, file_exe, file_zip, file_doc", "file chép ra thiết bị"],
    ["email", "email_n, email_ext_rcpt, email_attach, email_size_mean, email_offhours", "ngoài = không phải dtaa.com"],
    ["http", "http_n, http_offhours, http_job, http_competitor", "danh mục chọn theo tên (tuyển dụng, đối thủ)"],
    ["domain", "http_rare_max, http_n_rare, http_n_new_domain", "độ hiếm domain – công thức dưới"],
], [2.0, 8.8, 5.8])
formula("độ_hiếm(domain, ngày) = −log((số NV đã vào domain TRƯỚC ngày đó + 1) / 1001)\n"
        "http_n_rare       = số domain trong ngày mà < 1% nhân viên từng vào\n"
        "http_n_new_domain = số domain lần đầu chính nhân viên này vào")
box("**Tránh rò nhãn:** bản đầu dùng danh sách wikileaks/keylogger **lấy từ file nhãn** → feature bật ở 68 + 10 "
    "ngày insider và 0 ngày bình thường (kết quả đẹp giả). Độ hiếm domain tính **nhân quả, không cần nhãn**, "
    "vẫn để các trang đó tự nổi lên vì gần như không ai vào.")
para("**Giá trị thiếu:** ngày chỉ có Logoff thì không có giờ logon đầu – **không điền 0** (sẽ thành \"đăng nhập nửa "
     "đêm\") mà điền **giờ logon thường lệ (median) của chính nhân viên**, thiếu nữa thì median toàn công ty. Các "
     "feature khác thiếu → 0 (không có hoạt động).")

step(4, "Cửa sổ thời gian, xu hướng và nhãn",
     [("Vào", "26 feature ngày, answers/"), ("Ra", "+22 cửa sổ, +11 xu hướng, is_malicious"),
      ("File", "cert_features.py (add_windows, add_trends, load_labels)")],
     ["Kịch bản 2 (lấy dữ liệu dần dần nhiều tuần) nhìn từng ngày thì bình thường → cộng dồn 11 hành vi chính "
      "(USB, file, exe, zip, tuyển dụng, đối thủ, domain hiếm, logon ngoài giờ, email ra ngoài, đính kèm).",
      "**Nhãn** từ answers/: chỉ giữ sự kiện **của chính insider** trong khoảng [start, end] của họ; dòng mang tên "
      "sếp bị mạo danh ở kịch bản 3 là nạn nhân, không gắn nhãn. Kết quả 966 / 330.452 user-ngày (0,29%), 70 insider "
      "(30 / 30 / 10 theo 3 kịch bản).",
      "Peer group = vai trò LDAP (cho baseline thống kê)."],
     fml="w7_x, w30_x = tổng trượt 7 / 30 ngày gần nhất (gồm hôm nay, chỉ quá khứ)\n"
         "trend_x     = w30_x − (w90_x − w30_x) / 2         30 ngày gần nhất so với 60 ngày trước")

step(5, "Làm sạch và biến đổi",
     [("Vào", "bảng feature"), ("Ra", "112 cột đầu vào mô hình"), ("File", "cert_pipeline.py, models.py")],
     ["Bỏ 1 cột trong mỗi cặp tương quan > 0,95: logoff_n (~logon_pcs 0,987), file_doc (~file_n 0,996), email_n "
      "(~http_n 0,974) → 26 còn 23 feature ngày.",
      "23 ngày + 22 cửa sổ + 11 xu hướng = 56 cột; thêm **56 cột self z-score** (lệch so với chính nhân viên các ngày "
      "trước, cắt trong [−10, 10]) = **112 cột**. Ablation: thêm self z-score làm PR-AUC của AE tăng ~2 lần.",
      "**log1p** cho cột đếm/kích thước (trừ cột giờ), rồi **StandardScaler** học trên train (Autoencoder nhạy với thang đo).",
      "**30 ngày đầu là warmup**: chỉ làm lịch sử cho độ hiếm domain và self z-score, không dùng để train."])


h2("Ví dụ: trước và sau tiền xử lý (CERT)")
para("Nhân viên **AJR0932** (ComputerProgrammer), ngày **10/09/2010** – insider kịch bản 1: đăng nhập ngoài giờ, "
     "cắm USB, chép tài liệu, rồi vào wikileaks. Trong ngày có 6 dòng logon, 18 dòng USB, 24 dòng file, 9 email, "
     "97 lượt web.")
label("Trước – log thô (trích từ các file CSV gốc; cột id và pc = PC-4748 bỏ cho gọn)")
table([
    ["File", "date", "Nội dung dòng"],
    ["logon.csv", "09/10/2010 04:27:44", "Logon"],
    ["logon.csv", "09/10/2010 06:14:26", "Logoff"],
    ["device.csv", "09/10/2010 04:35:01", "Connect (cắm USB)"],
    ["file.csv", "09/10/2010 04:35:09", "X3ET9EF4.doc"],
    ["file.csv", "09/10/2010 05:52:33", "5YMNPAA3.zip"],
    ["device.csv", "09/10/2010 06:13:03", "Disconnect"],
    ["email.csv", "09/10/2010 07:47:59", "to JGM21@gmail.com · from AJR9@yahoo.com · size 7783 · attachments 0"],
    ["logon.csv", "09/10/2010 19:12:01", "Logon"],
    ["device.csv", "09/10/2010 20:01:33", "Connect"],
    ["http.csv", "09/10/2010 20:01:34", "http://wikileaks.org/Julian_Assange/assange/The_Real_Story_About_DTAA/… "
                                        "(+ cột content: chuỗi từ khoá trang web)"],
    ["logon.csv", "09/10/2010 20:50:41", "Logoff"],
], [2.4, 3.6, 10.6])
label("Sau bước 2 – web log rút gọn (45 domain trong ngày; trích)")
table([
    ["user", "date", "domain", "visits"],
    ["AJR0932", "2010-09-10", "shareasale.com", "7"],
    ["AJR0932", "2010-09-10", "mediafire.com", "6"],
    ["AJR0932", "2010-09-10", "wellsfargo.com", "5"],
    ["AJR0932", "2010-09-10", "**wikileaks.org**", "1"],
], [3.0, 3.4, 5.6, 2.2])
label("Sau bước 3–5 – 1 dòng feature (so với trung vị các ngày bình thường của chính AJR0932)")
table([
    ["Feature", "10/09/2010", "Ngày thường", "Từ log thô ra sao"],
    ["logon_offhours", "3", "1", "logon lúc 04:27, 07:19 và 19:12 – cả 3 ngoài 8h–18h"],
    ["first_logon_hour / last_activity_hour", "4 / 20", "7 / 16", "bắt đầu 4 giờ sáng, kết thúc 20 giờ"],
    ["usb_n / usb_offhours", "9 / 9", "0 / 0", "9 lần Connect, tất cả ngoài giờ"],
    ["file_n / file_offhours", "24 / 24", "0 / 0", "24 file chép ra USB lúc 04:35–06:12"],
    ["file_doc / file_zip", "22 / 1", "0 / 0", "theo đuôi file: .doc/.pdf/.txt và .zip"],
    ["email_ext_rcpt", "18", "6", "đếm địa chỉ nhận không phải @dtaa.com"],
    ["http_offhours", "34", "10", "lượt web ngoài giờ"],
    ["http_rare_max", "4,71", "2,23", "wikileaks: −log((8 + 1)/1001) – chỉ 8 nhân viên từng vào trước đó"],
    ["http_n_rare / http_n_new_domain", "1 / 2", "0 / 0", "1 domain hiếm (< 1% nhân viên), 2 domain lần đầu vào"],
    ["w30_usb_n / trend_usb_n", "9 / 9", "—", "cửa sổ 30 ngày: USB đột ngột xuất hiện"],
    ["is_malicious (nhãn, chỉ để chấm)", "True", "—", "5 sự kiện trong answers/r4.2-1"],
], [5.0, 2.2, 2.2, 7.2])
box("**Kết quả chấm điểm (bước 9):** stat 1,000 · IF 0,99999 · AE 0,99991 → **if_ae_score 0,99998** – vượt xa ngưỡng "
    "0,995. top_reasons = usb_offhours, trend_usb_offhours, http_n_rare → MITRE T1052.001 Exfiltration over USB.")

step(6, "Chia dữ liệu theo thời gian",
     [("Vào", "bảng 112 cột"), ("Ra", "4 tập"), ("File", "cert_pipeline.py")], [])
table([
    ["Tập", "Khoảng", "Nhân viên-ngày", "Dùng để"],
    ["Warmup", "01/2010", "20.549", "chỉ lịch sử"],
    ["Fit (chọn mô hình)", "02/2010 → 06/2010", "148.536 (gộp)", "fit khi so sánh phương án"],
    ["Validation", "07–08/2010", "(trong 148.536)", "**chọn** phương án"],
    ["Test", "09/2010 → 05/2011", "161.367 (52 insider)", "chỉ báo cáo"],
], [3.6, 4.0, 4.0, 5.0])

step(7, "So sánh phương án, chọn trên validation",
     [("Vào", "fit + val"), ("Ra", "cert_model_selection.json"), ("File", "cert_pipeline.py, experiments_cert.py")],
     ["Fit trên 02–06/2010, chấm 07–08/2010, chọn theo **PR-AUC validation**.",
      "IF và AE mỗi cái chạy **3 seed** (42, 7, 2024); ensemble IF + AE = percentile(trung bình hai điểm)."])
table([
    ["Điểm", "Val PR-AUC", "Test ROC", "Test PR-AUC"],
    ["Thống kê (self + peer theo vai trò)", "0,027", "0,859", "0,015"],
    ["Isolation Forest", "0,149", "0,954", "0,066"],
    ["Autoencoder", "0,130", "0,941", "0,086"],
    ["Ensemble stat + IF + AE", "0,103", "0,932", "0,046"],
    ["**IF + AE (chọn)**", "**0,162**", "**0,953**", "**0,088**"],
], [7.0, 3.0, 3.0, 3.0])

step(8, "Train lại trên toàn bộ train",
     [("Vào", "02–08/2010"), ("Ra", "cert_anomaly.joblib, cert_autoencoder.pt"), ("File", "models.py – AnomalyModels")],
     ["Với lựa chọn IF + AE, train lại trên **toàn bộ** train (gồm cả 2 tháng val), mỗi mô hình 3 seed, lấy trung "
      "bình điểm (bagging) rồi quy lại về percentile – không phụ thuộc may rủi một lần train.",
      "**Isolation Forest**: 300 cây, 4.096 mẫu/cây."])
table([
    ["Autoencoder", "Giá trị"],
    ["Kiến trúc", "112 → 32 → 8 → 32 → 112, ReLU (nút cổ chai 8 chiều)"],
    ["Mất mát / tối ưu", "MSE; Adam lr 1e-3, weight decay 1e-5"],
    ["Batch / epoch", "1024 / 30"],
    ["Theo dõi overfit", "giữ 10% train làm validation (không cập nhật trọng số); đường loss: cert_train_loss.png"],
    ["Điểm bất thường", "sai số tái tạo trung bình – hành vi lạ thì tái tạo kém"],
], [4.0, 12.6])

step(9, "Chấm điểm và đánh giá",
     [("Vào", "toàn bộ ngày"), ("Ra", "cert_scores.parquet, cert_summary.json"), ("File", "cert_pipeline.py, evaluate.py")],
     ["Ngưỡng cảnh báo **0,995**. Đo theo user-ngày (ROC, PR-AUC) và theo **insider bắt được ít nhất 1 lần**."])
table([
    ["Cách đặt cảnh báo", "Cảnh báo", "Insider", "KB1", "KB2", "KB3"],
    ["Ngưỡng 0,99 (5,4/ngày)", "1.400", "42/52", "22/22", "15/25", "5/5"],
    ["Ngưỡng 0,995 (2,5/ngày)", "646", "32/52", "22/22", "5/25", "5/5"],
    ["Top 5/ngày", "1.294", "38/52", "22/22", "11/25", "5/5"],
], [5.0, 2.2, 2.4, 2.2, 2.2, 2.2])
para("**Kiểm chứng ngoài – CERT r5.2** (chạy nguyên workflow, không chỉnh; r5.2 được lọc về đúng nghĩa r4.2: chỉ "
     "file chép ra USB và email gửi đi): val tự chọn Autoencoder; test ROC 0,929, PR-AUC 0,071; ngưỡng 0,99 bắt "
     "66/83 insider (KB1 21/21, KB2 19/26, KB3 7/7, KB4 19/29).")

# ══ Đánh giá chung + phụ lục ═════════════════════════════════════════
h1("C. Nguyên tắc đánh giá")
bullets([
    "**Chia theo thời gian, 3 tập**; mọi lựa chọn làm trên validation, test chỉ để báo cáo.",
    "**Không dùng accuracy** (tỉ lệ tấn công 0,06% / 0,29%); dùng ROC-AUC, **PR-AUC** (tiêu chí chọn), "
    "precision@k, FPR ở ngưỡng.",
    "**Ngân sách cố định**: analyst chỉ xem K cảnh báo/ngày → so sánh số tài khoản/insider bắt được trong top K.",
    "**Không rò nhãn vào feature**; nhãn chỉ dùng để chấm điểm.",
    "Các biến thể LANL (cách ly, fan-in, độ hiếm, mức máy) ra đời sau khi chẩn đoán test → phải tốt hơn **cả trên "
    "validation** mới giữ; con số test của chúng kém khách quan hơn dòng \"chọn trên val\".",
])

h1("Phụ lục – lệnh chạy lại")
formula("cd ml\\src\n"
        "# LANL\n"
        "python lanl_load_auth.py --start-day 0 --end-day 56   # bước 1\n"
        "python features.py --workers 3                        # bước 2-4 (~15 phút)\n"
        "python data_quality.py lanl                           # bước 4\n"
        "python experiments_lanl.py                            # bước 6\n"
        "python run_pipeline.py                                # bước 5, 7-9\n"
        "python lanl_hosts.py                                  # mức máy\n"
        "# CERT\n"
        "python data_quality.py cert                           # bước 1\n"
        "python cert_http_domains.py                           # bước 2 (~3 phút)\n"
        "python cert_features.py                               # bước 3-4\n"
        "python experiments_cert.py                            # bước 7 (3 seed)\n"
        "python cert_pipeline.py --split-date 2010-09-01       # bước 5-9")
para("Máy 14 GB RAM: không chạy song song các bước nặng.")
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

doc.core_properties.title = "Tiền xử lý và workflow huấn luyện ML – SOC/UEBA"
doc.save(OUT)
print("->", OUT)
