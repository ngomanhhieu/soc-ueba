"""Sinh sơ đồ workflow SOC/UEBA (skill diagram-design, kiểu Steps + thẻ giải thích).

Chạy (từ gốc repo):  python report/make_workflow_diagram.py report/SOC_UEBA_Workflow.html
"""
import sys
from pathlib import Path

OUT = Path(sys.argv[1])
SLUG = "soc-ueba-workflow"

PAPER, INK, MUTED = "#f5f5f5", "#2d3142", "#4f5d75"
ACCENT, ACCENT_TINT = "#bf4520", "rgba(191,69,32,0.08)"
RULE_SOLID = "#bfc0c0"

ICONS = {
    "log": '<path d="M14 3v4a1 1 0 0 0 1 1h4" /><path d="M17 21h-10a2 2 0 0 1 -2 -2v-14a2 2 0 0 1 2 -2h7l5 5v11a2 2 0 0 1 -2 2" /><path d="M9 9l1 0" /><path d="M9 13l6 0" /><path d="M9 17l6 0" />',
    "database": '<path d="M4 6a8 3 0 1 0 16 0a8 3 0 1 0 -16 0" /><path d="M4 6v6a8 3 0 0 0 16 0v-6" /><path d="M4 12v6a8 3 0 0 0 16 0v-6" />',
    "search": '<path d="M3 10a7 7 0 1 0 14 0a7 7 0 1 0 -14 0" /><path d="M21 21l-6 -6" />',
    "alert": '<path d="M12 9v4" /><path d="M10.363 3.591l-8.106 13.534a1.914 1.914 0 0 0 1.636 2.871h16.214a1.914 1.914 0 0 0 1.636 -2.87l-8.106 -13.536a1.914 1.914 0 0 0 -3.274 0" /><path d="M12 16h.01" />',
    "pipeline": '<path d="M5 18a2 2 0 1 0 4 0a2 2 0 1 0 -4 0" /><path d="M5 6a2 2 0 1 0 4 0a2 2 0 1 0 -4 0" /><path d="M15 12a2 2 0 1 0 4 0a2 2 0 1 0 -4 0" /><path d="M7 8l0 8" /><path d="M7 8a4 4 0 0 0 4 4h4" />',
    "users": '<path d="M5 7a4 4 0 1 0 8 0a4 4 0 1 0 -8 0" /><path d="M3 21v-2a4 4 0 0 1 4 -4h4a4 4 0 0 1 4 4v2" /><path d="M16 3.13a4 4 0 0 1 0 7.75" /><path d="M21 21v-2a4 4 0 0 0 -3 -3.85" />',
    "firewall": '<path d="M4 6a2 2 0 0 1 2 -2h12a2 2 0 0 1 2 2v12a2 2 0 0 1 -2 2h-12a2 2 0 0 1 -2 -2l0 -12" /><path d="M4 8h16" /><path d="M20 12h-16" /><path d="M4 16h16" /><path d="M9 4v4" /><path d="M14 8v4" /><path d="M8 12v4" /><path d="M16 12v4" /><path d="M11 16v4" />',
}

# (key, tiêu đề, 2 dòng mô tả ≤ 26 ký tự, icon, focal, mã bước báo cáo, các ý giải thích)
STEPS = [
    ("ingest", "Nạp log", ["Phát lại LANL / CERT", "từng ngày, chuẩn hoá ECS"], "log", False, "B7", [
        "Demo phát lại log thật theo ngày: LANL (đăng nhập, 1 ngày mỗi bước) và CERT (logon, USB, file, "
        "email, web; 7 ngày mỗi bước).",
        "Chuẩn hoá trường theo ECS: user.name, source.host, destination.host, event.dataset…",
        "Hệ thống chỉ thấy dữ liệu tới ngày đang xử lý, không nhìn trước tương lai.",
    ]),
    ("store", "Elasticsearch", ["Lưu sự kiện, cảnh báo,", "incident · HTTPS, RBAC"], "database", False, "B8", [
        "Elasticsearch 9.5.5 + Kibana lưu sự kiện, cảnh báo, incident, IOC và nhật ký kiểm toán.",
        "HTTPS, chỉ nghe 127.0.0.1; user soc_app / soc_pipeline quyền tối thiểu; kiểm toán chỉ-thêm.",
        "Kibana Detection Engine chạy cùng bộ luật Sigma, được pySigma chuyển sang ES|QL.",
    ]),
    ("detect", "Phát hiện", ["22 luật Sigma (ATT&CK)", "+ mô hình ML đã train"], "search", False, "B9", [
        "22 luật Sigma (11 nền + 11 tương quan) gắn MITRE ATT&CK: Pass-the-Hash, password spraying, "
        "rò dữ liệu qua USB / web, keylogger, nhân viên sắp nghỉ.",
        "ML không giám sát (UEBA) so mỗi người với chính họ 30 ngày trước: LANL dùng ECOD + Isolation "
        "Forest, CERT dùng Isolation Forest + Autoencoder.",
        "Ngưỡng luật chọn theo lưu lượng cảnh báo ở giai đoạn train, không dùng nhãn.",
    ]),
    ("risk", "Rủi ro & incident", ["Cộng dồn luật + ML,", "top-K thực thể mỗi ngày"], "alert", False, "B10–B11", [
        "R(ngày) = R(hôm trước) × decay + tổng điểm phát hiện; luật ồn bị giảm trọng số.",
        "Gộp cảnh báo lặp (cùng luật, thực thể, máy, ngày) thành một dòng ×N.",
        "Mỗi ngày lấy K thực thể rủi ro nhất thành incident (LANL: 20 tài khoản + 5 máy + máy đang theo "
        "dõi; CERT: 5 nhân viên).",
    ]),
    ("soar", "Playbook SOAR", ["Tái dựng chuỗi tấn công,", "đề xuất ứng phó D3FEND"], "pipeline", True, "B12", [
        "Tự chạy cho mỗi incident, tất định, không dùng LLM.",
        "LANL: tái dựng chuỗi lateral movement trên đồ thị đăng nhập → máy bàn đạp, tài khoản bị chiếm, "
        "bán kính ảnh hưởng, độ tin cậy.",
        "CERT: dòng thời gian nội gián 4 pha (Access → Preparation → Installation → Exfiltration), "
        "đánh dấu bước MỚI.",
        "Đề xuất ứng phó gắn MITRE D3FEND; chỉ đề xuất chặn máy khi độ tin cậy ≥ 0,8 và ≥ 3 tài khoản.",
    ]),
    ("review", "Điều tra & duyệt", ["Analyst kết luận,", "lead duyệt từng việc"], "users", False, "B13–B14", [
        "Analyst điều tra trên Web SOC: câu tóm tắt, lý do bị gắn cờ, đồ thị chuỗi, bằng chứng; ghi kết luận.",
        "Lead duyệt hoặc từ chối từng hành động (nguyên tắc four-eyes); analyst không duyệt được.",
        "Đo MTTD / MTTA / MTTR; mọi thao tác ghi vào nhật ký kiểm toán.",
    ]),
    ("respond", "Ứng phó", ["Chặn máy → IOC → luật", "Sigma IOC bắt hôm sau"], "firewall", False, "B15", [
        "Chặn máy nguồn → máy vào danh sách IOC thật.",
        "Luật Sigma IOC dùng ngay danh sách này: từ hôm sau mọi đăng nhập từ máy đó bị bắt "
        "(vòng phản hồi về khối 03).",
        "Khoá / cấp lại mật khẩu, chặn USB… được ghi nhận (thực thi mô phỏng).",
    ]),
]

W, H = 1280, 304
N = len(STEPS)
STAGE_W = min(224, 4 * ((W - 160) // (4 * N)))
START = (W - N * STAGE_W) // 2
NUM_Y, GUIDE_Y0, GUIDE_Y1 = 28, 48, 84
RAIL_Y, RAIL_H = 104, 48
MED_CY, MED_R = RAIL_Y + RAIL_H // 2, 36
TITLE_Y, DESC_Y = 224, (252, 272)


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


rails, guides, nums, meds, icons, titles = [], [], [], [], [], []
for i, (key, title, desc, icon, focal, _, _) in enumerate(STEPS):
    x = START + i * STAGE_W
    cx = x + STAGE_W // 2
    fill = ACCENT_TINT if focal else ("rgba(45,49,66,0.05)" if i % 2 == 0 else "rgba(45,49,66,0.09)")
    f = ' data-focal="true"' if focal else ""
    rails.append(f'<rect x="{x}" y="{RAIL_Y}" width="{STAGE_W}" height="{RAIL_H}" fill="{fill}" '
                 f'data-role="rail" data-step="{key}" data-index="{i + 1}"{f}/>')
    if focal:
        rails.append(f'<line x1="{x}" y1="{RAIL_Y + 0.5}" x2="{x + STAGE_W}" y2="{RAIL_Y + 0.5}" stroke="{ACCENT}" stroke-width="1"/>')
        rails.append(f'<line x1="{x}" y1="{RAIL_Y + RAIL_H - 0.5}" x2="{x + STAGE_W}" y2="{RAIL_Y + RAIL_H - 0.5}" stroke="{ACCENT}" stroke-width="1"/>')
    c = ACCENT if focal else MUTED
    guides.append(f'<line x1="{cx}" y1="{GUIDE_Y0}" x2="{cx}" y2="{GUIDE_Y1}" stroke="{ACCENT if focal else RULE_SOLID}" stroke-width="1"/>')
    nums.append(f'<text x="{cx}" y="{NUM_Y}" fill="{c}" data-role="number" data-step="{key}">{i + 1:02d}</text>')
    if focal:
        meds.append(f'<circle cx="{cx}" cy="{MED_CY}" r="{MED_R}" stroke="none"/>')
        meds.append(f'<circle cx="{cx}" cy="{MED_CY}" r="{MED_R}" fill="{ACCENT_TINT}" stroke="{ACCENT}" '
                    f'data-role="medallion" data-step="{key}" data-focal="true"/>')
    else:
        meds.append(f'<circle cx="{cx}" cy="{MED_CY}" r="{MED_R}" stroke="{INK}" data-role="medallion" data-step="{key}"/>')
    icons.append(f'<g transform="translate({cx - 12},{MED_CY - 12})" color="{ACCENT if focal else INK}">'
                 f'<svg aria-hidden="true" width="24" height="24" viewBox="0 0 24 24" fill="none" '
                 f'stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">'
                 f'{ICONS[icon]}</svg></g>')
    titles.append(f'<text x="{cx}" y="{TITLE_Y}" fill="{ACCENT if focal else INK}" font-family="\'Geist\', sans-serif" '
                  f'font-size="12" font-weight="600" text-anchor="middle">{esc(title)}</text>')
    for line, y in zip(desc, DESC_Y):
        assert len(line) <= 26, line
        titles.append(f'<text x="{cx}" y="{y}" fill="{MUTED}" font-family="\'Geist Mono\', monospace" '
                      f'font-size="9" text-anchor="middle">{esc(line)}</text>')

svg = f'''<svg viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg" role="img" aria-labelledby="{SLUG}-title {SLUG}-desc">
        <title id="{SLUG}-title">Workflow vận hành SOC/UEBA</title>
        <desc id="{SLUG}-desc">Bảy bước xử lý mỗi ngày: nạp log, lưu vào Elasticsearch, phát hiện bằng luật Sigma và ML, tính rủi ro và tạo incident, chạy playbook SOAR, analyst điều tra và lead duyệt, rồi ứng phó bằng IOC.</desc>
        <rect width="100%" height="100%" fill="{PAPER}"/>
        <g aria-hidden="true">
          {chr(10).join("          " + r for r in rails).strip()}
        </g>
        <g aria-hidden="true">
          {chr(10).join("          " + g for g in guides).strip()}
        </g>
        <g font-family="'Geist Mono', monospace" font-size="8" font-weight="600" letter-spacing="0.14em" text-anchor="middle">
          {chr(10).join("          " + n for n in nums).strip()}
        </g>
        <g aria-hidden="true" fill="{PAPER}" stroke-width="1">
          {chr(10).join("          " + m for m in meds).strip()}
        </g>
        <g aria-hidden="true">
          {chr(10).join("          " + ic for ic in icons).strip()}
        </g>
        <g>
          {chr(10).join("          " + t for t in titles).strip()}
        </g>
      </svg>'''

cards = []
for i, (key, title, _, _, focal, code, points) in enumerate(STEPS):
    lis = "\n".join(f"            <li>{esc(p)}</li>" for p in points)
    cards.append(f'''        <div class="card{' focal' if focal else ''}">
          <div class="card-header">
            <span class="card-num">{i + 1:02d}</span>
            <h3>{esc(title)}</h3>
            <span class="card-code">{code}</span>
          </div>
          <ul>
{lis}
          </ul>
        </div>''')

cards.append('''        <div class="card offline">
          <div class="card-header">
            <span class="card-num">··</span>
            <h3>Phía sau (offline)</h3>
            <span class="card-code">B1–B6</span>
          </div>
          <ul>
            <li>Tải dữ liệu gốc LANL + CERT r4.2 từ nguồn chính thức.</li>
            <li>Tiền xử lý, tạo feature người-ngày / máy-ngày, chia train → validation → test theo thời gian.</li>
            <li>Train mô hình không giám sát, chọn trên validation, chấm một lần trên test → mô hình dùng ở khối 03.</li>
          </ul>
        </div>''')

html = f'''<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Workflow SOC/UEBA</title>
  <link href="https://fonts.googleapis.com/css2?family=Geist:wght@400;500;600&family=Geist+Mono:wght@400;500;600&family=Noto+Serif:ital@0;1&display=swap" rel="stylesheet">
  <style>
    *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
    :root {{
      --color-paper: {PAPER};
      --color-ink: {INK};
      --color-muted: {MUTED};
      --color-soft: #5a6580;
      --color-rule: rgba(45,49,66,0.12);
      --color-accent: {ACCENT};
      --color-accent-tint: {ACCENT_TINT};
      /* Instrument Serif không có dấu tiếng Việt → dùng Noto Serif cho cả tiêu đề */
      --font-sans: 'Geist', system-ui, sans-serif;
      --font-serif: 'Noto Serif', 'Times New Roman', serif;
      --font-mono: 'Geist Mono', ui-monospace, Menlo, monospace;
    }}
    body {{ font-family: var(--font-sans); background: var(--color-paper); min-height: 100vh;
           padding: 3rem 2rem; color: var(--color-ink); }}
    .container {{ max-width: 1280px; margin: 0 auto; }}
    .header {{ margin-bottom: 1.5rem; }}
    .header-eyebrow {{ font-family: var(--font-mono); font-size: 0.66rem; font-weight: 500;
                      letter-spacing: 0.18em; text-transform: uppercase; color: var(--color-muted);
                      margin-bottom: 0.75rem; }}
    h1 {{ font-family: var(--font-serif); font-size: clamp(1.75rem, 3vw + 1rem, 2.4rem); font-weight: 400;
         letter-spacing: -0.02em; line-height: 1.15; margin-bottom: 0.5rem; }}
    .subtitle {{ font-size: 1rem; line-height: 1.55; color: var(--color-muted); max-width: 70ch; }}
    .diagram-container {{ overflow-x: auto; }}
    svg {{ width: 100%; min-width: {W}px; display: block; }}
    @media print {{ .diagram-container {{ overflow-x: visible; }} svg {{ min-width: 0; }} }}
    .cards {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem;
             margin-top: 0.5rem; }}
    .card {{ background: #ffffff; border-radius: 6px; border: 1px solid var(--color-rule); padding: 1.1rem 1.25rem; }}
    @media (max-width: 1100px) {{ .cards {{ grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); }} }}
    .card.offline {{ background: transparent; border-style: dashed; }}
    .card.focal {{ border-color: var(--color-accent); background: #fffaf7; }}
    .card-header {{ display: flex; align-items: baseline; gap: 0.6rem; margin-bottom: 0.75rem;
                   padding-bottom: 0.75rem; border-bottom: 1px solid rgba(45,49,66,0.08); }}
    .card-num {{ font-family: var(--font-mono); font-size: 0.7rem; font-weight: 600; letter-spacing: 0.14em;
                color: var(--color-muted); }}
    .card.focal .card-num, .card.focal h3 {{ color: var(--color-accent); }}
    .card h3 {{ font-size: 0.95rem; font-weight: 600; letter-spacing: -0.005em; flex: 1; }}
    .card-code {{ font-family: var(--font-mono); font-size: 0.66rem; letter-spacing: 0.08em; color: var(--color-soft);
                 border: 1px solid var(--color-rule); border-radius: 2px; padding: 0.05rem 0.35rem; }}
    .card ul {{ list-style: none; color: var(--color-muted); font-size: 0.84rem; line-height: 1.55; }}
    .card li {{ margin-bottom: 0.35rem; padding-left: 0.9rem; position: relative; }}
    .card li::before {{ content: '—'; position: absolute; left: 0; color: rgba(45,49,66,0.25); font-size: 0.75rem; }}
    .footer {{ margin-top: 2rem; padding-top: 1.25rem; border-top: 1px solid rgba(45,49,66,0.10);
              font-family: var(--font-mono); font-size: 0.72rem; letter-spacing: 0.06em; color: var(--color-soft);
              display: flex; justify-content: space-between; flex-wrap: wrap; gap: 0.5rem; }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <p class="header-eyebrow">Kiến trúc · Workflow vận hành</p>
      <h1>Hệ thống SOC/UEBA xử lý một ngày log như thế nào</h1>
      <p class="subtitle">Bảy khối chạy lần lượt mỗi ngày, từ lúc nạp log tới lúc ứng phó. Khối 05 là phần
        cốt lõi; khối 07 quay vòng về khối 03: máy bị chặn trở thành IOC cho luật Sigma ngày hôm sau.</p>
    </div>

    <div class="diagram-container">
      {svg}
    </div>

    <div class="cards">
{chr(10).join(cards)}
    </div>

    <div class="footer">
      <span>Đồ án SOC/UEBA · Workflow B7–B15</span>
      <span>12/2026</span>
    </div>
  </div>
</body>
</html>
'''
OUT.write_text(html, encoding="utf-8")
print("->", OUT)
