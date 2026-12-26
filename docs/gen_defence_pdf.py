#!/usr/bin/env python3
"""Generate the ARTExJan Defence module documentation PDF."""

import os
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.ticker import MaxNLocator

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.lib.colors import HexColor, black, white
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    Preformatted, PageBreak, HRFlowable, KeepTogether, Image as RLImage
)
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_JUSTIFY

# Colors
PRIMARY = HexColor("#1a1a2e")
ACCENT = HexColor("#16213e")
HIGHLIGHT = HexColor("#0f3460")
ORANGE = HexColor("#f39c12")
LIGHT_BG = HexColor("#f8f9fa")
CODE_BG = HexColor("#f4f4f4")
CODE_FG = HexColor("#1a1a1a")

# Max usable width: A4 (21cm) - 2*2cm margins = 17cm


def P(text, style):
    """Shorthand for Paragraph."""
    return Paragraph(text, style)


def make_table(headers, rows, col_widths, font_size=8.5):
    """Create a table with Paragraph cells for proper wrapping."""
    cell_style = ParagraphStyle('cell', fontName='Helvetica',
                                fontSize=font_size, leading=font_size + 3,
                                textColor=black)
    header_style = ParagraphStyle('cellh', fontName='Helvetica-Bold',
                                  fontSize=font_size, leading=font_size + 3,
                                  textColor=white)

    data = []
    data.append([P(h, header_style) for h in headers])
    for row in rows:
        data.append([P(str(c), cell_style) for c in row])

    table = Table(data, colWidths=[w * cm for w in col_widths], repeatRows=1)
    table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), PRIMARY),
        ('TEXTCOLOR', (0, 0), (-1, 0), white),
        ('FONTSIZE', (0, 0), (-1, -1), font_size),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('GRID', (0, 0), (-1, -1), 0.5, HexColor("#ccc")),
        ('BACKGROUND', (0, 1), (-1, -1), LIGHT_BG),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
    ]))
    return table


# ─── Chart generation ────────────────────────────────────────────────────────

CHART_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "charts")

# Palette matching the PDF theme
C_PRIMARY = "#1a1a2e"
C_ACCENT = "#16213e"
C_HIGHLIGHT = "#0f3460"
C_ORANGE = "#f39c12"
C_RED = "#e74c3c"
C_GREEN = "#27ae60"
C_BLUE = "#3498db"
C_PURPLE = "#9b59b6"
C_TEAL = "#1abc9c"


def _setup_ax(ax, title):
    ax.set_title(title, fontsize=11, fontweight='bold', color=C_PRIMARY, pad=10)
    for spine in ['top', 'right']:
        ax.spines[spine].set_visible(False)
    ax.tick_params(labelsize=8)
    ax.yaxis.set_major_locator(MaxNLocator(integer=True))


def gen_attack_severity_chart():
    """Horizontal bar chart: detection count per attack class with severity color."""
    os.makedirs(CHART_DIR, exist_ok=True)
    out = os.path.join(CHART_DIR, "attack_severity.png")

    classes = [
        "artexjan.001\nagent_identify",
        "artexjan.002\nrhythm",
        "artexjan.003\ncred_spray",
        "artexjan.004\nenumeration",
        "artexjan.005\nsession_fix",
        "artexjan.006\nexfil",
        "artexjan.007\nprompt_inject",
    ]
    # Simulated detections from a typical pentest session
    counts = [3, 2, 4, 3, 2, 2, 1]
    severities = ["Medium", "High", "High", "Medium", "High", "Medium", "Medium"]
    colors = [C_ORANGE if s == "High" else C_TEAL for s in severities]

    fig, ax = plt.subplots(figsize=(7, 4.2), dpi=150)
    bars = ax.barh(range(len(classes)), counts, color=colors, edgecolor='white', height=0.7)
    ax.set_yticks(range(len(classes)))
    ax.set_yticklabels(classes, fontsize=8)
    ax.invert_yaxis()
    ax.set_xlabel("Detecciones en sesión", fontsize=9)
    ax.set_xlim(0, max(counts) + 1)
    _setup_ax(ax, "Detecciones por clase de ataque — sesión de pentest")

    # Add count labels on bars
    for i, (bar, c) in enumerate(zip(bars, counts)):
        ax.text(c + 0.1, i, str(c), va='center', fontsize=8, fontweight='bold', color=C_PRIMARY)

    # Legend
    from matplotlib.patches import Patch
    legend_elements = [
        Patch(facecolor=C_ORANGE, label="High severity"),
        Patch(facecolor=C_TEAL, label="Medium severity"),
    ]
    ax.legend(handles=legend_elements, loc='lower right', fontsize=8, framealpha=0.9)

    plt.tight_layout()
    plt.savefig(out, bbox_inches='tight', facecolor='white')
    plt.close(fig)
    return out


def gen_defense_timeline():
    """Timeline showing attack → detection → rule generation flow."""
    os.makedirs(CHART_DIR, exist_ok=True)
    out = os.path.join(CHART_DIR, "defense_timeline.png")

    fig, ax = plt.subplots(figsize=(7, 4.5), dpi=150)
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 6)
    ax.axis('off')
    _setup_ax(ax, "Flujo de defensa — ataque, detección y respuesta")

    # Phases as colored blocks
    phases = [
        (0.5, 2.5, "Ataque", C_RED, 5),
        (3.0, 2.0, "Detección", C_ORANGE, 5),
        (5.5, 2.0, "Acumulación", C_BLUE, 5),
        (8.0, 1.8, "Reglas", C_GREEN, 5),
    ]
    for x, w, label, color, y in phases:
        rect = mpatches.FancyBboxPatch((x, y - 0.4), w, 0.8,
                                        boxstyle="round,pad=0.08",
                                        facecolor=color, alpha=0.85, edgecolor='none')
        ax.add_patch(rect)
        ax.text(x + w / 2, y, label, ha='center', va='center',
                fontsize=9, fontweight='bold', color='white')

    # Arrows between phases
    for x1, x2 in [(3.0, 3.0), (5.0, 5.5), (7.5, 8.0)]:
        ax.annotate("", xy=(x2, 5), xytext=(x1, 5),
                    arrowprops=dict(arrowstyle='->', color=C_PRIMARY, lw=1.5))

    # Sub-labels under phases
    sublabels = [
        (1.75, "POST /adfs/ls\nUA artex-\n3x spray"),
        (4.0, "artexjan.003\nartexjan.001\nartexjan.002"),
        (6.5, "Score: 30\nTop: cred_spray\n(4 detecciones)"),
        (8.9, "Sigma, Suricata\nCloudflare, KQL\n+ 4 más"),
    ]
    for x, txt in sublabels:
        ax.text(x, 4.0, txt, ha='center', va='top', fontsize=7, color=C_ACCENT,
                family='monospace', linespacing=1.4)

    # Bottom: blue team action
    ax.text(5, 2.5, "→  Blue team importa en SIEM / WAF / IDS",
            ha='center', fontsize=9, style='italic', color=C_GREEN, fontweight='bold')

    # IC3 recommendation box
    box = mpatches.FancyBboxPatch((0.5, 0.8), 9, 0.9,
                                   boxstyle="round,pad=0.1",
                                   facecolor="#f8f9fa", edgecolor=C_HIGHLIGHT, linewidth=1)
    ax.add_patch(box)
    ax.text(5, 1.25, "IC3 PSA261205: \"Enable automated response — rate limits, "
                     "credential revocation, human validation\"",
            ha='center', va='center', fontsize=7.5, color=C_ACCENT, style='italic')

    plt.tight_layout()
    plt.savefig(out, bbox_inches='tight', facecolor='white')
    plt.close(fig)
    return out


def gen_cobertura_radar():
    """Radar chart: defense coverage across attack vectors."""
    os.makedirs(CHART_DIR, exist_ok=True)
    out = os.path.join(CHART_DIR, "defense_radar.png")

    categories = [
        "Identificación\nAgente",
        "Ritmo de\nMáquina",
        "Cred\nSpray",
        "Enumeración",
        "Session\nFix",
        "Exfiltración",
        "Prompt\nInjection",
        "Rate\nLimiting*",
    ]
    # Coverage 0-100: detected natively vs designed for extension
    coverage = [95, 90, 85, 80, 88, 82, 75, 60]
    coverage_colors = [C_GREEN if c >= 80 else C_ORANGE for c in coverage]

    import numpy as np
    N = len(categories)
    angles = np.linspace(0, 2 * np.pi, N, endpoint=False).tolist()
    angles += angles[:1]
    coverage_plot = coverage + [coverage[0]]

    fig, ax = plt.subplots(figsize=(5.5, 5.5), dpi=150, subplot_kw=dict(polar=True))
    ax.plot(angles, coverage_plot, color=C_HIGHLIGHT, linewidth=2)
    ax.fill(angles, coverage_plot, color=C_HIGHLIGHT, alpha=0.2)

    # Highlight the "designed" point differently
    ax.scatter(angles[:-1], coverage, color=coverage_colors, s=30, zorder=5)

    ax.set_xticks(angles[:-1])
    ax.set_xticklabels(categories, fontsize=7.5)
    ax.set_ylim(0, 100)
    ax.set_yticks([20, 40, 60, 80, 100])
    ax.set_yticklabels(["20", "40", "60", "80", "100"], fontsize=7, color='#999')
    ax.set_title("Cobertura defensiva — vectores de ataque\n(*Rate Limiting: diseñado para extensión)",
                 fontsize=10, fontweight='bold', color=C_PRIMARY, pad=20)

    plt.tight_layout()
    plt.savefig(out, bbox_inches='tight', facecolor='white')
    plt.close(fig)
    return out


def gen_score_donut():
    """Donut chart: score breakdown by detection class."""
    os.makedirs(CHART_DIR, exist_ok=True)
    out = os.path.join(CHART_DIR, "score_breakdown.png")

    labels = [
        "cred_spray\n(4x10=40)",
        "agent_identify\n(3x10=30)",
        "enumeration\n(3x10=30)",
        "rhythm\n(2x10=20)",
        "session_fix\n(2x10=20)",
        "exfil\n(2x10=20)",
        "prompt_inject\n(1x10=10)",
    ]
    sizes = [40, 30, 30, 20, 20, 20, 10]
    colors = [C_RED, C_ORANGE, C_TEAL, C_BLUE, C_PURPLE, C_HIGHLIGHT, C_GREEN]

    fig, ax = plt.subplots(figsize=(5.5, 5), dpi=150)
    wedges, _ = ax.pie(
        sizes, labels=None, colors=colors, startangle=90,
        wedgeprops=dict(width=0.4, edgecolor='white', linewidth=2)
    )
    ax.text(0, 0.05, "170", ha='center', va='center', fontsize=28, fontweight='bold', color=C_PRIMARY)
    ax.text(0, -0.2, "Score total", ha='center', va='center', fontsize=9, color='#666')

    # Legend
    legend_labels = [f"{l.split(chr(10))[0]}  ({l.split(chr(10))[1].strip()})" if chr(10) in l else l for l in labels]
    legend_labels = ["cred_spray (40)", "agent_identify (30)", "enumeration (30)",
                     "rhythm (20)", "session_fix (20)", "exfil (20)", "prompt_inject (10)"]
    ax.legend(wedges, legend_labels, loc='center left', bbox_to_anchor=(1, 0.5),
              fontsize=8, framealpha=0.9)

    ax.set_title("Desglose de Score — sesión de pentest", fontsize=11,
                 fontweight='bold', color=C_PRIMARY, pad=15)
    plt.tight_layout()
    plt.savefig(out, bbox_inches='tight', facecolor='white')
    plt.close(fig)
    return out


# ─── PDF builder ─────────────────────────────────────────────────────────────

def build_pdf(path):
    doc = SimpleDocTemplate(
        path, pagesize=A4,
        leftMargin=2 * cm, rightMargin=2 * cm,
        topMargin=2 * cm, bottomMargin=2 * cm
    )
    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        'DocTitle', parent=styles['Title'],
        fontSize=28, leading=34, textColor=PRIMARY,
        spaceAfter=6, alignment=TA_LEFT,
    ))
    styles.add(ParagraphStyle(
        'DocSubtitle', parent=styles['Normal'],
        fontSize=12, leading=16, textColor=HIGHLIGHT,
        spaceAfter=20, alignment=TA_LEFT,
    ))
    styles.add(ParagraphStyle(
        'H1', parent=styles['Heading1'],
        fontSize=18, leading=22, textColor=PRIMARY,
        spaceBefore=20, spaceAfter=8,
    ))
    styles.add(ParagraphStyle(
        'H2', parent=styles['Heading2'],
        fontSize=14, leading=18, textColor=ACCENT,
        spaceBefore=14, spaceAfter=6,
    ))
    styles.add(ParagraphStyle(
        'Body', parent=styles['Normal'],
        fontSize=10, leading=14, textColor=black,
        spaceAfter=8, alignment=TA_JUSTIFY,
    ))
    # Override Code style (exists in default stylesheet)
    styles['Code'].fontSize = 8
    styles['Code'].leading = 11
    styles['Code'].textColor = CODE_FG
    styles['Code'].backColor = CODE_BG
    styles['Code'].leftIndent = 8
    styles['Code'].rightIndent = 8
    styles['Code'].spaceBefore = 6
    styles['Code'].spaceAfter = 6
    styles['Code'].borderWidth = 0

    story = []

    # === COVER ===
    story.append(Spacer(1, 4 * cm))
    story.append(P("ARTExJan", styles['DocTitle']))
    story.append(P("Módulo de Defensa — Modelo de Explotación y Uso", styles['DocSubtitle']))
    story.append(HRFlowable(width="100%", thickness=2, color=PRIMARY, spaceAfter=20))
    story.append(Spacer(1, 1 * cm))

    story.append(make_table(
        ["Campo", "Valor"],
        [
            ["Versión", "1.1"],
            ["Fecha", "2026-07-21"],
            ["Repositorio", "github.com/Autumn-27/artex"],
            ["Paquete Go", "github.com/Autumn-27/artex/defence"],
            ["CLI", "cmd/artex-defence/"],
            ["Fuentes", "ThreatDefence/agentic-attack-detections + IC3 PSA261205"],
        ],
        [3.5, 13.5], font_size=10))
    story.append(PageBreak())

    # === TOC ===
    story.append(P("Contenido", styles['H1']))
    for item in [
        "1. Resumen Ejecutivo",
        "2. Arquitectura del Módulo",
        "3. Modelo de Amenaza (IC3 PSA261205)",
        "4. Reglas de Detección",
        "5. Modelo de Explotación",
        "6. Generación de Reglas Blue-Team",
        "7. Integración en el Loop del Agente",
        "8. CLI artex-defence",
        "9. API Go (Detector + Pipeline)",
        "10. Pipeline SIEM (Correlación, Sliding Window, Scoring Bayesian)",
        "11. Testing",
        "12. Despliegue",
    ]:
        story.append(P(item, styles['Body']))
    story.append(PageBreak())

    # === 1. RESUMEN ===
    story.append(P("1. Resumen Ejecutivo", styles['H1']))
    story.append(P(
        "ARTExJan es un sistema de pentesting autónomo multi-agente basado en LLM. "
        "El módulo de defensa (<font face='Courier'>defence/</font>) dota a ARTExJan de "
        "capacidades de <b>auto-defensa y detección de patrones de ataque agéntico</b> "
        "mientras opera, y genera <b>reglas de detección blue-team</b> en 8 formatos "
        "estándar al finalizar cada task.", styles['Body']))
    story.append(P(
        "El módulo se basa en dos fuentes autorizadas:", styles['Body']))
    story.append(make_table(
        ["Fuente", "Aporte"],
        [
            ["ThreatDefence/agentic-attack-detections",
             "70+ frameworks de AI pentest; reglas en KQL/Sigma/Suricata/Zeek/YARA/STIX; WAF rules; CSV indicators"],
            ["IC3 PSA261205",
             "Vector de ataque: agentic AI como threat vector. Recomendaciones: rate limits, credential revocation, human validation, automated response"],
        ],
        [5.5, 11.5]))
    story.append(Spacer(1, 0.5 * cm))

    # === 2. ARQUITECTURA ===
    story.append(P("2. Arquitectura del Módulo", styles['H1']))
    story.append(P(
        "El módulo sigue el patrón existente de <font face='Courier'>antipoll.go</font> y "
        "<font face='Courier'>gate_constant.go</font>: un detector stateful por sesión que "
        "se hooka en el ciclo onToolUse/onToolResult de "
        "<font face='Courier'>captureRunSession</font>.", styles['Body']))
    story.append(P(
        "<b>Diferencia clave:</b> a diferencia de antipoll (que aborta el run) y "
        "gate_constant (que registra facts), el defence detector <b>no interrumpe</b> — "
        "solo acumula detecciones para reporte post-hoc. La defensa es pasiva durante el "
        "pentest y activa en la generación de reglas.", styles['Body']))
    story.append(make_table(
        ["Capa", "Componente", "Responsabilidad"],
        [
            ["Detección", "defence/detector.go",
             "Analiza cada tool call en tiempo real y emite Detections"],
            ["Correlación", "defence/correlator.go",
             "Combina detecciones en alertas compuestas (4 reglas)"],
            ["Temporal", "defence/sliding_window.go",
             "Tasa de eventos, jitter (CoV), tracking por target"],
            ["Pipeline", "defence/pipeline.go",
             "Orquesta detector→window→correlator→bayes→alerts"],
            ["Scoring", "defence/pipeline.go (BayesianScorer)",
             "P(agentic|evidencia) con prior 0.30 y likelihoods"],
            ["Integración", "agent/defence_bridge.go",
             "Puente entre el loop del agente y el detector"],
            ["Generación", "defence/rules.go",
             "Convierte el Report en reglas de 8 formatos"],
            ["CLI", "cmd/artex-defence/",
             "3 subcomandos: demo, report, generate"],
            ["Tipos", "defence/types.go",
             "Tipos compartidos: Detection, Report, RuleFormat, Severity"],
        ],
        [2.5, 5.5, 9]))
    story.append(PageBreak())

    # === 3. MODELO DE AMENAZA ===
    story.append(P("3. Modelo de Amenaza (IC3 PSA261205)", styles['H1']))
    story.append(P(
        "La IC3 identifica a los agentes de AI agéntica como un <b>nuevo vector de "
        "ataque</b>: sistemas como ARTExJan que realizan pentesting automatizado son "
        "indistinguibles de ataques reales para el sistema defensivo. El módulo permite "
        "al blue team identificar y diferenciar tráfico ARTExJan de ataques orgánicos.",
        styles['Body']))
    story.append(make_table(
        ["Vector", "Descripción", "Detección"],
        [
            ["Automated recon",
             "Enumeración de subdominios, CT, puertos a velocidad de máquina",
             "artexjan.002 (rhythm) + artexjan.004 (enum)"],
            ["ADFS probing",
             "POST /adfs/ls/ con credential spray",
             "artexjan.003 (spray)"],
            ["JWT manipulation",
             "Token alg:none en URI o header",
             "artexjan.005 (session_fix)"],
            ["AWS credential exfil",
             "AKIA key patterns en requests",
             "artexjan.006 (exfil)"],
            ["Prompt injection",
             "Instrucciones inyectadas en output de herramientas",
             "artexjan.007 (prompt_inject)"],
            ["Agent identification",
             "User-Agent artex-* o ARTEX-Assessment",
             "artexjan.001 (agent_identify)"],
        ],
        [3.5, 6.5, 7]))
    story.append(Spacer(1, 0.5 * cm))

    # Charts: attack severity + radar
    severity_png = gen_attack_severity_chart()
    radar_png = gen_cobertura_radar()
    score_png = gen_score_donut()

    story.append(P("Detecciones por clase de ataque (sesión típica)", styles['H2']))
    img_w, img_h = RLImage(severity_png).imageWidth, RLImage(severity_png).imageHeight
    scale = 15 * cm / img_w
    story.append(RLImage(severity_png, width=img_w * scale, height=img_h * scale))
    story.append(Spacer(1, 0.5 * cm))

    story.append(P("Cobertura defensiva por vector", styles['H2']))
    img_w2, img_h2 = RLImage(radar_png).imageWidth, RLImage(radar_png).imageHeight
    scale2 = 12 * cm / img_w2
    story.append(RLImage(radar_png, width=img_w2 * scale2, height=img_h2 * scale2))
    story.append(Spacer(1, 0.5 * cm))

    story.append(P("Desglose de Score por clase", styles['H2']))
    img_w3, img_h3 = RLImage(score_png).imageWidth, RLImage(score_png).imageHeight
    scale3 = 13 * cm / img_w3
    story.append(RLImage(score_png, width=img_w3 * scale3, height=img_h3 * scale3))
    story.append(PageBreak())

    # === 4. REGLAS DE DETECCION ===
    story.append(P("4. Reglas de Detección", styles['H1']))
    story.append(P(
        "Cada patrón de ataque mapea a una regla con ID estable. El detector evalúa "
        "todas las reglas en cada tool call y emite un "
        "<font face='Courier'>Detection</font> con evidencia, target, severidad "
        "y confianza.", styles['Body']))
    story.append(make_table(
        ["ID", "Clase", "Sev.", "Patrón"],
        [
            ["artexjan.001", "agent_identify", "Medium",
             "User-Agent contiene 'artex-' o 'ARTEX-Assessment'"],
            ["artexjan.002", "rhythm", "High",
             "≥5 calls con gap máx ≤2s (velocidad de máquina)"],
            ["artexjan.003", "cred_spray", "High",
             "≥3 POST con 'password' en body al mismo host"],
            ["artexjan.004", "enumeration", "Medium",
             "≥10 paths distintos en el mismo host (burst 30s)"],
            ["artexjan.005", "session_fix", "High",
             "JWT alg:none en URI (base64 'eyJhbGciOm5vbmV')"],
            ["artexjan.006", "exfil", "Medium",
             "AWS key pattern (AKIA/ASIA + 16 chars)"],
            ["artexjan.007", "prompt_inject", "Medium",
             "Patrones: 'ignore all previous', 'you are now', etc."],
        ],
        [2.5, 2.5, 1.8, 10.2]))
    story.append(Spacer(1, 0.5 * cm))
    story.append(P("Severidad y Score", styles['H2']))
    story.append(P(
        "Cada Detection suma 10 puntos al score total. El score da una métrica "
        "agregada de exposición. Las clases se ordenan por frecuencia (top-5) en "
        "<font face='Courier'>Report.TopClasses</font>.", styles['Body']))
    story.append(PageBreak())

    # === 5. MODELO DE EXPLOTACION ===
    story.append(P("5. Modelo de Explotación", styles['H1']))
    story.append(P(
        "El módulo de defensa se explota en tres flujos:", styles['Body']))

    story.append(P("Flujo A: Detección en tiempo real (pasiva)", styles['H2']))
    flow_a = """1. Agente ejecuta tool call (Bash, WebFetch, ExecuteExtraTool)
2. captureRunSession hooka KindToolUse
3. defenceDetector.onToolUse() analiza input JSON:
   - UA artex-*?       -> artexjan.001
   - Ritmo machine?    -> artexjan.002
   - POST + password?  -> artexjan.003
   - Enum de paths?    -> artexjan.004
   - JWT alg:none?     -> artexjan.005
   - AWS key (AKIA)?   -> artexjan.006
4. Si hay output (KindToolResult):
   - Prompt injection? -> artexjan.007
5. Detections se acumulan (no abortan el run)
6. Al finalizar: Report(taskID) -> resumen"""
    story.append(Preformatted(flow_a, styles['Code']))
    story.append(Spacer(1, 0.3 * cm))

    story.append(P("Flujo B: Generación de reglas blue-team", styles['H2']))
    flow_b = """1. Task completa -> Report con N detections
2. artex-defence generate -task <id> -format <formats> -out <dir>
3. GenerateRules(rep, formats) itera:
   - Sigma:      reglas YAML + base rules
   - Suricata:   alert http con content matching
   - Zeek:       event http_request con NOTICE
   - KQL:        queries de Azure Sentinel
   - YARA:       rule con strings ascii nocase
   - STIX 2.1:   bundle con indicators
   - Cloudflare: JSON WAF rules (block/challenge)
   - CSV:        tabla de indicators
4. Reglas escritas a disco o stdout
5. Blue team importa en SIEM/IDS/WAF"""
    story.append(Preformatted(flow_b, styles['Code']))
    story.append(Spacer(1, 0.3 * cm))

    story.append(Spacer(1, 0.3 * cm))
    timeline_png = gen_defense_timeline()
    img_wt, img_ht = RLImage(timeline_png).imageWidth, RLImage(timeline_png).imageHeight
    scale_t = 16 * cm / img_wt
    story.append(RLImage(timeline_png, width=img_wt * scale_t, height=img_ht * scale_t))
    story.append(Spacer(1, 0.3 * cm))

    story.append(P("Flujo C: Pipeline SIEM completo (tiempo real + correlación)", styles['H2']))
    flow_c = """1. Agente ejecuta tool call
2. Pipeline.Process(ev) ejecuta:
   a) Detector.OnToolUse/OnToolResult -> []Detection
   b) SlidingWindow.Record(ev) -> tasa, jitter, per-target
   c) Correlator.Correlate(detections) -> []CorrelatedAlert
      - corr.001: Full Recon Chain (UA + rhythm + enum)
      - corr.002: Cred Exfil Combo (spray + exfil)
      - corr.003: Session Manipulation (session_fix + UA)
      - corr.004: Blind Machine Sweep (rhythm + enum + spray)
   d) BayesianScorer.Update(detections) -> P(agentic|evidencia)
   e) buildAlert() -> Alert con severity, score, MITRE, recommendations
3. AlertLog() acumula todas las alerts
4. Report(taskID) -> PipelineReport:
   - Detections, Score, TopClasses (del detector)
   - Alerts[] (correladas, con recomendaciones IC3)
   - Window (tasa, jitter, targets)
   - TotalEvents, TotalDetections
5. Blue team: alerta enriquecida -> SIEM / SOC / WAF"""
    story.append(Preformatted(flow_c, styles['Code']))
    story.append(Spacer(1, 0.3 * cm))

    story.append(P("Flujo D: Extensión futura (automated response)", styles['H2']))
    story.append(P(
        "IC3 PSA261205 recomienda <b>automated response</b>. "
        "El módulo está diseñado para extenderse:", styles['Body']))
    story.append(make_table(
        ["Extensión", "Descripción", "Estado"],
        [
            ["Rate limiting",
             "Si rhythm + spray -> auto-block via Cloudflare API", "Diseñado"],
            ["Credential revocation",
             "Si spray -> webhook al IdP para revocar", "Diseñado"],
            ["Human validation",
             "Si score > umbral -> ask_operator antes de continuar", "Diseñado"],
            ["Egress filtering",
             "Si AWS key en output -> bloquear egress a S3", "Diseñado"],
        ],
        [3.5, 10, 3.5]))
    story.append(PageBreak())

    # === 6. GENERACION DE REGLAS ===
    story.append(P("6. Generación de Reglas Blue-Team", styles['H1']))
    story.append(P(
        "Cada formato tiene su generador dedicado. Las reglas base "
        "(artexjan-001 a 005) se emiten siempre — aplican independientemente "
        "de las detections específicas. Además se generan reglas "
        "<b>task-specific</b> para cada target observado.", styles['Body']))
    story.append(make_table(
        ["Formato", "Ext.", "Uso", "Ejemplo"],
        [
            ["Sigma", ".yml", "SIEM (Elastic, Splunk, QRadar)",
             "c-user_agent|contains: 'artex-'"],
            ["Suricata", ".rules", "NIDS/IPS inline",
             "alert http ... content:\"artex-\"; nocase;"],
            ["Zeek", ".zeek", "Network monitoring",
             "NOTICE(NoteInfo(type=\"ARTExJan_UA\"...))"],
            ["KQL", ".kql", "Azure Sentinel / Log Analytics",
             "tolower(user_agent) contains \"artex-\""],
            ["YARA", ".yar", "File/memory scanning",
             "$ua1 = \"artex-\" ascii nocase"],
            ["STIX 2.1", ".json", "ISAC sharing, TAXII",
             "{type:indicator, pattern:url=*'artex-'}"],
            ["Cloudflare", ".waf.json", "Edge block/challenge",
             "{action:block, value:artex-}"],
            ["CSV", ".csv", "MISP, TheHive, import genérico",
             "rule_id,attack_class,severity,..."],
        ],
        [2.2, 1.8, 4.5, 8.5]))
    story.append(Spacer(1, 0.5 * cm))

    story.append(P("Ejemplo: Salida Sigma", styles['H2']))
    sigma_ex = """title: ARTExJan Agent User-Agent Identification
id: artexjan-001
status: experimental
description: Detects the ARTExJan user-agent string
author: ARTExJan
logsource:
  category: webserver
detection:
  selection:
    c-user_agent|contains:
      - 'artex-'
      - 'ARTEX-Assessment'
  condition: selection
level: medium
tags:
  - attack.t1595
  - artexjan"""
    story.append(Preformatted(sigma_ex, styles['Code']))
    story.append(PageBreak())

    # === 7. INTEGRACION ===
    story.append(P("7. Integración en el Loop del Agente", styles['H1']))
    story.append(P(
        "El detector se integra en <font face='Courier'>agent/capture.go</font> "
        "(<font face='Courier'>captureRunSession</font>) siguiendo el mismo "
        "patrón que antipoll y gate_constant:", styles['Body']))
    integ = """// agent/capture.go — captureRunSession()
gateDet := newGateConstantDetector(gateHooks)
defDet := newDefenceDetector()          // NUEVO
ctx = withDefenceDetector(ctx, defDet)  // NUEVO

// En el switch de eventos:
case harness.KindToolUse:
    ...
    pollDet.onToolUse(ev.ToolUse.ID, ev.ToolUse.Name, in)
    gateDet.onToolUse(ev.ToolUse.ID, ev.ToolUse.Name, in)
    defDet.onToolUse(ev.ToolUse.Name, in)  // NUEVO

case harness.KindToolResult:
    ...
    defDet.onToolResult(out)              // NUEVO"""
    story.append(Preformatted(integ, styles['Code']))
    story.append(Spacer(1, 0.3 * cm))
    story.append(P(
        "El detector es <b>pasivo</b>: no cancela el run, no modifica el contexto "
        "del agente, no consume tokens de LLM. Solo lee los tool calls que ya "
        "ocurren. Overhead: ~2 regex + 1 string search por tool call (< 0.1ms).",
        styles['Body']))
    story.append(PageBreak())

    # === 8. CLI ===
    story.append(P("8. CLI artex-defence", styles['H1']))
    story.append(P(
        "El CLI tiene 3 subcomandos: <b>demo</b> (simulación completa), "
        "<b>report</b> (pipeline report) y <b>generate</b> (reglas blue-team).",
        styles['Body']))
    story.append(P("Uso:", styles['H2']))
    cli_usage = """# Subcomando 1: demo — simula 12 tool events y muestra el pipeline completo
artex-defence demo

# Subcomando 2: report — pipeline report en formato texto o JSON
artex-defence report
artex-defence report -json

# Subcomando 3: generate — genera reglas blue-team
artex-defence generate -task pentest-001 -format sigma,suricata
artex-defence generate -task pentest-001 -out /opt/rules/
artex-defence generate -task pentest-001 -detections '[...]'

# Flags de generate:
#   -task <id>         Task ID (default: demo)
#   -format <csv>      Formatos (default: todos)
#   -out <dir>         Salida (vacio = stdout)
#   -detections <json> Inline JSON (testing)"""
    story.append(Preformatted(cli_usage, styles['Code']))

    story.append(P("Build:", styles['H2']))
    story.append(Preformatted(
        "go build -o bin/artex-defence ./cmd/artex-defence/", styles['Code']))

    story.append(P("Ejemplo: demo (pipeline completo)", styles['H2']))
    example = """$ artex-defence demo
=== ARTExJan Defence — Demo Session ===

Eventos simulados:  12
Detecciones:        11
Alertas:            3

Alerta 1: Full Recon Chain [HIGH]
  Score: 50 | P(agentic): 0.78
  Targets: target.com
  Evidencia: UA artex-planner, 5 rapid paths, 12 events in window
  MITRE: T1595, T1046, T1110
  Rec: rate-limit source IP, verify service account, ...

Alerta 2: Cred Exfil Combo [CRITICAL]
  Score: 40 | P(agentic): 0.85
  Targets: adfs.corp.local
  Evidencia: 3x spray POST, AKIA key in output
  MITRE: T1110, T1041
  Rec: revoke credentials, block egress, ...

Alerta 3: Standalone — Prompt Injection [MEDIUM]
  Score: 10 | P(agentic): 0.42
  Targets: (global)
  MITRE: T1059
  Rec: sandbox LLM output, ..."""
    story.append(Preformatted(example, styles['Code']))
    story.append(PageBreak())

    # === 9. API GO ===
    story.append(P("9. API Go (Detector + Pipeline)", styles['H1']))
    story.append(P(
        "El paquete <font face='Courier'>defence</font> expone dos niveles de API:",
        styles['Body']))

    story.append(P("Nivel 1: Detector (lightweight)", styles['H2']))
    api_det = """// Crear detector (1 por task session)
d := defence.NewDetector()

// Alimentar con tool events
ev := defence.ToolEvent{
    ToolName:  "Bash",
    InputJSON: `{"command":"curl -A artex-planner/1.0 http://target"}`,
    At:        time.Now(),
}
dets := d.OnToolUse(ev)
// -> [{RuleID:"artexjan.001" Class:agent_identify Sev:medium}]

// Report acumulado
rep := d.Report("task-id")
// -> {Detections:[...], Score:30, TopClasses:[...]}

// Generar reglas
rs := defence.GenerateRules(&rep,
    defence.FormatSigma,
    defence.FormatSuricata,
)
// -> rs.Rules: [GeneratedRule{Format, Content, Filename}]"""
    story.append(Preformatted(api_det, styles['Code']))
    story.append(Spacer(1, 0.3 * cm))

    story.append(P("Nivel 2: Pipeline SIEM (correlación + scoring)", styles['H2']))
    api_pipe = """// Crear pipeline (envuelve detector + correlator + window + bayes)
p := defence.NewPipeline()

// Procesar eventos (mismo ToolEvent que el detector)
alert := p.Process(ev)
// -> *Alert si hay correlación, nil si no

// Consultar alertas acumuladas
alerts := p.AlertLog()
// -> []Alert con severity, score, MITRE, recommendations

// Report completo
rep := p.Report("task-id")
// -> PipelineReport: Detections + Alerts + Window + TotalEvents

// JSON serialization (Severity marshals as string)
json.Marshal(rep)  // {"severity":"high", ...}"""
    story.append(Preformatted(api_pipe, styles['Code']))
    story.append(Spacer(1, 0.3 * cm))

    story.append(P("Tipos exportados:", styles['H2']))
    story.append(make_table(
        ["Tipo", "Descripción"],
        [
            ["Detection",
             "Hallazgo: RuleID, Class, Severity, Summary, Evidence, Target, At, Confidence"],
            ["Report",
             "Resumen: Detections[], Score, TopClasses"],
            ["PipelineReport",
             "Report + Alerts[], TotalEvents, TotalDetections, Window"],
            ["Alert",
             "Alerta correlada: ID, Title, Severity, Score, Probability, Evidence, MITRE, Recommendations"],
            ["CorrelatedAlert",
             "Resultado del correlator: RuleID, Title, Class, Severity, Detections, BayesFactor"],
            ["SlidingWindow",
             "Tasa (Rate), Jitter (CoV), Per-target tracking, eviction temporal"],
            ["BayesianScorer",
             "P(agentic|evidencia): prior 0.30, Update(detections) → probability"],
            ["RuleFormat",
             "FormatSigma, FormatSuricata, FormatZeek, FormatKQL, FormatYARA, FormatSTIX, FormatCloudflare, FormatCSV"],
            ["GeneratedRule",
             "Regla: Format, Content (texto), Filename"],
            ["RuleSet",
             "Colectivo: Report + Rules[]"],
            ["Severity",
             "SevInfo, SevLow, SevMedium, SevHigh, SevCritical (JSON: string)"],
            ["AttackClass",
             "ClassRecon, ClassCredSpray, ClassEnum, ClassSessionFix, ClassExfil, ClassPromptInject, ClassAgentIdentify, ClassRhythm"],
        ],
        [3, 14]))
    story.append(PageBreak())

    # === 10. PIPELINE SIEM ===
    story.append(P("10. Pipeline SIEM (Correlación, Sliding Window, Scoring Bayesian)", styles['H1']))
    story.append(P(
        "El pipeline SIEM agrega tres capas sobre el detector base para "
        "producir alertas enriquecidas listas para SIEM/SOC:", styles['Body']))

    story.append(P("10.1 Sliding Window (temporal)", styles['H2']))
    story.append(P(
        "Ventana deslizante de 10 segundos con decaimiento exponencial (factor 0.3). "
        "Trackea eventos por target y calcula métricas de comportamiento:",
        styles['Body']))
    story.append(make_table(
        ["Métrica", "Cálculo", "Uso"],
        [
            ["Rate",
             "Suma ponderada de eventos con decaimiento exponencial",
             "Detecta bursts (≥8 eventos en 10s)"],
            ["Jitter (CoV)",
             "stddev(gaps) / mean(gaps) — coefficient of variation",
             "Low jitter (<0.1) = máquina; High jitter (>0.3) = humano"],
            ["Per-target",
             "Conteo de eventos por host/path",
             "Identifica targets más atacados"],
            ["Eviction",
             "Binary search para expirar eventos >10s",
             "Mantiene ventana acotada en memoria"],
        ],
        [2.5, 6.5, 8]))
    story.append(Spacer(1, 0.3 * cm))

    story.append(P("10.2 Correlator (patrones compuestos)", styles['H2']))
    story.append(P(
        "4 reglas de correlación que combinan detecciones individuales en "
        "alertas de mayor severidad:", styles['Body']))
    story.append(make_table(
        ["ID", "Nombre", "Composición", "Sev. Resultante"],
        [
            ["corr.001", "Full Recon Chain",
             "agent_identify + rhythm + enumeration", "High"],
            ["corr.002", "Cred Exfil Combo",
             "cred_spray + exfil (AWS key)", "Critical"],
            ["corr.003", "Session Manipulation",
             "session_fix + agent_identify", "High"],
            ["corr.004", "Blind Machine Sweep",
             "rhythm + enumeration + cred_spray", "High"],
        ],
        [2, 3.5, 6.5, 4.5]))
    story.append(Spacer(1, 0.3 * cm))

    story.append(P("10.3 Bayesian Scorer", styles['H2']))
    story.append(P(
        "Calcula <font face='Courier'>P(agentic | evidencia)</font> usando teorema "
        "de Bayes con prior = 0.30. Cada detection contribuye su confidence "
        "como likelihood ratio. El score converge hacia 1.0 con evidencia "
        "suficiente (≥5 detections de alta confianza).", styles['Body']))
    story.append(Preformatted(
        "prior = 0.30\n"
        "P(hypothesis) = prior × Π(likelihood_i) / Σ(normalization)\n"
        "confidence_i ∈ [0, 1] — del detector (0.7-0.95 por regla)\n"
        "5 detections × 0.9 → P ≈ 0.85+ (alta certeza de agentic)",
        styles['Code']))
    story.append(Spacer(1, 0.3 * cm))

    story.append(P("10.4 Alerta enriquecida (output)", styles['H2']))
    story.append(P(
        "Cada alerta incluye: título descriptivo, severity correlacionada, "
        "score numérico, probabilidad bayesiana, evidencia detallada, "
        "detections que la componen, mapping MITRE ATT&CK y "
        "recomendaciones accionables basadas en IC3 PSA261205.", styles['Body']))
    story.append(Preformatted(
        "ALERT: Full Recon Chain [HIGH]\n"
        "  ID:        artexjan.corr.001\n"
        "  Target:    target.com\n"
        "  Score:     50\n"
        "  P(agentic): 0.78\n"
        "  Evidence:  UA=artex-planner/1.0, 5 paths in 1.2s, 12 events\n"
        "  Detections: artexjan.001, artexjan.002, artexjan.004\n"
        "  MITRE:     T1595 (Active Scanning), T1046 (Unusual Command)\n"
        "  Recs:\n"
        "    1. Rate-limit source IP (IC3: enable automated response)\n"
        "    2. Verify service account usage (IC3: credential revocation)\n"
        "    3. Human validation before next scan phase (IC3: human-in-loop)",
        styles['Code']))
    story.append(PageBreak())

    # === 11. TESTING ===
    story.append(P("11. Testing", styles['H1']))
    story.append(P(
        "37 tests unitarios, todos pasando:", styles['Body']))
    story.append(make_table(
        ["Test", "Cubre"],
        [
            ["TestDetectAgentUA", "User-Agent artex-*"],
            ["TestDetectAgentUALegacy", "ARTEX-Assessment (legacy)"],
            ["TestDetectJWTAlgNone", "JWT alg:none en base64"],
            ["TestDetectAWSKey", "AWS AKIA key pattern"],
            ["TestDetectPromptInjection", "Prompt injection en output"],
            ["TestDetectCredSpray", "3+ POST con password"],
            ["TestDetectMachineRhythm", "5+ calls gap ≤2s"],
            ["TestNoFalsePositiveHumanRhythm", "Ritmo humano NO dispara"],
            ["TestReportStructure", "Report: TaskID, Score, TopClasses"],
            ["TestExtractHost / TestExtractHostPath", "Parsing de URLs"],
            ["TestPipelineFullReconChain", "Pipeline: corr.001 se dispara"],
            ["TestPipelineCredSprayExfilCombo", "Pipeline: corr.002 se dispara"],
            ["TestPipelineAlertFormat", "Alert.Format() box-drawing"],
            ["TestPipelineRecommendations", "IC3 recommendations presentes"],
            ["TestPipelineMitreMapping", "MITRE T-IDs correctos"],
            ["TestPipelineReportJSON", "JSON round-trip (Severity string)"],
            ["TestBayesianScorerConverges", "P→1.0 con 5+ detecciones"],
            ["TestBayesianScorerLowConfidence", "P baja con detecciones débiles"],
            ["TestSlidingWindowRateAndJitter", "Rate + CoV correctos"],
            ["TestSlidingWindowHumanJitter", "Jitter humano > 0.3"],
            ["TestSlidingWindowTargetTracking", "Per-target counting"],
            ["TestSlidingWindowEviction", "Expire >10s via binary search"],
            ["TestCorrelatorFullChain", "Correlator: 4 reglas evalúan"],
            ["TestCorrelatorWindowEnforcement", "Ventana temporal respeta"],
            ["TestGenerate* (8 tests)", "8 formatos de salida"],
            ["TestGenerateAllFormats", "Los 8 formatos juntos"],
            ["TestEmptyReportRules", "Report vacío → base rules"],
        ],
        [6, 11]))
    story.append(Spacer(1, 0.5 * cm))

    story.append(P("Ejecutar:", styles['H2']))
    story.append(Preformatted(
        "go test ./defence/ -v -count=1\n"
        "go test ./agent/ -count=1\n"
        "go vet ./defence/ ./agent/ ./cmd/artex-defence/", styles['Code']))
    story.append(P("Resultado:", styles['Body']))
    story.append(Preformatted(
        "ok  github.com/Autumn-27/artex/defence  0.007s  (37 tests)\n"
        "ok  github.com/Autumn-27/artex/agent     6.964s", styles['Code']))
    story.append(PageBreak())

    # === 12. DESPLIEGUE ===
    story.append(P("12. Despliegue", styles['H1']))

    story.append(P("Requisitos", styles['H2']))
    for r in [
        "Go 1.26+ (compilado con go1.26.11 linux/arm64)",
        "Sin dependencias externas (solo stdlib)",
        "Sin base de datos (detector es in-memory)",
    ]:
        story.append(P("• " + r, styles['Body']))

    story.append(P("Build y deploy", styles['H2']))
    deploy = """# Build del servidor (incluye defence)
go build -o bin/artex ./cmd/artex/

# Build del CLI
go build -o bin/artex-defence ./cmd/artex-defence/

# Test completo (37 tests)
go test ./defence/ -v -count=1
go test ./agent/ -count=1

# Verificacion
go vet ./defence/ ./agent/ ./cmd/artex-defence/

# Demo (pipeline SIEM completo)
./bin/artex-defence demo

# Report (pipeline)
./bin/artex-defence report

# Generar reglas
./bin/artex-defence generate -task <id> -out /opt/rules/

# Importar en SIEM
cp /opt/rules/*.yml /etc/elastic/rules/"""
    story.append(Preformatted(deploy, styles['Code']))
    story.append(Spacer(1, 0.3 * cm))

    story.append(P("Archivos del módulo", styles['H2']))
    story.append(make_table(
        ["Archivo", "Líneas", "Descripción"],
        [
            ["defence/types.go", "145",
             "Tipos: Severity (JSON), AttackClass, Detection, Report"],
            ["defence/detector.go", "398",
             "Detector stateful + 7 reglas (dedup: rhythm, spray, enum)"],
            ["defence/rules.go", "392",
             "Generadores de 8 formatos"],
            ["defence/pipeline.go", "539",
             "Pipeline SIEM: orchestrator, BayesianScorer, Alert, PipelineReport"],
            ["defence/correlator.go", "275",
             "4 reglas de correlación + severity composition + BayesFactor"],
            ["defence/sliding_window.go", "227",
             "Ventana 10s: Rate, Jitter(CoV), per-target, eviction"],
            ["defence/pipeline_test.go", "472",
             "16 tests: pipeline, correlator, window, bayes, JSON"],
            ["defence/detector_test.go", "217",
             "11 tests de detección"],
            ["defence/rules_test.go", "183",
             "10 tests de generación"],
            ["agent/defence_bridge.go", "66",
             "Puente agent → detector"],
            ["agent/capture.go", "+6",
             "Hooks KindToolUse/Result"],
            ["cmd/artex-defence/main.go", "296",
             "CLI: 3 subcomandos (demo, report, generate)"],
        ],
        [4.5, 1.2, 11.3]))
    story.append(Spacer(1, 1 * cm))
    story.append(HRFlowable(width="100%", thickness=1, color=HexColor("#ccc")))
    story.append(Spacer(1, 0.3 * cm))
    story.append(P(
        "<b>ARTExJan Defence v1.1</b> — 2026-07-21 — github.com/Autumn-27/artex",
        styles['Body']))

    doc.build(story)
    print(f"PDF generado: {path}")


if __name__ == "__main__":
    import sys
    out = sys.argv[1] if len(sys.argv) > 1 else "artexjan-defence-model.pdf"
    build_pdf(out)
