"""
Gerador nativo de Dossie Forense em PDF (PDF 1.4, zero dependencias externas)
para Auditoria & Prevencao de Perdas da Rede Lisboa.

Gera documentos prontos para CFTV, RH, Diretoria e Juridico:
1. `build_case_dossier_pdf(case_detail)` — Dossie Consolidado de Caso (Cliente / Frentista / Posto)
2. `build_attendant_network_dossier_pdf(network_detail)` — Dossie da Rede do Frentista (Conluio)

Seguranca & LGPD:
- Suporte completo a acentuacao em Portugues (WinAnsi / cp1252) com fontes Base-14 (Helvetica / Courier).
- Mascara automaticamente qualquer sequencia que pareca CPF bruto (11 digitos) antes de gravar no PDF.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from typing import Any, Optional

# Dimensoes A4 em pontos PDF (1 pt = 1/72 in)
PAGE_W = 595.28
PAGE_H = 841.89
MARGIN_L = 38.0
MARGIN_R = 38.0
MARGIN_T = 42.0
MARGIN_B = 44.0
CONTENT_W = PAGE_W - MARGIN_L - MARGIN_R

# Paleta corporativa Rede Lisboa (RGB 0..1)
NAVY = (0.059, 0.090, 0.165)      # #0F172A
SLATE = (0.200, 0.255, 0.333)     # #334155
MUTED = (0.392, 0.455, 0.545)     # #64748B
BORDER = (0.820, 0.855, 0.900)    # #D1DAE6
LIGHT_BG = (0.965, 0.973, 0.984)  # #F6F8FB
ZEBRA_BG = (0.945, 0.960, 0.980)
WHITE = (1.0, 1.0, 1.0)
BLACK = (0.067, 0.094, 0.153)
ORANGE = (0.976, 0.451, 0.086)    # #F97316
RED = (0.863, 0.149, 0.149)       # #DC2626
RED_BG = (0.996, 0.949, 0.949)
AMBER = (0.706, 0.325, 0.035)     # #B45309
AMBER_BG = (1.0, 0.984, 0.922)
GREEN = (0.086, 0.639, 0.290)     # #16A34A
GREEN_BG = (0.941, 0.992, 0.957)
PURPLE = (0.486, 0.227, 0.929)    # #7C3AED
PURPLE_BG = (0.961, 0.953, 1.0)

RULE_PT = {
    "RAJADA_FECHAMENTO_TURNO": "Rajada Fechamento de Turno",
    "RAJADA_CONTA_ANTIGA": "Rajada Conta Antiga (Comb. Incompativeis)",
    "SEM_LASTRO_WEBPOSTO": "Sem Lastro no WebPosto",
    "DIVERGENCIA_WEBPOSTO": "Divergencia GAS4YOU x WebPosto",
    "CONLUIO_FRENTISTA_CONTA": "Conluio Frentista x Conta",
    "ACUMULO_DESCONTO_MENSAL": "Acumulo Mensal de Desconto",
    "OPERACAO_SEM_LITROS": "Operacao com 0 Litros",
    "INTERVALO_CURTO": "Intervalo Curto (< 5 min)",
    "CPF_REPETIDO_DIA": "Repeticao no Mesmo Dia",
    "CPF_REPETIDO_FRENTISTA_DIA": "Repeticao c/ Mesmo Frentista",
    "CONCENTRACAO_FRENTISTA": "Concentracao por Frentista",
    "EXCLUSIVIDADE_CPF_FRENTISTA": "Exclusividade Cliente x Frentista",
    "VIAGEM_IMPOSSIVEL": "Viagem Impossivel (2 Postos)",
    "VOLUME_ATIPICO": "Volume Atipico",
    "HORARIO_ATIPICO": "Horario na Madrugada",
    "DESCONTO_FORA_PADRAO": "Desconto Fora do Padrao",
    "ESTORNO_CANCELAMENTO": "Estorno / Cancelamento",
    "MANUAL_ATIPICO": "Lancamento Manual Atipico",
    "FRAUDE_NATIVA_GAS4YOU": "Alerta Nativo GAS4YOU",
}

VERDICT_PT = {
    "confirmada": ("IRREGULARIDADE PROVAVEL / CONFIRMAR", RED, RED_BG),
    "investigacao_urgente": ("INVESTIGACAO URGENTE (CONLUIO)", RED, RED_BG),
    "em_analise": ("INVESTIGAR EM CFTV / WEBPOSTO", AMBER, AMBER_BG),
    "investigar": ("INVESTIGAR EM CFTV / WEBPOSTO", AMBER, AMBER_BG),
    "justificada_frota": ("PROVAVEL FROTA / APP (CONFERIR)", GREEN, GREEN_BG),
    "justificada_outro": ("PROVAVEL JUSTIFICADA", GREEN, GREEN_BG),
    "monitorar": ("MONITORAR", PURPLE, PURPLE_BG),
    "normal": ("COMPORTAMENTO NORMAL", GREEN, GREEN_BG),
}

_RAW_CPF_RE = re.compile(r"(?<!\d)(\d{3})\.?(\d{3})\.?(\d{3})-?(\d{2})(?!\d)")


def _sanitize_lgpd_text(value: Any) -> str:
    """Remove emojis/caracteres fora de cp1252 e mascara eventuais CPFs brutos."""
    txt = str(value if value is not None else "")
    # Substitui simbolos Unicode comuns por equivalentes WinAnsi limpos
    repl = {
        "\u2014": "-",
        "\u2013": "-",
        "\u2022": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2265": ">=",
        "\u2264": "<=",
        "\u00d7": "x",
        "\u2192": "->",
        "\u2190": "<-",
        "\u00a0": " ",
        "\r": "",
    }
    for k, v in repl.items():
        txt = txt.replace(k, v)
    # Mascara eventual CPF bruto de 11 digitos (preservando IDs curtos e timestamps)
    txt = _RAW_CPF_RE.sub(lambda m: f"***.{m.group(2)}.{m.group(3)}-**", txt)
    # Mantem apenas caracteres suportados em WinAnsi (cp1252) + quebras de linha
    out_chars = []
    for ch in txt:
        if ch == "\n":
            out_chars.append(ch)
            continue
        if ord(ch) < 32:
            out_chars.append(" ")
            continue
        try:
            ch.encode("cp1252")
            out_chars.append(ch)
        except UnicodeEncodeError:
            # Remove emojis e simbolos fora de cp1252 sem quebrar o texto
            continue
    return re.sub(r"[ \t]+", " ", "".join(out_chars)).strip()


def _fmt_brl(value: Any) -> str:
    try:
        num = float(value or 0.0)
    except (TypeError, ValueError):
        num = 0.0
    s = f"{num:,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")
    return f"R$ {s}"


def _fmt_num(value: Any, decimals: int = 0) -> str:
    try:
        num = float(value or 0.0)
    except (TypeError, ValueError):
        num = 0.0
    fmt = f"{num:,.{decimals}f}"
    return fmt.replace(",", "X").replace(".", ",").replace("X", ".")


def _char_width_factor(ch: str, bold: bool = False) -> float:
    """Largura media conservadora de caracteres Helvetica (em fracao de font_size)."""
    if ch in " ilIjtfr.,;:'!|()[]":
        return 0.30
    if ch in "mwMW@%":
        return 0.86 if not bold else 0.90
    if ch.isupper():
        return 0.68 if not bold else 0.72
    if ch.isdigit():
        return 0.56 if not bold else 0.59
    return 0.53 if not bold else 0.56


def _estimate_text_width(text: str, font_size: float, bold: bool = False) -> float:
    return sum(_char_width_factor(c, bold=bold) for c in text) * font_size


def _wrap_text(text: str, max_width: float, font_size: float, bold: bool = False) -> list[str]:
    clean = _sanitize_lgpd_text(text)
    if not clean:
        return [""]
    lines: list[str] = []
    for paragraph in clean.split("\n"):
        para = paragraph.strip()
        if not para:
            lines.append("")
            continue
        words = para.split(" ")
        cur = ""
        for word in words:
            candidate = f"{cur} {word}".strip() if cur else word
            if _estimate_text_width(candidate, font_size, bold=bold) <= max_width:
                cur = candidate
            else:
                if cur:
                    lines.append(cur)
                # Quebra palavra muito longa se necessario
                if _estimate_text_width(word, font_size, bold=bold) > max_width:
                    part = ""
                    for ch in word:
                        if _estimate_text_width(part + ch, font_size, bold=bold) > max_width and part:
                            lines.append(part)
                            part = ch
                        else:
                            part += ch
                    cur = part
                else:
                    cur = word
        if cur:
            lines.append(cur)
    return lines or [""]


def _pdf_escape(text: str) -> bytes:
    """Codifica texto em cp1252 (WinAnsi) escapando parenteses e barras do PDF."""
    raw = _sanitize_lgpd_text(text).encode("cp1252", errors="ignore")
    out = bytearray()
    for b in raw:
        if b in (ord("\\"), ord("("), ord(")")):
            out.append(ord("\\"))
        out.append(b)
    return bytes(out)


class _SimplePDFDoc:
    """Construtor enxuto de PDF 1.4 multipagina com coordenadas top-down."""

    def __init__(self, *, header_title: str, protocol: str) -> None:
        self.header_title = _sanitize_lgpd_text(header_title)
        self.protocol = _sanitize_lgpd_text(protocol)
        self.pages: list[list[bytes]] = []
        self.y: float = MARGIN_T
        self._new_page(is_first=True)

    def _pdf_y(self, top_y: float) -> float:
        return PAGE_H - top_y

    def _cmd(self, s: str | bytes) -> None:
        self.pages[-1].append(s.encode("ascii") if isinstance(s, str) else s)

    def _new_page(self, *, is_first: bool = False) -> None:
        self.pages.append([])
        self.y = MARGIN_T
        if not is_first:
            # Cabecalho compacto nas paginas subsequentes
            self.fill_rect(MARGIN_L, 20.0, CONTENT_W, 20.0, NAVY)
            self.draw_text(
                MARGIN_L + 8.0,
                33.0,
                f"REDE LISBOA - {self.header_title}",
                font="B",
                size=8.5,
                color=WHITE,
            )
            self.draw_text_right(
                MARGIN_L + CONTENT_W - 8.0,
                33.0,
                f"Protocolo: {self.protocol}",
                font="R",
                size=8.0,
                color=(0.82, 0.87, 0.94),
            )
            self.y = 52.0

    def ensure_space(self, height: float) -> None:
        if self.y + height > PAGE_H - MARGIN_B:
            self._new_page(is_first=False)

    def fill_rect(
        self,
        x: float,
        y_top: float,
        w: float,
        h: float,
        fill_color: tuple[float, float, float],
        stroke_color: Optional[tuple[float, float, float]] = None,
        line_width: float = 0.6,
    ) -> None:
        py = PAGE_H - (y_top + h)
        r, g, b = fill_color
        if stroke_color is not None:
            sr, sg, sb = stroke_color
            self._cmd(
                f"q {line_width:.2f} w {r:.3f} {g:.3f} {b:.3f} rg "
                f"{sr:.3f} {sg:.3f} {sb:.3f} RG {x:.2f} {py:.2f} {w:.2f} {h:.2f} re B Q"
            )
        else:
            self._cmd(f"q {r:.3f} {g:.3f} {b:.3f} rg {x:.2f} {py:.2f} {w:.2f} {h:.2f} re f Q")

    def draw_line(
        self,
        x1: float,
        y1_top: float,
        x2: float,
        y2_top: float,
        color: tuple[float, float, float] = BORDER,
        width: float = 0.6,
    ) -> None:
        r, g, b = color
        self._cmd(
            f"q {width:.2f} w {r:.3f} {g:.3f} {b:.3f} RG "
            f"{x1:.2f} {self._pdf_y(y1_top):.2f} m {x2:.2f} {self._pdf_y(y2_top):.2f} l S Q"
        )

    def draw_text(
        self,
        x: float,
        y_baseline_top: float,
        text: str,
        *,
        font: str = "R",
        size: float = 9.5,
        color: tuple[float, float, float] = BLACK,
    ) -> None:
        font_id = {"R": "/F1", "B": "/F2", "M": "/F3"}.get(font, "/F1")
        r, g, b = color
        esc = _pdf_escape(text)
        prefix = f"q {r:.3f} {g:.3f} {b:.3f} rg BT {font_id} {size:.2f} Tf {x:.2f} {self._pdf_y(y_baseline_top):.2f} Td (".encode(
            "ascii"
        )
        self._cmd(prefix + esc + b") Tj ET Q")

    def draw_text_right(
        self,
        x_right: float,
        y_baseline_top: float,
        text: str,
        *,
        font: str = "R",
        size: float = 9.5,
        color: tuple[float, float, float] = BLACK,
    ) -> None:
        w = _estimate_text_width(_sanitize_lgpd_text(text), size, bold=(font == "B"))
        self.draw_text(max(MARGIN_L, x_right - w), y_baseline_top, text, font=font, size=size, color=color)

    def section_title(self, title: str) -> None:
        self.ensure_space(28.0)
        self.y += 6.0
        self.fill_rect(MARGIN_L, self.y, 3.5, 14.0, ORANGE)
        self.draw_text(MARGIN_L + 9.0, self.y + 10.5, title.upper(), font="B", size=10.0, color=NAVY)
        self.draw_line(MARGIN_L, self.y + 17.5, MARGIN_L + CONTENT_W, self.y + 17.5, BORDER, 0.7)
        self.y += 23.0

    def paragraph(
        self,
        text: str,
        *,
        font: str = "R",
        size: float = 9.0,
        color: tuple[float, float, float] = SLATE,
        leading: float = 12.5,
        indent: float = 0.0,
    ) -> None:
        lines = _wrap_text(text, CONTENT_W - indent, size, bold=(font == "B"))
        for ln in lines:
            self.ensure_space(leading + 2.0)
            if ln:
                self.draw_text(MARGIN_L + indent, self.y + size, ln, font=font, size=size, color=color)
            self.y += leading

    def info_box(
        self,
        title: str,
        body_lines: list[str],
        *,
        accent: tuple[float, float, float] = NAVY,
        bg: tuple[float, float, float] = LIGHT_BG,
        title_color: Optional[tuple[float, float, float]] = None,
    ) -> None:
        wrapped: list[str] = []
        for item in body_lines:
            wrapped.extend(_wrap_text(item, CONTENT_W - 22.0, 8.8, bold=False))
        box_h = 22.0 + len(wrapped) * 11.8 + 8.0
        if box_h > (PAGE_H - MARGIN_T - MARGIN_B - 40.0):
            # Fallback para blocos muito extensos sem cortar pagina
            self.paragraph(title, font="B", size=9.5, color=title_color or accent)
            for item in body_lines:
                self.paragraph(item, font="R", size=8.8, color=BLACK, indent=6.0)
            self.y += 4.0
            return
        self.ensure_space(box_h + 6.0)
        self.fill_rect(MARGIN_L, self.y, CONTENT_W, box_h, bg, BORDER, 0.6)
        self.fill_rect(MARGIN_L, self.y, 4.0, box_h, accent)
        self.draw_text(MARGIN_L + 11.0, self.y + 14.0, title, font="B", size=9.2, color=title_color or accent)
        cy = self.y + 27.0
        for ln in wrapped:
            if ln:
                self.draw_text(MARGIN_L + 11.0, cy, ln, font="R", size=8.8, color=BLACK)
            cy += 11.8
        self.y += box_h + 7.0

    def kpi_row(self, cards: list[tuple[str, str, str, tuple[float, float, float]]]) -> None:
        """Renderiza 4 KPI cards lado a lado: (label, value, subtitle, accent_color)."""
        self.ensure_space(58.0)
        n = max(1, len(cards))
        gap = 8.0
        card_w = (CONTENT_W - gap * (n - 1)) / n
        card_h = 52.0
        for idx, (lbl, val, sub, acc) in enumerate(cards):
            cx = MARGIN_L + idx * (card_w + gap)
            self.fill_rect(cx, self.y, card_w, card_h, LIGHT_BG, BORDER, 0.6)
            self.fill_rect(cx, self.y, card_w, 3.0, acc)
            self.draw_text(cx + 8.0, self.y + 14.0, lbl[:28], font="B", size=7.2, color=MUTED)
            self.draw_text(cx + 8.0, self.y + 31.0, val[:22], font="B", size=12.0, color=acc)
            self.draw_text(cx + 8.0, self.y + 44.0, sub[:30], font="R", size=7.2, color=SLATE)
        self.y += card_h + 10.0

    def table(
        self,
        headers: list[str],
        rows: list[list[str]],
        col_widths: list[float],
        *,
        font_size: float = 7.8,
        right_align_cols: Optional[set[int]] = None,
    ) -> None:
        right_cols = right_align_cols or set()
        header_h = 18.0
        row_pad_y = 4.0
        line_h = font_size + 2.6

        def _draw_header() -> None:
            self.fill_rect(MARGIN_L, self.y, CONTENT_W, header_h, NAVY)
            cx = MARGIN_L
            for i, h in enumerate(headers):
                w = col_widths[i]
                if i in right_cols:
                    self.draw_text_right(cx + w - 4.0, self.y + 12.0, h, font="B", size=7.6, color=WHITE)
                else:
                    self.draw_text(cx + 4.0, self.y + 12.0, h, font="B", size=7.6, color=WHITE)
                cx += w
            self.y += header_h

        self.ensure_space(header_h + 24.0)
        _draw_header()

        if not rows:
            self.fill_rect(MARGIN_L, self.y, CONTENT_W, 20.0, LIGHT_BG, BORDER, 0.5)
            self.draw_text(MARGIN_L + 8.0, self.y + 13.0, "Sem registros para este bloco.", font="R", size=8.0, color=MUTED)
            self.y += 24.0
            return

        for r_idx, row in enumerate(rows):
            cell_lines = [
                _wrap_text(row[i] if i < len(row) else "", max(16.0, col_widths[i] - 8.0), font_size)
                for i in range(len(headers))
            ]
            max_lines = max(1, max(len(cl) for cl in cell_lines))
            rh = max_lines * line_h + row_pad_y * 2
            if self.y + rh > PAGE_H - MARGIN_B:
                self._new_page(is_first=False)
                _draw_header()

            bg = ZEBRA_BG if r_idx % 2 == 1 else WHITE
            self.fill_rect(MARGIN_L, self.y, CONTENT_W, rh, bg, BORDER, 0.35)
            cx = MARGIN_L
            for i, lines in enumerate(cell_lines):
                w = col_widths[i]
                cy = self.y + row_pad_y + font_size
                for ln in lines:
                    if ln:
                        if i in right_cols:
                            self.draw_text_right(cx + w - 4.0, cy, ln, font="R", size=font_size, color=BLACK)
                        else:
                            self.draw_text(cx + 4.0, cy, ln, font="R", size=font_size, color=BLACK)
                    cy += line_h
                cx += w
            self.y += rh
        self.y += 8.0

    def draw_banner(self, title: str, subtitle: str, meta_left: str, meta_right: str) -> None:
        banner_h = 74.0
        self.fill_rect(0.0, 0.0, PAGE_W, banner_h, NAVY)
        self.fill_rect(0.0, banner_h, PAGE_W, 3.5, ORANGE)
        self.draw_text(MARGIN_L, 24.0, "REDE LISBOA  |  AUDITORIA & PREVENCAO DE PERDAS", font="B", size=8.5, color=ORANGE)
        self.draw_text(MARGIN_L, 42.0, title[:62], font="B", size=14.5, color=WHITE)
        self.draw_text(MARGIN_L, 56.0, subtitle[:92], font="R", size=8.8, color=(0.82, 0.87, 0.94))
        self.draw_text(MARGIN_L, 67.5, meta_left[:68], font="R", size=7.5, color=(0.65, 0.72, 0.82))
        self.draw_text_right(PAGE_W - MARGIN_R, 67.5, meta_right[:50], font="R", size=7.5, color=(0.65, 0.72, 0.82))
        self.y = banner_h + 14.0

    def signature_block(self) -> None:
        self.ensure_space(115.0)
        self.section_title("Validacao Humana, Conferencia CFTV e Encaminhamento")
        self.fill_rect(MARGIN_L, self.y, CONTENT_W, 40.0, LIGHT_BG, BORDER, 0.6)
        self.draw_text(
            MARGIN_L + 10.0,
            self.y + 15.0,
            "[  ] CFTV da pista conferido      [  ] Caixa / WebPosto conferido      [  ] Irregularidade confirmada      [  ] Justificada (Frota/Outro)",
            font="B",
            size=7.9,
            color=NAVY,
        )
        self.draw_text(
            MARGIN_L + 10.0,
            self.y + 30.0,
            "Observacoes / Encaminhamento (RH / Diretoria / Juridico): ____________________________________________________________________",
            font="R",
            size=8.0,
            color=SLATE,
        )
        self.y += 56.0
        sig_w = (CONTENT_W - 28.0) / 2.0
        self.draw_line(MARGIN_L, self.y, MARGIN_L + sig_w, self.y, SLATE, 0.7)
        self.draw_line(MARGIN_L + sig_w + 28.0, self.y, MARGIN_L + CONTENT_W, self.y, SLATE, 0.7)
        self.draw_text(MARGIN_L, self.y + 11.0, "Auditor Responsavel (Nome / Assinatura / Data)", font="R", size=7.8, color=MUTED)
        self.draw_text(MARGIN_L + sig_w + 28.0, self.y + 11.0, "Gerencia / Diretoria Rede Lisboa (Assinatura / Data)", font="R", size=7.8, color=MUTED)
        self.y += 22.0

    def to_bytes(self) -> bytes:
        total_pages = len(self.pages)
        # Adiciona rodape com numeracao em todas as paginas
        for idx, cmds in enumerate(self.pages, start=1):
            y_line = PAGE_H - 28.0
            y_txt = 16.0
            footer_left = _pdf_escape(
                f"Rede Lisboa - Documento Confidencial de Auditoria (LGPD) | Protocolo {self.protocol}"
            )
            footer_right = _pdf_escape(f"Pagina {idx} de {total_pages}")
            cmds.append(
                f"q 0.5 w {BORDER[0]:.3f} {BORDER[1]:.3f} {BORDER[2]:.3f} RG "
                f"{MARGIN_L:.2f} {28.0:.2f} m {MARGIN_L + CONTENT_W:.2f} {28.0:.2f} l S Q".encode("ascii")
            )
            cmds.append(
                f"q {MUTED[0]:.3f} {MUTED[1]:.3f} {MUTED[2]:.3f} rg BT /F1 7.50 Tf {MARGIN_L:.2f} {y_txt:.2f} Td (".encode("ascii")
                + footer_left
                + b") Tj ET Q"
            )
            rx = PAGE_W - MARGIN_R - _estimate_text_width(f"Pagina {idx} de {total_pages}", 7.5)
            cmds.append(
                f"q {MUTED[0]:.3f} {MUTED[1]:.3f} {MUTED[2]:.3f} rg BT /F1 7.50 Tf {rx:.2f} {y_txt:.2f} Td (".encode("ascii")
                + footer_right
                + b") Tj ET Q"
            )
            _ = y_line

        # Montagem de objetos PDF 1.4:
        # 1=Catalog, 2=Pages, 3=Font Helvetica, 4=Font Helvetica-Bold, 5=Font Courier
        # Paginas = objetos 6, 8, 10... e Contents = 7, 9, 11...
        objects: list[bytes] = []
        page_obj_ids = [6 + i * 2 for i in range(total_pages)]
        kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)

        objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        objects.append(f"<< /Type /Pages /Kids [{kids_str}] /Count {total_pages} >>".encode("ascii"))
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")

        for idx, cmds in enumerate(self.pages):
            page_id = 6 + idx * 2
            content_id = page_id + 1
            stream = b"\n".join(cmds)
            page_dict = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W:.2f} {PAGE_H:.2f}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            ).encode("ascii")
            content_obj = (
                f"<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream"
            )
            objects.append(page_dict)
            objects.append(content_obj)

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = [0]
        for obj_num, body in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{obj_num} 0 obj\n".encode("ascii"))
            out.extend(body)
            out.extend(b"\nendobj\n")

        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))

        out.extend(
            (
                f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
                f"startxref\n{xref_pos}\n%%EOF\n"
            ).encode("ascii")
        )
        return bytes(out)


def _make_protocol(prefix: str, key: str) -> str:
    stamp = datetime.now().strftime("%Y%m%d")
    short = hashlib.sha256(key.encode("utf-8")).hexdigest()[:6].upper()
    return f"{prefix}-{stamp}-{short}"


def build_case_dossier_pdf(
    case_detail: dict[str, Any],
    *,
    generated_by: str = "Auditoria Rede Lisboa",
) -> bytes:
    """Gera o Dossie Forense completo em PDF de um Caso Consolidado de Auditoria."""
    case_key = str(case_detail.get("case_key") or "caso")
    protocol = _make_protocol("CASO", case_key)
    label = str(case_detail.get("entity_label") or case_key)
    posto_id = case_detail.get("id_posto")
    posto_nome = case_detail.get("posto_nome") or (f"Posto {posto_id}" if posto_id else "Multi-posto")
    period = f"{case_detail.get('first_date') or '-'} a {case_detail.get('last_date') or '-'}"
    now_str = datetime.now().strftime("%d/%m/%Y %H:%M")

    pdf = _SimplePDFDoc(header_title=f"Dossie Forense: {label[:42]}", protocol=protocol)
    pdf.draw_banner(
        title="DOSSIE FORENSE DE AUDITORIA",
        subtitle=f"{label}  |  Posto Principal: {posto_id or '-'} - {posto_nome}",
        meta_left=f"Chave: {case_key}  |  Periodo dos eventos: {period}",
        meta_right=f"Emitido em {now_str} por {generated_by}",
    )

    # Aviso LGPD e governanca
    pdf.info_box(
        "GOVERNANCA & PRIVACIDADE (LGPD)",
        [
            "Este dossie consolida indicios estatisticos e financeiros da integracao GAS4YOU x WebPosto para "
            "verificacao objetiva em CFTV e fechamento de caixa. CPFs e dados pessoais estao mascarados.",
        ],
        accent=AMBER,
        bg=AMBER_BG,
        title_color=AMBER,
    )

    # KPIs principais
    desc_rs = float(case_detail.get("total_desconto_rs") or 0.0)
    val_rs = float(case_detail.get("total_valor_rs") or 0.0)
    al_cnt = int(case_detail.get("alert_count") or 0)
    ops_cnt = int(case_detail.get("operacoes_unicas") or 0)
    risk = int(case_detail.get("max_risk_score") or 0)
    triage_st = str(case_detail.get("triage_status") or "pendente_ia").upper()

    pdf.kpi_row(
        [
            ("DESCONTOS EM ALERTA", _fmt_brl(desc_rs), "Impacto financeiro direto", RED if desc_rs >= 100 else ORANGE),
            ("VALOR TOTAL ENVOLVIDO", _fmt_brl(val_rs), f"{ops_cnt} operacoes unicas", NAVY),
            ("ALERTAS CONSOLIDADOS", _fmt_num(al_cnt), f"Regras: {len(case_detail.get('rules') or [])}", ORANGE),
            ("SCORE MAXIMO / STATUS", f"{risk} / 100", f"Triagem: {triage_st}", RED if risk >= 80 else AMBER),
        ]
    )

    # Parecer IA (se houver)
    ai_verdict = case_detail.get("ai_verdict")
    if ai_verdict:
        v_label, v_color, v_bg = VERDICT_PT.get(str(ai_verdict), (str(ai_verdict).upper(), PURPLE, PURPLE_BG))
        conf = case_detail.get("ai_confidence")
        prio = str(case_detail.get("ai_priority") or "-").upper()
        model = str(case_detail.get("ai_model") or "Gemini")
        ai_lines = []
        if case_detail.get("ai_summary"):
            ai_lines.append(f"Resumo: {case_detail['ai_summary']}")
        if case_detail.get("ai_rationale"):
            ai_lines.append(f"Fundamentacao: {case_detail['ai_rationale']}")
        if case_detail.get("ai_recommended_action"):
            ai_lines.append(f"Acao Recomendada (CFTV / Caixa): {case_detail['ai_recommended_action']}")
        highlights = case_detail.get("ai_evidence_highlights") or []
        if highlights:
            ai_lines.append("Destaques de Evidencia: " + " | ".join(str(h) for h in highlights[:6]))
        pdf.info_box(
            f"PARECER DO COPILOTO IA ({model}) - {v_label} | CONFIANCA {conf or 0}% | PRIORIDADE {prio}",
            ai_lines or ["Caso analisado pelo Copiloto IA."],
            accent=v_color,
            bg=v_bg,
            title_color=v_color,
        )

    # Conciliacao WebPosto & Convergencia de Indicios
    wp = case_detail.get("conciliacao_webposto") or {}
    conv = case_detail.get("analise_convergencia") or {}
    perf = case_detail.get("perfil_comportamental") or {}
    if wp or conv or perf:
        pdf.section_title("Conciliacao Financeira WebPosto e Cruzamento de Indicios")
        summary_rows = []
        if wp:
            pct_wp = wp.get("pct_confirmado_webposto", wp.get("taxa_confirmacao_pct", 0))
            tot_wp = wp.get("ops_em_alerta_total", 0)
            div_qtd = wp.get("divergencias_webposto_qtd", wp.get("ops_com_divergencia_valor", 0))
            max_div = wp.get("max_divergencia_rs", 0)
            summary_rows.append(
                [
                    "Lastro WebPosto (Caixa)",
                    f"Confirmadas: {wp.get('ops_confirmadas_webposto', 0)}/{tot_wp} ({pct_wp}%) | "
                    f"Sem lastro: {wp.get('ops_sem_lastro_webposto', 0)} | "
                    f"Divergencias: {div_qtd}" + (f" (ate {_fmt_brl(max_div)})" if div_qtd else ""),
                ]
            )
        if conv:
            conv_score = conv.get("indice_convergencia_fraude", 0)
            conv_nivel = str(conv.get("nivel_convergencia") or "baixo").upper()
            bloq = "SIM (bloqueada ate conferencia)" if conv.get("bloqueia_whitelist_frota") else "Nao"
            summary_rows.append(
                [
                    "Convergencia de Indicios",
                    f"Indice: {conv_score}% (Nivel {conv_nivel}) | "
                    f"Indicios cruzados: {conv.get('qtd_indicios_cruzados', 0)} | "
                    f"Trava de frota: {bloq}",
                ]
            )
            flags = conv.get("indicios_cruzados") or conv.get("sinais_convergentes") or []
            if flags:
                summary_rows.append(["Indicios Cruzados", " ; ".join(str(f) for f in flags[:8])])
        if perf:
            frent_top = perf.get("frentista_mais_frequente") or perf.get("top_frentista_nome") or "-"
            frent_pct = perf.get("pct_frentista_mais_frequente") or perf.get("top_frentista_share_pct") or 0
            summary_rows.append(
                [
                    "Perfil Comportamental",
                    f"Ops historicas: {perf.get('total_ops_historico', perf.get('ops_total_historico', '-'))} | "
                    f"Frentista principal: {frent_top} ({frent_pct}%) | "
                    f"Postos visitados: {perf.get('postos_distintos', '-')}",
                ]
            )
        pdf.table(["Dimensao Analisada", "Diagnostico Objetivo"], summary_rows, [150.0, CONTENT_W - 150.0], font_size=8.0)

    # Regras disparadas + Alertas vinculados
    alerts = case_detail.get("alertas") or []
    if alerts:
        pdf.section_title(f"Ocorrencias e Regras Disparadas ({len(alerts)} alertas)")
        al_rows = []
        for a in alerts[:25]:
            rc = str(a.get("rule_code") or "")
            al_rows.append(
                [
                    f"#{a.get('id', '')}",
                    str(a.get("data_referencia") or "-"),
                    RULE_PT.get(rc, rc),
                    f"{str(a.get('severity') or '').upper()} ({a.get('risk_score', 0)})",
                    str(a.get("summary") or "")[:160],
                ]
            )
        pdf.table(
            ["ID", "Data", "Regra", "Sev/Score", "Resumo da Ocorrencia"],
            al_rows,
            [36.0, 56.0, 118.0, 68.0, CONTENT_W - 278.0],
            font_size=7.4,
        )

    # Cronologia de operacoes relevantes (para conferencia CFTV)
    ops = case_detail.get("operacoes_amostra") or []
    if ops:
        pdf.section_title(f"Cronologia de Operacoes Relevantes para CFTV ({min(len(ops), 35)} de {len(ops)})")
        op_rows = []
        for o in ops[:35]:
            wp_flag = o.get("webposto_confirmado")
            wp_txt = "WebPosto OK" if wp_flag == 1 else ("SEM LASTRO" if wp_flag == 0 else "Nao sync")
            if o.get("webposto_divergencia_rs") and abs(float(o.get("webposto_divergencia_rs") or 0)) >= 0.5:
                wp_txt = f"DIV {_fmt_brl(o.get('webposto_divergencia_rs'))}"
            op_rows.append(
                [
                    str(o.get("data_hora") or "-"),
                    str(o.get("id_posto") or "-"),
                    str(o.get("id_operacao") or "-"),
                    str(o.get("produto") or "-")[:20],
                    _fmt_num(o.get("litros"), 1),
                    _fmt_brl(o.get("total")),
                    _fmt_brl(o.get("desconto")),
                    f"{str(o.get('nome_frentista') or '-')[:16]} | {wp_txt}",
                ]
            )
        pdf.table(
            ["Data / Hora", "Posto", "ID Op", "Produto", "Litros", "Total", "Desconto", "Frentista / Lastro"],
            op_rows,
            [80.0, 32.0, 52.0, 82.0, 36.0, 58.0, 54.0, CONTENT_W - 394.0],
            font_size=7.2,
            right_align_cols={4, 5, 6},
        )

    pdf.signature_block()
    return pdf.to_bytes()


def build_attendant_network_dossier_pdf(
    network_detail: dict[str, Any],
    *,
    generated_by: str = "Auditoria Rede Lisboa",
) -> bytes:
    """Gera o Dossie Forense completo em PDF de uma Rede do Frentista (Conluio)."""
    att_key = str(network_detail.get("attendant_key") or "rede")
    protocol = _make_protocol("REDE", att_key)
    nome_frent = str(network_detail.get("nome_frentista") or "Frentista")
    cpf_mask = str(network_detail.get("frentista_mascarado") or "***.***.***-**")
    posto_id = network_detail.get("id_posto_principal")
    posto_nome = network_detail.get("posto_nome") or (f"Posto {posto_id}" if posto_id else "-")
    now_str = datetime.now().strftime("%d/%m/%Y %H:%M")

    pdf = _SimplePDFDoc(header_title=f"Rede do Frentista: {nome_frent[:36]}", protocol=protocol)
    pdf.draw_banner(
        title="DOSSIE FORENSE - REDE DO FRENTISTA",
        subtitle=f"Operador: {nome_frent} ({cpf_mask})  |  Posto Principal: {posto_id or '-'} - {posto_nome}",
        meta_left=f"Chave Rede: {att_key}  |  Frentistas ativos no posto: {network_detail.get('frentistas_ativos_no_posto', '-')}",
        meta_right=f"Emitido em {now_str} por {generated_by}",
    )

    pdf.info_box(
        "GOVERNANCA & PRIVACIDADE (LGPD)",
        [
            "Este dossie mapeia multiplas contas de clientes com concentracao estatistica atipica sob o mesmo operador "
            "de pista. Utilize o roteiro de CFTV abaixo para confirmacao visual objetiva antes de qualquer medida disciplinar.",
        ],
        accent=AMBER,
        bg=AMBER_BG,
        title_color=AMBER,
    )

    desc_rede = float(network_detail.get("desconto_rede_concentrada_rs") or 0.0)
    contas_qtd = int(network_detail.get("contas_concentradas_qtd") or 0)
    risco = int(network_detail.get("indice_risco_rede") or 0)
    nivel = str(network_detail.get("nivel_risco") or "-").upper()
    rapid = int(network_detail.get("repeticoes_rapidas_10m") or 0)
    pct_virada = float(network_detail.get("pct_virada_turno") or 0.0)

    pdf.kpi_row(
        [
            ("DESCONTO NA REDE", _fmt_brl(desc_rede), f"Valor: {_fmt_brl(network_detail.get('valor_rede_concentrada_rs'))}", RED if desc_rede >= 150 else ORANGE),
            ("CONTAS CONCENTRADAS", _fmt_num(contas_qtd), f"Com alertas: {network_detail.get('contas_com_alerta_qtd', 0)}", ORANGE),
            ("INDICE DE RISCO REDE", f"{risco} / 100", f"Nivel: {nivel}", RED if risco >= 75 else AMBER),
            ("REPETICOES <10 MIN", _fmt_num(rapid), f"Virada de turno: {_fmt_num(pct_virada, 1)}%", NAVY),
        ]
    )

    # Parecer IA da rede (se ja gerado)
    parecer = network_detail.get("parecer_ia") or {}
    if parecer and (parecer.get("ai_verdict") or parecer.get("ai_summary")):
        v_key = str(parecer.get("ai_verdict") or "investigar")
        v_label, v_color, v_bg = VERDICT_PT.get(v_key, (v_key.upper(), RED, RED_BG))
        conf = parecer.get("ai_confidence") or 0
        ai_lines = []
        if parecer.get("ai_summary"):
            ai_lines.append(f"Sintese Investigativa: {parecer['ai_summary']}")
        if parecer.get("ai_pattern"):
            ai_lines.append(f"Padrao Operacional Identificado: {parecer['ai_pattern']}")
        top_acc = parecer.get("ai_top_accounts") or []
        if top_acc:
            ai_lines.append("Contas Prioritarias na Rede: " + " | ".join(str(x) for x in top_acc[:6]))
        pdf.info_box(
            f"PARECER IA DA REDE ({parecer.get('ai_model') or 'Gemini'}) - {v_label} | CONFIANCA {conf}%",
            ai_lines,
            accent=v_color,
            bg=v_bg,
            title_color=v_color,
        )

    # Roteiro CFTV (da IA ou gerado automaticamente das top operacoes)
    cftv_steps = list(parecer.get("ai_cftv_script") or [])
    if not cftv_steps:
        ops_raw = network_detail.get("operacoes_rede") or []
        seen_days: set[str] = set()
        for o in ops_raw:
            dh = str(o.get("data_hora") or "")
            day_hour = dh[:13]
            if day_hour and day_hour not in seen_days:
                seen_days.add(day_hour)
                cftv_steps.append(
                    f"Conferir cameras do Posto {o.get('id_posto')} em {dh} "
                    f"(Op #{o.get('id_operacao')} - {o.get('cliente_nome') or o.get('id_tx_pessoa')} - "
                    f"{o.get('produto')}, {_fmt_num(o.get('litros'), 1)} L, desc. {_fmt_brl(o.get('desconto'))})."
                )
            if len(cftv_steps) >= 6:
                break

    if cftv_steps:
        pdf.section_title("Roteiro Objetivo de Conferencia de Cameras (CFTV)")
        for idx, step in enumerate(cftv_steps[:10], start=1):
            pdf.paragraph(f"[  ] {idx}. {step}", font="R", size=8.6, color=BLACK, leading=12.5, indent=4.0)
        pdf.y += 4.0

    # Tabela de Contas Vinculadas
    contas = network_detail.get("contas_vinculadas") or []
    pdf.section_title(f"Contas Vinculadas ao Frentista ({len(contas)} contas)")
    c_rows = []
    for c in contas[:30]:
        c_rows.append(
            [
                f"{str(c.get('cliente_nome') or '-')[:26]} (ID {c.get('id_tx_pessoa')})",
                f"{c.get('ops_com_frentista', 0)} / {c.get('ops_totais_conta', 0)}",
                f"{_fmt_num(c.get('share_frentista_pct'), 1)}%",
                _fmt_brl(c.get("desconto_com_frentista_rs")),
                str(c.get("alertas_abertos", 0)),
                f"{c.get('primeiro_dia') or '-'} a {c.get('ultimo_dia') or '-'}",
            ]
        )
    pdf.table(
        ["Cliente / Conta", "Ops Frent/Tot", "Share", "Desc. Rede", "Alertas", "Periodo"],
        c_rows,
        [165.0, 62.0, 44.0, 64.0, 42.0, CONTENT_W - 377.0],
        font_size=7.6,
        right_align_cols={1, 2, 3, 4},
    )

    # Timeline de Operacoes da Rede
    ops = network_detail.get("operacoes_rede") or []
    if ops:
        pdf.section_title(f"Timeline de Operacoes da Rede ({min(len(ops), 35)} de {len(ops)})")
        op_rows = []
        for o in ops[:35]:
            op_rows.append(
                [
                    str(o.get("data_hora") or "-"),
                    str(o.get("id_posto") or "-"),
                    str(o.get("id_operacao") or "-"),
                    f"{str(o.get('cliente_nome') or '-')[:22]} ({o.get('id_tx_pessoa') or '-'})",
                    str(o.get("produto") or "-")[:18],
                    _fmt_num(o.get("litros"), 1),
                    _fmt_brl(o.get("total")),
                    _fmt_brl(o.get("desconto")),
                ]
            )
        pdf.table(
            ["Data / Hora", "Posto", "ID Op", "Conta / Cliente", "Produto", "Litros", "Total", "Desconto"],
            op_rows,
            [78.0, 30.0, 48.0, 128.0, 74.0, 36.0, 60.0, CONTENT_W - 454.0],
            font_size=7.2,
            right_align_cols={5, 6, 7},
        )

    pdf.signature_block()
    return pdf.to_bytes()
