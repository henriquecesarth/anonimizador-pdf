"""Motor de redação real, preservação de estilo/fonte original, reinserção e sanitização binária em PDF."""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache

import fitz

if hasattr(fitz, "TOOLS"):
    fitz.TOOLS.mupdf_display_errors(False)

from backend.models import ItemSubstituicao, TermoManual

_MIN_READABLE_FONTSIZE = 5.5
_ABSOLUTE_MIN_FONTSIZE = 4.0

_SUBSET_PREFIX_RE = re.compile(r"^[A-Z]{6}\+")
_STYLE_TOKENS: frozenset[str] = frozenset(
    {
        "bolditalic",
        "boldoblique",
        "bold",
        "italic",
        "oblique",
        "slant",
        "regular",
        "roman",
        "normal",
        "medium",
        "semibold",
        "demi",
        "black",
        "heavy",
        "light",
        "psmt",
        "mt",
        "ps",
        "std",
        "pro",
    }
)

_BASE14_EXACT_MAP: dict[str, str] = {
    "helv": "helv",
    "helvetica": "helv",
    "helveticaregular": "helv",
    "hebo": "hebo",
    "helveticabold": "hebo",
    "heit": "heit",
    "helveticaoblique": "heit",
    "helveticaitalic": "heit",
    "hebi": "hebi",
    "helveticaboldoblique": "hebi",
    "helveticabolditalic": "hebi",
    "tiro": "tiro",
    "timesroman": "tiro",
    "times": "tiro",
    "tibo": "tibo",
    "timesbold": "tibo",
    "tiit": "tiit",
    "timesitalic": "tiit",
    "tibi": "tibi",
    "timesbolditalic": "tibi",
    "cour": "cour",
    "courier": "cour",
    "cobo": "cobo",
    "courierbold": "cobo",
    "coit": "coit",
    "courieroblique": "coit",
    "courieritalic": "coit",
    "cobi": "cobi",
    "courierboldoblique": "cobi",
    "courierbolditalic": "cobi",
}


@dataclass(frozen=True)
class EstatisticasAplicacao:
    """Métricas técnicas da aplicação sem qualquer dado pessoal."""

    total_paginas: int
    total_pares_ativos: int
    total_redacoes_aplicadas: int


@dataclass(frozen=True)
class _EstiloTexto:
    fontsize: float
    color: tuple[float, float, float]
    raw_font_name: str
    flags: int
    fallback_base14: str


@dataclass(frozen=True)
class _FonteResolvida:
    alias: str
    fitz_font: fitz.Font | None
    fontbuffer: bytes | None
    fontfile: str | None
    is_base14: bool = False


@dataclass(frozen=True)
class _CharBox:
    ch: str
    x0: float
    y0: float
    x1: float
    y1: float

    @property
    def cx(self) -> float:
        return (self.x0 + self.x1) * 0.5

    @property
    def cy(self) -> float:
        return (self.y0 + self.y1) * 0.5


@dataclass(frozen=True)
class _PlanoInsercao:
    rect: fitz.Rect
    texto: str
    estilo: _EstiloTexto


def extrair_textos_paginas(pdf_bytes: bytes) -> list[str]:
    """Abre o PDF em memória e extrai o texto selecionável de cada página."""
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        return [page.get_text("text") or "" for page in doc]
    finally:
        doc.close()


def preparar_pares_substituicao(
    substituicoes: Sequence[ItemSubstituicao],
    termos_manuais: Sequence[TermoManual],
) -> list[tuple[str, str]]:
    """Consolida pares ativos ordenados pelo comprimento do termo original (decrescente)."""
    pares_map: dict[str, str] = {}

    for item in substituicoes:
        if not item.selecionado:
            continue
        sub = item.substituto.strip()
        if not sub:
            continue
        for variacao in item.variacoes:
            termo = variacao.strip()
            if not termo or termo == sub:
                continue
            pares_map[termo] = sub

    for manual in termos_manuais:
        termo = manual.termo.strip()
        sub = manual.substituto.strip()
        if not termo or not sub or termo == sub:
            continue
        pares_map[termo] = sub

    return sorted(pares_map.items(), key=lambda par: (-len(par[0]), par[0]))


def _srgb_int_to_rgb(color_int: int) -> tuple[float, float, float]:
    """Converte inteiro sRGB do PyMuPDF para tupla RGB normalizada (0.0..1.0)."""
    r = ((color_int >> 16) & 255) / 255.0
    g = ((color_int >> 8) & 255) / 255.0
    b = (color_int & 255) / 255.0
    return (r, g, b)


def _limpar_prefixo_subset(font_name: str) -> str:
    """Remove prefixo de subset PDF (ex.: ABCDEE+Garamond,Bold -> Garamond,Bold)."""
    return _SUBSET_PREFIX_RE.sub("", font_name).strip()


def _chave_fonte_exata(font_name: str) -> str:
    """Normaliza nome completo de fonte para comparação alfanumérica exata."""
    return re.sub(r"[^a-z0-9]+", "", _limpar_prefixo_subset(font_name).lower())


def _extrair_familia_e_estilo(font_name: str, flags: int = 0) -> tuple[str, bool, bool]:
    """Extrai chave de família e flags bold/italic a partir do nome e metadados."""
    limpo = _limpar_prefixo_subset(font_name).lower()
    is_bold = bool(flags & 16) or any(tok in limpo for tok in ("bold", "black", "heavy", "demi", "semibold"))
    is_italic = bool(flags & 2) or any(tok in limpo for tok in ("italic", "oblique", "slant"))

    tokens = re.split(r"[^a-z0-9]+", limpo)
    familia_tokens: list[str] = []
    for tok in tokens:
        if not tok:
            continue
        tok_sem_ps = re.sub(r"(?:psmt|mt|ps)$", "", tok)
        if not tok_sem_ps or tok_sem_ps in _STYLE_TOKENS:
            continue
        familia_tokens.append(tok_sem_ps)

    family_key = "".join(familia_tokens) or re.sub(r"[^a-z0-9]+", "", limpo)
    return family_key, is_bold, is_italic


def _mapear_fonte_base14(font_name: str, flags: int) -> str:
    """Mapeia família e estilo do span original para fonte Base-14 de último recurso."""
    lower = font_name.lower()
    is_bold = bool(flags & 16) or any(tok in lower for tok in ("bold", "black", "heavy", "demi", "medi"))
    is_italic = bool(flags & 2) or any(tok in lower for tok in ("italic", "oblique", "slant"))
    is_mono = bool(flags & 8) or any(tok in lower for tok in ("cour", "mono", "consol", "typewriter"))
    is_serif = bool(flags & 4) or any(
        tok in lower for tok in ("times", "serif", "georgia", "garamond", "cambria", "palatino")
    )

    if is_mono:
        if is_bold and is_italic:
            return "cobi"
        if is_bold:
            return "cobo"
        if is_italic:
            return "coit"
        return "cour"

    if is_serif:
        if is_bold and is_italic:
            return "tibi"
        if is_bold:
            return "tibo"
        if is_italic:
            return "tiit"
        return "tiro"

    if is_bold and is_italic:
        return "hebi"
    if is_bold:
        return "hebo"
    if is_italic:
        return "heit"
    return "helv"


def _suporta_todos_glifos(font_obj: fitz.Font, texto: str) -> bool:
    """Verifica se a fonte contém glifo válido para todos os caracteres não-espaço do texto."""
    return all(ch.isspace() or bool(font_obj.has_glyph(ord(ch))) for ch in texto)


@lru_cache(maxsize=64)
def _carregar_fonte_sistema(path: str) -> fitz.Font | None:
    """Carrega objeto fitz.Font de um arquivo de fonte do sistema operacional."""
    try:
        return fitz.Font(fontfile=path)
    except Exception:
        return None


@lru_cache(maxsize=1)
def _obter_indice_fontes_sistema() -> tuple[
    dict[str, list[str]],
    dict[tuple[str, bool, bool], list[str]],
    dict[str, list[str]],
]:
    """Indexa fontes TrueType/OpenType instaladas no SO de forma leve e cacheada."""
    by_exact: dict[str, list[str]] = {}
    by_family_style: dict[tuple[str, bool, bool], list[str]] = {}
    by_family: dict[str, list[str]] = {}

    def _registrar(nome_referencia: str, path: str) -> None:
        exact = _chave_fonte_exata(nome_referencia)
        if exact:
            by_exact.setdefault(exact, []).append(path)
        fam, bold, italic = _extrair_familia_e_estilo(nome_referencia, 0)
        if fam:
            by_family_style.setdefault((fam, bold, italic), []).append(path)
            by_family.setdefault(fam, []).append(path)

    if sys.platform == "win32":
        import winreg  # noqa: PLC0415

        windir_fonts = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts")
        for root in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            try:
                with winreg.OpenKey(root, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts") as key:
                    idx = 0
                    while True:
                        try:
                            raw_name, raw_val, _ = winreg.EnumValue(key, idx)
                            idx += 1
                            if not isinstance(raw_val, str) or not raw_val.lower().endswith((".ttf", ".otf")):
                                continue
                            path = raw_val if os.path.isabs(raw_val) else os.path.join(windir_fonts, raw_val)
                            if not os.path.isfile(path):
                                continue
                            clean_name = re.sub(r"\s*\((?:TrueType|OpenType)\)\s*$", "", raw_name, flags=re.I).strip()
                            for parte in clean_name.split("&"):
                                parte_limpa = parte.strip()
                                if parte_limpa:
                                    _registrar(parte_limpa, path)
                        except OSError:
                            break
            except OSError:
                continue
    else:
        font_dirs = [
            "/usr/share/fonts",
            "/usr/local/share/fonts",
            os.path.expanduser("~/.local/share/fonts"),
            "/System/Library/Fonts",
            "/Library/Fonts",
        ]
        for base_dir in font_dirs:
            if not os.path.isdir(base_dir):
                continue
            for root_dir, _dirs, files in os.walk(base_dir):
                for fname in files:
                    if not fname.lower().endswith((".ttf", ".otf")):
                        continue
                    stem = os.path.splitext(fname)[0]
                    _registrar(stem, os.path.join(root_dir, fname))

    return by_exact, by_family_style, by_family


class _CatalogoFontesDocumento:
    """Catálogo de fontes embarcadas no PDF enviado com fallback para fontes do SO."""

    def __init__(self, doc: fitz.Document) -> None:
        self._emb_by_exact: dict[str, list[_FonteResolvida]] = {}
        self._emb_by_family_style: dict[tuple[str, bool, bool], list[_FonteResolvida]] = {}
        self._emb_by_family: dict[str, list[_FonteResolvida]] = {}
        self._sys_cache: dict[str, _FonteResolvida] = {}
        self._sys_counter = 0

        vistos_xref: set[int] = set()
        for page in doc:
            for font_info in page.get_fonts(full=True):
                xref = int(font_info[0])
                if xref <= 0 or xref in vistos_xref:
                    continue
                vistos_xref.add(xref)

                basefont = str(font_info[3] or "")
                try:
                    bname, fext, _fsub, buf = doc.extract_font(xref)
                except Exception:
                    continue
                if not buf or fext == "n/a":
                    continue
                buf_bytes = bytes(buf)
                try:
                    fitz_font = fitz.Font(fontbuffer=buf_bytes)
                except Exception:
                    continue

                resolvida = _FonteResolvida(
                    alias=f"FEmb{xref}",
                    fitz_font=fitz_font,
                    fontbuffer=buf_bytes,
                    fontfile=None,
                    is_base14=False,
                )

                nomes_chave = [basefont, str(bname or ""), str(fitz_font.name or "")]
                for nome in nomes_chave:
                    exact = _chave_fonte_exata(nome)
                    if exact:
                        self._registrar_unica(self._emb_by_exact, exact, resolvida)
                    fam, bold, italic = _extrair_familia_e_estilo(nome, 0)
                    if fam:
                        self._registrar_unica(self._emb_by_family_style, (fam, bold, italic), resolvida)
                        self._registrar_unica(self._emb_by_family, fam, resolvida)

                fam_f = _extrair_familia_e_estilo(str(fitz_font.name or basefont), 0)[0]
                if fam_f:
                    self._registrar_unica(
                        self._emb_by_family_style,
                        (fam_f, bool(fitz_font.is_bold), bool(fitz_font.is_italic)),
                        resolvida,
                    )

    @staticmethod
    def _registrar_unica(mapa: dict, chave: object, item: _FonteResolvida) -> None:
        lista = mapa.setdefault(chave, [])
        if item not in lista:
            lista.append(item)

    def _sys_fonte_se_suporta(self, path: str, texto: str) -> _FonteResolvida | None:
        font_obj = _carregar_fonte_sistema(path)
        if font_obj is None or not _suporta_todos_glifos(font_obj, texto):
            return None
        cached = self._sys_cache.get(path)
        if cached is not None:
            return cached
        self._sys_counter += 1
        resolvida = _FonteResolvida(
            alias=f"FSys{self._sys_counter}",
            fitz_font=font_obj,
            fontbuffer=None,
            fontfile=path,
            is_base14=False,
        )
        self._sys_cache[path] = resolvida
        return resolvida

    def resolver_fonte(self, estilo: _EstiloTexto, texto: str) -> _FonteResolvida:
        """Resolve a melhor fonte preservando a do PDF original com cobertura de glifos."""
        exact_key = _chave_fonte_exata(estilo.raw_font_name)
        fam, bold, italic = _extrair_familia_e_estilo(estilo.raw_font_name, estilo.flags)

        # 1. Fonte embarcada no próprio PDF com família e estilo exatos
        candidatos_emb_exatos: list[_FonteResolvida] = []
        if exact_key:
            candidatos_emb_exatos.extend(self._emb_by_exact.get(exact_key, ()))
        if fam:
            candidatos_emb_exatos.extend(self._emb_by_family_style.get((fam, bold, italic), ()))
        for cand in candidatos_emb_exatos:
            if cand.fitz_font is not None and _suporta_todos_glifos(cand.fitz_font, texto):
                return cand

        # 2. Fonte Base-14 explícita do PDF (ex.: Helvetica-Bold, Times-Roman)
        base14_exata = _BASE14_EXACT_MAP.get(exact_key)
        if base14_exata is not None:
            return _FonteResolvida(
                alias=base14_exata,
                fitz_font=None,
                fontbuffer=None,
                fontfile=None,
                is_base14=True,
            )

        # 3. Fonte instalada no SO (mesma família e estilo) quando não embarcada ou subset incompleto
        sys_exact, sys_fam_style, _sys_fam = _obter_indice_fontes_sistema()
        caminhos_sys: list[str] = []
        if exact_key:
            caminhos_sys.extend(sys_exact.get(exact_key, ()))
        if fam:
            caminhos_sys.extend(sys_fam_style.get((fam, bold, italic), ()))
        for path in dict.fromkeys(caminhos_sys):
            resolvida_sys = self._sys_fonte_se_suporta(path, texto)
            if resolvida_sys is not None:
                return resolvida_sys

        # 4. Outra variante da mesma família embarcada no próprio PDF (ex.: Regular cobrindo glifos)
        if fam:
            for cand in self._emb_by_family.get(fam, ()):
                if cand.fitz_font is not None and _suporta_todos_glifos(cand.fitz_font, texto):
                    return cand

        # 5. Fallback seguro para Base-14 equivalente
        return _FonteResolvida(
            alias=estilo.fallback_base14,
            fitz_font=None,
            fontbuffer=None,
            fontfile=None,
            is_base14=True,
        )


def _coletar_spans_e_chars(page: fitz.Page) -> tuple[list[dict], list[_CharBox]]:
    """Extrai spans de estilo e caixas de caracteres da página intacta."""
    raw_dict = page.get_text("rawdict")
    spans: list[dict] = []
    chars: list[_CharBox] = []

    for block in raw_dict.get("blocks", []):
        if block.get("type", 0) != 0:
            continue
        for line in block.get("lines", []):
            for span in line.get("spans", []):
                spans.append(span)
                for ch_info in span.get("chars", []):
                    bbox = ch_info.get("bbox")
                    ch_val = ch_info.get("c", "")
                    if bbox and ch_val:
                        chars.append(
                            _CharBox(
                                ch=ch_val,
                                x0=float(bbox[0]),
                                y0=float(bbox[1]),
                                x1=float(bbox[2]),
                                y1=float(bbox[3]),
                            )
                        )
    return spans, chars


def _estimar_estilo_rect(rect: fitz.Rect, spans: Sequence[dict]) -> _EstiloTexto:
    """Estima fontsize, cor RGB, nome de fonte original e fallback Base-14 do span sobreposto."""
    melhor_span: dict | None = None
    melhor_area = 0.0

    for span in spans:
        bbox = span.get("bbox")
        if not bbox:
            continue
        inter = fitz.Rect(bbox) & rect
        if inter.is_empty:
            continue
        area = inter.get_area()
        if area > melhor_area:
            melhor_area = area
            melhor_span = span

    if melhor_span is None:
        return _EstiloTexto(
            fontsize=11.0,
            color=(0.0, 0.0, 0.0),
            raw_font_name="Helvetica",
            flags=0,
            fallback_base14="helv",
        )

    fontsize = max(_MIN_READABLE_FONTSIZE, float(melhor_span.get("size", 11.0)))
    color = _srgb_int_to_rgb(int(melhor_span.get("color", 0)))
    raw_font_name = str(melhor_span.get("font", "") or "Helvetica")
    flags = int(melhor_span.get("flags", 0))
    fallback_base14 = _mapear_fonte_base14(raw_font_name, flags)
    return _EstiloTexto(
        fontsize=fontsize,
        color=color,
        raw_font_name=raw_font_name,
        flags=flags,
        fallback_base14=fallback_base14,
    )


def _rects_colidem(a: fitz.Rect, b: fitz.Rect) -> bool:
    """Verifica se dois retângulos representam o mesmo trecho ou sobreposição substancial."""
    inter = a & b
    if inter.is_empty:
        return False
    min_area = min(a.get_area(), b.get_area())
    if min_area <= 0:
        return False
    return (inter.get_area() / min_area) >= 0.30


def _char_na_mesma_linha(char_box: _CharBox, rect: fitz.Rect) -> bool:
    """Retorna True se o caractere estiver alinhado verticalmente à mesma linha do rect."""
    overlap_y = min(char_box.y1, rect.y1) - max(char_box.y0, rect.y0)
    min_h = min(char_box.y1 - char_box.y0, rect.height)
    return min_h > 0 and (overlap_y / min_h) >= 0.35


def _respeita_fronteira_palavra(
    rect: fitz.Rect,
    termo: str,
    chars: Sequence[_CharBox],
    *,
    check_left: bool = True,
    check_right: bool = True,
) -> bool:
    """Evita matches parciais colados a caracteres alfanuméricos adjacentes."""
    if not termo:
        return False
    need_left = check_left and termo[0].isalnum()
    need_right = check_right and termo[-1].isalnum()
    if not need_left and not need_right:
        return True

    for cb in chars:
        if not cb.ch.isalnum():
            continue
        if not _char_na_mesma_linha(cb, rect):
            continue
        if need_left and cb.cx < rect.x0 and -0.8 <= (rect.x0 - cb.x1) <= 2.0:
            return False
        if need_right and cb.cx > rect.x1 and -0.8 <= (cb.x0 - rect.x1) <= 2.0:
            return False
    return True


def _consumir_ocorrencia_rects(
    candidatos: Sequence[fitz.Rect],
    start_idx: int,
    termo_norm: str,
    chars: Sequence[_CharBox],
    claimed_rects: Sequence[fitz.Rect],
) -> tuple[list[fitz.Rect], fitz.Rect, str, int] | None:
    """Agrupa 1 ou K rects consecutivos pertencentes a uma única ocorrência no PDF."""
    r0 = candidatos[start_idx]
    sup0 = " ".join(_extrair_texto_superficie_rect(r0, chars).split())

    if sup0 and len(sup0) < len(termo_norm) and termo_norm.casefold().startswith(sup0.casefold()):
        grupo_rects = [r0]
        partes = [sup0]
        j = start_idx + 1
        while j < len(candidatos):
            rj = candidatos[j]
            if any(_rects_colidem(rj, c) for c in claimed_rects):
                break
            supj = " ".join(_extrair_texto_superficie_rect(rj, chars).split())
            if not supj:
                break
            combinado = " ".join((*partes, supj)).strip()
            if combinado.casefold() == termo_norm.casefold():
                grupo_rects.append(rj)
                left_ok = _respeita_fronteira_palavra(
                    grupo_rects[0], termo_norm, chars, check_left=True, check_right=False
                )
                right_ok = _respeita_fronteira_palavra(
                    grupo_rects[-1], termo_norm, chars, check_left=False, check_right=True
                )
                if not (left_ok and right_ok):
                    return None
                rect_insercao = fitz.Rect(r0)
                tol_linha = max(2.5, r0.height * 0.35)
                for r in grupo_rects[1:]:
                    if abs(r.y0 - r0.y0) <= tol_linha and r.x0 >= rect_insercao.x0:
                        tem_texto_meio = any(
                            not cb.ch.isspace()
                            and _char_na_mesma_linha(cb, r0)
                            and rect_insercao.x1 < cb.cx < r.x0
                            for cb in chars
                        )
                        if not tem_texto_meio:
                            rect_insercao = rect_insercao | r
                return grupo_rects, rect_insercao, combinado, j + 1
            if not termo_norm.casefold().startswith(combinado.casefold()):
                break
            grupo_rects.append(rj)
            partes.append(supj)
            j += 1

    if sup0 and len(sup0) < int(len(termo_norm) * 0.85) and sup0.casefold() != termo_norm.casefold():
        return None
    if not _respeita_fronteira_palavra(r0, termo_norm, chars):
        return None
    return [r0], r0, (sup0 or termo_norm), start_idx + 1


def _extrair_texto_superficie_rect(rect: fitz.Rect, chars: Sequence[_CharBox]) -> str:
    """Reconstrói o texto original contido dentro de um rect a partir de rawdict."""
    tol_x = 0.6
    dentro = [
        cb
        for cb in chars
        if (rect.x0 - tol_x) <= cb.cx <= (rect.x1 + tol_x) and rect.y0 <= cb.cy <= rect.y1
    ]
    dentro.sort(key=lambda cb: cb.x0)
    return "".join(cb.ch for cb in dentro).strip()


def _aplicar_caixa_substituto(superficie_original: str, substituto_base: str) -> str:
    """Preserva caixa alta (ALL CAPS) quando o trecho original está todo em maiúsculas."""
    letras = [c for c in superficie_original if c.isalpha()]
    if letras and all(c.isupper() for c in letras):
        return substituto_base.upper()
    return substituto_base


def _calcular_limite_direito(
    rect: fitz.Rect,
    page_rect: fitz.Rect,
    chars: Sequence[_CharBox],
    claimed_rects: Sequence[fitz.Rect],
) -> float:
    """Calcula até onde o textbox pode expandir à direita sem invadir texto vizinho."""
    margem_dir = page_rect.x1 - 12.0
    proximo_x0 = margem_dir

    for cb in chars:
        if cb.ch.isspace():
            continue
        if not _char_na_mesma_linha(cb, rect):
            continue
        if cb.cx <= rect.x1:
            continue
        dentro_de_redacao = any(
            (r.x0 - 0.6) <= cb.cx <= (r.x1 + 0.6) and r.y0 <= cb.cy <= r.y1 for r in claimed_rects
        )
        if dentro_de_redacao:
            continue
        if cb.x0 < proximo_x0:
            proximo_x0 = cb.x0 - 1.5

    return max(rect.x1 + 2.0, min(margem_dir, proximo_x0))


def _inserir_texto_ajustado(
    page: fitz.Page,
    rect: fitz.Rect,
    texto: str,
    estilo: _EstiloTexto,
    safe_max_x1: float,
    *,
    fontname: str,
    fitz_font: fitz.Font | None = None,
) -> None:
    """Insere texto substituto via insert_textbox garantindo retorno >= 0."""
    page_rect = page.rect
    base_fs = estilo.fontsize

    fator_linha = 1.45
    if fitz_font is not None:
        span_metrico = float(fitz_font.ascender - fitz_font.descender)
        if span_metrico > 0:
            fator_linha = max(1.45, span_metrico + 0.25)

    # Mantém base_y0 == rect.y0 para preservar exatamente a linha de base original
    base_y0 = max(page_rect.y0 + 1.0, rect.y0)
    base_x0 = max(page_rect.x0 + 1.0, rect.x0)

    tentativas: list[tuple[fitz.Rect, float, float]] = [
        (
            fitz.Rect(
                base_x0,
                base_y0,
                min(page_rect.x1 - 8.0, rect.x1 + 2.0),
                min(page_rect.y1 - 1.0, max(rect.y1 + 2.0, base_y0 + base_fs * fator_linha)),
            ),
            base_fs,
            1.0,
        ),
        (
            fitz.Rect(
                base_x0,
                base_y0,
                safe_max_x1,
                min(page_rect.y1 - 1.0, max(rect.y1 + 2.0, base_y0 + base_fs * fator_linha)),
            ),
            base_fs,
            1.0,
        ),
    ]

    # Fase A: tenta encaixe em linha única reduzindo fontsize até o limite legível (5.5pt)
    fs = base_fs - 0.5
    while fs >= _MIN_READABLE_FONTSIZE:
        fs_r = round(fs, 2)
        single_y1 = min(page_rect.y1 - 1.0, base_y0 + max(rect.height + 2.0, fs_r * fator_linha))
        tentativas.append((fitz.Rect(base_x0, base_y0, safe_max_x1, single_y1), fs_r, 1.0))
        fs -= 0.5

    # Fase B: permite quebra controlada em múltiplas linhas se 1 linha não comportar o substituto
    fs_multi = min(base_fs, max(8.5, base_fs * 0.85))
    extra_v = base_fs * (fator_linha + 0.2)
    while fs_multi >= _MIN_READABLE_FONTSIZE:
        fs_r = round(fs_multi, 2)
        box_multi = fitz.Rect(
            base_x0,
            base_y0,
            safe_max_x1,
            min(page_rect.y1 - 1.0, rect.y1 + extra_v),
        )
        tentativas.append((box_multi, fs_r, 1.0))
        fs_multi -= 0.5
        extra_v += fs_r * 1.2

    # Fase C: fallback final de segurança para textos muito longos em caixas estreitas
    fs_fallback = _MIN_READABLE_FONTSIZE
    while fs_fallback >= _ABSOLUTE_MIN_FONTSIZE:
        box_fallback = fitz.Rect(
            base_x0,
            base_y0,
            max(safe_max_x1, min(page_rect.x1 - 8.0, rect.x1 + 160.0)),
            min(page_rect.y1 - 1.0, rect.y1 + 48.0),
        )
        tentativas.append((box_fallback, round(fs_fallback, 2), 0.95))
        fs_fallback -= 0.5

    for box, fs_try, lh_try in tentativas:
        if box.width <= 1.0 or box.height <= 1.0:
            continue
        rc = page.insert_textbox(
            box,
            texto,
            fontsize=fs_try,
            fontname=fontname,
            color=estilo.color,
            lineheight=lh_try,
            align=fitz.TEXT_ALIGN_LEFT,
        )
        if rc >= 0:
            return

    raise RuntimeError("Falha ao encaixar texto substituto via insert_textbox mesmo após redução de fonte.")


def _sanitizar_toc(doc: fitz.Document, pares: Sequence[tuple[str, str]]) -> None:
    """Substitui termos originais em títulos de marcadores/sumário do PDF, se existirem."""
    toc = doc.get_toc()
    if not toc:
        return
    alterado = False
    novo_toc = []
    for item in toc:
        level, title, page_num = item[0], item[1], item[2]
        novo_title = title
        for termo, sub in pares:
            if termo.casefold() in novo_title.casefold():
                idx = novo_title.casefold().find(termo.casefold())
                while idx != -1:
                    trecho = novo_title[idx : idx + len(termo)]
                    rep = _aplicar_caixa_substituto(trecho, sub)
                    novo_title = novo_title[:idx] + rep + novo_title[idx + len(termo) :]
                    idx = novo_title.casefold().find(termo.casefold(), idx + len(rep))
                alterado = True
        novo_toc.append([level, novo_title, page_num, *item[3:]])
    if alterado:
        doc.set_toc(novo_toc)


def aplicar_substituicoes_pdf(
    pdf_bytes: bytes,
    substituicoes: Sequence[ItemSubstituicao],
    termos_manuais: Sequence[TermoManual] = (),
) -> tuple[bytes, EstatisticasAplicacao]:
    """Aplica redação real, reinserção na mesma fonte e sanitização binária completa no PDF."""
    pares = preparar_pares_substituicao(substituicoes, termos_manuais)
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    total_redacoes = 0

    try:
        total_paginas = len(doc)
        if pares:
            catalogo_fontes = _CatalogoFontesDocumento(doc)

            for page in doc:
                spans, chars = _coletar_spans_e_chars(page)
                claimed_rects: list[fitz.Rect] = []
                redacoes_pagina: list[fitz.Rect] = []
                planos_insercao: list[_PlanoInsercao] = []

                for termo_original, substituto_base in pares:
                    candidatos = page.search_for(termo_original)
                    if not candidatos:
                        continue

                    termo_norm = " ".join(termo_original.split())
                    i = 0
                    while i < len(candidatos):
                        rect = candidatos[i]
                        if any(_rects_colidem(rect, c) for c in claimed_rects):
                            i += 1
                            continue

                        consumido = _consumir_ocorrencia_rects(
                            candidatos, i, termo_norm, chars, claimed_rects
                        )
                        if consumido is None:
                            i += 1
                            continue

                        grupo_rects, rect_insercao, superficie_comb, next_i = consumido
                        estilo = _estimar_estilo_rect(grupo_rects[0], spans)
                        texto_final = _aplicar_caixa_substituto(superficie_comb, substituto_base)
                        claimed_rects.extend(grupo_rects)
                        redacoes_pagina.extend(grupo_rects)
                        planos_insercao.append(
                            _PlanoInsercao(rect=rect_insercao, texto=texto_final, estilo=estilo)
                        )
                        i = next_i

                if redacoes_pagina:
                    for rect in redacoes_pagina:
                        page.add_redact_annot(rect, text="", fill=(1.0, 1.0, 1.0))
                    page.apply_redactions(images=fitz.PDF_REDACT_IMAGE_NONE)
                    total_redacoes += len(redacoes_pagina)

                    fontes_registradas_pagina: set[str] = set()
                    for plano in planos_insercao:
                        safe_max_x1 = _calcular_limite_direito(
                            plano.rect, page.rect, chars, claimed_rects
                        )
                        fonte_resolvida = catalogo_fontes.resolver_fonte(plano.estilo, plano.texto)
                        try:
                            if not fonte_resolvida.is_base14 and fonte_resolvida.alias not in fontes_registradas_pagina:
                                page.insert_font(
                                    fontname=fonte_resolvida.alias,
                                    fontbuffer=fonte_resolvida.fontbuffer,
                                    fontfile=fonte_resolvida.fontfile,
                                )
                                fontes_registradas_pagina.add(fonte_resolvida.alias)

                            _inserir_texto_ajustado(
                                page=page,
                                rect=plano.rect,
                                texto=plano.texto,
                                estilo=plano.estilo,
                                safe_max_x1=safe_max_x1,
                                fontname=fonte_resolvida.alias,
                                fitz_font=fonte_resolvida.fitz_font,
                            )
                        except Exception:
                            _inserir_texto_ajustado(
                                page=page,
                                rect=plano.rect,
                                texto=plano.texto,
                                estilo=plano.estilo,
                                safe_max_x1=safe_max_x1,
                                fontname=plano.estilo.fallback_base14,
                                fitz_font=None,
                            )

            _sanitizar_toc(doc, pares)

        # Sanitização completa de metadados e objetos órfãos
        doc.set_metadata({})
        try:
            doc.del_xml_metadata()
        except Exception:
            pass

        pdf_sanitizado = doc.tobytes(garbage=4, deflate=True, clean=True)
        stats = EstatisticasAplicacao(
            total_paginas=total_paginas,
            total_pares_ativos=len(pares),
            total_redacoes_aplicadas=total_redacoes,
        )
        return pdf_sanitizado, stats
    finally:
        doc.close()
