"""Testes do motor de redação real, preservação de estilo, encaixe e sanitização binária."""

from __future__ import annotations

import fitz

from backend.models import ItemSubstituicao, TermoManual
from backend.pdf_engine import aplicar_substituicoes_pdf, preparar_pares_substituicao
from tests.conftest import criar_pdf_sintetico


def _contem_termo_em_bytes_ou_objetos(pdf_bytes: bytes, termo: str) -> bool:
    """Verifica ausência do termo no binário bruto, descomprimido e objetos internos xref."""
    variantes_bytes = [
        termo.encode("utf-8"),
        termo.encode("latin-1", errors="ignore"),
        termo.encode("utf-16be"),
    ]
    for vb in variantes_bytes:
        if vb and vb in pdf_bytes:
            return True

    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        uncompressed = doc.tobytes(deflate=False)
        for vb in variantes_bytes:
            if vb and vb in uncompressed:
                return True

        for xref in range(1, doc.xref_length()):
            obj_str = doc.xref_object(xref, compressed=False)
            if termo in obj_str:
                return True
            if doc.xref_is_stream(xref):
                stream_bytes = doc.xref_stream(xref) or b""
                for vb in variantes_bytes:
                    if vb and vb in stream_bytes:
                        return True
    finally:
        doc.close()
    return False


def test_ordenacao_pares_mais_longo_primeiro() -> None:
    pares = preparar_pares_substituicao(
        [
            ItemSubstituicao(id="grp_1", variacoes=["Fulano", "Fulano de Tal"], substituto="Ciclano"),
            ItemSubstituicao(id="grp_2", variacoes=["Ignorado"], substituto=""),
            ItemSubstituicao(id="grp_3", variacoes=["Igual"], substituto="Igual"),
            ItemSubstituicao(
                id="grp_4",
                variacoes=["Desmarcado"],
                substituto="Nome 2",
                selecionado=False,
            ),
        ],
        [TermoManual(termo="Fulano de Tal", substituto="Ciclano Pereira")],
    )
    assert pares[0][0] == "Fulano de Tal"
    assert pares[0][1] == "Ciclano Pereira"
    assert pares[1] == ("Fulano", "Ciclano")
    assert len(pares) == 2


def test_redacao_real_estilo_caixa_encaixe_e_sanitizacao_binaria() -> None:
    xmp_sintetico = (
        '<?xpacket begin="" id="W5M0MpCehiIhzreSzNTczkc9d"?>'
        '<x:xmpmeta xmlns:x="adobe:ns:meta/">'
        '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/">'
        "<dc:title><rdf:Alt><rdf:li xml:lang='x-default'>Dossiê Fulano de Tal</rdf:li></rdf:Alt></dc:title>"
        "</rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end=\"w\"?>"
    )
    pdf_original = criar_pdf_sintetico(
        [
            [
                {
                    "x": 50,
                    "y": 80,
                    "text": "PROCESSO DE FULANO DE TAL",
                    "fontsize": 16,
                    "fontname": "hebo",
                    "color": (0.1, 0.2, 0.6),
                },
                {
                    "x": 50,
                    "y": 130,
                    "text": "O requerente Fulano de Tal assinou este termo.",
                    "fontsize": 11,
                    "fontname": "helv",
                },
                {
                    "x": 50,
                    "y": 160,
                    "text": "Registro abreviado: Fulano atuou com Beltrano.",
                    "fontsize": 11,
                    "fontname": "helv",
                },
                {
                    "x": 50,
                    "y": 190,
                    "text": "Analista responsavel: Ana.",
                    "fontsize": 11,
                    "fontname": "helv",
                },
                {
                    "x": 50,
                    "y": 220,
                    "text": "Trecho sem alteracao: ManterOriginal.",
                    "fontsize": 11,
                    "fontname": "helv",
                },
            ]
        ],
        metadata={
            "author": "Fulano de Tal",
            "title": "Processo de Fulano de Tal",
            "subject": "Dados de Fulano de Tal",
            "keywords": "Fulano de Tal, Beltrano",
        },
        xmp_xml=xmp_sintetico,
        toc=[[1, "Capítulo de Fulano de Tal", 1]],
    )

    substituto_longo = "Ciclano Pereira dos Santos Junior da Fonseca Oliveira"
    pdf_final, stats = aplicar_substituicoes_pdf(
        pdf_original,
        substituicoes=[
            ItemSubstituicao(
                id="grp_001",
                variacoes=["Fulano de Tal", "FULANO DE TAL"],
                substituto="Ciclano Pereira",
            ),
            ItemSubstituicao(id="grp_002", variacoes=["Fulano"], substituto="Marcos"),
            ItemSubstituicao(id="grp_003", variacoes=["Beltrano"], substituto=substituto_longo),
            ItemSubstituicao(id="grp_004", variacoes=["ManterOriginal"], substituto=""),
        ],
        termos_manuais=[
            TermoManual(termo="Ana", substituto="Bia"),
        ],
    )

    assert stats.total_paginas == 1
    assert stats.total_pares_ativos == 5
    assert stats.total_redacoes_aplicadas >= 5

    doc_final = fitz.open(stream=pdf_final, filetype="pdf")
    try:
        texto_final = doc_final[0].get_text("text")
        # Originais substituídos não podem aparecer na extração
        assert "Fulano" not in texto_final
        assert "FULANO" not in texto_final
        assert "Beltrano" not in texto_final

        # Substitutos devem estar presentes e completos (sem falha silenciosa de insert_textbox)
        assert "CICLANO PEREIRA" in texto_final
        assert "Ciclano Pereira" in texto_final
        assert "Marcos" in texto_final
        # Verifica texto substituto longo (podendo ter sofrido quebra de linha dentro do textbox)
        texto_compactado = " ".join(texto_final.split())
        assert substituto_longo in texto_compactado

        # Fronteira de palavra: "Analista" preservado e "Ana" substituída por "Bia"
        texto_ordenado = " ".join(doc_final[0].get_text("text", sort=True).split())
        assert "Analista responsavel: Bia" in texto_ordenado
        assert "Ana." not in texto_ordenado
        # Item com substituto vazio preservado
        assert "ManterOriginal" in texto_final

        # Metadados padrão e XMP removidos
        meta_final = doc_final.metadata or {}
        assert not meta_final.get("author")
        assert not meta_final.get("title")
        assert not meta_final.get("subject")
        assert not meta_final.get("keywords")
        assert doc_final.get_xml_metadata() == ""

        # Preservação aproximada de estilo do título (negrito e fonte maior que corpo)
        spans_titulo = [
            s
            for b in doc_final[0].get_text("dict")["blocks"]
            for line in b.get("lines", [])
            for s in line.get("spans", [])
            if "CICLANO PEREIRA" in s.get("text", "")
        ]
        assert spans_titulo
        assert spans_titulo[0]["size"] >= 14.0
        assert "bold" in spans_titulo[0]["font"].lower()
    finally:
        doc_final.close()

    # Nenhum termo original substituído pode sobrar no binário descomprimido/metadados
    for termo_removido in ("Fulano de Tal", "FULANO DE TAL", "Fulano", "Beltrano"):
        assert not _contem_termo_em_bytes_ou_objetos(pdf_final, termo_removido)


def test_sanitizacao_pdf_sem_xmp_previo() -> None:
    pdf_sem_xmp = criar_pdf_sintetico(
        [[{"x": 50, "y": 80, "text": "Nome: Fulano de Tal", "fontsize": 11}]],
        metadata={"author": "Autor Fictício"},
        xmp_xml=None,
    )
    pdf_final, _ = aplicar_substituicoes_pdf(
        pdf_sem_xmp,
        substituicoes=[ItemSubstituicao(id="grp_1", variacoes=["Fulano de Tal"], substituto="Ciclano")],
    )
    doc = fitz.open(stream=pdf_final, filetype="pdf")
    try:
        assert "Fulano" not in doc[0].get_text("text")
        assert "Ciclano" in doc[0].get_text("text")
        assert not (doc.metadata or {}).get("author")
        assert doc.get_xml_metadata() == ""
    finally:
        doc.close()


def test_preservacao_mesma_fonte_embarcada_e_fallback_subset() -> None:
    from pathlib import Path

    candidatos_ttf = [
        (Path(r"C:\Windows\Fonts\georgia.ttf"), "georgia"),
        (Path("/System/Library/Fonts/Supplemental/Georgia.ttf"), "georgia"),
        (Path("/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf"), "dejavu"),
    ]
    font_buf = None
    expected_token = "droid"
    for caminho, token in candidatos_ttf:
        if caminho.is_file():
            font_buf = caminho.read_bytes()
            expected_token = token
            break
    if font_buf is None:
        font_buf = bytes(fitz.Font("cjk").buffer)

    doc_orig = fitz.open()
    try:
        page = doc_orig.new_page(width=595, height=842)
        page.insert_font(fontname="CustomDocFont", fontbuffer=font_buf)
        page.insert_text(
            fitz.Point(50, 100),
            "Requerente: FULANO DE TAL",
            fontsize=13.0,
            fontname="CustomDocFont",
        )
        doc_orig.subset_fonts()
        pdf_subset = doc_orig.tobytes(garbage=4, deflate=True)
    finally:
        doc_orig.close()

    # Caso 1: todas as letras do substituto existem no subset embarcado -> preserva a mesma fonte embarcada
    pdf_mesma_fonte, _ = aplicar_substituicoes_pdf(
        pdf_subset,
        substituicoes=[ItemSubstituicao(id="grp_1", variacoes=["FULANO DE TAL"], substituto="TAL DE FULANO")],
    )
    doc_1 = fitz.open(stream=pdf_mesma_fonte, filetype="pdf")
    try:
        texto_1 = " ".join(doc_1[0].get_text("text").split())
        assert "FULANO DE TAL" not in texto_1
        assert "TAL DE FULANO" in texto_1
        spans_1 = [
            s
            for b in doc_1[0].get_text("dict")["blocks"]
            if b.get("type", 0) == 0
            for ln in b["lines"]
            for s in ln["spans"]
            if "TAL DE FULANO" in " ".join(s["text"].split())
        ]
        assert spans_1
        assert expected_token in spans_1[0]["font"].lower()
        assert "helvetica" not in spans_1[0]["font"].lower()
        assert spans_1[0]["size"] >= 12.0
    finally:
        doc_1.close()
    assert not _contem_termo_em_bytes_ou_objetos(pdf_mesma_fonte, "FULANO DE TAL")

    # Caso 2: substituto contém letras ausentes no subset (K, B, Z) -> resolve fonte completa sem corromper texto
    pdf_fallback, _ = aplicar_substituicoes_pdf(
        pdf_subset,
        substituicoes=[ItemSubstituicao(id="grp_1", variacoes=["FULANO DE TAL"], substituto="KLEBER ZANETTI")],
    )
    doc_2 = fitz.open(stream=pdf_fallback, filetype="pdf")
    try:
        texto_2 = " ".join(doc_2[0].get_text("text").split())
        assert "FULANO DE TAL" not in texto_2
        assert "KLEBER ZANETTI" in texto_2
    finally:
        doc_2.close()


def test_substituicao_nome_quebrado_em_multiplos_rects_sem_duplicar() -> None:
    pdf_bytes = criar_pdf_sintetico(
        [
            [
                {"x": 380, "y": 100, "text": "Precedente, Rel. Min.", "fontsize": 11},
                {"x": 495, "y": 100, "text": "Carlos", "fontsize": 11},
                {"x": 540, "y": 100, "text": "Alberto", "fontsize": 11},
                {"x": 50, "y": 118, "text": "Menezes, Quarta Turma.", "fontsize": 11},
            ]
        ]
    )

    doc_check = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        assert len(doc_check[0].search_for("Carlos Alberto Menezes")) == 3
    finally:
        doc_check.close()

    pdf_final, stats = aplicar_substituicoes_pdf(
        pdf_bytes,
        substituicoes=[
            ItemSubstituicao(
                id="grp_001",
                variacoes=["Carlos Alberto Menezes"],
                substituto="Henrique Vasconcelos",
            )
        ],
    )
    assert stats.total_redacoes_aplicadas == 3

    doc_final = fitz.open(stream=pdf_final, filetype="pdf")
    try:
        texto = " ".join(doc_final[0].get_text("text").split())
        assert "Carlos" not in texto
        assert "Alberto" not in texto
        assert "Menezes" not in texto
        assert texto.count("Henrique Vasconcelos") == 1
    finally:
        doc_final.close()

    for removido in ("Carlos", "Alberto", "Menezes"):
        assert not _contem_termo_em_bytes_ou_objetos(pdf_final, removido)


def test_substituicao_automatica_nome_numerado_e_itens_desmarcados() -> None:
    pdf_original = criar_pdf_sintetico(
        [
            [
                {"x": 50, "y": 80, "text": "PARTE: FULANO DE TAL", "fontsize": 12},
                {"x": 50, "y": 110, "text": "Assinado por Fulano de Tal e Beltrano de Souza.", "fontsize": 11},
                {"x": 50, "y": 140, "text": "Testemunha: Ciclano Pereira.", "fontsize": 11},
            ]
        ]
    )

    pdf_final, stats = aplicar_substituicoes_pdf(
        pdf_original,
        substituicoes=[
            ItemSubstituicao(
                id="grp_001",
                variacoes=["Fulano de Tal", "FULANO DE TAL"],
                substituto="Nome 1",
                selecionado=True,
            ),
            ItemSubstituicao(
                id="grp_002",
                variacoes=["Beltrano de Souza"],
                substituto="Nome 2",
                selecionado=False,
            ),
            ItemSubstituicao(
                id="grp_003",
                variacoes=["Ciclano Pereira"],
                substituto="Nome 2",
                selecionado=True,
            ),
        ],
    )

    assert stats.total_pares_ativos == 3
    doc_final = fitz.open(stream=pdf_final, filetype="pdf")
    try:
        texto = " ".join(doc_final[0].get_text("text").split())
        assert "FULANO DE TAL" not in texto
        assert "Fulano de Tal" not in texto
        assert "Ciclano Pereira" not in texto
        assert "NOME 1" in texto
        assert "Nome 1" in texto
        assert "Nome 2" in texto
        assert "Beltrano de Souza" in texto
    finally:
        doc_final.close()

    for removido in ("Fulano de Tal", "FULANO DE TAL", "Ciclano Pereira"):
        assert not _contem_termo_em_bytes_ou_objetos(pdf_final, removido)
