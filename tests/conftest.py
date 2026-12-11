"""Fixtures e helpers sintéticos compartilhados para testes."""

from __future__ import annotations

import fitz


def criar_pdf_sintetico(
    paginas_blocos: list[list[dict]],
    *,
    metadata: dict[str, str] | None = None,
    xmp_xml: str | None = None,
    toc: list[list] | None = None,
) -> bytes:
    """Gera um PDF digital sintético em memória com blocos de texto estilizados."""
    doc = fitz.open()
    try:
        for blocos in paginas_blocos:
            page = doc.new_page(width=595, height=842)
            for bloco in blocos:
                page.insert_text(
                    fitz.Point(bloco["x"], bloco["y"]),
                    bloco["text"],
                    fontsize=bloco.get("fontsize", 11.0),
                    fontname=bloco.get("fontname", "helv"),
                    color=bloco.get("color", (0.0, 0.0, 0.0)),
                )

        if metadata is not None:
            doc.set_metadata(metadata)
        if xmp_xml is not None:
            doc.set_xml_metadata(xmp_xml)
        if toc is not None:
            doc.set_toc(toc)

        return doc.tobytes()
    finally:
        doc.close()
