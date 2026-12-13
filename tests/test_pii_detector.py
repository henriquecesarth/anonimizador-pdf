"""Testes unitários e de contrato para detecção e agrupamento de PII."""

from __future__ import annotations

import logging
from pathlib import Path

from backend.pii_detector import (
    AnonimizadorDpDetector,
    EntidadeDetectada,
    PiiDetector,
    RegexHeuristicPiiDetector,
    analisar_paginas,
    normalizar_chave_grupo,
    normalizar_texto_entidade,
)


class _FakeDetector:
    backend_name = "fake-detector"

    def detectar(self, texto: str) -> list[EntidadeDetectada]:
        achados: list[EntidadeDetectada] = []
        alvos = [
            ("EMAIL", "fulano.tal@exemplo.org"),
            ("CPF", "000.000.000-00"),
            ("PESSOA", "Fulano de Tal"),
            ("PESSOA", "FULANO DE TAL"),
            ("PESSOA", "Beltrano de Souza"),
            ("ORG", "Empresa Fictícia S.A."),
        ]
        for tipo, termo in alvos:
            idx = texto.find(termo)
            while idx != -1:
                achados.append(EntidadeDetectada(tipo=tipo, texto=termo, inicio=idx, fim=idx + len(termo)))
                idx = texto.find(termo, idx + len(termo))
        return achados


def test_normalizacao_entidades() -> None:
    assert normalizar_texto_entidade("  Fulano   de   Tal, ") == "Fulano de Tal"
    assert normalizar_chave_grupo("FULANO DE TAL.") == "fulano de tal"
    assert normalizar_chave_grupo("Fulano  de\nTal") == "fulano de tal"


def test_contrato_protocolo_pii_detector() -> None:
    fake = _FakeDetector()
    heuristico = RegexHeuristicPiiDetector()
    assert isinstance(fake, PiiDetector)
    assert isinstance(heuristico, PiiDetector)


def test_agrupamento_variacoes_caixa_e_ordenacao_pessoa() -> None:
    paginas = [
        "Requerente: Fulano de Tal, CPF 000.000.000-00, contato fulano.tal@exemplo.org.",
        "Contrato firmado pela Empresa Fictícia S.A. com FULANO DE TAL e Beltrano de Souza.",
    ]
    grupos = analisar_paginas(paginas, _FakeDetector())

    assert len(grupos) == 2
    assert all(g.tipo == "PESSOA" for g in grupos)
    assert grupos[0].valor_original == "Fulano de Tal"
    assert grupos[0].variacoes == ["Fulano de Tal", "FULANO DE TAL"]
    assert grupos[0].total_ocorrencias == 2
    assert [occ.pagina for occ in grupos[0].ocorrencias] == [1, 2]
    assert grupos[0].substituto == "Nome 1"
    assert grupos[0].selecionado is True
    assert grupos[1].valor_original == "Beltrano de Souza"
    assert grupos[1].total_ocorrencias == 1
    assert grupos[1].substituto == "Nome 2"
    assert grupos[1].selecionado is True


def test_regex_heuristic_detector_com_fixture_sintetica() -> None:
    fixture_path = Path(__file__).parent / "fixtures" / "documento_sintetico.txt"
    texto = fixture_path.read_text(encoding="utf-8")
    detector = RegexHeuristicPiiDetector()
    grupos = analisar_paginas([texto], detector)

    assert grupos
    assert all(g.tipo == "PESSOA" for g in grupos)
    valores = {g.valor_original.casefold(): g for g in grupos}
    assert "fulano de tal" in valores
    assert valores["fulano de tal"].total_ocorrencias == 3
    assert set(valores["fulano de tal"].variacoes) == {"Fulano de Tal", "FULANO DE TAL"}
    assert "beltrano de souza" in valores
    assert "000.000.000-00" not in valores
    assert "fulano.tal@exemplo.org" not in valores


def test_anonimizador_dp_detector_integrado_e_sem_log_pii(caplog) -> None:
    caplog.set_level(logging.DEBUG)
    detector = AnonimizadorDpDetector(model_path="pt_core_news_sm")
    assert isinstance(detector, PiiDetector)
    assert detector.backend_name == "anonimizador-dp"

    paginas = [
        "Requerente: Fulano de Tal\nCPF: 000.000.000-00\nE-mail: fulano.tal@exemplo.org",
        "Na etapa final, FULANO DE TAL assinou o termo com Beltrano de Souza.",
    ]
    grupos = analisar_paginas(paginas, detector)
    assert grupos
    assert all(g.tipo == "PESSOA" for g in grupos)
    valores_lower = [g.valor_original.casefold() for g in grupos]

    assert "fulano de tal" in valores_lower
    assert "000.000.000-00" not in valores_lower
    assert "fulano.tal@exemplo.org" not in valores_lower

    grupo_fulano = next(g for g in grupos if g.valor_original.casefold() == "fulano de tal")
    assert grupo_fulano.total_ocorrencias == 2
    assert "Fulano de Tal" in grupo_fulano.variacoes
    assert "FULANO DE TAL" in grupo_fulano.variacoes

    # Garante que os loggers internos do anonimizador-dp não vazaram PII em DEBUG
    logs_completos = "\n".join(rec.getMessage() for rec in caplog.records)
    for dado_sensivel in ("Fulano de Tal", "FULANO DE TAL", "000.000.000-00", "fulano.tal@exemplo.org"):
        assert dado_sensivel not in logs_completos


def test_deteccao_nome_exclusivamente_caixa_alta_em_peticao_juridica(caplog) -> None:
    caplog.set_level(logging.DEBUG)
    paginas = [
        (
            "PROCESSO Nº 0000000-00.2026.8.00.0000\n\n"
            "MARIANA FERREIRA ALENCAR, já qualificada nos autos, em causa própria, "
            "opõe EMBARGOS DE DECLARAÇÃO nos termos do CPC, requerendo a Vossa Excelência análise."
        ),
        (
            "Termos em que pede deferimento.\n\n"
            "Cidade Fictícia/UF, 01 de Agosto de 2026.\n\n"
            "MARIANA FERREIRA ALENCAR\n"
            "OAB/UF nº 00.000\n"
        ),
    ]

    for detector in (AnonimizadorDpDetector(model_path="pt_core_news_sm"), RegexHeuristicPiiDetector()):
        grupos = analisar_paginas(paginas, detector)
        assert all(g.tipo == "PESSOA" for g in grupos)
        assert any(
            g.valor_original == "MARIANA FERREIRA ALENCAR"
            and g.total_ocorrencias == 2
            and [occ.pagina for occ in g.ocorrencias] == [1, 2]
            for g in grupos
        ), f"Falhou em {detector.backend_name}: {grupos}"

        nomes_upper = [g.valor_original.upper() for g in grupos]
        assert not any("EMBARGOS" in n for n in nomes_upper)
        assert not any(n == "ALENCAR" for n in nomes_upper)
        assert not any(n == "CPC" for n in nomes_upper)
        assert not any("EXCELÊNCIA" in n for n in nomes_upper)

    logs_completos = "\n".join(rec.getMessage() for rec in caplog.records)
    assert "MARIANA FERREIRA ALENCAR" not in logs_completos
    assert "ALENCAR" not in logs_completos


def test_voto_juridico_nome_quebrado_em_linha_subsumcao_neto_e_sem_falsos_positivos() -> None:
    paginas = [
        (
            "Tribunal de Justiça do Estado do Ceará - 1º Grau\n"
            "Num. 12345678 - Pág. 1 Assinado eletronicamente por: HELENA CRISTINA DE CASTRO LIMA\n"
            "Valor da causa: R$ 3.000,00\n"
            "Nível de Sigilo: 0\n"
            "Órgão julgador colegiado: 3ª Turma Recursal\n"
        ),
        (
            "EMENTA: RECURSO INOMINADO. ATUAÇÃO DO CAUSÍDICO COMO DEFENSOR DATIVO. "
            "VERBA ARBITRADA PELO JUÍZO. JUÍZO FAZENDÁRIO DEU PROCEDÊNCIA. "
            "RECURSO CONHECIDO E PARCIALMENTE PROVIDO.\n"
            "O defensor dativo pleiteou verba.\n"
            "ACÓRDÃO Acorda a Turma em dar-lhe provimento.\n"
            "RELATÓRIO Dispensado o relatório.\n"
            "VOTO Conheço do recurso e anoto os requisitos. "
            "Destaco e Ressalto o art. 1º da Emenda Constitucional nº 100.\n"
            "Precedente do AgInt no AREsp 000000/SC, Rel. Min. Carlos Alberto\n"
            "Menezes, Quarta Turma.\n"
            "(Local e data da assinatura digital). ROBERTO ALMEIDA NETO Juiz de Direito\n"
            "Rel. Desembargador(a) ROBERTO ALMEIDA NETO - PORT 100/2026\n"
        ),
    ]

    class _SubsumedDetector:
        backend_name = "subsumed-mock"

        def detectar(self, texto: str) -> list[EntidadeDetectada]:
            out: list[EntidadeDetectada] = []
            for termo in ("ROBERTO ALMEIDA NETO", "ROBERTO ALMEIDA"):
                idx = texto.find(termo)
                while idx != -1:
                    out.append(EntidadeDetectada(tipo="PESSOA", texto=termo, inicio=idx, fim=idx + len(termo)))
                    idx = texto.find(termo, idx + len(termo))
            return out

    grupos_sub = analisar_paginas(paginas, _SubsumedDetector())
    assert [g.valor_original for g in grupos_sub] == ["ROBERTO ALMEIDA NETO"]
    assert grupos_sub[0].total_ocorrencias == 2

    for detector in (AnonimizadorDpDetector(model_path="pt_core_news_sm"), RegexHeuristicPiiDetector()):
        grupos = analisar_paginas(paginas, detector)
        assert all(g.tipo == "PESSOA" for g in grupos)
        nomes = {g.valor_original.casefold(): g for g in grupos}

        assert "carlos alberto menezes" in nomes, f"Faltou nome quebrado em {detector.backend_name}: {grupos}"
        assert "carlos alberto" not in nomes
        assert "menezes" not in nomes

        assert "roberto almeida neto" in nomes, f"Faltou nome com NETO em {detector.backend_name}: {grupos}"
        assert nomes["roberto almeida neto"].total_ocorrencias == 2
        assert "roberto almeida" not in nomes

        assert "helena cristina de castro lima" in nomes

        falsos = {
            "ceará",
            "valor",
            "pág",
            "defensor dativo",
            "verba",
            "órgão",
            "fazendária",
            "fazendário",
            "procedência",
            "acorda",
            "dar-lhe provimento",
            "conheço",
            "min",
            "local",
            "emenda constitucional",
            "sigilo",
            "arbitrada pelo",
            "dispensado",
            "anoto",
            "destaco",
            "ressalto",
            "parcialmente provido",
        }
        assert not (falsos & set(nomes.keys())), f"Falsos positivos em {detector.backend_name}: {falsos & set(nomes.keys())}"


def test_processo_criminal_pje_sem_falsos_positivos_formulario_ui_e_policia() -> None:
    """Garante filtragem de rótulos PJe/BNMP, polícia, UI com PUA e siglas mantendo pessoas reais sintéticas."""
    paginas = [
        (
            "PODER JUDICIÁRIO - VARA\n"
            "ÚNICA PRIVATIVA DE AUDIÊNCIAS DE CUSTÓDIA\n"
            "Parâmetros de Pesquisa\n"
            "\uf055 Anexar Arquivo \uf068\n"
            "AUTORIDADE: POLICIA CIVIL DO CEARA\n"
            "Polícia Militar\n"
            "RECOLHIDO\nBAIXA\n"
            "Ata da Audiência\n"
            "Ata da Audiência\n"
            "LAUDO IP\n"
            "ENTRADA DE PRESO\n"
            "ATIVO Total de Feitos\n"
            "Situação da Parte: Arquivado\n"
            "Data de Julgamento: 10/02/2026\n"
            "Outros Documentos\n"
            "Habeas Corpus\n"
            "Cor: Preta\n"
            "Nome Social: Não informado\n"
            "Reincidente específico: Não\n"
            "Tipificação Penal:\nLei 11.343\n"
            "Auto de prisão lavrado contra MARCOS ANTONIO PINHEIRO DE\n"
            "BARROS FILHO em audiência.\n"
            "Defensora: Fernanda Oliveira Costa\n"
            "Em pesquisa posterior, novos parâmetros foram conferidos após a entrada de preso.\n"
        ),
    ]

    for detector in (AnonimizadorDpDetector(model_path="pt_core_news_sm"), RegexHeuristicPiiDetector()):
        grupos = analisar_paginas(paginas, detector)
        assert all(g.tipo == "PESSOA" for g in grupos)
        nomes = {g.valor_original.casefold(): g for g in grupos}

        if isinstance(detector, AnonimizadorDpDetector):
            assert "marcos antonio pinheiro de barros filho" in nomes, (
                f"Faltou nome ALL CAPS quebrado em {detector.backend_name}: {grupos}"
            )
        assert "fernanda oliveira costa" in nomes, (
            f"Faltou nome rotulado em {detector.backend_name}: {grupos}"
        )

        falsos = {
            "polícia militar",
            "anexar arquivo",
            "autoridade: policia civil do ceara",
            "policia civil do ceara",
            "reincidente específico",
            "outros documentos",
            "situação da parte",
            "data de julgamento",
            "habeas corpus",
            "cor: preta",
            "nome social",
            "tipificação penal",
            "ativo total de feitos",
            "total de feitos",
            "ata da audiência ata da audiência",
            "ata da audiência",
            "laudo ip",
            "recolhido baixa",
            "única privativa de audiências de custódia",
            "parâmetros de pesquisa",
            "entrada de preso",
        }
        encontrados = falsos & set(nomes.keys())
        assert not encontrados, f"Falsos positivos em {detector.backend_name}: {encontrados}"
