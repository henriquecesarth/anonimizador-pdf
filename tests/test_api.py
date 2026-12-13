"""Testes ponta a ponta da API FastAPI, sessão efêmera e ausência de PII em logs."""

from __future__ import annotations

import logging
import time

import fitz
from fastapi.testclient import TestClient

from backend.main import create_app
from backend.pii_detector import RegexHeuristicPiiDetector
from tests.conftest import criar_pdf_sintetico


def _autenticar_admin(app, client: TestClient, email: str = "admin@exemplo.org", password: str = "SenhaSegura123") -> None:
    app.state.auth_store.ensure_admin(email, password)
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200


def test_fluxo_completo_analisar_aplicar_limpeza_sessao_e_sem_pii_nos_logs(caplog, tmp_path) -> None:
    caplog.set_level(logging.DEBUG)
    app = create_app(
        detector=RegexHeuristicPiiDetector(),
        session_ttl_seconds=120.0,
        auth_db_path=tmp_path / "auth.db",
    )

    nome_orig_1 = "Fulano de Tal"
    nome_orig_2 = "FULANO DE TAL"
    cpf_orig = "000.000.000-00"
    termo_manual_orig = "ApelidoFicticio"
    sub_nome = "Ciclano Pereira"
    sub_manual = "CodinomeSubstituto"

    pdf_bytes = criar_pdf_sintetico(
        [
            [
                {"x": 50, "y": 80, "text": f"Requerente: {nome_orig_1}", "fontsize": 12},
                {"x": 50, "y": 110, "text": f"CPF: {cpf_orig}", "fontsize": 11},
                {"x": 50, "y": 140, "text": f"Identificacao interna: {termo_manual_orig}", "fontsize": 11},
            ],
            [
                {"x": 50, "y": 80, "text": f"Segunda via para {nome_orig_2}.", "fontsize": 11},
            ],
        ],
        metadata={"author": nome_orig_1, "title": f"Documento {nome_orig_1}"},
    )

    with TestClient(app) as client:
        _autenticar_admin(app, client)

        # 1. Healthcheck e interface HTML servida em /
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json() == {"status": "ok"}

        home = client.get("/")
        assert home.status_code == 200
        assert "Substituidor de Entidades em PDF Digital" in home.text

        # 2. Upload e análise
        resp_analise = client.post(
            "/api/analisar",
            files={"file": ("arquivo_teste_privado.pdf", pdf_bytes, "application/pdf")},
        )
        assert resp_analise.status_code == 200
        dados = resp_analise.json()
        assert dados["total_paginas"] == 2
        assert dados["detector_ativo"] == "fallback-regex"
        assert all(g["tipo"] == "PESSOA" for g in dados["grupos"])
        session_id = dados["session_id"]

        grupo_pessoa = next(g for g in dados["grupos"] if g["valor_original"].casefold() == nome_orig_1.casefold())
        assert grupo_pessoa["total_ocorrencias"] == 2
        assert set(grupo_pessoa["variacoes"]) == {nome_orig_1, nome_orig_2}

        # 3. Aplicação e download do PDF substituído
        resp_aplicar = client.post(
            "/api/aplicar",
            json={
                "session_id": session_id,
                "substituicoes": [
                    {
                        "id": grupo_pessoa["id"],
                        "variacoes": grupo_pessoa["variacoes"],
                        "substituto": sub_nome,
                    }
                ],
                "termos_manuais": [
                    {"termo": termo_manual_orig, "substituto": sub_manual},
                ],
            },
        )
        assert resp_aplicar.status_code == 200
        assert resp_aplicar.headers["content-type"] == "application/pdf"
        assert resp_aplicar.headers.get("cache-control") == "no-store"

        pdf_final = resp_aplicar.content
        doc_final = fitz.open(stream=pdf_final, filetype="pdf")
        try:
            texto_p1 = doc_final[0].get_text("text")
            texto_p2 = doc_final[1].get_text("text")
            assert nome_orig_1 not in texto_p1
            assert termo_manual_orig not in texto_p1
            assert nome_orig_2 not in texto_p2
            assert sub_nome in texto_p1
            assert sub_manual in texto_p1
            assert sub_nome.upper() in texto_p2
            assert not (doc_final.metadata or {}).get("author")
        finally:
            doc_final.close()

        # 4. Sessão deve ter sido limpa imediatamente após o download
        resp_reuso = client.post(
            "/api/aplicar",
            json={"session_id": session_id, "substituicoes": [], "termos_manuais": []},
        )
        assert resp_reuso.status_code == 404

    # 5. Garante que NENHUM dado sensível (original, substituto ou nome de arquivo) foi emitido em logs
    logs_emitidos = "\n".join(rec.getMessage() for rec in caplog.records)
    for dado_proibido in (
        nome_orig_1,
        nome_orig_2,
        cpf_orig,
        termo_manual_orig,
        sub_nome,
        sub_manual,
        "arquivo_teste_privado.pdf",
    ):
        assert dado_proibido not in logs_emitidos

    assert "op=analisar" in logs_emitidos
    assert "op=aplicar" in logs_emitidos


def test_expiracao_ttl_sessao_e_validacao_upload(tmp_path) -> None:
    app = create_app(
        detector=RegexHeuristicPiiDetector(),
        session_ttl_seconds=0.05,
        auth_db_path=tmp_path / "auth.db",
    )
    pdf_bytes = criar_pdf_sintetico([[{"x": 50, "y": 80, "text": "Fulano de Tal", "fontsize": 11}]])

    with TestClient(app) as client:
        _autenticar_admin(app, client)
        resp_analise = client.post(
            "/api/analisar",
            files={"file": ("sintetico.pdf", pdf_bytes, "application/pdf")},
        )
        assert resp_analise.status_code == 200
        session_id = resp_analise.json()["session_id"]

        time.sleep(0.1)
        resp_expirada = client.post(
            "/api/aplicar",
            json={"session_id": session_id, "substituicoes": [], "termos_manuais": []},
        )
        assert resp_expirada.status_code == 404

        resp_invalido = client.post(
            "/api/analisar",
            files={"file": ("nao_pdf.pdf", b"conteudo invalido", "application/pdf")},
        )
        assert resp_invalido.status_code == 400

        resp_vazio = client.post(
            "/api/analisar",
            files={"file": ("vazio.pdf", b"", "application/pdf")},
        )
        assert resp_vazio.status_code == 400


def test_api_com_detector_padrao_anonimizador_dp(caplog, tmp_path) -> None:
    caplog.set_level(logging.DEBUG)
    app = create_app(auth_db_path=tmp_path / "auth.db")
    nome = "Fulano de Tal"
    sub = "Ciclano Pereira"
    pdf_bytes = criar_pdf_sintetico(
        [[{"x": 50, "y": 80, "text": f"Requerente: {nome}, email fulano.tal@exemplo.org.", "fontsize": 11}]]
    )

    with TestClient(app) as client:
        _autenticar_admin(app, client)
        resp = client.post(
            "/api/analisar",
            files={"file": ("doc_sintetico.pdf", pdf_bytes, "application/pdf")},
        )
        assert resp.status_code == 200
        dados = resp.json()
        assert dados["detector_ativo"] == "anonimizador-dp"
        grupo_pessoa = next(g for g in dados["grupos"] if g["valor_original"].casefold() == nome.casefold())

        resp_dl = client.post(
            "/api/aplicar",
            json={
                "session_id": dados["session_id"],
                "substituicoes": [
                    {
                        "id": grupo_pessoa["id"],
                        "variacoes": grupo_pessoa["variacoes"],
                        "substituto": sub,
                    }
                ],
                "termos_manuais": [],
            },
        )
        assert resp_dl.status_code == 200
        doc = fitz.open(stream=resp_dl.content, filetype="pdf")
        try:
            texto = doc[0].get_text("text")
            assert nome not in texto
            assert sub in texto
        finally:
            doc.close()

    logs_emitidos = "\n".join(rec.getMessage() for rec in caplog.records)
    for dado in (nome, sub, "fulano.tal@exemplo.org", "doc_sintetico.pdf"):
        assert dado not in logs_emitidos


def test_substituicao_automatica_nome_numerado_e_selecao_parcial_api(tmp_path) -> None:
    app = create_app(
        detector=RegexHeuristicPiiDetector(),
        session_ttl_seconds=120.0,
        auth_db_path=tmp_path / "auth.db",
    )

    pdf_bytes = criar_pdf_sintetico(
        [
            [
                {"x": 50, "y": 80, "text": "Requerente: Fulano de Tal", "fontsize": 11},
                {"x": 50, "y": 110, "text": "Confirmado por FULANO DE TAL.", "fontsize": 11},
                {"x": 50, "y": 140, "text": "Representante: Beltrano de Souza.", "fontsize": 11},
                {"x": 50, "y": 170, "text": "Interessado: Ciclano Pereira.", "fontsize": 11},
            ]
        ]
    )

    with TestClient(app) as client:
        _autenticar_admin(app, client)
        home = client.get("/")
        assert home.status_code == 200
        assert "Marcar todos" in home.text
        assert "Desmarcar todos" in home.text
        assert "Substituir este nome" in home.text

        resp_analise = client.post(
            "/api/analisar",
            files={"file": ("sintetico_auto.pdf", pdf_bytes, "application/pdf")},
        )
        assert resp_analise.status_code == 200
        dados = resp_analise.json()
        grupos = dados["grupos"]
        assert len(grupos) == 3
        assert [g["substituto"] for g in grupos] == ["Nome 1", "Nome 2", "Nome 3"]
        assert all(g["selecionado"] is True for g in grupos)

        por_nome = {g["valor_original"].casefold(): g for g in grupos}
        g_fulano = por_nome["fulano de tal"]
        g_beltrano = por_nome["beltrano de souza"]
        g_ciclano = por_nome["ciclano pereira"]

        # Desmarca Beltrano (enviado com selecionado=False) e aplica Nome 1 / Nome 2 aos marcados
        resp_aplicar = client.post(
            "/api/aplicar",
            json={
                "session_id": dados["session_id"],
                "substituicoes": [
                    {
                        "id": g_fulano["id"],
                        "variacoes": g_fulano["variacoes"],
                        "substituto": "Nome 1",
                        "selecionado": True,
                    },
                    {
                        "id": g_beltrano["id"],
                        "variacoes": g_beltrano["variacoes"],
                        "substituto": "Nome 2",
                        "selecionado": False,
                    },
                    {
                        "id": g_ciclano["id"],
                        "variacoes": g_ciclano["variacoes"],
                        "substituto": "Nome 2",
                        "selecionado": True,
                    },
                ],
                "termos_manuais": [],
            },
        )
        assert resp_aplicar.status_code == 200

        doc_final = fitz.open(stream=resp_aplicar.content, filetype="pdf")
        try:
            texto = " ".join(doc_final[0].get_text("text").split())
            assert "Fulano de Tal" not in texto
            assert "FULANO DE TAL" not in texto
            assert "Ciclano Pereira" not in texto
            assert "Nome 1" in texto
            assert "NOME 1" in texto
            assert "Nome 2" in texto
            assert "Beltrano de Souza" in texto
        finally:
            doc_final.close()
