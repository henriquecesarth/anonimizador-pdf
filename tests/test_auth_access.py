"""Testes de controle de acesso: limite de 7 vouchers, planos Pix, liberação manual, bloqueio e anti-IDOR."""

from __future__ import annotations

import logging
import sqlite3
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from backend.auth_cli import main as auth_cli_main
from backend.auth_store import MAX_FREE_VOUCHERS, gerar_pix_copia_e_cola
from backend.main import create_app
from backend.pii_detector import RegexHeuristicPiiDetector
from tests.conftest import criar_pdf_sintetico


def _novo_app(tmp_path):
    app = create_app(
        detector=RegexHeuristicPiiDetector(),
        session_ttl_seconds=120.0,
        auth_db_path=tmp_path / "auth.db",
    )
    app.state.auth_store.ensure_admin("admin@exemplo.org", "AdminPass123")
    return app


def test_rotas_pdf_bloqueadas_sem_autenticacao(tmp_path) -> None:
    app = _novo_app(tmp_path)
    pdf_bytes = criar_pdf_sintetico([[{"x": 50, "y": 80, "text": "Fulano de Tal", "fontsize": 11}]])

    with TestClient(app) as client:
        r_analise = client.post("/api/analisar", files={"file": ("doc.pdf", pdf_bytes, "application/pdf")})
        assert r_analise.status_code == 401

        r_aplicar = client.post(
            "/api/aplicar",
            json={"session_id": "qualquer", "substituicoes": [], "termos_manuais": []},
        )
        assert r_aplicar.status_code == 401

        r_admin = client.get("/api/admin/overview")
        assert r_admin.status_code == 401


def test_limite_rigido_de_7_vouchers_revogacao_e_uso_unico(tmp_path, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    app = _novo_app(tmp_path)
    pdf_bytes = criar_pdf_sintetico([[{"x": 50, "y": 80, "text": "Requerente: Fulano de Tal", "fontsize": 11}]])

    with TestClient(app) as admin_client:
        assert admin_client.post(
            "/api/auth/login",
            json={"email": "admin@exemplo.org", "password": "AdminPass123"},
        ).status_code == 200

        # Gera 7 vouchers (teto máximo)
        r_gen = admin_client.post("/api/admin/vouchers", json={"count": MAX_FREE_VOUCHERS})
        assert r_gen.status_code == 201
        vouchers = r_gen.json()
        assert len(vouchers) == 7

        # Tentar gerar o 8º voucher deve falhar com 409
        r_extra = admin_client.post("/api/admin/vouchers", json={"count": 1})
        assert r_extra.status_code == 409

        # Revogar 1 voucher ainda não usado devolve a vaga e permite gerar 1 novo (continuando no teto de 7)
        rev_id = vouchers[-1]["id"]
        r_rev = admin_client.post(f"/api/admin/vouchers/{rev_id}/revoke")
        assert r_rev.status_code == 200
        assert r_rev.json()["status"] == "revoked"

        r_reposto = admin_client.post("/api/admin/vouchers", json={"count": 1})
        assert r_reposto.status_code == 201
        vouchers[-1] = r_reposto.json()[0]

        # 8º continua bloqueado
        assert admin_client.post("/api/admin/vouchers", json={"count": 1}).status_code == 409

        # 7 pessoas distintas criam conta com os 7 vouchers e obtêm acesso imediato
        for idx, voucher in enumerate(vouchers, start=1):
            with TestClient(app) as user_client:
                r_reg = user_client.post(
                    "/api/auth/register",
                    json={
                        "email": f"convidado{idx}@exemplo.org",
                        "password": f"SenhaConvidado{idx}",
                        "voucher_code": voucher["code"],
                    },
                )
                assert r_reg.status_code == 201
                perfil = r_reg.json()
                assert perfil["plan"] == "voucher"
                assert perfil["status"] == "active"
                assert perfil["can_use_tool"] is True

                # Usuário comum não acessa painel admin
                assert user_client.get("/api/admin/overview").status_code == 403

                # Consegue usar a ferramenta de PDF
                r_pdf = user_client.post(
                    "/api/analisar",
                    files={"file": ("sintetico.pdf", pdf_bytes, "application/pdf")},
                )
                assert r_pdf.status_code == 200

        # Tentar reutilizar o primeiro voucher falha
        with TestClient(app) as extra_client:
            r_dup = extra_client.post(
                "/api/auth/register",
                json={
                    "email": "oitavo@exemplo.org",
                    "password": "SenhaOitavo123",
                    "voucher_code": vouchers[0]["code"],
                },
            )
            assert r_dup.status_code in {400, 409}

        # Não é possível revogar voucher já utilizado
        assert admin_client.post(f"/api/admin/vouchers/{vouchers[0]['id']}/revoke").status_code == 409

        # Conferência do resumo de planos públicos (não expõe o limite de 7 vouchers)
        r_plans = admin_client.get("/api/auth/plans")
        assert r_plans.status_code == 200
        plans_data = r_plans.json()
        assert "max_free_vouchers" not in plans_data
        assert "vouchers_used" not in plans_data
        precos = {p["code"]: p["price_brl"] for p in plans_data["plans"]}
        assert precos == {"monthly": 10.0, "annual": 60.0, "lifetime": 120.0}

        # Cota de 7 vouchers permanece visível apenas no painel admin
        admin_ov = admin_client.get("/api/admin/overview").json()
        assert admin_ov["quota"]["max_vouchers"] == 7
        assert admin_ov["quota"]["used"] == 7
        assert admin_ov["quota"]["remaining_to_generate"] == 0

        # Interface pública não expõe bibliotecas internas nem limite de 7 vouchers
        html_home = admin_client.get("/").text
        assert "Tenho um voucher" in html_home
        assert "anonimizador-dp" not in html_home.lower()
        assert "pymupdf" not in html_home.lower()
        assert "7 vagas" not in html_home.lower()
        assert "7 pessoas" not in html_home.lower()

    # Nenhum código de voucher, senha ou e-mail deve vazar nos logs
    logs_emitidos = "\n".join(rec.getMessage() for rec in caplog.records)
    assert vouchers[0]["code"] not in logs_emitidos
    assert "AdminPass123" not in logs_emitidos
    assert "convidado1@exemplo.org" not in logs_emitidos


def test_fluxo_pix_pessoal_e_liberacao_manual_admin(tmp_path) -> None:
    app = _novo_app(tmp_path)
    pdf_bytes = criar_pdf_sintetico([[{"x": 50, "y": 80, "text": "Requerente: Fulano de Tal", "fontsize": 11}]])

    with TestClient(app) as admin_client, TestClient(app) as user_client:
        # Admin faz login e configura Pix pessoal
        assert admin_client.post(
            "/api/auth/login",
            json={"email": "admin@exemplo.org", "password": "AdminPass123"},
        ).status_code == 200

        r_cfg = admin_client.put(
            "/api/admin/pix-config",
            json={
                "pix_key": "pix.pessoal@exemplo.org",
                "receiver_name": "Fulano Administrador",
                "city": "Fortaleza",
                "instructions": "Faça o Pix e clique em Já fiz o Pix.",
            },
        )
        assert r_cfg.status_code == 200

        # Novo usuário sem voucher escolhe plano mensal (R$ 10)
        r_reg = user_client.post(
            "/api/auth/register",
            json={
                "email": "pagante@exemplo.org",
                "password": "SenhaPagante123",
                "plan": "monthly",
            },
        )
        assert r_reg.status_code == 201
        perfil = r_reg.json()
        assert perfil["status"] == "pending_payment"
        assert perfil["effective_status"] == "pending_payment"
        assert perfil["can_use_tool"] is False
        assert perfil["pix_payment"]["amount_brl"] == 10.0
        assert perfil["pix_payment"]["pix_key"] == "pix.pessoal@exemplo.org"
        assert perfil["pix_payment"]["copia_e_cola"].startswith("000201")
        assert "540510.00" in perfil["pix_payment"]["copia_e_cola"]

        # Enquanto pendente, não pode analisar PDFs
        assert user_client.post(
            "/api/analisar",
            files={"file": ("doc.pdf", pdf_bytes, "application/pdf")},
        ).status_code == 403

        # Usuário decide trocar para o plano Anual (R$ 60) e verifica preview Pix
        r_prev = user_client.get("/api/auth/pix-preview?plan=annual")
        assert r_prev.status_code == 200
        assert r_prev.json()["amount_brl"] == 60.0
        assert "540560.00" in r_prev.json()["copia_e_cola"]

        # Usuário avisa que já fez o Pix no plano Vitalício (R$ 120)
        r_rep = user_client.post(
            "/api/auth/report-payment",
            json={"plan": "lifetime", "note": "Pix enviado às 12:30"},
        )
        assert r_rep.status_code == 200
        assert r_rep.json()["plan"] == "lifetime"
        assert r_rep.json()["payment_reported_at"] is not None
        assert r_rep.json()["pix_payment"]["amount_brl"] == 120.0
        assert "5406120.00" in r_rep.json()["pix_payment"]["copia_e_cola"]

        # Admin vê o usuário na listagem e libera o acesso no plano vitalício
        overview = admin_client.get("/api/admin/overview").json()
        alvo = next(u for u in overview["users"] if u["email"] == "pagante@exemplo.org")
        assert alvo["effective_status"] == "pending_payment"
        assert alvo["payment_note"] == "Pix enviado às 12:30"

        r_approve = admin_client.post(
            f"/api/admin/users/{alvo['id']}/approve",
            json={"plan": "lifetime"},
        )
        assert r_approve.status_code == 200
        assert r_approve.json()["status"] == "active"
        assert r_approve.json()["plan"] == "lifetime"
        assert r_approve.json()["access_expires_at"] is None

        # Agora o usuário tem acesso liberado para analisar PDF
        r_me = user_client.get("/api/auth/me")
        assert r_me.status_code == 200
        assert r_me.json()["can_use_tool"] is True

        r_pdf = user_client.post(
            "/api/analisar",
            files={"file": ("doc.pdf", pdf_bytes, "application/pdf")},
        )
        assert r_pdf.status_code == 200


def test_expiracao_bloqueio_e_isolamento_sessao_pdf_entre_usuarios(tmp_path) -> None:
    app = _novo_app(tmp_path)
    pdf_bytes = criar_pdf_sintetico([[{"x": 50, "y": 80, "text": "Requerente: Fulano de Tal", "fontsize": 11}]])

    # Cria dois usuários ativos via voucher
    vouchers = app.state.auth_store.generate_vouchers(count=2)

    with TestClient(app) as client_a, TestClient(app) as client_b, TestClient(app) as admin_client:
        r_a = client_a.post(
            "/api/auth/register",
            json={"email": "usera@exemplo.org", "password": "SenhaUserA1", "voucher_code": vouchers[0].code},
        )
        assert r_a.status_code == 201
        user_a_id = r_a.json()["id"]

        r_b = client_b.post(
            "/api/auth/register",
            json={"email": "userb@exemplo.org", "password": "SenhaUserB1", "voucher_code": vouchers[1].code},
        )
        assert r_b.status_code == 201

        # Usuário A analisa um PDF
        r_an = client_a.post("/api/analisar", files={"file": ("a.pdf", pdf_bytes, "application/pdf")})
        assert r_an.status_code == 200
        session_id_a = r_an.json()["session_id"]

        # Usuário B tenta consumir a session_id do Usuário A -> 404 (isolamento anti-IDOR)
        r_idor = client_b.post(
            "/api/aplicar",
            json={"session_id": session_id_a, "substituicoes": [], "termos_manuais": []},
        )
        assert r_idor.status_code == 404

        # Usuário A ainda consegue consumir normalmente sua própria sessão
        r_ok_a = client_a.post(
            "/api/aplicar",
            json={"session_id": session_id_a, "substituicoes": [], "termos_manuais": []},
        )
        assert r_ok_a.status_code == 200

        # Simula aprovação mensal e posterior expiração no banco para Usuário A
        assert admin_client.post(
            "/api/auth/login",
            json={"email": "admin@exemplo.org", "password": "AdminPass123"},
        ).status_code == 200
        r_ap = admin_client.post(f"/api/admin/users/{user_a_id}/approve", json={"plan": "monthly"})
        assert r_ap.status_code == 200
        assert r_ap.json()["access_expires_at"] is not None

        past_iso = (datetime.now(timezone.utc) - timedelta(days=1)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        with sqlite3.connect(str(tmp_path / "auth.db")) as conn:
            conn.execute("UPDATE users SET access_expires_at = ? WHERE id = ?", (past_iso, user_a_id))
            conn.commit()

        assert client_a.get("/api/auth/me").json()["effective_status"] == "expired"
        assert client_a.post("/api/analisar", files={"file": ("a.pdf", pdf_bytes, "application/pdf")}).status_code == 403

        # Admin bloqueia Usuário B -> sessões revogadas imediatamente e login bloqueado
        user_b_id = r_b.json()["id"]
        assert admin_client.post(
            f"/api/admin/users/{user_b_id}/status",
            json={"status": "blocked"},
        ).status_code == 200
        assert client_b.post("/api/analisar", files={"file": ("b.pdf", pdf_bytes, "application/pdf")}).status_code == 401
        assert client_b.post(
            "/api/auth/login",
            json={"email": "userb@exemplo.org", "password": "SenhaUserB1"},
        ).status_code == 403


def test_brcode_pix_e_cli_admin(tmp_path, capsys) -> None:
    payload = gerar_pix_copia_e_cola(
        pix_key="chave@exemplo.org",
        receiver_name="José da Silva",
        city="São Paulo",
        amount_brl=60.0,
        txid="PIX123456",
    )
    assert payload is not None
    assert payload.startswith("000201")
    assert "br.gov.bcb.pix" in payload
    assert "540560.00" in payload
    assert "5802BR" in payload
    assert "5913JOSE DA SILVA" in payload
    assert "6009SAO PAULO" in payload
    assert "6304" in payload[-8:]
    assert gerar_pix_copia_e_cola(pix_key="", receiver_name="X", city="Y", amount_brl=10.0) is None

    db_file = str(tmp_path / "cli_auth.db")
    assert auth_cli_main(["--db", db_file, "create-admin", "--email", "cli@exemplo.org", "--password", "CliPass123"]) == 0
    assert auth_cli_main(["--db", db_file, "generate-vouchers", "--count", "3"]) == 0
    assert auth_cli_main(["--db", db_file, "list-vouchers"]) == 0
    assert auth_cli_main(["--db", db_file, "set-pix", "--key", "pix@exemplo.org", "--name", "Admin", "--city", "Fortaleza"]) == 0
    out = capsys.readouterr().out
    assert "3 voucher(s) gerado(s)" in out
    assert "VCH-" in out
    assert "Configuração Pix salva" in out
