"""CLI administrativa local para criar admin, gerar vouchers (até 7) e configurar Pix."""

from __future__ import annotations

import argparse
import getpass
import sys

from backend.auth_store import AuthError, AuthStore


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Administração de acesso do pdf-substituidor.")
    parser.add_argument("--db", default=None, help="Caminho opcional do banco SQLite (padrão: AUTH_DB_PATH ou data/auth.db).")
    sub = parser.add_subparsers(dest="command", required=True)

    p_admin = sub.add_parser("create-admin", help="Cria ou atualiza a conta administradora.")
    p_admin.add_argument("--email", required=True, help="E-mail do administrador.")
    p_admin.add_argument("--password", default=None, help="Senha (se omitida, será solicitada sem eco).")

    p_vouchers = sub.add_parser("generate-vouchers", help="Gera vouchers gratuitos de uso único (teto total: 7).")
    p_vouchers.add_argument("--count", type=int, default=7, help="Quantidade de vouchers a gerar (1..7).")

    sub.add_parser("list-vouchers", help="Lista os vouchers e vagas restantes.")

    p_pix = sub.add_parser("set-pix", help="Configura a chave Pix pessoal e dados exibidos na tela de pagamento.")
    p_pix.add_argument("--key", required=True, help="Chave Pix (CPF, e-mail, telefone ou chave aleatória).")
    p_pix.add_argument("--name", default="Administrador", help="Nome do recebedor (até 25 chars no BR Code).")
    p_pix.add_argument("--city", default="BRASILIA", help="Cidade do recebedor (até 15 chars no BR Code).")
    p_pix.add_argument("--instructions", default="", help="Instruções extras para o pagador.")

    args = parser.parse_args(argv)
    store = AuthStore(db_path=args.db)

    try:
        if args.command == "create-admin":
            password = args.password or getpass.getpass("Senha do administrador: ")
            user = store.ensure_admin(args.email, password)
            print(f"Administrador configurado com sucesso (id={user.id}, email={user.email}).")
        elif args.command == "generate-vouchers":
            created = store.generate_vouchers(count=args.count)
            quota = store.get_voucher_quota()
            print(f"{len(created)} voucher(s) gerado(s) ({quota['allocated']}/{quota['max_vouchers']} vagas alocadas):")
            for v in created:
                print(f"  - {v.code}")
        elif args.command == "list-vouchers":
            quota = store.get_voucher_quota()
            print(
                f"Vouchers: {quota['used']} usado(s), {quota['available']} disponível(is), "
                f"{quota['remaining_to_generate']} vaga(s) restante(s) para gerar (limite {quota['max_vouchers']})."
            )
            for v in store.list_vouchers():
                extra = f" -> usado por {v.used_by_email}" if v.used_by_email else ""
                print(f"  [{v.status.upper():9}] {v.code}{extra}")
        elif args.command == "set-pix":
            cfg = store.update_pix_config(
                pix_key=args.key,
                receiver_name=args.name,
                city=args.city,
                instructions=args.instructions,
            )
            print(f"Configuração Pix salva (chave configurada={bool(cfg.pix_key)}, recebedor={cfg.receiver_name}).")
        return 0
    except AuthError as exc:
        print(f"Erro: {exc.message}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
