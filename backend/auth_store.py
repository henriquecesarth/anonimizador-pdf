"""Armazenamento SQLite de contas, vouchers (limite de 7 vagas gratuitas), sessões e aprovação Pix.

IMPORTANTE (LGPD): este módulo persiste APENAS metadados mínimos de controle de acesso
(e-mail, hash de senha, plano, status, vouchers e referência Pix). Nunca armazena PDFs,
texto extraído, entidades detectadas, substitutos ou nomes de arquivos enviados.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import threading
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

MAX_FREE_VOUCHERS = 7
DEFAULT_SESSION_TTL_SECONDS = 7 * 24 * 3600
_VOUCHER_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

PlanCode = Literal["admin", "voucher", "monthly", "annual", "lifetime"]
PaidPlanCode = Literal["monthly", "annual", "lifetime"]
UserStatusCode = Literal["active", "pending_payment", "blocked"]
EffectiveStatusCode = Literal["active", "pending_payment", "expired", "blocked"]


@dataclass(frozen=True)
class PlanSpec:
    code: PaidPlanCode
    label: str
    price_brl: float
    duration_days: int | None
    description: str


PAID_PLANS: dict[PaidPlanCode, PlanSpec] = {
    "monthly": PlanSpec(
        code="monthly",
        label="Mensal",
        price_brl=10.00,
        duration_days=30,
        description="Acesso completo por 30 dias via Pix.",
    ),
    "annual": PlanSpec(
        code="annual",
        label="Anual",
        price_brl=60.00,
        duration_days=365,
        description="Acesso completo por 12 meses (economia de 50%).",
    ),
    "lifetime": PlanSpec(
        code="lifetime",
        label="Pagamento Único (Vitalício)",
        price_brl=120.00,
        duration_days=None,
        description="Pague uma única vez e tenha acesso permanente.",
    ),
}

ALL_PLAN_LABELS: dict[str, str] = {
    "admin": "Administrador",
    "voucher": "Voucher",
    **{code: spec.label for code, spec in PAID_PLANS.items()},
}


class AuthError(Exception):
    """Erro de regra de negócio de autenticação, voucher ou permissão."""

    def __init__(self, message: str, status_code: int = 400, error_code: str = "auth_error") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code


@dataclass(frozen=True)
class UserRecord:
    id: int
    email: str
    is_admin: bool
    status: UserStatusCode
    plan: PlanCode
    access_expires_at: str | None
    payment_ref: str | None
    payment_reported_at: str | None
    payment_note: str | None
    created_at: str
    approved_at: str | None

    def effective_status(self, now: datetime | None = None) -> EffectiveStatusCode:
        if self.status == "blocked":
            return "blocked"
        if self.is_admin:
            return "active"
        if self.status == "pending_payment":
            return "pending_payment"
        if self.access_expires_at:
            ref_now = now or _utc_now()
            exp = _parse_iso(self.access_expires_at)
            if exp is not None and ref_now >= exp:
                return "expired"
        return "active"

    def can_use_tool(self, now: datetime | None = None) -> bool:
        return self.effective_status(now) == "active"


@dataclass(frozen=True)
class VoucherRecord:
    id: int
    code: str
    status: str
    used_by_email: str | None
    created_at: str
    used_at: str | None
    revoked_at: str | None


@dataclass(frozen=True)
class PixConfig:
    pix_key: str
    receiver_name: str
    city: str
    instructions: str


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_iso(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def normalize_email(email: str) -> str:
    cleaned = email.strip().lower()
    if not _EMAIL_RE.match(cleaned) or len(cleaned) > 254:
        raise AuthError("Informe um endereço de e-mail válido.", status_code=400, error_code="invalid_email")
    return cleaned


def validate_password(password: str) -> None:
    if len(password) < 6 or len(password) > 128:
        raise AuthError(
            "A senha deve ter entre 6 e 128 caracteres.",
            status_code=400,
            error_code="invalid_password",
        )


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, salt_hex, dk_hex = stored_hash.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(dk_hex)
    except ValueError:
        return False
    actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=len(expected))
    return hmac.compare_digest(actual, expected)


def _hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _generate_voucher_code() -> str:
    p1 = "".join(secrets.choice(_VOUCHER_ALPHABET) for _ in range(4))
    p2 = "".join(secrets.choice(_VOUCHER_ALPHABET) for _ in range(4))
    return f"VCH-{p1}-{p2}"


def _generate_payment_ref() -> str:
    code = "".join(secrets.choice(_VOUCHER_ALPHABET) for _ in range(6))
    return f"PIX{code}"


def _sanitize_emv_text(text: str, max_len: int, fallback: str) -> str:
    normalized = unicodedata.normalize("NFKD", text or "")
    ascii_only = "".join(ch for ch in normalized if 32 <= ord(ch) <= 126)
    cleaned = " ".join(ascii_only.split()).upper()[:max_len].strip()
    return cleaned or fallback


def _emv_field(field_id: str, value: str) -> str:
    return f"{field_id}{len(value):02d}{value}"


def _crc16_ccitt(payload: str) -> str:
    crc = 0xFFFF
    for byte in payload.encode("utf-8"):
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return f"{crc:04X}"


def gerar_pix_copia_e_cola(
    *,
    pix_key: str,
    receiver_name: str,
    city: str,
    amount_brl: float,
    txid: str = "***",
) -> str | None:
    """Gera código Pix Copia e Cola (BR Code / EMVCo padrão Banco Central)."""
    chave = (pix_key or "").strip()
    if not chave:
        return None

    nome = _sanitize_emv_text(receiver_name, 25, "RECEBEDOR")
    cidade = _sanitize_emv_text(city, 15, "BRASILIA")
    txid_clean = re.sub(r"[^A-Za-z0-9]", "", txid or "")[:25] or "***"

    merchant_account = _emv_field("00", "br.gov.bcb.pix") + _emv_field("01", chave)
    additional_data = _emv_field("05", txid_clean)

    partes = [
        _emv_field("00", "01"),  # Payload Format Indicator
        _emv_field("26", merchant_account),  # Merchant Account Information (Pix)
        _emv_field("52", "0000"),  # Merchant Category Code
        _emv_field("53", "986"),  # BRL
        _emv_field("54", f"{amount_brl:.2f}"),  # Amount
        _emv_field("58", "BR"),  # Country Code
        _emv_field("59", nome),
        _emv_field("60", cidade),
        _emv_field("62", additional_data),
    ]
    sem_crc = "".join(partes) + "6304"
    return sem_crc + _crc16_ccitt(sem_crc)


def resolve_default_db_path() -> Path:
    raw = os.getenv("AUTH_DB_PATH", "").strip()
    if raw:
        return Path(raw)
    return Path(__file__).resolve().parent.parent / "data" / "auth.db"


class AuthStore:
    """Repositório SQLite thread-safe para contas, vouchers, sessões e config Pix."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        *,
        session_ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS,
    ) -> None:
        self._db_path = Path(db_path) if db_path is not None else resolve_default_db_path()
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._session_ttl_seconds = max(60, int(session_ttl_seconds))
        self._lock = threading.RLock()
        self._init_schema()
        self._bootstrap_from_env()

    @property
    def db_path(self) -> Path:
        return self._db_path

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), isolation_level=None, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    is_admin INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    plan TEXT NOT NULL,
                    access_expires_at TEXT,
                    payment_ref TEXT,
                    payment_reported_at TEXT,
                    payment_note TEXT,
                    created_at TEXT NOT NULL,
                    approved_at TEXT
                );

                CREATE TABLE IF NOT EXISTS vouchers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    code TEXT NOT NULL UNIQUE,
                    status TEXT NOT NULL,
                    used_by_user_id INTEGER REFERENCES users(id),
                    created_at TEXT NOT NULL,
                    used_at TEXT,
                    revoked_at TEXT
                );

                CREATE TABLE IF NOT EXISTS auth_sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id);
                CREATE INDEX IF NOT EXISTS idx_vouchers_status ON vouchers(status);

                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )

    def _bootstrap_from_env(self) -> None:
        admin_email = os.getenv("ADMIN_EMAIL", "").strip()
        admin_password = os.getenv("ADMIN_PASSWORD", "").strip()
        if admin_email and admin_password:
            try:
                self.ensure_admin(admin_email, admin_password)
            except AuthError:
                pass

    @staticmethod
    def _row_to_user(row: sqlite3.Row) -> UserRecord:
        return UserRecord(
            id=int(row["id"]),
            email=str(row["email"]),
            is_admin=bool(row["is_admin"]),
            status=row["status"],
            plan=row["plan"],
            access_expires_at=row["access_expires_at"],
            payment_ref=row["payment_ref"],
            payment_reported_at=row["payment_reported_at"],
            payment_note=row["payment_note"],
            created_at=str(row["created_at"]),
            approved_at=row["approved_at"],
        )

    def ensure_admin(self, email: str, password: str) -> UserRecord:
        """Cria ou atualiza uma conta administrativa ativa."""
        norm_email = normalize_email(email)
        validate_password(password)
        pwd_hash = hash_password(password)
        now_iso = _iso_utc(_utc_now())

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute("SELECT * FROM users WHERE email = ?", (norm_email,)).fetchone()
                if existing is not None:
                    conn.execute(
                        """
                        UPDATE users
                        SET password_hash = ?, is_admin = 1, status = 'active',
                            plan = 'admin', access_expires_at = NULL, approved_at = COALESCE(approved_at, ?)
                        WHERE id = ?
                        """,
                        (pwd_hash, now_iso, existing["id"]),
                    )
                    row = conn.execute("SELECT * FROM users WHERE id = ?", (existing["id"],)).fetchone()
                else:
                    cur = conn.execute(
                        """
                        INSERT INTO users (
                            email, password_hash, is_admin, status, plan,
                            access_expires_at, created_at, approved_at
                        )
                        VALUES (?, ?, 1, 'active', 'admin', NULL, ?, ?)
                        """,
                        (norm_email, pwd_hash, now_iso, now_iso),
                    )
                    row = conn.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
                conn.execute("COMMIT")
                return self._row_to_user(row)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def has_any_admin(self) -> bool:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM users WHERE is_admin = 1").fetchone()
            return int(row["cnt"]) > 0

    def get_pix_config(self) -> PixConfig:
        defaults = {
            "pix_key": os.getenv("PIX_KEY", "").strip(),
            "pix_receiver_name": os.getenv("PIX_RECEIVER_NAME", "").strip() or "Administrador",
            "pix_city": os.getenv("PIX_CITY", "").strip() or "BRASILIA",
            "pix_instructions": os.getenv("PIX_INSTRUCTIONS", "").strip()
            or "Faça o Pix no valor do plano escolhido, clique em 'Já fiz o Pix' e aguarde a liberação manual.",
        }
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT key, value FROM app_settings WHERE key IN ('pix_key', 'pix_receiver_name', 'pix_city', 'pix_instructions')"
            ).fetchall()
        saved = {str(r["key"]): str(r["value"]) for r in rows}
        return PixConfig(
            pix_key=saved.get("pix_key", defaults["pix_key"]),
            receiver_name=saved.get("pix_receiver_name", defaults["pix_receiver_name"]),
            city=saved.get("pix_city", defaults["pix_city"]),
            instructions=saved.get("pix_instructions", defaults["pix_instructions"]),
        )

    def update_pix_config(
        self,
        *,
        pix_key: str,
        receiver_name: str,
        city: str,
        instructions: str,
    ) -> PixConfig:
        items = {
            "pix_key": pix_key.strip()[:140],
            "pix_receiver_name": (receiver_name.strip() or "Administrador")[:60],
            "pix_city": (city.strip() or "BRASILIA")[:40],
            "pix_instructions": (
                instructions.strip()
                or "Faça o Pix no valor do plano escolhido, clique em 'Já fiz o Pix' e aguarde a liberação manual."
            )[:400],
        }
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                for key, val in items.items():
                    conn.execute(
                        "INSERT INTO app_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        (key, val),
                    )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return self.get_pix_config()

    def get_voucher_quota(self) -> dict[str, int]:
        """Retorna estatísticas do limite de 7 vagas gratuitas via voucher."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    SUM(CASE WHEN status = 'available' THEN 1 ELSE 0 END) AS available_cnt,
                    SUM(CASE WHEN status = 'used' THEN 1 ELSE 0 END) AS used_cnt
                FROM vouchers
                """
            ).fetchone()
            available = int(row["available_cnt"] or 0)
            used = int(row["used_cnt"] or 0)
            allocated = available + used
            return {
                "max_vouchers": MAX_FREE_VOUCHERS,
                "allocated": allocated,
                "available": available,
                "used": used,
                "remaining_to_generate": max(0, MAX_FREE_VOUCHERS - allocated),
            }

    def generate_vouchers(self, count: int = 1) -> list[VoucherRecord]:
        """Gera até N vouchers gratuitos de uso único respeitando o teto absoluto de 7."""
        if count < 1 or count > MAX_FREE_VOUCHERS:
            raise AuthError(
                f"Informe entre 1 e {MAX_FREE_VOUCHERS} vouchers para gerar.",
                status_code=400,
                error_code="invalid_voucher_count",
            )

        now_iso = _iso_utc(_utc_now())
        created: list[VoucherRecord] = []

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM vouchers WHERE status IN ('available', 'used')"
                ).fetchone()
                allocated = int(row["cnt"])
                if allocated + count > MAX_FREE_VOUCHERS:
                    restantes = max(0, MAX_FREE_VOUCHERS - allocated)
                    raise AuthError(
                        f"Limite máximo de {MAX_FREE_VOUCHERS} vouchers gratuitos atingido (restam {restantes} vaga(s) para gerar).",
                        status_code=409,
                        error_code="voucher_limit_reached",
                    )

                for _ in range(count):
                    for _attempt in range(20):
                        code = _generate_voucher_code()
                        try:
                            cur = conn.execute(
                                "INSERT INTO vouchers (code, status, created_at) VALUES (?, 'available', ?)",
                                (code, now_iso),
                            )
                            created.append(
                                VoucherRecord(
                                    id=int(cur.lastrowid),
                                    code=code,
                                    status="available",
                                    used_by_email=None,
                                    created_at=now_iso,
                                    used_at=None,
                                    revoked_at=None,
                                )
                            )
                            break
                        except sqlite3.IntegrityError:
                            continue
                conn.execute("COMMIT")
                return created
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def revoke_voucher(self, voucher_id: int) -> VoucherRecord:
        """Revoga um voucher ainda não utilizado (devolvendo a vaga ao teto de 7)."""
        now_iso = _iso_utc(_utc_now())
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute("SELECT * FROM vouchers WHERE id = ?", (voucher_id,)).fetchone()
                if row is None:
                    raise AuthError("Voucher não encontrado.", status_code=404, error_code="voucher_not_found")
                if row["status"] == "used":
                    raise AuthError(
                        "Não é possível revogar um voucher já utilizado. Para remover acesso, bloqueie a conta do usuário.",
                        status_code=409,
                        error_code="voucher_already_used",
                    )
                if row["status"] == "revoked":
                    raise AuthError("Voucher já está revogado.", status_code=409, error_code="voucher_already_revoked")
                conn.execute(
                    "UPDATE vouchers SET status = 'revoked', revoked_at = ? WHERE id = ?",
                    (now_iso, voucher_id),
                )
                updated = conn.execute("SELECT * FROM vouchers WHERE id = ?", (voucher_id,)).fetchone()
                conn.execute("COMMIT")
                return VoucherRecord(
                    id=int(updated["id"]),
                    code=str(updated["code"]),
                    status=str(updated["status"]),
                    used_by_email=None,
                    created_at=str(updated["created_at"]),
                    used_at=updated["used_at"],
                    revoked_at=updated["revoked_at"],
                )
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def list_vouchers(self) -> list[VoucherRecord]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT v.id, v.code, v.status, v.created_at, v.used_at, v.revoked_at, u.email AS used_by_email
                FROM vouchers v
                LEFT JOIN users u ON u.id = v.used_by_user_id
                ORDER BY
                    CASE v.status WHEN 'available' THEN 0 WHEN 'used' THEN 1 ELSE 2 END,
                    v.id ASC
                """
            ).fetchall()
        return [
            VoucherRecord(
                id=int(r["id"]),
                code=str(r["code"]),
                status=str(r["status"]),
                used_by_email=r["used_by_email"],
                created_at=str(r["created_at"]),
                used_at=r["used_at"],
                revoked_at=r["revoked_at"],
            )
            for r in rows
        ]

    def register_user(
        self,
        *,
        email: str,
        password: str,
        voucher_code: str | None = None,
        plan: PaidPlanCode | None = None,
    ) -> UserRecord:
        """Registra conta via voucher gratuito (até 7 pessoas) ou plano pago pendente de Pix."""
        norm_email = normalize_email(email)
        validate_password(password)
        pwd_hash = hash_password(password)
        now_iso = _iso_utc(_utc_now())
        cleaned_voucher = (voucher_code or "").strip().upper()

        if not cleaned_voucher and plan not in PAID_PLANS:
            raise AuthError(
                "Informe um código de voucher válido ou escolha um plano pago (Mensal, Anual ou Pagamento Único).",
                status_code=400,
                error_code="missing_voucher_or_plan",
            )

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute("SELECT id FROM users WHERE email = ?", (norm_email,)).fetchone()
                if existing is not None:
                    raise AuthError(
                        "Já existe uma conta cadastrada com este e-mail.",
                        status_code=409,
                        error_code="email_already_exists",
                    )

                if cleaned_voucher:
                    voucher_users = int(
                        conn.execute("SELECT COUNT(*) AS cnt FROM users WHERE plan = 'voucher'").fetchone()["cnt"]
                    )
                    if voucher_users >= MAX_FREE_VOUCHERS:
                        raise AuthError(
                            "Código de voucher inválido ou indisponível. Escolha um plano via Pix para continuar.",
                            status_code=409,
                            error_code="voucher_quota_full",
                        )

                    vrow = conn.execute(
                        "SELECT id, status FROM vouchers WHERE code = ?", (cleaned_voucher,)
                    ).fetchone()
                    if vrow is None or vrow["status"] != "available":
                        raise AuthError(
                            "Código de voucher inválido, já utilizado ou revogado.",
                            status_code=400,
                            error_code="invalid_voucher",
                        )

                    cur = conn.execute(
                        """
                        INSERT INTO users (
                            email, password_hash, is_admin, status, plan,
                            access_expires_at, created_at, approved_at
                        )
                        VALUES (?, ?, 0, 'active', 'voucher', NULL, ?, ?)
                        """,
                        (norm_email, pwd_hash, now_iso, now_iso),
                    )
                    user_id = int(cur.lastrowid)
                    conn.execute(
                        "UPDATE vouchers SET status = 'used', used_by_user_id = ?, used_at = ? WHERE id = ?",
                        (user_id, now_iso, vrow["id"]),
                    )
                else:
                    assert plan in PAID_PLANS
                    payment_ref = _generate_payment_ref()
                    cur = conn.execute(
                        """
                        INSERT INTO users (
                            email, password_hash, is_admin, status, plan,
                            access_expires_at, payment_ref, created_at
                        )
                        VALUES (?, ?, 0, 'pending_payment', ?, NULL, ?, ?)
                        """,
                        (norm_email, pwd_hash, plan, payment_ref, now_iso),
                    )
                    user_id = int(cur.lastrowid)

                user_row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                conn.execute("COMMIT")
                return self._row_to_user(user_row)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def authenticate(self, *, email: str, password: str) -> UserRecord:
        norm_email = normalize_email(email)
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE email = ?", (norm_email,)).fetchone()
        if row is None or not verify_password(password, str(row["password_hash"])):
            raise AuthError("E-mail ou senha incorretos.", status_code=401, error_code="invalid_credentials")
        return self._row_to_user(row)

    def create_session(self, user_id: int) -> str:
        token = secrets.token_urlsafe(32)
        token_hash = _hash_session_token(token)
        now = _utc_now()
        exp = now + timedelta(seconds=self._session_ttl_seconds)

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM auth_sessions WHERE expires_at <= ?", (_iso_utc(now),))
                conn.execute(
                    "INSERT INTO auth_sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
                    (token_hash, user_id, _iso_utc(now), _iso_utc(exp)),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return token

    def get_user_by_session_token(self, token: str | None) -> UserRecord | None:
        if not token:
            return None
        token_hash = _hash_session_token(token)
        now_iso = _iso_utc(_utc_now())
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT u.*
                FROM auth_sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ? AND s.expires_at > ?
                """,
                (token_hash, now_iso),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_user(row)

    def revoke_session(self, token: str | None) -> None:
        if not token:
            return
        token_hash = _hash_session_token(token)
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (token_hash,))

    def get_user(self, user_id: int) -> UserRecord | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return self._row_to_user(row) if row is not None else None

    def report_pix_payment(
        self,
        *,
        user_id: int,
        note: str = "",
        plan: PaidPlanCode | None = None,
    ) -> UserRecord:
        """Registra aviso do usuário de que realizou o Pix (ou pedido de renovação/upgrade)."""
        cleaned_note = " ".join(note.split())[:160]
        now_iso = _iso_utc(_utc_now())

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                if row is None:
                    raise AuthError("Usuário não encontrado.", status_code=404, error_code="user_not_found")
                user = self._row_to_user(row)
                if user.status == "blocked":
                    raise AuthError("Esta conta está bloqueada.", status_code=403, error_code="account_blocked")
                if user.is_admin:
                    raise AuthError("Contas administrativas já têm acesso liberado.", status_code=400, error_code="is_admin")

                target_plan: str = user.plan
                if plan is not None:
                    if plan not in PAID_PLANS:
                        raise AuthError("Plano inválido.", status_code=400, error_code="invalid_plan")
                    target_plan = plan
                elif target_plan not in PAID_PLANS:
                    target_plan = "monthly"

                payment_ref = user.payment_ref or _generate_payment_ref()
                new_status = user.status
                if user.effective_status() == "expired":
                    new_status = "pending_payment"

                conn.execute(
                    """
                    UPDATE users
                    SET plan = ?, status = ?, payment_ref = ?,
                        payment_reported_at = ?, payment_note = ?
                    WHERE id = ?
                    """,
                    (target_plan, new_status, payment_ref, now_iso, cleaned_note or None, user_id),
                )
                updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                conn.execute("COMMIT")
                return self._row_to_user(updated)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def approve_user_access(
        self,
        *,
        user_id: int,
        plan: PaidPlanCode | None = None,
    ) -> UserRecord:
        """Aprova ou renova o acesso de um usuário após confirmação do Pix pelo admin."""
        now = _utc_now()
        now_iso = _iso_utc(now)

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                if row is None:
                    raise AuthError("Usuário não encontrado.", status_code=404, error_code="user_not_found")
                user = self._row_to_user(row)
                if user.is_admin:
                    raise AuthError("Conta administrativa já está ativa.", status_code=400, error_code="is_admin")

                chosen_plan: str = plan if plan is not None else user.plan
                if chosen_plan not in PAID_PLANS:
                    raise AuthError(
                        "Escolha um plano pago válido para aprovação (monthly, annual ou lifetime).",
                        status_code=400,
                        error_code="invalid_plan",
                    )

                spec = PAID_PLANS[chosen_plan]  # type: ignore[index]
                if spec.duration_days is None:
                    new_expires_at = None
                else:
                    base_dt = now
                    current_exp = _parse_iso(user.access_expires_at)
                    if user.status == "active" and current_exp is not None and current_exp > now:
                        base_dt = current_exp
                    new_expires_at = _iso_utc(base_dt + timedelta(days=spec.duration_days))

                conn.execute(
                    """
                    UPDATE users
                    SET status = 'active',
                        plan = ?,
                        access_expires_at = ?,
                        approved_at = ?,
                        payment_reported_at = NULL
                    WHERE id = ?
                    """,
                    (chosen_plan, new_expires_at, now_iso, user_id),
                )
                updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                conn.execute("COMMIT")
                return self._row_to_user(updated)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def set_user_status(
        self,
        *,
        user_id: int,
        status: Literal["active", "blocked"],
        acting_admin_id: int,
    ) -> UserRecord:
        """Bloqueia ou reativa uma conta de usuário."""
        if user_id == acting_admin_id and status == "blocked":
            raise AuthError("Você não pode bloquear a própria conta administrativa.", status_code=400, error_code="self_block")

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                if row is None:
                    raise AuthError("Usuário não encontrado.", status_code=404, error_code="user_not_found")
                conn.execute("UPDATE users SET status = ? WHERE id = ?", (status, user_id))
                if status == "blocked":
                    conn.execute("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,))
                updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                conn.execute("COMMIT")
                return self._row_to_user(updated)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def list_users(self) -> list[UserRecord]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM users
                ORDER BY
                    CASE
                        WHEN status = 'pending_payment' AND payment_reported_at IS NOT NULL THEN 0
                        WHEN status = 'pending_payment' THEN 1
                        WHEN is_admin = 1 THEN 3
                        ELSE 2
                    END,
                    id DESC
                """
            ).fetchall()
        return [self._row_to_user(r) for r in rows]
