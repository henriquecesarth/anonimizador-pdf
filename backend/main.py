"""Aplicação FastAPI, controle de acesso (vouchers/Pix), sessão efêmera de PDF e rotas HTTP sem log de PII."""

from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

import fitz
from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import FileResponse

if hasattr(fitz, "TOOLS"):
    fitz.TOOLS.mupdf_display_errors(False)

from backend.auth_store import (
    ALL_PLAN_LABELS,
    DEFAULT_SESSION_TTL_SECONDS,
    PAID_PLANS,
    AuthError,
    AuthStore,
    PaidPlanCode,
    UserRecord,
    VoucherRecord,
    gerar_pix_copia_e_cola,
)
from backend.models import (
    AdminApproveUserRequest,
    AdminOverviewResponse,
    AdminPixConfigRequest,
    AdminPixConfigResponse,
    AdminUpdateUserStatusRequest,
    AnaliseResponse,
    AplicarRequest,
    GenerateVouchersRequest,
    LoginRequest,
    PaidPlanLiteral,
    PixPaymentDetailsResponse,
    PlanInfoResponse,
    PlansOverviewResponse,
    RegisterRequest,
    ReportPixPaymentRequest,
    UserProfileResponse,
    VoucherItemResponse,
    VoucherQuotaResponse,
)
from backend.pdf_engine import aplicar_substituicoes_pdf
from backend.pii_detector import (
    PiiDetector,
    analisar_paginas,
    criar_detector_padrao,
    silence_anonimizador_library_loggers,
)

_FRONTEND_INDEX = Path(__file__).resolve().parent.parent / "frontend" / "index.html"
_DEFAULT_TTL_SECONDS = 900.0
_MAX_PDF_BYTES = 50 * 1024 * 1024  # 50 MB
_SESSION_COOKIE_NAME = "pdf_sub_session"

api_logger = logging.getLogger("pdf_substituidor.api")


@dataclass(frozen=True)
class _SessionEntry:
    pdf_bytes: bytes
    total_paginas: int
    owner_user_id: int
    expires_at: float


class EphemeralSessionStore:
    """Armazenamento efêmero em memória com TTL, dono autenticado e limpeza imediata pós-uso."""

    def __init__(self, ttl_seconds: float = _DEFAULT_TTL_SECONDS) -> None:
        self._ttl_seconds = max(0.01, float(ttl_seconds))
        self._lock = threading.Lock()
        self._entries: dict[str, _SessionEntry] = {}

    @property
    def ttl_seconds(self) -> float:
        return self._ttl_seconds

    def _purge_expired_locked(self, now: float) -> None:
        expiradas = [sid for sid, item in self._entries.items() if item.expires_at <= now]
        for sid in expiradas:
            self._entries.pop(sid, None)

    def purge_expired(self) -> int:
        now = time.monotonic()
        with self._lock:
            antes = len(self._entries)
            self._purge_expired_locked(now)
            return antes - len(self._entries)

    def create(self, pdf_bytes: bytes, total_paginas: int, *, owner_user_id: int) -> str:
        now = time.monotonic()
        session_id = str(uuid.uuid4())
        entry = _SessionEntry(
            pdf_bytes=pdf_bytes,
            total_paginas=total_paginas,
            owner_user_id=owner_user_id,
            expires_at=now + self._ttl_seconds,
        )
        with self._lock:
            self._purge_expired_locked(now)
            self._entries[session_id] = entry
        return session_id

    def get(self, session_id: str) -> _SessionEntry | None:
        now = time.monotonic()
        with self._lock:
            self._purge_expired_locked(now)
            return self._entries.get(session_id)

    def pop_for_owner(self, session_id: str, owner_user_id: int) -> _SessionEntry | None:
        now = time.monotonic()
        with self._lock:
            self._purge_expired_locked(now)
            entry = self._entries.get(session_id)
            if entry is None or entry.owner_user_id != owner_user_id:
                return None
            return self._entries.pop(session_id, None)

    def delete(self, session_id: str) -> bool:
        with self._lock:
            return self._entries.pop(session_id, None) is not None

    def count(self) -> int:
        now = time.monotonic()
        with self._lock:
            self._purge_expired_locked(now)
            return len(self._entries)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


def _resolve_ttl_from_env() -> float:
    raw = os.getenv("PDF_SESSION_TTL_SECONDS", "").strip()
    if not raw:
        return _DEFAULT_TTL_SECONDS
    try:
        val = float(raw)
        return val if val > 0 else _DEFAULT_TTL_SECONDS
    except ValueError:
        return _DEFAULT_TTL_SECONDS


def _cookie_secure_flag() -> bool:
    return os.getenv("COOKIE_SECURE", "").strip().lower() in {"1", "true", "yes"}


def _plans_list_response() -> list[PlanInfoResponse]:
    return [
        PlanInfoResponse(
            code=spec.code,
            label=spec.label,
            price_brl=spec.price_brl,
            duration_days=spec.duration_days,
            description=spec.description,
        )
        for spec in PAID_PLANS.values()
    ]


def _build_pix_details(auth_store: AuthStore, user: UserRecord, plan_override: PaidPlanCode | None = None) -> PixPaymentDetailsResponse:
    chosen_plan: PaidPlanCode = plan_override or (user.plan if user.plan in PAID_PLANS else "monthly")  # type: ignore[assignment]
    spec = PAID_PLANS[chosen_plan]
    cfg = auth_store.get_pix_config()
    ref = user.payment_ref or f"USR{user.id:04d}"
    copia_e_cola = gerar_pix_copia_e_cola(
        pix_key=cfg.pix_key,
        receiver_name=cfg.receiver_name,
        city=cfg.city,
        amount_brl=spec.price_brl,
        txid=ref,
    )
    return PixPaymentDetailsResponse(
        pix_key=cfg.pix_key,
        receiver_name=cfg.receiver_name,
        city=cfg.city,
        instructions=cfg.instructions,
        plan_code=spec.code,
        plan_label=spec.label,
        amount_brl=spec.price_brl,
        payment_ref=ref,
        copia_e_cola=copia_e_cola,
    )


def _user_to_profile(auth_store: AuthStore, user: UserRecord, *, include_pix: bool = True) -> UserProfileResponse:
    eff = user.effective_status()
    pix_payment = None
    if include_pix and not user.is_admin and eff in {"pending_payment", "expired"}:
        pix_payment = _build_pix_details(auth_store, user)
    return UserProfileResponse(
        id=user.id,
        email=user.email,
        is_admin=user.is_admin,
        status=user.status,
        effective_status=eff,
        plan=user.plan,
        plan_label=ALL_PLAN_LABELS.get(user.plan, user.plan),
        access_expires_at=user.access_expires_at,
        can_use_tool=user.can_use_tool(),
        payment_ref=user.payment_ref,
        payment_reported_at=user.payment_reported_at,
        payment_note=user.payment_note,
        created_at=user.created_at,
        approved_at=user.approved_at,
        pix_payment=pix_payment,
    )


def _voucher_to_response(v: VoucherRecord) -> VoucherItemResponse:
    return VoucherItemResponse(
        id=v.id,
        code=v.code,
        status=v.status,
        used_by_email=v.used_by_email,
        created_at=v.created_at,
        used_at=v.used_at,
        revoked_at=v.revoked_at,
    )


def _set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=_SESSION_COOKIE_NAME,
        value=token,
        max_age=DEFAULT_SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=_cookie_secure_flag(),
        path="/",
    )


def create_app(
    detector: PiiDetector | None = None,
    session_ttl_seconds: float | None = None,
    auth_db_path: str | Path | None = None,
) -> FastAPI:
    """Fábrica da aplicação FastAPI com autenticação, vouchers e sessão efêmera de PDF."""
    ttl = session_ttl_seconds if session_ttl_seconds is not None else _resolve_ttl_from_env()
    session_store = EphemeralSessionStore(ttl_seconds=ttl)
    auth_store = AuthStore(db_path=auth_db_path)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        silence_anonimizador_library_loggers()
        if hasattr(fitz, "TOOLS"):
            fitz.TOOLS.mupdf_display_errors(False)
        yield
        session_store.clear()

    application = FastAPI(
        title="pdf-substituidor",
        version="0.2.0",
        description="Identificação e substituição automática de nomes em PDFs digitais.",
        lifespan=lifespan,
    )
    application.state.session_store = session_store
    application.state.auth_store = auth_store
    application.state.detector = detector

    def _obter_detector() -> PiiDetector:
        if application.state.detector is None:
            application.state.detector = criar_detector_padrao()
        return application.state.detector

    def _require_authenticated_user(request: Request) -> UserRecord:
        token = request.cookies.get(_SESSION_COOKIE_NAME)
        user = auth_store.get_user_by_session_token(token)
        if user is None:
            raise HTTPException(status_code=401, detail="Faça login para acessar esta funcionalidade.")
        return user

    def _require_active_user(user: UserRecord = Depends(_require_authenticated_user)) -> UserRecord:
        eff = user.effective_status()
        if eff == "active":
            return user
        if eff == "pending_payment":
            raise HTTPException(
                status_code=403,
                detail="Seu acesso está aguardando a confirmação do Pix pelo administrador.",
            )
        if eff == "expired":
            raise HTTPException(
                status_code=403,
                detail="Seu plano expirou. Realize o Pix de renovação e aguarde a liberação.",
            )
        raise HTTPException(status_code=403, detail="Sua conta está bloqueada.")

    def _require_admin_user(user: UserRecord = Depends(_require_authenticated_user)) -> UserRecord:
        if not user.is_admin or user.status == "blocked":
            raise HTTPException(status_code=403, detail="Acesso restrito ao administrador.")
        return user

    @application.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        if not _FRONTEND_INDEX.is_file():
            raise HTTPException(status_code=404, detail="Interface não encontrada.")
        return FileResponse(_FRONTEND_INDEX, media_type="text/html")

    @application.get("/api/health", include_in_schema=False)
    async def healthcheck() -> dict[str, str]:
        return {"status": "ok"}

    # -----------------------------------------------------------------------
    # Rotas de autenticação, planos e confirmação de Pix
    # -----------------------------------------------------------------------

    @application.get("/api/auth/plans", response_model=PlansOverviewResponse)
    async def listar_planos() -> PlansOverviewResponse:
        return PlansOverviewResponse(plans=_plans_list_response())

    @application.post("/api/auth/register", response_model=UserProfileResponse, status_code=201)
    async def registrar_usuario(payload: RegisterRequest, response: Response) -> UserProfileResponse:
        try:
            user = auth_store.register_user(
                email=payload.email,
                password=payload.password,
                voucher_code=payload.voucher_code,
                plan=payload.plan,
            )
        except AuthError as exc:
            api_logger.warning("op=register status=%d error_code=%s", exc.status_code, exc.error_code)
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

        token = auth_store.create_session(user.id)
        _set_session_cookie(response, token)
        api_logger.info(
            "op=register user_id=%d plan=%s status_account=%s status=201",
            user.id,
            user.plan,
            user.status,
        )
        return _user_to_profile(auth_store, user)

    @application.post("/api/auth/login", response_model=UserProfileResponse)
    async def autenticar_usuario(payload: LoginRequest, response: Response) -> UserProfileResponse:
        try:
            user = auth_store.authenticate(email=payload.email, password=payload.password)
        except AuthError as exc:
            api_logger.warning("op=login status=%d error_code=%s", exc.status_code, exc.error_code)
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

        if user.status == "blocked":
            api_logger.warning("op=login user_id=%d status=403 error_code=account_blocked", user.id)
            raise HTTPException(status_code=403, detail="Esta conta foi bloqueada pelo administrador.")

        token = auth_store.create_session(user.id)
        _set_session_cookie(response, token)
        api_logger.info(
            "op=login user_id=%d plan=%s effective_status=%s status=200",
            user.id,
            user.plan,
            user.effective_status(),
        )
        return _user_to_profile(auth_store, user)

    @application.post("/api/auth/logout")
    async def sair_sessao(request: Request, response: Response) -> dict[str, str]:
        token = request.cookies.get(_SESSION_COOKIE_NAME)
        auth_store.revoke_session(token)
        response.delete_cookie(key=_SESSION_COOKIE_NAME, path="/")
        return {"status": "ok"}

    @application.get("/api/auth/me", response_model=UserProfileResponse)
    async def obter_usuario_atual(user: UserRecord = Depends(_require_authenticated_user)) -> UserProfileResponse:
        return _user_to_profile(auth_store, user)

    @application.get("/api/auth/pix-preview", response_model=PixPaymentDetailsResponse)
    async def preview_pix_plano(
        plan: PaidPlanLiteral = Query(...),
        user: UserRecord = Depends(_require_authenticated_user),
    ) -> PixPaymentDetailsResponse:
        return _build_pix_details(auth_store, user, plan_override=plan)

    @application.post("/api/auth/report-payment", response_model=UserProfileResponse)
    async def informar_pagamento_pix(
        payload: ReportPixPaymentRequest,
        user: UserRecord = Depends(_require_authenticated_user),
    ) -> UserProfileResponse:
        try:
            updated = auth_store.report_pix_payment(
                user_id=user.id,
                note=payload.note,
                plan=payload.plan,
            )
        except AuthError as exc:
            api_logger.warning("op=report_payment user_id=%d status=%d error_code=%s", user.id, exc.status_code, exc.error_code)
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

        api_logger.info("op=report_payment user_id=%d plan=%s status=200", updated.id, updated.plan)
        return _user_to_profile(auth_store, updated)

    # -----------------------------------------------------------------------
    # Rotas administrativas (vouchers até 7, liberação manual Pix e config Pix)
    # -----------------------------------------------------------------------

    @application.get("/api/admin/overview", response_model=AdminOverviewResponse)
    async def admin_overview(_admin: UserRecord = Depends(_require_admin_user)) -> AdminOverviewResponse:
        quota = auth_store.get_voucher_quota()
        vouchers = [_voucher_to_response(v) for v in auth_store.list_vouchers()]
        users = [_user_to_profile(auth_store, u, include_pix=False) for u in auth_store.list_users()]
        cfg = auth_store.get_pix_config()
        return AdminOverviewResponse(
            quota=VoucherQuotaResponse(**quota),
            vouchers=vouchers,
            users=users,
            pix_config=AdminPixConfigResponse(
                pix_key=cfg.pix_key,
                receiver_name=cfg.receiver_name,
                city=cfg.city,
                instructions=cfg.instructions,
            ),
            plans=_plans_list_response(),
        )

    @application.post("/api/admin/vouchers", response_model=list[VoucherItemResponse], status_code=201)
    async def admin_gerar_vouchers(
        payload: GenerateVouchersRequest,
        admin: UserRecord = Depends(_require_admin_user),
    ) -> list[VoucherItemResponse]:
        try:
            created = auth_store.generate_vouchers(count=payload.count)
        except AuthError as exc:
            api_logger.warning("op=admin_generate_vouchers admin_id=%d status=%d error_code=%s", admin.id, exc.status_code, exc.error_code)
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

        api_logger.info("op=admin_generate_vouchers admin_id=%d count=%d status=201", admin.id, len(created))
        return [_voucher_to_response(v) for v in created]

    @application.post("/api/admin/vouchers/{voucher_id}/revoke", response_model=VoucherItemResponse)
    async def admin_revogar_voucher(
        voucher_id: int,
        admin: UserRecord = Depends(_require_admin_user),
    ) -> VoucherItemResponse:
        try:
            revoked = auth_store.revoke_voucher(voucher_id)
        except AuthError as exc:
            api_logger.warning("op=admin_revoke_voucher admin_id=%d status=%d error_code=%s", admin.id, exc.status_code, exc.error_code)
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

        api_logger.info("op=admin_revoke_voucher admin_id=%d voucher_id=%d status=200", admin.id, voucher_id)
        return _voucher_to_response(revoked)

    @application.post("/api/admin/users/{user_id}/approve", response_model=UserProfileResponse)
    async def admin_aprovar_usuario(
        user_id: int,
        payload: AdminApproveUserRequest,
        admin: UserRecord = Depends(_require_admin_user),
    ) -> UserProfileResponse:
        try:
            approved = auth_store.approve_user_access(user_id=user_id, plan=payload.plan)
        except AuthError as exc:
            api_logger.warning("op=admin_approve_user admin_id=%d target_user_id=%d status=%d error_code=%s", admin.id, user_id, exc.status_code, exc.error_code)
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

        api_logger.info(
            "op=admin_approve_user admin_id=%d target_user_id=%d plan=%s status=200",
            admin.id,
            approved.id,
            approved.plan,
        )
        return _user_to_profile(auth_store, approved, include_pix=False)

    @application.post("/api/admin/users/{user_id}/status", response_model=UserProfileResponse)
    async def admin_atualizar_status_usuario(
        user_id: int,
        payload: AdminUpdateUserStatusRequest,
        admin: UserRecord = Depends(_require_admin_user),
    ) -> UserProfileResponse:
        try:
            updated = auth_store.set_user_status(
                user_id=user_id,
                status=payload.status,
                acting_admin_id=admin.id,
            )
        except AuthError as exc:
            api_logger.warning("op=admin_user_status admin_id=%d target_user_id=%d status=%d error_code=%s", admin.id, user_id, exc.status_code, exc.error_code)
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

        api_logger.info(
            "op=admin_user_status admin_id=%d target_user_id=%d new_status=%s status=200",
            admin.id,
            updated.id,
            updated.status,
        )
        return _user_to_profile(auth_store, updated, include_pix=False)

    @application.put("/api/admin/pix-config", response_model=AdminPixConfigResponse)
    async def admin_salvar_pix_config(
        payload: AdminPixConfigRequest,
        admin: UserRecord = Depends(_require_admin_user),
    ) -> AdminPixConfigResponse:
        cfg = auth_store.update_pix_config(
            pix_key=payload.pix_key,
            receiver_name=payload.receiver_name,
            city=payload.city,
            instructions=payload.instructions,
        )
        api_logger.info("op=admin_pix_config admin_id=%d configured=%s status=200", admin.id, bool(cfg.pix_key))
        return AdminPixConfigResponse(
            pix_key=cfg.pix_key,
            receiver_name=cfg.receiver_name,
            city=cfg.city,
            instructions=cfg.instructions,
        )

    # -----------------------------------------------------------------------
    # Rotas de análise e substituição de PDF (protegidas por acesso ativo)
    # -----------------------------------------------------------------------

    @application.post("/api/analisar", response_model=AnaliseResponse)
    async def analisar_pdf(
        file: UploadFile | None = File(default=None),
        arquivo: UploadFile | None = File(default=None),
        user: UserRecord = Depends(_require_active_user),
    ) -> AnaliseResponse:
        t0 = time.perf_counter()
        upload = file or arquivo
        if upload is None:
            api_logger.warning("op=analisar user_id=%d status=400 error_code=missing_file duration_ms=0", user.id)
            raise HTTPException(status_code=400, detail="Nenhum arquivo PDF enviado.")

        try:
            pdf_bytes = await upload.read()
        finally:
            await upload.close()

        if not pdf_bytes:
            api_logger.warning("op=analisar user_id=%d status=400 error_code=empty_file duration_ms=0", user.id)
            raise HTTPException(status_code=400, detail="Arquivo enviado está vazio.")

        if len(pdf_bytes) > _MAX_PDF_BYTES:
            api_logger.warning("op=analisar user_id=%d status=413 error_code=file_too_large duration_ms=0", user.id)
            raise HTTPException(status_code=413, detail="Arquivo excede o limite máximo permitido.")

        try:
            doc = fitz.open(stream=pdf_bytes, filetype="pdf")
        except Exception as exc:
            api_logger.warning("op=analisar user_id=%d status=400 error_code=invalid_pdf duration_ms=0", user.id)
            raise HTTPException(status_code=400, detail="O arquivo enviado não é um PDF válido.") from exc

        try:
            if doc.is_encrypted:
                api_logger.warning("op=analisar user_id=%d status=400 error_code=encrypted_pdf duration_ms=0", user.id)
                raise HTTPException(status_code=400, detail="PDFs protegidos por senha não são suportados.")
            total_paginas = len(doc)
            if total_paginas == 0:
                api_logger.warning("op=analisar user_id=%d status=400 error_code=empty_pdf_pages duration_ms=0", user.id)
                raise HTTPException(status_code=400, detail="O PDF não possui páginas.")
            paginas = [page.get_text("text") or "" for page in doc]
        finally:
            doc.close()

        active_detector = _obter_detector()
        grupos = analisar_paginas(paginas, active_detector)

        avisos: list[str] = []
        if not any(p.strip() for p in paginas):
            avisos.append(
                "Nenhuma camada de texto selecionável foi encontrada; PDFs escaneados sem OCR não são suportados."
            )

        session_id = session_store.create(
            pdf_bytes=pdf_bytes,
            total_paginas=total_paginas,
            owner_user_id=user.id,
        )
        duration_ms = round((time.perf_counter() - t0) * 1000, 2)
        api_logger.info(
            "op=analisar user_id=%d session_id=%s pages=%d groups=%d detector=%s duration_ms=%.2f status=200",
            user.id,
            session_id,
            total_paginas,
            len(grupos),
            active_detector.backend_name,
            duration_ms,
        )

        return AnaliseResponse(
            session_id=session_id,
            total_paginas=total_paginas,
            detector_ativo=active_detector.backend_name,
            grupos=grupos,
            avisos=avisos,
        )

    @application.post("/api/aplicar")
    async def aplicar_substituicoes(
        payload: AplicarRequest,
        user: UserRecord = Depends(_require_active_user),
    ) -> Response:
        t0 = time.perf_counter()
        entry = session_store.pop_for_owner(payload.session_id, user.id)
        if entry is None:
            duration_ms = round((time.perf_counter() - t0) * 1000, 2)
            api_logger.warning(
                "op=aplicar user_id=%d session_id=%s status=404 error_code=session_not_found duration_ms=%.2f",
                user.id,
                payload.session_id,
                duration_ms,
            )
            raise HTTPException(status_code=404, detail="Sessão não encontrada ou expirada.")

        try:
            pdf_final, stats = aplicar_substituicoes_pdf(
                pdf_bytes=entry.pdf_bytes,
                substituicoes=payload.substituicoes,
                termos_manuais=payload.termos_manuais,
            )
        except Exception as exc:
            duration_ms = round((time.perf_counter() - t0) * 1000, 2)
            api_logger.error(
                "op=aplicar user_id=%d session_id=%s status=500 error_code=redaction_error duration_ms=%.2f",
                user.id,
                payload.session_id,
                duration_ms,
            )
            raise HTTPException(status_code=500, detail="Falha ao processar redação e substituição no PDF.") from exc
        finally:
            session_store.delete(payload.session_id)

        duration_ms = round((time.perf_counter() - t0) * 1000, 2)
        api_logger.info(
            "op=aplicar user_id=%d session_id=%s pages=%d active_rules=%d redactions=%d duration_ms=%.2f status=200",
            user.id,
            payload.session_id,
            stats.total_paginas,
            stats.total_pares_ativos,
            stats.total_redacoes_aplicadas,
            duration_ms,
        )

        return Response(
            content=pdf_final,
            media_type="application/pdf",
            headers={
                "Content-Disposition": 'attachment; filename="documento_substituido.pdf"',
                "Cache-Control": "no-store",
            },
        )

    return application


app = create_app()
