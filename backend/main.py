"""Aplicação FastAPI, gerenciamento efêmero de sessão e rotas HTTP sem log de PII."""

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
from fastapi import FastAPI, File, HTTPException, Response, UploadFile

if hasattr(fitz, "TOOLS"):
    fitz.TOOLS.mupdf_display_errors(False)
from fastapi.responses import FileResponse

from backend.models import AnaliseResponse, AplicarRequest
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

api_logger = logging.getLogger("pdf_substituidor.api")


@dataclass(frozen=True)
class _SessionEntry:
    pdf_bytes: bytes
    total_paginas: int
    expires_at: float


class EphemeralSessionStore:
    """Armazenamento efêmero em memória com TTL e limpeza imediata pós-uso."""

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

    def create(self, pdf_bytes: bytes, total_paginas: int) -> str:
        now = time.monotonic()
        session_id = str(uuid.uuid4())
        entry = _SessionEntry(
            pdf_bytes=pdf_bytes,
            total_paginas=total_paginas,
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

    def pop(self, session_id: str) -> _SessionEntry | None:
        now = time.monotonic()
        with self._lock:
            self._purge_expired_locked(now)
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


def create_app(
    detector: PiiDetector | None = None,
    session_ttl_seconds: float | None = None,
) -> FastAPI:
    """Fábrica da aplicação FastAPI com dependências configuráveis."""
    ttl = session_ttl_seconds if session_ttl_seconds is not None else _resolve_ttl_from_env()
    session_store = EphemeralSessionStore(ttl_seconds=ttl)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        silence_anonimizador_library_loggers()
        if hasattr(fitz, "TOOLS"):
            fitz.TOOLS.mupdf_display_errors(False)
        yield
        session_store.clear()

    application = FastAPI(
        title="pdf-substituidor",
        version="0.1.0",
        description="Protótipo local para descoberta de PII e substituição real em PDFs digitais.",
        lifespan=lifespan,
    )
    application.state.session_store = session_store
    application.state.detector = detector

    def _obter_detector() -> PiiDetector:
        if application.state.detector is None:
            application.state.detector = criar_detector_padrao()
        return application.state.detector

    @application.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        if not _FRONTEND_INDEX.is_file():
            raise HTTPException(status_code=404, detail="Interface não encontrada.")
        return FileResponse(_FRONTEND_INDEX, media_type="text/html")

    @application.post("/api/analisar", response_model=AnaliseResponse)
    async def analisar_pdf(
        file: UploadFile | None = File(default=None),
        arquivo: UploadFile | None = File(default=None),
    ) -> AnaliseResponse:
        t0 = time.perf_counter()
        upload = file or arquivo
        if upload is None:
            api_logger.warning("op=analisar status=400 error_code=missing_file duration_ms=0")
            raise HTTPException(status_code=400, detail="Nenhum arquivo PDF enviado.")

        try:
            pdf_bytes = await upload.read()
        finally:
            await upload.close()

        if not pdf_bytes:
            api_logger.warning("op=analisar status=400 error_code=empty_file duration_ms=0")
            raise HTTPException(status_code=400, detail="Arquivo enviado está vazio.")

        if len(pdf_bytes) > _MAX_PDF_BYTES:
            api_logger.warning("op=analisar status=413 error_code=file_too_large duration_ms=0")
            raise HTTPException(status_code=413, detail="Arquivo excede o limite máximo permitido.")

        try:
            doc = fitz.open(stream=pdf_bytes, filetype="pdf")
        except Exception as exc:
            api_logger.warning("op=analisar status=400 error_code=invalid_pdf duration_ms=0")
            raise HTTPException(status_code=400, detail="O arquivo enviado não é um PDF válido.") from exc

        try:
            if doc.is_encrypted:
                api_logger.warning("op=analisar status=400 error_code=encrypted_pdf duration_ms=0")
                raise HTTPException(status_code=400, detail="PDFs protegidos por senha não são suportados.")
            total_paginas = len(doc)
            if total_paginas == 0:
                api_logger.warning("op=analisar status=400 error_code=empty_pdf_pages duration_ms=0")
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
        if active_detector.backend_name != "anonimizador-dp":
            avisos.append(f"Detector em modo fallback ativo ({active_detector.backend_name}).")

        session_id = session_store.create(pdf_bytes=pdf_bytes, total_paginas=total_paginas)
        duration_ms = round((time.perf_counter() - t0) * 1000, 2)
        api_logger.info(
            "op=analisar session_id=%s pages=%d groups=%d detector=%s duration_ms=%.2f status=200",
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
    async def aplicar_substituicoes(payload: AplicarRequest) -> Response:
        t0 = time.perf_counter()
        entry = session_store.pop(payload.session_id)
        if entry is None:
            duration_ms = round((time.perf_counter() - t0) * 1000, 2)
            api_logger.warning(
                "op=aplicar session_id=%s status=404 error_code=session_not_found duration_ms=%.2f",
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
                "op=aplicar session_id=%s status=500 error_code=redaction_error duration_ms=%.2f",
                payload.session_id,
                duration_ms,
            )
            raise HTTPException(status_code=500, detail="Falha ao processar redação e substituição no PDF.") from exc
        finally:
            session_store.delete(payload.session_id)

        duration_ms = round((time.perf_counter() - t0) * 1000, 2)
        api_logger.info(
            "op=aplicar session_id=%s pages=%d active_rules=%d redactions=%d duration_ms=%.2f status=200",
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
