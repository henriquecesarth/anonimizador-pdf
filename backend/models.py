"""Schemas Pydantic para análise, revisão humana e aplicação de substituições."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class OcorrenciaEntidade(BaseModel):
    """Representa uma ocorrência localizada de uma entidade em uma página do PDF."""

    pagina: int = Field(..., ge=1, description="Número da página (1-indexed).")
    contexto: str = Field(..., description="Trecho curto de contexto ao redor da ocorrência.")


class GrupoEntidade(BaseModel):
    """Grupo consolidado de variações de uma entidade detectada para revisão humana."""

    id: str = Field(..., description="Identificador único do grupo na análise.")
    tipo: str = Field(..., description="Categoria da entidade (ex.: PESSOA, CPF, EMAIL).")
    valor_original: str = Field(..., description="Forma principal de exibição da entidade.")
    variacoes: list[str] = Field(..., description="Lista deduplicada das variações encontradas.")
    total_ocorrencias: int = Field(..., ge=1, description="Total de ocorrências no documento.")
    ocorrencias: list[OcorrenciaEntidade] = Field(
        default_factory=list,
        description="Lista de ocorrências por página com contexto.",
    )
    substituto: str = Field(
        default="",
        description="Texto substituto sugerido automaticamente (ex.: Nome 1) ou editado pelo usuário.",
    )
    selecionado: bool = Field(
        default=True,
        description="Indica se o grupo vem marcado por padrão para substituição.",
    )


class AnaliseResponse(BaseModel):
    """Resposta do endpoint de análise do PDF."""

    session_id: str = Field(..., description="Identificador efêmero da sessão (UUID).")
    total_paginas: int = Field(..., ge=0, description="Quantidade total de páginas do PDF.")
    detector_ativo: str = Field(..., description="Identificador do backend de detecção ativo.")
    grupos: list[GrupoEntidade] = Field(
        default_factory=list,
        description="Grupos de entidades ordenados para revisão humana.",
    )
    avisos: list[str] = Field(
        default_factory=list,
        description="Avisos técnicos não sensíveis sobre a análise.",
    )


class ItemSubstituicao(BaseModel):
    """Substituição confirmada pelo usuário para um grupo detectado."""

    id: str = Field(..., description="ID do grupo revisado.")
    variacoes: list[str] = Field(
        default_factory=list,
        description="Variações originais a serem redigidas e substituídas.",
    )
    substituto: str = Field(default="", description="Novo texto substituto.")
    selecionado: bool = Field(
        default=True,
        description="Se False, o grupo foi desmarcado na revisão e não será substituído.",
    )


class TermoManual(BaseModel):
    """Termo adicional informado manualmente pelo usuário para substituição."""

    termo: str = Field(..., description="Texto literal a localizar e substituir.")
    substituto: str = Field(default="", description="Novo texto substituto.")


class AplicarRequest(BaseModel):
    """Payload enviado pelo cliente para gerar o PDF substituído."""

    session_id: str = Field(..., description="ID da sessão efêmera retornada em /api/analisar.")
    substituicoes: list[ItemSubstituicao] = Field(
        default_factory=list,
        description="Lista de grupos com substituições informadas.",
    )
    termos_manuais: list[TermoManual] = Field(
        default_factory=list,
        description="Lista opcional de termos manuais adicionados na revisão.",
    )


# ---------------------------------------------------------------------------
# Controle de acesso, vouchers (máx. 7 gratuitos), planos pagos e aprovação Pix
# ---------------------------------------------------------------------------

PaidPlanLiteral = Literal["monthly", "annual", "lifetime"]


class PlanInfoResponse(BaseModel):
    code: PaidPlanLiteral
    label: str
    price_brl: float
    duration_days: int | None = None
    description: str


class PlansOverviewResponse(BaseModel):
    plans: list[PlanInfoResponse]


class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=6, max_length=128)
    voucher_code: str | None = Field(default=None, max_length=64)
    plan: PaidPlanLiteral | None = Field(default=None)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)


class ReportPixPaymentRequest(BaseModel):
    note: str = Field(default="", max_length=160)
    plan: PaidPlanLiteral | None = Field(default=None)


class PixPaymentDetailsResponse(BaseModel):
    pix_key: str
    receiver_name: str
    city: str
    instructions: str
    plan_code: PaidPlanLiteral
    plan_label: str
    amount_brl: float
    payment_ref: str
    copia_e_cola: str | None = None


class UserProfileResponse(BaseModel):
    id: int
    email: str
    is_admin: bool
    status: str
    effective_status: str
    plan: str
    plan_label: str
    access_expires_at: str | None = None
    can_use_tool: bool
    payment_ref: str | None = None
    payment_reported_at: str | None = None
    payment_note: str | None = None
    created_at: str
    approved_at: str | None = None
    pix_payment: PixPaymentDetailsResponse | None = None


class VoucherItemResponse(BaseModel):
    id: int
    code: str
    status: str
    used_by_email: str | None = None
    created_at: str
    used_at: str | None = None
    revoked_at: str | None = None


class VoucherQuotaResponse(BaseModel):
    max_vouchers: int
    allocated: int
    available: int
    used: int
    remaining_to_generate: int


class GenerateVouchersRequest(BaseModel):
    count: int = Field(default=1, ge=1, le=7)


class AdminApproveUserRequest(BaseModel):
    plan: PaidPlanLiteral | None = Field(default=None)


class AdminUpdateUserStatusRequest(BaseModel):
    status: Literal["active", "blocked"]


class AdminPixConfigRequest(BaseModel):
    pix_key: str = Field(default="", max_length=140)
    receiver_name: str = Field(default="Administrador", max_length=60)
    city: str = Field(default="BRASILIA", max_length=40)
    instructions: str = Field(default="", max_length=400)


class AdminPixConfigResponse(BaseModel):
    pix_key: str
    receiver_name: str
    city: str
    instructions: str


class AdminOverviewResponse(BaseModel):
    quota: VoucherQuotaResponse
    vouchers: list[VoucherItemResponse]
    users: list[UserProfileResponse]
    pix_config: AdminPixConfigResponse
    plans: list[PlanInfoResponse]
