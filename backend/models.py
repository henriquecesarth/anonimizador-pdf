"""Schemas Pydantic para análise, revisão humana e aplicação de substituições."""

from __future__ import annotations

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
        description="Texto substituto informado pelo usuário (vazio por padrão).",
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
