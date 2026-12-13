"""Detecção de PII em PT-BR, adaptador anonimizador-dp, normalização e agrupamento."""

from __future__ import annotations

import logging
import re
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from backend.models import GrupoEntidade, OcorrenciaEntidade

STRUCTURED_PII_TYPES: frozenset[str] = frozenset(
    {
        "CPF",
        "RG",
        "CNH",
        "PASSAPORTE",
        "TITULO_ELEITOR",
        "SIAPE",
        "PIS",
        "CNS",
        "RESERVISTA",
        "EMAIL",
        "TELEFONE",
        "ENDEREÇO",
        "DATA_NASCIMENTO",
        "DADOS_BANCARIOS",
        "CID",
        "GEO_COORD",
    }
)

_DOCUMENT_TYPES: frozenset[str] = frozenset(
    {"CPF", "RG", "CNH", "PASSAPORTE", "TITULO_ELEITOR", "SIAPE", "PIS", "CNS", "RESERVISTA"}
)
_CONTACT_TYPES: frozenset[str] = frozenset(
    {"EMAIL", "TELEFONE", "ENDEREÇO", "DATA_NASCIMENTO", "DADOS_BANCARIOS", "CID", "GEO_COORD"}
)

_SPACY_LABEL_MAP: dict[str, str] = {
    "PER": "PESSOA",
    "ORG": "ORG",
    "LOC": "LOCAL",
}

_STRIP_EDGE_CHARS = " \t\r\n.,;:!?()[]{}\"'«»“”‘’"

_STOPWORD_ONLY_TOKENS: frozenset[str] = frozenset(
    {
        "a",
        "as",
        "o",
        "os",
        "de",
        "da",
        "do",
        "das",
        "dos",
        "e",
        "em",
        "no",
        "na",
        "nos",
        "nas",
        "para",
        "por",
        "com",
        "sem",
        "cpf",
        "rg",
        "cnh",
        "email",
        "telefone",
        "processo",
        "documento",
        "assinado",
    }
)

_PARTICULAS_NOME_SET: frozenset[str] = frozenset({"de", "da", "do", "das", "dos", "e"})

_TERMOS_NAO_PESSOA: frozenset[str] = frozenset(
    {
        "processo",
        "autos",
        "embargos",
        "declaração",
        "declaracao",
        "petição",
        "peticao",
        "contestação",
        "contestacao",
        "recurso",
        "apelação",
        "apelacao",
        "agravo",
        "mandado",
        "segurança",
        "seguranca",
        "ação",
        "acao",
        "execução",
        "execucao",
        "cumprimento",
        "sentença",
        "sentenca",
        "acórdão",
        "acordao",
        "decisão",
        "decisao",
        "despacho",
        "relatório",
        "relatorio",
        "voto",
        "ementa",
        "juiz",
        "juíza",
        "juiza",
        "juízo",
        "juizo",
        "juizado",
        "especial",
        "vara",
        "comarca",
        "tribunal",
        "justiça",
        "justica",
        "poder",
        "judiciário",
        "judiciario",
        "ministério",
        "ministerio",
        "público",
        "publico",
        "defensoria",
        "pública",
        "publica",
        "procuradoria",
        "advocacia",
        "ordem",
        "advogados",
        "seção",
        "secao",
        "subseção",
        "subsecao",
        "turma",
        "câmara",
        "camara",
        "recursal",
        "cível",
        "civel",
        "criminal",
        "federal",
        "estadual",
        "trabalhista",
        "eleitoral",
        "superior",
        "supremo",
        "excelentíssimo",
        "excelentissimo",
        "excelentíssima",
        "excelentissima",
        "senhor",
        "senhora",
        "doutor",
        "doutora",
        "ilustríssimo",
        "ilustrissimo",
        "meritíssimo",
        "meritissimo",
        "fatos",
        "direito",
        "mérito",
        "merito",
        "preliminar",
        "preliminares",
        "pedido",
        "pedidos",
        "requerimento",
        "requerimentos",
        "conclusão",
        "conclusao",
        "termos",
        "pede",
        "deferimento",
        "artigo",
        "inciso",
        "parágrafo",
        "paragrafo",
        "lei",
        "código",
        "codigo",
        "constituição",
        "constituicao",
        "decreto",
        "portaria",
        "resolução",
        "resolucao",
        "anexo",
        "documento",
        "comprovante",
        "certidão",
        "certidao",
        "contrato",
        "cláusula",
        "clausula",
        "empresa",
        "sociedade",
        "instituto",
        "fundação",
        "fundacao",
        "associação",
        "associacao",
        "secretaria",
        "prefeitura",
        "município",
        "municipio",
        "ltda",
        "eireli",
        "epp",
        "cnpj",
        "cpf",
        "oab",
        "cep",
        "rg",
        "cnh",
        "pis",
        "cns",
        "siape",
        "vossa",
        "excelência",
        "excelencia",
        "senhoria",
        "eminência",
        "eminencia",
        "cpc",
        "cdc",
        "clt",
        "ctn",
        "cf",
        "cc",
        "cp",
        "cpp",
        "stf",
        "stj",
        "tst",
        "tse",
        "trf",
        "trt",
        "tre",
        "tj",
        "dje",
        "pje",
        "projudi",
        "esaj",
        "rua",
        "avenida",
        "alameda",
        "travessa",
        "rodovia",
        "estrada",
        "praça",
        "praca",
        "bairro",
        "quadra",
        "lote",
        "bloco",
        "apartamento",
        "emenda",
        "constitucional",
        "defensor",
        "defensora",
        "dativo",
        "dativa",
        "causídico",
        "causidico",
        "verba",
        "verbas",
        "honorários",
        "honorarios",
        "advocatícios",
        "advocaticios",
        "sucumbência",
        "sucumbencia",
        "provimento",
        "provido",
        "provida",
        "desprovido",
        "desprovida",
        "improvido",
        "improvida",
        "conhecido",
        "conhecida",
        "parcialmente",
        "integralmente",
        "reformada",
        "reformado",
        "mantida",
        "mantido",
        "arbitrada",
        "arbitrado",
        "fixada",
        "fixado",
        "procedência",
        "procedencia",
        "improcedência",
        "improcedencia",
        "pretensão",
        "pretensao",
        "executória",
        "executoria",
        "inominado",
        "fazendário",
        "fazendario",
        "fazendária",
        "fazendaria",
        "procuradoria",
        "geral",
        "custos",
        "legis",
        "pelo",
        "pela",
        "pelos",
        "pelas",
        "como",
        "para",
        "sobre",
        "contra",
        "perante",
        "mediante",
        "entre",
        "após",
        "apos",
        "órgão",
        "orgao",
        "julgador",
        "colegiado",
        "classe",
        "assunto",
        "sigilo",
        "nível",
        "nivel",
        "distribuição",
        "distribuicao",
        "valor",
        "causa",
        "grau",
        "pág",
        "pag",
        "página",
        "pagina",
        "num",
        "número",
        "numero",
        "portaria",
        "port",
        "gabinete",
        "relator",
        "relatora",
        "recorrente",
        "recorrido",
        "recorrida",
        "embargante",
        "embargado",
        "embargada",
        "agravante",
        "agravado",
        "agravada",
        "apelante",
        "apelado",
        "apelada",
        "autor",
        "autora",
        "réu",
        "ré",
        "requerente",
        "requerido",
        "requerida",
        "estado",
        "união",
        "uniao",
        "república",
        "republica",
        "federação",
        "federacao",
        "nacional",
        "conselho",
        "primeira",
        "segunda",
        "terceira",
        "quarta",
        "quinta",
        "sexta",
        "destaco",
        "ressalto",
        "saliento",
        "observo",
        "concluo",
        "decido",
        "acolho",
        "rejeito",
        "indefiro",
        "defiro",
        "julgo",
        "entendo",
        "registro",
        "anoto",
        "dispenso",
        "dispensado",
        "acorda",
        "conheço",
        "conheco",
        # Vocabulário policial, penal, custódia e interface PJe/BNMP
        "policia",
        "polícia",
        "militar",
        "civil",
        "federal",
        "rodoviaria",
        "rodoviária",
        "penal",
        "penais",
        "criminal",
        "criminais",
        "legislativo",
        "executivo",
        "delegacia",
        "autoridade",
        "cor",
        "reincidente",
        "especifico",
        "específico",
        "situacao",
        "situação",
        "parte",
        "julgamento",
        "habeas",
        "corpus",
        "tipificacao",
        "tipificação",
        "social",
        "documentos",
        "outros",
        "outras",
        "arquivo",
        "arquivos",
        "anexar",
        "anexo",
        "anexos",
        "laudo",
        "laudos",
        "audiencia",
        "audiência",
        "audiencias",
        "audiências",
        "ata",
        "atas",
        "custodia",
        "custódia",
        "privativa",
        "privativo",
        "unica",
        "única",
        "ativo",
        "ativos",
        "total",
        "feitos",
        "feito",
        "recolhido",
        "recolhida",
        "baixa",
        "prisao",
        "prisão",
        "flagrante",
        "preventiva",
        "provisoria",
        "provisória",
        "alvara",
        "alvará",
        "soltura",
        "guia",
        "termo",
        "boletim",
        "ocorrencia",
        "ocorrência",
        "inquerito",
        "inquérito",
        "oficio",
        "ofício",
        "certidao",
        "certidão",
        "liminar",
        "medida",
        "cautelar",
        "protetiva",
        "regime",
        "fechado",
        "semiaberto",
        "aberto",
        "pesquisa",
        "parametros",
        "parâmetros",
        "entrada",
        "saida",
        "saída",
        "preso",
        "presa",
        "interno",
        "interna",
        "paciente",
        "autuado",
        "autuada",
        "vitima",
        "vítima",
        "testemunha",
        "indiciado",
        "indiciada",
        "acusado",
        "acusada",
        "denunciado",
        "denunciada",
        "condenado",
        "condenada",
        "impetrante",
        "impetrado",
        "impetrada",
        "exequente",
        "executado",
        "executada",
        "suspeito",
        "suspeita",
        "investigado",
        "investigada",
        "custodiado",
        "custodiada",
        "genitor",
        "genitora",
        "nome",
        "data",
        "centro",
        "zona",
        "departamento",
        "coordenacao",
        "coordenação",
        "superintendencia",
        "superintendência",
        "divisao",
        "divisão",
        "unidade",
        "posto",
        "batalhao",
        "batalhão",
        "companhia",
        "nucleo",
        "núcleo",
        "gerencia",
        "gerência",
        "diretoria",
        "cartorio",
        "cartório",
    }
)

_FORBIDDEN_SPACY_POS: frozenset[str] = frozenset(
    {"VERB", "AUX", "ADV", "PRON", "DET", "SCONJ", "CCONJ", "NUM", "SYM", "NOUN", "ADJ", "INTJ", "X"}
)
_ALLOWED_NAME_CHARS_RE = re.compile(r"^[A-Za-zÀ-ÿ\s'\-.]+$")
_ACRONYMS_2L_UPPER: frozenset[str] = frozenset(
    {
        "IP",
        "BO",
        "AP",
        "RG",
        "UF",
        "PJ",
        "PF",
        "PM",
        "PC",
        "TJ",
        "MP",
        "DP",
        "DF",
        "CE",
        "SP",
        "RJ",
        "MG",
        "BA",
        "RS",
        "PR",
        "SC",
        "GO",
        "PE",
        "PA",
        "AM",
        "MA",
        "PB",
        "RN",
        "AL",
        "SE",
        "PI",
        "MT",
        "MS",
        "TO",
        "RO",
        "RR",
        "ES",
        "AC",
        "OAB",
        "CNJ",
        "STF",
        "STJ",
        "PJE",
        "BNMP",
    }
)
_ENCLISE_RE = re.compile(r"-(?:lhe|lhes|se|me|te|nos|vos|lo|la|los|las)\b", re.IGNORECASE)
_HONORIFIC_PREFIX_RE = re.compile(
    r"^(?:Dr\.?|Dra\.?|Sr\.?|Sra\.?|Prof\.?|Profa\.?|Min\.?|Des\.?|Desa\.?|Exm[oa]\.?)\s+",
    re.IGNORECASE,
)

# Padrões complementares (PT-BR)
_CPF_FORMATTED_RE = re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+55\s*)?(?:\(?\d{2}\)?\s*)?(?:9\d{4}|\d{4})[-\s]\d{4}(?!\d)")
_RG_RE = re.compile(r"(?i)\bRG\s*(?:n[º°o.]?\s*)?:?\s*([0-9]{1,2}\.?[0-9]{3}\.?[0-9]{3}-[0-9Xx]|[0-9]{6,9})\b")
_DATE_RE = re.compile(r"\b\d{2}/\d{2}/\d{4}\b")

_NAME_PARTICLES = r"(?:da|de|do|das|dos|e|d['’])"
_TITLE_WORD = r"[A-ZÁÀÂÃÉÊÍÓÔÕÚÇ][a-záàâãéêíóôõúç]+"
_CAPS_WORD = r"[A-ZÁÀÂÃÉÊÍÓÔÕÚÇ]{2,}"
_TITLE_NAME_BODY = rf"{_TITLE_WORD}(?:[ \t]+(?:{_NAME_PARTICLES}[ \t]+)*{_TITLE_WORD})+"
_CAPS_NAME_BODY = rf"{_CAPS_WORD}(?:[ \t]+(?:(?:DA|DE|DO|DAS|DOS|E)[ \t]+)*{_CAPS_WORD})+"
_WRAP_SEP = r"(?:[ \t]+|[ \t]*\r?\n[ \t]*)"
_TITLE_NAME_WRAP_BODY = rf"{_TITLE_WORD}(?:{_WRAP_SEP}(?:{_NAME_PARTICLES}{_WRAP_SEP})*{_TITLE_WORD})+"
_CAPS_NAME_WRAP_BODY = rf"{_CAPS_WORD}(?:{_WRAP_SEP}(?:(?:DA|DE|DO|DAS|DOS|E){_WRAP_SEP})*{_CAPS_WORD})+"

_LABELED_NAME_RE = re.compile(
    rf"(?i)\b(?:nome(?:[ \t]+completo)?|requerente|interessad[oa]|assinado[ \t]+por|representante|"
    rf"servidor(?:a)?|autor(?:a)?|benefici[aá]ri[oa]|destinat[aá]ri[oa]|contratad[oa]|"
    rf"procurador(?:a)?|signat[aá]ri[oa]|embargante|embargad[oa]|agravante|agravad[oa]|"
    rf"apelante|apelad[oa]|impetrante|impetrad[oa]|exequente|executad[oa]|reclamante|reclamad[oa]|"
    rf"advogad[oa]|outorgante|outorgad[oa])[ \t]*[:\-][ \t]*"
    rf"(?-i:({_TITLE_NAME_BODY}|{_CAPS_NAME_BODY}))"
)
_ANCHORED_WRAP_NAME_RE = re.compile(
    rf"(?i)\b(?:assinado[ \t]+(?:eletronicamente[ \t]+)?por[ \t]*:|"
    rf"rel\.[ \t]*(?:min\.?|ministr[oa]|des\.?|desembargador(?:\(a\))?|juiz(?:a)?))[ \t]*"
    rf"(?-i:({_TITLE_NAME_WRAP_BODY}|{_CAPS_NAME_WRAP_BODY}))"
)
_QUALIFIED_LEGAL_NAME_RE = re.compile(
    rf"({_TITLE_NAME_BODY}|{_CAPS_NAME_BODY})"
    rf"(?=[ \t]*,?[ \t]+(?i:j[áa][ \t]+qualificad[oa]|devidamente[ \t]+qualificad[oa]|"
    rf"qualificad[oa][ \t]+nos[ \t]+autos|brasileir[oa]\b|"
    rf"inscrit[oa][ \t]+n[oa][ \t]+(?:CPF|OAB)\b|"
    rf"portador(?:a)?[ \t]+d[oa][ \t]+(?:RG|CPF|carteira)\b|"
    rf"residente[ \t]+e[ \t]+domiciliad[oa]\b|em[ \t]+causa[ \t]+pr[óo]pria\b))"
)
_SIGNATURE_BLOCK_NAME_RE = re.compile(
    rf"^[ \t]*({_TITLE_NAME_BODY}|{_CAPS_NAME_BODY})[ \t]*\r?\n"
    rf"[ \t]*(?i:OAB(?:\s*[/\-]\s*[A-Z]{{2}})?\b|CPF\b|Advogad[oa]\b)",
    re.MULTILINE,
)
_GENERIC_TITLE_NAME_RE = re.compile(rf"\b({_TITLE_NAME_BODY})\b")
_MULTIWORD_CAPS_RUN_RE = re.compile(
    r"\b[A-ZÁÀÂÃÉÊÍÓÔÕÚÇ]{2,}(?:[ \t]+[A-ZÁÀÂÃÉÊÍÓÔÕÚÇ]+)+\b"
)
_CAPS_TOKEN_RE = re.compile(r"[A-ZÁÀÂÃÉÊÍÓÔÕÚÇ]+")


@dataclass(frozen=True)
class EntidadeDetectada:
    """Entidade bruta detectada em um texto de página."""

    tipo: str
    texto: str
    inicio: int
    fim: int
    ancorada: bool = False


@runtime_checkable
class PiiDetector(Protocol):
    """Contrato abstrato de detecção de entidades PII em texto."""

    backend_name: str

    def detectar(self, texto: str) -> list[EntidadeDetectada]:
        """Detecta entidades candidatas no texto fornecido."""
        ...


def _create_silent_logger(name: str = "pdf_substituidor.anonimizar_silenced") -> logging.Logger:
    """Cria logger completamente silenciado para impedir vazamento de PII em DEBUG."""
    logger = logging.getLogger(name)
    logger.handlers.clear()
    logger.addHandler(logging.NullHandler())
    logger.propagate = False
    logger.setLevel(logging.CRITICAL + 10)
    logger.disabled = True
    return logger


def silence_anonimizador_library_loggers() -> None:
    """Desativa logs internos da biblioteca anonimizar para conformidade LGPD."""
    lib_logger = logging.getLogger("anonimizar")
    lib_logger.handlers.clear()
    lib_logger.addHandler(logging.NullHandler())
    lib_logger.propagate = False
    lib_logger.setLevel(logging.CRITICAL + 10)
    lib_logger.disabled = True


def normalizar_texto_entidade(texto: str) -> str:
    """Remove pontuação/espaços de borda e colapsa espaços internos."""
    limpo = texto.strip(_STRIP_EDGE_CHARS)
    return " ".join(limpo.split())


def normalizar_chave_grupo(texto: str) -> str:
    """Gera chave canônica case-insensitive para agrupamento de variações."""
    return normalizar_texto_entidade(texto).casefold()


def _is_valid_candidate_text(texto: str, tipo: str) -> bool:
    """Filtra ruídos curtos ou tokens isolados sem conteúdo alfanumérico útil."""
    norm = normalizar_texto_entidade(texto)
    alnum_count = sum(1 for ch in norm if ch.isalnum())
    if alnum_count < 2:
        return False
    if tipo in {"PESSOA", "ORG", "LOCAL"} and norm.casefold() in _STOPWORD_ONLY_TOKENS:
        return False
    return True


def _entity_priority(tipo: str) -> int:
    """Retorna peso de precedência na resolução de overlaps (menor = mais prioritário)."""
    if tipo in STRUCTURED_PII_TYPES:
        return 0
    if tipo == "PESSOA":
        return 1
    if tipo in {"ORG", "LOCAL"}:
        return 2
    return 3


def _resolve_overlaps(entidades: Sequence[EntidadeDetectada]) -> list[EntidadeDetectada]:
    """Remove sobreposições priorizando entidades estruturadas e spans mais abrangentes."""
    ordered = sorted(
        entidades,
        key=lambda e: (
            _entity_priority(e.tipo),
            -(e.fim - e.inicio),
            e.inicio,
        ),
    )
    accepted: list[EntidadeDetectada] = []
    for cand in ordered:
        overlaps = any(not (cand.fim <= ex.inicio or cand.inicio >= ex.fim) for ex in accepted)
        if not overlaps:
            accepted.append(cand)
    accepted.sort(key=lambda e: (e.inicio, e.fim))
    return accepted


def _trim_span_edges(texto: str, inicio: int, fim: int) -> tuple[str, int, int]:
    """Ajusta offsets removendo pontuação/quebras nas extremidades sem alterar índices base."""
    while inicio < fim and texto[inicio] in _STRIP_EDGE_CHARS:
        inicio += 1
    while fim > inicio and texto[fim - 1] in _STRIP_EDGE_CHARS:
        fim -= 1
    return texto[inicio:fim], inicio, fim


def _tem_icone_pua_adjacente(texto_completo: str | None, inicio: int, fim: int) -> bool:
    """Detecta ícones de fontes (Private Use Area Unicode) adjacentes ao candidato."""
    if not texto_completo:
        return False
    janela = texto_completo[max(0, inicio - 6) : min(len(texto_completo), fim + 6)]
    return any(0xE000 <= ord(ch) <= 0xF8FF for ch in janela)


def _seguido_por_dois_pontos(texto_completo: str | None, fim: int) -> bool:
    """Retorna True se o candidato termina imediatamente antes de ':' (rótulo de formulário)."""
    if not texto_completo:
        return False
    idx = fim
    n = len(texto_completo)
    while idx < n and texto_completo[idx] in " \t":
        idx += 1
    return idx < n and texto_completo[idx] == ":"


def _caixa_consistente(raw_tokens: Sequence[str]) -> bool:
    """Rejeita mistura de palavra inteira ALL CAPS com Title Case (ex.: 'ATIVO Total de Feitos')."""
    multi_letter_tokens = []
    for tok in raw_tokens:
        if tok.casefold() in _PARTICULAS_NOME_SET:
            continue
        alphas = [c for c in tok if c.isalpha()]
        if len(alphas) >= 2:
            multi_letter_tokens.append("".join(alphas))
    if len(multi_letter_tokens) < 2:
        return True
    all_upper = all(t.isupper() for t in multi_letter_tokens)
    all_mixed = all(not t.isupper() and not t.islower() for t in multi_letter_tokens)
    return all_upper or all_mixed


def _eh_nome_pessoa_plausivel(
    texto: str,
    *,
    span_tokens: Any = None,
    texto_completo: str | None = None,
    inicio: int = 0,
    fim: int = 0,
    ancorado: bool = False,
) -> bool:
    """Valida se o fragmento parece nome completo de pessoa e não frase/rótulo/termo jurídico."""
    if not _ALLOWED_NAME_CHARS_RE.match(texto):
        return False
    if _tem_icone_pua_adjacente(texto_completo, inicio, fim):
        return False
    if not ancorado and _seguido_por_dois_pontos(texto_completo, fim):
        return False
    if any(c.isdigit() for c in texto):
        return False
    if _ENCLISE_RE.search(texto):
        return False

    raw_tokens = [t.strip(".,;:!?()[]{}\"'«»“”‘’") for t in texto.split()]
    raw_tokens = [t for t in raw_tokens if t]
    if len(raw_tokens) < 2 or len(raw_tokens) > 8:
        return False
    if len(raw_tokens) % 2 == 0:
        half = len(raw_tokens) // 2
        if [t.casefold() for t in raw_tokens[:half]] == [t.casefold() for t in raw_tokens[half:]]:
            return False

    for rt in raw_tokens:
        if rt.casefold() in _PARTICULAS_NOME_SET:
            continue
        alpha_chars = [c for c in rt if c.isalpha()]
        if not alpha_chars or not alpha_chars[0].isupper():
            return False
        if rt.isupper() and rt in _ACRONYMS_2L_UPPER:
            return False

    if not _caixa_consistente(raw_tokens):
        return False

    palavras = re.findall(r"[A-Za-zÀ-ÿ]+", texto)
    if not palavras:
        return False
    nucleos = [p for p in palavras if p.casefold() not in _PARTICULAS_NOME_SET]
    nucleos_longos = [p for p in nucleos if len(p) >= 2]
    if len(nucleos_longos) < 2:
        return False
    if any(p.casefold() in _TERMOS_NAO_PESSOA for p in palavras):
        return False
    if any(len(p) > 6 and p.casefold().endswith("mente") for p in nucleos):
        return False

    if span_tokens is not None:
        for tok in span_tokens:
            if tok.is_space or tok.is_punct:
                continue
            if tok.text.casefold() in _PARTICULAS_NOME_SET:
                continue
            if tok.pos_ in _FORBIDDEN_SPACY_POS:
                return False

    return True


def _remover_prefixo_honorifico(texto: str, inicio: int, fim: int) -> tuple[str, int, int]:
    """Remove título honorífico inicial se o restante ainda for nome plausível."""
    match = _HONORIFIC_PREFIX_RE.match(texto)
    if not match:
        return texto, inicio, fim
    resto = texto[match.end() :]
    if _eh_nome_pessoa_plausivel(resto):
        return resto, inicio + match.end(), fim
    return texto, inicio, fim


def _criar_sombra_caixa_mista(texto: str) -> str | None:
    """Projeta sequências multi-palavra em ALL CAPS para Title Case mantendo offsets 1:1."""
    matches = list(_MULTIWORD_CAPS_RUN_RE.finditer(texto))
    if not matches:
        return None

    chars = list(texto)
    for match in matches:
        s, e = match.span()
        for wm in _CAPS_TOKEN_RE.finditer(texto[s:e]):
            ws = s + wm.start()
            we = s + wm.end()
            word = wm.group(0)
            rep = word.lower() if word.casefold() in _PARTICULAS_NOME_SET else f"{word[0]}{word[1:].lower()}"
            chars[ws:we] = list(rep)

    sombra = "".join(chars)
    if len(sombra) != len(texto):
        return None
    return sombra


def _coletar_nomes_contextuais(texto_limpo: str) -> list[EntidadeDetectada]:
    """Extrai nomes rotulados, qualificados juridicamente, ancorados e blocos de assinatura."""
    candidatos: list[EntidadeDetectada] = []
    for padrao in (_LABELED_NAME_RE, _QUALIFIED_LEGAL_NAME_RE, _SIGNATURE_BLOCK_NAME_RE):
        for match in padrao.finditer(texto_limpo):
            frag, s, e = _trim_span_edges(texto_limpo, match.start(1), match.end(1))
            frag, s, e = _remover_prefixo_honorifico(frag, s, e)
            if (
                s < e
                and "\n" not in frag
                and _is_valid_candidate_text(frag, "PESSOA")
                and _eh_nome_pessoa_plausivel(frag, texto_completo=texto_limpo, inicio=s, fim=e, ancorado=True)
            ):
                candidatos.append(
                    EntidadeDetectada(tipo="PESSOA", texto=frag, inicio=s, fim=e, ancorada=True)
                )

    for match in _ANCHORED_WRAP_NAME_RE.finditer(texto_limpo):
        frag, s, e = _trim_span_edges(texto_limpo, match.start(1), match.end(1))
        frag, s, e = _remover_prefixo_honorifico(frag, s, e)
        if s >= e or frag.count("\n") > 1 or re.search(r"\n\s*\n", frag):
            continue
        frag_unido = " ".join(frag.split())
        if _is_valid_candidate_text(frag_unido, "PESSOA") and _eh_nome_pessoa_plausivel(
            frag_unido, texto_completo=texto_limpo, inicio=s, fim=e, ancorado=True
        ):
            candidatos.append(
                EntidadeDetectada(tipo="PESSOA", texto=frag_unido, inicio=s, fim=e, ancorada=True)
            )
    return candidatos


def _processar_span_spacy(
    texto_limpo: str,
    span: Any,
    mapped_type: str,
    candidatos: list[EntidadeDetectada],
    *,
    require_uppercase: bool = False,
) -> None:
    """Extrai entidade do spaCy preservando nome único em quebra simples de linha."""
    raw_frag = texto_limpo[span.start_char : span.end_char]
    if "\n" in raw_frag:
        if (
            mapped_type == "PESSOA"
            and raw_frag.count("\n") == 1
            and not re.search(r"\n\s*\n", raw_frag)
            and not re.search(r"[.;:!?)]\s*\r?\n", raw_frag)
        ):
            frag, s, e = _trim_span_edges(texto_limpo, span.start_char, span.end_char)
            frag, s, e = _remover_prefixo_honorifico(frag, s, e)
            frag_unido = " ".join(frag.split())
            if (
                s < e
                and (not require_uppercase or any(c.isupper() for c in frag_unido))
                and _is_valid_candidate_text(frag_unido, "PESSOA")
                and _eh_nome_pessoa_plausivel(
                    frag_unido, span_tokens=span, texto_completo=texto_limpo, inicio=s, fim=e
                )
            ):
                candidatos.append(EntidadeDetectada(tipo="PESSOA", texto=frag_unido, inicio=s, fim=e))
                return

        sub_start = span.start_char
        for part in raw_frag.splitlines(keepends=True):
            sub_end = sub_start + len(part)
            frag, s, e = _trim_span_edges(texto_limpo, sub_start, sub_end)
            if mapped_type == "PESSOA":
                frag, s, e = _remover_prefixo_honorifico(frag, s, e)
                sub_tokens = [tok for tok in span if sub_start <= tok.idx < sub_end]
                if (
                    s < e
                    and (not require_uppercase or any(c.isupper() for c in frag))
                    and _is_valid_candidate_text(frag, "PESSOA")
                    and _eh_nome_pessoa_plausivel(
                        frag, span_tokens=sub_tokens, texto_completo=texto_limpo, inicio=s, fim=e
                    )
                ):
                    candidatos.append(EntidadeDetectada(tipo="PESSOA", texto=frag, inicio=s, fim=e))
            elif s < e and _is_valid_candidate_text(frag, mapped_type):
                candidatos.append(EntidadeDetectada(tipo=mapped_type, texto=frag, inicio=s, fim=e))
            sub_start = sub_end
        return

    frag, s, e = _trim_span_edges(texto_limpo, span.start_char, span.end_char)
    if mapped_type == "PESSOA":
        frag, s, e = _remover_prefixo_honorifico(frag, s, e)
        if (
            s < e
            and (not require_uppercase or any(c.isupper() for c in frag))
            and _is_valid_candidate_text(frag, "PESSOA")
            and _eh_nome_pessoa_plausivel(frag, span_tokens=span, texto_completo=texto_limpo, inicio=s, fim=e)
        ):
            candidatos.append(EntidadeDetectada(tipo="PESSOA", texto=frag, inicio=s, fim=e))
    elif s < e and _is_valid_candidate_text(frag, mapped_type):
        candidatos.append(EntidadeDetectada(tipo=mapped_type, texto=frag, inicio=s, fim=e))


class AnonimizadorDpDetector:
    """Adaptador para anatelgovbr/anonimizador-dp com suporte a nomes (PER) via spaCy."""

    backend_name: str = "anonimizador-dp"

    def __init__(self, model_path: str | None = None) -> None:
        silence_anonimizador_library_loggers()
        from anonimizar import Anonimizar  # noqa: PLC0415

        silent_logger = _create_silent_logger()
        candidates = [model_path] if model_path else ["pt_core_news_lg", "pt_core_news_md", "pt_core_news_sm"]
        last_error: Exception | None = None
        anonymizer: Any = None
        resolved_model = ""
        for candidate in candidates:
            if not candidate:
                continue
            try:
                anonymizer = Anonimizar(
                    model_path=candidate,
                    use_cpf_validator=True,
                    auto_patterns=True,
                    normalize_entities=True,
                    logger=silent_logger,
                )
                resolved_model = candidate
                break
            except (OSError, ValueError) as exc:
                last_error = exc

        if anonymizer is None:
            raise OSError(f"Não foi possível carregar modelo spaCy ({candidates}): {last_error}")

        silence_anonimizador_library_loggers()
        self._anonymizer = anonymizer
        self.model_path = resolved_model
        self._disable_pipes = [
            pipe for pipe in ("parser", "lemmatizer") if pipe in self._anonymizer.nlp_trained.pipe_names
        ]

    def detectar(self, texto: str) -> list[EntidadeDetectada]:
        """Extrai entidades estruturadas e nomes de pessoas via spaCy NER + heurística."""
        texto_limpo = texto.replace("\x00", "")
        if not texto_limpo.strip():
            return []

        silence_anonimizador_library_loggers()
        candidatos: list[EntidadeDetectada] = []

        # 1. Âncoras estruturadas rápidas para evitar overlaps com nomes
        for match in _CPF_FORMATTED_RE.finditer(texto_limpo):
            candidatos.append(
                EntidadeDetectada(tipo="CPF", texto=match.group(0), inicio=match.start(), fim=match.end())
            )
        for match in _EMAIL_RE.finditer(texto_limpo):
            candidatos.append(
                EntidadeDetectada(tipo="EMAIL", texto=match.group(0), inicio=match.start(), fim=match.end())
            )

        # 2. NER do modelo spaCy (com pipes desnecessários desativados para desempenho)
        nlp = self._anonymizer.nlp_trained
        with nlp.select_pipes(disable=self._disable_pipes):
            doc = nlp(texto_limpo)
            for span in doc.ents:
                mapped_type = _SPACY_LABEL_MAP.get(span.label_)
                if mapped_type is not None:
                    _processar_span_spacy(texto_limpo, span, mapped_type, candidatos)

            # 3. Projeção-sombra em Title Case para recuperar nomes exclusivamente em ALL CAPS via spaCy NER
            sombra = _criar_sombra_caixa_mista(texto_limpo)
            if sombra is not None:
                doc_sombra = nlp(sombra)
                for span in doc_sombra.ents:
                    if span.label_ == "PER":
                        _processar_span_spacy(texto_limpo, span, "PESSOA", candidatos, require_uppercase=True)

        candidatos.extend(_coletar_nomes_contextuais(texto_limpo))

        return [ent for ent in _resolve_overlaps(candidatos) if ent.tipo == "PESSOA"]


class RegexHeuristicPiiDetector:
    """Detector leve baseado em regex e heurísticas PT-BR (fallback/testes unitários)."""

    backend_name: str = "fallback-regex"

    def detectar(self, texto: str) -> list[EntidadeDetectada]:
        texto_limpo = texto.replace("\x00", "")
        if not texto_limpo.strip():
            return []

        candidatos: list[EntidadeDetectada] = []

        for match in _CPF_FORMATTED_RE.finditer(texto_limpo):
            candidatos.append(
                EntidadeDetectada(tipo="CPF", texto=match.group(0), inicio=match.start(), fim=match.end())
            )

        for match in _EMAIL_RE.finditer(texto_limpo):
            candidatos.append(
                EntidadeDetectada(tipo="EMAIL", texto=match.group(0), inicio=match.start(), fim=match.end())
            )

        for match in _PHONE_RE.finditer(texto_limpo):
            candidatos.append(
                EntidadeDetectada(tipo="TELEFONE", texto=match.group(0), inicio=match.start(), fim=match.end())
            )

        for match in _RG_RE.finditer(texto_limpo):
            candidatos.append(
                EntidadeDetectada(tipo="RG", texto=match.group(1), inicio=match.start(1), fim=match.end(1))
            )

        for match in _DATE_RE.finditer(texto_limpo):
            candidatos.append(
                EntidadeDetectada(
                    tipo="DATA_NASCIMENTO", texto=match.group(0), inicio=match.start(), fim=match.end()
                )
            )

        candidatos.extend(_coletar_nomes_contextuais(texto_limpo))

        for match in _GENERIC_TITLE_NAME_RE.finditer(texto_limpo):
            frag, s, e = _trim_span_edges(texto_limpo, match.start(1), match.end(1))
            frag, s, e = _remover_prefixo_honorifico(frag, s, e)
            if (
                s < e
                and _is_valid_candidate_text(frag, "PESSOA")
                and _eh_nome_pessoa_plausivel(frag, texto_completo=texto_limpo, inicio=s, fim=e)
            ):
                candidatos.append(EntidadeDetectada(tipo="PESSOA", texto=frag, inicio=s, fim=e))

        return [ent for ent in _resolve_overlaps(candidatos) if ent.tipo == "PESSOA"]


_DEFAULT_DETECTOR_LOCK = threading.Lock()
_CACHED_DEFAULT_DETECTOR: PiiDetector | None = None


def criar_detector_padrao(*, use_cache: bool = True) -> PiiDetector:
    """Instancia o detector padrão (anonimizador-dp com fallback seguro se indisponível)."""
    global _CACHED_DEFAULT_DETECTOR
    if use_cache and _CACHED_DEFAULT_DETECTOR is not None:
        return _CACHED_DEFAULT_DETECTOR

    with _DEFAULT_DETECTOR_LOCK:
        if use_cache and _CACHED_DEFAULT_DETECTOR is not None:
            return _CACHED_DEFAULT_DETECTOR
        try:
            detector: PiiDetector = AnonimizadorDpDetector()
        except (ImportError, OSError, ValueError, RuntimeError):
            detector = RegexHeuristicPiiDetector()
        if use_cache:
            _CACHED_DEFAULT_DETECTOR = detector
        return detector


def _tipo_rank(tipo: str) -> int:
    """Define prioridade de ordenação para revisão humana (PESSOA primeiro)."""
    if tipo == "PESSOA":
        return 0
    if tipo in _DOCUMENT_TYPES:
        return 1
    if tipo in _CONTACT_TYPES:
        return 2
    return 3


def _merge_tipo(atual: str, novo: str) -> str:
    """Resolve tipo canônico quando a mesma chave recebe classificações distintas."""
    if _tipo_rank(novo) < _tipo_rank(atual):
        return novo
    return atual


def _extrair_contexto(texto_pagina: str, start: int, end: int, janela: int = 40) -> str:
    """Recorta trecho curto ao redor da ocorrência com espaços normalizados."""
    ctx_start = max(0, start - janela)
    ctx_end = min(len(texto_pagina), end + janela)
    trecho = " ".join(texto_pagina[ctx_start:ctx_end].split())
    if ctx_start > 0:
        trecho = f"...{trecho}"
    if ctx_end < len(texto_pagina):
        trecho = f"{trecho}..."
    return trecho


def _compilar_padrao_reconciliacao(chave: str) -> re.Pattern[str]:
    """Compila regex case-insensitive tolerante a quebras/espaços internos com fronteira segura."""
    tokens = chave.split()
    if not tokens:
        return re.compile(r"(?!x)x")
    corpo = r"\s+".join(re.escape(tok) for tok in tokens)
    prefix = r"(?<!\w)" if tokens[0][0].isalnum() else ""
    suffix = r"(?!\w)" if tokens[-1][-1].isalnum() else ""
    return re.compile(f"{prefix}{corpo}{suffix}", re.IGNORECASE)


def _escolher_valor_original(variacoes: Sequence[str]) -> str:
    """Prefere forma em caixa mista (Title Case) para exibição principal."""
    for var in variacoes:
        if any(c.isalpha() for c in var) and not var.isupper() and not var.islower():
            return var
    return variacoes[0]


def analisar_paginas(paginas: Sequence[str], detector: PiiDetector) -> list[GrupoEntidade]:
    """Executa detecção por página, reconcilia variações de caixa e agrupa entidades."""
    candidatos_por_chave: dict[str, dict[str, Any]] = {}

    for idx_pagina, texto_pagina in enumerate(paginas):
        for ent in detector.detectar(texto_pagina):
            if ent.tipo != "PESSOA":
                continue
            norm = normalizar_texto_entidade(ent.texto)
            chave = normalizar_chave_grupo(norm)
            if sum(1 for c in chave if c.isalnum()) < 2:
                continue

            entry = candidatos_por_chave.get(chave)
            if entry is None:
                candidatos_por_chave[chave] = {
                    "tipo": ent.tipo,
                    "ancorada": ent.ancorada,
                    "fallback_variacao": norm,
                    "fallback_pagina": idx_pagina + 1,
                    "fallback_page_idx": idx_pagina,
                    "fallback_start": ent.inicio,
                    "fallback_end": ent.fim,
                    "fallback_contexto": _extrair_contexto(texto_pagina, ent.inicio, ent.fim),
                }
            else:
                entry["tipo"] = _merge_tipo(entry["tipo"], ent.tipo)
                entry["ancorada"] = bool(entry["ancorada"]) or ent.ancorada

    if not candidatos_por_chave:
        return []

    vocab_minusculo: set[str] = set(
        re.findall(r"(?<![\w.@/\\-])[a-záàâãéêíóôõúç]{2,}(?![\w.@/\\-])", "\n".join(paginas))
    )

    # Ordena chaves da mais longa para a mais curta para evitar recontar substrings contidas
    chaves_ordenadas = sorted(candidatos_por_chave.keys(), key=lambda k: (-len(k), k))
    spans_ocupados_por_pagina: dict[int, list[tuple[int, int]]] = {i: [] for i in range(len(paginas))}

    grupos_montados: list[dict[str, Any]] = []
    for chave in chaves_ordenadas:
        meta = candidatos_por_chave[chave]
        padrao = _compilar_padrao_reconciliacao(chave)
        variacoes_vistas: dict[str, None] = {}
        ocorrencias: list[OcorrenciaEntidade] = []

        for idx_pagina, texto_pagina in enumerate(paginas):
            ocupados = spans_ocupados_por_pagina[idx_pagina]
            for match in padrao.finditer(texto_pagina):
                m_start, m_end = match.start(), match.end()
                if any(not (m_end <= os_ or m_start >= oe_) for os_, oe_ in ocupados):
                    continue
                ocupados.append((m_start, m_end))
                superficie = " ".join(match.group(0).split())
                variacoes_vistas.setdefault(superficie, None)
                ocorrencias.append(
                    OcorrenciaEntidade(
                        pagina=idx_pagina + 1,
                        contexto=_extrair_contexto(texto_pagina, m_start, m_end),
                    )
                )

        if not ocorrencias:
            ocupados_fb = spans_ocupados_por_pagina[meta["fallback_page_idx"]]
            fb_s, fb_e = meta["fallback_start"], meta["fallback_end"]
            if any(not (fb_e <= os_ or fb_s >= oe_) for os_, oe_ in ocupados_fb):
                continue
            variacoes_vistas.setdefault(meta["fallback_variacao"], None)
            ocorrencias.append(
                OcorrenciaEntidade(
                    pagina=meta["fallback_pagina"],
                    contexto=meta["fallback_contexto"],
                )
            )

        variacoes = list(variacoes_vistas.keys())
        if any(any(c.isalpha() for c in v) and v.islower() for v in variacoes):
            continue
        valor_original = _escolher_valor_original(variacoes)
        if not meta["ancorada"]:
            nucleos = [
                p.casefold()
                for p in re.findall(r"[A-Za-zÀ-ÿ]+", valor_original)
                if p.casefold() not in _PARTICULAS_NOME_SET and len(p) >= 2
            ]
            if nucleos and all(n in vocab_minusculo for n in nucleos):
                continue
        grupos_montados.append(
            {
                "tipo": meta["tipo"],
                "valor_original": valor_original,
                "variacoes": variacoes,
                "total_ocorrencias": len(ocorrencias),
                "ocorrencias": ocorrencias,
            }
        )

    grupos_montados.sort(
        key=lambda g: (
            _tipo_rank(g["tipo"]),
            -g["total_ocorrencias"],
            g["ocorrencias"][0].pagina,
            g["valor_original"].casefold(),
        )
    )

    return [
        GrupoEntidade(
            id=f"grp_{idx:03d}",
            tipo=g["tipo"],
            valor_original=g["valor_original"],
            variacoes=g["variacoes"],
            total_ocorrencias=g["total_ocorrencias"],
            ocorrencias=g["ocorrencias"],
            substituto=f"Nome {idx}",
            selecionado=True,
        )
        for idx, g in enumerate(grupos_montados, start=1)
    ]
