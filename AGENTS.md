# AGENTS.md — Regras Operacionais e Harness (`pdf-substituidor`)

## 1. Visão Geral
Protótipo local em Python 3.11+ + FastAPI para descoberta de PII em PDFs digitais (com camada de texto selecionável), revisão humana com definição manual de substitutos (sem tarja), redação real via PyMuPDF (`fitz`) e sanitização binária completa do PDF resultante.

## 2. Comandos Oficiais de Setup, Servidor e Testes

### Ambiente Virtual (`.venv`)
- **Criar `.venv` (Windows PowerShell):**
  ```powershell
  python -m venv .venv
  ```
- **Ativar `.venv` (Windows PowerShell):**
  ```powershell
  .\.venv\Scripts\Activate.ps1
  ```
- **Ativar `.venv` (Linux/macOS):**
  ```bash
  source .venv/bin/activate
  ```
- **Instalar dependências:**
  ```powershell
  .\.venv\Scripts\python.exe -m pip install -r requirements.txt
  ```
  > Alternativa caso o modelo spaCy seja baixado via CLI:
  > `.\.venv\Scripts\python.exe -m spacy download pt_core_news_sm`

### Servidor Local
```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```
Acesse `http://127.0.0.1:8000` no navegador.

### Controle de Acesso (Admin, Vouchers e Pix)
- Criar/atualizar conta administradora via CLI (ou pelas variáveis `ADMIN_EMAIL` e `ADMIN_PASSWORD`):
  ```bash
  .venv/bin/python -m backend.auth_cli create-admin --email admin@exemplo.com --password "sua-senha"
  ```
- Gerar até 7 vouchers gratuitos via CLI (ou pelo Painel Admin na interface web):
  ```bash
  .venv/bin/python -m backend.auth_cli generate-vouchers --count 7
  ```
- Configurar chave Pix pessoal via CLI (ou pelo Painel Admin / variáveis `PIX_KEY`, `PIX_RECEIVER_NAME`, `PIX_CITY`, `PIX_INSTRUCTIONS`):
  ```bash
  .venv/bin/python -m backend.auth_cli set-pix --key "sua-chave-pix" --name "Seu Nome" --city "SUA CIDADE"
  ```
- Caminho do banco SQLite de contas/vouchers: `AUTH_DB_PATH` (padrão `data/auth.db`, fora do controle de versão).
- Cookie seguro em produção HTTPS: definir `COOKIE_SECURE=1`.

### Testes
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

## 3. Restrições Estritas de LGPD e Segurança
1. **Proibição de persistência de dados sensíveis:**
   - **Nunca** gravar em disco, banco de dados, `docs/harness_state.json`, `AGENTS.md`, `tests/fixtures/` ou logs:
     - PDFs reais ou texto bruto extraído de PDFs reais;
     - Nomes reais detectados, variações, termos manuais ou substitutos;
     - Mapa `{valor_original -> substituto}`;
     - Metadados originais do arquivo enviado (`filename`, autor, título, XMP, etc.).
2. **Sessão efêmera:**
   - Os bytes do PDF enviado ficam apenas em memória (`EphemeralSessionStore`) com TTL configurável (`PDF_SESSION_TTL_SECONDS`, padrão `900s`) e são removidos imediatamente após `POST /api/aplicar` (em bloco `try ... finally`).
3. **Logs operacionais:**
   - Registrar somente métricas técnicas estruturadas (`op`, `session_id`, `pages`, `groups`, `active_rules`, `redactions`, `detector`, `duration_ms`, `status`, `error_code`).
   - O logger interno do `anonimizador-dp` (`anonimizar`) deve permanecer silenciado para impedir emissão de PII em nível `DEBUG`.
4. **Fixtures sintéticas:**
   - Todos os arquivos em `tests/fixtures/` devem conter apenas dados fictícios gerados programaticamente ou placeholders sintéticos (ex.: `"Fulano de Tal"`, `"CPF 000.000.000-00"`).

## 4. Ciclo Obrigatório do Harness
1. Ler `AGENTS.md` e `docs/harness_state.json` antes de modificar o repositório.
2. Implementar alterações respeitando as fronteiras dos módulos (`models.py`, `pii_detector.py`, `pdf_engine.py`, `main.py`, `index.html`).
3. Executar `pytest -v` e validar os critérios de aceite.
4. Atualizar `docs/harness_state.json` com status dos módulos, contrato observado do `anonimizador-dp`, resultado dos testes e eventuais `blockers` (sem qualquer PII).
