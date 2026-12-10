# SOCHAI — Security Operations Center, Human and Artificial Intelligence

Protótipo de um SOC de baixo custo para PME que liga a deteção e resposta a incidentes
à formação gamificada dos colaboradores: os incidentes tratados pelo SOC geram missões
de treino, e o desempenho nessas missões atualiza um **Human Risk Score (HRS)** que
regressa ao SOC.

Desenvolvido no âmbito do **Mestrado em Engenharia de Segurança Informática (MESI)**,
Universidade Politécnica de Beja (IPBeja).

> ⚠️ **Projeto académico.** Os dados de demonstração (eventos, logs, IPs, domínios,
> colaboradores) são **sintéticos**: IPs em blocos RFC 1918 / TEST-NET e domínios `.test`.
> A execução das ações de resposta (SOAR) é **simulada**: as ações são selecionadas e
> registadas, mas não atuam sobre infraestrutura real. Não usar em produção.

---

## Arquitetura (6 camadas)

| Camada | Módulos | O que faz |
|---|---|---|
| Entrada / L1 Telemetria | `api_main.py`, `webhook_server.py`, `database.py` | API REST (FastAPI) com validação Pydantic; persistência SQLite via SQLAlchemy |
| L2 Deteção | `ml_detection.py`, `calibracao.py` | Isolation Forest (10 atributos); valores de Shapley exatos por atributo; probabilidade calibrada (regressão isotónica), reajustada com as decisões dos analistas |
| L3 Orquestração e playbooks | `supervisor.py`, `agents.py`, `tools.py`, `playbook_engine.py` | Supervisor LangGraph com 3 agentes (Alert Analyzer, Threat Analyzer, Notification Agent); playbooks gerados por RAG (TF-IDF) + LLM |
| L4 XAI / HITL | `xai_hitl.py`, `api_confianca.py` | Explicação ao analista; fila de revisão humana com SLA dinâmico; medição da confiança do analista (com vs sem XAI) |
| L5 Gamificação | `gamification.py`, `portal_colaborador.py`, `email_parser.py`, `analise_triagem.py` | Missões, XP, badges, leaderboards, HRS; simulação de phishing; reporte de emails suspeitos (análise do `.eml`: SPF/DKIM/DMARC, links, anexos) |
| L6 SOAR | `soar_executor.py` | Seleção graduada de ações; ações críticas exigem aprovação humana; execução simulada |
| Interface | `dashboard.py`, `auth.py`, `ui_state.py` | Dashboard Streamlit com início de sessão e dois perfis (staff / colaborador) |

Outros módulos: `asset_threat_model.py` (cenários derivados do inventário de ativos),
`metrics_snapshot.py` (linha de base T0 e série temporal de métricas), `ensaios.py`
(guardar / repor o estado do SOC entre ensaios), `estudo_tfm.py` e `api_estudo.py`
(estudo com participantes), `analise_eficacia.py`, `simulacao_*.py` e `seed_*.py`.

APIs externas (todas opcionais): OpenAI, Anthropic, VirusTotal, Tavily e Gmail (OAuth 2.0).
Sem chaves, o SOCHAI arranca na mesma e as funções que dependem delas ficam desativadas.

---

## Instalação

Requisitos: Python 3.12 ou superior.

```bash
python -m venv .venv
.venv\Scripts\activate            # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

copy .env.example .env            # Linux/macOS: cp .env.example .env
# preencher no .env as suas próprias chaves de desenvolvimento
```

## Execução

No Windows, `arrancar.bat` (ou `start_soc.ps1`) arranca os dois serviços e abre o browser.
Manualmente, em dois terminais:

```bash
python api_main.py                     # API      → http://localhost:8000  (docs: /docs)
python -m streamlit run dashboard.py   # Dashboard → http://localhost:8501
```

A base de dados `soc_database.db` é criada no primeiro arranque, com dados de demonstração.
`python demo_incidentes.py` gera incidentes simulados; `python seed_pme.py` acrescenta ativos.

## Acessos

O primeiro arranque cria contas iniciais (ver `auth.py`) num ficheiro local
`users_auth.json`, que não é versionado. **Mude as palavras-passe iniciais antes de
qualquer utilização partilhada.** Um utilizador `staff` cria novas contas em
**⚙️ Administração → 👥 Acessos**.

| Perfil | Acesso |
|---|---|
| `staff` | Plataforma SOC completa e gestão de acessos |
| `colaborador` | Gamificação, Playbooks e Incidentes (só leitura); separador do estudo, se a conta estiver ligada a um participante |

---

## Estudo com participantes (dissertação)

Separador **🧪 Estudo TFM**: participantes dos grupos UC (utilizadores comuns) e TI
(estudantes de TI), identificados apenas por código (UC-01…, TI-01…). Cada um responde a
cenários de incidente gerados por IA a partir do seu ativo e vulnerabilidade, precedidos
de um cenário de prática; o servidor mede o tempo de reação. Resultados em CSV:
`GET /api/estudo/resultados.csv?grupo=UC|TI`.

A ligação entre o código de cada participante e o seu nome de utilizador **não está no
código**: fica no ficheiro local `participantes_tfm.local.json` (`{"UC-01": "utilizador", …}`),
excluído do repositório. Sem esse ficheiro, cada participante usa o próprio código como
nome de utilizador (ex.: `uc-01`).

```bash
python seed_tfm.py            # carrega os participantes e os respetivos ativos
```

---

## Testes

```bash
python test_soc.py            # 45 testes; base de dados em memória (não toca na soc_database.db)
python -m pytest              # testes em tests/; cada um usa uma base de dados temporária
python test_integration.py    # testes de integração: arranca a API e usa a base de dados real
```

---

## Privacidade e segurança

- Nunca versionados (`.gitignore`): `.env`, bases de dados e respetivas cópias, contas
  (`users_auth.json`), credenciais e o ficheiro local de participantes.
- Consultas à base de dados feitas pelo ORM (SQLAlchemy), com parâmetros.
- **Limitações conhecidas** (protótipo, não usar em produção):
  - a API não tem autenticação nem controlo de acessos por endpoint, e escuta em todas as
    interfaces (`0.0.0.0`); usar apenas em rede local controlada;
  - as palavras-passe da dashboard são guardadas com SHA-256 sem salt;
  - as ações SOAR são simuladas.

---

## Contexto académico

| | |
|---|---|
| **Mestrado** | Engenharia de Segurança Informática (MESI) |
| **Instituição** | Universidade Politécnica de Beja (IPBeja) |

## Licença

Projeto de natureza académica. Utilização sujeita a autorização.
