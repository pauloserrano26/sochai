"""
SOCHAI Dashboard — Streamlit
7 tabs: Ativos | SOCHAI Operations | Playbooks | XAI/HITL | Gamificação | Analytics | Cenários
"""

import hashlib
import html
import ipaddress
import math
import re
import unicodedata
from datetime import datetime
from typing import Dict, List, Optional
from urllib.parse import urlparse

import altair as alt
import pandas as pd
import requests
import streamlit as st

import auth
import portal_colaborador
import risco
import ui_state

# 127.0.0.1 e não "localhost": nesta máquina "localhost" resolve primeiro para
# ::1, e a API escuta em 0.0.0.0 (só IPv4), pelo que cada pedido esperava ~2 s
# pelo timeout do IPv6 antes de tentar o IPv4. Medido: 2049 ms → 4 ms por pedido.
API_BASE = "http://127.0.0.1:8000"

st.set_page_config(
    page_title="SOCHAI Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ------------------------------------------------------------------ #
# CSS
# ------------------------------------------------------------------ #
st.markdown("""
<style>
.metric-card {
    background: linear-gradient(135deg, #0d1526 0%, #112240 100%);
    border: 1px solid #1e3a5f;
    border-radius: 10px;
    padding: 1rem 1.2rem;
    text-align: center;
    margin-bottom: 0.5rem;
}
.metric-card .label { color: #8899aa; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 1px; }
.metric-card .value { color: #00d4ff; font-size: 2rem; font-weight: 700; }
.metric-card .value.red { color: #ff4757; }
.metric-card .value.green { color: #2ed573; }
.metric-card .value.yellow { color: #ffd700; }
.metric-card .label .info { cursor: help; text-transform: none; opacity: .8; }

/* Separadores (st.tabs): o ativo tem fundo suave, texto em negrito e uma
   barra inferior mais grossa, para ser óbvio onde o utilizador está. */
.stTabs [data-baseweb="tab-list"] { gap: 0.25rem; }
.stTabs [data-baseweb="tab"] {
    padding: 0.45rem 0.9rem;
    border-radius: 8px 8px 0 0;
    transition: background-color 0.15s ease;
}
.stTabs [data-baseweb="tab"]:hover { background-color: rgba(0, 212, 255, 0.06); }
.stTabs [data-baseweb="tab"][aria-selected="true"] {
    background-color: rgba(0, 212, 255, 0.14);
}
.stTabs [data-baseweb="tab"][aria-selected="true"] p {
    font-weight: 700;
}
.stTabs [data-baseweb="tab-highlight"] { height: 3px; }
</style>
""", unsafe_allow_html=True)


# ------------------------------------------------------------------ #
# Helpers
# ------------------------------------------------------------------ #

_MSG_OFFLINE = (
    "Não foi possível contactar o servidor SOCHAI. "
    "Verifique se a API está a correr e tente de novo."
)


def _api_error(resp) -> str:
    """Mensagem legível de uma resposta de erro da API (o FastAPI devolve {"detail": ...})."""
    try:
        detail = resp.json().get("detail")
    except Exception:
        detail = None
    if isinstance(detail, str) and detail.strip():
        return detail
    if isinstance(detail, list) and detail:
        # Erros de validação: [{"loc": ["body", "campo"], "msg": "..."}]
        partes = []
        for d in detail:
            if isinstance(d, dict):
                campo = ".".join(str(x) for x in (d.get("loc") or []) if x not in ("body", "query", "path"))
                partes.append(f"{campo}: {d.get('msg', '')}" if campo else str(d.get("msg", "")))
        if partes:
            return "Dados inválidos — " + "; ".join(partes)
    return f"O servidor devolveu um erro ({resp.status_code}). Tente de novo."


def _api_json(resp):
    """Corpo JSON de uma resposta bem-sucedida; {} se vier vazio (ex.: 204)."""
    try:
        return resp.json()
    except ValueError:
        return {}


CACHE_TTL_S = 20


@st.cache_data(ttl=CACHE_TTL_S, show_spinner=False)
def _cached_get(path: str, params: Optional[dict], timeout: int):
    """Devolve (instante da leitura, dados). O instante permite mostrar ao
    utilizador a idade real dos dados, que podem vir da cache."""
    return datetime.now(), _fetch_get(path, params, timeout)


def _fetch_get(path: str, params: Optional[dict], timeout: int):
    try:
        resp = requests.get(f"{API_BASE}{path}", params=params, timeout=timeout)
        if resp.status_code < 300:
            return _api_json(resp)
        return {"error": _api_error(resp)}
    except requests.exceptions.ConnectionError:
        return {"error": _MSG_OFFLINE}
    except requests.exceptions.Timeout:
        return {"error": "O servidor demorou demasiado a responder. Tente de novo."}
    except Exception as e:
        return {"error": f"Erro inesperado ao contactar o servidor: {e}"}


def _fmt_contrib(factor: dict) -> str:
    """Sufixo com a contribuição Shapley do fator, se existir."""
    if "contribution" not in factor:
        return ""
    return f" — **{factor['contribution']:+.3f}** ({factor['share_pct']:.0f}% · {factor['direction']})"


def _condicao_estudo(analista: str, incident_id: str) -> Optional[str]:
    """Condição experimental (XAI_COMPLETO | BASELINE) do incidente; o servidor guarda-a na 1.ª vez."""
    memo = st.session_state.setdefault("hitl_condicoes", {})
    chave = f"{analista}|{incident_id}"
    if chave not in memo:
        res = api("post", "/api/confianca/atribuir", json={"analista": analista, "incident_id": incident_id})
        if "condicao" not in res:
            return None
        memo[chave] = res["condicao"]
    return memo[chave]


def api(method: str, path: str, **kwargs):
    timeout = kwargs.pop("timeout", 10)

    # GET requests are read-only, so Streamlit's per-script rerun (every
    # widget interaction reruns the whole file) can reuse a short-lived
    # cached response instead of re-hitting the API every time.
    if method == "get":
        lido_em, data = _cached_get(path, kwargs.get("params"), timeout)
        # Guarda a leitura mais antiga desta execução para o "Dados de HH:MM:SS".
        antes = st.session_state.get("_dados_lidos_em")
        if antes is None or lido_em < antes:
            st.session_state["_dados_lidos_em"] = lido_em
        return data

    try:
        resp = getattr(requests, method)(f"{API_BASE}{path}", timeout=timeout, **kwargs)
        if resp.status_code < 300:
            # Mutation succeeded — drop cached GETs so the next read isn't stale.
            _cached_get.clear()
            return _api_json(resp)
        return {"error": _api_error(resp)}
    except requests.exceptions.ConnectionError:
        return {"error": _MSG_OFFLINE}
    except requests.exceptions.Timeout:
        return {"error": "O servidor demorou demasiado a responder. Tente de novo."}
    except Exception as e:
        return {"error": f"Erro inesperado ao contactar o servidor: {e}"}


def api_error(res) -> Optional[str]:
    """Mensagem de erro de uma resposta de api(), ou None se correu bem."""
    if isinstance(res, dict) and res.get("error"):
        return str(res["error"])
    return None


# ------------------------------------------------------------------ #
# Feedback ao utilizador: avisos que sobrevivem ao rerun + confirmação
# ------------------------------------------------------------------ #

def notify(msg: str, icon: str = "✅") -> None:
    """Agenda um aviso (toast). Fica em fila no session_state, por isso continua
    visível depois de um st.rerun() — ao contrário de st.success()."""
    st.session_state.setdefault("_toasts", []).append((msg, icon))


def flush_toasts() -> None:
    for msg, icon in st.session_state.pop("_toasts", []):
        st.toast(msg, icon=icon)


@st.dialog("Confirmar ação")
def confirmar(mensagem: str, acao, rotulo: str = "Apagar") -> None:
    """Pede confirmação antes de uma ação destrutiva. ``acao()`` executa-a e
    devolve None se correu bem, ou a mensagem de erro a mostrar."""
    st.markdown(mensagem)
    st.caption("Esta ação não pode ser desfeita.")
    c1, c2 = st.columns(2)
    if c1.button("Cancelar", key="_confirm_no", width="stretch"):
        st.rerun()
    if c2.button(rotulo, key="_confirm_yes", type="primary", width="stretch"):
        erro = acao()
        if erro:
            st.error(erro)
        else:
            st.rerun()


@st.dialog("❓ Guia rápido da plataforma", width="large")
def guia_staff() -> None:
    """Guia inicial para a equipa SOC: abre sozinho no 1.º acesso e depois pelo botão da barra lateral."""
    st.markdown(
        """
**A plataforma está dividida em quatro áreas** (seletor no topo da página):

| Área | Para quê |
|---|---|
| 🛡️ **Operação** | Receber alertas, tratar incidentes, gerir ativos e playbooks, rever alertas na fila **HITL** |
| 🎓 **Treino** | Missões de formação, classificação, cenários de ataque guiados e reportes de phishing |
| 📊 **Análise** | Indicadores do SOC, evolução do risco humano (T0 → agora) e o estudo do TFM |
| ⚙️ **Administração** | Acessos ao portal dos colaboradores e ensaios (guardar / repor o SOC) |

**Um dia típico de analista**
1. 🚨 **SOCHAI Operations** — submeta um alerta ou abra um incidente da tabela para mudar o estado.
2. 🔬 **XAI / HITL** — decida os alertas que o modelo deixou para revisão humana, antes do SLA.
3. 🎮 **Gamificação → Reportar email** — faça a triagem dos emails reportados pelos colaboradores.
4. 📊 **Analytics** — confirme o MTTR, o cumprimento de SLA e o HRS médio.

**Dicas**
- Passe o rato sobre o **ⓘ** junto a um indicador para ver o que significa.
- A hora no topo da página diz quando os dados foram lidos; **🔄 Atualizar** lê-os de novo.
- Ações que apagam ou repõem dados pedem sempre confirmação.
"""
    )
    with st.expander("📖 Glossário"):
        for termo, txt in GLOSSARIO.items():
            st.markdown(f"**{termo}** — {txt}")
    if st.button("Começar", type="primary", width="stretch"):
        st.rerun()


def acao_api(method: str, path: str, ok_msg: str, icon: str = "✅", **kwargs):
    """Ação para ``confirmar``: chama a API e agenda o aviso de sucesso."""
    def _run() -> Optional[str]:
        erro = api_error(api(method, path, **kwargs))
        if not erro:
            notify(ok_msg, icon)
        return erro
    return _run


# ------------------------------------------------------------------ #
# Etiquetas em português para os valores internos da API.
# Os widgets continuam a guardar o valor interno (format_func só muda o que
# se vê), por isso os filtros gravados em .state/ continuam válidos.
# ------------------------------------------------------------------ #

STATUS_VALUES = ["open", "investigating", "resolved", "closed"]
THREAT_LABELS = {
    "malware": "Malware",
    "phishing": "Phishing",
    "ransomware": "Ransomware",
    "intrusion": "Intrusão",
    "ddos": "Negação de serviço (DDoS)",
    "data_exfiltration": "Exfiltração de dados",
    "brute_force": "Força bruta",
    "account_compromise": "Conta comprometida",
    "scan": "Varrimento de rede (scan)",
    "social_engineering": "Engenharia social",
    "other": "Outro",
}
SEVERITY_LABELS = {"CRITICA": "Crítica", "ALTA": "Alta", "MEDIA": "Média", "BAIXA": "Baixa"}
CRIT_LABELS = {"CRITICO": "Crítico", "ALTO": "Alto", "MEDIO": "Médio", "BAIXO": "Baixo"}
ASSET_TYPE_LABELS = {
    "server": "Servidor",
    "workstation": "Posto de trabalho",
    "router": "Router",
    "switch": "Switch",
    "firewall": "Firewall",
    "iot": "Dispositivo IoT",
    "other": "Outro",
}
RELATION_LABELS = {
    "connected_to": "Ligado a",
    "depends_on": "Depende de",
    "protects": "Protege",
    "routes_to": "Encaminha para",
    "hosted_on": "Alojado em",
    "connected_via": "Ligado através de",
    "communicates_with": "Comunica com",
    "other": "Outra",
}
DECISION_LABELS = {
    "VERDADEIRO_POSITIVO": "Ameaça confirmada",
    "FALSO_POSITIVO": "Falso positivo",
    "ESCALAR": "Escalar",
}
ROLE_LABELS = {
    "employee": "Colaborador",
    "soc_analyst": "Analista SOC",
    "manager": "Gestor",
    "admin": "Administrador",
}
ACCESS_LABELS = {"staff": "Equipa SOC (acesso total)", "colaborador": "Colaborador (portal)"}
DIFFICULTY_LABELS = {"INICIANTE": "Iniciante", "INTERMEDIO": "Intermédio", "AVANCADO": "Avançado"}
VERDICT_LABELS = {
    "malicious": "Malicioso",
    "pending": "Por confirmar",
    "benign": "Legítimo",
    "simulated": "Simulação",
}


def label(mapa: Dict[str, str], valor) -> str:
    """Etiqueta em português de um valor interno; devolve o próprio valor se não for conhecido."""
    if valor is None or valor == "":
        return "—"
    chave = str(valor)
    return mapa.get(chave) or mapa.get(chave.upper()) or mapa.get(chave.lower()) or chave


def _qualidade_triagem_reportes() -> None:
    """Triagem automática com o original do email vs reportes manuais (referência: o analista)."""
    q = api("get", "/api/phishing/reports/triage-quality")
    if not isinstance(q, dict) or "grupos" not in q:
        st.error((q or {}).get("error", "Não foi possível obter a comparação."))
        return
    o, m = q["grupos"]["com_original"], q["grupos"]["manual"]
    t = q["testes"]

    def _pct(num, den, taxa):
        return "—" if taxa is None else f"{taxa * 100:.1f} % ({num}/{den})"

    def _h(v):
        return "—" if v is None else f"{v:.1f} h"

    def _p(key):
        p = t[key]["p"]
        return "—" if p is None else (f"{p:.3f}" + (" ✱" if p < 0.05 else ""))

    def _s(g):
        a, b = g["score_medio_phishing"], g["score_medio_inofensivo"]
        return "—" if a is None or b is None else f"{a:.0f} vs {b:.0f} (Δ {a - b:+.0f})"

    linhas = [
        ("Reportes (total / revistos)", f"{o['total']} / {o['revistos']}", f"{m['total']} / {m['revistos']}", "—"),
        ("Avaliados (revistos, com registo da triagem)", str(o["avaliados"]), str(m["avaliados"]), "—"),
        ("🟡 Indecisos — triagem passou ao analista",
         _pct(o["indecisos"], o["avaliados"], o["taxa_indecisos"]),
         _pct(m["indecisos"], m["avaliados"], m["taxa_indecisos"]), _p("indecisos")),
        ("🎯 Acerto (nos casos que a triagem decidiu)",
         _pct(o["corretos"], o["decididos"], o["taxa_acerto"]),
         _pct(m["corretos"], m["decididos"], m["taxa_acerto"]), _p("acerto")),
        ("🔔 Falsos alarmes (disse ameaça, era inofensivo)",
         _pct(o["falsos_alarmes"], o["alarmes"], o["taxa_falsos_alarmes"]),
         _pct(m["falsos_alarmes"], m["alarmes"], m["taxa_falsos_alarmes"]), _p("falsos_alarmes")),
        ("🕳️ Ameaças falhadas (disse inofensivo, era phishing)",
         _pct(o["ameacas_falhadas"], o["phishing_confirmado"], o["taxa_ameacas_falhadas"]),
         _pct(m["ameacas_falhadas"], m["phishing_confirmado"], m["taxa_ameacas_falhadas"]), "—"),
        ("⏱️ Tempo até ao veredicto — mediana",
         _h(o["tempo_mediano_h"]), _h(m["tempo_mediano_h"]), _p("tempo")),
        ("⏱️ Tempo até ao veredicto — média", _h(o["tempo_medio_h"]), _h(m["tempo_medio_h"]), "—"),
        ("📈 Score médio: phishing vs inofensivo", _s(o), _s(m), "—"),
    ]
    st.dataframe(
        pd.DataFrame(linhas, columns=["Métrica", "📧 Com original", "✍️ Manual", "p"]),
        hide_index=True, use_container_width=True,
    )
    st.caption(
        "Referência: o veredicto do analista. ✱ p < 0,05. Testes: Fisher exato para as proporções, "
        "Mann-Whitney U para o tempo. Ficam de fora os reportes reconhecidos automaticamente como "
        f"simulação (pela isca, não pelo conteúdo: {o['excluidos_simulacao_automatica'] + m['excluidos_simulacao_automatica']}) "
        f"e os revistos antes de se guardar o veredicto da triagem "
        f"({o['excluidos_sem_registo_triagem'] + m['excluidos_sem_registo_triagem']})."
    )
    if q.get("amostra_pequena"):
        st.warning(
            f"Amostra pequena: pelo menos um dos grupos tem menos de {q['amostra_minima']} reportes "
            "avaliados. Os resultados são indicativos — não tire conclusões só com estes números."
        )


# ------------------------------------------------------------------ #
# Validação de formulários (regra 6): cada função devolve None se o valor
# é válido ou vazio, e a mensagem a mostrar caso contrário. A obrigatoriedade
# verifica-se à parte com ``obrigatorio`` — assim os campos opcionais só são
# validados quando preenchidos.
# ------------------------------------------------------------------ #

_RE_DOMINIO = re.compile(r"^(?=.{1,253}$)(?!-)([A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,63}$")
_RE_MAC = re.compile(r"^([0-9A-Fa-f]{2}([:-]))([0-9A-Fa-f]{2}\2){4}[0-9A-Fa-f]{2}$")
_RE_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,63}$")
_RE_USERNAME = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
_RE_INCIDENTE = re.compile(r"^INC-[A-Za-z0-9-]+$")
_HASH_TAMANHOS = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}


def obrigatorio(campo: str, valor) -> Optional[str]:
    return None if str(valor or "").strip() else f"**{campo}**: campo obrigatório por preencher."


def validar_ip(campo: str, valor: str) -> Optional[str]:
    v = (valor or "").strip()
    if not v:
        return None
    try:
        ipaddress.ip_address(v)
    except ValueError:
        return f"**{campo}**: «{v}» não é um endereço IP válido (ex.: 192.168.1.10)."
    return None


def validar_url_dominio(campo: str, valor: str) -> Optional[str]:
    v = (valor or "").strip()
    if not v:
        return None
    if "://" in v:
        p = urlparse(v)
        if p.scheme in ("http", "https") and p.hostname and (
            _RE_DOMINIO.match(p.hostname) or validar_ip(campo, p.hostname) is None
        ):
            return None
        return f"**{campo}**: «{v}» não é um URL válido (ex.: https://login.exemplo.test/renew)."
    if _RE_DOMINIO.match(v):
        return None
    return f"**{campo}**: «{v}» não é um domínio nem um URL válido (ex.: exemplo.test)."


def validar_hash(campo: str, valor: str) -> Optional[str]:
    v = (valor or "").strip()
    if not v:
        return None
    if len(v) in _HASH_TAMANHOS and re.fullmatch(r"[0-9A-Fa-f]+", v):
        return None
    return (f"**{campo}**: tem de ser um hash MD5 (32), SHA-1 (40) ou SHA-256 (64) "
            f"em hexadecimal — o valor indicado tem {len(v)} caracteres.")


def validar_mac(campo: str, valor: str) -> Optional[str]:
    v = (valor or "").strip()
    if not v or _RE_MAC.match(v):
        return None
    return f"**{campo}**: «{v}» não é um endereço MAC válido (ex.: 00:1A:2B:3C:4D:5E)."


def validar_email(campo: str, valor: str) -> Optional[str]:
    v = (valor or "").strip()
    if not v or _RE_EMAIL.match(v):
        return None
    return f"**{campo}**: «{v}» não é um email válido (ex.: nome@empresa.test)."


def validar_username(campo: str, valor: str) -> Optional[str]:
    v = (valor or "").strip()
    if not v or _RE_USERNAME.match(v):
        return None
    return (f"**{campo}**: use 3 a 32 caracteres, só letras, números, ponto, hífen ou "
            "sublinhado (sem espaços nem acentos).")


def mostrar_erros(erros: List[Optional[str]]) -> bool:
    """Mostra todos os erros de uma vez, junto ao formulário. True se não houver erros."""
    erros = [e for e in erros if e]
    if erros:
        st.error("Corrija os campos assinalados:\n\n" + "\n".join(f"- {e}" for e in erros))
    return not erros


# ------------------------------------------------------------------ #
# Listas longas (regra 7): pesquisa + tabela com seleção de linha. O detalhe
# (e os pedidos à API que ele faz) só é desenhado para a linha escolhida.
# ------------------------------------------------------------------ #

def _sem_acentos(txt: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKD", str(txt)) if not unicodedata.combining(c)).lower()


def pesquisar(itens: List[dict], termo: str, campos: List[str]) -> List[dict]:
    """Filtra por texto livre (sem distinguir maiúsculas nem acentos) nos campos indicados.
    Vários termos separados por espaço têm de aparecer todos."""
    palavras = _sem_acentos(termo or "").split()
    if not palavras:
        return itens
    return [
        it for it in itens
        if all(p in _sem_acentos(" ".join(str(it.get(c) or "") for c in campos)) for p in palavras)
    ]


def escolher_linha(df: pd.DataFrame, key: str, column_config: Optional[dict] = None,
                   height: Optional[int] = None) -> Optional[int]:
    """Tabela clicável; devolve o índice (posição) da linha selecionada, ou None.
    O ``key`` deve mudar com os filtros, para a seleção não saltar para outra linha."""
    kwargs = {"height": height} if height else {}
    ev = st.dataframe(
        df, key=key, on_select="rerun", selection_mode="single-row",
        hide_index=True, width="stretch", column_config=column_config, **kwargs,
    )
    rows = ev.selection.rows if ev is not None else []
    return rows[0] if rows and rows[0] < len(df) else None


def _chave_filtros(*valores) -> str:
    return hashlib.md5(repr(valores).encode("utf-8")).hexdigest()[:10]


def sev_icon(s: str) -> str:
    return {"CRITICA": "🔴", "ALTA": "🟠", "MEDIA": "🟡", "BAIXA": "🟢"}.get(
        (s or "").upper(), "⚪"
    )


# ------------------------------------------------------------------ #
# A cor nunca é o único sinal (regra 9): cada bolinha colorida vem sempre
# acompanhada da palavra que ela quer dizer — para quem não distingue
# vermelho de verde, para impressões a preto e branco e para leitores de ecrã.
# ------------------------------------------------------------------ #

CRIT_ICONS = {"CRITICO": "🔴", "ALTO": "🟠", "MEDIO": "🟡", "BAIXO": "🟢"}


def sev_tag(s: str) -> str:
    """'🔴 Crítica' — severidade com ícone e texto."""
    return f"{sev_icon(s)} {label(SEVERITY_LABELS, s)}"


def crit_tag(c: str) -> str:
    """'🟠 Alto' — criticidade de ativo com ícone e texto."""
    return f"{CRIT_ICONS.get((c or '').upper(), '⚪')} {label(CRIT_LABELS, c)}"


# ------------------------------------------------------------------ #
# Ajuda no sítio certo (regra 10): um glossário único. Cada termo técnico
# mostrado na interface usa a mesma definição, no tooltip (help=) e no guia.
# ------------------------------------------------------------------ #

GLOSSARIO: Dict[str, str] = {
    "HRS": "Human Risk Score: risco de um colaborador cair num ataque, de 0 (ótimo) a 100. "
           "No T0 todos começam em 50; desce com missões aprovadas e reportes de phishing. "
           "🟢 Baixo < 20 · 🟡 Médio 20–50 · 🔴 Alto ≥ 50.",
    "HRI": "Índice de risco humano ponderado: média do HRS em que cada colaborador pesa conforme a "
           "criticidade do ativo que usa (crítico 4 · alto 3 · médio 2 · baixo 1).",
    "T0": "Linha de base: momento em que o HRS de todos é reposto em 50 e gravado, para comparar "
          "a evolução depois da formação.",
    "HITL": "Human-in-the-Loop: alertas que o modelo não decide sozinho e ficam à espera da decisão "
            "de um analista (ameaça confirmada, falso positivo ou escalar), dentro de um SLA.",
    "XAI": "Explicação da decisão do modelo: os fatores que mais pesaram no score, com a sua "
           "contribuição, para o analista perceber porque é que o alerta foi assinalado.",
    "ML": "Score de anomalia do modelo de deteção (Isolation Forest), de 0 a 1. Quanto mais alto, "
          "mais o alerta se afasta do comportamento normal.",
    "SLA": "Tempo máximo acordado para tratar um alerta ou incidente, consoante a severidade.",
    "MTTD": "Mean Time To Detect: tempo médio entre o ataque começar e o SOC o detetar.",
    "MTTI": "Mean Time To Investigate: tempo médio entre a abertura do incidente e a triagem.",
    "MTTR": "Mean Time To Resolve: tempo médio entre a abertura e a resolução de um incidente.",
    "SOAR": "Ações de resposta automática executadas pelo SOC (ex.: isolar posto, bloquear IP), "
            "definidas pelo playbook.",
    "Playbook": "Guia de resposta passo-a-passo para um tipo de incidente. Pode vir da biblioteca "
                "curada ou ser gerado por IA com RAG (procura nos playbooks existentes).",
    "Pipeline": "Percurso de cada alerta: L1 ingestão → L2 deteção ML → L3 playbook (RAG) → "
                "L4 explicação XAI e revisão humana (HITL) → L5 formação gamificada → L6 resposta SOAR.",
    "Resiliência": "Percentagem de interações com emails de phishing simulado que acabaram em reporte "
                   "(em vez de clique). Mede comportamento observado, independente do HRS.",
    "Brier": "Erro médio entre a probabilidade prevista e o que aconteceu (0 = perfeito). "
             "Valores mais baixos indicam probabilidades mais fiáveis.",
    "ECE": "Expected Calibration Error: diferença média entre a confiança anunciada e a taxa real "
           "de acerto (0 = perfeitamente calibrado).",
    "AUC": "Capacidade do modelo de separar ameaças de alertas benignos: 0,5 = ao acaso, 1 = perfeito.",
}


def ajuda(termo: str) -> str:
    """Texto do glossário para um ``help=``."""
    return GLOSSARIO[termo]


# Escala única do HRS (Baixo <20 · Médio 20–50 · Alto ≥50): ver risco.py.
risco_nivel = risco.nivel
risco_tag = risco.etiqueta


def impacto_tag(impacto: str) -> str:
    """'🔴 impacto alto' — peso de um fator XAI."""
    imp = (impacto or "").lower()
    icon = {"alto": "🔴", "médio": "🟡", "medio": "🟡", "baixo": "🟢"}.get(imp, "⚪")
    return f"{icon} impacto {imp}" if imp else icon


def status_label(s: str) -> str:
    return {
        "open": "🔵 Aberto",
        "investigating": "🟡 Em Investigação",
        "resolved": "🟢 Resolvido",
        "closed": "⚫ Fechado",
    }.get(s, s)


def metric_card(label: str, value, color: str = "", help: Optional[str] = None) -> str:
    """Cartão KPI em HTML. ``help`` mostra um ⓘ com a explicação ao passar o rato
    (o equivalente ao help= dos st.metric, que estes cartões não têm)."""
    color_class = f" {color}" if color else ""
    info = (
        f' <span class="info" title="{html.escape(help, quote=True)}" '
        f'aria-label="{html.escape(help, quote=True)}">ⓘ</span>'
        if help else ""
    )
    return (
        f'<div class="metric-card">'
        f'<div class="label">{label}{info}</div>'
        f'<div class="value{color_class}">{value}</div>'
        f'</div>'
    )


def fmt_minutes(value) -> str:
    """Minutos → '—' | '42 min' | '3h 05m' | '2d 4h', para leitura rápida nos KPIs."""
    if value is None:
        return "—"
    mins = float(value)
    if mins < 90:
        return f"{mins:.0f} min"
    hours = mins / 60
    if hours < 48:
        return f"{int(hours)}h {int(mins % 60):02d}m"
    return f"{int(hours // 24)}d {int(hours % 24)}h"


def fmt_pct(value) -> str:
    return "—" if value is None else f"{value:.1f}%"


def api_online() -> bool:
    r = api("get", "/health")
    return isinstance(r, dict) and r.get("status") == "online"


# ------------------------------------------------------------------ #
# Autenticação e controlo de acesso
# ------------------------------------------------------------------ #

user = auth.require_login()

# Repõe a vista gravada no fim da última utilização — tem de correr antes de
# qualquer widget ser criado, senão o Streamlit já fixou os valores iniciais.
ui_state.restore(user["username"])

# Avisos agendados antes do último rerun (ex.: "Ativo removido").
flush_toasts()
# Idade dos dados: recalculada em cada execução (ver api()).
st.session_state["_dados_lidos_em"] = None

with st.sidebar:
    st.markdown("# 🛡️ MESI SOCHAI")
    st.caption(f"Sessão: **{user['name']}** · {label(ACCESS_LABELS, user['role'])}")
    if st.button("🚪 Terminar sessão", use_container_width=True):
        auth.logout()
        st.rerun()

    st.divider()

# Colaboradores só têm acesso ao portal restrito.
if user["role"] != "staff":
    portal_colaborador.render(user)
    st.stop()

with st.sidebar:
    st.markdown("**Security Operations Center**")
    st.divider()

    online = api_online()
    if online:
        st.success("🟢 API Online")
    else:
        st.error("🔴 API Offline")
        st.caption("Para a iniciar, corra na pasta do projeto:")
        st.code("python api_main.py", language="bash")

    st.divider()
    if online:
        ov = api("get", "/api/analytics/overview")
        if isinstance(ov, dict) and "incidents" in ov:
            inc = ov["incidents"]
            st.metric("Incidentes Abertos", inc.get("open", 0),
                      help="Incidentes criados que ainda ninguém começou a investigar.")
            st.metric("Em Investigação", inc.get("investigating", 0),
                      help="Incidentes que um analista está a tratar.")
            st.metric("HITL Pendentes", ov.get("hitl", {}).get("pending_count", 0), help=ajuda("HITL"))
    st.caption("Acessos ao portal e ensaios de cenários: área **⚙️ Administração**.")
    if st.button("❓ Guia rápido e glossário", use_container_width=True):
        guia_staff()
    elif ui_state.primeira_vez(user["username"], "guia_staff"):
        # Só no primeiro acesso desta conta; depois fica no botão acima.
        guia_staff()
    # O botão "Atualizar" passou para o topo da página, junto à hora dos dados.


    # ---------------------------------------------------------------- #
    # Estado da sessão entre arranques
    # ---------------------------------------------------------------- #
    st.divider()
    st.caption("**Estado da sessão**")

    _snap = ui_state.saved_at(user["username"])
    if not _snap:
        st.caption("Sem estado gravado para esta conta.")
    elif ui_state.was_restored():
        st.caption(f"↩️ Vista reposta do estado de {_snap[:16].replace('T', ' ')}")
    else:
        st.caption(f"💾 Último estado gravado: {_snap[:16].replace('T', ' ')}")

    if st.button("💾 Guardar estado", use_container_width=True,
                 help="Grava o separador ativo, os filtros e os últimos resultados de cenários "
                      "e simulações, para os reencontrar no próximo arranque."):
        ui_state.save(user["username"])
        notify("Estado da sessão guardado.", "💾")
        st.rerun()

    if st.button("🚪 Guardar e encerrar", use_container_width=True,
                 help="Grava o estado e desliga o servidor da dashboard."):
        ui_state.save(user["username"])
        st.session_state["_shutting_down"] = True
        st.rerun()

    if _snap and st.button("🧹 Esquecer estado gravado", use_container_width=True,
                           help="Apaga o snapshot: o próximo arranque começa limpo."):
        def _esquecer_estado():
            ui_state.clear(user["username"])
            notify("Estado gravado apagado — o próximo arranque começa limpo.", "🧹")

        confirmar(
            "Apagar o **estado gravado** desta conta?\n\n"
            "O separador ativo, os filtros e os últimos resultados de cenários deixam de ser "
            "repostos no próximo arranque.",
            _esquecer_estado,
        )

if st.session_state.get("_shutting_down"):
    st.success(
        f"💾 Estado gravado em `{ui_state.path_for(user['username'])}`.\n\n"
        "A dashboard está a encerrar — pode fechar este separador do browser. "
        "No próximo `arrancar.bat` a vista é reposta a partir deste ponto."
    )
    st.caption("A API (porta 8000) continua a correr; feche a janela \"MESI API\" para a parar.")
    ui_state.request_shutdown()
    st.stop()


# ------------------------------------------------------------------ #
# Tabs
# ------------------------------------------------------------------ #

TAB_LABELS = [
    "🖥️ Ativos",
    "🚨 SOCHAI Operations",
    "📋 Playbooks",
    "🔬 XAI / HITL",
    "🎮 Gamificação",
    "📊 Analytics",
    "🎬 Cenários",
    "📈 Resultados",
    "🧪 Estudo TFM",
    "👥 Acessos",
    "♻️ Ensaios",
]

# Navegação em dois níveis (regra 8): a área (Operação / Treino / Análise)
# escolhe quais tabs aparecem. Nove tabs numa linha obrigavam a ler todas para
# encontrar a certa; três grupos de 2–4 dizem logo onde se está.
NAV_GROUPS: Dict[str, List[str]] = {
    "🛡️ Operação": ["🚨 SOCHAI Operations", "🖥️ Ativos", "📋 Playbooks", "🔬 XAI / HITL"],
    "🎓 Treino": ["🎮 Gamificação", "🎬 Cenários"],
    "📊 Análise": ["📊 Analytics", "📈 Resultados", "🧪 Estudo TFM"],
    # Saiu da barra lateral: são tarefas de gestão, não de operação diária.
    "⚙️ Administração": ["👥 Acessos", "♻️ Ensaios"],
}
_GROUP_OF = {lbl: g for g, lbls in NAV_GROUPS.items() for lbl in lbls}
assert set(_GROUP_OF) == set(TAB_LABELS), "Cada tab tem de pertencer a exatamente um grupo"

# A área inicial segue a tab ativa (ex.: reposta do snapshot em .state/).
_pagina_atual = st.session_state.get(ui_state.TAB_WIDGET_KEY) or st.session_state.get(ui_state.ACTIVE_TAB_KEY)
if st.session_state.get("nav_group") not in NAV_GROUPS:
    st.session_state["nav_group"] = _GROUP_OF.get(_pagina_atual, next(iter(NAV_GROUPS)))


def _ao_mudar_area() -> None:
    # Ao trocar de área abre a primeira tab dessa área.
    st.session_state.pop(ui_state.TAB_WIDGET_KEY, None)


_nav_c1, _nav_c2 = st.columns([3, 2], vertical_alignment="center")
with _nav_c1:
    _grupo = st.segmented_control(
        "Área", list(NAV_GROUPS), key="nav_group", required=True,
        on_change=_ao_mudar_area, label_visibility="collapsed",
    ) or next(iter(NAV_GROUPS))
# Preenchido no fim do script, quando já se sabe a idade dos dados mostrados.
_dados_slot = _nav_c2.empty()

_page_labels = NAV_GROUPS[_grupo]


class _TabFechada:
    """Tab de outra área: nunca está aberta, por isso o seu bloco não corre."""
    open = False


# on_change="rerun" é o que faz o Streamlit expor a tab ativa em
# st.session_state["main_tab"] — sem isso as tabs são puramente do lado do
# cliente e não há forma de saber onde o utilizador estava para gravar.
# keep_valid descarta uma tab que não pertence à área (ou que foi renomeada).
ui_state.keep_valid(ui_state.TAB_WIDGET_KEY, _page_labels)
_tabs_area = st.tabs(_page_labels, key=ui_state.TAB_WIDGET_KEY, on_change="rerun")
ui_state.track_active_tab(_page_labels[0])
# Lista com as 9 posições de sempre (tabs[0] = Ativos, …) para o resto do ficheiro não mudar.
tabs = [
    _tabs_area[_page_labels.index(lbl)] if lbl in _page_labels else _TabFechada()
    for lbl in TAB_LABELS
]


# ================================================================== #
# TAB 2 — SOCHAI Operations
# ================================================================== #
if tabs[1].open:
    with tabs[1]:
        st.header("🚨 SOCHAI Operations — Pipeline L1→L6", help=ajuda("Pipeline"))

        col_form, col_list = st.columns([1, 1.4], gap="large")

        with col_form:
            st.subheader("Submeter Alerta")

            asset_options = api("get", "/api/assets", params={})
            asset_list = asset_options if isinstance(asset_options, list) else []
            asset_choices = ["🔎 Auto (detetar por IP)"] + [
                f"{a['name']} — {a.get('ip_address') or 's/ IP'} [{label(CRIT_LABELS, a.get('criticality'))}]"
                for a in asset_list
            ]

            with st.form("alert_form"):
                alert_type = st.selectbox(
                    "Tipo de Ameaça",
                    ["malware", "phishing", "ransomware", "intrusion", "ddos",
                     "data_exfiltration", "brute_force", "account_compromise", "scan", "other"],
                    format_func=lambda t: label(THREAT_LABELS, t),
                )
                severity = st.selectbox("Severidade", ["CRITICA", "ALTA", "MEDIA", "BAIXA"],
                                        format_func=lambda s: f"{sev_icon(s)} {label(SEVERITY_LABELS, s)}")
                description = st.text_area(
                    "Descrição do Incidente *", height=100,
                    placeholder="ex.: Vários logins falhados na conta do diretor financeiro, seguidos de um login bem-sucedido às 03h.",
                )
                source_ip = st.text_input("IP de Origem (opcional)", placeholder="ex.: 192.168.1.45")
                url_ioc = st.text_input("URL / Domínio (opcional)",
                                        placeholder="ex.: https://login.office365-secure.test/renew")
                hash_ioc = st.text_input("Hash de Ficheiro (opcional)",
                                         placeholder="MD5, SHA-1 ou SHA-256 em hexadecimal")
                port_ioc = st.number_input("Porta (opcional)", min_value=1, max_value=65535,
                                           value=None, step=1, placeholder="ex.: 445")
                asset_choice = st.selectbox("Ativo Afetado", asset_choices)
                st.caption("* campo obrigatório")

                submitted = st.form_submit_button("🚀 Submeter Alerta", use_container_width=True)

            if submitted and mostrar_erros([
                obrigatorio("Descrição do Incidente", description),
                validar_ip("IP de Origem", source_ip),
                validar_url_dominio("URL / Domínio", url_ioc),
                validar_hash("Hash de Ficheiro", hash_ioc),
            ]):
                source_ip, url_ioc, hash_ioc = source_ip.strip(), url_ioc.strip(), hash_ioc.strip()
                payload = {
                    "type": alert_type,
                    "description": description,
                    "severity": severity,
                }
                if source_ip:
                    payload["source_ip"] = source_ip
                if url_ioc:
                    payload["url"] = url_ioc
                if hash_ioc:
                    payload["hash"] = hash_ioc
                if port_ioc is not None:
                    payload["port"] = int(port_ioc)
                if asset_choice != asset_choices[0]:
                    sel_idx = asset_choices.index(asset_choice) - 1
                    payload["asset_id"] = asset_list[sel_idx]["id"]

                with st.spinner("A processar alerta no pipeline SOCHAI..."):
                    result = api("post", "/api/alerts", json=payload)

                if "error" in result:
                    st.error(result["error"])
                else:
                    st.success(f"✅ Incidente criado: **{result['incident_id']}**")

                    ml_score = result.get("ml_score", 0)
                    score_pct = int(ml_score * 100)
                    st.progress(score_pct, text=f"Score de Anomalia ML: {score_pct}%")

                    col_r1, col_r2 = st.columns(2)
                    col_r1.write(f"**Decisão ML:** {result.get('xai_summary', '—')}")
                    col_r2.write(f"**Playbook:** {result.get('playbook_id', '—')}")
                    st.write(
                        f"**Ativo Afetado:** {result.get('asset_name') or '— (nenhum ativo correspondente)'}"
                    )
                    st.write(f"**Ação Recomendada:** {result.get('recommended_action', '—')}")
                    st.write(f"**Ações SOAR Executadas:** {result.get('soar_actions_executed', 0)}")

                    affected = result.get("affected_users") or []
                    if affected:
                        st.warning(
                            "**🎯 Colaboradores refletidos por este incidente** "
                            "(HRS atualizado + missão de formação gerada):"
                        )
                        for au in affected:
                            st.write(
                                f"- {au.get('full_name') or au.get('username')} "
                                f"— novo HRS: **{au.get('new_risk_score')}**"
                            )

                    with st.expander("🔍 Ver Análise XAI Detalhada"):
                        xai = result.get("xai_report", {})
                        factors = xai.get("top_contributing_factors", [])
                        if factors:
                            st.write("**Fatores Contribuintes:**")
                            for f in factors:
                                st.write(f"  {impacto_tag(f.get('impact'))} · {f['description']}{_fmt_contrib(f)}")
                            st.caption(f"Método: {xai.get('attribution_method', '—')}")
                        path = xai.get("decision_path", [])
                        if path:
                            st.write("**Caminho de Decisão:**")
                            for step in path:
                                st.write(f"  → {step}")

                    if result.get("hitl_required"):
                        st.warning("⚠️ Este alerta requer revisão humana — ver separador **XAI / HITL**")

        with col_list:
            st.subheader("Incidentes Recentes")
            _fi1, _fi2, _fi3 = st.columns([1.2, 1, 0.7])
            status_filter = _fi1.selectbox(
                "Estado",
                ["Todos"] + STATUS_VALUES,
                key="inc_filter",
                format_func=lambda s: s if s == "Todos" else status_label(s),
            )
            _sev_filter = _fi2.selectbox(
                "Severidade", ["Todas", "CRITICA", "ALTA", "MEDIA", "BAIXA"], key="inc_sev_filter",
                format_func=lambda s: s if s == "Todas" else f"{sev_icon(s)} {label(SEVERITY_LABELS, s)}",
            )
            _inc_limit = _fi3.selectbox("Mostrar", [30, 100, 500], key="inc_limit",
                                        help="Número de incidentes mais recentes a carregar.")
            _inc_q = st.text_input(
                "Pesquisar", key="inc_search", placeholder="ID, título, tipo de ameaça ou ativo…",
                label_visibility="collapsed",
            )
            incidents = api(
                "get", "/api/incidents",
                params={"status": status_filter if status_filter != "Todos" else None, "limit": _inc_limit},
            )

            if isinstance(incidents, list) and incidents:
                _inc_assets = api("get", "/api/assets", params={})
                inc_asset_list = _inc_assets if isinstance(_inc_assets, list) else []
                reassoc_choices = ["— nenhum —"] + [
                    f"{a['name']} — {a.get('ip_address') or 's/ IP'}" for a in inc_asset_list
                ]
                _inc_vis = [
                    i for i in incidents
                    if _sev_filter == "Todas" or (i.get("severity") or "").upper() == _sev_filter
                ]
                for _i in _inc_vis:
                    _ad = _i.get("alert_data") if isinstance(_i.get("alert_data"), dict) else {}
                    _i["_tipo"] = _ad.get("type") or ""
                    _i["_tipo_pt"] = label(THREAT_LABELS, _i["_tipo"]) if _i["_tipo"] else ""
                _inc_vis = pesquisar(_inc_vis, _inc_q,
                                     ["incident_id", "title", "asset_name", "_tipo_pt", "_tipo"])
                st.caption(
                    f"{len(_inc_vis)} de {len(incidents)} incidente(s) carregados · "
                    "clique numa linha para ver o detalhe e agir."
                )
                _inc_df = pd.DataFrame([{
                    "Sev.": f"{sev_icon(i.get('severity'))} {label(SEVERITY_LABELS, i.get('severity'))}",
                    "ID": i["incident_id"],
                    "Título": i.get("title") or "—",
                    "Estado": status_label(i.get("status", "")),
                    "ML": float(i.get("ml_score") or 0),
                    "HITL": "✅" if i.get("hitl_reviewed") else "⏳" if i.get("hitl_required") else "",
                    "Criado": (i.get("created_at") or "")[:16].replace("T", " "),
                } for i in _inc_vis], columns=["Sev.", "ID", "Título", "Estado", "ML", "HITL", "Criado"])
                _sel_i = escolher_linha(
                    _inc_df,
                    key=f"inc_tbl_{_chave_filtros(status_filter, _sev_filter, _inc_limit, _inc_q)}",
                    height=min(36 * (len(_inc_df) + 1) + 2, 390),
                    column_config={
                        "ML": st.column_config.ProgressColumn("ML", min_value=0.0, max_value=1.0, format="%.2f",
                                                              help="Score de anomalia do modelo (0–1)"),
                        "HITL": st.column_config.TextColumn("HITL", help="✅ revisto · ⏳ revisão humana pendente"),
                    },
                )
                if not _inc_vis:
                    st.info("Nenhum incidente corresponde aos filtros.")
                elif _sel_i is None:
                    st.caption("👆 Selecione um incidente para ver o detalhe, mudar o estado ou associar um ativo.")
                # Só o incidente selecionado é desenhado (0 ou 1 iteração).
                for inc in ([_inc_vis[_sel_i]] if _sel_i is not None else []):
                    sev = inc.get("severity", "MEDIA")
                    with st.container(border=True):
                        st.markdown(
                            f"#### {sev_icon(sev)} {inc['incident_id']} — {inc.get('title', '—')}\n"
                            f"{status_label(inc.get('status', ''))} · "
                            f"{label(SEVERITY_LABELS, sev)}"
                            + (f" · {inc['_tipo_pt']}" if inc["_tipo_pt"] else "")
                        )
                        c1, c2, c3 = st.columns(3)
                        c1.metric("ML Score", f"{(inc.get('ml_score') or 0):.2f}", help=ajuda("ML"))
                        c2.metric(
                            "HITL",
                            "✅ Revisto" if inc.get("hitl_reviewed")
                            else "⏳ Pendente" if inc.get("hitl_required")
                            else "—",
                            help=ajuda("HITL"),
                        )
                        c3.metric("Playbook", inc.get("playbook_id") or "—", help=ajuda("Playbook"))
                        st.caption(f"Criado: {(inc.get('created_at') or '')[:16]}")

                        if inc.get("asset_name"):
                            st.write(
                                f"**🖥️ Ativo Afetado:** {inc['asset_name']} "
                                f"({label(CRIT_LABELS, inc.get('asset_criticality'))})"
                            )
                        else:
                            st.write("**🖥️ Ativo Afetado:** — nenhum")

                        cur_idx = 0
                        for i, a in enumerate(inc_asset_list):
                            if a["id"] == inc.get("asset_id"):
                                cur_idx = i + 1
                                break
                        new_assoc = st.selectbox(
                            "Associar a ativo",
                            reassoc_choices,
                            index=cur_idx,
                            key=f"assoc_{inc['incident_id']}",
                        )
                        if st.button("Guardar ativo", key=f"saveassoc_{inc['incident_id']}"):
                            params = {}
                            if new_assoc != reassoc_choices[0]:
                                params["asset_id"] = inc_asset_list[
                                    reassoc_choices.index(new_assoc) - 1
                                ]["id"]
                            _res = api(
                                "patch",
                                f"/api/incidents/{inc['incident_id']}/asset",
                                params=params,
                            )
                            if api_error(_res):
                                st.error(f"Não foi possível guardar o ativo: {api_error(_res)}")
                            else:
                                notify(
                                    f"{inc['incident_id']}: ativo associado — {new_assoc}."
                                    if params else f"{inc['incident_id']}: ativo desassociado."
                                )
                                st.rerun()

                        _cur_status = inc.get("status", "open")
                        new_status = st.selectbox(
                            "Alterar Estado",
                            STATUS_VALUES,
                            index=STATUS_VALUES.index(_cur_status) if _cur_status in STATUS_VALUES else 0,
                            key=f"status_{inc['incident_id']}",
                            format_func=status_label,
                        )
                        if st.button("Atualizar estado", key=f"upd_{inc['incident_id']}",
                                     disabled=new_status == _cur_status,
                                     help="Escolha um estado diferente do atual para o alterar."):
                            _res = api(
                                "patch",
                                f"/api/incidents/{inc['incident_id']}/status",
                                params={"status": new_status},
                            )
                            if api_error(_res):
                                st.error(f"Não foi possível alterar o estado: {api_error(_res)}")
                            else:
                                notify(f"{inc['incident_id']}: estado alterado para {status_label(new_status)}.")
                                st.rerun()
            elif isinstance(incidents, dict) and "error" in incidents:
                st.error(incidents["error"])
            else:
                st.info("Sem incidentes registados. Submeta o primeiro alerta.")


# ================================================================== #
# TAB 1 — Ativos
# ================================================================== #
if tabs[0].open:
    with tabs[0]:
        st.header("🖥️ Gestão de Ativos da Empresa")

        act_tabs = st.tabs(["📋 Lista de Ativos", "🕸️ Topologia da Rede", "➕ Adicionar Ativo"], key="act_tabs_sel", on_change="rerun")

        if act_tabs[0].open:
            with act_tabs[0]:
                c1, c2, c3 = st.columns(3)
                dept_filter = c1.text_input("Departamento", key="asset_dept")
                crit_filter = c2.selectbox(
                    "Criticidade", ["Todos", "CRITICO", "ALTO", "MEDIO", "BAIXO"], key="asset_crit",
                    format_func=lambda c: label(CRIT_LABELS, c),
                )
                type_filter = c3.selectbox(
                    "Tipo",
                    ["Todos", "server", "workstation", "router", "switch", "firewall", "iot", "other"],
                    key="asset_type_f",
                    format_func=lambda t: label(ASSET_TYPE_LABELS, t),
                )

                params = {}
                if dept_filter:
                    params["department"] = dept_filter
                if crit_filter != "Todos":
                    params["criticality"] = crit_filter
                if type_filter != "Todos":
                    params["asset_type"] = type_filter

                _asset_q = st.text_input(
                    "Pesquisar ativos", key="asset_search",
                    placeholder="Nome, IP, hostname, responsável, sistema operativo ou tag…",
                )

                assets = api("get", "/api/assets", params=params)

                crit_icons = CRIT_ICONS

                if isinstance(assets, list) and assets:
                    # Summary counts
                    cc1, cc2, cc3, cc4 = st.columns(4)
                    cc1.metric("Total Ativos", len(assets))
                    cc2.metric("Críticos", sum(1 for a in assets if (a.get("criticality") or "").upper() == "CRITICO"),
                               help="Ativos cuja falha ou comprometimento pára o negócio. Pesam 4× no HRI.")
                    cc3.metric("Altos", sum(1 for a in assets if (a.get("criticality") or "").upper() == "ALTO"))
                    cc4.metric("Médios/Baixos", sum(1 for a in assets if (a.get("criticality") or "").upper() in ("MEDIO", "BAIXO")))
                    st.divider()

                    for _a in assets:
                        _a["_tags_txt"] = " ".join(_a.get("tags") or [])
                        _a["_tipo_pt"] = label(ASSET_TYPE_LABELS, _a.get("asset_type"))
                    _assets_vis = pesquisar(assets, _asset_q, [
                        "name", "ip_address", "hostname", "owner", "os_system", "department",
                        "location", "_tags_txt", "_tipo_pt",
                    ])
                    st.caption(f"{len(_assets_vis)} de {len(assets)} ativo(s) · clique numa linha para ver o detalhe.")
                    _crit_ord = {"CRITICO": 0, "ALTO": 1, "MEDIO": 2, "BAIXO": 3}
                    _assets_vis = sorted(_assets_vis, key=lambda x: (
                        _crit_ord.get((x.get("criticality") or "").upper(), 9), x.get("name") or ""))
                    _sel_a = escolher_linha(
                        pd.DataFrame([{
                            "Criticidade": crit_tag(x.get("criticality")),
                            "Nome": x.get("name"),
                            "Tipo": x["_tipo_pt"],
                            "IP": x.get("ip_address") or "—",
                            "Hostname": x.get("hostname") or "—",
                            "Departamento": x.get("department") or "—",
                            "Responsável": x.get("owner") or "—",
                            "SO": x.get("os_system") or "—",
                        } for x in _assets_vis], columns=["Criticidade", "Nome", "Tipo", "IP", "Hostname",
                                                          "Departamento", "Responsável", "SO"]),
                        key=f"asset_tbl_{_chave_filtros(dept_filter, crit_filter, type_filter, _asset_q)}",
                        height=min(36 * (len(_assets_vis) + 1) + 2, 420),
                    )
                    if not _assets_vis:
                        st.info("Nenhum ativo corresponde à pesquisa.")
                    elif _sel_a is None:
                        st.caption("👆 Selecione um ativo para ver serviços, relações, alertas e ações.")

                    # Só o ativo selecionado é desenhado (0 ou 1 iteração): cada detalhe
                    # faz 2 pedidos à API, que antes se repetiam para todos os ativos.
                    for a in ([_assets_vis[_sel_a]] if _sel_a is not None else []):
                        crit = (a.get("criticality") or "MEDIO").upper()
                        icon = crit_icons.get(crit, "⚪")
                        with st.container(border=True):
                            st.markdown(
                                f"#### {icon} {a['name']}\n"
                                f"Criticidade {label(CRIT_LABELS, crit).lower()} · "
                                f"{a['_tipo_pt']} · IP {a.get('ip_address') or '—'} · "
                                f"{a.get('department') or 'sem departamento'}"
                            )
                            ca, cb, cc = st.columns(3)
                            ca.write(f"**Hostname:** {a.get('hostname') or '—'}")
                            ca.write(f"**MAC:** {a.get('mac_address') or '—'}")
                            cb.write(f"**SO:** {a.get('os_system') or '—'}")
                            cb.write(f"**Localização:** {a.get('location') or '—'}")
                            cc.write(f"**Responsável:** {a.get('owner') or '—'}")
                            cc.write(f"**Criticidade:** {icon} {label(CRIT_LABELS, crit)}")
                            linked = a.get("linked_users") or []
                            cc.write(
                                "**Colaborador associado (SOC):** "
                                + (", ".join(u.get("full_name") or u["username"] for u in linked) or "—")
                            )
                            if a.get("description"):
                                st.caption(a["description"])
                            if a.get("tags"):
                                st.write(" ".join(f"`{t}`" for t in a["tags"]))

                            st.divider()
                            services = a.get("services") or []
                            cfg = a.get("config") or {}
                            if services or cfg:
                                st.write("**⚙️ Serviços e Configuração**")
                                if services:
                                    for svc in services:
                                        port = svc.get("port")
                                        port_str = f":{port}" if port else ""
                                        exposed = " 🌐 exposto à internet" if svc.get("exposed") else ""
                                        ver = f" — {svc['version']}" if svc.get("version") else ""
                                        st.markdown(
                                            f"- `{svc.get('name')}{port_str}/{svc.get('protocol')}`{ver}{exposed}"
                                        )
                                if cfg:
                                    cf1, cf2, cf3 = st.columns(3)
                                    cf1.write(f"**Patch em dia:** {'✅' if cfg.get('os_patched') else '❌'}")
                                    cf1.write(f"**MFA:** {'✅' if cfg.get('mfa_enabled') else '❌'}")
                                    cf2.write(f"**AV/EDR:** {cfg.get('av_edr_agent') or '—'}")
                                    cf2.write(f"**Exposto à internet:** {'⚠️ Sim' if cfg.get('internet_facing') else 'Não'}")
                                    cf3.write(f"**Backups:** {'✅' if cfg.get('backup_enabled') else '❌'}")
                                    cf3.write(f"**Encriptação em repouso:** {'✅' if cfg.get('encryption_at_rest') else '❌'}")
                                    if cfg.get("known_weaknesses"):
                                        st.error(
                                            "**⚠️ Fragilidades conhecidas:** "
                                            + "; ".join(cfg["known_weaknesses"])
                                        )
                                st.divider()

                            st.write("**🔗 Relações na rede local**")
                            asset_relations = api("get", f"/api/assets/{a['id']}/relations")
                            if isinstance(asset_relations, list) and asset_relations:
                                for rel in asset_relations:
                                    direction = (
                                        f"{rel.get('source_asset_name')} → {rel.get('target_asset_name')}"
                                    )
                                    details = ""
                                    if rel.get("protocol") or rel.get("port"):
                                        details = f" ({rel.get('protocol') or '—'}:{rel.get('port') or '—'})"
                                    st.markdown(
                                        f"- **{label(RELATION_LABELS, rel.get('relation_type'))}:** "
                                        f"{direction}{details}"
                                    )
                                    if rel.get("description"):
                                        st.caption(rel["description"])
                                    if st.button("Remover relação", key=f"delrel_{a['id']}_{rel['id']}"):
                                        confirmar(
                                            f"Remover a relação **{direction}** "
                                            f"({label(RELATION_LABELS, rel.get('relation_type')).lower()})?",
                                            acao_api("delete", f"/api/asset-relations/{rel['id']}",
                                                     f"Relação {direction} removida.", "🗑️"),
                                            rotulo="Remover",
                                        )
                            else:
                                st.caption("Sem relações registadas.")

                            other_assets = [other for other in assets if other["id"] != a["id"]]
                            if other_assets:
                                with st.form(f"relation_form_{a['id']}"):
                                    st.caption("Adicionar ligação a outro ativo")
                                    target = st.selectbox(
                                        "Ativo de destino",
                                        other_assets,
                                        format_func=lambda item: (
                                            f"{item['name']} — {item.get('ip_address') or 'sem IP'}"
                                        ),
                                    )
                                    rc1, rc2, rc3 = st.columns(3)
                                    relation_type = rc1.selectbox(
                                        "Relação",
                                        [
                                            "connected_to", "depends_on", "protects", "routes_to",
                                            "hosted_on", "connected_via", "communicates_with", "other",
                                        ],
                                        format_func=lambda r: label(RELATION_LABELS, r),
                                    )
                                    protocol = rc2.text_input("Protocolo", placeholder="ex.: TCP, SMB, HTTPS")
                                    port = rc3.number_input("Porta (opcional)", min_value=1, max_value=65535,
                                                            value=None, step=1, placeholder="ex.: 443")
                                    network_zone = st.text_input("Zona de rede", placeholder="LAN, DMZ, Wi-Fi...")
                                    relation_description = st.text_input("Descrição da ligação")
                                    save_relation = st.form_submit_button("🔗 Associar ativos")
                                if save_relation:
                                    protocol = protocol.strip()
                                    result = api(
                                        "post",
                                        f"/api/assets/{a['id']}/relations",
                                        json={
                                            "target_asset_id": target["id"],
                                            "relation_type": relation_type,
                                            "protocol": protocol or None,
                                            "port": int(port) if port is not None else None,
                                            "network_zone": network_zone or None,
                                            "description": relation_description or None,
                                        },
                                    )
                                    if "error" in result:
                                        st.error(result["error"])
                                    else:
                                        notify(f"Relação criada: {a['name']} → {target['name']}.")
                                        st.rerun()

                            st.divider()
                            asset_incs = api("get", f"/api/assets/{a['id']}/incidents")
                            if isinstance(asset_incs, list) and asset_incs:
                                st.write(f"**🚨 Alertas associados ({len(asset_incs)}):**")
                                for ic in asset_incs:
                                    st.markdown(
                                        f"- {sev_tag(ic.get('severity'))} · "
                                        f"[{ic['incident_id']}] {ic.get('title', '—')} "
                                        f"— {status_label(ic.get('status', ''))}"
                                    )
                            else:
                                st.caption("Sem alertas associados a este ativo.")

                            if st.button("🗑️ Remover Ativo", key=f"del_{a['id']}"):
                                _n_inc = len(asset_incs) if isinstance(asset_incs, list) else 0
                                confirmar(
                                    f"Remover o ativo **{a['name']}** "
                                    f"({a.get('ip_address') or 'sem IP'})?"
                                    + (f"\n\nTem **{_n_inc}** alerta(s) associado(s)." if _n_inc else ""),
                                    acao_api("delete", f"/api/assets/{a['id']}",
                                             f"Ativo «{a['name']}» removido.", "🗑️"),
                                    rotulo="Remover ativo",
                                )
                elif isinstance(assets, dict) and "error" in assets:
                    st.error(assets["error"])
                else:
                    st.info("Nenhum ativo encontrado. Adicione o primeiro ativo.")

        if act_tabs[1].open:
            with act_tabs[1]:
                st.subheader("Topologia da Rede Local")
                topology = api("get", "/api/network/topology")
                if isinstance(topology, dict) and "nodes" in topology:
                    nodes = topology["nodes"]
                    edges = topology.get("edges", [])
                    tc1, tc2 = st.columns(2)
                    tc1.metric("Nós ativos", len(nodes))
                    tc2.metric("Relações activas", len(edges))
                    if edges:
                        st.write("**Ligações conhecidas**")
                        for edge in edges:
                            extra = []
                            if edge.get("protocol"):
                                extra.append(edge["protocol"])
                            if edge.get("port"):
                                extra.append(f"porta {edge['port']}")
                            if edge.get("network_zone"):
                                extra.append(edge["network_zone"])
                            suffix = f" — {', '.join(extra)}" if extra else ""
                            st.markdown(
                                f"`{edge['source_asset_name']}` **{label(RELATION_LABELS, edge['relation_type']).lower()}** "
                                f"`{edge['target_asset_name']}`{suffix}"
                            )
                    else:
                        st.info("Ainda não existem relações. Crie-as na lista de ativos.")
                elif isinstance(topology, dict) and "error" in topology:
                    st.error(topology["error"])

        if act_tabs[2].open:
            with act_tabs[2]:
                st.subheader("Adicionar Novo Ativo")
                with st.form("asset_form"):
                    a_name = st.text_input("Nome do Ativo *", placeholder="ex.: Servidor de ficheiros SRV-01")
                    c1, c2 = st.columns(2)
                    a_type = c1.selectbox(
                        "Tipo *",
                        ["server", "workstation", "router", "switch", "firewall", "iot", "other"],
                        format_func=lambda t: label(ASSET_TYPE_LABELS, t),
                    )
                    a_crit = c2.selectbox("Criticidade *", ["CRITICO", "ALTO", "MEDIO", "BAIXO"],
                                          format_func=lambda c: label(CRIT_LABELS, c))
                    c1b, c2b = st.columns(2)
                    a_ip = c1b.text_input("Endereço IP", placeholder="ex.: 192.168.1.20")
                    a_mac = c2b.text_input("Endereço MAC", placeholder="ex.: 00:1A:2B:3C:4D:5E")
                    c1c, c2c = st.columns(2)
                    a_host = c1c.text_input("Hostname", placeholder="ex.: srv-files-01")
                    a_os = c2c.text_input("Sistema Operativo", placeholder="ex.: Windows Server 2022")
                    c1d, c2d = st.columns(2)
                    _owner_users = api("get", "/api/users")
                    _dept_assets = api("get", "/api/assets", params={})
                    _dept_names = sorted({
                        (x.get("department") or "").strip()
                        for src in (_owner_users, _dept_assets) if isinstance(src, list)
                        for x in src
                    } - {""}, key=str.lower)
                    a_dept = c1d.selectbox(
                        "Departamento", options=_dept_names, index=None,
                        accept_new_options=True,
                        placeholder="Selecionar ou escrever novo departamento...",
                    )
                    _owner_names = sorted({
                        (u.get("full_name") or u.get("username") or "").strip()
                        for u in (_owner_users if isinstance(_owner_users, list) else [])
                    } - {""}, key=str.lower)
                    if _owner_names:
                        a_owner = c2d.selectbox(
                            "Responsável", options=_owner_names, index=None,
                            placeholder="Selecionar utilizador...",
                        )
                    else:
                        a_owner = c2d.text_input("Responsável", placeholder="ex.: Maria Ferreira")
                    a_loc = st.text_input("Localização Física", placeholder="ex.: Sala técnica, piso 1")
                    a_desc = st.text_area("Descrição")
                    a_tags_raw = st.text_input("Tags (separadas por vírgula)", placeholder="ex.: pci, backup, dmz")
                    st.caption("* campo obrigatório")
                    save_btn = st.form_submit_button("💾 Guardar Ativo", use_container_width=True)

                if save_btn:
                    a_ip, a_mac = a_ip.strip(), a_mac.strip()
                    a_dept = (a_dept or "").strip()
                    if mostrar_erros([
                        obrigatorio("Nome do Ativo", a_name),
                        validar_ip("Endereço IP", a_ip),
                        validar_mac("Endereço MAC", a_mac),
                    ]):
                        tags = [t.strip() for t in a_tags_raw.split(",") if t.strip()]
                        res = api("post", "/api/assets", json={
                            "name": a_name.strip(), "asset_type": a_type, "criticality": a_crit,
                            "ip_address": a_ip or None, "mac_address": a_mac or None,
                            "hostname": a_host or None, "os_system": a_os or None,
                            "department": a_dept or None, "owner": a_owner or None,
                            "location": a_loc or None, "description": a_desc or None,
                            "tags": tags,
                        })
                        if "error" in res:
                            st.error(res["error"])
                        else:
                            st.success(f"✅ Ativo **{a_name}** criado com ID {res['id']}")


# ================================================================== #
# TAB 3 — Playbooks
# ================================================================== #
if tabs[2].open:
    with tabs[2]:
        st.header("📋 Playbooks de Resposta a Incidentes")

        pb_tabs = st.tabs(["📚 Biblioteca", "✨ Gerar com IA", "🗄️ Base de Dados"], key="pb_tabs_sel", on_change="rerun")

        if pb_tabs[0].open:
            with pb_tabs[0]:
                st.write("Biblioteca de playbooks pré-definidos (RAG corpus).")
                library = api("get", "/api/playbooks/library")
                if isinstance(library, list):
                    for pb in library:
                        with st.expander(
                            f"**{pb['name']}** [{pb['id']}] — {label(THREAT_LABELS, pb.get('threat_type'))}"
                        ):
                            if pb.get("priority_actions"):
                                st.write("**⚡ Ações Prioritárias:**")
                                for pa in pb["priority_actions"]:
                                    st.markdown(f"- 🔴 {pa}")
                            st.write("**📋 Passos:**")
                            for step in pb.get("steps", []):
                                st.markdown(f"- {step}")
                            if pb.get("tags"):
                                st.write("Tags: " + " ".join(f"`{t}`" for t in pb["tags"]))

        if pb_tabs[1].open:
            with pb_tabs[1]:
                st.subheader("Gerar Playbook Personalizado (RAG + GPT-4o-mini)")
                with st.form("pb_gen_form"):
                    pb_desc = st.text_area(
                        "Descrição do Incidente *", height=100,
                        placeholder="ex.: Ficheiros da partilha do Financeiro cifrados com extensão .lock e nota de resgate.",
                    )
                    c1, c2 = st.columns(2)
                    pb_type = c1.selectbox(
                        "Tipo de Ameaça",
                        ["malware", "phishing", "ransomware", "intrusion", "ddos",
                         "data_exfiltration", "account_compromise"],
                        format_func=lambda t: label(THREAT_LABELS, t),
                    )
                    pb_sev = c2.selectbox("Severidade", ["CRITICA", "ALTA", "MEDIA", "BAIXA"],
                                          format_func=lambda s: f"{sev_icon(s)} {label(SEVERITY_LABELS, s)}")
                    pb_ctx = st.text_input("Contexto do Ativo Afetado (opcional)",
                                           placeholder="ex.: servidor de ficheiros Windows, sem EDR")
                    st.caption("* campo obrigatório")
                    gen_btn = st.form_submit_button("⚡ Gerar Playbook", use_container_width=True)

                if gen_btn:
                    if mostrar_erros([obrigatorio("Descrição do Incidente", pb_desc)]):
                        with st.spinner("A gerar playbook com RAG + IA..."):
                            result = api("post", "/api/playbooks/generate", json={
                                "incident_description": pb_desc,
                                "threat_type": pb_type,
                                "severity": pb_sev,
                                "asset_context": pb_ctx or None,
                            })
                        if "error" in result:
                            st.error(result["error"])
                        else:
                            st.success(f"✅ Playbook gerado: **{result.get('name', '—')}**")
                            if result.get("priority_actions"):
                                st.write("**⚡ Ações Prioritárias:**")
                                for pa in result["priority_actions"]:
                                    st.markdown(f"- 🔴 {pa}")
                            st.write("**📋 Passos:**")
                            for step in result.get("steps", []):
                                st.markdown(f"- {step}")
                            if result.get("estimated_time"):
                                st.info(f"⏱️ Tempo estimado: {result['estimated_time']}")
                            if result.get("escalation_criteria"):
                                st.warning(f"📢 Escalada: {result['escalation_criteria']}")
                            if result.get("retrieved_references"):
                                st.caption(f"Baseado em: {', '.join(result['retrieved_references'])}")

        if pb_tabs[2].open:
            with pb_tabs[2]:
                db_pbs = api("get", "/api/playbooks")
                all_pbs = db_pbs if isinstance(db_pbs, list) else []
                if all_pbs:
                    n_generated = sum(1 for p in all_pbs if p.get("is_generated"))
                    st.write(
                        f"**{len(all_pbs)} playbook(s) na base de dados** "
                        f"({len(all_pbs) - n_generated} pré-definidos, {n_generated} gerados por IA):"
                    )
                    for pb in sorted(all_pbs, key=lambda p: p.get("usage_count", 0), reverse=True):
                        origin = "🤖 Gerado por IA" if pb.get("is_generated") else "📌 Base"
                        with st.expander(
                            f"**{pb['name']}** [{pb.get('playbook_id', '—')}] — "
                            f"{label(THREAT_LABELS, pb.get('threat_type'))} "
                            f"| {label(SEVERITY_LABELS, pb.get('severity_level'))} | {origin} "
                            f"| usos: {pb.get('usage_count', 0)}"
                        ):
                            if pb.get("priority_actions"):
                                st.write("**⚡ Ações Prioritárias:**")
                                for pa in pb["priority_actions"]:
                                    st.markdown(f"- 🔴 {pa}")
                            st.write("**📋 Passos:**")
                            for step in pb.get("steps", []):
                                st.markdown(f"- {step}")
                else:
                    st.info("Nenhum playbook na base de dados ainda.")


# ================================================================== #
# TAB 4 — XAI / HITL
# ================================================================== #
if tabs[3].open:
    with tabs[3]:
        st.header("🔬 XAI + Human-in-the-Loop (L4)", help=ajuda("XAI") + "\n\n" + ajuda("HITL"))

        xai_tabs = st.tabs(
            ["⏳ Fila de Revisão", "✅ Revisões Concluídas", "📈 Estatísticas",
             "📋 Questionário Final", "🧠 Confiança do Analista"],
            key="xai_tabs_sel", on_change="rerun",
        )

        if xai_tabs[0].open:
            with xai_tabs[0]:
                _instr = api("get", "/api/confianca/instrumento")
                _ca, _cb = st.columns([2, 1])
                # Pré-preenchido com a sessão: o analista não tem de se identificar outra vez.
                if "hitl_analyst" not in st.session_state:
                    st.session_state["hitl_analyst"] = user["username"]
                analyst = _ca.text_input(
                    "Analista", key="hitl_analyst",
                    help="Preenchido com a sua sessão. Altere apenas se estiver a registar a "
                         "revisão em nome de outro analista (ex.: sessão de estudo conduzida pelo operador).",
                ).strip()
                modo_estudo = _cb.toggle(
                    "Modo estudo de confiança", key="hitl_modo_estudo",
                    help="Alterna por alerta entre explicação completa (XAI) e só score+recomendação, "
                         "e pede um micro-questionário após cada revisão.",
                    disabled="itens" not in _instr.get("revisao", {}),
                )

                pending = api("get", "/api/hitl/pending")
                if isinstance(pending, list) and pending:
                    st.warning(f"**{len(pending)} alerta(s) aguardam revisão do analista**")
                    for review in pending:
                        inc_id = review["incident_id"]
                        score = review.get("anomaly_score", 0)
                        sla = review.get("sla_minutes", 30)

                        with st.expander(
                            f"⏳ {sev_icon(review.get('severity'))} **{inc_id}** | Score ML: {score:.2f} | SLA: {sla}min "
                            f"| {label(THREAT_LABELS, review.get('alert_type'))} "
                            f"({label(SEVERITY_LABELS, review.get('severity'))})"
                        ):
                            xai = review.get("xai_report", {})

                            cond = "XAI_COMPLETO"
                            if modo_estudo:
                                if not analyst:
                                    st.info("O campo «Analista» (acima) está vazio — preencha-o para ver o alerta no modo estudo.")
                                    continue
                                cond = _condicao_estudo(analyst, inc_id)
                                if cond is None:
                                    st.error("Não foi possível atribuir a condição do estudo. " + _MSG_OFFLINE)
                                    continue
                                st.caption(
                                    "Condição do estudo: "
                                    + ("🔍 explicação completa (XAI)" if cond == "XAI_COMPLETO"
                                       else "⬛ apenas score e recomendação")
                                )

                            if cond == "XAI_COMPLETO":
                                st.write(f"**🎯 Confiança calibrada:** {xai.get('confidence', '—')}")
                                st.caption(xai.get("confidence_method", ""))

                                st.write("**📍 Caminho de Decisão (XAI):**")
                                for step in xai.get("decision_path", []):
                                    st.write(f"  {step}")

                                risks = review.get("risk_factors", [])
                                if risks:
                                    st.write("**⚠️ Fatores de Risco:**")
                                    for r in risks:
                                        st.markdown(f"- 🔺 {r}")

                                factors = xai.get("top_contributing_factors", [])
                                if factors:
                                    st.write("**🔍 Features ML Mais Relevantes:**")
                                    for f in factors:
                                        st.write(f"  {impacto_tag(f.get('impact'))} · {f['description']}{_fmt_contrib(f)}")
                                    st.caption(f"Método: {xai.get('attribution_method', '—')}")
                            else:
                                st.write(f"**Score ML:** {score:.2f}")

                            st.write(f"**💡 Recomendação:** {review.get('recommended_action', '—')}")
                            if cond == "XAI_COMPLETO":
                                st.write(f"**📝 Resumo:** {xai.get('human_readable_summary', '—')}")
                            st.divider()

                            with st.form(f"rev_{inc_id}"):
                                decision = st.radio(
                                    "Decisão",
                                    ["VERDADEIRO_POSITIVO", "FALSO_POSITIVO", "ESCALAR"],
                                    horizontal=True,
                                    format_func=lambda d: label(DECISION_LABELS, d),
                                )
                                notes = st.text_area("Notas do Analista")
                                respostas_q = {}
                                if modo_estudo:
                                    st.write("**Micro-questionário** — 1 = discordo totalmente · 5 = concordo totalmente")
                                    for _k, _txt in _instr["revisao"]["itens"].items():
                                        respostas_q[_k] = st.radio(
                                            _txt, [1, 2, 3, 4, 5], index=None, horizontal=True,
                                            key=f"q_{_k}_{inc_id}",
                                        )
                                rev_btn = st.form_submit_button("✅ Submeter Revisão", use_container_width=True)

                            if rev_btn:
                                if not analyst:
                                    st.error("O campo «Analista» (acima) está vazio.")
                                elif modo_estudo and any(v is None for v in respostas_q.values()):
                                    st.error("Responda aos 3 itens do micro-questionário.")
                                else:
                                    with st.spinner("A registar a revisão…"):
                                        res = api("post", f"/api/hitl/{inc_id}/review", json={
                                            "analyst_username": analyst,
                                            "decision": decision,
                                            "notes": notes,
                                        })
                                    if "error" in res:
                                        st.error(res["error"])
                                    else:
                                        if modo_estudo:
                                            rq = api("post", "/api/confianca/revisao", json={
                                                "analista": analyst, "incident_id": inc_id, **respostas_q,
                                            })
                                            if "error" in rq:
                                                st.error(f"Revisão guardada, mas o micro-questionário falhou: {rq['error']}")
                                                continue
                                        sla_ok = "✅ Dentro do SLA" if res.get("met_sla") else "⚠️ SLA excedido"
                                        notify(
                                            f"{inc_id}: revisão submetida "
                                            f"({label(DECISION_LABELS, decision)}) em "
                                            f"{res.get('review_time_minutes', 0):.1f} min — {sla_ok}"
                                        )
                                        st.rerun()
                elif isinstance(pending, dict) and "error" in pending:
                    st.error(pending["error"])
                else:
                    st.success("✅ Nenhum alerta pendente de revisão humana.")

        if xai_tabs[1].open:
            with xai_tabs[1]:
                completed = api("get", "/api/hitl/completed")
                if isinstance(completed, list) and completed:
                    for r in completed:
                        dec_icon = {
                            "VERDADEIRO_POSITIVO": "🚨",
                            "FALSO_POSITIVO": "✅",
                            "ESCALAR": "⬆️",
                        }.get(r.get("decision", ""), "•")
                        sla_tag = "✅ SLA" if r.get("met_sla") else "⚠️ SLA excedido"
                        st.write(
                            f"{dec_icon} **{r['incident_id']}** — {label(DECISION_LABELS, r.get('decision'))} "
                            f"por *{r.get('analyst_username', '—')}* "
                            f"({r.get('review_time_minutes', 0):.1f}min — {sla_tag})"
                        )
                        if r.get("analyst_notes"):
                            st.caption(f"  📝 {r['analyst_notes']}")
                else:
                    st.info("Sem revisões concluídas ainda.")

        if xai_tabs[2].open:
            with xai_tabs[2]:
                stats = api("get", "/api/hitl/stats")
                if isinstance(stats, dict) and "total_reviewed" in stats:
                    c1, c2, c3, c4 = st.columns(4)
                    c1.metric("Total Revistas", stats["total_reviewed"],
                              help="Alertas HITL já decididos por um analista.")
                    c2.metric("Pendentes", stats["pending_count"], help=ajuda("HITL"))
                    c3.metric("Tempo Médio", f"{stats.get('avg_review_time_min', 0):.1f}min",
                              help="Tempo médio entre o alerta entrar na fila e a decisão do analista.")
                    c4.metric("Compliance SLA", f"{stats.get('sla_compliance_pct', 0):.1f}%",
                              help="Percentagem de revisões feitas dentro do SLA. " + ajuda("SLA"))
                else:
                    st.info("Sem dados estatísticos ainda.")

                st.subheader("🎯 Calibração da confiança (L2)",
                             help="Verifica se a probabilidade que o modelo anuncia corresponde à taxa real "
                                  "de ameaças: se diz 80%, cerca de 80% desses alertas devem ser reais.")
                cal = api("get", "/api/ml/calibracao")
                if isinstance(cal, dict) and "brier_calibrado" in cal:
                    st.caption(cal.get("metodo", ""))
                    k1, k2, k3, k4 = st.columns(4)
                    k1.metric("Brier (score bruto → calibrado)", f"{cal['brier_calibrado']:.3f}",
                              f"{cal['brier_calibrado'] - cal['brier_score_bruto']:+.3f}", delta_color="inverse",
                              help=ajuda("Brier"))
                    k2.metric("ECE (bruto → calibrado)", f"{cal['ece_calibrado']:.3f}",
                              f"{cal['ece_calibrado'] - cal['ece_score_bruto']:+.3f}", delta_color="inverse",
                              help=ajuda("ECE"))
                    k3.metric("AUC-ROC (discriminação)", cal.get("auc_roc", "—"), help=ajuda("AUC"))
                    k4.metric("Decisões reais usadas", f"{cal['n_feedback']}/{cal['min_feedback_para_recalibrar']}",
                              help="Revisões HITL (ameaça confirmada / falso positivo) já usadas para recalibrar; "
                                   "a partir do mínimo indicado o calibrador passa a aprender com elas.")
                    curva = pd.DataFrame(cal.get("curva_fiabilidade_calibrada", []))
                    if not curva.empty:
                        st.write("**Curva de fiabilidade** (holdout sintético): o ideal é previsto = observado")
                        st.line_chart(curva, x="previsto_medio", y="observado")
                        st.dataframe(curva, hide_index=True, use_container_width=True)
                    st.caption(
                        f"Validado em {cal['holdout_n']} alertas sintéticos (prevalência assumida "
                        f"{cal['prevalencia_assumida']:.0%}). Com {cal['min_feedback_para_recalibrar']}+ "
                        "revisões VP/FP o calibrador passa a usar também as decisões reais dos analistas."
                    )
                else:
                    st.info("Calibração indisponível.")

        if xai_tabs[3].open:
            with xai_tabs[3]:
                st.subheader("📋 Questionário de fim de bloco")
                st.caption(
                    "Responda uma vez por condição, depois de rever alertas nessa condição. "
                    "Escala de confiança em sistemas automatizados (Jian et al., 2000)."
                )
                _instr = api("get", "/api/confianca/instrumento")
                if "final" not in _instr:
                    st.error(_instr.get("error", "Instrumento indisponível."))
                else:
                    _fa, _fb = st.columns(2)
                    _qa = _fa.text_input(
                        "Analista", key="qf_analyst",
                        value=st.session_state.get("hitl_analyst") or user["username"],
                        help="Preenchido com a sua sessão. Altere apenas se estiver a registar "
                             "as respostas de outro analista.",
                    ).strip()
                    _qc = _fb.selectbox("Condição a avaliar", list(_instr["condicoes"]),
                                        format_func=lambda c: _instr["condicoes"][c], key="qf_cond")
                    with st.form("form_final"):
                        st.write(f"**Confiança no sistema** — {_instr['final']['jian']['escala']}")
                        _resp = {}
                        for _k, _txt in _instr["final"]["jian"]["itens"].items():
                            _resp[_k] = st.radio(_txt, list(range(1, 8)), index=None, horizontal=True,
                                                 key=f"qf_{_k}")
                        if _qc == "XAI_COMPLETO":
                            st.write(f"**Satisfação com a explicação** — {_instr['final']['ess']['escala']}")
                            for _k, _txt in _instr["final"]["ess"]["itens"].items():
                                _resp[_k] = st.radio(_txt, list(range(1, 8)), index=None, horizontal=True,
                                                     key=f"qf_{_k}")
                        _enviar = st.form_submit_button("Submeter questionário", use_container_width=True)
                    if _enviar:
                        if not _qa:
                            st.error("O campo «Analista» está vazio.")
                        elif any(v is None for v in _resp.values()):
                            st.error("Responda a todos os itens.")
                        else:
                            _r = api("post", "/api/confianca/final",
                                     json={"analista": _qa, "condicao": _qc, "respostas": _resp})
                            if "error" in _r:
                                st.error(_r["error"])
                            else:
                                st.success(f"Registado. Confiança (Jian, 1–7): **{_r['jian_total']:.2f}**")

        if xai_tabs[4].open:
            with xai_tabs[4]:
                st.subheader("🧠 Confiança do analista: com XAI vs caixa-preta")
                _rs = api("get", "/api/confianca/resumo")
                if "por_condicao" not in _rs:
                    st.info(_rs.get("error", "Sem dados."))
                else:
                    _nomes = {"XAI_COMPLETO": "🔍 Com XAI", "BASELINE": "⬛ Sem XAI"}
                    _cols = st.columns(2)
                    for _col, _c in zip(_cols, ("XAI_COMPLETO", "BASELINE")):
                        _d = _rs["por_condicao"][_c]
                        with _col:
                            st.write(f"**{_nomes[_c]}** — {_d['n_revisoes']} revisões, {_d['analistas']} analistas")
                            m1, m2 = st.columns(2)
                            m1.metric("Confiança (1–5)", _d["confianca_media_1a5"] if _d["confianca_media_1a5"] is not None else "—")
                            m2.metric("Concordância com a deteção",
                                      f"{_d['concordancia_pct']}%" if _d["concordancia_pct"] is not None else "—")
                            m3, m4 = st.columns(2)
                            m3.metric("Compreensão (1–5)", _d["compreensao_media"] if _d["compreensao_media"] is not None else "—")
                            m4.metric("Tempo de decisão (min)",
                                      _d["tempo_decisao_medio_min"] if _d["tempo_decisao_medio_min"] is not None else "—")
                            _sp = _d.get("spearman_prob_calibrada_vs_confianca")
                            if _sp:
                                st.caption(f"Confiança declarada vs probabilidade calibrada: ρ = {_sp['rho']} (p = {_sp['p']}, n = {_sp['n']})")

                    st.write("**Teste emparelhado (por analista, XAI − sem XAI)**")
                    _EMP_COLS = {
                        "n_analistas": "Analistas com as duas condições",
                        "diferenca_media_xai_menos_baseline": "Diferença média (XAI − sem XAI)",
                        "wilcoxon_p": "Wilcoxon p",
                        "dz_cohen": "Tamanho do efeito (dz de Cohen)",
                        "nota": "Nota",
                    }
                    _emp_rows = []
                    for _med, _chave in (("Micro-questionário (por revisão)", "confianca_por_revisao_emparelhada"),
                                         ("Jian (fim de bloco)", "jian_emparelhado")):
                        _e = _rs.get(_chave) or {}
                        _emp_rows.append({"Medida": _med, **{
                            _EMP_COLS.get(k, k): ("—" if v is None else v) for k, v in _e.items()
                        }})
                    st.dataframe(pd.DataFrame(_emp_rows).fillna("—").astype(str),
                                 hide_index=True, use_container_width=True)

                    st.write("**Questionário final**")
                    _qf = _rs.get("questionario_final")
                    if isinstance(_qf, dict) and _qf and all(isinstance(v, dict) for v in _qf.values()):
                        # {condição: {métrica: valor}} → uma linha por condição
                        _qf_df = pd.DataFrame([
                            {"Condição": _nomes.get(c, c), **v} for c, v in _qf.items()
                        ]).rename(columns={
                            "n": "Respostas",
                            "jian_media_1a7": "Confiança Jian — média (1–7)",
                            "jian_dp": "Confiança Jian — desvio-padrão",
                            "desconfianca_bruta_media": "Desconfiança (média bruta)",
                            "confianca_bruta_media": "Confiança (média bruta)",
                            "satisfacao_explicacao_media_1a7": "Satisfação com a explicação (1–7)",
                        })
                        st.dataframe(_qf_df.fillna("—").astype(str), hide_index=True, use_container_width=True)
                    elif _qf:
                        st.write(_qf)
                    else:
                        st.caption("Ainda sem respostas ao questionário final.")
                    st.caption(_rs["nota"])
                    try:
                        _csv = requests.get(f"{API_BASE}/api/confianca/dados.csv", params={"decimal": "."}, timeout=10).content
                        st.download_button("⬇️ Dados em bruto (CSV)", _csv, "Confianca_Analista.csv", "text/csv")
                    except Exception:
                        pass


# ================================================================== #
# TAB 5 — Gamificação
# ================================================================== #
if tabs[4].open:
    with tabs[4]:
        st.header("🎮 Plataforma de Formação & Gamificação (L5)",
                  help="Missões de treino com XP, níveis e badges. Cada missão aprovada baixa o HRS do "
                       "colaborador. " + ajuda("HRS"))

        gam_tabs = st.tabs(["🎯 Missões", "🏆 Classificação", "👤 Utilizadores", "🤖 Gerar Cenário", "🚩 Reportar Email"], key="gam_tabs_sel", on_change="rerun")

        if gam_tabs[0].open:
            with gam_tabs[0]:
                diff_f = st.selectbox(
                    "Dificuldade",
                    ["Todas", "INICIANTE", "INTERMEDIO", "AVANCADO"],
                    key="diff_filter",
                    format_func=lambda d: label(DIFFICULTY_LABELS, d),
                )
                scenarios = api(
                    "get", "/api/gamification/scenarios",
                    params={"difficulty": diff_f if diff_f != "Todas" else None},
                )

                diff_icons = {"INICIANTE": "🟢", "INTERMEDIO": "🟡", "AVANCADO": "🔴"}

                if isinstance(scenarios, list) and scenarios:
                    for sc in scenarios:
                        diff = sc.get("difficulty", "INTERMEDIO")
                        d_icon = diff_icons.get(diff, "⚪")
                        questions = sc.get("questions", [])
                        with st.expander(
                            f"{d_icon} **{sc['title']}** | {label(DIFFICULTY_LABELS, diff)} "
                            f"| ⭐ {sc.get('xp_reward', 0)} XP | {len(questions)} questão(ões)"
                        ):
                            st.write(sc.get("description", ""))
                            st.caption(f"Tipo: {label(THREAT_LABELS, sc.get('type'))}")

                            users_list = api("get", "/api/users")
                            user_options = users_list if isinstance(users_list, list) else []
                            if user_options:
                                sel_user = st.selectbox(
                                    "Jogar como:",
                                    options=user_options,
                                    format_func=lambda u: f"{u.get('full_name', u['username'])} (Nível {u.get('level', 1)})",
                                    key=f"user_sel_{sc['id']}",
                                )
                                user_id = sel_user["id"] if sel_user else 1
                            else:
                                user_id = st.number_input("ID do utilizador", min_value=1, key=f"uid_{sc['id']}")

                            answers = []
                            with st.form(f"mission_{sc['id']}"):
                                for qi, q in enumerate(questions):
                                    ans = st.radio(
                                        f"**Q{qi + 1}. {q['question']}**",
                                        options=list(range(len(q["options"]))),
                                        format_func=lambda x, q=q: q["options"][x],
                                        key=f"q_{sc['id']}_{qi}",
                                    )
                                    answers.append(ans)
                                play_btn = st.form_submit_button(
                                    "🎯 Submeter Respostas", use_container_width=True
                                )

                            if play_btn:
                                with st.spinner("A corrigir as respostas…"):
                                    result = api(
                                        "post",
                                        f"/api/gamification/scenarios/{sc['id']}/submit",
                                        json={"user_id": int(user_id), "answers": answers},
                                    )
                                if "error" in result:
                                    st.error(result["error"])
                                else:
                                    score = result.get("score_percentage", 0)
                                    xp = result.get("xp_earned", 0)
                                    if result.get("passed"):
                                        st.success(f"✅ {result['feedback']} | +{xp} XP")
                                    else:
                                        st.error(f"❌ {result['feedback']}")
                                    st.progress(int(score), text=f"Pontuação: {score:.1f}%")

                                    with st.expander("📖 Explicações"):
                                        for fb in result.get("detailed_feedback", []):
                                            icon = "✅ Certa" if fb["is_correct"] else "❌ Errada"
                                            st.write(f"{icon} — **{fb['question']}**")
                                            st.write(f"  A sua resposta: *{fb['your_answer']}*")
                                            if not fb["is_correct"]:
                                                st.write(f"  Correta: **{fb['correct_answer']}**")
                                            st.caption(f"  {fb['explanation']}")

                                    if result.get("new_badges"):
                                        for badge in result["new_badges"]:
                                            st.balloons()
                                            st.success(f"🏅 Novo badge: **{badge}**!")
                                    st.info(
                                        f"XP Total: {result.get('new_xp_total', 0)} | "
                                        f"Nível: {result.get('new_level', 1)} | "
                                        f"HRS: {result.get('new_risk_score', 0):.1f}"
                                    )
                else:
                    st.info("Sem cenários disponíveis.")

        if gam_tabs[1].open:
            with gam_tabs[1]:
                st.subheader("🏆 Tabela de Classificação")
                lb = api("get", "/api/gamification/leaderboard")
                if isinstance(lb, list) and lb:
                    rank_icons = {1: "🥇 1.º", 2: "🥈 2.º", 3: "🥉 3.º"}
                    header = st.columns([0.5, 2, 1, 1, 1.5, 1.5])
                    header[0].write("**Pos.**")
                    header[1].write("**Nome**")
                    header[2].write("**Nível**")
                    header[3].write("**XP**")
                    header[4].write("**Missões**")
                    header[5].write("**HRS**")
                    st.divider()
                    for u in lb:
                        rank = u.get("rank", 0)
                        r_icon = rank_icons.get(rank, f"#{rank}")
                        risk = u.get("risk_score", 50)
                        row = st.columns([0.5, 2, 1, 1, 1.5, 1.5])
                        row[0].write(r_icon)
                        row[1].write(u.get("full_name", u.get("username", "—")))
                        row[2].write(f"⭐ {u.get('level', 1)}")
                        row[3].write(f"{u.get('xp_points', 0)} XP")
                        row[4].write(f"{u.get('missions_completed', 0)}/{u.get('total_missions', 0)}")
                        row[5].write(risco_tag(risk))
                else:
                    st.info("Sem utilizadores na classificação.")

        if gam_tabs[2].open:
            with gam_tabs[2]:
                st.subheader("👤 Utilizadores")

                user_asset_options = api("get", "/api/assets", params={})
                user_asset_list = user_asset_options if isinstance(user_asset_options, list) else []
                user_asset_choices = ["— Nenhum —"] + [
                    f"{a['name']} — {a.get('ip_address') or 's/ IP'} [{label(CRIT_LABELS, a.get('criticality'))}]"
                    for a in user_asset_list
                ]

                users_all = api("get", "/api/users")
                if isinstance(users_all, list) and users_all:
                    _uf1, _uf2 = st.columns([3, 1])
                    _user_q = _uf1.text_input(
                        "Pesquisar utilizadores", key="user_search",
                        placeholder="Nome, utilizador, email, departamento, função ou ativo…",
                    )
                    _user_grp = _uf2.selectbox("Grupo", ["Todos", "UC", "TI", "Sem grupo"], key="user_grp_f")
                    for _u in users_all:
                        _u["_funcao_pt"] = label(ROLE_LABELS, _u.get("role"))
                    _users_vis = [
                        x for x in users_all
                        if _user_grp == "Todos"
                        or (_user_grp == "Sem grupo" and not x.get("grupo"))
                        or x.get("grupo") == _user_grp
                    ]
                    _users_vis = pesquisar(_users_vis, _user_q, [
                        "full_name", "username", "email", "department", "_funcao_pt", "asset_name",
                    ])
                    st.caption(f"{len(_users_vis)} de {len(users_all)} utilizador(es) · "
                               "clique numa linha para ver o detalhe ou editar.")
                    _sel_u = escolher_linha(
                        pd.DataFrame([{
                            "Nome": x.get("full_name") or x["username"],
                            "Utilizador": x["username"],
                            "Função": x["_funcao_pt"],
                            "Departamento": x.get("department") or "—",
                            "Grupo": x.get("grupo") or "—",
                            "Nível": x.get("level", 1),
                            "XP": x.get("xp_points", 0),
                            "HRS": float(x.get("risk_score", 50) or 0),
                            "Risco": risco.etiqueta(x.get("risk_score", 50), com_valor=False),
                        } for x in _users_vis], columns=["Nome", "Utilizador", "Função", "Departamento",
                                                         "Grupo", "Nível", "XP", "HRS", "Risco"]),
                        key=f"user_tbl_{_chave_filtros(_user_q, _user_grp)}",
                        height=min(36 * (len(_users_vis) + 1) + 2, 420),
                        column_config={
                            "HRS": st.column_config.ProgressColumn(
                                "HRS", min_value=0, max_value=100, format="%.0f",
                                help="Human Risk Score: quanto mais alto, maior o risco."),
                        },
                    )
                    if not _users_vis:
                        st.info("Nenhum utilizador corresponde à pesquisa.")
                    elif _sel_u is None:
                        st.caption("👆 Selecione um utilizador para ver o detalhe ou editar.")

                    # Só o utilizador selecionado é desenhado (0 ou 1 iteração).
                    for u in ([_users_vis[_sel_u]] if _sel_u is not None else []):
                        risk = u.get("risk_score", 50)
                        with st.container(border=True):
                            st.markdown(
                                f"#### {u.get('full_name') or u['username']}\n"
                                f"`{u['username']}` · {u['_funcao_pt']} · Nível {u.get('level', 1)} · "
                                f"HRS {risco_tag(risk)}"
                            )
                            c1, c2, c3 = st.columns(3)
                            c1.metric("XP", u.get("xp_points", 0))
                            c2.metric("Missões", f"{u.get('missions_completed', 0)}/{u.get('total_missions', 0)}")
                            c3.metric("Departamento", u.get("department") or "—")
                            st.write(f"**Ativo Associado:** {u.get('asset_name') or '—'}")
                            st.write(f"**Grupo:** {u.get('grupo') or '—'}")
                            st.progress(int(risk), text=f"Human Risk Score (HRS): {risk:.1f}/100")
                            badges = u.get("badges", [])
                            if badges:
                                st.write("Badges: " + " ".join(f"`{b}`" for b in badges))

                            edit_key = f"editing_user_{u['id']}"
                            if st.button("✏️ Editar Utilizador", key=f"edit_btn_{u['id']}"):
                                st.session_state[edit_key] = not st.session_state.get(edit_key, False)

                            if st.session_state.get(edit_key):
                                current_asset_idx = 0
                                if u.get("asset_id"):
                                    for i, a in enumerate(user_asset_list):
                                        if a["id"] == u["asset_id"]:
                                            current_asset_idx = i + 1
                                            break

                                role_options = ["employee", "soc_analyst", "manager", "admin"]
                                with st.form(f"edit_user_form_{u['id']}"):
                                    eu_username = st.text_input("Nome de utilizador *", value=u.get("username", ""))
                                    ce1, ce2 = st.columns(2)
                                    eu_name = ce1.text_input("Nome Completo", value=u.get("full_name") or "")
                                    eu_email = ce2.text_input("Email", value=u.get("email") or "",
                                                              placeholder="ex.: nome@empresa.test")
                                    ce3, ce4 = st.columns(2)
                                    eu_role = ce3.selectbox(
                                        "Função", role_options,
                                        index=role_options.index(u.get("role")) if u.get("role") in role_options else 0,
                                        format_func=lambda r: label(ROLE_LABELS, r),
                                    )
                                    eu_dept = ce4.text_input("Departamento", value=u.get("department") or "")
                                    grupo_options = ["— Nenhum —", "UC", "TI"]
                                    eu_grupo = st.selectbox(
                                        "Grupo", grupo_options,
                                        index=grupo_options.index(u["grupo"]) if u.get("grupo") in grupo_options else 0,
                                        format_func=lambda g: {"UC": "UC · Utilizadores Comuns", "TI": "TI · Estudantes de TI"}.get(g, g),
                                    )
                                    eu_asset_choice = st.selectbox(
                                        "Ativo Associado", user_asset_choices, index=current_asset_idx,
                                    )
                                    save_edit_btn = st.form_submit_button("💾 Guardar Alterações", use_container_width=True)

                                if save_edit_btn:
                                    eu_username, eu_email = eu_username.strip(), eu_email.strip()
                                    if mostrar_erros([
                                        obrigatorio("Nome de utilizador", eu_username),
                                        # Só valida o formato se mudou: há contas antigas fora da regra.
                                        validar_username("Nome de utilizador", eu_username)
                                        if eu_username != u.get("username") else None,
                                        validar_email("Email", eu_email),
                                    ]):
                                        edit_payload = {
                                            "username": eu_username, "full_name": eu_name.strip(),
                                            "email": eu_email, "role": eu_role, "department": eu_dept.strip(),
                                            "grupo": None if eu_grupo == "— Nenhum —" else eu_grupo,
                                            "asset_id": None,
                                        }
                                        if eu_asset_choice != user_asset_choices[0]:
                                            sel_idx = user_asset_choices.index(eu_asset_choice) - 1
                                            edit_payload["asset_id"] = user_asset_list[sel_idx]["id"]

                                        res = api("put", f"/api/users/{u['id']}", json=edit_payload)
                                        if "error" in res:
                                            st.error(res.get("error", "Erro ao atualizar utilizador"))
                                        else:
                                            st.session_state[edit_key] = False
                                            notify(f"Utilizador «{eu_username}» atualizado.")
                                            st.rerun()

                st.divider()
                st.subheader("➕ Criar Utilizador")

                with st.form("user_form"):
                    u_username = st.text_input("Nome de utilizador *", placeholder="ex.: mferreira",
                                               help="3 a 32 caracteres: letras, números, ponto, hífen ou sublinhado.")
                    c1, c2 = st.columns(2)
                    u_name = c1.text_input("Nome Completo", placeholder="ex.: Maria Ferreira")
                    u_email = c2.text_input("Email", placeholder="ex.: nome@empresa.test")
                    c3, c4 = st.columns(2)
                    u_role = c3.selectbox("Função", ["employee", "soc_analyst", "manager", "admin"],
                                          format_func=lambda r: label(ROLE_LABELS, r))
                    u_dept = c4.text_input("Departamento")
                    u_grupo = st.selectbox(
                        "Grupo", ["— Nenhum —", "UC", "TI"],
                        format_func=lambda g: {"UC": "UC · Utilizadores Comuns", "TI": "TI · Estudantes de TI"}.get(g, g),
                    )
                    u_asset_choice = st.selectbox("Ativo Associado", user_asset_choices)
                    st.caption("* campo obrigatório")
                    create_btn = st.form_submit_button("Criar Utilizador", use_container_width=True)

                if create_btn:
                    u_username, u_email = u_username.strip(), u_email.strip()
                    if mostrar_erros([
                        obrigatorio("Nome de utilizador", u_username),
                        validar_username("Nome de utilizador", u_username),
                        validar_email("Email", u_email),
                    ]):
                        payload = {
                            "username": u_username, "full_name": u_name.strip(),
                            "email": u_email, "role": u_role, "department": u_dept.strip(),
                            "grupo": None if u_grupo == "— Nenhum —" else u_grupo,
                        }
                        if u_asset_choice != user_asset_choices[0]:
                            sel_idx = user_asset_choices.index(u_asset_choice) - 1
                            payload["asset_id"] = user_asset_list[sel_idx]["id"]

                        res = api("post", "/api/users", json=payload)
                        if "error" in res:
                            st.error(res.get("error", "Erro ao criar utilizador"))
                        else:
                            # rerun: o novo utilizador aparece já na lista e o formulário fica limpo
                            notify(f"Utilizador «{u_username}» criado (ID {res['id']}).")
                            st.rerun()

        if gam_tabs[3].open:
            with gam_tabs[3]:
                st.subheader("🤖 Gerar Cenário de Treino com IA")
                st.info("Gera automaticamente cenários gamificados baseados em incidentes reais.")
                with st.form("gen_sc_form"):
                    gs_inc = st.text_input("ID do Incidente (opcional)", placeholder="ex.: INC-20250607-ABC123",
                                           help="Deixe vazio para um cenário que não parte de um incidente registado.")
                    c1, c2 = st.columns(2)
                    gs_type = c1.selectbox(
                        "Tipo",
                        ["malware", "phishing", "ransomware", "intrusion", "ddos", "social_engineering"],
                        format_func=lambda t: label(THREAT_LABELS, t),
                    )
                    gs_sev = c2.selectbox("Severidade", ["ALTA", "CRITICA", "MEDIA", "BAIXA"],
                                          format_func=lambda s: f"{sev_icon(s)} {label(SEVERITY_LABELS, s)}")
                    gs_desc = st.text_area("Descrição resumida (sem dados sensíveis)", height=80)
                    gen_sc_btn = st.form_submit_button("🎲 Gerar Cenário", use_container_width=True)

                if gen_sc_btn and mostrar_erros([
                    f"**ID do Incidente**: «{gs_inc.strip()}» não tem o formato INC-… (ex.: INC-20250607-ABC123)."
                    if gs_inc.strip() and not _RE_INCIDENTE.match(gs_inc.strip()) else None,
                ]):
                    with st.spinner("A gerar cenário com IA..."):
                        sc = api("post", "/api/gamification/scenarios/generate", json={
                            "incident_id": gs_inc.strip() or "INC-MANUAL",
                            "incident_type": gs_type,
                            "severity": gs_sev,
                            "description": gs_desc,
                        })
                    if "error" in sc:
                        st.error(sc["error"])
                    else:
                        st.success(f"✅ Cenário: **{sc.get('title', '—')}**")
                        st.write(sc.get("description", ""))
                        st.write(
                            f"Dificuldade: **{sc.get('difficulty', '—')}** | "
                            f"XP: **{sc.get('xp_reward', 0)}** | "
                            f"Questões: **{len(sc.get('questions', []))}**"
                        )
                        with st.expander("Ver Questões"):
                            for qi, q in enumerate(sc.get("questions", [])):
                                st.write(f"**Q{qi + 1}.** {q['question']}")
                                for oi, opt in enumerate(q.get("options", [])):
                                    mark = "✅ " if oi == q.get("correct") else "  "
                                    st.write(f"  {mark}{opt}")
                                st.caption(f"  Explicação: {q.get('explanation', '')}")
                        st.info("Cenário adicionado à plataforma — já aparece no separador Missões.")

        if gam_tabs[4].open:
            with gam_tabs[4]:
                st.subheader("🚩 Reportar Email Suspeito")
                st.caption(
                    "Modelo Cofense/PhishMe: o colaborador reporta um email real (não uma simulação) "
                    "com um clique. O sistema faz triagem automática e — se a ameaça for provável — "
                    "gera de imediato um incidente real no SOCHAI. Fecha o ciclo na direção contrária "
                    "à habitual: além do SOCHAI alimentar a formação (L1 → L5), a formação/colaborador "
                    "passa também a alimentar o SOCHAI (L5 → L1)."
                )

                users_list_report = api("get", "/api/users")
                report_user_options = users_list_report if isinstance(users_list_report, list) else []
                if report_user_options:
                    report_sel_user = st.selectbox(
                        "Reportar como:",
                        options=report_user_options,
                        format_func=lambda u: f"{u.get('full_name', u['username'])} (Nível {u.get('level', 1)})",
                        key="report_user_sel",
                    )
                    report_user_id = report_sel_user["id"] if report_sel_user else 1
                else:
                    report_user_id = st.number_input("ID do utilizador", min_value=1, key="report_uid")

                with st.form("phishing_report_form"):
                    rp_sender = st.text_input(
                        "Remetente *", placeholder="suporte@microsoft-helpdesk.net",
                        help="Endereço de email do remetente; também aceita o formato «Nome <email>».",
                    )
                    c1, c2 = st.columns(2)
                    rp_subject = c1.text_input(
                        "Assunto", placeholder="Urgente: verifique a sua conta agora"
                    )
                    rp_attachment = c2.checkbox("Contém anexo")
                    rp_body = st.text_area(
                        "Excerto do corpo do email", height=90,
                        placeholder="A sua conta será suspensa. Confirme os seus dados para evitar o bloqueio.",
                    )
                    rp_urls = st.text_area(
                        "URLs presentes no email (uma por linha, opcional)", height=60,
                        placeholder="https://login.office365-secure.test/renew",
                    )
                    st.caption("* campo obrigatório")
                    report_btn = st.form_submit_button("🚩 Reportar ao SOCHAI", use_container_width=True)

                if report_btn:
                    rp_sender = rp_sender.strip()
                    # «Nome <email>» → valida só o endereço entre < >
                    _m_sender = re.search(r"<([^<>]+)>\s*$", rp_sender)
                    # Os URLs não são validados de propósito: um número de telefone no email
                    # também é um indicador útil (callback phishing) e a API trata-o.
                    if mostrar_erros([
                        obrigatorio("Remetente", rp_sender),
                        validar_email("Remetente", _m_sender.group(1).strip() if _m_sender else rp_sender),
                    ]):
                        payload = {
                            "reporter_id": int(report_user_id),
                            "sender": rp_sender,
                            "subject": rp_subject,
                            "body_snippet": rp_body,
                            "urls": [u.strip() for u in rp_urls.splitlines() if u.strip()],
                            "has_attachment": rp_attachment,
                        }
                        with st.spinner("A fazer a triagem do email…"):
                            result = api("post", "/api/phishing/report", json=payload)
                        if "error" in result:
                            st.error(result["error"])
                        else:
                            triage = result.get("triage", {})
                            verdict = triage.get("verdict", "—")
                            verdict_icon = {"malicious": "🔴", "pending": "🟡", "benign": "🟢"}.get(verdict, "⚪")
                            st.success(result.get("message", "Reporte submetido."))

                            st.progress(
                                int(triage.get("threat_score", 0)),
                                text=f"{verdict_icon} Score de ameaça: {triage.get('threat_score', 0):.0f}/100 — veredicto: {label(VERDICT_LABELS, verdict)}",
                            )
                            if triage.get("signals"):
                                st.caption("Sinais detetados: " + "; ".join(triage["signals"]))

                            if result.get("incident_created"):
                                st.success(
                                    f"🔗 **Ciclo L5 → L1 fechado:** incidente **{result['incident_created']}** "
                                    f"criado no SOCHAI — visível no separador **SOCHAI Operations**."
                                )

                            c1, c2, c3 = st.columns(3)
                            c1.metric("XP ganho", f"+{result.get('xp_awarded', 0)}")
                            c2.metric("HRS", f"{result.get('new_risk_score', 0):.1f}", help=ajuda("HRS"),
                                      delta=f"{-result.get('risk_reduction', 0):.1f}")
                            c3.metric("XP total", result.get("new_xp_total", 0))

                            if result.get("new_badges"):
                                for badge in result["new_badges"]:
                                    st.balloons()
                                    st.success(f"🏅 Novo badge: **{badge}**!")

                st.divider()
                st.subheader("📋 Reportes — fila de triagem")
                st.caption(
                    "📧 **com original** — o colaborador carregou o email completo: há SPF/DKIM/DMARC, "
                    "IP de origem e hashes dos anexos nos detalhes. ✍️ **manual** — só os dados "
                    "copiados à mão (o remetente pode estar mal escrito e faltar links escondidos)."
                )
                with st.expander("📊 Qualidade da triagem: 📧 com original vs ✍️ manual"):
                    _qualidade_triagem_reportes()
                if "rpt_flash" in st.session_state:
                    st.success(st.session_state.pop("rpt_flash"))
                fq1, fq2 = st.columns([2, 1])
                rpt_filter = fq1.radio(
                    "Mostrar", ["⏳ Por rever", "✅ Revistos", "Todos"],
                    horizontal=True, key="rpt_filter",
                )
                rpt_limit = fq2.selectbox("Máx.", [10, 25, 50, 100], index=1, key="rpt_limit")
                rpt_params = {"limit": rpt_limit}
                if rpt_filter == "⏳ Por rever":
                    rpt_params["reviewed"] = "false"
                elif rpt_filter == "✅ Revistos":
                    rpt_params["reviewed"] = "true"
                recent_reports = api("get", "/api/phishing/reports", params=rpt_params)
                reviewer_name = (user or {}).get("username")
                if isinstance(recent_reports, list) and recent_reports:
                    v_icon = {"malicious": "🔴", "pending": "🟡", "benign": "🟢", "simulated": "🎣"}
                    for r in recent_reports:
                        icon = f"{v_icon.get(r.get('verdict'), '⚪')} {label(VERDICT_LABELS, r.get('verdict'))} ·"
                        link = f" → `{r['linked_incident_id']}`" if r.get("linked_incident_id") else ""
                        if r.get("linked_campaign_id"):
                            link += f" → campanha `{r['linked_campaign_id']}`"
                        rev_tag = (
                            f" · ✅ revisto por {r.get('reviewed_by') or '—'}"
                            if r.get("reviewed_at") else " · ⏳ por rever"
                        )
                        # Reporte com o original do email: tem cabeçalhos, IP e anexos para analisar
                        src_tag = (" · 📧 com original" if r.get("email_analysis")
                                   else " · ✍️ manual")
                        st.write(
                            f"{icon} **{r.get('sender', '—')}** — {r.get('subject') or '(sem assunto)'} "
                            f"· reportado por {r.get('reporter', '—')} · score {r.get('threat_score', 0):.0f}"
                            f"{src_tag}{link}{rev_tag}"
                        )
                        with st.expander("🔎 Detalhes e revisão"):
                            st.caption(f"`{r['report_id']}` · reportado em {r.get('created_at') or '—'}")
                            if r.get("body_snippet"):
                                st.text(r["body_snippet"][:1000])
                            if r.get("urls"):
                                st.markdown("**URLs:** " + ", ".join(f"`{u}`" for u in r["urls"]))
                            if r.get("has_attachment"):
                                st.caption("📎 Contém anexo")
                            ea = r.get("email_analysis")
                            if ea:
                                hd = ea.get("headers") or {}
                                auth = hd.get("auth") or {}

                                def _c(x) -> str:
                                    """Valor vindo do email (do atacante) para dentro de `código`."""
                                    return str(x or "—").replace("`", "'").replace("\n", " ")

                                def _auth_badge(name: str) -> str:
                                    v = auth.get(name)
                                    ic = "✅" if v == "pass" else ("❌" if v in (
                                        "fail", "softfail", "reject", "quarantine") else "⚪")
                                    return f"{ic} {name.upper()} `{v or 'n/d'}`"

                                st.markdown(
                                    "**Original do email** · "
                                    + " · ".join(_auth_badge(n) for n in ("spf", "dkim", "dmarc"))
                                    + f" · IP de origem `{hd.get('origin_ip') or 'n/d'}`"
                                    + f" · {hd.get('received_hops', 0)} saltos Received"
                                )
                                st.caption(
                                    f"De: `{_c(hd.get('from'))}` · Responder-para: "
                                    f"`{_c(hd.get('reply_to'))}` · Return-Path: "
                                    f"`{_c(hd.get('return_path'))}`"
                                    + (" · (era um reencaminhamento — analisado o email interno)"
                                       if ea.get("unwrapped_forward") else "")
                                )
                                for ml in ea.get("mismatched_links") or []:
                                    st.markdown(f"⚠️ Link mostra `{_c(ml['text'])}` mas leva a `{_c(ml['href'])}`")
                                for a in ea.get("attachments") or []:
                                    if a.get("inline"):
                                        continue
                                    st.markdown(
                                        f"📎 `{_c(a['filename'])}` · `{_c(a['content_type'])}` · "
                                        f"{a['size'] / 1024:.0f} KB · SHA-256 `{a['sha256']}`"
                                    )
                            st.caption(
                                "Antes de confirmar: verifique os cabeçalhos (SPF/DKIM/DMARC), "
                                "a reputação dos URLs e os logs de proxy/DNS/EDR."
                            )

                            # ---- Reputação no VirusTotal ----
                            vt_icon = {"MALICIOSO": "🔴", "SUSPEITO": "🟠", "LIMPO": "🟢",
                                       "DESCONHECIDO": "⚪", "ERRO": "⚠️"}
                            vt_res = r.get("vt_results")
                            vt_label = "🧪 Verificar de novo no VirusTotal" if vt_res else "🧪 Verificar no VirusTotal"
                            if st.button(vt_label, key=f"vt_{r['report_id']}"):
                                with st.spinner("A consultar o VirusTotal…"):
                                    vres = api("post", f"/api/phishing/reports/{r['report_id']}/virustotal",
                                               timeout=60)
                                if "error" in vres:
                                    st.error(vres["error"])
                                else:
                                    vt_res = vres["results"]
                                    r["vt_checked_at"] = vres["checked_at"]
                                    if vres.get("skipped"):
                                        st.caption(
                                            f"{vres['skipped']} indicador(es) não verificados "
                                            "(limite de 4 por pedido da API gratuita)."
                                        )
                                    if vres.get("ignored"):
                                        st.caption(
                                            "Não enviados ao VirusTotal (não são URL nem domínio): "
                                            + ", ".join(f"`{x}`" for x in vres["ignored"])
                                            + ". Um número de telefone num email suspeito pode indicar "
                                            "*callback phishing* — confirme-o nos contactos oficiais."
                                        )
                            if vt_res:
                                st.markdown(f"**VirusTotal** · {r.get('vt_checked_at') or ''}")
                                for v in vt_res:
                                    det = (f"{v['malicious']}/{v['total']} maliciosos, "
                                           f"{v['suspicious']} suspeitos"
                                           if "total" in v else v.get("note", ""))
                                    kind = {"domain": "Domínio", "url": "URL", "ip": "IP de origem",
                                            "file": "Anexo"}.get(v["type"], v["type"])
                                    shown = (f"`{str(v['name']).replace('`', chr(39))}` (`{v['value'][:16]}…`)"
                                             if v["type"] == "file" and v.get("name") else f"`{v['value']}`")
                                    st.markdown(
                                        f"{vt_icon.get(v['level'], '⚪')} **{v['level']}** · {kind} "
                                        f"{shown} — {det} · [ver no VirusTotal]({v['link']})"
                                    )
                                st.caption(
                                    "⚪ DESCONHECIDO não quer dizer seguro: domínios de phishing "
                                    "recém-criados muitas vezes ainda não constam do VirusTotal."
                                )
                            if r.get("reviewed_at"):
                                st.info(
                                    f"Veredicto final: **{label(VERDICT_LABELS, r.get('verdict'))}** — por "
                                    f"{r.get('reviewed_by') or '—'} em {r['reviewed_at']}. "
                                    "Pode rever de novo se necessário."
                                )
                            b1, b2, b3 = st.columns(3)
                            choice = None
                            if b1.button("🔴 Confirmar phishing", key=f"rv_mal_{r['report_id']}",
                                         use_container_width=True):
                                choice = "malicious"
                            if b2.button("🟢 Falso positivo", key=f"rv_ben_{r['report_id']}",
                                         use_container_width=True):
                                choice = "benign"
                            if b3.button("🎣 Simulação", key=f"rv_sim_{r['report_id']}",
                                         use_container_width=True):
                                choice = "simulated"
                            if choice:
                                res = api("patch", f"/api/phishing/reports/{r['report_id']}/review", json={
                                    "verdict": choice,
                                    "is_simulation": choice == "simulated",
                                    "reviewer_username": reviewer_name,
                                })
                                if "error" in res:
                                    st.error(res["error"])
                                else:
                                    msg = (f"Reporte {r['report_id']} revisto: "
                                           f"**{label(VERDICT_LABELS, res['confirmed_verdict'])}**.")
                                    if res.get("incident_created"):
                                        msg += f" Incidente **{res['incident_created']}** aberto no SOCHAI."
                                    if res.get("incident_closed"):
                                        msg += f" Incidente **{res['incident_closed']}** fechado (falso positivo)."
                                    if res.get("extra_xp_awarded"):
                                        msg += f" +{res['extra_xp_awarded']} XP para o colaborador."
                                    st.session_state["rpt_flash"] = msg
                                    st.rerun()
                        if r.get("linked_campaign_id"):
                            with st.expander("👥 Quem clicou nesta isca?"):
                                exp = api("get", f"/api/phishing/reports/{r['report_id']}/exposure")
                                ex = exp.get("exposure") if isinstance(exp, dict) else None
                                if not ex:
                                    st.caption(exp.get("error", "Sem dados de exposição.") if isinstance(exp, dict) else "Sem dados.")
                                elif not ex["clicked"]:
                                    st.success(f"Ninguém clicou na isca ({ex['total_targets']} alvos).")
                                else:
                                    e1, e2, e3 = st.columns(3)
                                    e1.metric("Clicaram", f"{ex['clicked_count']}/{ex['total_targets']}")
                                    e2.metric("Depois do reporte", ex["clicked_after_report_count"],
                                              help="Cliques que aconteceram já depois de este email ter sido reportado")
                                    e3.metric("Submeteram credenciais", ex["credentials_submitted_count"])
                                    st.dataframe(
                                        pd.DataFrame(ex["clicked"]).rename(columns={
                                            "username": "Colaborador", "department": "Departamento",
                                            "clicked_at": "Clicou em", "clicked_after_report": "Após reporte",
                                            "submitted_credentials": "Credenciais",
                                        }).drop(columns=["user_id"]),
                                        use_container_width=True, hide_index=True,
                                    )
                elif isinstance(recent_reports, dict) and "error" in recent_reports:
                    st.error(recent_reports["error"])
                elif rpt_filter == "⏳ Por rever":
                    st.success("Nenhum reporte por rever. 🎉")
                else:
                    st.info("Ainda não há reportes de phishing.")


# ================================================================== #
# TAB 6 — Analytics
# ================================================================== #
if tabs[5].open:
    with tabs[5]:
        st.header("📊 Analytics & Métricas SOCHAI")

        ov = api("get", "/api/analytics/overview")
        inc_list = api("get", "/api/incidents", params={"limit": 50})
        users_list_all = api("get", "/api/users")
        campaigns = api("get", "/api/phishing/campaigns")

        if isinstance(ov, dict) and "incidents" in ov:
            inc = ov["incidents"]
            assets_d = ov.get("assets", {})
            users_d = ov.get("users", {})
            hitl_d = ov.get("hitl", {})
            soar_d = ov.get("soar", {})

            recent = inc_list if isinstance(inc_list, list) else []
            users_list = users_list_all if isinstance(users_list_all, list) else []
            avg_risk = users_d.get("avg_risk_score", 0)
            open_crit = sum(
                1 for i in recent
                if (i.get("severity") or "").upper() == "CRITICA"
                and i.get("status") in ("open", "investigating")
            )

            # ---- Overview: overall risk level ----
            # Limites do HRS: escala única de risco.py (Médio a partir de 20, Alto a partir de 50).
            if avg_risk >= risco.BAND_HIGH or open_crit >= 2:
                risk_lv, risk_hex, risk_icon = "ALTO", "#ff5d6c", "🔴"
                banner_txt = (f"{open_crit} incidente(s) crítico(s) em aberto e risco humano elevado. "
                              "Ação imediata necessária.")
            elif avg_risk >= risco.BAND_LOW or open_crit >= 1 or (inc.get("open", 0) + inc.get("investigating", 0)) >= 3:
                risk_lv, risk_hex, risk_icon = "MÉDIO", "#f5c451", "🟡"
                banner_txt = ("Há elementos que requerem seguimento mas sem risco crítico imediato. "
                              "Monitorize os incidentes abertos e o risco humano.")
            else:
                risk_lv, risk_hex, risk_icon = "BAIXO", "#2fd07a", "🟢"
                banner_txt = "Situação estável. Continue a investir na formação dos colaboradores."

            st.markdown(f"""
            <div style="display:flex;align-items:center;gap:20px;flex-wrap:wrap;
                        border:1px solid {risk_hex}55;border-radius:14px;padding:18px 22px;
                        margin-bottom:20px;background:{risk_hex}11;">
                <div style="font-size:2rem;line-height:1" aria-hidden="true">{risk_icon}</div>
                <div>
                    <div style="font-size:15px;font-weight:700;color:{risk_hex};margin-bottom:4px;">
                        Nível de risco geral: {risk_lv}
                    </div>
                    <div style="color:#8899aa;font-size:13px;">{banner_txt}</div>
                </div>
            </div>
            """, unsafe_allow_html=True)

            # ---- KPIs de desempenho do SOC ----
            kpis = ov.get("kpis") or {}
            st.subheader("⏱️ KPIs de Desempenho do SOC")
            st.caption(
                "Eficiência de deteção e resposta, e precisão dos alertas — a base da "
                "monitorização, medição e relato de serviço (ISO/IEC 20000, 9.1 e 9.4)"
            )

            if not kpis.get("total_alerts"):
                # Sem alertas não há nada para medir: uma grelha só de "—"
                # parece avaria numa demonstração, por isso mostra-se apenas
                # o que é preciso fazer para os KPIs ganharem valor.
                st.info(
                    "Ainda não foram recebidos alertas — os KPIs (MTTI, MTTR, SLA e "
                    "precisão da triagem) aparecem assim que existirem incidentes. "
                    "Gere a demo (opção **D** no `arrancar.bat`) e reveja/feche "
                    "incidentes no separador **SOCHAI Operations**."
                )
            else:
                sla_pct = kpis.get("sla_compliance_pct")
                fp_rate = kpis.get("false_positive_rate_pct")
                sla_color = (
                    "" if sla_pct is None
                    else "green" if sla_pct >= 90 else "yellow" if sla_pct >= 70 else "red"
                )
                fp_color = (
                    "" if fp_rate is None
                    else "green" if fp_rate <= 20 else "yellow" if fp_rate <= 40 else "red"
                )

                # MTTD não é apresentado: a ingestão só regista a hora de
                # entrada do alerta no pipeline, não a hora do evento na origem.
                kpi_rows = [
                    [
                        ("Alertas Classificados", kpis.get("triaged_count", 0), "",
                         f"de {kpis.get('total_alerts', 0)} alertas recebidos"),
                        ("MTTI", fmt_minutes(kpis.get("mtti_minutes")), "",
                         f"até à triagem · {kpis.get('investigated_count', 0)} incidente(s)"),
                        ("MTTR", fmt_minutes(kpis.get("mttr_minutes")), "",
                         f"até à resolução · {kpis.get('resolved_count', 0)} incidente(s)"),
                        ("Dentro do SLA", fmt_pct(sla_pct), sla_color,
                         f"{kpis.get('sla_sample', 0)} incidente(s) resolvido(s)"),
                    ],
                    [
                        ("Falsos Positivos", fmt_pct(fp_rate), fp_color,
                         "dos alertas classificados na triagem"),
                        ("Precisão (VP)", fmt_pct(kpis.get("true_positive_rate_pct")), "",
                         "alertas confirmados como ameaça real"),
                        ("Alertas / Confirmado",
                         kpis.get("alerts_per_confirmed_incident") or "—", "",
                         "esforço de triagem por ameaça real"),
                    ],
                ]
                _kpi_help = {
                    "MTTI": ajuda("MTTI"), "MTTR": ajuda("MTTR"),
                    "Dentro do SLA": "Incidentes resolvidos dentro do tempo-alvo. " + ajuda("SLA"),
                    "Falsos Positivos": "Alertas que, depois de analisados, não eram ameaça real. "
                                        "Muitos falsos positivos cansam os analistas.",
                    "Precisão (VP)": "Verdadeiros positivos: alertas confirmados como ameaça real.",
                    "Alertas / Confirmado": "Quantos alertas é preciso triar, em média, para encontrar uma ameaça real.",
                }
                for row in kpi_rows:
                    cols = st.columns(len(row))
                    for col, (lbl, val, clr, note) in zip(cols, row):
                        col.markdown(metric_card(lbl, val, clr, help=_kpi_help.get(lbl)), unsafe_allow_html=True)
                        col.caption(note)
                st.caption(
                    "O MTTD (tempo médio de deteção) não é apresentado: exigiria a hora do "
                    "evento na origem, e a ingestão regista apenas a hora de entrada do alerta."
                )

                mttr_sev = kpis.get("mttr_by_severity") or {}
                sla_targets = kpis.get("sla_targets_minutes") or {}
                if mttr_sev:
                    st.markdown("**MTTR por severidade vs. alvo de SLA**")
                    for sev in ("CRITICA", "ALTA", "MEDIA", "BAIXA"):
                        actual = mttr_sev.get(sev)
                        if actual is None:
                            continue
                        target = sla_targets.get(sev)
                        within = target is not None and actual <= target
                        sc = st.columns([2, 2, 2, 1])
                        sc[0].markdown(f"**{sev_tag(sev)}**")
                        sc[1].markdown(f"MTTR: `{fmt_minutes(actual)}`")
                        sc[2].markdown(f"Alvo: `{fmt_minutes(target)}`")
                        sc[3].markdown("✅ Cumpre" if within else "⚠️ Excede")
                elif not kpis.get("resolved_count"):
                    st.info(
                        "Ainda não há incidentes resolvidos — o MTTR e o cumprimento de SLA "
                        "passam a ser calculados assim que fechar incidentes no separador "
                        "**SOCHAI Operations**."
                    )

            st.divider()

            # ---- Incident metrics ----
            st.subheader("🚨 Incidentes")
            cols = st.columns(6)
            data = [
                ("Total", inc.get("total", 0), ""),
                ("Abertos", inc.get("open", 0), "red"),
                ("Investigação", inc.get("investigating", 0), "yellow"),
                ("Resolvidos", inc.get("resolved", 0), "green"),
                ("True Positive", inc.get("true_positive", 0), "red"),
                ("False Positive", inc.get("false_positive", 0), "green"),
            ]
            for col, (lbl, val, clr) in zip(cols, data):
                col.markdown(metric_card(lbl, val, clr), unsafe_allow_html=True)

            st.divider()

            col_a, col_b = st.columns(2)

            with col_a:
                st.subheader("🖥️ Ativos & Utilizadores")
                ca1, ca2 = st.columns(2)
                ca1.metric("Ativos Registados", assets_d.get("total", 0))
                ca2.metric("Utilizadores", users_d.get("total", 0))
                st.metric("Missões de Formação Concluídas", users_d.get("total_missions_completed", 0))
                r_label = risco.etiqueta(avg_risk, com_valor=False)
                st.metric("HRS médio da organização", f"{avg_risk:.1f} ({r_label})", help=ajuda("HRS"))
                st.progress(int(avg_risk), text="Risco organizacional médio (0=seguro, 100=crítico)")

            with col_b:
                st.subheader("🔬 HITL & ⚡ SOAR")
                cb1, cb2 = st.columns(2)
                cb1.metric("Revisões HITL", hitl_d.get("total_reviewed", 0))
                cb2.metric("HITL Pendentes", hitl_d.get("pending_count", 0))
                st.metric("Compliance SLA HITL", f"{hitl_d.get('sla_compliance_pct', 0):.1f}%")
                st.progress(
                    int(hitl_d.get("sla_compliance_pct", 0)),
                    text=f"SLA Compliance: {hitl_d.get('sla_compliance_pct', 0):.1f}%"
                )
                st.metric("Ações SOAR Executadas", soar_d.get("total_actions", 0))
                st.metric("SOAR Sucesso", soar_d.get("success", 0))

            # ---- Phishing Simulation: Resilience Rate ----
            st.divider()
            st.subheader("🎣 Simulações de Phishing — Resiliência", help=ajuda("Resiliência"))
            global_resilience = None
            if isinstance(campaigns, list) and campaigns:
                # Agregar métricas de todas as campanhas
                tot_clicked = sum(c["metrics"]["clicked"] for c in campaigns)
                tot_reported = sum(c["metrics"]["reported"] for c in campaigns)
                tot_ignored = sum(c["metrics"]["ignored"] for c in campaigns)
                denom = tot_reported + tot_clicked
                global_resilience = round(tot_reported / denom * 100, 1) if denom else None

                mc = st.columns(4)
                mc[0].metric("Campanhas", len(campaigns))
                mc[1].metric("Cliques na Isca", tot_clicked,
                             help="Quem clicou no link simulado (risco)")
                mc[2].metric("Reportes", tot_reported,
                             help="Quem reportou a simulação (resiliente)")
                if global_resilience is not None:
                    rlabel = "🟢 Forte" if global_resilience >= 70 else "🟡 Média" if global_resilience >= 40 else "🔴 Fraca"
                    mc[3].metric("Resilience Rate", f"{global_resilience:.1f}%", help="reportes / (reportes + cliques)")
                    st.progress(int(global_resilience),
                                text=f"Resiliência organizacional: {global_resilience:.1f}% ({rlabel})")
                else:
                    mc[3].metric("Resilience Rate", "—")

                # Tabela por campanha
                st.markdown("**Detalhe por campanha**")
                rows = []
                for c in campaigns:
                    m = c["metrics"]
                    rr = m.get("resilience_rate_pct")
                    rows.append({
                        "Campanha": c["name"],
                        "Dificuldade": c["difficulty"],
                        "Alvos": m["total_targets"],
                        "Cliques": m["clicked"],
                        "Reportes": m["reported"],
                        "Ignorados": m["ignored"],
                        "Click Rate": f"{m['click_rate_pct']:.0f}%",
                        "Resiliência": f"{rr:.0f}%" if rr is not None else "—",
                    })
                st.dataframe(rows, use_container_width=True, hide_index=True)
            else:
                st.info("Ainda não há campanhas de simulação. Lance uma no separador Gamificação.")

            # ---- SOAR log ----
            st.divider()
            st.subheader("⚡ SOAR — Últimas Ações Executadas")
            soar_log = api("get", "/api/soar/log")
            if isinstance(soar_log, list) and soar_log:
                for entry in reversed(soar_log[-10:]):
                    st.write(
                        f"✅ **{entry.get('action_name', '—')}** "
                        f"[{entry.get('incident_id', '—')}] "
                        f"— {(entry.get('executed_at') or '')[:16]}"
                    )
                    st.caption(f"  {entry.get('message', '')}")
            else:
                st.info("Nenhuma ação SOAR registada ainda.")

            # ---- Risco Humano por Departamento ----
            st.divider()
            st.subheader("🧑‍🤝‍🧑 Risco Humano por Departamento")
            st.caption("Detalhe por equipa do HRS médio da organização, mostrado acima")

            dept_risk: Dict[str, List[float]] = {}
            for u in users_list:
                dept = u.get("department") or "Sem departamento"
                dept_risk.setdefault(dept, []).append(float(u.get("risk_score") or 0))

            if dept_risk:
                dept_avg = {d: sum(v) / len(v) for d, v in dept_risk.items()}
                for dept, score in sorted(dept_avg.items(), key=lambda x: x[1], reverse=True):
                    s = int(score)
                    c_hex = {"Alto": "#ff5d6c", "Médio": "#f5c451", "Baixo": "#2fd07a"}[risco.nivel(score)]
                    lbl_dept = risco.etiqueta(score, com_valor=False)
                    n_dept = len(dept_risk[dept])
                    dc1, dc2 = st.columns([3, 1])
                    dc1.markdown(
                        f'<div style="font-size:13px;margin-bottom:2px">'
                        f'<b>{dept}</b> '
                        f'<span style="color:#5d6f90;font-size:11px">({n_dept} col.)</span></div>',
                        unsafe_allow_html=True,
                    )
                    dc1.progress(s, text=f"HRS: {s}/100")
                    dc2.markdown(
                        f'<div style="padding-top:20px;font-size:12px;font-weight:700;color:{c_hex}">'
                        f'{lbl_dept}</div>',
                        unsafe_allow_html=True,
                    )
            else:
                st.info("Sem dados de utilizadores por departamento.")

            # ---- Colaboradores prioritários para formação ----
            st.subheader("🎓 Colaboradores Prioritários para Formação")
            trained = sum(1 for u in users_list if u.get("missions_completed", 0) > 0)
            trained_pct = int(trained / len(users_list) * 100) if users_list else 0
            st.caption(f"Pessoal formado: {trained_pct}% ({trained}/{len(users_list)}) · "
                       f"risco alto (HRS ≥ {risco.BAND_HIGH:.0f}) tem prioridade")

            high_risk_users = sorted(
                [u for u in users_list if risco.nivel(u.get("risk_score")) == "Alto"],
                key=lambda x: x.get("risk_score", 0), reverse=True,
            )[:5]
            if high_risk_users:
                for u in high_risk_users:
                    rs = u.get("risk_score", 0)
                    c_u = "#ff5d6c"   # todos aqui são risco alto
                    st.markdown(
                        f'<div style="display:flex;align-items:center;gap:10px;'
                        f'padding:6px 0;border-bottom:1px solid #22304d;">'
                        f'<span style="font-size:13px;flex:1">'
                        f'<b>{u.get("full_name") or u.get("username", "—")}</b>'
                        f' · {u.get("department") or "—"}</span>'
                        f'<span style="font-family:monospace;font-size:12px;color:{c_u};font-weight:700">'
                        f'🔴 Alto · HRS {int(rs)}</span>'
                        f'</div>',
                        unsafe_allow_html=True,
                    )
            else:
                st.success("Nenhum colaborador com risco elevado (HRS ≥ 50).")

            # ---- Alertas ativos — leitura para gestão ----
            st.divider()
            st.subheader("🔔 Alertas Ativos — Leitura para Gestão")
            st.caption("Tradução em linguagem não técnica dos incidentes em aberto ou em investigação")

            THREAT_BIZ = {
                "malware": (
                    "Software malicioso encontrado num equipamento da empresa",
                    "Um computador foi infetado com um programa criado para causar dano. "
                    "Pode destruir ficheiros, roubar informação ou abrir caminho para ataques maiores.",
                    "⚠️ Risco operacional: produtividade afetada; dados da empresa e clientes em risco.",
                    "A equipa de TI está a isolar o equipamento e a eliminar a ameaça.",
                ),
                "phishing": (
                    "Tentativa de burla por email identificada",
                    "Alguém tentou enganar colaboradores da empresa com um email falso para roubar "
                    "passwords ou informação confidencial — como um pescador a lançar o anzol.",
                    "⚠️ Se um colaborador respondeu ou clicou no link, terceiros podem já ter acesso "
                    "às nossas contas e sistemas.",
                    "A equipa de TI está a verificar se alguém 'mordeu o anzol' e a proteger as contas em risco.",
                ),
                "ransomware": (
                    "Possível ataque de bloqueio e pedido de resgate",
                    "Os nossos sistemas podem estar a ser bloqueados por criminosos que exigem um "
                    "pagamento para os libertar. É o tipo de ataque mais devastador que uma organização pode sofrer.",
                    "🚨 Pode causar paragem total das operações durante dias ou semanas, com custos "
                    "muito elevados de recuperação e exposição de dados de clientes.",
                    "Ação de emergência em curso: a equipa de TI está a conter o ataque e a verificar "
                    "se os backups estão intactos.",
                ),
                "intrusion": (
                    "Acesso não autorizado aos sistemas da empresa detetado",
                    "Uma pessoa não autorizada entrou na nossa rede ou sistemas — como se alguém tivesse "
                    "entrado no escritório sem chave e sem ser visto.",
                    "⚠️ Informação confidencial pode ter sido acedida. Quanto mais tempo a situação "
                    "se prolongar, maior o potencial dano.",
                    "A equipa de TI está a identificar como entraram e a expulsar o intruso.",
                ),
                "ddos": (
                    "Serviços da empresa sob ataque de sobrecarga",
                    "Os nossos sistemas estão a receber um volume artificial e enorme de pedidos para "
                    "os tornar inacessíveis — como bloquear propositadamente a porta de entrada da empresa.",
                    "⚠️ Clientes, fornecedores e colaboradores podem não conseguir aceder aos nossos "
                    "serviços enquanto durar o ataque.",
                    "A equipa de TI está a ativar filtros para bloquear o tráfego malicioso e restaurar "
                    "o acesso normal.",
                ),
                "data_exfiltration": (
                    "Suspeita de fuga de dados confidenciais para o exterior",
                    "Informação da empresa ou de clientes pode estar a ser copiada e enviada para fora "
                    "sem autorização — como alguém a fotocopiar documentos sigilosos e a levá-los consigo.",
                    "🚨 Obrigação legal de notificar a CNPD (proteção de dados). Risco de coimas "
                    "significativas ao abrigo do RGPD, dano reputacional e perda de confiança dos clientes.",
                    "A equipa de TI está a identificar que dados foram afetados. Pode ser necessário "
                    "notificar as autoridades e comunicar aos clientes.",
                ),
                "brute_force": (
                    "Tentativas forçadas de acesso a contas da empresa",
                    "Alguém está a tentar entrar automaticamente nas nossas contas, experimentando "
                    "milhares de passwords — como alguém a experimentar todas as combinações possíveis "
                    "de um cadeado.",
                    "⚠️ Se conseguir entrar, o atacante pode aceder a emails, sistemas financeiros "
                    "ou dados de clientes.",
                    "A equipa de TI está a bloquear o atacante e a reforçar a proteção das contas.",
                ),
                "account_compromise": (
                    "Conta de colaborador possivelmente controlada por terceiros",
                    "Uma conta de acesso à empresa pode estar nas mãos de alguém de fora — como se "
                    "um estranho tivesse as chaves do escritório com o nome de um colaborador.",
                    "⚠️ O atacante pode enviar emails em nome da empresa, aceder a informação "
                    "confidencial e realizar operações não autorizadas.",
                    "A equipa de TI está a bloquear a conta e a investigar que ações foram realizadas.",
                ),
                "scan": (
                    "Entidade externa a explorar os nossos sistemas",
                    "Alguém está a sondar os nossos sistemas a partir do exterior, à procura de pontos "
                    "fracos — como um ladrão a observar o edifício antes de tentar entrar.",
                    "ℹ️ Pode ser o prenúncio de um ataque mais sério. A empresa está no radar de um "
                    "potencial atacante.",
                    "A equipa de TI está a monitorizar a situação e a reforçar as defesas preventivamente.",
                ),
                "other": (
                    "Situação de segurança anómala detetada",
                    "Os nossos sistemas identificaram algo suspeito que foge ao padrão normal de "
                    "funcionamento da empresa.",
                    "ℹ️ Pode ser uma ameaça real ou um falso alarme. A equipa de TI está a investigar.",
                    "A equipa de TI está a analisar a situação e irá atualizar o estado brevemente.",
                ),
            }

            SEV_PILL = {
                "CRITICA": '<span style="background:#3d1820;color:#ff5d6c;padding:2px 9px;border-radius:20px;font-size:11px;font-weight:700">🔴 Crítico</span>',
                "ALTA":    '<span style="background:#3d3413;color:#f5c451;padding:2px 9px;border-radius:20px;font-size:11px;font-weight:700">🟡 Alto</span>',
                "MEDIA":   '<span style="background:#11294a;color:#4ea1ff;padding:2px 9px;border-radius:20px;font-size:11px;font-weight:700">🔵 Médio</span>',
                "BAIXA":   '<span style="background:#123a26;color:#2fd07a;padding:2px 9px;border-radius:20px;font-size:11px;font-weight:700">🟢 Baixo</span>',
            }

            STATUS_BIZ = {
                "open":         "🔓 Em aberto",
                "investigating": "🔍 Em investigação",
                "resolved":     "✅ Resolvido",
                "closed":       "🔒 Fechado",
            }

            active_incs = [i for i in recent if i.get("status") in ("open", "investigating")][:8]

            if active_incs:
                for inc_item in active_incs:
                    alert_data = inc_item.get("alert_data") or {}
                    itype = alert_data.get("type") or "other"
                    sev = (inc_item.get("severity") or "MEDIA").upper()
                    biz_title, biz_what, biz_impact, biz_action = THREAT_BIZ.get(
                        itype, THREAT_BIZ["other"]
                    )
                    pill = SEV_PILL.get(sev, SEV_PILL["MEDIA"])
                    status_txt = STATUS_BIZ.get(inc_item.get("status", "open"), "—")
                    inc_id = inc_item.get("incident_id", "—")
                    created = (inc_item.get("created_at") or "")[:16]
                    expand = sev == "CRITICA"

                    with st.expander(
                        f"{biz_title}  ·  {pill}  ·  {status_txt}",
                        expanded=expand,
                    ):
                        st.markdown(f"**O que aconteceu?**  \n{biz_what}")
                        st.markdown("---")
                        col_imp, col_act = st.columns(2)
                        with col_imp:
                            st.markdown("**Impacto para o negócio**")
                            st.info(biz_impact)
                        with col_act:
                            st.markdown("**O que está a ser feito**")
                            st.success(biz_action)
                        st.caption(f"Referência interna: `{inc_id}` · Detetado em: {created}")
            else:
                st.success("✅ Não há alertas ativos neste momento.")

            # ---- Ações recomendadas ----
            st.divider()
            st.subheader("📋 Ações Recomendadas")

            actions: List[tuple] = []
            hrs_val = int(avg_risk)

            if open_crit > 0:
                actions.append(("🔴", "Resolver incidente(s) crítico(s)",
                                 f"{open_crit} incidente(s) crítico(s) em aberto — contacte a equipa de TI.",
                                 "Imediato", "#ff5d6c"))
            if hitl_d.get("pending_count", 0) > 0:
                actions.append(("🟡", "Revisão de alertas pendentes",
                                 f"{hitl_d['pending_count']} alerta(s) aguardam validação do analista SOCHAI.",
                                 "Hoje", "#f5c451"))
            if trained_pct < 80:
                actions.append(("🟡", "Aumentar cobertura de formação",
                                 f"Apenas {trained_pct}% formados. Objetivo: ≥ 80% dos colaboradores.",
                                 "Este mês", "#f5c451"))
            if hrs_val >= risco.BAND_HIGH:
                actions.append(("🔴", "Reduzir risco humano (urgente)",
                                 f"HRS médio {hrs_val}/100. Lançar simulacro de phishing e formação de reforço.",
                                 "Esta semana", "#ff5d6c"))
            elif hrs_val >= risco.BAND_LOW:
                actions.append(("🟡", "Reforçar formação em cibersegurança",
                                 f"HRS médio {hrs_val}/100. Focar nos departamentos com maior risco.",
                                 "Este mês", "#f5c451"))
            if global_resilience is not None and global_resilience < 50:
                actions.append(("🟡", "Repetir simulacro de phishing",
                                 f"Resiliência atual: {global_resilience:.0f}%. Nova campanha focada nos perfis de maior risco.",
                                 "Próximas 2 semanas", "#f5c451"))
            if not actions:
                actions.append(("🟢", "Manter a trajetória positiva",
                                 "Situação estável. Continue a monitorizar e a investir na formação.",
                                 "Contínuo", "#2fd07a"))

            # A cor da prioridade também vai por extenso (regra 9).
            _PRIORIDADE = {"🔴": "alta", "🟡": "média", "🟢": "baixa"}
            num_cols = min(len(actions), 3)
            act_cols = st.columns(num_cols)
            for idx, (icon, title, desc, due, hex_c) in enumerate(actions):
                act_cols[idx % num_cols].markdown(f"""
                <div style="border:1px solid {hex_c}44;border-radius:10px;padding:14px 15px;
                            background:{hex_c}0d;margin-bottom:8px">
                    <div style="font-size:11px;font-weight:700;letter-spacing:.5px;text-transform:uppercase;color:{hex_c};margin-bottom:4px">
                        {icon} Prioridade {_PRIORIDADE.get(icon, "")}</div>
                    <div style="font-size:13px;font-weight:700;margin-bottom:6px">{title}</div>
                    <div style="font-size:12px;color:#8899aa;line-height:1.5;margin-bottom:8px">{desc}</div>
                    <div style="font-family:monospace;font-size:11px;color:{hex_c}">⏰ {due}</div>
                </div>
                """, unsafe_allow_html=True)

        elif isinstance(ov, dict) and "error" in ov:
            st.error(ov["error"])
            st.code("python api_main.py", language="bash")
        else:
            st.warning("Sem dados analíticos disponíveis.")


# ================================================================== #
# TAB 7 — Cenários de Ataque (simulação guiada para apresentação)
# ================================================================== #
if tabs[6].open:
    with tabs[6]:
        st.header("🎬 Cenários de Ataque — Simulação Guiada")
        st.caption(
            "Lança um cenário com vários incidentes relacionados e gera automaticamente "
            "os playbooks de resposta e as missões de formação (gamificação) associadas."
        )

        with st.container():
            st.subheader("🖥️ Cenário / Incidente a partir dos Ativos do Inventário")
            st.caption(
                "Analisa os ativos que existem no separador **Ativos** (serviços expostos e "
                "configuração de segurança), identifica as vulnerabilidades reais de cada um "
                "e constrói o incidente que a sua exploração produziria. De cada "
                "vulnerabilidade encontrada nasce o **playbook** de resposta e, em "
                "consequência, a **missão de gamificação** e o impacto no risco humano dos "
                "colaboradores donos do ativo afetado."
            )

            scan = api("get", "/api/scenarios/asset-risks", timeout=30)
            if not (isinstance(scan, dict) and "assets" in scan):
                st.error(
                    (scan or {}).get("error", "Não foi possível analisar o inventário de ativos.")
                )
            else:
                summary = scan["summary"]
                s1, s2, s3, s4 = st.columns(4)
                s1.markdown(metric_card("Ativos analisados", summary["assets_scanned"]),
                            unsafe_allow_html=True)
                s2.markdown(metric_card("Ativos com falhas", summary["assets_at_risk"], "yellow"),
                            unsafe_allow_html=True)
                s3.markdown(metric_card("Vulnerabilidades", summary["vulnerabilities_found"], "red"),
                            unsafe_allow_html=True)
                s4.markdown(metric_card("Achados críticos", summary["critical_findings"], "red"),
                            unsafe_allow_html=True)

                profiles = [p for p in scan["assets"] if p["vulnerability_count"]]
                if not profiles:
                    st.success(
                        "✅ Nenhum ativo do inventário apresenta fragilidades detetáveis — "
                        "não há cenário para gerar. Registe serviços e configuração de "
                        "segurança nos ativos (separador **Ativos**) para alimentar esta análise."
                    )
                else:
                    st.divider()
                    st.write("**🔎 Superfície de ataque detetada no inventário**")
                    st.dataframe(
                        [{
                            "Ativo": p["asset_name"],
                            "Tipo": p["asset_type"] or "—",
                            "IP": p["ip_address"] or "—",
                            "Criticidade": p["criticality"],
                            "Risco (0-100)": p["risk_score"],
                            "Vulnerabilidades": p["vulnerability_count"],
                            "Mais grave": p["top_severity"] or "—",
                            "Ameaças possíveis": ", ".join(p["threat_types"]),
                        } for p in profiles],
                        use_container_width=True, hide_index=True,
                    )

                    with st.expander("📄 Detalhe das vulnerabilidades por ativo"):
                        for p in profiles:
                            st.markdown(
                                f"**{p['asset_name']}** — criticidade {crit_tag(p['criticality'])} · "
                                f"risco {p['risk_score']}/100"
                            )
                            for v in p["vulnerabilities"]:
                                st.markdown(
                                    f"- {sev_tag(v['severity'])} · **{v['title']}** — _{v['evidence']}_  \n"
                                    f"  ↳ permite: {label(THREAT_LABELS, v['threat_type'])} · "
                                    f"correção: {v['remediation']}"
                                )
                            st.divider()

                    st.write("**⚙️ Configuração do cenário**")
                    by_id = {p["asset_id"]: p for p in profiles}
                    # Pré-seleção: os 3 ativos mais expostos e, se nenhum deles tiver
                    # colaborador associado, o ativo com dono mais em risco — sem ele
                    # o cenário não chega à camada de gamificação.
                    default_assets = [p["asset_id"] for p in profiles[:3]]
                    if not any(by_id[i]["linked_users"] for i in default_assets):
                        owned = next((p for p in profiles if p["linked_users"]), None)
                        if owned:
                            default_assets.append(owned["asset_id"])
                    # Descarta do snapshot os ativos apagados entretanto, para não
                    # ficarem a ser regravados indefinidamente em cada "Guardar estado".
                    ui_state.keep_valid("asset_scn_assets", list(by_id.keys()))
                    sel_assets = st.multiselect(
                        "Ativos a incluir (vazio = todo o inventário)",
                        options=list(by_id.keys()),
                        default=default_assets,
                        format_func=lambda k: (
                            f"{by_id[k]['asset_name']} — risco {by_id[k]['risk_score']} "
                            f"({by_id[k]['vulnerability_count']} vulnerabilidades)"
                        ),
                        key="asset_scn_assets",
                    )
                    o1, o2 = st.columns(2)
                    max_inc = o1.slider("Nº máximo de incidentes", 1, 10, 4, key="asset_scn_max")
                    per_asset = o2.slider(
                        "Máx. vulnerabilidades por ativo", 1, 3, 2, key="asset_scn_per_asset"
                    )
                    gen_pb = st.checkbox(
                        "Gerar playbooks à medida com IA (RAG + LLM) — mais lento",
                        value=True, key="asset_scn_genpb",
                        help=(
                            "Sem chave de LLM configurada, ou se a geração falhar, o cenário "
                            "usa o playbook curado da biblioteca para o tipo de ameaça."
                        ),
                    )
                    launch_ph = st.checkbox(
                        "Lançar simulação de phishing quando a falha for do domínio humano",
                        value=True, key="asset_scn_phish",
                    )

                    gen_scn_btn = st.button(
                        "🧨 Gerar Cenário a partir dos Ativos",
                        use_container_width=True, type="primary", key="asset_scn_run",
                    )

                    if gen_scn_btn:
                        with st.spinner(
                            "A explorar as vulnerabilidades dos ativos, a gerar os playbooks "
                            "de resposta e as missões de formação... (pode demorar até 2 minutos)"
                        ):
                            asset_result = api(
                                "post", "/api/scenarios/from-assets",
                                json={
                                    "asset_ids": sel_assets,
                                    "max_incidents": max_inc,
                                    "max_per_asset": per_asset,
                                    "generate_playbooks": gen_pb,
                                    "launch_phishing": launch_ph,
                                },
                                timeout=180,
                            )
                        if "error" in asset_result:
                            st.error(asset_result["error"])
                        else:
                            st.session_state["asset_scenario_result"] = asset_result
                            ui_state.mark_fresh("asset_scenario_result")

                    ares = st.session_state.get("asset_scenario_result")
                    if ares:
                        st.divider()
                        _ares_snap = ui_state.from_snapshot("asset_scenario_result")
                        if _ares_snap:
                            st.info(
                                f"📂 Resultado reposto do estado gravado em "
                                f"{_ares_snap[:16].replace('T', ' ')} — não foi executado agora."
                            )
                        st.success(
                            f"✅ **{ares['scenario_name']}** — "
                            f"{len(ares['incidents'])} incidente(s), "
                            f"{len(ares['playbooks'])} playbook(s) e "
                            f"{len(ares['training_missions'])} missão(ões) de formação geradas."
                        )
                        st.caption(
                            f"Cenário `{ares['scenario_id']}` · ativos afetados: "
                            + ", ".join(ares["assets_affected"])
                        )
                        if gen_pb and not ares.get("playbooks_generated_by_ai"):
                            motivo = (
                                "a geração com LLM não devolveu resultado"
                                if ares.get("llm_available")
                                else "não há chave de LLM configurada"
                            )
                            st.warning(
                                f"Os playbooks vieram da biblioteca curada — {motivo}. "
                                "A resposta a cada vulnerabilidade mantém-se válida, mas não "
                                "está adaptada ao ativo concreto."
                            )

                        st.subheader("🚨 Incidentes gerados a partir das vulnerabilidades")
                        st.dataframe(
                            [{
                                "Incidente": inc["incident_id"],
                                "Ativo": inc["asset_name"],
                                "Criticidade": inc["asset_criticality"],
                                "Vulnerabilidade explorada": inc["vulnerability"],
                                "Tipo": inc["type"],
                                "Severidade": inc["severity"],
                                "ML Score": inc["ml_score"],
                                "HITL": "Sim" if inc["hitl_required"] else "Não",
                                "Playbook": inc["playbook_id"] or "—",
                            } for inc in ares["incidents"]],
                            use_container_width=True, hide_index=True,
                        )
                        with st.expander("🔬 Narrativa de cada incidente e correção recomendada"):
                            for inc in ares["incidents"]:
                                st.markdown(
                                    f"**{sev_tag(inc['severity'])} · {inc['incident_id']} — "
                                    f"{inc['asset_name']}**"
                                )
                                st.write(inc["description"])
                                st.caption(
                                    f"Evidência no inventário: {inc['evidence']} · "
                                    f"Correção: {inc['remediation']}"
                                )
                                st.divider()

                        st.subheader("📋 Playbooks gerados para estas vulnerabilidades")
                        for pb in ares["playbooks"]:
                            origem = "🤖 gerado por IA" if pb.get("is_generated") else "📚 biblioteca curada"
                            with st.expander(
                                f"**{pb['name']}** [{pb.get('playbook_id', '—')}] — "
                                f"{label(THREAT_LABELS, pb.get('threat_type'))} · {origem}"
                            ):
                                st.caption(
                                    "Responde a: "
                                    + "; ".join(
                                        f"{v['title']} em {v['asset_name']}"
                                        for v in pb.get("vulnerabilities", [])
                                    )
                                )
                                if pb.get("priority_actions"):
                                    st.write("**⚡ Ações Prioritárias:**")
                                    for pa in pb["priority_actions"]:
                                        st.markdown(f"- 🔴 {pa}")
                                st.write("**📋 Passos:**")
                                for step in pb.get("steps", []):
                                    st.markdown(f"- {step}")
                                if pb.get("estimated_time"):
                                    st.caption(f"⏱️ Tempo estimado: {pb['estimated_time']}")
                                if pb.get("escalation_criteria"):
                                    st.caption(f"⬆️ Escalar quando: {pb['escalation_criteria']}")

                        st.subheader("👥 Impacto nos colaboradores (risco humano)")
                        if ares["affected_users"]:
                            st.dataframe(
                                [{
                                    "Colaborador": u.get("full_name") or u["username"],
                                    "Ativo afetado": u.get("asset_name") or "—",
                                    "Vulnerabilidade": u.get("vulnerability") or "—",
                                    "Novo HRS": u["new_risk_score"],
                                } for u in ares["affected_users"]],
                                use_container_width=True, hide_index=True,
                            )
                            st.caption(
                                "O incidente no ativo sobe o risco humano do seu responsável "
                                "e gera-lhe uma missão dirigida — ver separador **Resultados** para "
                                "a evolução do HRS."
                            )
                        else:
                            st.info(
                                "Nenhum dos ativos afetados tem colaborador associado. "
                                "Associe colaboradores aos ativos (separador **Gamificação →"
                                "Utilizadores**) para que os incidentes gerem risco humano "
                                "e missões dirigidas."
                            )

                        st.subheader("🎮 Missões de formação geradas")
                        st.caption(
                            "Já disponíveis no separador **Gamificação → Missões** e no portal do colaborador."
                        )
                        for sc in ares["training_missions"]:
                            alvo = (
                                f" · 🎯 {sc['target_username']}" if sc.get("target_username") else ""
                            )
                            with st.expander(
                                f"🎯 **{sc.get('title', '—')}** | {sc.get('difficulty', '—')} "
                                f"| ⭐ {sc.get('xp_reward', 0)} XP{alvo}"
                            ):
                                if sc.get("vulnerability"):
                                    st.caption(f"Origem: {sc['vulnerability']} em {sc.get('asset_name', '—')}")
                                st.write(sc.get("description", ""))
                                for qi, q in enumerate(sc.get("questions", [])):
                                    st.write(f"**Q{qi + 1}.** {q['question']}")

                        if ares.get("phishing_campaign"):
                            camp = ares["phishing_campaign"]
                            st.subheader("🎣 Campanha de Phishing Lançada")
                            st.info(
                                f"Campanha **{camp['name']}** lançada para "
                                f"{camp['targets']} colaborador(es) — já disponível nos separadores "
                                "Gamificação e Analytics."
                            )


# ================================================================== #
# TAB 8 — Resultados & Evolução da Gamificação (L5)
# ================================================================== #
if tabs[7].open:
    with tabs[7]:
        import json as _json
        import subprocess
        import sys
        from pathlib import Path as _Path

        st.header("📈 Resultados & Evolução — Gamificação (L5)", help=ajuda("T0") + "\n\n" + ajuda("HRI"))
        st.caption(
            "Resultados calculados em tempo real a partir dos **colaboradores registados** "
            "(HRS, XP, missões, badges e campanhas de phishing). Atualiza sempre que o "
            "separador é aberto ou o botão de atualizar é usado."
        )

        if st.button("🔄 Atualizar resultados", key="res_refresh"):
            st.rerun()

        # As contas do estudo do TFM (UC/TI + extras de teste) não são colaboradores
        # da organização: separam-se para não distorcer o HRS médio nem os gráficos.
        _live_users = api("get", "/api/users")
        _staff, _pop_users = [], set()
        if isinstance(_live_users, list) and _live_users:
            import estudo_tfm
            _staff = [u for u in _live_users if (u.get("role") or "").lower() != "admin"] or _live_users
            _tfm_grupo = {p["handle"]: p["grupo"] for p in estudo_tfm.TODOS}
            _POP_ORG, _POP_UC, _POP_TI, _POP_ALL = (
                "🏢 Colaboradores", "🧪 Estudo TFM — UC", "🧪 Estudo TFM — TI", "Todos",
            )
            _pops = {
                _POP_ORG: [u for u in _staff if u.get("username") not in _tfm_grupo],
                _POP_UC: [u for u in _staff if _tfm_grupo.get(u.get("username")) == "UC"],
                _POP_TI: [u for u in _staff if _tfm_grupo.get(u.get("username")) == "TI"],
                _POP_ALL: _staff,
            }
            _pop = st.radio(
                "População a analisar", list(_pops), horizontal=True, key="analise_populacao",
                format_func=lambda k: f"{k} ({len(_pops[k])})",
                help="Os participantes do Estudo TFM são analisados à parte dos colaboradores da organização.",
            )
            st.caption(
                "Aplica-se às secções **1 a 4**. A secção 0 (linha de base e capturas) "
                "é sempre calculada sobre todos os utilizadores."
            )
            _staff = _pops[_pop]
            _pop_users = {u.get("username") for u in _staff}

        # ============================================================== #
        # 0 · Linha de base (T0) e histórico de medições
        # ============================================================== #
        st.divider()
        st.subheader("0 · Linha de base e histórico de medições")
        st.info(
            "**Momento $T_0$ (Linha de Base / Baseline):** ponto de partida em que todos "
            "os utilizadores iniciam com um Human Risk Score (HRS) padrão de **50.0**."
        )
        _t0c = st.columns([1, 3])
        if _t0c[0].button("📌 Iniciar T0 (HRS = 50.0)", key="t0_start", use_container_width=True):
            def _fixar_t0():
                with st.spinner("A repor o HRS e a gravar a linha de base…"):
                    _t0 = api("post", "/api/snapshots/t0")
                if not (isinstance(_t0, dict) and "utilizadores_repostos" in _t0):
                    return "Não foi possível fixar o T0. " + (api_error(_t0) or "Tente de novo.")
                # A base selecionada no comparador passa a ser o novo T0.
                st.session_state.pop("cmp_base", None)
                notify(
                    f"T0 fixado: HRS de {_t0['utilizadores_repostos']} utilizador(es) reposto em 50.0.",
                    "📌",
                )

            confirmar(
                "Iniciar um novo **T0**?\n\n"
                "O Human Risk Score de **todos** os utilizadores volta a 50.0 e este "
                "momento passa a ser a linha de base das comparações.",
                _fixar_t0, rotulo="Iniciar T0",
            )
        _t0c[1].caption(
            "Repõe o HRS de **todos** os utilizadores em 50.0 e grava esse estado como a "
            "linha de base ativa — a anterior passa a medição. Usar antes de iniciar os testes."
        )
        st.caption(
            "Cada incidente ingerido grava automaticamente uma captura de todas as métricas, "
            "e o primeiro alerta de todos fixa a **linha de base (T0)** antes de o incidente "
            "contar. A série que daí resulta mostra se o ciclo incidente → cenário → missão "
            "está de facto a reduzir o HRS médio e o risco do fator humano."
        )

        _all_snaps = api("get", "/api/snapshots")
        _all_snaps = _all_snaps if isinstance(_all_snaps, list) else []
        _n_auto = sum(1 for s in _all_snaps if s.get("kind") == "auto")

        _show_auto = st.toggle(
            f"Incluir as {_n_auto} capturas automáticas (uma por incidente)",
            key="snap_show_auto",
            help="Desligado, ficam só a linha de base e as medições gravadas à mão — "
                 "útil quando a série por incidente é demasiado densa para ler.",
        ) if _n_auto else True

        _snaps = _all_snaps if _show_auto else [s for s in _all_snaps if s.get("kind") != "auto"]
        _baseline = next((s for s in _snaps if s.get("kind") == "baseline"), None)

        _KIND_ICON = {"baseline": "📌", "medicao": "📈", "auto": "⚙️"}

        if not _all_snaps:
            st.info(
                "Ainda não há capturas. A linha de base é fixada sozinha no primeiro alerta "
                "que entrar no pipeline — submeta um alerta em **SOCHAI Operations** ou corra "
                "um cenário. Para a fixar já, sem gerar incidentes, use a API:"
            )
            st.code(
                'curl -X POST http://127.0.0.1:8000/api/snapshots '
                '-H "Content-Type: application/json" '
                '-d "{\\"label\\":\\"Linha de base\\",\\"kind\\":\\"baseline\\"}"',
                language="bash",
            )
        else:
            _ic = st.columns(4)
            _ic[0].markdown(metric_card("Capturas", len(_all_snaps)), unsafe_allow_html=True)
            _ic[1].markdown(metric_card("Automáticas", _n_auto), unsafe_allow_html=True)
            _ic[2].markdown(metric_card(
                "Linha de base", ((_baseline or {}).get("created_at") or "—")[:10], help=ajuda("T0"),
            ), unsafe_allow_html=True)
            _span = "—"
            if _baseline:
                try:
                    _d0 = pd.to_datetime(_baseline["created_at"])
                    _d1 = pd.to_datetime(_all_snaps[-1]["created_at"])
                    _span = f"{max((_d1 - _d0).days, 0)} d"
                except Exception:  # noqa: BLE001
                    _span = "—"
            _ic[3].markdown(metric_card("Período coberto", _span), unsafe_allow_html=True)
            if not _baseline:
                st.warning(
                    "Nenhuma captura está marcada como linha de base. "
                    "Promova uma em **Gerir capturas**, abaixo."
                )

        # ---- Comparação base vs. alvo ----
        _cmp = None
        if _snaps:
            _ref_opts = ["current"] + [s["snapshot_id"] for s in _snaps]
            _ref_name = {
                s["snapshot_id"]: (
                    f"{_KIND_ICON.get(s.get('kind'), '•')} {s['label']} · "
                    f"{s['created_at'][:16].replace('T', ' ')}"
                )
                for s in _snaps
            }
            _ref_name["current"] = "🔴 Agora (estado ao vivo)"

            _sel1, _sel2 = st.columns(2)
            # keep_valid descarta uma captura entretanto apagada; o setdefault
            # semeia a escolha inicial sem colidir com o valor reposto do snapshot.
            _base_default = _baseline["snapshot_id"] if _baseline else _snaps[0]["snapshot_id"]
            ui_state.keep_valid("cmp_base", _ref_opts[1:])
            st.session_state.setdefault("cmp_base", _base_default)
            _base_ref = _sel1.selectbox(
                "Comparar a partir de (base)", _ref_opts[1:],
                format_func=lambda k: _ref_name.get(k, k), key="cmp_base",
            )
            ui_state.keep_valid("cmp_target", _ref_opts)
            st.session_state.setdefault("cmp_target", "current")
            _target_ref = _sel2.selectbox(
                "Contra (alvo)", _ref_opts,
                format_func=lambda k: _ref_name.get(k, k), key="cmp_target",
            )

            _cmp = api("get", "/api/snapshots/compare",
                       params={"base": _base_ref, "target": _target_ref})

        if isinstance(_cmp, dict) and _cmp.get("metricas"):
            _verd = _cmp["veredito_global"]
            _dhrs = _verd.get("reducao_hrs_medio")
            _idx = _verd.get("indice_eficacia_pct")

            _vc = st.columns(4)
            _vc[0].markdown(metric_card(
                "Δ HRS médio",
                f"{_dhrs:+.1f} pts" if _dhrs is not None else "—",
                "green" if (_dhrs or 0) < 0 else "red" if (_dhrs or 0) > 0 else "",
                help="Variação do HRS médio entre a base e o alvo. Negativo = o risco desceu (bom). "
                     + ajuda("HRS"),
            ), unsafe_allow_html=True)
            _vc[0].caption(
                f"{_verd['reducao_hrs_medio_pct']:+.1f}% face à base"
                if _verd.get("reducao_hrs_medio_pct") is not None else "—"
            )
            _vc[1].markdown(metric_card(
                "Métricas que melhoraram", f"{_verd['melhoraram']}/{_verd['metricas_avaliadas']}", "green"
            ), unsafe_allow_html=True)
            _vc[1].caption("das métricas de cabeçalho")
            _vc[2].markdown(metric_card(
                "Métricas que pioraram", _verd["pioraram"],
                "red" if _verd["pioraram"] else "",
            ), unsafe_allow_html=True)
            _vc[2].caption("exigem seguimento")
            _vc[3].markdown(metric_card(
                "Índice de eficácia", f"{_idx:.0f}%" if _idx is not None else "—",
                "green" if (_idx or 0) >= 60 else "yellow" if (_idx or 0) >= 40 else "red",
                help="Percentagem das métricas de cabeçalho que evoluíram no sentido desejado "
                     "(ex.: HRS a descer, resiliência a subir) entre a base e o alvo.",
            ), unsafe_allow_html=True)
            _vc[3].caption("% de métricas de cabeçalho na direção desejada")

            _VERD_ICON = {"melhorou": "🟢 melhorou", "piorou": "🔴 piorou",
                          "igual": "⚪ igual", "contexto": "🔵 contexto", "sem dados": "— sem dados"}
            _dcmp = pd.DataFrame(_cmp["metricas"])
            _dcmp["Métrica"] = _dcmp["label"]
            _dcmp["Base"] = _dcmp["base"]
            _dcmp["Atual"] = _dcmp["atual"]
            _dcmp["Δ"] = _dcmp["delta"]
            _dcmp["Δ %"] = _dcmp["delta_pct"]
            _dcmp["Leitura"] = _dcmp["veredito"].map(_VERD_ICON).fillna(_dcmp["veredito"])

            for _grupo in _dcmp["grupo"].unique():
                _sub = _dcmp[_dcmp["grupo"] == _grupo]
                st.markdown(f"**{_grupo}**")
                st.dataframe(
                    _sub[["Métrica", "Base", "Atual", "Δ", "Δ %", "unidade", "Leitura"]]
                    .rename(columns={"unidade": "Un."}),
                    use_container_width=True, hide_index=True,
                )

            st.caption(f"ℹ️ {_cmp['nota_metodologica']}")

            # ---- Exportações ----
            def _md_report(cmp_data: dict, snaps: list) -> str:
                _v = cmp_data["veredito_global"]
                _l = [
                    "# SOCHAI — Evolução das métricas",
                    "",
                    f"- **Base:** {cmp_data.get('base_gerado_em') or '—'}",
                    f"- **Alvo:** {cmp_data.get('alvo_gerado_em') or '—'}",
                    f"- **Capturas gravadas:** {len(snaps)}",
                    "",
                    "## Veredito",
                    "",
                    f"- Δ HRS médio: **{_v.get('reducao_hrs_medio')}** pts "
                    f"({_v.get('reducao_hrs_medio_pct')}%)",
                    f"- Métricas de cabeçalho na direção desejada: "
                    f"**{_v.get('melhoraram')}/{_v.get('metricas_avaliadas')}** "
                    f"(índice de eficácia {_v.get('indice_eficacia_pct')}%)",
                    "",
                ]
                _atual = None
                for _r in cmp_data["metricas"]:
                    if _r["grupo"] != _atual:
                        _atual = _r["grupo"]
                        _l += ["", f"## {_atual}", "",
                               "| Métrica | Base | Atual | Δ | Δ % | Leitura |",
                               "|---|---:|---:|---:|---:|---|"]
                    _l.append(
                        f"| {_r['label']} | {_r['base']} | {_r['atual']} | "
                        f"{_r['delta']} | {_r['delta_pct']} | {_r['veredito']} |"
                    )
                _l += ["", "---", "", f"_{cmp_data['nota_metodologica']}_"]
                return "\n".join(_l)

            _ec = st.columns(3)
            _ec[0].download_button(
                "⬇️ Relatório (Markdown)", _md_report(_cmp, _snaps),
                file_name=f"sochai_evolucao_{datetime.now():%Y%m%d_%H%M}.md",
                mime="text/markdown", use_container_width=True,
            )
            _ec[1].download_button(
                "⬇️ Comparação (CSV)",
                _dcmp[["grupo", "label", "base", "atual", "delta", "delta_pct", "unidade", "veredito"]]
                .to_csv(index=False).encode("utf-8-sig"),
                file_name=f"sochai_comparacao_{datetime.now():%Y%m%d_%H%M}.csv",
                mime="text/csv", use_container_width=True,
            )
            # A série exporta sempre tudo, incluindo as automáticas: o filtro acima
            # é de leitura no ecrã, não deve amputar os dados que saem para análise.
            _ec[2].download_button(
                f"⬇️ Série completa ({len(_all_snaps)} capturas, CSV)",
                pd.DataFrame(_all_snaps).to_csv(index=False).encode("utf-8-sig"),
                file_name=f"sochai_capturas_{datetime.now():%Y%m%d_%H%M}.csv",
                mime="text/csv", use_container_width=True,
            )

        # ---- Série temporal das capturas ----
        if _snaps:
            _dsn = pd.DataFrame(_snaps)
            _dsn["Momento"] = pd.to_datetime(_dsn["created_at"], errors="coerce")
            _dsn["Captura"] = _dsn["label"]

            # A linha "Agora" prolonga a série até ao estado ao vivo, para a
            # evolução não parecer parada entre a última captura e o presente.
            _live = api("get", "/api/analytics/summary")
            if isinstance(_live, dict) and _live.get("risco_humano"):
                _lrh = _live.get("risco_humano") or {}
                _lcp = _live.get("comportamento") or {}
                _lfm = _live.get("formacao") or {}
                _dsn = pd.concat([_dsn, pd.DataFrame([{
                    "Captura": "Agora", "kind": "ao vivo",
                    "created_at": datetime.utcnow().isoformat(timespec="seconds"),
                    "hrs_medio": _lrh.get("hrs_medio"),
                    "hri_ponderado": _lrh.get("hri_ponderado_criticidade"),
                    "pct_risco_alto": _lrh.get("pct_risco_alto"),
                    "resilience_rate_pct": _lcp.get("resilience_rate_pct"),
                    "cobertura_formacao_pct": _lfm.get("cobertura_formacao_pct"),
                    "incidentes_total": (_live.get("incidentes") or {}).get("total"),
                    "missoes_concluidas": _lfm.get("missoes_aprovadas"),
                }])], ignore_index=True)
            _dsn["Momento"] = pd.to_datetime(_dsn["created_at"], errors="coerce")

            _SERIES = {
                "hrs_medio": "HRS médio",
                "hri_ponderado": "HRI ponderado",
                "pct_risco_alto": "% em risco alto",
                "resilience_rate_pct": "Resilience rate",
                "cobertura_formacao_pct": "Cobertura de formação",
            }
            _TIPO = {"baseline": "Linha de base", "medicao": "Medição",
                     "auto": "Automática (incidente)", "ao vivo": "Ao vivo"}
            _dsn["Tipo"] = _dsn["kind"].map(_TIPO).fillna(_dsn["kind"])
            _dlong = _dsn.melt(
                id_vars=["Captura", "Momento", "Tipo"],
                value_vars=[k for k in _SERIES if k in _dsn.columns],
                var_name="_k", value_name="Valor",
            ).dropna(subset=["Valor"])

            if not _dlong.empty:
                _dlong["Métrica"] = _dlong["_k"].map(_SERIES)
                st.session_state.setdefault(
                    "snap_series", ["HRS médio", "Resilience rate", "% em risco alto"]
                )
                _pick = st.multiselect(
                    "Séries a mostrar", list(_SERIES.values()), key="snap_series",
                )
                _dplot = _dlong[_dlong["Métrica"].isin(_pick)] if _pick else _dlong
                _line_s = alt.Chart(_dplot).mark_line(point=True).encode(
                    x=alt.X("Momento:T", title="Momento da captura"),
                    y=alt.Y("Valor:Q", scale=alt.Scale(domain=[0, 100]),
                            title="Valor (0–100)"),
                    color=alt.Color("Métrica:N", legend=alt.Legend(orient="top")),
                    tooltip=["Captura", "Tipo", "Métrica", "Valor", "Momento"],
                )
                # Marca o T0 no gráfico: sem esta referência visual não se distingue
                # o ponto de partida do resto da série por incidente.
                _chart_s = _line_s
                if _baseline:
                    _chart_s = alt.Chart(pd.DataFrame(
                        {"m": [pd.to_datetime(_baseline["created_at"])]}
                    )).mark_rule(color="#8899aa", strokeDash=[5, 5]).encode(x="m:T") + _line_s
                st.altair_chart(_chart_s.properties(height=320), use_container_width=True)
                if _baseline:
                    st.caption("A tracejado, o momento da linha de base (T0).")

            with st.expander("🗂️ Gerir capturas"):
                st.dataframe(
                    _dsn[["Captura", "Tipo", "Momento", "hrs_medio", "hri_ponderado",
                          "pct_risco_alto", "resilience_rate_pct", "cobertura_formacao_pct",
                          "incidentes_total", "missoes_concluidas"]]
                    .rename(columns={
                        "hrs_medio": "HRS médio", "hri_ponderado": "HRI",
                        "pct_risco_alto": "% risco alto", "resilience_rate_pct": "Resiliência",
                        "cobertura_formacao_pct": "Cobertura form.",
                        "incidentes_total": "Incidentes", "missoes_concluidas": "Missões",
                    }),
                    use_container_width=True, hide_index=True,
                )

                # Cada linha custa três widgets; com uma captura por incidente a
                # lista cresce depressa, por isso só as mais recentes ganham botões.
                _MANAGE_MAX = 20
                _manage = _snaps[-_MANAGE_MAX:][::-1]
                if len(_snaps) > _MANAGE_MAX:
                    st.caption(
                        f"A tabela mostra as {len(_snaps)} capturas; abaixo, as "
                        f"{_MANAGE_MAX} mais recentes com ações."
                    )
                for _s in _manage:
                    _r = st.columns([3, 1, 1])
                    _r[0].markdown(
                        f"{_KIND_ICON.get(_s.get('kind'), '•')} **{_s['label']}** · "
                        f"`{_s['snapshot_id']}` · {_s['created_at'][:16].replace('T', ' ')}"
                        + (f" · incidente `{_s['trigger_ref']}`" if _s.get("trigger_ref") else "")
                        + (f"\n\n> {_s['notes']}" if _s.get("notes") else "")
                    )
                    if _s["kind"] != "baseline" and _r[1].button(
                        "📌 Definir base", key=f"snap_base_{_s['snapshot_id']}",
                        use_container_width=True,
                    ):
                        _res = api("put", f"/api/snapshots/{_s['snapshot_id']}", json={"kind": "baseline"})
                        if api_error(_res):
                            st.error(f"Não foi possível definir a base: {api_error(_res)}")
                        else:
                            notify(f"«{_s['label']}» é agora a linha de base.", "📌")
                            st.rerun()
                    if _r[2].button("🗑️ Apagar", key=f"snap_del_{_s['snapshot_id']}",
                                    use_container_width=True):
                        confirmar(
                            f"Apagar a captura **{_s['label']}** "
                            f"({_s['created_at'][:16].replace('T', ' ')})?",
                            acao_api("delete", f"/api/snapshots/{_s['snapshot_id']}",
                                     f"Captura «{_s['label']}» apagada.", "🗑️"),
                        )

        _live_camps = api("get", "/api/phishing/campaigns")

        st.divider()
        if not isinstance(_live_users, list) or not _live_users:
            st.warning("Sem colaboradores para analisar (API offline ou sem utilizadores registados).")
        elif not _staff:
            st.info(f"Não há utilizadores na população «{_pop}».")
        else:
            _dfu = pd.DataFrame([{
                "Colaborador": u.get("full_name") or u.get("username"),
                "Utilizador": u.get("username"),
                "Departamento": u.get("department") or "—",
                "HRS": float(u.get("risk_score") or 0),
                "XP": int(u.get("xp_points") or 0),
                "Nível": int(u.get("level") or 1),
                "Missões feitas": int(u.get("total_missions") or 0),
                "Missões aprovadas": int(u.get("missions_completed") or 0),
                "Badges": len(u.get("badges") or []),
            } for u in _staff])

            _dfu["Banda"] = _dfu["HRS"].map(risco.banda)
            _avg = _dfu["HRS"].mean()

            st.subheader("1 · Visão geral dos colaboradores")
            _kc = st.columns(5)
            _kc[0].markdown(metric_card("Colaboradores", len(_dfu)), unsafe_allow_html=True)
            _kc[1].markdown(metric_card(
                "HRS médio", f"{_avg:.1f} · {risco.nivel(_avg)}",
                risco.CORES_CSS[risco.nivel(_avg)], help=ajuda("HRS"),
            ), unsafe_allow_html=True)
            _kc[2].markdown(metric_card(f"HRS ≥ {risco.BAND_HIGH:.0f} (Alto)",
                                        int((_dfu["HRS"] >= risco.BAND_HIGH).sum()), "red",
                                        help="Número de colaboradores em risco alto. No T0 são todos."),
                            unsafe_allow_html=True)
            _kc[3].markdown(metric_card("XP total", int(_dfu["XP"].sum())), unsafe_allow_html=True)
            _kc[4].markdown(metric_card(
                "Com formação", f"{int((_dfu['Missões aprovadas'] > 0).sum())}/{len(_dfu)}",
                help="Colaboradores com pelo menos uma missão aprovada (70% ou mais de respostas certas).",
            ), unsafe_allow_html=True)

            _order = _dfu.sort_values("HRS", ascending=False)["Colaborador"].tolist()
            st.altair_chart(
                alt.Chart(_dfu).mark_bar().encode(
                    y=alt.Y("Colaborador:N", sort=_order, title=None),
                    x=alt.X("HRS:Q", scale=alt.Scale(domain=[0, 100]), title="Human Risk Score"),
                    color=alt.Color("Banda:N", scale=alt.Scale(
                        domain=risco.BANDAS_ORDEM,
                        range=["#2fd07a", "#f5c451", "#ff5d6c"],
                    ), legend=alt.Legend(orient="top")),
                    tooltip=["Colaborador", "Departamento", "HRS", "XP", "Nível"],
                ),
                use_container_width=True,
            )
            st.dataframe(
                _dfu.drop(columns=["Utilizador", "Banda"]).sort_values("HRS", ascending=False),
                use_container_width=True, hide_index=True,
            )

            st.divider()
            st.subheader("2 · Desempenho por nível e competência")
            st.caption(
                "Cada nível reflete a competência acumulada (XP). Compara o HRS médio, "
                "a taxa de aprovação em missões e o número de colaboradores em cada nível."
            )
            _den_lv = _dfu["Missões feitas"].astype(float)
            _dfu["Taxa aprovação (%)"] = (
                _dfu["Missões aprovadas"].astype(float) / _den_lv.where(_den_lv > 0) * 100
            ).round(0)
            _dlv = _dfu.groupby("Nível").agg(
                Colaboradores=("Colaborador", "count"),
                HRS_médio=("HRS", "mean"),
                XP_médio=("XP", "mean"),
                **{"Taxa aprovação (%)": ("Taxa aprovação (%)", "mean")},
            ).reset_index().round(1).sort_values("Nível")
            _lv1, _lv2 = st.columns(2)
            with _lv1:
                st.altair_chart(
                    alt.Chart(_dlv).mark_bar().encode(
                        x=alt.X("Nível:O", title="Nível"),
                        y=alt.Y("HRS_médio:Q", scale=alt.Scale(domain=[0, 100]), title="HRS médio"),
                        tooltip=["Nível", "Colaboradores", "HRS_médio"],
                    ),
                    use_container_width=True,
                )
            with _lv2:
                st.altair_chart(
                    alt.Chart(_dlv).mark_bar(color="#3aa0ff").encode(
                        x=alt.X("Nível:O", title="Nível"),
                        y=alt.Y("Taxa aprovação (%):Q", scale=alt.Scale(domain=[0, 100])),
                        tooltip=["Nível", "Colaboradores", "Taxa aprovação (%)"],
                    ),
                    use_container_width=True,
                )
            st.dataframe(_dlv, use_container_width=True, hide_index=True)

            st.divider()
            st.subheader("2b · Evolução do HRS dos colaboradores")
            _hist = api("get", "/api/gamification/history")
            if isinstance(_hist, list):
                _hist = [h for h in _hist if h.get("username") in _pop_users]
            if isinstance(_hist, list) and _hist:
                _dh = pd.DataFrame(_hist)
                _dh["created_at"] = pd.to_datetime(_dh["created_at"], errors="coerce")
                _names_h = dict(zip(_dfu["Utilizador"], _dfu["Colaborador"]))
                _dh["Colaborador"] = _dh["username"].map(_names_h).fillna(_dh["username"])
                _dh = _dh.sort_values(["user_id", "created_at"])
                _dh["Passo"] = _dh.groupby("user_id").cumcount() + 1
                _EV = {"mission": "Missão", "phishing_sim": "Simulação phishing", "phishing_report": "Reporte phishing"}
                _dh["Evento"] = _dh["event_type"].map(_EV).fillna(_dh["event_type"])

                _people = sorted(_dh["Colaborador"].unique().tolist())
                _sel = st.multiselect(
                    "Colaboradores a mostrar", _people, default=_people[: min(6, len(_people))],
                )
                _dhs = _dh[_dh["Colaborador"].isin(_sel)] if _sel else _dh

                _rule_h = alt.Chart(pd.DataFrame({"y": [20, 50]})).mark_rule(
                    strokeDash=[4, 4], color="#8899aa"
                ).encode(y="y:Q")
                _line_h = alt.Chart(_dhs).mark_line(point=True).encode(
                    x=alt.X("Passo:O", title="Evento (ordem cronológica)"),
                    y=alt.Y("risk_score:Q", scale=alt.Scale(domain=[0, 100]), title="Human Risk Score"),
                    color=alt.Color("Colaborador:N", legend=alt.Legend(orient="top")),
                    tooltip=["Colaborador", "Passo", "Evento", "detail", "risk_score", "risk_delta"],
                )
                st.altair_chart(_rule_h + _line_h, use_container_width=True)

                st.dataframe(
                    _dh[["Colaborador", "Evento", "detail", "difficulty", "risk_score", "risk_delta", "created_at"]]
                    .rename(columns={"detail": "Detalhe", "difficulty": "Dificuldade",
                                      "risk_score": "HRS", "risk_delta": "Δ HRS", "created_at": "Data/Hora"})
                    .sort_values("Data/Hora", ascending=False),
                    use_container_width=True, hide_index=True,
                )
            else:
                st.info(
                    "Ainda não há histórico de eventos de risco. O histórico começa a partir de agora "
                    "— missões, simulações de phishing e reportes futuros vão aparecer aqui."
                )

            st.divider()
            st.subheader("3 · Risco e formação por departamento")
            _dd = _dfu.groupby("Departamento").agg(
                Colaboradores=("Colaborador", "count"),
                HRS_médio=("HRS", "mean"),
                XP_médio=("XP", "mean"),
                Missões_aprovadas=("Missões aprovadas", "sum"),
            ).reset_index().round(1)
            st.altair_chart(
                alt.Chart(_dd).mark_bar().encode(
                    x=alt.X("Departamento:N", title=None),
                    y=alt.Y("HRS_médio:Q", scale=alt.Scale(domain=[0, 100]), title="HRS médio"),
                    tooltip=["Departamento", "Colaboradores", "HRS_médio", "XP_médio", "Missões_aprovadas"],
                ),
                use_container_width=True,
            )

            st.divider()
            st.subheader("4 · Campanhas de phishing — resultado por colaborador")
            _rows_ph = []
            if isinstance(_live_camps, list):
                for _c in _live_camps:
                    _det = api("get", f"/api/phishing/campaigns/{_c['campaign_id']}")
                    for _t in (_det.get("targets") or []) if isinstance(_det, dict) else []:
                        if _t["username"] not in _pop_users:
                            continue
                        _rows_ph.append({
                            "Campanha": _c["name"],
                            "Utilizador": _t["username"],
                            "Desfecho": _t["outcome"],
                            "Tempo (s)": _t.get("time_to_action_seconds"),
                        })
            if _rows_ph:
                _dph = pd.DataFrame(_rows_ph)
                _names = dict(zip(_dfu["Utilizador"], _dfu["Colaborador"]))
                _dph["Colaborador"] = _dph["Utilizador"].map(_names).fillna(_dph["Utilizador"])
                _pv = _dph.pivot_table(
                    index="Colaborador", columns="Desfecho", values="Campanha",
                    aggfunc="count", fill_value=0,
                ).reset_index()
                for _o in ("reported", "ignored", "clicked"):
                    if _o not in _pv:
                        _pv[_o] = 0
                _den_pv = (_pv["reported"] + _pv["clicked"]).astype(float)
                _pv["Resiliência (%)"] = (
                    _pv["reported"].astype(float) / _den_pv.where(_den_pv > 0) * 100
                ).round(0)
                st.dataframe(
                    _pv.rename(columns={"reported": "Reportou", "ignored": "Ignorou", "clicked": "Clicou"}),
                    use_container_width=True, hide_index=True,
                )
                _tc = _dph["Desfecho"].value_counts()
                _den = _tc.get("reported", 0) + _tc.get("clicked", 0)
                _oc = st.columns(3)
                _oc[0].markdown(metric_card("Cliques", int(_tc.get("clicked", 0)), "red"), unsafe_allow_html=True)
                _oc[1].markdown(metric_card("Reportes", int(_tc.get("reported", 0)), "green"), unsafe_allow_html=True)
                _oc[2].markdown(metric_card(
                    "Resiliência global",
                    f"{_tc.get('reported', 0) / _den * 100:.0f}%" if _den else "—",
                ), unsafe_allow_html=True)
            else:
                st.info("Ainda não há campanhas de phishing com alvos. Lance uma no separador Gamificação.")


# ================================================================== #
# TAB 9 — Estudo TFM: sessão cronometrada UC vs TI (T0/T1)
# ================================================================== #
if tabs[8].open:
    with tabs[8]:
        def _estudo_get(path: str):
            """GET sem cache: o cronómetro e o estado da sessão têm de ser sempre os atuais."""
            try:
                r = requests.get(f"{API_BASE}{path}", timeout=10)
                return r.json() if r.status_code < 300 else {"error": _api_error(r)}
            except requests.exceptions.ConnectionError:
                return {"error": _MSG_OFFLINE}
            except Exception as e:
                return {"error": f"Erro inesperado ao contactar o servidor: {e}"}

        _EST_ICON = {"sem_cenario": "⚪", "preparado": "🟡", "em_curso": "🔵", "respondido": "🟢", "expirado": "🔴",
                     "concluido": "✅"}
        _EST_TXT = {"sem_cenario": "por preparar", "preparado": "pronto", "em_curso": "em curso",
                    "respondido": "respondido", "expirado": "tempo esgotado", "concluido": "concluído"}

        @st.fragment(run_every=1)
        def _estudo_jogo(pid: str, ronda: int = 1):
            """Ecrã do participante: alerta, cronómetro de 90 s e opções. Só mostra o cenário
            público — a resposta correta nunca sai do servidor antes de fechar."""
            est = _estudo_get(f"/api/estudo/cenarios/{pid}?ronda={ronda}")
            if est.get("estado") != "em_curso":
                st.rerun()          # tempo esgotado ou respondido noutro separador
                return
            total = est.get("timer_segundos", 90)
            restante = est.get("restante_s") or 0.0
            st.progress(min(1.0, restante / total), text=f"⏱️ {restante:0.0f} s restantes")
            cen = est["cenario"]
            st.markdown(f"**Cenário.** {cen['cenario']}")
            st.error(cen["alerta_soc"])
            st.markdown(f"### {cen['pergunta']}")
            letra = st.radio(
                "Opção", options=list(cen["opcoes"]), index=None,
                format_func=lambda l: f"{l}) {cen['opcoes'][l]}", key=f"est_opt_{pid}_{ronda}",
                label_visibility="collapsed",
            )
            if st.button("✅ Submeter resposta", key=f"est_sub_{pid}_{ronda}", type="primary", disabled=letra is None):
                res = api("post", f"/api/estudo/cenarios/{pid}/responder", params={"ronda": ronda},
                          json={"opcao": letra})
                if isinstance(res, dict) and res.get("error"):
                    st.error(res["error"])
                else:
                    st.rerun()

        st.header("Comparação de Desempenho: Utilizadores Comuns vs. Estudantes de TI")
        st.caption(
            "30 participantes (15 UC + 15 TI). Cada um recebe **5 cenários** gerados por IA em JSON a partir do "
            "seu ativo e vulnerabilidade, com **90 s** para responder a cada um. O servidor regista T0 (alerta mostrado) "
            "e T1 (resposta) e calcula o tempo de reação — o cliente não é de confiança."
        )

        _parts = api("get", "/api/estudo/participantes")
        if not isinstance(_parts, list):
            st.error(f"Não foi possível ler os participantes: {_parts.get('error') if isinstance(_parts, dict) else _parts}")
        else:
            _por_carregar = [p for p in _parts if not p["carregado"]]
            if _por_carregar:
                st.warning(f"{len(_por_carregar)} participante(s) ainda não estão carregados na plataforma.")
                if st.button("📥 Carregar os 30 participantes (ativos + utilizadores)", key="est_seed", type="primary"):
                    with st.spinner("A carregar os 30 participantes…"):
                        _sr = api("post", "/api/estudo/seed", timeout=30)
                    if isinstance(_sr, dict) and "participantes" in _sr:
                        notify(
                            f"{_sr['ativos_criados']} ativo(s) e {_sr['utilizadores_criados']} utilizador(es) criados."
                        )
                        for _c in _sr.get("conflitos", []):
                            notify(
                                f"{_c['participante']}: «{_c['username']}» já existia, associado a "
                                f"«{_c['ja_associado_a']}» — mantido.",
                                "⚠️",
                            )
                        st.rerun()
                    else:
                        st.error(
                            "Não foi possível carregar os participantes: "
                            + (api_error(_sr) or "resposta inesperada do servidor.")
                        )

            est_tabs = st.tabs(["▶️ Sessão", "📋 Resultados", "📊 UC vs TI"], key="est_tabs_sel", on_change="rerun")

            # ---------------------------------------------------------- #
            # Sessão
            # ---------------------------------------------------------- #
            if est_tabs[0].open:
                with est_tabs[0]:
                    _c1, _c2 = st.columns([1, 2])
                    _grp = _c1.radio("Grupo", ["UC", "TI"], horizontal=True, key="est_grupo",
                                     format_func=lambda g: {"UC": "UC · Utilizadores Comuns", "TI": "TI · Estudantes"}[g])
                    _lista = [p for p in _parts if p["grupo"] == _grp]
                    _sel = _c2.selectbox(
                        "Participante", _lista, key=f"est_part_{_grp}",
                        format_func=lambda p: (f"{_EST_ICON.get(p['estado'], '⚪')} {p['id']} · {p['handle']} · {p['perfil']}"
                                               f" · {p.get('rondas_concluidas', 0)}/{p.get('total_rondas', 5)}"
                                               f" · {_EST_TXT.get(p['estado'], p['estado'])}"),
                    )
                    if _sel and not _sel["carregado"]:
                        st.info("Carregue primeiro os participantes (botão acima).")
                    elif _sel:
                        _pid = _sel["id"]
                        # Ronda 0 = cenário de prática (template fixo, fora da análise e sem XP/HRS).
                        _ronda = st.radio(
                            "Cenário", list(range(0, _sel.get("total_rondas", 5) + 1)), horizontal=True,
                            index=_sel.get("ronda_atual", 1), key=f"est_ronda_{_pid}",
                            format_func=lambda n: "🧪 Prática" if n == 0 else f"{n}/{_sel.get('total_rondas', 5)}",
                        )
                        if _ronda == 0:
                            st.caption("🧪 Cenário de prática: igual para todo o grupo, não conta para os resultados "
                                       "nem dá XP. A ronda 1 só pode ser preparada depois de fechada a prática.")
                        _est = _estudo_get(f"/api/estudo/cenarios/{_pid}?ronda={_ronda}")
                        _estado = _est.get("estado", "sem_cenario")

                        with st.expander("🗂️ Ficha do participante (apenas operador — não mostrar)"):
                            st.write(f"**Ativo:** {_sel['ativo']} ({_sel['ip']})")
                            st.write(f"**Vulnerabilidade:** {_sel['vulnerabilidade']}")
                            st.write(f"**Tipo de incidente:** {_sel['incidente']}")

                        if _estado == "sem_cenario":
                            _llm = _ronda != 0 and st.checkbox(
                                "Gerar com IA (Claude); sem chave/crédito só a ronda 1 usa template", value=True, key="est_llm")
                            if st.button("⚙️ Preparar cenário", key=f"est_prep_{_pid}_{_ronda}", type="primary"):
                                with st.spinner("A gerar cenário..."):
                                    _r = api("post", f"/api/estudo/cenarios/{_pid}/preparar",
                                             params={"usar_llm": _llm, "ronda": _ronda}, timeout=90)
                                if isinstance(_r, dict) and _r.get("error"):
                                    st.error(_r["error"])
                                else:
                                    st.rerun()

                        elif _estado == "preparado":
                            st.success(f"Cenário pronto ({_est.get('fonte')}). O cronómetro só começa ao clicar em iniciar.")
                            if _est.get("aviso"):
                                st.caption(f"ℹ️ {_est['aviso']}")
                            _b1, _b2 = st.columns(2)
                            if _b1.button("▶️ Mostrar alerta e iniciar (T0)", key=f"est_ini_{_pid}_{_ronda}", type="primary",
                                          use_container_width=True):
                                _r = api("post", f"/api/estudo/cenarios/{_pid}/iniciar", params={"ronda": _ronda})
                                if isinstance(_r, dict) and _r.get("error"):
                                    st.error(_r["error"])
                                else:
                                    st.rerun()
                            if _ronda != 0 and _b2.button("🔄 Gerar outro cenário", key=f"est_regen_{_pid}_{_ronda}",
                                                          use_container_width=True):
                                with st.spinner("A gerar outro cenário..."):
                                    _r = api("post", f"/api/estudo/cenarios/{_pid}/preparar",
                                             params={"regenerar": True, "ronda": _ronda}, timeout=90)
                                if api_error(_r):
                                    st.error(f"Não foi possível gerar outro cenário: {api_error(_r)}")
                                else:
                                    notify("Novo cenário gerado.", "🔄")
                                    st.rerun()

                        elif _estado == "em_curso":
                            _estudo_jogo(_pid, _ronda)

                        else:   # respondido | expirado
                            _ok = _est.get("sucesso") == 1
                            if _estado == "expirado":
                                st.error("⏰ Tempo esgotado." if _ronda == 0 else "⏰ Tempo esgotado — conta como não acertou.")
                            elif _ok:
                                st.success("✅ Correto! (prática — não conta)" if _ronda == 0
                                           else f"✅ Correto! +{_est.get('xp_ganho', 0)} XP")
                            else:
                                st.error("❌ Resposta incorreta.")
                            _m = st.columns(3)
                            _m[0].markdown(metric_card("Tempo de reação", f"{_est.get('tempo_reacao_s', 0):.2f} s"), unsafe_allow_html=True)
                            _m[1].markdown(metric_card("Opção", _est.get("opcao") or "—"), unsafe_allow_html=True)
                            _m[2].markdown(metric_card("Correta", _est.get("opcao_correta") or "—", "green"), unsafe_allow_html=True)
                            _cen = _est.get("cenario", {})
                            if _cen:
                                st.markdown(f"**Cenário.** {_cen['cenario']}")
                                st.error(_cen["alerta_soc"])
                                st.markdown(f"**{_cen['pergunta']}**")
                                for _l, _t in _cen["opcoes"].items():
                                    st.write(("✅ " if _l == _est.get("opcao_correta") else "▫️ ") + f"**{_l})** {_t}")
                            st.info(f"**Debriefing:** {_est.get('justificacao_resposta', '')}")
                            with st.expander("⚠️ Repetir este cenário (apaga a telemetria da ronda)"):
                                if st.button("🗑️ Reiniciar", key=f"est_rst_{_pid}_{_ronda}"):
                                    confirmar(
                                        f"Reiniciar o cenário **{_ronda}** de **{_pid}**?\n\n"
                                        "A resposta e o tempo de reação já registados nesta ronda são apagados.",
                                        acao_api("post", f"/api/estudo/cenarios/{_pid}/reiniciar",
                                                 f"{_pid}: cenário {_ronda} reiniciado.", "🗑️",
                                                 params={"ronda": _ronda}),
                                        rotulo="Reiniciar",
                                    )

            # ---------------------------------------------------------- #
            # Resultados (formato das fichas Resultados_SOC_Gamificado_*)
            # ---------------------------------------------------------- #
            if est_tabs[1].open:
                with est_tabs[1]:
                    import estudo_tfm

                    if st.button("🔄 Atualizar", key="est_res_refresh"):
                        st.rerun()
                    st.caption(
                        "Uma linha por participante, uma coluna por ronda: ✅ acertou · ❌ falhou · "
                        f"⏰ expirou ({estudo_tfm.TIMER_SEGUNDOS} s) · ⏳ em curso · · por preparar. "
                        "Acertos e tempo médio contam só as rondas fechadas (respondidas ou expiradas)."
                    )
                    for _g, _nome in (("UC", "Grupo A — Utilizadores Comuns"), ("TI", "Grupo B — Estudantes de TI")):
                        st.subheader(_nome)
                        _rows = _estudo_get(f"/api/estudo/resultados?grupo={_g}")
                        if isinstance(_rows, list) and _rows:
                            _raw = pd.DataFrame(_rows)
                            _fechado = _raw["estado"].isin(("respondido", "expirado"))

                            # ---- Matriz participante × ronda (vista principal) ---- #
                            def _celula(r):
                                if r["estado"] == "expirado":
                                    return f"⏰ {r['tempo_reacao_s']:.0f} s" if pd.notna(r["tempo_reacao_s"]) else "⏰"
                                if r["estado"] == "respondido":
                                    _t = f" {r['tempo_reacao_s']:.1f} s" if pd.notna(r["tempo_reacao_s"]) else ""
                                    return ("✅" if r["acertou"] == 1 else "❌") + _t
                                if r["estado"] == "sem_cenario":
                                    return "·"
                                return "⏳"

                            _m = _raw.assign(_cel=_raw.apply(_celula, axis=1)).pivot(
                                index="id", columns="ronda", values="_cel")
                            _m.columns = [f"R{c}" for c in _m.columns]
                            _fech = _raw[_fechado]
                            _agg = _fech.groupby("id").agg(
                                _n=("acertou", "size"), _ok=("acertou", "sum"), _t=("tempo_reacao_s", "mean"))
                            _perfil = _raw.groupby("id")["perfil_area"].first()
                            _mat = pd.concat([_perfil.rename("Perfil / Área"), _m], axis=1)
                            _mat["Acertos"] = [
                                f"{int(_agg.at[i, '_ok'])}/{int(_agg.at[i, '_n'])}" if i in _agg.index else "—"
                                for i in _mat.index
                            ]
                            _mat["Taxa de acerto"] = [
                                _agg.at[i, "_ok"] / _agg.at[i, "_n"] if i in _agg.index else None for i in _mat.index
                            ]
                            _mat["Tempo médio"] = [_agg.at[i, "_t"] if i in _agg.index else None for i in _mat.index]
                            _mat = _mat.reset_index().rename(columns={"id": "ID"})
                            st.dataframe(
                                _mat, use_container_width=True, hide_index=True,
                                column_config={
                                    "Taxa de acerto": st.column_config.ProgressColumn(
                                        "Taxa de acerto", min_value=0.0, max_value=1.0, format="percent"),
                                    "Tempo médio": st.column_config.NumberColumn(
                                        "Tempo médio", format="%.1f s",
                                        help="Média do tempo de reação nas rondas fechadas (unidade de análise "
                                             "para o Mann-Whitney U)."),
                                },
                            )

                            # ---- Dados completos (auditoria), já formatados ---- #
                            with st.expander(f"🗂️ Dados completos — {len(_raw)} linhas"):
                                _df = _raw.copy()
                                _df["acertou"] = [
                                    "⏰" if e == "expirado" else ("✅" if a == 1 else "❌") if f else "—"
                                    for e, a, f in zip(_df["estado"], _df["acertou"], _fechado)
                                ]
                                for _c in ("t0", "t1"):
                                    _df[_c] = pd.to_datetime(_df[_c], errors="coerce").dt.strftime("%H:%M:%S")
                                _cols = ["id", "cenario_id", "nome", "perfil_area", "ativo", "vulnerabilidade",
                                         "incidente", "t0", "t1", "tempo_reacao_s", "opcao", "acertou", "estado"]
                                if _df["nome"].isna().all():
                                    _cols.remove("nome")  # a API é anónima por omissão: coluna sempre vazia
                                st.dataframe(
                                    _df[_cols], use_container_width=True, hide_index=True,
                                    column_config={
                                        "id": "ID", "cenario_id": "Cenário", "nome": "Nome/Iniciais",
                                        "perfil_area": "Perfil / Área", "ativo": "Ativo Associado",
                                        "vulnerabilidade": "Vulnerabilidade Crítica", "incidente": "Tipo de Incidente",
                                        "t0": st.column_config.TextColumn("T0", help="Hora de apresentação do cenário"),
                                        "t1": st.column_config.TextColumn("T1", help="Hora da resposta"),
                                        "tempo_reacao_s": st.column_config.ProgressColumn(
                                            "Tempo de Reação", min_value=0.0,
                                            max_value=float(estudo_tfm.TIMER_SEGUNDOS), format="%.1f s"),
                                        "opcao": "Opção",
                                        "acertou": st.column_config.TextColumn(
                                            "Acertou?", help="✅ sim · ❌ não · ⏰ expirou (conta como não) · — por fechar"),
                                        "estado": "Estado",
                                    },
                                )
                            try:
                                _csv = requests.get(f"{API_BASE}/api/estudo/resultados.csv?grupo={_g}", timeout=10).content
                                st.download_button(
                                    f"⬇️ Resultados_SOC_Gamificado_{_g}.csv", _csv,
                                    file_name=f"Resultados_SOC_Gamificado_{_g}.csv", mime="text/csv",
                                    key=f"est_dl_{_g}",
                                )
                            except Exception as _e:
                                st.caption(f"CSV indisponível: {_e}")
                        else:
                            st.info("Sem dados.")

            # ---------------------------------------------------------- #
            # Comparação UC vs TI
            # ---------------------------------------------------------- #
            if est_tabs[2].open:
                with est_tabs[2]:
                    _rs = _estudo_get("/api/estudo/resumo")
                    if isinstance(_rs, dict) and "UC" in _rs:
                        _cols = st.columns(2)
                        for _col, _g in zip(_cols, ("UC", "TI")):
                            _d = _rs[_g]
                            with _col:
                                st.subheader(_d["grupo"])
                                st.caption(f"{_d['respondidos']}/{_d.get('cenarios_esperados', _d['amostra'])} cenários concluídos "
                                           f"· {_d['expirados']} expirada(s)")
                                _k = st.columns(2)
                                _k[0].markdown(metric_card("Taxa de acerto", fmt_pct(_d["taxa_acerto_pct"])), unsafe_allow_html=True)
                                _k[1].markdown(metric_card(
                                    "Tempo médio",
                                    "—" if _d["tempo_medio_s"] is None else f"{_d['tempo_medio_s']:.1f} s",
                                ), unsafe_allow_html=True)
                                st.caption(
                                    f"Mediana: {_d['tempo_mediana_s'] if _d['tempo_mediana_s'] is not None else '—'} s · "
                                    f"Desvio-padrão: {_d['tempo_desvio_s'] if _d['tempo_desvio_s'] is not None else '—'} s"
                                )
                        st.caption(
                            "Com N=15 por grupo (5 cenários cada, medidas repetidas), a comparação inferencial deve usar testes não paramétricos "
                            "sobre a média por participante "
                            "(ex.: Mann-Whitney U sobre o tempo de reação) — exporte o CSV com `decimal=.` "
                            "(`/api/estudo/resultados.csv?decimal=.`) para análise em Python/R."
                        )
                    else:
                        st.info("Sem dados.")



# ================================================================== #
# TAB 10 — Administração: acessos ao portal (saiu da barra lateral)
# ================================================================== #
if tabs[9].open:
    with tabs[9]:
        st.header("👥 Acessos ao portal")
        st.caption(
            "Contas de início de sessão na plataforma. As contas de colaborador ligadas a um "
            "perfil de gamificação só conseguem jogar e reportar como esse utilizador."
        )
        with st.container(width=960):
            existing = auth.list_users()
            soc_users = api("get", "/api/users")
            soc_users = soc_users if isinstance(soc_users, list) else []
            soc_by_id = {u["id"]: u for u in soc_users}

            st.caption("Contas atuais:")
            for uname, meta in existing.items():
                linked = soc_by_id.get(meta.get("user_id"))
                tag = f" → perfil: **{linked['full_name']}**" if linked else ""
                cols = st.columns([3, 1])
                cols[0].write(f"`{uname}` — {meta['name']} ({label(ACCESS_LABELS, meta['role'])}){tag}")
                if uname != user["username"] and cols[1].button(
                    "🗑️", key=f"del_{uname}", help=f"Apagar o acesso «{uname}»"
                ):
                    def _apagar_conta(_u=uname):
                        auth.delete_user(_u)
                        notify(f"Acesso «{_u}» apagado.", "🗑️")

                    confirmar(
                        f"Apagar o acesso **{uname}** ({meta['name']})?\n\n"
                        "Esta pessoa deixa de conseguir iniciar sessão.",
                        _apagar_conta,
                    )

            st.divider()
            st.caption(
                "Cada conta ligada a um perfil só consegue jogar/reportar como "
                "esse utilizador — nunca em nome de outro."
            )
            pending = [u for u in soc_users if u["id"] not in auth.linked_user_ids()]
            if pending:
                st.write(f"**{len(pending)}** utilizador(es) sem acesso ao portal.")
                if st.button("🚀 Criar acessos para todos", use_container_width=True):
                    created = auth.provision_bulk(soc_users, role="colaborador")
                    st.session_state["_new_portal_accounts"] = created
                    st.rerun()
            else:
                st.success("Todos os utilizadores já têm acesso ao portal.")

            new_accs = st.session_state.pop("_new_portal_accounts", None)
            if new_accs:
                st.warning("⚠️ Anote estas credenciais agora — não voltam a ser mostradas:")
                st.dataframe(
                    [{"Utilizador": a["username"], "Nome": a["name"], "Palavra-passe": a["password"]} for a in new_accs],
                    use_container_width=True, hide_index=True,
                )

            st.divider()
            with st.form("new_access_form"):
                st.caption("Criar acesso manual")
                link_options = ["— nenhum (conta avulsa) —"] + [
                    f"{u['full_name']} ({u['username']})" for u in soc_users if u["id"] not in auth.linked_user_ids()
                ]
                na_link = st.selectbox("Associar a utilizador", link_options)
                na_user = st.text_input("Utilizador (login) *", placeholder="ex.: mferreira")
                na_name = st.text_input("Nome", placeholder="ex.: Maria Ferreira")
                na_role = st.selectbox("Nível de acesso", ["colaborador", "staff"],
                                       format_func=lambda r: label(ACCESS_LABELS, r))
                na_pw = st.text_input("Palavra-passe *", type="password",
                                      help="Mínimo de 8 caracteres.")
                if st.form_submit_button("Criar acesso", use_container_width=True) and mostrar_erros([
                    obrigatorio("Utilizador (login)", na_user),
                    validar_username("Utilizador (login)", na_user),
                    obrigatorio("Palavra-passe", na_pw),
                    "**Palavra-passe**: tem de ter pelo menos 8 caracteres."
                    if na_pw and len(na_pw) < 8 else None,
                    f"**Utilizador (login)**: «{na_user.strip()}» já existe."
                    if na_user.strip() in existing else None,
                ]):
                    try:
                        na_uid = None
                        if na_link != link_options[0]:
                            na_uid = [u for u in soc_users if u["id"] not in auth.linked_user_ids()][
                                link_options.index(na_link) - 1
                            ]["id"]
                        auth.add_user(na_user, na_pw, na_role, na_name, user_id=na_uid)
                    except ValueError as e:
                        st.error(str(e))
                    else:
                        # rerun para a nova conta aparecer já na lista acima
                        notify(f"Acesso «{na_user.strip()}» criado.")
                        st.rerun()


# ================================================================== #
# TAB 11 — Administração: ensaios de cenários (saiu da barra lateral)
# ================================================================== #
if tabs[10].open:
    with tabs[10]:
        st.header("♻️ Ensaios de cenários")
        with st.container(width=960):
            def _drop_run_results():
                for _k in ui_state.RESULT_KEYS:
                    st.session_state.pop(_k, None)

            st.caption(
                "Repõe o SOC ao ponto zero (sem incidentes, XP 0, HRS 50, novo T0) "
                "e guarda cada corrida para a retomar mais tarde. "
                "Ativos, utilizadores e playbooks base mantêm-se."
            )
            _ens_name = st.text_input("Nome do ensaio", key="ens_name",
                                      placeholder="ex.: Ransomware sem formação")
            _ens_notes = st.text_area("Notas (opcional)", key="ens_notes", height=68)
            if st.button("💾 Guardar ensaio atual", use_container_width=True,
                         disabled=not (_ens_name or "").strip()):
                with st.spinner("A guardar o ensaio…"):
                    _r = api("post", "/api/ensaios",
                             json={"name": _ens_name, "notes": _ens_notes}, timeout=60)
                if "error" in _r:
                    st.error(_r["error"])
                else:
                    st.success(f"Ensaio «{_r['name']}» guardado.")

            if st.button("♻️ Repor ao ponto zero", use_container_width=True,
                         help="Guarde primeiro o ensaio atual se quiser conservá-lo."):
                def _repor_zero():
                    with st.spinner("A repor o SOC ao ponto zero…"):
                        _r = api("post", "/api/ensaios/reset", timeout=60)
                    if api_error(_r):
                        return api_error(_r)
                    _drop_run_results()
                    notify("Dashboard reposta ao ponto zero (novo T0 fixado).", "♻️")

                confirmar(
                    "Repor o SOC ao **ponto zero**?\n\n"
                    "Apaga os incidentes, o XP e o histórico da simulação atual. "
                    "Ativos, utilizadores e playbooks base mantêm-se. "
                    "Se quiser conservar esta corrida, cancele e guarde primeiro o ensaio.",
                    _repor_zero, rotulo="Repor ao ponto zero",
                )

            _ens_list = api("get", "/api/ensaios")
            if isinstance(_ens_list, list) and _ens_list:
                st.markdown("**Ensaios guardados**")
                _by_id = {e["id"]: e for e in _ens_list}
                _sel = st.selectbox(
                    "Ensaio", list(_by_id), key="ens_sel",
                    format_func=lambda i: f"{_by_id[i]['name']} · {_by_id[i]['saved_at'][:16].replace('T', ' ')}",
                )
                _e = _by_id[_sel]
                st.caption(
                    f"{_e.get('incidentes', 0)} incidentes · {_e.get('campanhas_phishing', 0)} campanhas · "
                    f"{_e.get('snapshots', 0)} snapshots" + (f"\n\n{_e['notes']}" if _e.get("notes") else "")
                )
                _lc = st.columns(2)
                if _lc[0].button("📂 Carregar", use_container_width=True, key="ens_load",
                                 help="Substitui o estado atual por este ensaio."):
                    def _carregar_ensaio(_id=_sel, _nome=_e["name"]):
                        with st.spinner("A carregar o ensaio…"):
                            _r = api("post", f"/api/ensaios/{_id}/load", timeout=60)
                        if api_error(_r):
                            return api_error(_r)
                        _drop_run_results()
                        notify(f"Ensaio «{_nome}» carregado.", "📂")

                    confirmar(
                        f"Carregar o ensaio **{_e['name']}**?\n\n"
                        "O estado atual do SOC é substituído pelo deste ensaio. "
                        "O que não tiver sido guardado perde-se.",
                        _carregar_ensaio, rotulo="Carregar ensaio",
                    )
                if _lc[1].button("🗑️ Apagar", use_container_width=True, key="ens_del"):
                    confirmar(
                        f"Apagar o ensaio guardado **{_e['name']}**?",
                        acao_api("delete", f"/api/ensaios/{_sel}",
                                 f"Ensaio «{_e['name']}» apagado.", "🗑️"),
                    )

# ------------------------------------------------------------------ #
# Idade dos dados (regra 8): preenchido no fim, quando já correram todos os
# pedidos da página. Fica ao lado das áreas, no topo do conteúdo.
# ------------------------------------------------------------------ #
def _atualizar_agora() -> None:
    _cached_get.clear()
    notify(f"Dados atualizados às {datetime.now():%H:%M:%S}.", "🔄")


_lidos = st.session_state.get("_dados_lidos_em")
with _dados_slot.container(horizontal=True, horizontal_alignment="right", vertical_alignment="center"):
    if _lidos is not None:
        _idade = int((datetime.now() - _lidos).total_seconds())
        st.caption(
            f"🕒 Dados de {_lidos:%H:%M:%S}"
            + (f" (há {_idade} s)" if _idade >= 2 else "")
            + f" · renovam-se a cada {CACHE_TTL_S} s",
            help="As leituras da API ficam em memória durante alguns segundos para a "
                 "página responder depressa. Use «Atualizar» para ler já os dados mais recentes.",
            width="content",
        )
    st.button("🔄 Atualizar", key="nav_refresh", on_click=_atualizar_agora,
              help="Volta a ler os dados da API agora.")
