"""
Portal do Colaborador — vista restrita do SOCHAI.

Acessível a utilizadores com role "colaborador". Expõe apenas:
  - 🎮 Gamificação (missões, leaderboard, reportar email suspeito)
  - 📋 Playbooks (biblioteca, só leitura)
  - 🚨 Incidentes (em curso / por resolver / resolvidos — só leitura)
  - 🧪 Estudo TFM (só para contas ligadas a um participante do estudo)

Chamado a partir de dashboard.py depois do login.
"""

from __future__ import annotations

import base64
import html
from datetime import datetime
from typing import Optional

import requests
import streamlit as st

import risco
import ui_state

# 127.0.0.1 e não "localhost" — ver a nota em dashboard.py: "localhost" resolve
# primeiro para ::1 e a API só escuta em IPv4, custando ~2 s por pedido.
API_BASE = "http://127.0.0.1:8000"

_EM_CURSO = ("open", "investigating")
_RESOLVIDOS = ("resolved", "closed")

# Legenda dos badges (espelha BADGES em gamification.py; o portal só fala com a API)
_BADGE_LEGENDA = {
    "PRIMEIRO_PASSO": "🎯 Primeiro Passo — completou a primeira missão",
    "CAÇADOR_AMEAÇAS": "🔍 Caçador de Ameaças — completou 10 missões",
    "DEFENSOR": "🛡️ Defensor — pontuação perfeita em 5 missões",
    "RESPOSTA_RAPIDA": "⚡ Resposta Rápida — missão em menos de 3 minutos",
    "ESPECIALISTA_SOC": "🏆 Especialista SOCHAI — atingiu o nível 10",
    "ZERO_RISCOS": "🔒 Zero Riscos — reduziu o risco a 0",
    "SENTINELA": "📡 Sentinela — reportou o primeiro email suspeito",
    "OLHO_VIGILANTE": "👁️ Olho Vigilante — 10 emails reportados confirmados",
}


# Tabs de topo. A tab ativa vive em session_state[_TAB_KEY] (o texto da tab),
# o que permite saltar para uma tab a partir de um botão (ver _ir_para).
_TAB_KEY = "colab_tab"
TAB_MISSOES = "🎯 Missões"
TAB_REPORTAR = "🚩 Reportar email"
TAB_RANK = "🏆 Classificação"
TAB_GUIAS = "📋 Guias de segurança"
TAB_INC = "🚨 Incidentes"
TAB_ESTUDO = "🧪 Estudo TFM"

_DIFF_ORDEM = ["INICIANTE", "INTERMEDIO", "AVANCADO"]
_DIFF_LABEL = {"INICIANTE": "🟢 Iniciante", "INTERMEDIO": "🟡 Intermédio", "AVANCADO": "🔴 Avançado"}
_TIPO_LABEL = {
    "phishing": "Phishing",
    "ransomware": "Ransomware",
    "intrusion": "Intrusão",
    "social_engineering": "Engenharia social",
}


def _erro(resp) -> dict:
    """Erro legível: a API responde {"detail": "..."} — mostra só essa frase, não o JSON cru."""
    try:
        detail = resp.json().get("detail")
    except Exception:  # noqa: BLE001
        detail = None
    return {"error": detail if isinstance(detail, str) else resp.text, "status": resp.status_code}


def _api(method: str, path: str, **kwargs):
    """Chamada direta à API, sem cache. Uma escrita bem-sucedida invalida as leituras em cache."""
    timeout = kwargs.pop("timeout", 10)
    try:
        resp = getattr(requests, method)(f"{API_BASE}{path}", timeout=timeout, **kwargs)
        if resp.status_code < 300:
            if method != "get":
                _get_cached.clear()
            return resp.json()
        return _erro(resp)
    except requests.exceptions.ConnectionError:
        return {"error": "Não foi possível ligar ao servidor. Tenta de novo daqui a pouco ou avisa a equipa de TI."}
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}


class _ApiError(Exception):
    def __init__(self, payload: dict):
        super().__init__(payload.get("error"))
        self.payload = payload


@st.cache_data(ttl=15, show_spinner=False)
def _get_cached(path: str, params: Optional[dict]):
    """Devolve (instante da leitura, dados), para mostrar a idade real dos dados."""
    res = _api("get", path, params=params)
    if isinstance(res, dict) and "error" in res:
        raise _ApiError(res)    # exceções não ficam em cache — um erro não "cola" 15 s
    return datetime.now(), res


def _get(path: str, params: Optional[dict] = None):
    """
    Leitura com cache curta. Cada clique no Streamlit volta a correr a página
    inteira; sem isto, cada interação repetia todos os pedidos à API.
    Não usar para o estado do Estudo TFM (cronómetro) — esse tem de ser sempre fresco.
    """
    try:
        lido_em, res = _get_cached(path, params)
    except _ApiError as e:
        return e.payload
    # Guarda a leitura mais antiga desta execução para o «Dados de HH:MM:SS».
    antes = st.session_state.get("_colab_lidos_em")
    if antes is None or lido_em < antes:
        st.session_state["_colab_lidos_em"] = lido_em
    return res


def _ir_para(tab: str, missao: Optional[str] = None) -> None:
    """Callback de botão: muda a tab ativa (e, opcionalmente, abre uma missão)."""
    st.session_state[_TAB_KEY] = tab
    if missao:
        st.session_state["colab_mission_open"] = missao


def _risk_icon(risk: float) -> str:
    """'🔴 Alto' — escala única de risco.py; o nível vai sempre por extenso."""
    return risco.etiqueta(risk, com_valor=False)


def _sev_icon(s: str) -> str:
    return {"CRITICA": "🔴", "ALTA": "🟠", "MEDIA": "🟡", "BAIXA": "🟢"}.get((s or "").upper(), "⚪")


def _status_label(s: str) -> str:
    return {
        "open": "🔵 Aberto",
        "investigating": "🟡 Em Investigação",
        "resolved": "🟢 Resolvido",
        "closed": "⚫ Fechado",
    }.get(s, s or "—")


# ------------------------------------------------------------------ #
# Incidentes (só leitura)
# ------------------------------------------------------------------ #

def _render_incident(inc: dict, own_user_id: Optional[int] = None) -> None:
    sev = inc.get("severity", "MEDIA")
    owners = inc.get("asset_owners") or []
    is_mine = own_user_id is not None and any(o.get("user_id") == own_user_id for o in owners)
    title = (
        f"{_sev_icon(sev)} {'🎯 ' if is_mine else ''}[{inc.get('incident_id', '—')}] "
        f"{inc.get('title', '—')} — {_status_label(inc.get('status', ''))}"
    )
    with st.expander(title):
        if is_mine:
            st.warning("🎯 Este incidente afetou um ativo associado a ti.")
        datas = f"Detetado: {(inc.get('created_at') or '')[:16].replace('T', ' ')}"
        if inc.get("resolved_at"):
            datas += f" · Resolvido: {(inc.get('resolved_at') or '')[:16].replace('T', ' ')}"
        st.caption(
            f"Gravidade: **{_sev_icon(sev)} {(sev or '—').title()}** · "
            f"Estado: **{_status_label(inc.get('status', ''))}** · {datas}"
        )
        if inc.get("asset_name"):
            st.write(
                f"**🖥️ Ativo afetado:** {inc['asset_name']} "
                f"({inc.get('asset_criticality') or '—'})"
            )
        if inc.get("description"):
            st.write(inc["description"])


def _tab_incidentes(own_user_id: Optional[int] = None) -> None:
    st.header("🚨 Incidentes", help="Casos de segurança abertos pela equipa SOC — só leitura.")
    st.caption(
        "Problemas de segurança que a equipa está a tratar. É só para acompanhares — "
        "não tens de fazer nada aqui. Os marcados com 🎯 envolvem um equipamento teu."
    )

    incidents = _get("/api/incidents", {"limit": 200})
    if isinstance(incidents, dict) and "error" in incidents:
        st.error(incidents["error"])
        return
    if not isinstance(incidents, list):
        incidents = []

    def _is_mine(i: dict) -> bool:
        return own_user_id is not None and any(
            o.get("user_id") == own_user_id for o in (i.get("asset_owners") or [])
        )

    em_aberto = [i for i in incidents if i.get("status") in _EM_CURSO]
    resolvidos = [i for i in incidents if i.get("status") in _RESOLVIDOS]
    meus = [i for i in incidents if _is_mine(i)]
    meus_abertos = [i for i in meus if i.get("status") in _EM_CURSO]

    if meus_abertos:
        st.warning(
            f"🎯 Há **{len(meus_abertos)}** incidente(s) em aberto num equipamento associado a ti. "
            "A equipa de segurança já está a tratar — se te contactarem, colabora."
        )

    # Os grupos não se sobrepõem (antes "Em curso" e "Por resolver" contavam os
    # mesmos incidentes duas vezes). Abre nos teus, se existirem.
    grupos = {
        f"🎯 Nos meus equipamentos ({len(meus)})": meus,
        f"🔴 Em aberto ({len(em_aberto)})": em_aberto,
        f"🟢 Resolvidos ({len(resolvidos)})": resolvidos,
        f"Todos ({len(incidents)})": incidents,
    }
    nomes = list(grupos)
    sec = st.radio(
        "Ver", range(len(nomes)), format_func=lambda i: nomes[i],
        index=0 if meus else 1, horizontal=True, key="colab_inc_grupo",
    )
    alvo = grupos[nomes[sec]]

    query = st.text_input(
        "🔎 Procurar", placeholder="Título, identificador ou equipamento…", key="colab_inc_q",
    ).strip().lower()
    if query:
        alvo = [
            i for i in alvo
            if query in " ".join(
                str(i.get(k) or "") for k in ("incident_id", "title", "asset_name", "description")
            ).lower()
        ]
    if not alvo:
        st.info("Sem incidentes para mostrar aqui." if not query else "Nenhum incidente corresponde à pesquisa.")
        return

    # Lista longa = scroll infinito; mostra os mais recentes e deixa pedir o resto.
    limite = 15
    ver_todos = len(alvo) <= limite or st.toggle(
        f"Mostrar todos os {len(alvo)} (por omissão só os {limite} mais recentes)", key="colab_inc_all",
    )
    for inc in alvo if ver_todos else alvo[:limite]:
        _render_incident(inc, own_user_id)


# ------------------------------------------------------------------ #
# Playbooks (só leitura)
# ------------------------------------------------------------------ #

def _tab_playbooks() -> None:
    st.header("📋 Guias de segurança", help="O que a equipa de segurança faz quando algo corre mal. Só para consulta.")
    st.caption(
        "Guias passo-a-passo que a equipa de segurança segue quando algo corre mal. "
        "É só para consulta — útil para perceberes o que acontece depois de reportares um email."
    )

    library = _get("/api/playbooks/library")
    db_pbs = _get("/api/playbooks")

    pbs = []
    seen = set()
    if isinstance(library, list):
        for pb in library:
            pbs.append({
                "name": pb.get("name", "—"),
                "ref": pb.get("id", "—"),
                "threat": (pb.get("threat_type") or "").title(),
                "sev": "",
                "priority_actions": pb.get("priority_actions", []),
                "steps": pb.get("steps", []),
                "tags": pb.get("tags", []),
            })
            seen.add(pb.get("name"))
    if isinstance(db_pbs, list):
        for pb in db_pbs:
            if pb.get("name") in seen:
                continue
            pbs.append({
                "name": pb.get("name", "—"),
                "ref": pb.get("playbook_id", "—"),
                "threat": (pb.get("threat_type") or "").title(),
                "sev": pb.get("severity_level", ""),
                "priority_actions": pb.get("priority_actions", []),
                "steps": pb.get("steps", []),
                "tags": pb.get("tags", []),
            })

    if isinstance(library, dict) and "error" in library and not pbs:
        st.error(library["error"])
        return
    if not pbs:
        st.info("Nenhum playbook disponível.")
        return

    query = st.text_input(
        "🔎 Procurar guia", placeholder="Ex.: phishing, ransomware, password…", key="colab_pb_q",
    ).strip().lower()
    if query:
        pbs_total = len(pbs)
        pbs = [
            pb for pb in pbs
            if query in " ".join([pb["name"], pb["threat"], pb["sev"], " ".join(pb["tags"])]).lower()
        ]
        if not pbs:
            st.info(f"Nenhum guia corresponde a “{query}”. Experimenta outra palavra ou apaga a pesquisa.")
            return
        st.caption(f"{len(pbs)} de {pbs_total} guias.")
    for pb in pbs:
        title = f"**{pb['name']}** [{pb['ref']}]"
        if pb["threat"]:
            title += f" — {pb['threat']}"
        if pb["sev"]:
            title += f" | {pb['sev']}"
        with st.expander(title):
            if pb["priority_actions"]:
                st.write("**⚡ Ações prioritárias:**")
                for pa in pb["priority_actions"]:
                    st.markdown(f"- 🔴 {pa}")
            if pb["steps"]:
                st.write("**📋 Passos:**")
                for step in pb["steps"]:
                    st.markdown(f"- {step}")
            if pb["tags"]:
                st.write("Tags: " + " ".join(f"`{t}`" for t in pb["tags"]))


# ------------------------------------------------------------------ #
# Gamificação
# ------------------------------------------------------------------ #

def _own_user_id(profile_user_id: Optional[int], key: str) -> Optional[int]:
    """
    Devolve o user_id a usar nas ações de gamificação. Uma conta associada
    (caso normal) usa sempre o seu próprio perfil — sem escolha. Só a conta
    de demonstração (sem perfil associado) mostra um campo manual, para não
    ficar completamente inutilizável.
    """
    if profile_user_id is not None:
        return profile_user_id
    st.caption(
        "⚠️ Esta conta não está associada a um perfil — modo de demonstração. "
        "Pede a um administrador para te associar a um utilizador."
    )
    return st.number_input("ID do utilizador (demo)", min_value=1, key=f"{key}_num")


def _celebrar_badges(estado: dict) -> None:
    """Mostra os badges novos de um resultado guardado; os balões só sobem uma vez."""
    badges = estado.get("new_badges") or []
    for badge in badges:
        st.success(f"🏅 Novo badge: **{_BADGE_LEGENDA.get(badge, badge)}**!")
    if badges and not estado.get("_celebrado"):
        estado["_celebrado"] = True
        st.balloons()


def _cenarios() -> list:
    sc = _get("/api/gamification/scenarios")
    return sc if isinstance(sc, list) else []


def _missoes_feitas(profile_user_id: Optional[int]) -> dict:
    """
    {id da missão: registo} das missões que este colaborador já submeteu.
    A API só aceita uma submissão por missão, por isso o portal tem de saber
    quais já foram jogadas para não oferecer um formulário que vai ser recusado.
    """
    if profile_user_id is None:
        return {}
    hist = _get("/api/gamification/history")
    if not isinstance(hist, list):
        return {}
    return {
        e.get("detail"): e for e in hist
        if e.get("user_id") == profile_user_id and e.get("event_type") == "mission"
    }


def _missao_resumo(sc: dict) -> str:
    """Ex.: «🟢 Iniciante · ~2 min · +50 XP»."""
    n = len(sc.get("questions", []))
    return (
        f"{_DIFF_LABEL.get(sc.get('difficulty'), sc.get('difficulty', '—'))} · "
        f"~{max(1, n)} min · +{sc.get('xp_reward', 0)} XP"
    )


def _por_fazer(scenarios: list, feitas: dict, profile_user_id: Optional[int]) -> list:
    """Missões por jogar: primeiro as criadas para este colaborador, depois da mais fácil à mais difícil."""
    def ordem(sc: dict):
        targeted = profile_user_id is not None and sc.get("target_user_id") == profile_user_id
        diff = sc.get("difficulty")
        return (not targeted, _DIFF_ORDEM.index(diff) if diff in _DIFF_ORDEM else len(_DIFF_ORDEM))
    return sorted((sc for sc in scenarios if sc.get("id") not in feitas), key=ordem)


def _resultado_missao() -> None:
    """Resultado da última missão submetida — fica visível até ser fechado, não some no clique seguinte."""
    result = st.session_state.get("colab_mission_result")
    if not result:
        return
    with st.container(border=True):
        score = result.get("score_percentage", 0)
        st.markdown(f"#### Resultado — {result.get('_title', 'missão')}")
        if result.get("passed"):
            st.success(f"✅ {result.get('feedback', 'Concluído')} | +{result.get('xp_earned', 0)} XP")
        else:
            st.error(f"❌ {result.get('feedback', 'Não foi desta')}")
            st.caption(
                "Esta missão já não pode ser repetida, mas não perdeste nada: "
                "lê as explicações abaixo — é aí que se aprende."
            )
        st.progress(min(100, int(score)), text=f"Acertaste {score:.0f}% das questões")
        _celebrar_badges(result)
        new_risk = result.get("new_risk_score", 0) or 0
        st.info(
            f"⭐ Ficas com **{result.get('new_xp_total', 0)} XP** "
            f"(nível {result.get('new_level', 1)}) e o teu risco está em "
            f"**{_risk_icon(new_risk)} {new_risk:.0f}** — quanto mais baixo, melhor."
        )
        with st.expander("📖 Explicações — vê onde acertaste e porquê", expanded=not result.get("passed")):
            for fb in result.get("detailed_feedback", []):
                icon = "🟢" if fb["is_correct"] else "🔴"
                st.write(f"{icon} **{fb['question']}**")
                st.write(f"  A tua resposta: *{fb['your_answer']}*")
                if not fb["is_correct"]:
                    st.write(f"  Correta: **{fb['correct_answer']}**")
                st.caption(f"  {fb['explanation']}")
        if st.button("Fechar resultado", key="colab_mission_result_close"):
            del st.session_state["colab_mission_result"]
            st.rerun()


def _gam_missoes(profile_user_id: Optional[int]) -> None:
    st.header("🎯 Missões", help="Casos práticos com perguntas de escolha múltipla. Cada missão dá XP e só pode ser feita uma vez; aprovar (70% ou mais) faz descer o teu risco.")
    _resultado_missao()

    scenarios = _cenarios()
    if not scenarios:
        st.info("Ainda não há missões disponíveis. Volta mais tarde.")
        return
    feitas = _missoes_feitas(profile_user_id)
    por_fazer = _por_fazer(scenarios, feitas, profile_user_id)
    concluidas = [sc for sc in scenarios if sc.get("id") in feitas]

    st.caption(
        "Cada missão é um caso prático com perguntas de escolha múltipla. "
        "Se nunca jogaste, começa pelas 🟢 Iniciante. "
        "**Cada missão só pode ser submetida uma vez** — responde com calma."
    )
    if profile_user_id is not None:
        st.progress(
            len(concluidas) / len(scenarios),
            text=f"{len(concluidas)} de {len(scenarios)} missões feitas",
        )

    opcoes = ["Todas"] + _DIFF_ORDEM
    diff_f = st.segmented_control(
        "Dificuldade", opcoes, default="Todas",
        format_func=lambda d: _DIFF_LABEL.get(d, d), key="colab_diff",
    ) or "Todas"

    def visivel(sc: dict) -> bool:
        return diff_f == "Todas" or sc.get("difficulty") == diff_f

    st.markdown(f"##### Por fazer ({len(por_fazer)})")
    lista = [sc for sc in por_fazer if visivel(sc)]
    if not por_fazer:
        st.success(
            "🎉 Fizeste todas as missões disponíveis! Continua atento: "
            "se receberes um email estranho, reporta-o no separador **🚩 Reportar email**."
        )
    elif not lista:
        st.info("Não tens missões por fazer nesta dificuldade — escolhe outra acima.")

    aberta = st.session_state.get("colab_mission_open")
    for sc in lista:
        questions = sc.get("questions", [])
        targeted = profile_user_id is not None and sc.get("target_user_id") == profile_user_id
        with st.expander(
            f"{'🎯 ' if targeted else ''}**{sc['title']}** · {_missao_resumo(sc)}",
            expanded=sc["id"] == aberta,
        ):
            if targeted:
                st.warning(
                    f"🎯 Missão criada especificamente para ti, a partir de um incidente "
                    f"real no equipamento **{sc.get('asset_name', '—')}**."
                )
            st.write(sc.get("description", ""))
            tipo = sc.get("type") or ""
            st.caption(
                f"Tema: {_TIPO_LABEL.get(tipo, tipo.replace('_', ' ').title() or '—')} · "
                f"{len(questions)} pergunta(s)"
            )
            user_id = _own_user_id(profile_user_id, f"colab_user_sel_{sc['id']}")

            st.markdown(
                "👇 **Lê o caso acima, escolhe uma resposta em cada pergunta e carrega em Submeter.** "
                "Errar não te tira XP — e vês sempre a explicação no fim."
            )
            answers = []
            with st.form(f"colab_mission_{sc['id']}"):
                for qi, q in enumerate(questions):
                    ans = st.radio(
                        f"**{qi + 1}. {q['question']}**",
                        options=list(range(len(q["options"]))),
                        format_func=lambda x, q=q: q["options"][x],
                        index=None,
                        key=f"colab_q_{sc['id']}_{qi}",
                    )
                    answers.append(ans)
                play_btn = st.form_submit_button(
                    "🎯 Submeter respostas (só uma tentativa)", type="primary", use_container_width=True,
                )

            if not play_btn:
                continue
            em_falta = [str(i + 1) for i, a in enumerate(answers) if a is None]
            if em_falta:
                st.warning(
                    f"⚠️ Falta responder à(s) pergunta(s) {', '.join(em_falta)}. "
                    "As tuas outras respostas ficaram guardadas — completa e volta a submeter."
                )
                continue
            result = _api(
                "post", f"/api/gamification/scenarios/{sc['id']}/submit",
                json={"user_id": int(user_id), "answers": answers},
            )
            if "error" in result:
                if result.get("status") == 409:
                    st.info("Já tinhas submetido esta missão — cada missão só conta uma vez. Escolhe outra da lista.")
                else:
                    st.error(f"Não foi possível submeter: {result['error']}")
                continue
            # Guarda o resultado e recarrega: o topo da página (XP, nível, risco)
            # passa a mostrar os valores novos e a missão sai da lista "Por fazer".
            st.session_state["colab_mission_result"] = {**result, "_title": sc["title"]}
            st.session_state.pop("colab_mission_open", None)
            st.rerun()

    if concluidas:
        st.markdown(f"##### ✅ Já feitas ({len(concluidas)})")
        for sc in concluidas:
            if not visivel(sc):
                continue
            reg = feitas[sc["id"]]
            pct = reg.get("score_percentage") or 0
            aprovada = pct >= 70
            with st.expander(
                f"{'✅' if aprovada else '☑️'} {sc['title']} — acertaste {pct:.0f}% "
                f"· {(reg.get('created_at') or '')[:10]}"
            ):
                st.write(sc.get("description", ""))
                st.caption(
                    ("Aprovada (70% ou mais). " if aprovada else "Feita, mas abaixo dos 70% para aprovação. ")
                    + "Cada missão só pode ser submetida uma vez, por isso já não aparece para jogar."
                )


def _gam_leaderboard(profile_user_id: Optional[int]) -> None:
    st.header("🏆 Classificação", help="Posição de cada colega por XP. Só se vê a posição, o nível e o risco — nunca as respostas.")
    params = {"for_user_id": profile_user_id} if profile_user_id is not None else None
    lb = _get("/api/gamification/leaderboard", params)
    if not (isinstance(lb, list) and lb):
        st.info("Ainda não há ninguém na classificação.")
        return

    eu = next((u for u in lb if profile_user_id is not None and u.get("id") == profile_user_id), None)
    if eu:
        rank = eu.get("rank", 0)
        if rank == 1:
            st.success(f"🥇 Estás em **1.º lugar** entre {len(lb)} colegas. Continua assim!")
        else:
            acima = lb[rank - 2]
            falta = acima.get("xp_points", 0) - eu.get("xp_points", 0) + 1
            st.info(
                f"Estás em **{rank}.º lugar** de {len(lb)}. Faltam-te **{falta} XP** para ultrapassares "
                f"**{acima.get('full_name') or acima.get('username', '—')}**."
            )
    st.caption(
        "A ordem é por XP. Só vês os colegas do teu grupo. "
        "**Risco**: de 0 a 100 — quanto mais baixo, melhor."
    )

    rank_icons = {1: "🥇", 2: "🥈", 3: "🥉"}
    larguras = [0.6, 2.4, 1, 1, 1.2, 1]
    header = st.columns(larguras)
    for col, label in zip(header, ["**Pos.**", "**Nome**", "**Nível**", "**XP**", "**Missões aprovadas**", "**Risco**"]):
        col.write(label)
    st.divider()
    for u in lb:
        rank = u.get("rank", 0)
        risk = u.get("risk_score", 50)
        sou_eu = u is eu
        b = "**" if sou_eu else ""      # a tua linha fica a negrito, para a encontrares logo
        nome = u.get("full_name") or u.get("username", "—")
        row = st.columns(larguras)
        row[0].write(rank_icons.get(rank, f"{rank}.º"))
        row[1].write(f"{b}{'👉 ' if sou_eu else ''}{nome}{' (tu)' if sou_eu else ''}{b}")
        row[2].write(f"{b}⭐ {u.get('level', 1)}{b}")
        row[3].write(f"{b}{u.get('xp_points', 0)} XP{b}")
        row[4].write(f"{b}{u.get('missions_completed', 0)}{b}")
        row[5].write(f"{b}{_risk_icon(risk)} {risk:.0f}{b}")


def _resultado_reporte() -> bool:
    """Resultado do último reporte — fica no ecrã até o colaborador o fechar. True se foi mostrado."""
    result = st.session_state.get("colab_report_result")
    if not result:
        return False
    with st.container(border=True):
        st.markdown(f"#### Resultado do teu reporte — {result.get('_sender', '')}")
        triage = result.get("triage", {})
        verdict = triage.get("verdict", "—")
        if result.get("is_simulation") or verdict == "simulated":
            st.success(
                "🎣 Era um email de teste enviado pela própria empresa para treino — bem apanhado! 🎉 "
                "Não precisas de fazer mais nada."
            )
        else:
            verdict_msgs = {
                "benign": (st.success, (
                    "🟢 Este email parece inofensivo, mas fizeste bem em reportar — ficou registado. "
                    "**E agora?** Não precisas de fazer mais nada. Se continuares com dúvidas, "
                    "não cliques em nada e fala com a equipa de segurança."
                )),
                "pending": (st.warning, (
                    "🟡 Este email é suspeito. Uma pessoa da equipa de segurança vai analisá-lo. "
                    "**E agora?** Até lá, não cliques em links, não abras anexos e não respondas ao email."
                )),
                "malicious": (st.error, (
                    "🔴 Este email é provavelmente perigoso. A equipa de segurança já foi avisada e está a tratar dele. "
                    "**E agora?** Não cliques, não abras anexos, não respondas — e apaga o email. "
                    "Se já clicaste num link ou escreveste a tua password, avisa já a equipa de segurança."
                )),
            }
            show, msg = verdict_msgs.get(verdict, (st.success, result.get("message", "Reporte submetido.")))
            show(msg)
            verdict_icon = {"malicious": "🔴", "pending": "🟡", "benign": "🟢"}.get(verdict, "⚪")
            st.progress(
                max(0, min(100, int(triage.get("threat_score", 0)))),
                text=f"{verdict_icon} Nível de risco detetado neste email",
            )
        if triage.get("signals"):
            st.caption("Porquê? " + "; ".join(triage["signals"]) + ".")
        if result.get("incident_created"):
            st.caption(
                f"Foi aberto o incidente **{result['incident_created']}** — "
                "podes acompanhá-lo no separador 🚨 Incidentes."
            )
        new_risk = result.get("new_risk_score", 0) or 0
        st.info(
            f"⭐ Ganhaste **+{result.get('xp_awarded', 0)} XP** (total: {result.get('new_xp_total', 0)}) "
            f"e o teu risco está em **{_risk_icon(new_risk)} {new_risk:.0f}** — quanto mais baixo, melhor."
        )
        _celebrar_badges(result)
        if st.button("🚩 Reportar outro email", key="colab_report_result_close"):
            del st.session_state["colab_report_result"]
            st.rerun()
    return True


_RAW_KEY = "colab_report_raw_b64"       # original do email (base64), enviado com o reporte
_RAW_INFO_KEY = "colab_report_raw_info"  # resumo do que se leu, para mostrar ao colaborador

_COMO_OBTER_ORIGINAL = """
**Gmail** (web): abre o email → **⋮** (canto superior direito) → **Mostrar original** →
**Transferir original** (dá o ficheiro .eml) ou **Copiar para a área de transferência**.

**Outlook na Web / Microsoft 365**: abre o email → **⋯** → **Ver** → **Ver origem da mensagem** →
seleciona tudo (Ctrl+A), copia (Ctrl+C) e cola aqui.

**Novo Outlook para Windows**: abre o email → **⋯** → **Guardar como** → guarda o ficheiro .eml.

**Thunderbird**: abre o email → **Ctrl+U** → seleciona tudo e copia. Ou arrasta o email para o ambiente de trabalho (.eml).

**Outlook clássico de secretária**: arrasta o email da lista para o ambiente de trabalho
(cria um ficheiro .msg) e depois arrasta esse ficheiro para aqui. Também serve **Ficheiro** →
**Guardar como** → tipo «Mensagem do Outlook (.msg)».

**Apple Mail**: **Ver** → **Mensagem** → **Fonte bruta**, ou arrasta o email para o ambiente de trabalho (.eml).

Se reencaminhaste o email como anexo, podes carregar esse reencaminhamento: analisamos o email original que vai dentro.
"""


def _carregar_original(nonce: int) -> None:
    """Opção rápida: carregar o .eml ou colar o original, e pré-preencher o formulário."""
    info = st.session_state.get(_RAW_INFO_KEY)
    with st.container(border=True):
        st.markdown("##### ⚡ Forma rápida: carrega o email completo")
        if info:
            st.success(
                f"✅ Email lido — remetente **{info['sender'] or '—'}**, "
                f"{info['n_urls']} link(s), {info['n_attachments']} anexo(s). "
                "Os campos abaixo já estão preenchidos: confirma e carrega em **Reportar**."
            )
            if info.get("unwrapped"):
                st.caption("O ficheiro reencaminhava outro email como anexo — analisámos o email original.")
            if info.get("signals"):
                st.warning("Encontrámos sinais técnicos suspeitos: " + "; ".join(info["signals"]) + ".")
            if st.button("✖ Usar outro email", key=f"rp_raw_clear_{nonce}"):
                st.session_state.pop(_RAW_KEY, None)
                st.session_state.pop(_RAW_INFO_KEY, None)
                st.session_state["colab_report_nonce"] = nonce + 1   # formulário volta vazio
                st.rerun()
            return

        st.caption(
            "Com o email completo, a equipa de segurança vê o que não aparece no ecrã: de onde veio "
            "realmente, se o remetente é falsificado, os links escondidos e os anexos. "
            "Ao VirusTotal só vão links, domínios, o IP de origem e a impressão digital (hash) dos "
            "anexos — nunca o texto do email nem os ficheiros."
        )
        with st.expander("❓ Como obtenho o email completo?"):
            st.markdown(_COMO_OBTER_ORIGINAL)
        up = st.file_uploader(
            "Arrasta para aqui o ficheiro do email (.eml ou .msg)", type=["eml", "msg", "txt"],
            key=f"rp_file_{nonce}",
        )
        pasted = st.text_area(
            "…ou cola aqui o original do email", height=110, key=f"rp_raw_{nonce}",
            placeholder="Começa com linhas como «Received: from …», «From: …», «Subject: …»",
        )
        if st.button("📥 Ler o email e preencher o formulário", key=f"rp_parse_{nonce}"):
            if up is None and not pasted.strip():
                st.error("Carrega um ficheiro .eml ou cola o original do email primeiro.")
                return
            raw = up.getvalue() if up is not None else pasted.encode("utf-8")
            b64 = base64.b64encode(raw).decode("ascii")
            with st.spinner("A ler o email…"):
                res = _api("post", "/api/phishing/parse-email", json={"raw_email_b64": b64}, timeout=30)
            if "error" in res:
                st.error(f"Não conseguimos ler o email: {res['error']}")
                return
            st.session_state[_RAW_KEY] = b64
            real_attachments = [a for a in res.get("attachments", []) if not a.get("inline")]
            st.session_state[_RAW_INFO_KEY] = {
                "sender": res.get("sender"),
                "n_urls": len(res.get("urls", [])),
                "n_attachments": len(real_attachments),
                "signals": res.get("signals", []),
                "unwrapped": res.get("unwrapped_forward"),
            }
            # Pré-preenche o formulário (os widgets ainda não foram desenhados nesta execução)
            st.session_state[f"rp_sender_{nonce}"] = res.get("sender") or ""
            st.session_state[f"rp_subject_{nonce}"] = res.get("subject") or ""
            st.session_state[f"rp_body_{nonce}"] = (res.get("body") or "")[:3000]
            st.session_state[f"rp_urls_{nonce}"] = "\n".join(res.get("urls", []))
            st.session_state[f"rp_attachment_{nonce}"] = bool(real_attachments)
            st.rerun()


def _gam_reportar(profile_user_id: Optional[int]) -> None:
    st.header("🚩 Reportar email suspeito", help="Reportar um email estranho dá XP, mesmo que afinal seja inofensivo, e ajuda a equipa a travar ataques.")
    if _resultado_reporte():
        return
    st.markdown(
        """
**Recebeste um email estranho na tua caixa de correio do trabalho?** Avisa aqui a equipa de segurança.
Isto é para emails **verdadeiros** que recebeste — não é um exercício.

1. **Não cliques** em links, **não abras** anexos e **não respondas** ao email.
2. **Carrega o email** (ficheiro .eml ou o «original» copiado) — o formulário preenche-se sozinho.
   Se não conseguires, copia os dados à mão para os campos abaixo (só o remetente é obrigatório).
3. Carrega em **Reportar** — em segundos dizemos-te se é perigoso e o que fazer a seguir.
"""
    )
    reporter_id = _own_user_id(profile_user_id, "colab_report_user")

    with st.expander("ℹ️ Como funciona a análise?"):
        st.markdown(
            """
Quando reportas um email, o SOCHAI analisa automaticamente 4 coisas:

- 👤 **Quem envia** — o remetente imita uma marca conhecida (Microsoft, PayPal, o teu banco)?
- ⏰ **Como fala** — usa pressão e urgência ("urgente", "a tua conta expira", "verifique agora")?
- 🔗 **Para onde aponta** — tem links, sobretudo encurtados (bit.ly, tinyurl)?
- 📎 **O que traz** — tem anexos?

Quantos mais sinais, mais grave:

- 🟢 **Parece inofensivo** — fica registado, obrigado na mesma!
- 🟡 **Suspeito** — um analista vai rever.
- 🔴 **Ameaça provável** — é aberto um incidente de imediato.

**Reportar nunca te prejudica**: ganhas sempre pontos (XP) e o teu risco desce,
mesmo que o email afinal seja inofensivo. Mais vale reportar a mais do que a menos.
"""
        )

    nonce = st.session_state.get("colab_report_nonce", 0)
    _carregar_original(nonce)
    raw_b64 = st.session_state.get(_RAW_KEY)

    # Os campos manuais são a alternativa à forma rápida, não um passo extra
    if raw_b64:
        st.markdown("##### ✅ Confirma os dados lidos do email")
        st.caption("Podes corrigir ou acrescentar o que quiseres antes de reportar.")
    else:
        st.markdown("##### ✍️ …ou preenche à mão")
        st.caption(
            "Usa esta opção se não conseguires carregar o email — por exemplo no telemóvel, "
            "numa SMS ou mensagem de WhatsApp/Teams, ou se já o apagaste. Basta o remetente."
        )

    with st.form(f"colab_phishing_report_form_{nonce}"):
        rp_sender = st.text_input(
            "Quem enviou o email? (endereço do remetente) *",
            placeholder="ex.: suporte@microsoft-helpdesk.net",
            help="O endereço completo que aparece em «De:», não apenas o nome. É o único campo obrigatório.",
            key=f"rp_sender_{nonce}",
        )
        c1, c2 = st.columns(2)
        rp_subject = c1.text_input("Assunto do email", placeholder="ex.: Urgente: verifique a sua conta agora",
                                   key=f"rp_subject_{nonce}")
        rp_attachment = c2.checkbox("O email traz um anexo", help="Assinala apenas — não abras o anexo.",
                                    key=f"rp_attachment_{nonce}")
        rp_body = st.text_area(
            "O que diz o email? (copia e cola o texto, ou uma parte)", height=90,
            help="Quanto mais texto colares, mais certeira é a análise.",
            key=f"rp_body_{nonce}",
        )
        rp_urls = st.text_area(
            "Links que aparecem no email (opcional, um por linha)", height=60,
            help="Não cliques no link. Clica com o botão direito sobre ele e escolhe «Copiar endereço do link».",
            key=f"rp_urls_{nonce}",
        )
        report_btn = st.form_submit_button("🚩 Reportar à equipa de segurança", use_container_width=True)

    if report_btn:
        if not rp_sender.strip() and not raw_b64:
            st.error("Falta o endereço de quem enviou o email — é o único campo obrigatório.")
            return
        payload = {
            "reporter_id": int(reporter_id),
            "sender": rp_sender,
            "subject": rp_subject,
            "body_snippet": rp_body,
            "urls": [u.strip() for u in rp_urls.splitlines() if u.strip()],
            "has_attachment": rp_attachment,
            "raw_email_b64": raw_b64,
        }
        with st.spinner("A analisar o email…"):
            result = _api("post", "/api/phishing/report", json=payload, timeout=30)
        if "error" in result:
            st.error(f"Não foi possível enviar o reporte: {result['error']} O que escreveste não se perdeu — tenta de novo.")
            return
        st.session_state.pop(_RAW_KEY, None)
        st.session_state.pop(_RAW_INFO_KEY, None)
        # Guarda o resultado e recarrega: o veredicto fica no ecrã até ser fechado,
        # o topo da página mostra o XP novo e o formulário volta vazio (nonce novo),
        # para não se reenviar o mesmo email por engano.
        st.session_state["colab_report_result"] = {**result, "_sender": rp_sender.strip()}
        st.session_state["colab_report_nonce"] = nonce + 1
        st.rerun()


# ------------------------------------------------------------------ #
# Estudo TFM (auto-serviço do participante)
# ------------------------------------------------------------------ #

def _meu_participante(profile_user_id: Optional[int]) -> Optional[dict]:
    """Participante do estudo ligado a esta conta (por user_id), ou None."""
    if profile_user_id is None:
        return None
    parts = _api("get", "/api/estudo/participantes")
    if not isinstance(parts, list):
        return None
    return next((p for p in parts if p.get("user_id") == profile_user_id and p.get("carregado")), None)


@st.fragment(run_every=1)
def _estudo_jogo(pid: str, ronda: int) -> None:
    """cronómetro de 90 s, alerta e opções. A resposta correta só sai do servidor após fechar."""
    est = _api("get", f"/api/estudo/cenarios/{pid}", params={"ronda": ronda})
    if est.get("error") or est.get("estado") != "em_curso":
        st.rerun()      # tempo esgotado ou respondido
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
        format_func=lambda l: f"{l}) {cen['opcoes'][l]}", key=f"colab_est_opt_{pid}_{ronda}",
        label_visibility="collapsed",
    )
    if st.button("✅ Submeter resposta", key=f"colab_est_sub_{pid}_{ronda}", type="primary", disabled=letra is None):
        res = _api("post", f"/api/estudo/cenarios/{pid}/responder", params={"ronda": ronda}, json={"opcao": letra})
        if res.get("error"):
            st.error(res["error"])
        else:
            st.rerun()


def _consentimento_dado(pid: str) -> bool:
    c = _api("get", f"/api/estudo/consentimento/{pid}")
    return bool(c.get("aceite")) if isinstance(c, dict) else False


def _ecra_consentimento(pid: str) -> None:
    """Ecrã de consentimento informado — bloqueia o acesso aos cenários até ser aceite."""
    c = _api("get", f"/api/estudo/consentimento/{pid}")
    texto = c.get("texto") if isinstance(c, dict) else None
    st.info(
        texto or (
            "Este estudo faz parte de um Trabalho Final de Mestrado (TFM) sobre um SOC "
            "gamificado assistido por IA. Os cenários são simulados e os dados fictícios; "
            "os resultados são reportados de forma agregada e anónima por grupo (UC/TI), "
            "sem qualquer consequência profissional ou académica para ti."
        )
    )
    aceite = st.checkbox(
        "Li e aceito participar nestas condições.", key=f"colab_est_consent_chk_{pid}",
    )
    if st.button("✅ Confirmar participação", key=f"colab_est_consent_btn_{pid}",
                 type="primary", disabled=not aceite):
        r = _api("post", f"/api/estudo/consentimento/{pid}", json={"aceite": True})
        if r.get("error"):
            st.error(r["error"])
        else:
            st.rerun()


def _pratica_pendente(p: Optional[dict]) -> bool:
    """O participante ainda tem o cenário de prática (ronda 0) por fazer."""
    return bool(p) and p.get("ronda_atual") == 0 and not p.get("treino_concluido")


def _tab_estudo(p: Optional[dict]) -> None:
    st.header("🧪 Estudo TFM", help="Casos do estudo académico: tens 90 segundos para responder a cada um.")
    st.caption("Responde aos alertas de segurança dentro do tempo.")
    if not p:
        st.info("Esta conta não está associada a nenhum participante do estudo.")
        return
    pid = p["id"]
    if not p.get("consentimento_aceite") and not _consentimento_dado(pid):
        st.caption(f"Participante **{pid}** · {p['perfil']}.")
        _ecra_consentimento(pid)
        return
    total = p.get("total_rondas", 5)
    pratica_pendente = _pratica_pendente(p)
    st.caption(
        f"Participante **{p['id']}** · {p['perfil']}. "
        + ("Começas por **1 cenário de prática** (não conta) e depois recebes " if pratica_pendente else "Vais receber ")
        + f"**{total} cenários**, um de cada vez, com **90 s** para responder a cada um. "
        "O tempo conta desde que o alerta aparece."
    )
    concluidas = p.get("rondas_concluidas", 0)
    st.progress(concluidas / total, text=(
        f"🧪 Prática por fazer · {concluidas}/{total} cenários do estudo concluídos" if pratica_pendente
        else f"{concluidas}/{total} cenários concluídos"))

    with st.expander("ℹ️ Antes de começares — como funciona", expanded=concluidas == 0):
        st.markdown(
            f"""
Começas por **1 cenário de prática**, que **não conta** para o estudo e serve só para
conheceres o ecrã e o cronómetro. Depois vêm os **{total} cenários do estudo, um de cada vez**.
Em cada cenário:

1. ⚙️ **Preparar cenário** — podes carregar com calma, o cronómetro **ainda não** conta;
2. ▶️ **Mostrar alerta e começar** — aparece um alerta de segurança e tens **90 segundos**
   para escolher a resposta;
3. 📖 **Debriefing** — no fim vês se acertaste, o teu tempo de reação e a explicação
   da resposta correta. **Lê-a antes de avançares** — é aí que aprendes.

**Dicas:**

- Só carregues em *Mostrar alerta* quando tiveres 1–2 minutos **sem interrupções** —
  se o tempo esgotar, conta como não respondido.
- Responde pelo teu **instinto, sem pesquisar** — o estudo mede a tua reação real,
  não a resposta perfeita.
- Podes fazer os cenários todos de seguida ou em momentos diferentes, ao teu ritmo.
- Errar não tem qualquer consequência: os resultados são anónimos e agregados por grupo.
"""
        )
    chave = f"colab_est_ronda_{pid}"
    # A ronda fica fixada até o participante ler o debriefing e avançar.
    ronda_servidor = p.get("ronda_atual", 1)
    ronda = st.session_state.get(chave, ronda_servidor)   # a prática é a ronda 0: não usar «or»
    if ronda > ronda_servidor:
        # Ronda fixada à frente do servidor = o participante foi reiniciado entretanto.
        ronda = ronda_servidor
    if concluidas >= total and chave not in st.session_state:
        st.success("🎉 Concluíste todos os cenários. Obrigado pela participação!")
        st.button(
            "🎯 Continuar a treinar nas Missões", type="primary",
            key="colab_est_fim_missoes", on_click=_ir_para, args=(TAB_MISSOES,),
        )
        return
    st.session_state[chave] = ronda
    est = _api("get", f"/api/estudo/cenarios/{pid}", params={"ronda": ronda})
    if est.get("error"):
        st.error(est["error"])
        return
    estado = est.get("estado", "sem_cenario")
    pratica = ronda == 0
    if pratica:
        st.markdown("#### 🧪 Cenário de prática")
        st.info("Este cenário **não conta** para o estudo: serve para experimentares o ecrã e o "
                "cronómetro de 90 s antes dos cenários a sério.")
    else:
        st.markdown(f"#### Cenário {ronda}/{total}")

    if estado == "sem_cenario":
        st.write("Quando estiveres pronto, prepara o cenário. O cronómetro **ainda não** começa.")
        if st.button("⚙️ Preparar cenário", key=f"colab_est_prep_{pid}_{ronda}", type="primary"):
            with st.spinner("A gerar cenário..."):
                r = _api("post", f"/api/estudo/cenarios/{pid}/preparar", params={"ronda": ronda}, timeout=90)
            if r.get("error"):
                st.error(r["error"])
            else:
                st.rerun()
    elif estado == "preparado":
        st.success("Cenário pronto. Ao clicar, o alerta aparece e o cronómetro de 90 s começa.")
        if st.button("▶️ Mostrar alerta e começar", key=f"colab_est_ini_{pid}_{ronda}", type="primary"):
            r = _api("post", f"/api/estudo/cenarios/{pid}/iniciar", params={"ronda": ronda})
            if r.get("error"):
                st.error(r["error"])
            else:
                st.rerun()
    elif estado == "em_curso":
        _estudo_jogo(pid, ronda)
    else:   # respondido | expirado
        if estado == "expirado":
            st.error("⏰ Tempo esgotado." if pratica else "⏰ Tempo esgotado — conta como não acertou.")
        elif est.get("sucesso") == 1:
            st.success("✅ Correto!" if pratica else f"✅ Correto! +{est.get('xp_ganho', 0)} XP")
        else:
            st.error("❌ Resposta incorreta.")
        c1, c2, c3 = st.columns(3)
        c1.metric("Tempo de reação", f"{est.get('tempo_reacao_s') or 0:.2f} s")
        c2.metric("A tua opção", est.get("opcao") or "—")
        c3.metric("Correta", est.get("opcao_correta") or "—")
        cen = est.get("cenario") or {}
        if cen:
            st.markdown(f"**Cenário.** {cen['cenario']}")
            st.error(cen["alerta_soc"])
            st.markdown(f"**{cen['pergunta']}**")
            for l, t in cen["opcoes"].items():
                st.write(("✅ " if l == est.get("opcao_correta") else "▫️ ") + f"**{l})** {t}")
        st.info(f"**Debriefing:** {est.get('justificacao_resposta', '')}")
        if pratica:
            st.caption("Prática concluída. A partir do próximo cenário as respostas já contam para o estudo.")
        label = ("➡️ Começar o estudo (cenário 1)" if pratica
                 else "➡️ Próximo cenário" if ronda < total else "🏁 Terminar")
        if st.button(label, key=f"colab_est_next_{pid}_{ronda}", type="primary"):
            del st.session_state[chave]
            st.rerun()


# ------------------------------------------------------------------ #
# Layout — mesmo aspeto da dashboard de staff
# ------------------------------------------------------------------ #
# A dashboard da equipa SOC organiza-se em áreas (seletor no topo) com as suas
# tabs, a hora dos dados + «Atualizar» à direita, e a barra lateral com o
# estado da ligação, os números principais e o guia rápido. O portal segue o
# mesmo esquema, para que quem passa de um para o outro se oriente logo.

_AREA_KEY = "colab_area"

# Conta (login) para a qual a navegação já foi inicializada nesta sessão:
# serve para abrir no sítio certo ao entrar (Estudo, para os participantes),
# sem prender lá a pessoa depois.
_NAV_INIT_KEY = "colab_nav_user"

_AREAS_BASE = {
    "🎓 Treino": [TAB_MISSOES, TAB_RANK],
    "🛡️ Segurança": [TAB_REPORTAR, TAB_GUIAS, TAB_INC],
}


def _areas(participante: Optional[dict]) -> dict:
    """Áreas visíveis para esta conta. Só os participantes do estudo têm a área Estudo."""
    return ({"🧪 Estudo": [TAB_ESTUDO]} if participante else {}) | _AREAS_BASE


def _ao_mudar_area() -> None:
    # Ao trocar de área abre a primeira tab dessa área (como na dashboard de staff).
    st.session_state.pop(_TAB_KEY, None)


def _numeros(profile_user_id: Optional[int]) -> tuple:
    """(missões, ids feitas, n.º feitas, n.º disponíveis) — partilhado pela barra lateral e pelo próximo passo."""
    scenarios = _cenarios()
    feitas = _missoes_feitas(profile_user_id) if profile_user_id is not None else []
    ids = {sc.get("id") for sc in scenarios}
    return scenarios, feitas, len(ids & set(feitas)), len(ids)


def _sidebar_portal(profile: Optional[dict], participante: Optional[dict], n_feitas: int, n_total: int) -> None:
    """Barra lateral com a mesma estrutura da do staff: contexto, ligação, números, ajuda."""
    with st.sidebar:
        st.markdown("**Portal do Colaborador**")
        if participante:
            st.caption(
                f"Participante **{participante.get('id', '—')}** · {participante.get('perfil', '')} · "
                "Estudo TFM — SOC Gamificado"
            )
        st.divider()

        saude = _get("/health")
        if isinstance(saude, dict) and saude.get("status") == "online":
            st.success("🟢 Ligado ao SOC")
        else:
            st.error("🔴 Sem ligação ao SOC")
            st.caption("Tenta de novo daqui a pouco ou avisa a equipa de TI.")
        st.divider()

        if participante:
            total_r = participante.get("total_rondas", 5) or 5
            rondas = participante.get("rondas_concluidas", 0)
            if _pratica_pendente(participante):
                st.metric("Estudo TFM", "🧪 Prática",
                          help="Começa pelo cenário de prática (não conta); depois seguem-se os casos do estudo.")
                st.progress(0.0, text=f"Depois: 0/{total_r} casos")
            else:
                st.metric("Estudo TFM", f"{rondas}/{total_r}",
                          help="Casos do estudo já concluídos. Começa sempre por aqui.")
                st.progress(min(1.0, rondas / total_r))

        if profile:
            risk = profile.get("risk_score")
            risk = 50.0 if risk is None else risk
            level = profile.get("level", 1)
            st.metric("Nível", f"⭐ {level}", help="O teu nível sobe à medida que acumulas XP.")
            lp = profile.get("level_progress") or {}
            if lp.get("xp_needed"):
                falta = lp["xp_needed"] - lp.get("xp_in_level", 0)
                st.progress(max(0.0, min(1.0, (lp.get("progress_pct") or 0) / 100)),
                            text=f"Faltam {falta} pontos para o nível {level + 1}")
            st.metric(
                "Pontos (XP)", profile.get("xp_points", 0),
                help="Pontos de experiência. Ganhas XP ao fazer missões e ao reportar emails suspeitos.",
            )
            st.metric(
                "Missões feitas", f"{n_feitas}/{n_total}",
                help=("Missões que já fizeste / missões disponíveis. "
                      f"Aprovadas (70% ou mais): {profile.get('missions_completed', 0)}."),
            )
            st.metric(
                "Risco", risco.etiqueta(risk),
                help=(
                    "Mede a probabilidade de caíres num ataque, de 0 (ótimo) a 100. Começas com um "
                    "valor inicial, antes de qualquer treino; desce quando fazes missões e reportas emails. "
                    "🟢 Baixo: abaixo de 20 · 🟡 Médio: 20 a 50 · 🔴 Alto: 50 ou mais — quanto mais baixo, melhor."
                ),
            )
            if risco.nivel(risk) == "Alto" and n_feitas == 0:
                # Toda a gente começa em 50 (= Alto): dizer que é o ponto de partida, não uma falha.
                st.caption(
                    "🔴 Começaste no nível de base, igual para todos — não é uma nota. "
                    "Completa missões e reporta emails suspeitos para o teu risco descer."
                )
            _expander_badges(profile)
        elif participante is None:
            st.info("ℹ️ Esta conta não está associada a um perfil de gamificação (conta de demonstração).")

        st.divider()
        if st.button("❓ Guia rápido", use_container_width=True, key="colab_guia_btn"):
            _dialogo_guia(participante)


def _proximo_passo(profile_user_id: Optional[int], profile: Optional[dict], participante: Optional[dict],
                   scenarios: list, feitas: list) -> None:
    """UM único cartão com o que fazer a seguir (Estudo por fazer → missão sugerida → reportar)."""
    if participante:
        total_r = participante.get("total_rondas", 5)
        rondas = participante.get("rondas_concluidas", 0)
    else:
        total_r = rondas = 0

    with st.container(border=True):
        txt, btn = st.columns([4, 1.4], vertical_alignment="center")
        if rondas < total_r:
            txt.markdown(
                (f"🧪 **Começa pelo Estudo** — primeiro **1 cenário de prática** (não conta), depois "
                 f"**{total_r} casos** (90 segundos cada). " if _pratica_pendente(participante) else
                 f"🧪 **Começa pelo Estudo** — tens **{total_r - rondas} de {total_r} casos** por fazer "
                 "(90 segundos cada). ")
                + "As tuas respostas contam para o teu risco e para o risco da empresa."
            )
            btn.button(
                "Ir para o Estudo", type="primary", use_container_width=True,
                key="colab_estudo_btn", on_click=_ir_para, args=(TAB_ESTUDO,),
            )
            return
        if not profile or profile_user_id is None:
            txt.markdown("🚩 **Recebeste um email estranho?** Reporta-o — ganhas XP mesmo que seja inofensivo.")
            btn.button("Reportar um email", use_container_width=True, key="colab_next_btn",
                       on_click=_ir_para, args=(TAB_REPORTAR,))
            return
        xp = profile.get("xp_points", 0)
        pendentes = _por_fazer(scenarios, feitas, profile_user_id)
        if pendentes:
            sc = pendentes[0]
            criada_para_mim = sc.get("target_user_id") == profile_user_id
            intro = (
                "🎯 **Tens uma missão criada para ti**" if criada_para_mim
                else "🚀 **A tua primeira tarefa**" if not xp
                else "👉 **Próximo passo**"
            )
            txt.markdown(f"{intro}: joga **{sc['title']}** — {_missao_resumo(sc)}")
            btn.button(
                "Jogar esta missão", type="primary",
                use_container_width=True, key="colab_next_btn",
                on_click=_ir_para, args=(TAB_MISSOES, sc["id"]),
            )
        else:
            txt.markdown(
                "🎉 **Missões todas feitas!** Agora o mais útil é reportares "
                "qualquer email estranho que recebas."
            )
            btn.button(
                "Reportar um email", use_container_width=True, key="colab_next_btn",
                on_click=_ir_para, args=(TAB_REPORTAR,),
            )


def _atualizar_agora() -> None:
    _get_cached.clear()
    st.toast(f"Dados atualizados às {datetime.now():%H:%M:%S}.", icon="🔄")


# ------------------------------------------------------------------ #
# Entrada
# ------------------------------------------------------------------ #

def render(user: dict) -> None:
    profile_user_id = user.get("user_id")
    st.session_state["_colab_lidos_em"] = None   # idade dos dados desta execução (ver _get)

    profile = None
    if profile_user_id is not None:
        profile = _get(f"/api/gamification/stats/{profile_user_id}")
        if not isinstance(profile, dict) or "error" in profile:
            profile = None

    participante = _meu_participante(profile_user_id)
    areas = _areas(participante)
    todas = [t for tabs in areas.values() for t in tabs]
    primeira_area = next(iter(areas))

    # Ao entrar: participantes abrem no Estudo; os restantes na primeira área.
    username = user.get("username") or ""
    if st.session_state.get(_NAV_INIT_KEY) != username:
        st.session_state[_TAB_KEY] = todas[0]
        st.session_state[_NAV_INIT_KEY] = username
    if st.session_state.get(_TAB_KEY) not in todas:
        st.session_state.pop(_TAB_KEY, None)

    # A área segue a tab ativa: os botões «Ir para…» (_ir_para) podem saltar de área.
    tab_atual = st.session_state.get(_TAB_KEY)
    area_da_tab = next((a for a, tabs in areas.items() if tab_atual in tabs), None)
    if area_da_tab:
        st.session_state[_AREA_KEY] = area_da_tab
    elif st.session_state.get(_AREA_KEY) not in areas:
        st.session_state[_AREA_KEY] = primeira_area

    scenarios, feitas, n_feitas, n_total = _numeros(profile_user_id)
    _sidebar_portal(profile, participante, n_feitas, n_total)

    # ---- Navegação: áreas + hora dos dados (igual à dashboard de staff) ----
    nav_area, nav_dados = st.columns([3, 2], vertical_alignment="center")
    with nav_area:
        area = st.segmented_control(
            "Área", list(areas), key=_AREA_KEY, required=True,
            on_change=_ao_mudar_area, label_visibility="collapsed",
        ) or primeira_area
    dados_slot = nav_dados.empty()

    # O cartão «próximo passo» não aparece dentro do próprio Estudo (já se está lá).
    if area != "🧪 Estudo":
        _proximo_passo(profile_user_id, profile, participante, scenarios, feitas)

    nomes = areas[area]
    if st.session_state.get(_TAB_KEY) not in nomes:
        st.session_state.pop(_TAB_KEY, None)
    # Tabs com estado: só o separador aberto é desenhado. Antes, cada clique
    # redesenhava todos os separadores e repetia todos os pedidos à API.
    tabs = st.tabs(nomes, key=_TAB_KEY, on_change="rerun")
    ativa = st.session_state.get(_TAB_KEY) or nomes[0]
    conteudo = _conteudo(profile_user_id, participante)
    for nome_tab, tab in zip(nomes, tabs):
        if nome_tab == ativa:
            with tab:
                conteudo[nome_tab]()

    # ---- Hora dos dados: preenchida no fim, quando já correram os pedidos ----
    lidos = st.session_state.get("_colab_lidos_em")
    with dados_slot.container(horizontal=True, horizontal_alignment="right", vertical_alignment="center"):
        if lidos is not None:
            idade = int((datetime.now() - lidos).total_seconds())
            st.caption(
                f"🕒 Dados de {lidos:%H:%M:%S}" + (f" (há {idade} s)" if idade >= 2 else ""),
                help="Para a página responder depressa, os dados ficam guardados alguns segundos. "
                     "Usa «Atualizar» para os ler de novo.",
                width="content",
            )
        st.button("🔄 Atualizar", key="colab_refresh", on_click=_atualizar_agora,
                  help="Volta a ler os dados agora.")

    # Guia rápido: abre sozinho só no primeiro acesso desta conta.
    if ui_state.primeira_vez(username, "guia_portal"):
        _dialogo_guia(participante)


def _conteudo(profile_user_id: Optional[int], participante: Optional[dict]) -> dict:
    return {
        TAB_MISSOES: lambda: _gam_missoes(profile_user_id),
        TAB_REPORTAR: lambda: _gam_reportar(profile_user_id),
        TAB_RANK: lambda: _gam_leaderboard(profile_user_id),
        TAB_GUIAS: _tab_playbooks,
        TAB_INC: lambda: _tab_incidentes(profile_user_id),
        TAB_ESTUDO: lambda: _tab_estudo(participante),
    }


def _expander_badges(profile: dict) -> None:
    badges = profile.get("badges") or []
    with st.expander(f"🏅 As tuas medalhas ({len(badges)} de {len(_BADGE_LEGENDA)})"):
        for cod, legenda in _BADGE_LEGENDA.items():
            st.markdown(f"- ✅ {legenda}" if cod in badges else f"- 🔒 :gray[{legenda}]")
        for cod in badges:
            if cod not in _BADGE_LEGENDA:
                st.markdown(f"- ✅ `{cod}`")


# ------------------------------------------------------------------ #
# Guia rápido
# ------------------------------------------------------------------ #

_AJUDA_AREAS = """
**🧭 O portal está dividido em áreas** — escolhe-as no **topo da página**:

| Área | O que tem |
|---|---|
{linha_estudo}| 🎓 **Treino** | **🎯 Missões** (casos práticos com perguntas; cada uma dá XP e só se faz uma vez) e **🏆 Classificação** |
| 🛡️ **Segurança** | **🚩 Reportar email**, **📋 Guias de segurança** (só consulta) e **🚨 Incidentes** (casos abertos pela equipa) |

Na **barra lateral, à esquerda**, vês os teus números (nível, XP, missões, risco) e as tuas medalhas 🏅.
Se não a vês, carrega em **»**, no canto superior esquerdo.
"""

_AJUDA_NUMEROS = """
**Os teus números, explicados**

- **Pontos (XP)** — ganhas pontos por responder bem, treinar e reportar; fazem subir o teu **Nível** ⭐.
- **Risco** — a probabilidade de caíres num ataque, de 0 a 100. **Quanto mais baixo, melhor.**
  Começas com um valor inicial, igual para todos (não é uma nota), e desce sempre que treinas ou reportas.
  🟢 Baixo: abaixo de 20 · 🟡 Médio: 20 a 50 · 🔴 Alto: 50 ou mais.
- Só tu vês o teu perfil; os colegas só veem a tua posição na classificação.

💡 **Não tenhas medo de errar:** falhar uma missão ou reportar um email inofensivo nunca te tira XP.
"""


def _ajuda_participante(participante: dict) -> str:
    total = participante.get("total_rondas", 5)
    linha = "| 🧪 **Estudo** | Os casos do estudo. **Começa aqui.** |\n"
    return f"""
**🧪 Começa pelo Estudo — é o mais importante.**

Estás inscrito num estudo académico (um trabalho de mestrado, "TFM") como participante
**{participante['id']}**. Ao entrares, o portal abre logo na área **🧪 Estudo**. Na barra lateral
vês quantos casos já fizeste (ex.: `1/{total}`).

Recebes **{total} casos**, um de cada vez. Cada caso tem três passos:

1. ⚙️ **Preparar cenário** — o cronómetro **ainda não** conta;
2. ▶️ **Mostrar alerta e começar** — tens **90 segundos** para escolher a resposta;
3. 📖 **Debriefing** — vês se acertaste e porquê. Lê-o antes de carregares em *Próximo cenário*.

- **Porque é importante:** cada resposta atualiza o teu **risco**. A média do risco de
  todos os colaboradores é o **risco da empresa**.
- Faz cada caso quando tiveres **1–2 minutos sem interrupções** e responde por instinto, sem pesquisar.
- Os resultados são anónimos e agregados por grupo — errar não tem consequências para ti.

---
{_AJUDA_AREAS.format(linha_estudo=linha)}
---
{_AJUDA_NUMEROS}
"""


def _ajuda_geral() -> str:
    return f"""
**O objetivo é simples:** treinares, em jeito de jogo, a tua reação a incidentes de segurança —
reconhecer a ameaça, decidir o que fazer e reportar (por exemplo, um email fraudulento).
Quanto mais treinas, mais baixo fica o teu risco e mais protegida fica a empresa.

**O que deves fazer aqui:**

1. 🎯 **Treinar** — em **🎓 Treino → 🎯 Missões**, joga casos práticos com perguntas de escolha múltipla.
2. 🚩 **Reportar** — recebeste um email estranho? Vai a **🛡️ Segurança → 🚩 Reportar email**
   e reporta-o em 30 segundos. Ganhas XP mesmo que afinal seja inofensivo.
3. 📈 **Acompanhar** — vê o teu progresso na barra lateral e compara-te com os colegas
   em **🏆 Classificação**.

---
{_AJUDA_AREAS.format(linha_estudo="")}
---
{_AJUDA_NUMEROS}
"""


@st.dialog("❓ Guia rápido do portal", width="large")
def _dialogo_guia(participante: Optional[dict]) -> None:
    st.markdown(_ajuda_participante(participante) if participante else _ajuda_geral())
    if st.button("Começar", type="primary", width="stretch", key="colab_guia_ok"):
        st.rerun()
