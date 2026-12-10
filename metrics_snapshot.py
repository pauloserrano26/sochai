"""
metrics_snapshot.py — Resumo consolidado das métricas do SOCHAI e comparação
entre momentos no tempo.

PORQUÊ
------
A dashboard mostra sempre o estado *atual*. Isso responde a "como estamos?" mas
não a "melhorámos?" — que é a pergunta do protótipo: o ciclo
incidente → cenário → missão/simulação → resposta do colaborador reduz o Risk
Score médio da organização e o risco do fator humano?

Para responder é preciso fixar uma **linha de base (T0)** antes de o ciclo
arrancar e voltar a medir depois. Este módulo produz esse resumo (build_summary)
e compara dois resumos métrica a métrica (compare), declarando para cada uma o
sentido desejado (descer / subir) para que a leitura de "melhorou" não fique ao
critério de quem olha.

LIMITE METODOLÓGICO (importante para a leitura dos resultados)
-------------------------------------------------------------
O HRS é calculado A PARTIR das missões de treino (GamificationEngine.
update_risk_score). Mostrar que "treinaram e o HRS desceu" é, por si só,
circular. As métricas de **comportamento observado** — taxa de cliques,
resiliência a phishing, tempo até à ação, reportes espontâneos — não entram
nessa fórmula e são, por isso, a evidência independente. O resumo separa-as
(secção `comportamento`) das derivadas do score (secção `risco_humano`).
A análise inferencial completa (testes de significância, dose-resposta,
validade preditiva) está em `analise_eficacia.py`; este módulo é a camada
descritiva que alimenta a dashboard.
"""

import statistics
import uuid
from datetime import datetime
from typing import Dict, List, Optional

from sqlalchemy.orm import Session

from database import (
    Asset, Incident, MetricSnapshot, PhishingCampaign, PhishingReport,
    PhishingTarget, RiskEvent, User, UserMission,
)

# Peso de cada colaborador no índice organizacional ponderado (HRI), pela
# criticidade do ativo que lhe está associado. Mesmos pesos que
# analise_eficacia.CRITICALITY_WEIGHTS — replicados aqui em vez de importados
# porque esse módulo puxa numpy/scipy/sklearn, que não têm de ser carregados
# pela API só para desenhar um cartão na dashboard.
CRITICALITY_WEIGHTS = {"CRITICO": 4.0, "ALTO": 3.0, "MEDIO": 2.0, "BAIXO": 1.0}
DEFAULT_WEIGHT = 1.0

# Bandas de HRS: escala única da aplicação, definida em risco.py.
from risco import BAND_HIGH, BAND_LOW  # noqa: E402

# Proxy de "incidente de origem humana" por palavra-chave no tipo/título/
# descrição. A tabela `incidents` não tem campo de causa-raiz, por isso isto é
# uma aproximação — não uma atribuição de causa. Alinhado com
# analise_eficacia.HUMAN_FACTOR_TYPES.
HUMAN_FACTOR_KEYWORDS = (
    "phishing", "social", "engenharia social", "ransomware", "malware",
    "credential", "email suspeito", "usb", "pretexting", "bec", "fraude",
)


# ------------------------------------------------------------------ #
# Helpers
# ------------------------------------------------------------------ #

def _round(value: Optional[float], digits: int = 1) -> Optional[float]:
    return None if value is None else round(float(value), digits)


def _pct(part: float, total: float, digits: int = 1) -> Optional[float]:
    return round(part / total * 100, digits) if total else None


def _mean(values: List[float]) -> Optional[float]:
    return round(sum(values) / len(values), 1) if values else None


def _is_human_origin(inc: Incident) -> bool:
    haystack = " ".join(filter(None, [
        (inc.alert_data or {}).get("type") if isinstance(inc.alert_data, dict) else None,
        inc.title, inc.description, inc.playbook_id,
    ])).lower()
    return any(kw in haystack for kw in HUMAN_FACTOR_KEYWORDS)


def _percentile(values: List[float], p: float) -> Optional[float]:
    """Percentil por interpolação linear; evita a dependência do numpy."""
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 1)
    pos = (len(ordered) - 1) * p
    low, high = int(pos), min(int(pos) + 1, len(ordered) - 1)
    return round(ordered[low] + (ordered[high] - ordered[low]) * (pos - low), 1)


# ------------------------------------------------------------------ #
# Resumo consolidado
# ------------------------------------------------------------------ #

def build_summary(db: Session, kpis: Optional[Dict] = None,
                  hitl: Optional[Dict] = None, soar: Optional[Dict] = None) -> Dict:
    """
    Reúne num único dicionário tudo o que a dashboard mostra disperso.

    `kpis`, `hitl` e `soar` são injetados por quem chama (api_main) para não
    duplicar a lógica de `_compute_kpis`, `hitl_manager.stats()` e
    `soar_executor.summary()`, que vivem noutras camadas.
    """
    kpis, hitl, soar = kpis or {}, hitl or {}, soar or {}

    users_all = db.query(User).all()
    # 'admin' é conta de sistema, não colaborador — incluí-la distorce o HRS
    # médio da organização. Mesmo critério do separador Resultados.
    staff = [u for u in users_all if (u.role or "").lower() != "admin"] or users_all

    return {
        "gerado_em": datetime.utcnow().isoformat(timespec="seconds"),
        "organizacao": _org_section(db, users_all, staff),
        "risco_humano": _human_risk_section(db, staff),
        "formacao": _training_section(db, staff),
        "comportamento": _behaviour_section(db),
        "incidentes": _incidents_section(db),
        "operacao": _ops_section(kpis, hitl, soar),
    }


def _org_section(db: Session, users_all: List[User], staff: List[User]) -> Dict:
    assets = db.query(Asset).filter(Asset.is_active == True).all()  # noqa: E712
    by_crit: Dict[str, int] = {}
    for a in assets:
        by_crit[(a.criticality or "—").upper()] = by_crit.get((a.criticality or "—").upper(), 0) + 1
    return {
        "colaboradores": len(staff),
        "contas_totais": len(users_all),
        "departamentos": len({(u.department or "—") for u in staff}),
        "ativos": len(assets),
        "ativos_por_criticidade": by_crit,
        "colaboradores_com_ativo": sum(1 for u in staff if u.asset_id),
    }


def _human_risk_section(db: Session, staff: List[User]) -> Dict:
    scores = [float(u.risk_score or 0) for u in staff]
    high = [s for s in scores if s >= BAND_HIGH]
    low = [s for s in scores if s < BAND_LOW]

    # HRI: média ponderada pela criticidade do ativo associado. Uma média
    # simples esconde a concentração de risco — poucas pessoas de risco alto
    # com acesso crítico pesam mais do que muitas de risco baixo sem acesso.
    weights, weighted = [], []
    for u in staff:
        crit = (u.asset.criticality if u.asset else None) or ""
        w = CRITICALITY_WEIGHTS.get(crit.upper(), DEFAULT_WEIGHT)
        weights.append(w)
        weighted.append(float(u.risk_score or 0) * w)
    hri = round(sum(weighted) / sum(weights), 1) if sum(weights) else None

    by_dept: Dict[str, List[float]] = {}
    for u in staff:
        by_dept.setdefault(u.department or "—", []).append(float(u.risk_score or 0))

    events = db.query(RiskEvent).all()
    deltas_by_type: Dict[str, float] = {}
    for e in events:
        deltas_by_type[e.event_type or "—"] = round(
            deltas_by_type.get(e.event_type or "—", 0.0) + float(e.risk_delta or 0), 2
        )

    return {
        "hrs_medio": _mean(scores),
        "hrs_mediana": _round(statistics.median(scores)) if scores else None,
        "hrs_desvio_padrao": _round(statistics.pstdev(scores)) if len(scores) > 1 else 0.0,
        "hrs_p90": _percentile(scores, 0.90),
        "hrs_minimo": _round(min(scores)) if scores else None,
        "hrs_maximo": _round(max(scores)) if scores else None,
        "hri_ponderado_criticidade": hri,
        "delta_ponderacao": _round(hri - _mean(scores)) if hri is not None and scores else None,
        "n_risco_alto": len(high),
        "pct_risco_alto": _pct(len(high), len(scores)),
        "n_risco_baixo": len(low),
        "pct_risco_baixo": _pct(len(low), len(scores)),
        "bandas": {
            "baixo_<20": len(low),
            "medio_20_50": len(scores) - len(low) - len(high),
            "alto_>=50": len(high),
        },
        "por_departamento": sorted(
            [{"departamento": d, "colaboradores": len(v), "hrs_medio": _mean(v)}
             for d, v in by_dept.items()],
            key=lambda r: (r["hrs_medio"] is None, -(r["hrs_medio"] or 0)),
        ),
        "eventos_risco_registados": len(events),
        "delta_hrs_acumulado": round(sum(float(e.risk_delta or 0) for e in events), 2),
        "delta_hrs_por_tipo_evento": deltas_by_type,
    }


def _training_section(db: Session, staff: List[User]) -> Dict:
    attempted = sum(int(u.total_missions or 0) for u in staff)
    passed = sum(int(u.missions_completed or 0) for u in staff)
    trained = sum(1 for u in staff if (u.missions_completed or 0) > 0)
    xp = [int(u.xp_points or 0) for u in staff]
    levels = [int(u.level or 1) for u in staff]

    # O score de cada missão só é persistido em RiskEvent: submit_mission
    # atualiza os contadores do User e regista o evento de risco, mas não cria
    # linha em UserMission. A tabela é lida na mesma caso venha a ser povoada.
    mission_scores = [
        float(e.score_percentage)
        for e in db.query(RiskEvent).filter(
            RiskEvent.event_type == "mission", RiskEvent.score_percentage.isnot(None)
        ).all()
    ] or [
        float(m.score_percentage or 0)
        for m in db.query(UserMission).filter(UserMission.status == "completed").all()
    ]

    return {
        "missoes_realizadas": attempted,
        "missoes_aprovadas": passed,
        "taxa_aprovacao_pct": _pct(passed, attempted),
        "score_medio_missoes_pct": _mean(mission_scores),
        "colaboradores_com_formacao": trained,
        "cobertura_formacao_pct": _pct(trained, len(staff)),
        "xp_total": sum(xp),
        "xp_medio": _mean([float(x) for x in xp]),
        "nivel_medio": _mean([float(lv) for lv in levels]),
        "badges_atribuidos": sum(len(u.badges or []) for u in staff),
    }


def _behaviour_section(db: Session) -> Dict:
    """
    Comportamento observado — a evidência que NÃO entra na fórmula do HRS.
    É esta secção que sustenta a afirmação de eficácia; ver docstring do módulo.
    """
    campaigns = db.query(PhishingCampaign).all()
    targets = db.query(PhishingTarget).all()

    counts = {"clicked": 0, "reported": 0, "ignored": 0, "pending": 0}
    times: List[float] = []
    for t in targets:
        counts[t.outcome or "pending"] = counts.get(t.outcome or "pending", 0) + 1
        if t.time_to_action_seconds:
            times.append(float(t.time_to_action_seconds))

    engaged = counts["reported"] + counts["clicked"]
    reports = db.query(PhishingReport).all()

    return {
        "campanhas": len(campaigns),
        "alvos": len(targets),
        "cliques": counts["clicked"],
        "reportes_em_simulacao": counts["reported"],
        "ignorados": counts["ignored"],
        "pendentes": counts["pending"],
        "click_rate_pct": _pct(counts["clicked"], len(targets)),
        "report_rate_pct": _pct(counts["reported"], len(targets)),
        "resilience_rate_pct": _pct(counts["reported"], engaged),
        "credenciais_submetidas": sum(1 for t in targets if t.submitted_credentials),
        "tempo_medio_ate_acao_s": _mean(times),
        "tempo_mediano_ate_acao_s": _round(statistics.median(times)) if times else None,
        "reportes_espontaneos": len(reports),
        "reportes_confirmados_maliciosos": sum(1 for r in reports if r.verdict == "malicious"),
        "reportes_pendentes_triagem": sum(1 for r in reports if r.verdict == "pending"),
    }


def _incidents_section(db: Session) -> Dict:
    incidents = db.query(Incident).all()
    by_sev: Dict[str, int] = {}
    for i in incidents:
        by_sev[(i.severity or "—").upper()] = by_sev.get((i.severity or "—").upper(), 0) + 1
    human = [i for i in incidents if _is_human_origin(i)]

    return {
        "total": len(incidents),
        "abertos": sum(1 for i in incidents if i.status == "open"),
        "investigacao": sum(1 for i in incidents if i.status == "investigating"),
        "resolvidos": sum(1 for i in incidents if i.status in ("resolved", "closed")),
        "true_positive": sum(1 for i in incidents if i.is_true_positive is True),
        "false_positive": sum(1 for i in incidents if i.is_true_positive is False),
        "por_severidade": by_sev,
        "criticos_por_fechar": sum(
            1 for i in incidents
            if (i.severity or "").upper() == "CRITICA" and i.status in ("open", "investigating")
        ),
        "origem_humana": len(human),
        "origem_humana_pct": _pct(len(human), len(incidents)),
        "origem_humana_nota": "proxy por palavra-chave — a tabela incidents não regista causa-raiz",
    }


def _ops_section(kpis: Dict, hitl: Dict, soar: Dict) -> Dict:
    return {
        "mtti_minutos": kpis.get("mtti_minutes"),
        "mttr_minutos": kpis.get("mttr_minutes"),
        "sla_cumprimento_pct": kpis.get("sla_compliance_pct"),
        "falsos_positivos_pct": kpis.get("false_positive_rate_pct"),
        "alertas_por_confirmado": kpis.get("alerts_per_confirmed_incident"),
        "hitl_revisoes": hitl.get("total_reviewed", 0),
        "hitl_pendentes": hitl.get("pending_count", 0),
        "hitl_sla_pct": hitl.get("sla_compliance_pct"),
        "soar_acoes": soar.get("total_actions", 0),
        "soar_sucesso": soar.get("success", 0),
    }


# ------------------------------------------------------------------ #
# Métricas de cabeçalho e comparação entre momentos
# ------------------------------------------------------------------ #

# (chave, secção, campo, rótulo, sentido desejado, unidade, grupo)
#   sentido "down" = melhorar é descer; "up" = melhorar é subir;
#   "flat" = métrica de contexto/volume, sem juízo de valor.
METRIC_SPECS = [
    ("hrs_medio", "risco_humano", "hrs_medio", "HRS médio da organização", "down", "pts", "Risco humano"),
    ("hri_ponderado", "risco_humano", "hri_ponderado_criticidade", "HRI ponderado pela criticidade", "down", "pts", "Risco humano"),
    ("hrs_mediana", "risco_humano", "hrs_mediana", "HRS mediano", "down", "pts", "Risco humano"),
    ("hrs_p90", "risco_humano", "hrs_p90", "HRS no percentil 90 (cauda)", "down", "pts", "Risco humano"),
    ("pct_risco_alto", "risco_humano", "pct_risco_alto", "Colaboradores em risco alto (≥50)", "down", "%", "Risco humano"),
    ("pct_risco_baixo", "risco_humano", "pct_risco_baixo", "Colaboradores em risco baixo (<20)", "up", "%", "Risco humano"),
    ("hrs_desvio_padrao", "risco_humano", "hrs_desvio_padrao", "Dispersão do HRS (desvio-padrão)", "down", "pts", "Risco humano"),

    ("click_rate_pct", "comportamento", "click_rate_pct", "Taxa de cliques na isca", "down", "%", "Comportamento observado"),
    ("resilience_rate_pct", "comportamento", "resilience_rate_pct", "Resilience rate (reportes / interações)", "up", "%", "Comportamento observado"),
    ("report_rate_pct", "comportamento", "report_rate_pct", "Taxa de reporte em simulação", "up", "%", "Comportamento observado"),
    ("credenciais_submetidas", "comportamento", "credenciais_submetidas", "Credenciais submetidas em simulação", "down", "n", "Comportamento observado"),
    ("reportes_espontaneos", "comportamento", "reportes_espontaneos", "Reportes espontâneos de email", "up", "n", "Comportamento observado"),
    ("tempo_mediano_ate_acao_s", "comportamento", "tempo_mediano_ate_acao_s", "Tempo mediano até à ação", "flat", "s", "Comportamento observado"),

    ("cobertura_formacao_pct", "formacao", "cobertura_formacao_pct", "Cobertura de formação", "up", "%", "Formação"),
    ("missoes_aprovadas", "formacao", "missoes_aprovadas", "Missões aprovadas", "up", "n", "Formação"),
    ("taxa_aprovacao_pct", "formacao", "taxa_aprovacao_pct", "Taxa de aprovação em missões", "up", "%", "Formação"),
    ("score_medio_missoes_pct", "formacao", "score_medio_missoes_pct", "Score médio nas missões", "up", "%", "Formação"),
    ("xp_total", "formacao", "xp_total", "XP total acumulado", "up", "xp", "Formação"),
    ("nivel_medio", "formacao", "nivel_medio", "Nível médio", "up", "n", "Formação"),

    ("incidentes_total", "incidentes", "total", "Incidentes registados", "flat", "n", "Incidentes"),
    ("origem_humana", "incidentes", "origem_humana", "Incidentes de origem humana", "down", "n", "Incidentes"),
    ("origem_humana_pct", "incidentes", "origem_humana_pct", "Peso dos incidentes de origem humana", "down", "%", "Incidentes"),
    ("criticos_por_fechar", "incidentes", "criticos_por_fechar", "Críticos por fechar", "down", "n", "Incidentes"),

    ("mttr_minutos", "operacao", "mttr_minutos", "MTTR", "down", "min", "Operação do SOC"),
    ("mtti_minutos", "operacao", "mtti_minutos", "MTTI", "down", "min", "Operação do SOC"),
    ("sla_cumprimento_pct", "operacao", "sla_cumprimento_pct", "Incidentes dentro do SLA", "up", "%", "Operação do SOC"),
    ("falsos_positivos_pct", "operacao", "falsos_positivos_pct", "Taxa de falsos positivos", "down", "%", "Operação do SOC"),
]

# Métricas que sustentam a leitura de eficácia do protótipo (as que entram no
# índice-resumo). Deliberadamente misturam score derivado (HRS/HRI) e
# comportamento observado (cliques, resiliência) — ver limite metodológico.
HEADLINE_KEYS = [
    "hrs_medio", "hri_ponderado", "pct_risco_alto",
    "click_rate_pct", "resilience_rate_pct", "cobertura_formacao_pct",
]


def headline(summary: Dict) -> Dict:
    """Extrai as colunas desnormalizadas guardadas com cada snapshot."""
    rh = summary.get("risco_humano", {})
    cp = summary.get("comportamento", {})
    fm = summary.get("formacao", {})
    inc = summary.get("incidentes", {})
    return {
        "hrs_medio": rh.get("hrs_medio"),
        "hri_ponderado": rh.get("hri_ponderado_criticidade"),
        "pct_risco_alto": rh.get("pct_risco_alto"),
        "resilience_rate_pct": cp.get("resilience_rate_pct"),
        "cobertura_formacao_pct": fm.get("cobertura_formacao_pct"),
        "incidentes_total": inc.get("total"),
        "missoes_concluidas": fm.get("missoes_aprovadas"),
    }


def compare(base: Dict, target: Dict) -> Dict:
    """
    Compara dois resumos métrica a métrica.

    Para cada métrica devolve o valor na base, no alvo, a variação absoluta e
    relativa, e um veredito ('melhorou' / 'piorou' / 'igual' / 'sem dados')
    obtido do sentido desejado declarado em METRIC_SPECS — nunca do sinal da
    variação em bruto, que para 'HRS médio' e 'resiliência' aponta em sentidos
    opostos.
    """
    rows = []
    for key, section, field, label, goal, unit, group in METRIC_SPECS:
        v0 = (base.get(section) or {}).get(field)
        v1 = (target.get(section) or {}).get(field)

        if v0 is None or v1 is None:
            rows.append({
                "key": key, "label": label, "grupo": group, "unidade": unit, "objetivo": goal,
                "base": v0, "atual": v1, "delta": None, "delta_pct": None,
                "veredito": "sem dados",
            })
            continue

        delta = round(float(v1) - float(v0), 2)
        delta_pct = round(delta / abs(float(v0)) * 100, 1) if float(v0) else None

        if goal == "flat" or delta == 0:
            verdict = "igual" if delta == 0 else "contexto"
        elif (goal == "down" and delta < 0) or (goal == "up" and delta > 0):
            verdict = "melhorou"
        else:
            verdict = "piorou"

        rows.append({
            "key": key, "label": label, "grupo": group, "unidade": unit, "objetivo": goal,
            "base": v0, "atual": v1, "delta": delta, "delta_pct": delta_pct,
            "veredito": verdict,
        })

    headline_rows = [r for r in rows if r["key"] in HEADLINE_KEYS]
    scored = [r for r in headline_rows if r["veredito"] in ("melhorou", "piorou", "igual")]
    improved = sum(1 for r in scored if r["veredito"] == "melhorou")

    hrs = next((r for r in rows if r["key"] == "hrs_medio"), None)

    return {
        "base_gerado_em": base.get("gerado_em"),
        "alvo_gerado_em": target.get("gerado_em"),
        "metricas": rows,
        "veredito_global": {
            "metricas_avaliadas": len(scored),
            "melhoraram": improved,
            "pioraram": sum(1 for r in scored if r["veredito"] == "piorou"),
            "iguais": sum(1 for r in scored if r["veredito"] == "igual"),
            "indice_eficacia_pct": _pct(improved, len(scored)),
            "reducao_hrs_medio": hrs["delta"] if hrs else None,
            "reducao_hrs_medio_pct": hrs["delta_pct"] if hrs else None,
        },
        "nota_metodologica": (
            "O HRS deriva das missões de treino, pelo que a sua descida não é, "
            "isoladamente, prova de eficácia. A evidência independente está no "
            "grupo 'Comportamento observado' (cliques, resiliência, reportes), "
            "que não entra na fórmula do score. Para testes de significância "
            "estatística ver analise_eficacia.py."
        ),
    }


# ------------------------------------------------------------------ #
# Persistência
# ------------------------------------------------------------------ #

#   baseline — o T0 de referência (só um ativo de cada vez)
#   medicao  — medição de acompanhamento pedida explicitamente
#   auto     — capturada pelo pipeline a cada incidente ingerido
KINDS = ("baseline", "medicao", "auto")


def snapshot_to_dict(s: MetricSnapshot, include_payload: bool = False) -> Dict:
    out = {
        "snapshot_id": s.snapshot_id,
        "label": s.label,
        "notes": s.notes,
        "kind": s.kind,
        "created_by": s.created_by,
        "trigger_ref": s.trigger_ref,
        "created_at": s.created_at.isoformat() if s.created_at else None,
        "hrs_medio": s.hrs_medio,
        "hri_ponderado": s.hri_ponderado,
        "pct_risco_alto": s.pct_risco_alto,
        "resilience_rate_pct": s.resilience_rate_pct,
        "cobertura_formacao_pct": s.cobertura_formacao_pct,
        "incidentes_total": s.incidentes_total,
        "missoes_concluidas": s.missoes_concluidas,
    }
    if include_payload:
        out["payload"] = s.payload
    return out


def persist(db: Session, summary: Dict, label: str, notes: str = "",
            kind: str = "medicao", created_by: Optional[str] = None,
            trigger_ref: Optional[str] = None) -> MetricSnapshot:
    """
    Grava um resumo. Só existe uma linha de base ativa: marcar um snapshot como
    'baseline' despromove o anterior a 'medicao', para que a comparação por
    omissão tenha sempre um T0 inequívoco.
    """
    if kind == "baseline":
        for prev in db.query(MetricSnapshot).filter(MetricSnapshot.kind == "baseline").all():
            prev.kind = "medicao"

    head = headline(summary)
    snap = MetricSnapshot(
        snapshot_id=f"SNP-{datetime.utcnow():%Y%m%d%H%M%S}-{uuid.uuid4().hex[:4]}",
        label=label.strip() or f"Medição {datetime.utcnow():%Y-%m-%d %H:%M}",
        notes=(notes or "").strip(),
        kind=kind,
        created_by=created_by,
        trigger_ref=trigger_ref,
        payload=summary,
        **head,
    )
    db.add(snap)
    db.commit()
    db.refresh(snap)
    return snap
