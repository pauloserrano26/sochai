# -*- coding: utf-8 -*-
"""
Qualidade da triagem automática de reportes de phishing: com o original do email
(cabeçalhos, SPF/DKIM/DMARC, IP, anexos) vs reportes preenchidos à mão.

A referência ("verdade") é o veredicto do analista. Para cada grupo mede-se:
  - indecisos:          a triagem deu "pending" e passou a decisão ao analista
  - falsos alarmes:     a triagem disse "ameaça", o analista disse "inofensivo"
  - ameaças falhadas:   a triagem disse "inofensivo", o analista confirmou phishing
  - acerto:             triagem e analista de acordo, entre os casos que a triagem decidiu
  - tempo até veredicto: do reporte à 1.ª revisão do analista

Ficam de fora da qualidade da triagem:
  - reportes ligados automaticamente a uma campanha de simulação (triagem "simulated"):
    foram reconhecidos pela isca, não pelo conteúdo do email;
  - reportes revistos antes de o SOCHAI guardar o veredicto da triagem (triage_verdict vazio).
"""

from __future__ import annotations

from datetime import datetime
from statistics import mean, median
from typing import Any, Dict, Iterable, List, Optional

POSITIVOS = ("malicious", "simulated")   # veredictos finais que contam como phishing
AMOSTRA_MINIMA = 30                       # abaixo disto, os resultados são indicativos


def _taxa(num: int, den: int) -> Optional[float]:
    return round(num / den, 4) if den else None


def _horas(a: Optional[datetime], b: Optional[datetime]) -> Optional[float]:
    if not a or not b:
        return None
    return (b - a).total_seconds() / 3600


def _metricas(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    revistos = [r for r in rows if r.get("first_reviewed_at")]
    auto_sim = [r for r in revistos if r.get("triage_verdict") == "simulated"]
    sem_triagem = [r for r in revistos if not r.get("triage_verdict")]
    avaliados = [r for r in revistos if r.get("triage_verdict") not in (None, "", "simulated")]

    indecisos = [r for r in avaliados if r["triage_verdict"] == "pending"]
    decididos = [r for r in avaliados if r["triage_verdict"] in ("malicious", "benign")]
    alarmes = [r for r in decididos if r["triage_verdict"] == "malicious"]
    falsos_alarmes = [r for r in alarmes if r["final_verdict"] == "benign"]
    positivos = [r for r in avaliados if r["final_verdict"] in POSITIVOS]
    falhadas = [r for r in positivos if r["triage_verdict"] == "benign"]
    corretos = [r for r in decididos
                if (r["triage_verdict"] == "malicious") == (r["final_verdict"] in POSITIVOS)]

    tempos = [h for h in (_horas(r.get("created_at"), r.get("first_reviewed_at")) for r in avaliados)
              if h is not None and h >= 0]
    sc_pos = [r["threat_score"] for r in avaliados
              if r["final_verdict"] in POSITIVOS and r.get("threat_score") is not None]
    sc_neg = [r["threat_score"] for r in avaliados
              if r["final_verdict"] == "benign" and r.get("threat_score") is not None]

    return {
        "total": len(rows),
        "revistos": len(revistos),
        "por_rever": len(rows) - len(revistos),
        "avaliados": len(avaliados),
        "excluidos_simulacao_automatica": len(auto_sim),
        "excluidos_sem_registo_triagem": len(sem_triagem),
        "indecisos": len(indecisos),
        "taxa_indecisos": _taxa(len(indecisos), len(avaliados)),
        "decididos": len(decididos),
        "corretos": len(corretos),
        "taxa_acerto": _taxa(len(corretos), len(decididos)),
        "alarmes": len(alarmes),
        "falsos_alarmes": len(falsos_alarmes),
        "taxa_falsos_alarmes": _taxa(len(falsos_alarmes), len(alarmes)),
        "phishing_confirmado": len(positivos),
        "ameacas_falhadas": len(falhadas),
        "taxa_ameacas_falhadas": _taxa(len(falhadas), len(positivos)),
        "n_tempo": len(tempos),
        "tempo_mediano_h": round(median(tempos), 2) if tempos else None,
        "tempo_medio_h": round(mean(tempos), 2) if tempos else None,
        # Separação: quanto maior a diferença, melhor o score distingue phishing de inofensivo
        "score_medio_phishing": round(mean(sc_pos), 1) if sc_pos else None,
        "score_medio_inofensivo": round(mean(sc_neg), 1) if sc_neg else None,
        "_tempos": tempos,
    }


def _fisher(a: int, b: int, c: int, d: int) -> Optional[float]:
    """p bilateral do teste exato de Fisher para [[a, b], [c, d]]; None sem dados ou sem scipy."""
    if (a + b) == 0 or (c + d) == 0:
        return None
    try:
        from scipy.stats import fisher_exact
    except ImportError:
        return None
    return round(float(fisher_exact([[a, b], [c, d]])[1]), 4)


def _mann_whitney(x: List[float], y: List[float]) -> Optional[float]:
    if len(x) < 2 or len(y) < 2:
        return None
    try:
        from scipy.stats import mannwhitneyu
    except ImportError:
        return None
    return round(float(mannwhitneyu(x, y, alternative="two-sided")[1]), 4)


def comparar(reportes: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """
    reportes: dicts com com_original (bool), triage_verdict, final_verdict, threat_score,
    created_at e first_reviewed_at (datetime ou None).
    """
    rows = list(reportes)
    o = _metricas([r for r in rows if r.get("com_original")])
    m = _metricas([r for r in rows if not r.get("com_original")])

    testes = {
        "acerto": {
            "teste": "Fisher exato (corretos vs errados, entre os casos decididos)",
            "p": _fisher(o["corretos"], o["decididos"] - o["corretos"],
                         m["corretos"], m["decididos"] - m["corretos"]),
        },
        "indecisos": {
            "teste": "Fisher exato (indecisos vs decididos)",
            "p": _fisher(o["indecisos"], o["decididos"], m["indecisos"], m["decididos"]),
        },
        "falsos_alarmes": {
            "teste": "Fisher exato (falsos vs verdadeiros alarmes)",
            "p": _fisher(o["falsos_alarmes"], o["alarmes"] - o["falsos_alarmes"],
                         m["falsos_alarmes"], m["alarmes"] - m["falsos_alarmes"]),
        },
        "tempo": {
            "teste": "Mann-Whitney U bilateral (horas até ao 1.º veredicto)",
            "p": _mann_whitney(o["_tempos"], m["_tempos"]),
        },
    }
    for g in (o, m):
        g.pop("_tempos")

    return {
        "grupos": {"com_original": o, "manual": m},
        "testes": testes,
        "amostra_pequena": min(o["avaliados"], m["avaliados"]) < AMOSTRA_MINIMA,
        "amostra_minima": AMOSTRA_MINIMA,
    }
