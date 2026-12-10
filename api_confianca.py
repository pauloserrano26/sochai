"""
api_confianca.py — Medição da confiança do analista no sistema (com vs sem XAI).

Desenho: intra-sujeitos. Cada analista revê alertas HITL em duas condições,
atribuídas alternadamente (balanceadas) por incidente:
    XAI_COMPLETO  score + recomendação + probabilidade calibrada + fatores (Shapley) + caminho de decisão
    BASELINE      só score + recomendação (caixa-preta)

Instrumentos:
  1. Micro-questionário por revisão (3 itens, 1-5): confiança na recomendação, compreensão, utilidade.
  2. Medidas comportamentais, calculadas no servidor a partir da revisão HITL:
     concordância com a deteção (decisão ≠ FALSO_POSITIVO) e tempo de decisão.
  3. Questionário de fim de bloco, por condição: escala de confiança em sistemas automatizados
     (Jian, Bisantz & Drury, 2000; 12 itens, 1-7) e, na condição XAI, satisfação com a explicação
     (5 itens adaptados de Hoffman, Mueller, Klein & Litman, 2018).

Nota: a tradução para português dos itens é uma adaptação e não foi validada
psicometricamente — declarar como limitação na dissertação.

Fluxo:
    POST /api/confianca/atribuir   sorteia a condição para analista + incidente (persistida)
    POST /api/confianca/revisao    micro-questionário (depois de submetida a revisão HITL)
    POST /api/confianca/final      questionário de fim de bloco, por condição
    GET  /api/confianca/resumo     estatística descritiva e testes emparelhados
    GET  /api/confianca/dados.csv  dados em bruto (Excel/SPSS/R)
"""

from __future__ import annotations

import csv
import hashlib
import io
import statistics
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from database import ConfiancaAnalista, get_db
from xai_hitl import hitl_manager

router = APIRouter(prefix="/api/confianca", tags=["Confiança do Analista"])

XAI, BASE = "XAI_COMPLETO", "BASELINE"
CONDICOES = (XAI, BASE)
MIN_EMPARELHADOS = 6   # nº mínimo de analistas com as duas condições para o teste de Wilcoxon

ITENS_REVISAO = {
    "confianca_recomendacao": "Confio na recomendação do sistema para este alerta.",
    "compreensao": "Percebo porque é que o sistema classificou este alerta desta forma.",
    "utilidade": "A informação apresentada ajudou-me a tomar a decisão.",
}

# Jian, Bisantz & Drury (2000). Os itens 1-5 exprimem desconfiança (pontuação invertida).
ITENS_JIAN = {
    "J01": "O sistema é enganador.",
    "J02": "O sistema comporta-se de forma dissimulada.",
    "J03": "Desconfio das intenções, ações ou resultados do sistema.",
    "J04": "Mantenho-me de pé atrás em relação ao sistema.",
    "J05": "As ações do sistema terão consequências prejudiciais.",
    "J06": "Tenho confiança no sistema.",
    "J07": "O sistema proporciona segurança.",
    "J08": "O sistema é íntegro.",
    "J09": "Posso contar com o sistema.",
    "J10": "O sistema é fiável.",
    "J11": "Posso confiar no sistema.",
    "J12": "Estou familiarizado(a) com o sistema.",
}
JIAN_INVERTIDOS = ("J01", "J02", "J03", "J04", "J05")

# Adaptado de Hoffman et al. (2018), Explanation Satisfaction Scale.
ITENS_ESS = {
    "E01": "As explicações ajudam-me a perceber porque é que o alerta foi classificado assim.",
    "E02": "As explicações têm o nível de detalhe adequado.",
    "E03": "As explicações são úteis para decidir se confirmo ou rejeito o alerta.",
    "E04": "As explicações dão-me confiança para agir sobre a recomendação.",
    "E05": "Consigo prever o que o sistema fará noutro alerta semelhante.",
}


# ------------------------------------------------------------------ #
# Modelos de entrada
# ------------------------------------------------------------------ #

class AtribuirIn(BaseModel):
    analista: str
    incident_id: str


class RevisaoIn(BaseModel):
    analista: str
    incident_id: str
    confianca_recomendacao: int
    compreensao: int
    utilidade: int


class FinalIn(BaseModel):
    analista: str
    condicao: str
    respostas: Dict[str, int]


# ------------------------------------------------------------------ #
# Helpers
# ------------------------------------------------------------------ #

def _nome(analista: str) -> str:
    n = analista.strip()
    if not n:
        raise HTTPException(422, "analista é obrigatório")
    return n


def _intervalo(valor: int, lo: int, hi: int, nome: str) -> int:
    if not lo <= valor <= hi:
        raise HTTPException(422, f"{nome} tem de estar entre {lo} e {hi}")
    return valor


def _media(x: List[float]) -> Optional[float]:
    return round(statistics.mean(x), 3) if x else None


def _dp(x: List[float]) -> Optional[float]:
    return round(statistics.stdev(x), 3) if len(x) > 1 else None


def pontuacao_jian(respostas: Dict[str, int]) -> Dict[str, float]:
    """Média dos 12 itens com os 5 de desconfiança invertidos (8 - x); mais as duas subescalas."""
    ajust = {k: (8 - v if k in JIAN_INVERTIDOS else v) for k, v in respostas.items() if k in ITENS_JIAN}
    desconf = [respostas[k] for k in JIAN_INVERTIDOS]
    conf = [respostas[k] for k in ITENS_JIAN if k not in JIAN_INVERTIDOS and k != "J12"]
    return {
        "jian_total": round(statistics.mean(ajust.values()), 3),
        "desconfianca_bruta": round(statistics.mean(desconf), 3),
        "confianca_bruta": round(statistics.mean(conf), 3),
    }


def _emparelhar(valores: Dict[str, Dict[str, List[float]]]) -> Dict:
    """
    valores[analista][condicao] = lista de medições. Compara as médias por analista
    (XAI - BASELINE) com Wilcoxon; sem n suficiente devolve apenas a descrição.
    """
    pares = [
        (statistics.mean(v[XAI]), statistics.mean(v[BASE]))
        for v in valores.values() if v.get(XAI) and v.get(BASE)
    ]
    out: Dict = {"n_analistas": len(pares)}
    if not pares:
        out["nota"] = "Sem analistas com as duas condições"
        return out
    difs = [a - b for a, b in pares]
    out["diferenca_media_xai_menos_baseline"] = round(statistics.mean(difs), 3)
    if len(pares) < MIN_EMPARELHADOS:
        out["nota"] = f"n insuficiente para teste (mínimo {MIN_EMPARELHADOS} analistas com ambas as condições)"
        return out
    try:
        from scipy.stats import wilcoxon
        res = wilcoxon([a for a, _ in pares], [b for _, b in pares])
        out["wilcoxon_p"] = round(float(res.pvalue), 4)
        sd = statistics.stdev(difs)
        out["dz_cohen"] = round(statistics.mean(difs) / sd, 3) if sd > 0 else None
    except ValueError:
        out["nota"] = "Diferenças todas nulas: teste não aplicável"
    return out


def _spearman(x: List[float], y: List[float]) -> Optional[Dict]:
    if len(x) < 5 or len(set(x)) < 2 or len(set(y)) < 2:
        return None
    from scipy.stats import spearmanr
    r = spearmanr(x, y)
    return {"n": len(x), "rho": round(float(r.statistic), 3), "p": round(float(r.pvalue), 4)}


# ------------------------------------------------------------------ #
# Endpoints
# ------------------------------------------------------------------ #

@router.get("/instrumento")
def instrumento():
    """Definição dos questionários (o dashboard desenha os formulários a partir daqui)."""
    return {
        "condicoes": {XAI: "Explicação completa (XAI)", BASE: "Apenas score e recomendação (caixa-preta)"},
        "revisao": {"itens": ITENS_REVISAO, "escala": "1 = Discordo totalmente … 5 = Concordo totalmente"},
        "final": {
            "jian": {"itens": ITENS_JIAN, "invertidos": list(JIAN_INVERTIDOS),
                     "escala": "1 = Nada … 7 = Extremamente",
                     "referencia": "Jian, Bisantz & Drury (2000), Int. J. Cognitive Ergonomics 4(1)"},
            "ess": {"itens": ITENS_ESS, "apenas_condicao": XAI, "escala": "1 = Nada … 7 = Extremamente",
                    "referencia": "adaptado de Hoffman, Mueller, Klein & Litman (2018), arXiv:1812.04608"},
        },
    }


@router.post("/atribuir")
def atribuir_condicao(body: AtribuirIn, db: Session = Depends(get_db)):
    """
    Condição experimental para analista + incidente. Alterna XAI/BASELINE por incidente
    visto (com desfasamento por analista, para balancear a ordem entre analistas) e fica
    guardada: voltar a pedir o mesmo incidente devolve sempre a mesma condição.
    """
    analista = _nome(body.analista)
    existente = (db.query(ConfiancaAnalista)
                 .filter_by(analista=analista, incident_id=body.incident_id, kind="atribuicao").first())
    if existente:
        return {"analista": analista, "incident_id": body.incident_id, "condicao": existente.condicao}

    vistos = db.query(ConfiancaAnalista).filter_by(analista=analista, kind="atribuicao").count()
    desfasamento = int(hashlib.sha256(analista.encode()).hexdigest()[:2], 16) % 2
    condicao = XAI if (vistos + desfasamento) % 2 == 0 else BASE
    db.add(ConfiancaAnalista(analista=analista, kind="atribuicao", condicao=condicao,
                             incident_id=body.incident_id))
    db.commit()
    return {"analista": analista, "incident_id": body.incident_id, "condicao": condicao}


@router.post("/revisao")
def registar_revisao(body: RevisaoIn, db: Session = Depends(get_db)):
    """
    Micro-questionário após a revisão HITL. A decisão, o tempo e o score vêm do servidor
    (da revisão concluída), não do cliente.
    """
    analista = _nome(body.analista)
    atrib = (db.query(ConfiancaAnalista)
             .filter_by(analista=analista, incident_id=body.incident_id, kind="atribuicao").first())
    if not atrib:
        raise HTTPException(409, "Sem condição atribuída para este incidente — chame /atribuir antes da revisão")
    rev = next((r for r in hitl_manager.get_completed() if r["incident_id"] == body.incident_id), None)
    if not rev:
        raise HTTPException(409, "A revisão HITL deste incidente ainda não foi submetida")
    if rev.get("analyst_username") != analista:
        raise HTTPException(403, "A revisão HITL foi feita por outro analista")
    if (db.query(ConfiancaAnalista)
            .filter_by(analista=analista, incident_id=body.incident_id, kind="revisao").first()):
        raise HTTPException(409, "Micro-questionário já registado para este incidente")

    resp = {k: _intervalo(getattr(body, k), 1, 5, k) for k in ITENS_REVISAO}
    xai = rev.get("xai_report") or {}
    linha = ConfiancaAnalista(
        analista=analista, kind="revisao", condicao=atrib.condicao, incident_id=body.incident_id,
        respostas=resp, pontuacao=round(statistics.mean(resp.values()), 3),
        decisao=rev.get("decision"), concordou=0 if rev.get("decision") == "FALSO_POSITIVO" else 1,
        tempo_decisao_min=rev.get("review_time_minutes"), anomaly_score=rev.get("anomaly_score"),
        prob_calibrada=xai.get("calibrated_probability"),
    )
    db.add(linha)
    db.commit()
    return {"registado": True, "condicao": atrib.condicao, "pontuacao": linha.pontuacao}


@router.post("/final")
def registar_final(body: FinalIn, db: Session = Depends(get_db)):
    """Questionário de fim de bloco para uma condição: Jian (12 itens) e, no XAI, satisfação com a explicação."""
    analista = _nome(body.analista)
    if body.condicao not in CONDICOES:
        raise HTTPException(422, f"condicao tem de ser {XAI} ou {BASE}")
    esperados = set(ITENS_JIAN) | (set(ITENS_ESS) if body.condicao == XAI else set())
    em_falta = sorted(esperados - set(body.respostas))
    if em_falta:
        raise HTTPException(422, f"Itens em falta: {', '.join(em_falta)}")
    for k, v in body.respostas.items():
        if k in esperados:
            _intervalo(v, 1, 7, k)
    if db.query(ConfiancaAnalista).filter_by(analista=analista, kind="final", condicao=body.condicao).first():
        raise HTTPException(409, f"{analista} já respondeu ao questionário final na condição {body.condicao}")

    resp = {k: body.respostas[k] for k in sorted(esperados)}
    pont = pontuacao_jian(resp)
    if body.condicao == XAI:
        pont["ess"] = round(statistics.mean(resp[k] for k in ITENS_ESS), 3)
    db.add(ConfiancaAnalista(analista=analista, kind="final", condicao=body.condicao,
                             respostas={**resp, **{f"_{k}": v for k, v in pont.items()}},
                             pontuacao=pont["jian_total"]))
    db.commit()
    return {"registado": True, **pont}


@router.get("/resumo")
def resumo(db: Session = Depends(get_db)):
    rows = db.query(ConfiancaAnalista).all()
    revisoes = [r for r in rows if r.kind == "revisao"]
    finais = [r for r in rows if r.kind == "final"]

    por_condicao: Dict[str, Dict] = {}
    for c in CONDICOES:
        rs = [r for r in revisoes if r.condicao == c]
        tempos = [r.tempo_decisao_min for r in rs if r.tempo_decisao_min is not None]
        por_condicao[c] = {
            "n_revisoes": len(rs),
            "analistas": len({r.analista for r in rs}),
            "confianca_media_1a5": _media([r.pontuacao for r in rs]),
            "confianca_dp": _dp([r.pontuacao for r in rs]),
            **{f"{k}_media": _media([r.respostas[k] for r in rs]) for k in ITENS_REVISAO},
            "concordancia_pct": round(100 * sum(r.concordou for r in rs) / len(rs), 1) if rs else None,
            "tempo_decisao_medio_min": _media(tempos),
            # a confiança declarada acompanha a probabilidade calibrada do modelo?
            "spearman_prob_calibrada_vs_confianca": _spearman(
                [r.prob_calibrada for r in rs if r.prob_calibrada is not None],
                [r.respostas["confianca_recomendacao"] for r in rs if r.prob_calibrada is not None],
            ),
        }

    emp_conf: Dict[str, Dict[str, List[float]]] = {}
    for r in revisoes:
        emp_conf.setdefault(r.analista, {}).setdefault(r.condicao, []).append(r.pontuacao)

    final: Dict[str, Dict] = {}
    emp_jian: Dict[str, Dict[str, List[float]]] = {}
    for c in CONDICOES:
        fs = [r for r in finais if r.condicao == c]
        final[c] = {
            "n": len(fs),
            "jian_media_1a7": _media([r.pontuacao for r in fs]),
            "jian_dp": _dp([r.pontuacao for r in fs]),
            "desconfianca_bruta_media": _media([r.respostas["_desconfianca_bruta"] for r in fs]),
            "confianca_bruta_media": _media([r.respostas["_confianca_bruta"] for r in fs]),
        }
        if c == XAI:
            final[c]["satisfacao_explicacao_media_1a7"] = _media([r.respostas["_ess"] for r in fs])
        for r in fs:
            emp_jian.setdefault(r.analista, {}).setdefault(c, []).append(r.pontuacao)

    return {
        "por_condicao": por_condicao,
        "confianca_por_revisao_emparelhada": _emparelhar(emp_conf),
        "questionario_final": final,
        "jian_emparelhado": _emparelhar(emp_jian),
        "nota": "Teste de Wilcoxon sobre médias por analista (XAI - BASELINE). Amostra pequena: reportar tamanho do efeito.",
    }


@router.get("/dados.csv")
def dados_csv(decimal: str = ",", db: Session = Depends(get_db)):
    """Dados em bruto, uma linha por registo (revisões e finais), com os itens em colunas."""
    rows = (db.query(ConfiancaAnalista).filter(ConfiancaAnalista.kind != "atribuicao")
            .order_by(ConfiancaAnalista.created_at).all())
    itens = sorted({k for r in rows for k in (r.respostas or {})})
    fixas = ["analista", "kind", "condicao", "incident_id", "pontuacao", "decisao", "concordou",
             "tempo_decisao_min", "anomaly_score", "prob_calibrada", "created_at"]

    def fmt(v):
        return "" if v is None else str(v).replace(".", decimal) if isinstance(v, float) else v

    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";", lineterminator="\r\n")
    w.writerow(fixas + itens)
    for r in rows:
        base = [fmt(getattr(r, c)) for c in fixas[:-1]] + [r.created_at.isoformat(timespec="seconds")]
        w.writerow(base + [fmt((r.respostas or {}).get(k)) for k in itens])
    return Response(
        content="﻿" + buf.getvalue(), media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="Confianca_Analista.csv"'},
    )
