"""
api_estudo.py — Endpoints do estudo do TFM (SOC gamificado, UC vs TI).

Montado em api_main.py com app.include_router(). Fluxo de uma sessão:

    POST /api/estudo/seed                        carrega os 30 participantes (ativos + utilizadores)
    POST /api/estudo/cenarios/{pid}/preparar     gera o cenário em JSON (LLM; a ronda 1 tem template)
    POST /api/estudo/cenarios/{pid}/iniciar      mostra o alerta -> regista T0
    POST /api/estudo/cenarios/{pid}/responder    regista T1, tempo de reação e sucesso

Cada participante responde a 5 cenários em sequência (?ronda=1..5, por omissão 1);
a ronda N só pode ser preparada depois de fechada a ronda N-1.
Antes da ronda 1 há um cenário de prática (?ronda=0): mesmo ecrã e cronómetro, template
fixo por grupo, sem XP nem HRS e excluído dos resultados, do CSV, da telemetria e do resumo.
    GET  /api/estudo/resultados[.csv]            tabelas no formato das fichas Resultados_SOC_Gamificado_*

O servidor mede T0/T1 (o cliente não é de confiança) e só revela a resposta
correta depois de o participante responder ou o tempo expirar.
"""

from __future__ import annotations

import csv
import io
import statistics
from datetime import datetime
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

import estudo_tfm
from database import HRS_BASELINE, Asset, ConsentimentoEstudo, RiskEvent, TfmTelemetria, User, get_db
from gamification import GamificationEngine, gamification_engine

router = APIRouter(prefix="/api/estudo", tags=["Estudo TFM"])

ROLE_POR_GRUPO = {"UC": "employee", "TI": "soc_analyst"}
GRUPO_NOME = {"UC": "Utilizadores Comuns", "TI": "Estudantes de TI"}
_PREFIXO_EVENTO = "TFM "   # detail dos RiskEvent criados pelo estudo: «TFM CEN-03 · …»

CONSENTIMENTO_VERSAO = "v1"
TEXTO_CONSENTIMENTO = (
    "Este estudo faz parte de um Trabalho Final de Mestrado (TFM) sobre um SOC "
    "gamificado assistido por IA. Vais responder a cenários de cibersegurança "
    "simulados, nenhum sistema real é usado e nenhum dado é verdadeiro (ativos, "
    "IPs e incidentes são fictícios). Não há qualquer consequência profissional "
    "ou académica associada ao teu desempenho individual: os resultados só são "
    "reportados de forma agregada por grupo (UC / TI), nunca com o teu nome "
    "associado. Podes interromper a participação a qualquer momento."
)


class RespostaIn(BaseModel):
    opcao: str   # A | B | C | D


class ConsentimentoIn(BaseModel):
    aceite: bool = True


# ------------------------------------------------------------------ #
# Helpers
# ------------------------------------------------------------------ #

def _participante_ou_404(pid: str) -> Dict:
    p = estudo_tfm.participante(pid)
    if not p:
        raise HTTPException(404, f"Participante «{pid}» não existe (esperado UC-01…UC-15, TI-01…TI-15)")
    return p


def _ronda_ou_422(ronda: int) -> int:
    if not estudo_tfm.RONDA_TREINO <= ronda <= estudo_tfm.NUM_CENARIOS:
        raise HTTPException(422, f"ronda tem de estar entre {estudo_tfm.RONDA_TREINO} (prática) "
                                 f"e {estudo_tfm.NUM_CENARIOS}")
    return ronda


def _fechada(row: Optional[TfmTelemetria]) -> bool:
    return bool(row and row.estado in ("respondido", "expirado"))


def _linha(db: Session, p: Dict, ronda: int = 1) -> Optional[TfmTelemetria]:
    return (
        db.query(TfmTelemetria)
        .filter(TfmTelemetria.participante_id == p["id"],
                TfmTelemetria.cenario_id == estudo_tfm.cenario_id_de(p, ronda))
        .first()
    )


def _rondas(db: Session, p: Dict, com_treino: bool = False) -> Dict[int, TfmTelemetria]:
    """Linhas de telemetria do participante, indexadas pela ronda (a prática só com `com_treino`)."""
    por_id = {r.cenario_id: r for r in db.query(TfmTelemetria).filter(TfmTelemetria.participante_id == p["id"])}
    inicio = estudo_tfm.RONDA_TREINO if com_treino else 1
    return {n: por_id[estudo_tfm.cenario_id_de(p, n)]
            for n in range(inicio, estudo_tfm.NUM_CENARIOS + 1) if estudo_tfm.cenario_id_de(p, n) in por_id}


def _ronda_de(row: TfmTelemetria) -> int:
    partes = row.cenario_id.split("-")
    return int(partes[2]) if len(partes) > 2 else 1


def _restante(row: TfmTelemetria) -> Optional[float]:
    if row.estado != "em_curso" or not row.t0:
        return None
    gasto = (datetime.now() - row.t0).total_seconds()
    return round(max(0.0, estudo_tfm.TIMER_SEGUNDOS - gasto), 2)


def _vista(row: TfmTelemetria, p: Dict) -> Dict:
    """Estado de um participante. A resposta só aparece depois de fechado."""
    fechado = row.estado in ("respondido", "expirado")
    cen = row.cenario_json or {}
    out = {
        "participante_id": row.participante_id, "grupo": row.grupo, "cenario_id": row.cenario_id,
        "ronda": _ronda_de(row), "total_rondas": estudo_tfm.NUM_CENARIOS,
        "treino": _ronda_de(row) == estudo_tfm.RONDA_TREINO,
        "vulnerabilidade": row.vulnerabilidade, "tipo_incidente": row.tipo_incidente,
        "estado": row.estado, "fonte": row.fonte, "aviso": row.aviso,
        "timer_segundos": estudo_tfm.TIMER_SEGUNDOS,
        "restante_s": _restante(row),
        "t0": row.t0.isoformat(timespec="milliseconds") if row.t0 else None,
        "t1": row.t1.isoformat(timespec="milliseconds") if row.t1 else None,
        "tempo_reacao_s": row.tempo_reacao_s, "opcao": row.opcao, "sucesso": row.sucesso,
        "xp_ganho": row.xp_ganho or 0,
    }
    if row.estado in ("em_curso", "respondido", "expirado"):
        out["cenario"] = estudo_tfm.vista_publica(cen)
    if fechado:
        out["opcao_correta"] = cen.get("opcao_correta")
        out["justificacao_resposta"] = cen.get("justificacao_resposta")
    return out


def _expirar_se_preciso(db: Session, row: TfmTelemetria) -> None:
    """Fecha como 'expirado' um cenário cujo tempo acabou sem resposta."""
    if row.estado != "em_curso" or not row.t0:
        return
    gasto = (datetime.now() - row.t0).total_seconds()
    if gasto > estudo_tfm.TIMER_SEGUNDOS + estudo_tfm.TOLERANCIA_SEGUNDOS:
        _fechar(db, row, opcao=None, t1=None, expirado=True)


def _fechar(db: Session, row: TfmTelemetria, opcao: Optional[str], t1: Optional[datetime], expirado: bool):
    cen = row.cenario_json or {}
    if expirado:
        row.estado, row.opcao, row.sucesso = "expirado", None, 0
        row.t1 = None
        row.tempo_reacao_s = float(estudo_tfm.TIMER_SEGUNDOS)
    else:
        gasto = (t1 - row.t0).total_seconds()
        row.estado, row.opcao, row.t1 = "respondido", opcao, t1
        row.tempo_reacao_s = round(gasto, 2)
        row.sucesso = 1 if opcao == cen.get("opcao_correta") else 0
    if _ronda_de(row) == estudo_tfm.RONDA_TREINO:
        row.xp_ganho = 0            # prática: não mexe em XP, missões, HRS nem medalhas
    else:
        row.xp_ganho = int(cen.get("pontuacao_base", 100)) if row.sucesso else 0
        _aplicar_gamificacao(db, row)
    db.commit()


def _aplicar_gamificacao(db: Session, row: TfmTelemetria) -> None:
    """Liga o resultado à camada L5: XP, nível, missões, Risk Score e medalhas."""
    u = db.query(User).filter(User.id == row.user_id).first() if row.user_id else None
    if not u:
        return
    ok = bool(row.sucesso)
    risco_antes = u.risk_score if u.risk_score is not None else HRS_BASELINE
    u.total_missions = (u.total_missions or 0) + 1
    if ok:
        u.missions_completed = (u.missions_completed or 0) + 1
        u.xp_points = (u.xp_points or 0) + row.xp_ganho
    u.level = GamificationEngine.calculate_level(u.xp_points or 0)
    u.risk_score = GamificationEngine.update_risk_score(
        u.risk_score if u.risk_score is not None else HRS_BASELINE,
        u.missions_completed or 0, 100.0 if ok else 0.0, False,
    )
    novas = gamification_engine.check_badges(
        {"badges": u.badges or [], "missions_completed": u.missions_completed,
         "level": u.level, "risk_score": u.risk_score},
        {"passed": ok}, (row.tempo_reacao_s or 0) / 60,
    )
    if novas:
        u.badges = list(u.badges or []) + novas

    # Histórico do HRS: um evento por resposta (alimenta a evolução por ronda e os snapshots).
    db.add(RiskEvent(
        user_id=u.id, username=u.username, event_type="mission",
        detail=f"{_PREFIXO_EVENTO}{row.cenario_id} · {row.tipo_incidente} · "
               f"{'acertou' if ok else ('expirou' if row.estado == 'expirado' else 'falhou')}"[:200],
        difficulty=f"tfm-r{_ronda_de(row)}", score_percentage=100.0 if ok else 0.0,
        risk_score=u.risk_score, risk_delta=round((u.risk_score or 0) - risco_antes, 2),
        xp_total=u.xp_points or 0,
    ))


def _apagar_eventos(db: Session, rows: List[TfmTelemetria]) -> None:
    """Remove os eventos de HRS das rondas apagadas (ao reiniciar), para o histórico não duplicar."""
    for r in rows:
        if r.user_id:
            db.query(RiskEvent).filter(
                RiskEvent.user_id == r.user_id,
                RiskEvent.detail.like(f"{_PREFIXO_EVENTO}{r.cenario_id} ·%"),
            ).delete(synchronize_session=False)


def _recalcular_utilizador(db: Session, user_id: Optional[int]) -> None:
    """Repõe XP/missões/risco de um utilizador a partir da telemetria que resta
    (usado ao reiniciar um participante). As medalhas já ganhas não são retiradas."""
    u = db.query(User).filter(User.id == user_id).first() if user_id else None
    if not u:
        return
    rows = (
        db.query(TfmTelemetria)
        .filter(TfmTelemetria.user_id == user_id, TfmTelemetria.estado.in_(("respondido", "expirado")))
        .order_by(TfmTelemetria.t0)
        .all()
    )
    rows = [r for r in rows if _ronda_de(r) != estudo_tfm.RONDA_TREINO]
    xp = missoes = 0
    risco = HRS_BASELINE
    for r in rows:
        ok = bool(r.sucesso)
        missoes += 1 if ok else 0
        xp += r.xp_ganho or 0
        risco = GamificationEngine.update_risk_score(risco, missoes, 100.0 if ok else 0.0, False)
    u.total_missions, u.missions_completed = len(rows), missoes
    u.xp_points, u.level, u.risk_score = xp, GamificationEngine.calculate_level(xp), risco


def _num(x: Optional[float]) -> Optional[float]:
    return None if x is None else round(x, 2)


def _consentimento(db: Session, pid: str) -> Optional[ConsentimentoEstudo]:
    return db.query(ConsentimentoEstudo).filter(ConsentimentoEstudo.participante_id == pid).first()


# ------------------------------------------------------------------ #
# Consentimento informado
# ------------------------------------------------------------------ #

@router.get("/consentimento/{pid}")
def obter_consentimento(pid: str, db: Session = Depends(get_db)):
    """Texto do consentimento + se este participante já aceitou."""
    _participante_ou_404(pid)
    c = _consentimento(db, pid)
    return {
        "participante_id": pid,
        "texto": TEXTO_CONSENTIMENTO,
        "versao": CONSENTIMENTO_VERSAO,
        "aceite": c is not None,
        "aceite_em": c.aceite_em.isoformat(timespec="seconds") if c else None,
    }


@router.post("/consentimento/{pid}")
def dar_consentimento(pid: str, body: ConsentimentoIn, db: Session = Depends(get_db)):
    """Regista a aceitação do consentimento informado. Idempotente."""
    _participante_ou_404(pid)
    if not body.aceite:
        raise HTTPException(422, "O consentimento tem de ser aceite para participar no estudo")
    c = _consentimento(db, pid)
    if not c:
        c = ConsentimentoEstudo(participante_id=pid, versao_texto=CONSENTIMENTO_VERSAO)
        db.add(c)
        db.commit()
        db.refresh(c)
    return {"participante_id": pid, "aceite": True, "aceite_em": c.aceite_em.isoformat(timespec="seconds")}


# ------------------------------------------------------------------ #
# Participantes e carregamento
# ------------------------------------------------------------------ #

@router.get("/participantes")
def listar_participantes(grupo: Optional[str] = None, db: Session = Depends(get_db)):
    """Os 30 participantes com o estado da ronda atual e o nº de rondas concluídas."""
    todas: Dict[str, Dict[int, TfmTelemetria]] = {}
    for r in db.query(TfmTelemetria).all():
        todas.setdefault(r.participante_id, {})[_ronda_de(r)] = r
    users = {u.username: u for u in db.query(User).all()}
    consentimentos = {c.participante_id for c in db.query(ConsentimentoEstudo).all()}
    out = []
    for p in estudo_tfm.TODOS:
        if grupo and p["grupo"] != grupo.upper():
            continue
        rondas = todas.get(p["id"], {})
        for r in rondas.values():
            _expirar_se_preciso(db, r)
        treino = rondas.pop(estudo_tfm.RONDA_TREINO, None)
        fechadas = sum(1 for r in rondas.values() if _fechada(r))
        # ronda atual = prática, se ainda não a fez nem começou o estudo; senão a primeira
        # por fechar (ou a última, se já concluiu todas). Quem começou o estudo antes de
        # existir a prática segue direto para as rondas que contam.
        if not _fechada(treino) and not rondas:
            atual = estudo_tfm.RONDA_TREINO
            r = treino
        else:
            atual = next((n for n in range(1, estudo_tfm.NUM_CENARIOS + 1)
                          if not _fechada(rondas.get(n))), estudo_tfm.NUM_CENARIOS)
            r = rondas.get(atual)
        out.append({
            **p,
            "carregado": p["handle"] in users,
            "user_id": users[p["handle"]].id if p["handle"] in users else None,
            "consentimento_aceite": p["id"] in consentimentos,
            "ronda_atual": atual, "rondas_concluidas": fechadas,
            "total_rondas": estudo_tfm.NUM_CENARIOS,
            "treino_concluido": _fechada(treino),
            "estado": "concluido" if fechadas == estudo_tfm.NUM_CENARIOS else (r.estado if r else "sem_cenario"),
            "tempo_reacao_s": r.tempo_reacao_s if r else None,
            "sucesso": r.sucesso if r else None,
        })
    return out


@router.post("/seed")
def carregar_participantes(db: Session = Depends(get_db)):
    """
    Carrega os 30 participantes no SOCHAI: um ativo por participante (com a
    vulnerabilidade registada em config.known_weaknesses, para o modelo de ameaça
    do inventário a reconhecer) e o utilizador correspondente ligado a esse ativo.
    Idempotente — o que já existe fica como está.
    """
    criados_a = criados_u = ligados = 0
    conflitos: List[Dict] = []
    for p in estudo_tfm.TODOS:
        nome_ativo = f"{p['id']} · {p['ativo']}"
        asset = db.query(Asset).filter(Asset.name == nome_ativo).first()
        if not asset:
            asset = Asset(
                name=nome_ativo, asset_type=p["asset_type"], ip_address=p["ip"],
                mac_address=f"AA:BB:CC:{'10' if p['grupo'] == 'UC' else '20'}:00:{p['id'].split('-')[1]}",
                hostname=p["id"].lower(), owner=p["handle"], department=p["perfil"],
                criticality=p["criticidade"],
                description=(
                    f"Estudo TFM — {GRUPO_NOME[p['grupo']]}. Vulnerabilidade: {p['vulnerabilidade']}. "
                    f"Incidente: {p['incidente']}."
                ),
                tags=["tfm", f"grupo-{p['grupo']}", p["id"].lower()],
                services=[], config={"known_weaknesses": [p["vulnerabilidade"]]}, is_active=True,
            )
            db.add(asset)
            db.flush()
            criados_a += 1

        user = db.query(User).filter(User.username == p["handle"]).first()
        if not user:
            db.add(User(
                username=p["handle"], email=f"{p['handle']}@estudo-tfm.test", full_name=p["handle"],
                role=ROLE_POR_GRUPO[p["grupo"]], department=p["perfil"], grupo=p["grupo"],
                asset_id=asset.id,
            ))
            criados_u += 1
        elif not user.asset_id:
            user.asset_id = asset.id
            ligados += 1
        elif user.asset_id != asset.id:
            # O username já era um colaborador com outro posto: nunca lhe tiramos o
            # ativo atual. A telemetria do estudo fica na mesma ligada a esta conta.
            conflitos.append({
                "participante": p["id"], "username": p["handle"],
                "ja_associado_a": user.asset.name if user.asset else user.asset_id,
                "ativo_do_estudo": nome_ativo,
            })
    db.commit()
    return {
        "participantes": len(estudo_tfm.TODOS),
        "ativos_criados": criados_a, "utilizadores_criados": criados_u,
        "utilizadores_ligados_a_ativo": ligados, "conflitos": conflitos,
    }


# ------------------------------------------------------------------ #
# Sessão: preparar → iniciar (T0) → responder (T1)
# ------------------------------------------------------------------ #

@router.post("/cenarios/{pid}/preparar")
def preparar_cenario(pid: str, ronda: int = 1, regenerar: bool = False, usar_llm: bool = True,
                     db: Session = Depends(get_db)):
    """Gera o cenário (JSON estrito) sem mostrar nada ao participante — a latência do
    LLM fica fora do tempo de reação, que só começa em /iniciar."""
    p = _participante_ou_404(pid)
    _ronda_ou_422(ronda)
    user = db.query(User).filter(User.username == p["handle"]).first()
    if not user:
        raise HTTPException(409, "Participantes por carregar — corra primeiro POST /api/estudo/seed")
    if not _consentimento(db, pid):
        raise HTTPException(403, "Consentimento informado por dar — use POST /api/estudo/consentimento/{pid}")

    rondas = _rondas(db, p, com_treino=True)
    row = rondas.get(ronda)
    if row and row.estado != "preparado":
        raise HTTPException(409, f"{p['id']} ronda {ronda} já está «{row.estado}». Use /reiniciar para repetir.")
    if row and not regenerar:
        return _vista(row, p)
    if ronda == 1 and not row and not _fechada(rondas.get(estudo_tfm.RONDA_TREINO)):
        raise HTTPException(409, f"{p['id']} ainda não fez o cenário de prática (ronda 0)")
    anteriores = []
    for n in range(1, ronda):
        ant = rondas.get(n)
        if not ant or ant.estado not in ("respondido", "expirado"):
            raise HTTPException(409, f"A ronda {n} de {p['id']} ainda não foi concluída")
        anteriores.append(ant.cenario_json or {})

    try:
        cenario, fonte, aviso = estudo_tfm.gerar_cenario(p, usar_llm=usar_llm, ronda=ronda, anteriores=anteriores)
    except estudo_tfm.CenarioIndisponivel as exc:
        raise HTTPException(503, str(exc))
    if not row:
        row = TfmTelemetria(
            participante_id=p["id"], user_id=user.id, grupo=p["grupo"],
            cenario_id=estudo_tfm.cenario_id_de(p, ronda),
            vulnerabilidade=p["vulnerabilidade"], tipo_incidente=p["incidente"],
        )
        db.add(row)
    row.cenario_json, row.fonte, row.aviso, row.estado = cenario, fonte, aviso, "preparado"
    db.commit()
    db.refresh(row)
    return _vista(row, p)


@router.post("/cenarios/{pid}/iniciar")
def iniciar_cenario(pid: str, ronda: int = 1, db: Session = Depends(get_db)):
    """Mostra o alerta ao participante e regista T0. Idempotente: repetir não reinicia o relógio."""
    p = _participante_ou_404(pid)
    row = _linha(db, p, _ronda_ou_422(ronda))
    if not row:
        raise HTTPException(409, "Cenário por preparar — use /preparar")
    if row.estado == "preparado":
        row.t0, row.estado = datetime.now(), "em_curso"
        db.commit()
        db.refresh(row)
    _expirar_se_preciso(db, row)
    return _vista(row, p)


@router.get("/cenarios/{pid}")
def estado_cenario(pid: str, ronda: int = 1, db: Session = Depends(get_db)):
    p = _participante_ou_404(pid)
    row = _linha(db, p, _ronda_ou_422(ronda))
    if not row:
        return {"participante_id": p["id"], "estado": "sem_cenario", "ronda": ronda,
                "total_rondas": estudo_tfm.NUM_CENARIOS, "timer_segundos": estudo_tfm.TIMER_SEGUNDOS}
    _expirar_se_preciso(db, row)
    return _vista(row, p)


@router.post("/cenarios/{pid}/responder")
def responder_cenario(pid: str, body: RespostaIn, ronda: int = 1, db: Session = Depends(get_db)):
    """Regista T1. Respostas depois dos 90 s contam como expiradas (sucesso = 0)."""
    p = _participante_ou_404(pid)
    letra = body.opcao.strip().upper()
    if letra not in estudo_tfm.LETRAS:
        raise HTTPException(422, "opcao tem de ser A, B, C ou D")
    row = _linha(db, p, _ronda_ou_422(ronda))
    if not row or row.estado == "preparado":
        raise HTTPException(409, "O cenário ainda não foi iniciado (T0 por registar)")
    if row.estado in ("respondido", "expirado"):
        raise HTTPException(409, f"{p['id']} já está «{row.estado}» — só há uma resposta por cenário")

    t1 = datetime.now()
    if (t1 - row.t0).total_seconds() > estudo_tfm.TIMER_SEGUNDOS + estudo_tfm.TOLERANCIA_SEGUNDOS:
        _fechar(db, row, None, None, expirado=True)
    else:
        _fechar(db, row, letra, t1, expirado=False)
    db.refresh(row)
    return _vista(row, p)


@router.post("/cenarios/{pid}/reiniciar")
def reiniciar_cenario(pid: str, ronda: Optional[int] = None, db: Session = Depends(get_db)):
    """Apaga a telemetria do participante (para repetir ensaios) e repõe as suas estatísticas.
    Sem `ronda` apaga todas, incluindo a prática; com `ronda=N` apaga só essa (as seguintes
    devem ser repetidas)."""
    p = _participante_ou_404(pid)
    if ronda is not None:
        _ronda_ou_422(ronda)
    rows = [r for n, r in _rondas(db, p, com_treino=True).items() if ronda is None or n == ronda]
    if not rows:
        return {"removido": False}
    uid = rows[0].user_id
    _apagar_eventos(db, rows)
    for r in rows:
        db.delete(r)
    db.flush()
    _recalcular_utilizador(db, uid)
    db.commit()
    return {"removido": True, "rondas": len(rows)}


# ------------------------------------------------------------------ #
# Resultados
# ------------------------------------------------------------------ #

def _tabela(db: Session, grupo: Optional[str], incluir_nome: bool = False) -> List[Dict]:
    """Uma linha por participante e ronda (as rondas por preparar aparecem como «sem_cenario»).

    Por omissão (`incluir_nome=False`) o handle do participante NÃO é devolvido —
    os relatórios do estudo são sempre anónimos por desenho (ver TEXTO_CONSENTIMENTO);
    o `id` (UC-01…TI-15) já serve de pseudónimo estável para juntar as rondas."""
    todas: Dict[str, Dict[int, TfmTelemetria]] = {}
    for r in db.query(TfmTelemetria).all():
        todas.setdefault(r.participante_id, {})[_ronda_de(r)] = r
    out = []
    for p in estudo_tfm.PARTICIPANTES:
        if grupo and p["grupo"] != grupo.upper():
            continue
        for n in range(1, estudo_tfm.NUM_CENARIOS + 1):
            r = todas.get(p["id"], {}).get(n)
            if r:
                _expirar_se_preciso(db, r)
            fechado = bool(r and r.estado in ("respondido", "expirado"))
            out.append({
                "id": p["id"], "nome": p["handle"] if incluir_nome else None,
                "grupo": p["grupo"], "perfil_area": p["perfil"],
                "ativo": p["ativo"], "vulnerabilidade": p["vulnerabilidade"], "incidente": p["incidente"],
                "cenario_id": estudo_tfm.cenario_id_de(p, n), "ronda": n,
                "estado": r.estado if r else "sem_cenario",
                "t0": r.t0.isoformat(timespec="milliseconds") if r and r.t0 else None,
                "t1": r.t1.isoformat(timespec="milliseconds") if r and r.t1 else None,
                "tempo_reacao_s": r.tempo_reacao_s if fechado else None,
                "opcao": r.opcao if fechado else None,
                "acertou": r.sucesso if fechado else None,
                "fonte": r.fonte if r else None,
            })
    return out


@router.get("/resultados")
def resultados(grupo: Optional[str] = None, incluir_nome: bool = False, db: Session = Depends(get_db)):
    """Por omissão, anónimo (sem handle) — ver nota em `_tabela`."""
    return _tabela(db, grupo, incluir_nome=incluir_nome)


@router.get("/telemetria")
def telemetria(grupo: Optional[str] = None, db: Session = Depends(get_db)):
    """Telemetria no formato do TFM: utilizador, cenário, T0, T1, tempo, opção, sucesso."""
    return [
        {"id_utilizador": r["id"], "id_cenario": r["cenario_id"], "t0": r["t0"], "t1": r["t1"],
         "tempo_reacao_s": r["tempo_reacao_s"], "opcao": r["opcao"], "sucesso": r["acertou"]}
        for r in _tabela(db, grupo) if r["estado"] in ("respondido", "expirado")
    ]


@router.get("/resultados.csv")
def resultados_csv(grupo: Optional[str] = None, decimal: str = ",", incluir_nome: bool = False,
                   db: Session = Depends(get_db)):
    """
    CSV com as colunas das fichas Resultados_SOC_Gamificado_UC/TI (separador «;»,
    UTF-8 com BOM, para abrir direto no Excel). `decimal=.` para análise em Python/R.

    A coluna "Nome/Iniciais" é opcional por desenho (ver TEXTO_CONSENTIMENTO) e fica
    em branco por omissão; só sai preenchida com `incluir_nome=true`.
    """
    g = grupo.upper() if grupo else None
    rows = [r for r in _tabela(db, g, incluir_nome=incluir_nome) if r["estado"] != "sem_cenario"]
    col_perfil = {"UC": "Perfil Profissional", "TI": "Área de Especialização"}.get(g, "Perfil / Área")
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";", lineterminator="\r\n")
    w.writerow(["ID", "Cenário", "Nome/Iniciais (Opcional)", col_perfil, "Ativo Associado", "Vulnerabilidade Crítica",
                "Tipo de Incidente", "Tempo de Reação (Segundos)", "Acertou? (1=Sim / 0=Não)"])
    for r in rows:
        t = "" if r["tempo_reacao_s"] is None else str(r["tempo_reacao_s"]).replace(".", decimal)
        w.writerow([r["id"], r["cenario_id"], r["nome"] or "", r["perfil_area"], r["ativo"], r["vulnerabilidade"],
                    r["incidente"], t, "" if r["acertou"] is None else r["acertou"]])
    nome = f"Resultados_SOC_Gamificado_{g or 'UC_TI'}.csv"
    return Response(
        content="﻿" + buf.getvalue(), media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{nome}"'},
    )


@router.get("/resumo")
def resumo(db: Session = Depends(get_db)):
    """Estatística descritiva por grupo: base da comparação UC vs TI."""
    por_grupo: Dict[str, Dict] = {}
    for g in ("UC", "TI"):
        rows = [r for r in _tabela(db, g) if r["estado"] in ("respondido", "expirado")]
        tempos = [r["tempo_reacao_s"] for r in rows if r["tempo_reacao_s"] is not None]
        acertos = [r["acertou"] for r in rows]
        por_grupo[g] = {
            "grupo": GRUPO_NOME[g], "amostra": 15, "cenarios_esperados": 15 * estudo_tfm.NUM_CENARIOS,
            "respondidos": len(rows),
            "taxa_acerto_pct": _num(100 * sum(acertos) / len(acertos)) if acertos else None,
            "tempo_medio_s": _num(statistics.mean(tempos)) if tempos else None,
            "tempo_mediana_s": _num(statistics.median(tempos)) if tempos else None,
            "tempo_desvio_s": _num(statistics.stdev(tempos)) if len(tempos) > 1 else None,
            "expirados": sum(1 for r in rows if r["estado"] == "expirado"),
        }
    return por_grupo
