"""
Ensaios: repor o SOC ao ponto zero e guardar/retomar corridas de cenários.

Um *ensaio* é uma cópia completa da base de dados (``.ensaios/<id>.db``) mais
uma ficha ``.ensaios/<id>.json`` com nome, notas e contagens. Permite correr um
cenário a partir do T0, guardá-lo e voltar a ele (ou a outro) mais tarde sem
perder a evolução das métricas — os snapshots de métricas vivem dentro da BD e
por isso acompanham o ensaio.

O reset **não** toca no que é inventário/configuração (ativos, relações,
utilizadores, playbooks e missões de biblioteca); apaga apenas o que resulta de
uma simulação: incidentes, telemetria, missões em curso, phishing, eventos de
risco e snapshots. Os utilizadores voltam a XP 0 / nível 1 / HRS de base.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import uuid
from datetime import datetime
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from database import (
    DB_PATH, HRS_BASELINE, GamificationMission, Incident, MetricSnapshot,
    PhishingCampaign, PhishingReport, PhishingTarget, Playbook, RiskEvent,
    TelemetryLog, User, UserMission, engine,
)

ENSAIOS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".ensaios")
_ID_RE = re.compile(r"^ens_[0-9]{14}_[0-9a-f]{6}$")


def _paths(ensaio_id: str) -> tuple[str, str]:
    if not _ID_RE.match(ensaio_id or ""):
        raise ValueError("Identificador de ensaio inválido.")
    base = os.path.join(ENSAIOS_DIR, ensaio_id)
    return base + ".db", base + ".json"


def _counts(db: Session) -> Dict[str, int]:
    return {
        "incidentes": db.query(Incident).count(),
        "missoes_utilizador": db.query(UserMission).count(),
        "campanhas_phishing": db.query(PhishingCampaign).count(),
        "snapshots": db.query(MetricSnapshot).count(),
    }


def _reset_memory() -> None:
    """Estado volátil da API (log SOAR e fila HITL) — não vive na BD."""
    from soar_executor import soar_executor
    from xai_hitl import hitl_manager
    soar_executor._log.clear()
    hitl_manager._pending.clear()
    hitl_manager._completed.clear()


def reset_to_zero(db: Session) -> Dict[str, int]:
    """Apaga o resultado de simulações e repõe os utilizadores nos valores iniciais."""
    removed = {
        "incidentes": db.query(Incident).delete(),
        "telemetria": db.query(TelemetryLog).delete(),
        "missoes_utilizador": db.query(UserMission).delete(),
        "alvos_phishing": db.query(PhishingTarget).delete(),
        "campanhas_phishing": db.query(PhishingCampaign).delete(),
        "reportes_phishing": db.query(PhishingReport).delete(),
        "eventos_risco": db.query(RiskEvent).delete(),
        "snapshots": db.query(MetricSnapshot).delete(),
        # Só o que foi gerado por incidentes/cenários; a biblioteca base fica.
        "missoes_geradas": db.query(GamificationMission)
            .filter(GamificationMission.based_on_incident.isnot(None)).delete(),
        "playbooks_gerados": db.query(Playbook)
            .filter(Playbook.is_generated.is_(True)).delete(),
    }
    db.query(Playbook).update({Playbook.usage_count: 0})
    for u in db.query(User).all():
        u.level = 1
        u.xp_points = 0
        u.total_missions = 0
        u.missions_completed = 0
        u.risk_score = HRS_BASELINE
        u.badges = []
    db.commit()
    _reset_memory()
    return removed


def save(db: Session, name: str, notes: str = "") -> Dict[str, Any]:
    name = (name or "").strip()
    if not name:
        raise ValueError("O ensaio precisa de um nome.")
    os.makedirs(ENSAIOS_DIR, exist_ok=True)
    ensaio_id = f"ens_{datetime.now():%Y%m%d%H%M%S}_{uuid.uuid4().hex[:6]}"
    db_file, meta_file = _paths(ensaio_id)

    db.commit()  # nada pendente antes de copiar
    src = sqlite3.connect(DB_PATH)
    dst = sqlite3.connect(db_file)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()

    meta = {
        "id": ensaio_id,
        "name": name[:120],
        "notes": (notes or "")[:1000],
        "saved_at": datetime.now().isoformat(timespec="seconds"),
        **_counts(db),
    }
    with open(meta_file, "w", encoding="utf-8") as fh:
        json.dump(meta, fh, ensure_ascii=False, indent=2)
    return meta


def list_all() -> List[Dict[str, Any]]:
    if not os.path.isdir(ENSAIOS_DIR):
        return []
    out = []
    for fn in os.listdir(ENSAIOS_DIR):
        if not fn.endswith(".json"):
            continue
        try:
            with open(os.path.join(ENSAIOS_DIR, fn), encoding="utf-8") as fh:
                meta = json.load(fh)
        except (OSError, ValueError):
            continue
        if _ID_RE.match(meta.get("id", "")) and os.path.exists(_paths(meta["id"])[0]):
            out.append(meta)
    return sorted(out, key=lambda m: m["saved_at"], reverse=True)


def load(ensaio_id: str) -> Dict[str, Any]:
    """Substitui a BD ativa pela cópia do ensaio."""
    db_file, meta_file = _paths(ensaio_id)
    if not os.path.exists(db_file):
        raise FileNotFoundError("Ensaio não encontrado.")
    engine.dispose()  # fecha ligações do pool antes de reescrever o ficheiro
    src = sqlite3.connect(db_file)
    dst = sqlite3.connect(DB_PATH)
    try:
        src.backup(dst)
    finally:
        src.close()
        dst.close()
    _reset_memory()
    with open(meta_file, encoding="utf-8") as fh:
        return json.load(fh)


def delete(ensaio_id: str) -> None:
    for p in _paths(ensaio_id):
        if os.path.exists(p):
            os.remove(p)
