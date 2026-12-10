# -*- coding: utf-8 -*-
"""Comparação da qualidade da triagem: reportes com o original do email vs manuais."""

import base64
import os
import sys
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import analise_triagem  # noqa: E402
import api_main  # noqa: E402
import database  # noqa: E402
from test_email_parser import RAW  # noqa: E402

T0 = datetime(2026, 12, 1, 9, 0)


def _r(orig, triagem, final, horas=None, score=50.0):
    return {
        "com_original": orig, "triage_verdict": triagem, "final_verdict": final,
        "threat_score": score, "created_at": T0,
        "first_reviewed_at": T0 + timedelta(hours=horas) if horas is not None else None,
    }


def test_metricas_por_grupo():
    rows = [
        # com original: 3 decididos certos, 1 indeciso
        _r(True, "malicious", "malicious", 1, 80),
        _r(True, "malicious", "malicious", 2, 90),
        _r(True, "benign", "benign", 3, 10),
        _r(True, "pending", "malicious", 4, 40),
        # manual: 1 falso alarme, 1 ameaça falhada, 1 certo, 1 indeciso, 1 por rever
        _r(False, "malicious", "benign", 10, 70),
        _r(False, "benign", "simulated", 20, 20),
        _r(False, "malicious", "malicious", 30, 65),
        _r(False, "pending", "benign", 40, 35),
        _r(False, "pending", "pending"),
        # excluídos: simulação reconhecida pela isca e revisto sem registo da triagem
        _r(False, "simulated", "simulated", 1),
        _r(True, None, "malicious", 1),
    ]
    q = analise_triagem.comparar(rows)
    o, m = q["grupos"]["com_original"], q["grupos"]["manual"]

    assert (o["total"], o["revistos"], o["avaliados"]) == (5, 5, 4)
    assert o["excluidos_sem_registo_triagem"] == 1
    assert o["taxa_indecisos"] == 0.25
    assert o["taxa_acerto"] == 1.0
    assert o["taxa_falsos_alarmes"] == 0.0
    assert o["taxa_ameacas_falhadas"] == 0.0
    assert o["tempo_mediano_h"] == 2.5
    assert (o["score_medio_phishing"], o["score_medio_inofensivo"]) == (70.0, 10.0)

    assert (m["total"], m["por_rever"], m["avaliados"]) == (6, 1, 4)
    assert m["excluidos_simulacao_automatica"] == 1
    assert m["taxa_acerto"] == round(1 / 3, 4)
    assert m["taxa_falsos_alarmes"] == 0.5          # 1 de 2 alarmes
    assert m["taxa_ameacas_falhadas"] == 0.5        # 1 de 2 phishing confirmados
    assert m["tempo_mediano_h"] == 25.0

    for k in ("acerto", "indecisos", "falsos_alarmes", "tempo"):
        assert 0 <= q["testes"][k]["p"] <= 1
    assert q["amostra_pequena"] is True


def test_sem_dados():
    q = analise_triagem.comparar([])
    assert q["grupos"]["manual"]["taxa_acerto"] is None
    assert all(t["p"] is None for t in q["testes"].values())


# ------------------------------------------------------------------ #
# API: o veredicto da triagem sobrevive à revisão do analista
# ------------------------------------------------------------------ #

@pytest.fixture
def client(tmp_path):
    eng = create_engine(f"sqlite:///{tmp_path / 't.db'}", connect_args={"check_same_thread": False})
    database.Base.metadata.create_all(eng)
    Session = sessionmaker(bind=eng)

    def _db():
        d = Session()
        try:
            yield d
        finally:
            d.close()

    api_main.app.dependency_overrides[api_main.get_db] = _db
    s = Session()
    u = database.User(username="colab1", email="c@x.test", risk_score=50.0, xp_points=0)
    s.add(u)
    s.commit()
    uid = u.id
    s.close()
    try:
        yield TestClient(api_main.app), uid, Session
    finally:
        api_main.app.dependency_overrides.pop(api_main.get_db, None)


def test_revisao_preserva_triagem_e_primeira_revisao(client):
    c, uid, Session = client
    rid_o = c.post("/api/phishing/report", json={
        "reporter_id": uid, "sender": "", "raw_email_b64": base64.b64encode(RAW).decode(),
    }).json()["report_id"]
    rid_m = c.post("/api/phishing/report", json={
        "reporter_id": uid, "sender": "amigo@empresa.pt", "subject": "Almoço",
    }).json()["report_id"]

    c.patch(f"/api/phishing/reports/{rid_o}/review", json={"verdict": "benign"})
    s = Session()
    first = s.query(database.PhishingReport).filter_by(report_id=rid_o).one().first_reviewed_at
    s.close()
    c.patch(f"/api/phishing/reports/{rid_o}/review", json={"verdict": "malicious"})
    c.patch(f"/api/phishing/reports/{rid_m}/review", json={"verdict": "benign"})

    s = Session()
    ro = s.query(database.PhishingReport).filter_by(report_id=rid_o).one()
    assert ro.triage_verdict == "malicious" and ro.verdict == "malicious"
    assert ro.first_reviewed_at == first and ro.reviewed_at >= first
    rm = s.query(database.PhishingReport).filter_by(report_id=rid_m).one()
    assert rm.triage_verdict == "benign"
    s.close()

    q = c.get("/api/phishing/reports/triage-quality").json()
    assert q["grupos"]["com_original"]["avaliados"] == 1
    assert q["grupos"]["com_original"]["taxa_acerto"] == 1.0
    assert q["grupos"]["manual"]["taxa_acerto"] == 1.0
