# -*- coding: utf-8 -*-
"""Revisão de reportes de phishing pelo analista (PATCH /api/phishing/reports/{id}/review)."""

import os
import sys

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import api_main  # noqa: E402
import database  # noqa: E402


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


def _report_pending(c, uid):
    r = c.post("/api/phishing/report", json={
        "reporter_id": uid, "sender": "a@b-c.test",
        "subject": "Urgente", "urls": ["https://x.test"],
    }).json()
    assert r["triage"]["verdict"] == "pending"
    assert r["incident_created"] is None
    return r["report_id"]


def _ids(c, reviewed):
    return [x["report_id"] for x in c.get("/api/phishing/reports", params={"reviewed": reviewed}).json()]


def test_confirmar_phishing_abre_incidente_e_regista_analista(client):
    c, uid, Session = client
    rid = _report_pending(c, uid)
    assert rid in _ids(c, "false")

    rv = c.patch(f"/api/phishing/reports/{rid}/review",
                 json={"verdict": "malicious", "reviewer_username": "ana"}).json()
    assert rv["confirmed_verdict"] == "malicious"
    assert rv["reviewed_by"] == "ana"
    assert rv["incident_created"]

    assert rid not in _ids(c, "false")
    rpt = c.get("/api/phishing/reports", params={"reviewed": "true"}).json()[0]
    assert rpt["reviewed_by"] == "ana"
    assert rpt["linked_incident_id"] == rv["incident_created"]

    s = Session()
    inc = s.query(database.Incident).filter_by(incident_id=rv["incident_created"]).one()
    assert inc.status == "open"
    s.close()


def test_falso_positivo_fecha_incidente_aberto(client):
    c, uid, Session = client
    rid = _report_pending(c, uid)
    inc_id = c.patch(f"/api/phishing/reports/{rid}/review",
                     json={"verdict": "malicious", "reviewer_username": "ana"}).json()["incident_created"]

    rv = c.patch(f"/api/phishing/reports/{rid}/review",
                 json={"verdict": "benign", "reviewer_username": "ana"}).json()
    assert rv["incident_closed"] == inc_id
    assert rv["incident_created"] is None

    s = Session()
    assert s.query(database.Incident).filter_by(incident_id=inc_id).one().status == "closed"
    s.close()


def test_simulacao_normaliza_veredicto(client):
    c, uid, _ = client
    rid = _report_pending(c, uid)
    rv = c.patch(f"/api/phishing/reports/{rid}/review", json={"verdict": "simulated"}).json()
    assert rv["confirmed_verdict"] == "simulated"
    assert rv["is_simulation"] is True
    assert rv["incident_created"] is None


def test_veredicto_invalido_rejeitado(client):
    c, uid, _ = client
    rid = _report_pending(c, uid)
    assert c.patch(f"/api/phishing/reports/{rid}/review", json={"verdict": "xyz"}).status_code == 422


def test_reporte_inexistente_404(client):
    c, _, _ = client
    assert c.patch("/api/phishing/reports/RPT-NAO-EXISTE/review",
                   json={"verdict": "benign"}).status_code == 404
