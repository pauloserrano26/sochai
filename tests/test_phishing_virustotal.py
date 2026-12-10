# -*- coding: utf-8 -*-
"""Verificação VirusTotal de reportes de phishing (VirusTotal simulado — não gasta quota)."""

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
def client(tmp_path, monkeypatch):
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
    monkeypatch.setattr(api_main.config, "VIRUSTOTAL_API_KEY", "fake-key")
    s = Session()
    u = database.User(username="colab1", email="c@x.test", risk_score=50.0, xp_points=0)
    s.add(u)
    s.commit()
    uid = u.id
    s.close()
    try:
        yield TestClient(api_main.app), uid
    finally:
        api_main.app.dependency_overrides.pop(api_main.get_db, None)


def _report(c, uid, sender="alerta@banco-seguro.test", urls=None):
    return c.post("/api/phishing/report", json={
        "reporter_id": uid, "sender": sender, "subject": "Aviso",
        "urls": urls if urls is not None else ["https://login.banco-seguro.test/x"],
    }).json()["report_id"]


def test_vt_level_limiares():
    assert api_main._vt_level({"malicious": 6}) == "MALICIOSO"
    assert api_main._vt_level({"malicious": 1}) == "SUSPEITO"
    assert api_main._vt_level({"suspicious": 4}) == "SUSPEITO"
    assert api_main._vt_level({"malicious": 0, "harmless": 70}) == "LIMPO"


def test_vt_indicators_dominio_e_urls_sem_repetidos():
    ind = api_main._vt_indicators("Banco <a@Banco-X.test>", ["https://u.test", "HTTPS://U.TEST", ""])
    assert ind == [{"type": "domain", "value": "banco-x.test"},
                   {"type": "url", "value": "https://u.test"}]
    assert api_main._vt_indicators("sem-arroba", []) == []


def test_vt_indicators_ignora_telefones_e_converte_emails():
    # Caso real: o colaborador pôs um email e um telefone no campo de URLs
    urls = ["apoioclientes.contencioso@nos.pt", "+351 220 736 582", "outro-site.pt/login", "x.test"]
    ind = api_main._vt_indicators("ApoioClientes.Contencioso@nos.pt", urls)
    assert ind == [
        {"type": "domain", "value": "nos.pt"},          # remetente; o email repetido não duplica
        {"type": "url", "value": "http://outro-site.pt/login"},
        {"type": "domain", "value": "x.test"},
    ]
    assert api_main._vt_ignored(urls) == ["+351 220 736 582"]


def test_verificacao_guarda_resultado_e_pior_nivel(client, monkeypatch):
    c, uid = client
    seen = {}

    async def fake_check(indicators):
        seen["ind"] = indicators
        return [
            {"type": "domain", "value": "banco-seguro.test", "link": "x", "level": "DESCONHECIDO",
             "note": "Nunca analisado no VirusTotal"},
            {"type": "url", "value": indicators[1]["value"], "link": "y", "level": "MALICIOSO",
             "malicious": 12, "suspicious": 1, "total": 90},
        ]

    monkeypatch.setattr(api_main, "_vt_check", fake_check)
    rid = _report(c, uid)
    res = c.post(f"/api/phishing/reports/{rid}/virustotal").json()
    assert res["overall"] == "MALICIOSO"
    assert res["skipped"] == 0
    assert [i["type"] for i in seen["ind"]] == ["domain", "url"]

    stored = c.get("/api/phishing/reports").json()[0]
    assert stored["vt_results"][1]["malicious"] == 12
    assert stored["vt_checked_at"]
    # A verificação não altera o veredicto nem marca o reporte como revisto
    assert stored["reviewed_at"] is None


def test_limite_de_indicadores(client, monkeypatch):
    c, uid = client

    async def fake_check(indicators):
        return [{**i, "link": "", "level": "LIMPO", "malicious": 0, "suspicious": 0, "total": 1}
                for i in indicators]

    monkeypatch.setattr(api_main, "_vt_check", fake_check)
    rid = _report(c, uid, urls=[f"https://u{i}.test" for i in range(6)])
    res = c.post(f"/api/phishing/reports/{rid}/virustotal").json()
    assert len(res["results"]) == api_main.VT_MAX_INDICATORS
    assert res["skipped"] == 7 - api_main.VT_MAX_INDICATORS  # domínio + 6 URLs


def test_sem_chave_503(client, monkeypatch):
    c, uid = client
    rid = _report(c, uid)
    monkeypatch.setattr(api_main.config, "VIRUSTOTAL_API_KEY", "")
    assert c.post(f"/api/phishing/reports/{rid}/virustotal").status_code == 503


def test_sem_indicadores_422(client):
    c, uid = client
    rid = _report(c, uid, sender="desconhecido", urls=[])
    assert c.post(f"/api/phishing/reports/{rid}/virustotal").status_code == 422


def test_reporte_inexistente_404(client):
    c, _ = client
    assert c.post("/api/phishing/reports/RPT-X/virustotal").status_code == 404
