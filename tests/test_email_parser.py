# -*- coding: utf-8 -*-
"""Análise do código-fonte de emails reportados (email_parser + API). VirusTotal simulado."""

import base64
import hashlib
import os
import sys

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import api_main  # noqa: E402
import database  # noqa: E402
import email_parser  # noqa: E402

ATTACH = b"MZ\x90\x00fake-exe-bytes"

RAW = (
    "Return-Path: <bounce@mailer-x.test>\r\n"
    "Authentication-Results: mx.empresa.pt; spf=softfail smtp.mailfrom=mailer-x.test;\r\n"
    " dkim=none; dmarc=fail header.from=microsoft.com\r\n"
    "Received: from mx.empresa.pt (mx.empresa.pt [10.0.0.5]) by mail.empresa.pt; Mon, 7 Dec 2026 10:00:02 +0000\r\n"
    "Received: from relay.mailer-x.test (relay.mailer-x.test [185.220.101.4]) by mx.empresa.pt; Mon, 7 Dec 2026 10:00:01 +0000\r\n"
    "From: \"Microsoft 365\" <no-reply@microsoft.com>\r\n"
    "Reply-To: suporte@recuperar-conta.test\r\n"
    "To: colab1@empresa.pt\r\n"
    "Subject: Urgente: a sua password expira hoje\r\n"
    "Date: Mon, 7 Dec 2026 10:00:00 +0000\r\n"
    "Message-ID: <abc@mailer-x.test>\r\n"
    "MIME-Version: 1.0\r\n"
    "Content-Type: multipart/mixed; boundary=\"B1\"\r\n"
    "\r\n"
    "--B1\r\n"
    "Content-Type: multipart/alternative; boundary=\"B2\"\r\n"
    "\r\n"
    "--B2\r\n"
    "Content-Type: text/plain; charset=utf-8\r\n"
    "\r\n"
    "Verifique agora em https://login.microsoft.com/reset\r\n"
    "--B2\r\n"
    "Content-Type: text/html; charset=utf-8\r\n"
    "\r\n"
    "<p>Verifique agora:</p><a href=\"http://evil-login.test/ms\">https://login.microsoft.com/reset</a>"
    "<script>var u='http://nao-conta.test'</script>\r\n"
    "--B2--\r\n"
    "--B1\r\n"
    "Content-Type: application/octet-stream; name=\"fatura.exe\"\r\n"
    "Content-Disposition: attachment; filename=\"fatura.exe\"\r\n"
    "Content-Transfer-Encoding: base64\r\n"
    "\r\n"
    f"{base64.b64encode(ATTACH).decode()}\r\n"
    "--B1--\r\n"
).encode()


def test_parse_extrai_campos_e_sinais():
    a = email_parser.parse_email(RAW)
    assert a["sender"] == "no-reply@microsoft.com"
    assert a["subject"].startswith("Urgente")
    assert "Verifique agora" in a["body"]
    # O href escondido vem primeiro; o <script> é ignorado
    assert a["urls"][0] == "http://evil-login.test/ms"
    assert "https://login.microsoft.com/reset" in a["urls"]
    assert not any("nao-conta" in u for u in a["urls"])
    assert a["mismatched_links"] == [{"text": "https://login.microsoft.com/reset",
                                      "href": "http://evil-login.test/ms"}]
    assert a["attachments"] == [{
        "filename": "fatura.exe", "content_type": "application/octet-stream",
        "size": len(ATTACH), "sha256": hashlib.sha256(ATTACH).hexdigest(), "inline": False,
    }]
    hd = a["headers"]
    assert hd["origin_ip"] == "185.220.101.4"     # o IP privado 10.0.0.5 é ignorado
    assert hd["auth"] == {"spf": "softfail", "dkim": "none", "dmarc": "fail"}
    sig = " | ".join(a["signals"])
    assert "DMARC falhou" in sig and "SPF softfail" in sig
    assert "Responder-para" in sig and "Return-Path" in sig and "link(s)" in sig


def test_parse_recusa_texto_sem_cabecalhos_e_msg():
    with pytest.raises(email_parser.EmailParseError):
        email_parser.parse_email(b"Ola, clique aqui http://x.test")
    with pytest.raises(email_parser.EmailParseError, match="msg"):
        email_parser.parse_email(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 100)
    with pytest.raises(email_parser.EmailParseError):
        email_parser.parse_email(b"   ")


def test_parse_desembrulha_reencaminhamento_como_anexo():
    outer = (
        "From: colab1@empresa.pt\r\nTo: soc@empresa.pt\r\nSubject: Fwd: suspeito\r\n"
        "Date: Mon, 7 Dec 2026 11:00:00 +0000\r\nMIME-Version: 1.0\r\n"
        "Content-Type: multipart/mixed; boundary=\"Z\"\r\n\r\n"
        "--Z\r\nContent-Type: text/plain\r\n\r\nVejam isto\r\n"
        "--Z\r\nContent-Type: message/rfc822\r\n\r\n"
    ).encode() + RAW + b"\r\n--Z--\r\n"
    a = email_parser.parse_email(outer)
    assert a["unwrapped_forward"] is True
    assert a["sender"] == "no-reply@microsoft.com"
    assert a["headers"]["origin_ip"] == "185.220.101.4"


# ------------------------------------------------------------------ #
# .msg do Outlook (extract-msg simulado — sem ficheiros binários no repositório)
# ------------------------------------------------------------------ #

MSG_BYTES = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 600
INTERNO = RAW.replace(b"no-reply@microsoft.com", b"ceo@empresa-falsa.test")


def _fake_extract_msg(outer_raw, inner_raw=None):
    class Message:
        def __init__(self, raw, attachments=()):
            self._raw, self.attachments, self.closed = raw, list(attachments), False

        def asEmailMessage(self):
            from email import policy as p
            from email.parser import BytesParser
            return BytesParser(policy=p.default).parsebytes(self._raw)

        def close(self):
            self.closed = True

    class Att:
        def __init__(self, data):
            self.data = data

    atts = [Att(Message(inner_raw))] if inner_raw else [Att(b"bytes de um anexo normal")]
    outer = Message(outer_raw, atts)
    mod = type(sys)("extract_msg")
    mod.Message = Message
    mod.openMsg = lambda raw: outer
    return mod, outer


def test_msg_e_convertido_e_analisado(monkeypatch):
    mod, outer = _fake_extract_msg(RAW)
    monkeypatch.setitem(sys.modules, "extract_msg", mod)
    a = email_parser.parse_email(MSG_BYTES)
    assert a["source_format"] == "msg"
    assert a["sender"] == "no-reply@microsoft.com"
    assert a["headers"]["auth"]["dmarc"] == "fail"
    assert a["unwrapped_forward"] is False
    assert outer.closed


def test_msg_reencaminhado_como_anexo_usa_o_interno(monkeypatch):
    mod, _ = _fake_extract_msg(b"From: colab1@empresa.pt\r\n\r\nFw", INTERNO)
    monkeypatch.setitem(sys.modules, "extract_msg", mod)
    a = email_parser.parse_email(MSG_BYTES)
    assert a["unwrapped_forward"] is True
    assert a["sender"] == "ceo@empresa-falsa.test"


def test_msg_sem_pacote_explica_alternativa(monkeypatch):
    monkeypatch.setitem(sys.modules, "extract_msg", None)   # import extract_msg -> ImportError
    with pytest.raises(email_parser.EmailParseError, match="extract-msg"):
        email_parser.parse_email(MSG_BYTES)


def test_msg_que_nao_e_email(monkeypatch):
    mod, _ = _fake_extract_msg(RAW)
    mod.openMsg = lambda raw: object()                       # ex.: contacto ou tarefa
    monkeypatch.setitem(sys.modules, "extract_msg", mod)
    with pytest.raises(email_parser.EmailParseError, match="não é um email"):
        email_parser.parse_email(MSG_BYTES)


def test_msg_corrompido_com_pacote_real():
    pytest.importorskip("extract_msg")
    with pytest.raises(email_parser.EmailParseError, match="Não foi possível abrir"):
        email_parser.parse_email(MSG_BYTES)


# ------------------------------------------------------------------ #
# API
# ------------------------------------------------------------------ #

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


B64 = base64.b64encode(RAW).decode()


def test_endpoint_parse_email(client):
    c, _ = client
    r = c.post("/api/phishing/parse-email", json={"raw_email_b64": B64})
    assert r.status_code == 200
    assert r.json()["sender"] == "no-reply@microsoft.com"
    bad = c.post("/api/phishing/parse-email", json={"raw_email_b64": "%%%"})
    assert bad.status_code == 422
    not_email = c.post("/api/phishing/parse-email",
                       json={"raw_email_b64": base64.b64encode(b"so texto").decode()})
    assert not_email.status_code == 422


def test_reporte_com_original_completa_campos_e_guarda_analise(client):
    c, uid = client
    res = c.post("/api/phishing/report", json={
        "reporter_id": uid, "sender": "", "urls": ["http://manual.test/x"], "raw_email_b64": B64,
    }).json()
    # Os sinais técnicos (DMARC, link enganador, reply-to…) levam a ameaça provável
    assert res["triage"]["verdict"] == "malicious"
    assert any("DMARC" in s for s in res["triage"]["signals"])

    stored = c.get("/api/phishing/reports").json()[0]
    assert stored["sender"] == "no-reply@microsoft.com"
    assert stored["has_attachment"] is True
    assert stored["urls"][0] == "http://manual.test/x"        # o que o colaborador escreveu fica primeiro
    assert "http://evil-login.test/ms" in stored["urls"]
    ea = stored["email_analysis"]
    assert ea["headers"]["origin_ip"] == "185.220.101.4"
    assert "body" not in ea                                    # o corpo não é duplicado


def test_reporte_sem_remetente_nem_original_422(client):
    c, uid = client
    assert c.post("/api/phishing/report", json={"reporter_id": uid, "sender": " "}).status_code == 422


def test_vt_com_original_prioriza_anexo_dominio_url_ip(client, monkeypatch):
    c, uid = client
    seen = {}

    async def fake_check(indicators):
        seen["ind"] = indicators
        return [{**i, "link": "", "level": "LIMPO", "malicious": 0, "suspicious": 0, "total": 1}
                for i in indicators]

    monkeypatch.setattr(api_main, "_vt_check", fake_check)
    rid = c.post("/api/phishing/report", json={
        "reporter_id": uid, "sender": "", "raw_email_b64": B64,
    }).json()["report_id"]
    res = c.post(f"/api/phishing/reports/{rid}/virustotal").json()
    assert [i["type"] for i in seen["ind"]] == ["file", "domain", "url", "ip"]
    assert seen["ind"][0]["value"] == hashlib.sha256(ATTACH).hexdigest()
    assert seen["ind"][0]["name"] == "fatura.exe"
    assert seen["ind"][3]["value"] == "185.220.101.4"
    assert res["skipped"] == 1        # o 2.º URL ficou de fora (limite de 4)
