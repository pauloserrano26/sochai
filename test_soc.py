# -*- coding: utf-8 -*-
"""
Test suite for MESI SOCHAI Platform.
Tests all modules that do NOT require live API keys.
"""

import os
import sys
import traceback

# Os testes nunca tocam na base de dados real (soc_database.db, com dados do estudo):
# o módulo database passa a usar uma base SQLite em memória, criada e preenchida no arranque.
# Tem de ser definido ANTES de qualquer import que carregue o módulo database.
os.environ["SOCHAI_DB_URL"] = "sqlite://"

PASS = 0
FAIL = 0

def test(name, fn):
    global PASS, FAIL
    try:
        fn()
        print(f"  [PASS] {name}")
        PASS += 1
    except Exception as e:
        print(f"  [FAIL] {name}")
        print(f"         {type(e).__name__}: {e}")
        FAIL += 1


print("=" * 60)
print("  MESI SOCHAI Platform -- Test Suite")
print("=" * 60)

# ------------------------------------------------------------------ #
# 1. Database
# ------------------------------------------------------------------ #
print("\n[1] Database (SQLAlchemy / SQLite)")

import database as db

if db.engine.url.database not in (None, "", ":memory:"):
    sys.exit(f"ABORTADO: os testes iam usar a base de dados real ({db.engine.url}). Nada foi alterado.")

def test_tables_created():
    from sqlalchemy import inspect
    insp = inspect(db.engine)
    tables = set(insp.get_table_names())
    for t in ("assets", "users", "incidents", "playbooks",
              "gamification_missions", "user_missions", "telemetry_logs"):
        assert t in tables, f"Tabela em falta: {t}"

def test_seed_data():
    s = db.SessionLocal()
    try:
        assert s.query(db.User).count() >= 1, "Nenhum utilizador seed"
        assert s.query(db.Asset).count() >= 1, "Nenhum ativo seed"
        assert s.query(db.Playbook).count() >= 1, "Nenhum playbook seed"
    finally:
        s.close()

def test_create_incident():
    s = db.SessionLocal()
    try:
        inc = db.Incident(
            incident_id="TEST-001",
            title="Teste Importacao",
            severity="MEDIA",
            status="open",
        )
        s.add(inc)
        s.commit()
        found = s.query(db.Incident).filter_by(incident_id="TEST-001").first()
        assert found is not None
        s.delete(found)
        s.commit()
    finally:
        s.close()

test("Tabelas criadas", test_tables_created)
test("Dados seed presentes", test_seed_data)
test("Criar/apagar incidente", test_create_incident)

# ------------------------------------------------------------------ #
# 2. ML Detection
# ------------------------------------------------------------------ #
print("\n[2] ML Detection (L2 - Isolation Forest)")

from ml_detection import get_ml_detector

ml_detector = get_ml_detector()

def test_ml_normal():
    score, is_anomaly, expl = ml_detector.detect({
        "type": "scan", "severity": "BAIXA", "description": "Port scan detected"
    })
    assert 0.0 <= score <= 1.0, f"Score fora de range: {score}"
    assert isinstance(is_anomaly, bool)
    assert "feature_contributions" in expl

def test_ml_critical():
    score, is_anomaly, expl = ml_detector.detect({
        "type": "ransomware", "severity": "CRITICA",
        "source_ip": "185.220.101.1", "port": 4444,
        "description": "Multiple encrypted files detected after suspicious connection",
    })
    assert 0.0 <= score <= 1.0
    assert "risk_factors" in expl
    assert len(expl["risk_factors"]) > 0

def test_ml_features():
    score, _, expl = ml_detector.detect({"type": "malware", "severity": "ALTA"})
    feats = expl["feature_contributions"]
    assert "hora_dia" in feats
    assert "nivel_severidade" in feats

test("Detetar alerta normal", test_ml_normal)
test("Detetar alerta critica", test_ml_critical)
test("Features presentes na explicacao", test_ml_features)

# ------------------------------------------------------------------ #
# 3. Playbook Engine (RAG only — no LLM call)
# ------------------------------------------------------------------ #
print("\n[3] Playbook Engine (L3 - RAG retrieval)")

from playbook_engine import playbook_engine

def test_retrieve_malware():
    results = playbook_engine.retrieve("malware virus infected system", top_k=1)
    assert len(results) >= 1
    assert "steps" in results[0]

def test_retrieve_phishing():
    results = playbook_engine.retrieve("phishing email credential theft", top_k=2)
    assert any("phishing" in pb.get("threat_type", "").lower() for pb in results)

def test_library_not_empty():
    lib = playbook_engine.get_library()
    assert len(lib) >= 6

def test_retrieve_returns_steps():
    r = playbook_engine.retrieve("ransomware encryption files locked")
    assert r[0]["steps"]
    assert len(r[0]["steps"]) >= 5

test("Retrieval malware", test_retrieve_malware)
test("Retrieval phishing", test_retrieve_phishing)
test("Biblioteca tem >= 6 playbooks", test_library_not_empty)
test("Playbook tem steps", test_retrieve_returns_steps)

# ------------------------------------------------------------------ #
# 4. XAI + HITL
# ------------------------------------------------------------------ #
print("\n[4] XAI + HITL (L4)")

from xai_hitl import xai_explainer, hitl_manager

def test_xai_explain():
    ml_result = {
        "anomaly_score": 0.75, "is_anomaly": True,
        "decision_summary": "ANOMALIA CRITICA",
        "confidence": "Alta (>80%)",
        "feature_contributions": {
            "hora_dia": 3.0, "nivel_severidade": 4.0, "porta_suspeita": 1.0,
            "fora_horario_laboral": 1.0, "score_tipo_ameaca": 5.0,
        },
        "risk_factors": ["Porta suspeita", "Horario fora do normal"],
        "recommended_action": "ESCALADA IMEDIATA",
    }
    report = xai_explainer.explain({"type": "malware", "severity": "ALTA"}, ml_result)
    assert "top_contributing_factors" in report
    assert "decision_path" in report
    assert report["requires_hitl"] is True

def test_hitl_queue():
    ml_r = {"anomaly_score": 0.8, "is_anomaly": True}
    xai_r = {
        "decision_path": ["step1"], "top_contributing_factors": [],
        "risk_factors": [], "recommended_action": "ESCALADA",
        "human_readable_summary": "test", "hitl_sla_minutes": 15,
        "requires_hitl": True,
    }
    hitl_manager.request_review("INC-TEST-XAI", {"type": "malware"}, xai_r, ml_r)
    pending = hitl_manager.get_pending()
    assert any(r["incident_id"] == "INC-TEST-XAI" for r in pending)

def test_hitl_submit():
    result = hitl_manager.submit_review(
        "INC-TEST-XAI", "ana.silva", "VERDADEIRO_POSITIVO", "Confirmado via logs"
    )
    assert result["decision"] == "VERDADEIRO_POSITIVO"
    assert result["analyst_username"] == "ana.silva"
    assert "review_time_minutes" in result

def test_hitl_stats():
    stats = hitl_manager.stats()
    assert "total_reviewed" in stats
    assert "sla_compliance_pct" in stats

test("XAI gera explicacao", test_xai_explain)
test("HITL adiciona a fila", test_hitl_queue)
test("HITL submete revisao", test_hitl_submit)
test("HITL stats", test_hitl_stats)

# ------------------------------------------------------------------ #
# 4b. Atribuição Shapley, calibração e medição da confiança
# ------------------------------------------------------------------ #
print("\n[4b] Atribuicao, calibracao e confianca do analista")

import numpy as np
from calibracao import CalibradorConfianca, MIN_FEEDBACK

_ALERTA_CRIT = {
    "type": "ransomware", "severity": "CRITICA", "source_ip": "185.220.101.1", "port": 4444,
    "description": "Multiple encrypted files detected after suspicious connection",
}

def test_shapley_eficiencia():
    _, _, expl = ml_detector.detect(_ALERTA_CRIT)
    a = expl["feature_attributions"]
    soma = sum(a["values"].values())
    assert abs(soma - (a["alert_score"] - a["baseline_score"])) < 1e-3, (soma, a)

def test_xai_usa_atribuicoes():
    _, _, expl = ml_detector.detect(_ALERTA_CRIT)
    fatores = xai_explainer.explain(_ALERTA_CRIT, expl)["top_contributing_factors"]
    assert "contribution" in fatores[0] and "direction" in fatores[0]
    contribs = [abs(f["contribution"]) for f in fatores]
    assert contribs == sorted(contribs, reverse=True)

def test_prob_calibrada_no_detect():
    _, _, expl = ml_detector.detect(_ALERTA_CRIT)
    assert 0.01 <= expl["calibrated_probability"] <= 0.99
    assert "P(ameaça real)" in expl["confidence"]
    _, _, normal = ml_detector.detect({"type": "scan", "severity": "BAIXA", "description": "Port scan"})
    assert expl["calibrated_probability"] > normal["calibrated_probability"]

def test_calibracao_melhora_brier_e_ece():
    m = ml_detector.calibrador.metricas
    assert m["brier_calibrado"] < m["brier_score_bruto"]
    assert m["ece_calibrado"] < m["ece_score_bruto"]
    assert m["ece_calibrado"] < 0.05, m["ece_calibrado"]

def test_calibrador_monotono():
    cal = ml_detector.calibrador
    ps = [cal.prob(s) for s in np.linspace(0, 1, 41)]
    assert all(b >= a - 1e-12 for a, b in zip(ps, ps[1:]))

def test_recalibrar_com_feedback_real():
    cal = CalibradorConfianca()
    cal.ajustar_sintetico(ml_detector._score_batch)
    antes = cal.prob(0.52)
    assert cal.recalibrar([(0.52, 1)] * 5) is False and cal.fonte == "sintetico"   # poucos exemplos
    fb = [(0.52, 0)] * 25 + [(0.52, 1)] * 5 + [(0.9, 1)] * 10
    assert len(fb) >= MIN_FEEDBACK and cal.recalibrar(fb) is True
    assert cal.fonte == "sintetico+analistas" and cal.n_feedback == len(fb)
    assert cal.prob(0.52) < antes     # os analistas rejeitam estes alertas -> menos confiança

test("Shapley: soma = score(alerta) - score(referencia)", test_shapley_eficiencia)
test("XAI ordena fatores por contribuicao real", test_xai_usa_atribuicoes)
test("Probabilidade calibrada no detect()", test_prob_calibrada_no_detect)
test("Calibracao reduz Brier e ECE (holdout)", test_calibracao_melhora_brier_e_ece)
test("Calibrador monotono", test_calibrador_monotono)
test("Recalibracao com decisoes de analistas", test_recalibrar_com_feedback_real)

# --- confiança do analista (API sobre BD em memória: não toca na BD real) ---
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import api_confianca

_eng = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
db.Base.metadata.create_all(bind=_eng)
_Sess = sessionmaker(bind=_eng)

def _get_db_mem():
    s = _Sess()
    try:
        yield s
    finally:
        s.close()

_app = FastAPI()
_app.include_router(api_confianca.router)
_app.dependency_overrides[db.get_db] = _get_db_mem
_cli = TestClient(_app)

def _revisao_hitl(inc, analista, decisao="VERDADEIRO_POSITIVO", score=0.8):
    hitl_manager.request_review(
        inc, {"type": "malware"},
        {"calibrated_probability": 0.7, "hitl_sla_minutes": 30}, {"anomaly_score": score},
    )
    hitl_manager.submit_review(inc, analista, decisao, "")

def test_jian_pontuacao():
    todos_max = {k: (1 if k in api_confianca.JIAN_INVERTIDOS else 7) for k in api_confianca.ITENS_JIAN}
    assert api_confianca.pontuacao_jian(todos_max)["jian_total"] == 7.0
    neutro = {k: 4 for k in api_confianca.ITENS_JIAN}
    assert api_confianca.pontuacao_jian(neutro)["jian_total"] == 4.0

def test_atribuicao_balanceada_e_estavel():
    conds = []
    for i in range(6):
        r = _cli.post("/api/confianca/atribuir", json={"analista": "ana", "incident_id": f"INC-A{i}"}).json()
        conds.append(r["condicao"])
    assert conds.count("XAI_COMPLETO") == 3 and conds.count("BASELINE") == 3
    assert all(a != b for a, b in zip(conds, conds[1:]))     # alterna
    again = _cli.post("/api/confianca/atribuir", json={"analista": "ana", "incident_id": "INC-A0"}).json()
    assert again["condicao"] == conds[0]                       # idempotente

def test_micro_questionario_validacoes():
    q = {"analista": "bia", "incident_id": "INC-B1", "confianca_recomendacao": 4, "compreensao": 4, "utilidade": 5}
    assert _cli.post("/api/confianca/revisao", json=q).status_code == 409        # sem condicao atribuida
    _cli.post("/api/confianca/atribuir", json={"analista": "bia", "incident_id": "INC-B1"})
    assert _cli.post("/api/confianca/revisao", json=q).status_code == 409        # revisao HITL por submeter
    _revisao_hitl("INC-B1", "outra.pessoa")
    assert _cli.post("/api/confianca/revisao", json=q).status_code == 403        # revisao de outro analista
    _revisao_hitl("INC-B2", "bia", decisao="FALSO_POSITIVO")
    _cli.post("/api/confianca/atribuir", json={"analista": "bia", "incident_id": "INC-B2"})
    assert _cli.post("/api/confianca/revisao", json={**q, "incident_id": "INC-B2", "utilidade": 9}).status_code == 422
    ok = _cli.post("/api/confianca/revisao", json={**q, "incident_id": "INC-B2"})
    assert ok.status_code == 200 and ok.json()["pontuacao"] == round((4 + 4 + 5) / 3, 3)
    assert _cli.post("/api/confianca/revisao", json={**q, "incident_id": "INC-B2"}).status_code == 409  # duplicado

def test_questionario_final_e_resumo():
    jian = {k: (2 if k in api_confianca.JIAN_INVERTIDOS else 6) for k in api_confianca.ITENS_JIAN}
    assert _cli.post("/api/confianca/final", json={
        "analista": "bia", "condicao": "XAI_COMPLETO", "respostas": jian}).status_code == 422   # faltam itens ESS
    ess = {k: 6 for k in api_confianca.ITENS_ESS}
    r = _cli.post("/api/confianca/final", json={"analista": "bia", "condicao": "XAI_COMPLETO",
                                                "respostas": {**jian, **ess}})
    assert r.status_code == 200 and r.json()["jian_total"] == round((5 * 6 + 7 * 6) / 12, 3)
    r = _cli.post("/api/confianca/final", json={"analista": "bia", "condicao": "BASELINE", "respostas": jian})
    assert r.status_code == 200 and "ess" not in r.json()
    res = _cli.get("/api/confianca/resumo").json()
    assert res["questionario_final"]["XAI_COMPLETO"]["n"] == 1
    assert res["questionario_final"]["XAI_COMPLETO"]["satisfacao_explicacao_media_1a7"] == 6.0
    assert "n insuficiente" in res["jian_emparelhado"].get("nota", "")
    assert _cli.get("/api/confianca/dados.csv").status_code == 200

test("Escala de Jian: inversao dos itens de desconfianca", test_jian_pontuacao)
test("Condicao experimental balanceada e estavel", test_atribuicao_balanceada_e_estavel)
test("Micro-questionario: validacoes e dados do servidor", test_micro_questionario_validacoes)
test("Questionario final, resumo e CSV", test_questionario_final_e_resumo)

# ------------------------------------------------------------------ #
# 5. SOAR
# ------------------------------------------------------------------ #
print("\n[5] SOAR Executor (L6)")

from soar_executor import soar_executor

def test_soar_plan_media():
    actions = soar_executor.plan("INC-001", "malware", "MEDIA")
    ids = [a["action_id"] for a in actions]
    assert "create_ticket" in ids
    assert "block_ip" in ids

def test_soar_plan_critica():
    actions = soar_executor.plan("INC-002", "ransomware", "CRITICA")
    ids = [a["action_id"] for a in actions]
    assert "notify_management" in ids
    assert "activate_ir_team" in ids
    assert "emergency_backup" in ids

def test_soar_execute():
    actions = soar_executor.plan("INC-003", "phishing", "ALTA")
    results = soar_executor.execute("INC-003", actions)
    assert len(results) > 0
    assert all(r["status"] == "simulated_success" for r in results)

def test_soar_log():
    log = soar_executor.get_log("INC-003")
    assert len(log) > 0
    assert all(e["incident_id"] == "INC-003" for e in log)

test("Plano SOAR severidade MEDIA", test_soar_plan_media)
test("Plano SOAR severidade CRITICA + ransomware", test_soar_plan_critica)
test("Execucao SOAR retorna resultados", test_soar_execute)
test("Log SOAR por incidente", test_soar_log)

# ------------------------------------------------------------------ #
# 6. Gamification
# ------------------------------------------------------------------ #
print("\n[6] Gamification (L5)")

from gamification import gamification_engine, GamificationEngine

def test_scenarios_loaded():
    scenarios = gamification_engine.get_scenarios()
    assert len(scenarios) >= 5

def test_filter_by_difficulty():
    iniciante = gamification_engine.get_scenarios("INICIANTE")
    assert all(s["difficulty"] == "INICIANTE" for s in iniciante)

def test_evaluate_mission():
    sc = gamification_engine.get_scenario("SC-001")
    assert sc is not None
    # All correct answers
    answers = [q["correct"] for q in sc["questions"]]
    result = gamification_engine.evaluate_mission(answers, sc)
    assert result["score_percentage"] == 100.0
    assert result["passed"] is True
    assert result["xp_earned"] == sc["xp_reward"]

def test_evaluate_mission_fail():
    sc = gamification_engine.get_scenario("SC-002")
    # All wrong answers
    answers = [(q["correct"] + 1) % 4 for q in sc["questions"]]
    result = gamification_engine.evaluate_mission(answers, sc)
    assert result["score_percentage"] < 70
    assert result["passed"] is False

def test_level_calculation():
    assert GamificationEngine.calculate_level(0) == 1
    assert GamificationEngine.calculate_level(100) == 2
    assert GamificationEngine.calculate_level(5001) == 8

def test_risk_score():
    score = GamificationEngine.update_risk_score(50.0, 10, 90.0, False)
    assert 0 <= score <= 100
    assert score < 50  # training should reduce it

def test_xp_progress():
    progress = GamificationEngine.xp_to_next_level(150)
    assert "progress_pct" in progress
    assert 0 <= progress["progress_pct"] <= 100

test("Cenarios carregados (>= 5)", test_scenarios_loaded)
test("Filtrar por dificuldade", test_filter_by_difficulty)
test("Pontuar missao (100% correto)", test_evaluate_mission)
test("Pontuar missao (0% correto)", test_evaluate_mission_fail)
test("Calculo de nivel", test_level_calculation)
test("Calculo de risk score", test_risk_score)
test("Progresso XP para nivel", test_xp_progress)

# ------------------------------------------------------------------ #
# 7. Phishing Report (Cofense/PhishMe model) — L5 -> L1
# ------------------------------------------------------------------ #
print("\n[7] Phishing Report (colaborador -> SOCHAI)")

def test_triage_malicious():
    t = gamification_engine.triage_report({
        "sender": "suporte@microsoft-helpdesk.net",
        "subject": "URGENTE: verifique a sua conta agora",
        "body_snippet": "Atualize imediatamente ou sera suspensa",
        "urls": ["http://bit.ly/x"], "has_attachment": False,
    })
    assert t["verdict"] == "malicious"
    assert t["threat_score"] >= 60
    assert t["requires_soc_review"] is True

def test_triage_benign():
    t = gamification_engine.triage_report({
        "sender": "colega@empresa.pt", "subject": "Reuniao amanha",
        "body_snippet": "Confirmo as 10h", "urls": [], "has_attachment": False,
    })
    assert t["verdict"] == "benign"

def test_report_reward():
    r = GamificationEngine.reward_for_report("malicious", 50.0)
    assert r["xp_awarded"] == 100
    assert r["new_risk_score"] == 42.0  # reportar reduz o risco humano

def test_report_badges():
    b = gamification_engine.check_report_badges({"badges": []}, 1, 0)
    assert "SENTINELA" in b
    b2 = gamification_engine.check_report_badges({"badges": ["SENTINELA"]}, 12, 10)
    assert "OLHO_VIGILANTE" in b2

def test_phishing_report_table():
    from sqlalchemy import inspect
    assert "phishing_reports" in inspect(db.engine).get_table_names()

test("Triagem deteta phishing malicioso", test_triage_malicious)
test("Triagem aceita email benigno", test_triage_benign)
test("Recompensa reduz risco humano", test_report_reward)
test("Badges de sentinela atribuidos", test_report_badges)
test("Tabela phishing_reports existe", test_phishing_report_table)

# ---- Phishing Simulation (medir comportamento real) ----
def test_sim_outcome_clicked():
    r = gamification_engine.reward_for_outcome("clicked", 50.0)
    assert r["new_risk_score"] == 60.0       # clicar aumenta o risco
    assert r["needs_teachable_moment"] is True

def test_sim_outcome_reported():
    r = gamification_engine.reward_for_outcome("reported", 50.0)
    assert r["new_risk_score"] == 43.0       # reportar reduz o risco
    assert r["xp_delta"] == 80

def test_resilience_rate():
    assert gamification_engine.resilience_rate(8, 2) == 80.0
    assert gamification_engine.resilience_rate(0, 0) is None
    assert gamification_engine.resilience_rate(0, 5) == 0.0

def test_campaign_metrics():
    targets = [
        {"outcome": "clicked", "time_to_action_seconds": 30},
        {"outcome": "reported", "time_to_action_seconds": 15},
        {"outcome": "reported", "time_to_action_seconds": 20},
        {"outcome": "ignored", "time_to_action_seconds": None},
    ]
    m = gamification_engine.campaign_metrics(targets)
    assert m["resilience_rate_pct"] == 66.7
    assert m["click_rate_pct"] == 25.0

def test_sim_tables_exist():
    from sqlalchemy import inspect
    tabs = inspect(db.engine).get_table_names()
    assert "phishing_campaigns" in tabs
    assert "phishing_targets" in tabs

test("Simulacao: clicar aumenta risco", test_sim_outcome_clicked)
test("Simulacao: reportar reduz risco", test_sim_outcome_reported)
test("Resilience rate calculado", test_resilience_rate)
test("Metricas de campanha agregadas", test_campaign_metrics)
test("Tabelas de simulacao existem", test_sim_tables_exist)

# ------------------------------------------------------------------ #
# Final summary
# ------------------------------------------------------------------ #
print()
print("=" * 60)
total = PASS + FAIL
print(f"  Resultado: {PASS}/{total} testes passaram")
if FAIL:
    print(f"  FALHOS: {FAIL}")
else:
    print("  Todos os testes passaram!")
print("=" * 60)

sys.exit(0 if FAIL == 0 else 1)
