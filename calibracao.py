"""
L2/L4 - Calibração da confiança do detetor.

O score do Isolation Forest ordena os alertas por anomalia, mas não é uma
probabilidade: "0.7" não significa que 70% desses alertas sejam ameaças reais.
Este módulo converte o score em P(ameaça real | score) com regressão isotónica
e mede a qualidade dessa conversão (Brier, ECE, curva de fiabilidade).

Duas fontes de rótulos:
  1. Conjunto rotulado sintético (arranque): alertas benignos (incluindo os
     "invulgares mas legítimos") e maliciosos (incluindo os discretos), com uma
     prevalência assumida de ameaças (PRIOR_AMEACA). A calibração inicial é
     validada num holdout de 30%.
  2. Decisões reais dos analistas (HITL): VERDADEIRO_POSITIVO = 1, FALSO_POSITIVO = 0
     (ESCALAR não é rótulo). Quando há exemplos suficientes de ambas as classes, o
     calibrador é reajustado com estes rótulos; o conjunto sintético passa a pesar
     apenas PRIOR_PESO pseudo-observações, para que os dados reais dominem.
"""

from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np

PRIOR_AMEACA = 0.20        # prevalência assumida de ameaças reais no conjunto sintético
N_SINTETICO = 4000
FRACAO_HOLDOUT = 0.30
MIN_FEEDBACK = 30          # nº mínimo de revisões rotuladas para recalibrar
MIN_POR_CLASSE = 5
PRIOR_PESO = 20.0          # pseudo-observações do conjunto sintético após recalibração real
P_MIN, P_MAX = 0.01, 0.99  # nunca prometer certeza absoluta
N_BINS = 10

DECISAO_PARA_ROTULO = {"VERDADEIRO_POSITIVO": 1, "FALSO_POSITIVO": 0}


# ------------------------------------------------------------------ #
# Amostragem rotulada (mesma ordem de colunas que ml_detection.FEATURE_NAMES)
# ------------------------------------------------------------------ #

def _montar(hora, ip, url, hsh, desc, sev, porta, tipo) -> np.ndarray:
    """Deriva fora_horario_laboral e multiplos_iocs como o extrator real."""
    off = ((hora < 7) | (hora > 20)).astype(float)
    multi = ((ip + url + hsh) >= 2).astype(float)
    return np.column_stack([hora, ip, url, hsh, desc, sev, porta, tipo, off, multi]).astype(float)


def _horas(rng, n: int, p_fora: float) -> np.ndarray:
    fora = rng.random(n) < p_fora
    noite = rng.choice([0, 1, 2, 3, 4, 5, 6, 21, 22, 23], n)
    return np.where(fora, noite, rng.integers(8, 18, n))


def amostrar_rotulado(n: int, rng: np.random.Generator,
                      prior: float = PRIOR_AMEACA) -> Tuple[np.ndarray, np.ndarray]:
    y = (rng.random(n) < prior).astype(int)
    X = np.zeros((n, 10))

    # --- benignos: 85% típicos, 15% invulgares mas legítimos (janelas de manutenção, scans internos)
    b = np.flatnonzero(y == 0)
    nb = len(b)
    invulgar = rng.random(nb) < 0.15
    X[b] = _montar(
        _horas(rng, nb, 0.0) * ~invulgar + _horas(rng, nb, 0.5) * invulgar,
        rng.integers(0, 2, nb).astype(float), rng.integers(0, 2, nb).astype(float),
        (rng.random(nb) < np.where(invulgar, 0.2, 0.0)).astype(float),
        rng.uniform(0.3, 3.0, nb),
        np.where(invulgar, rng.choice([2, 3], nb), rng.choice([1, 2], nb, p=[0.6, 0.4])).astype(float),
        (rng.random(nb) < np.where(invulgar, 0.3, 0.0)).astype(float),
        np.where(invulgar, rng.choice([1, 2, 3], nb), rng.choice([1, 2, 3], nb, p=[0.5, 0.3, 0.2])).astype(float),
    )

    # --- maliciosos: 80% evidentes, 20% discretos (horário normal, severidade média)
    m = np.flatnonzero(y == 1)
    nm = len(m)
    discreto = rng.random(nm) < 0.20
    X[m] = _montar(
        np.where(discreto, _horas(rng, nm, 0.0), _horas(rng, nm, 0.5)),
        (rng.random(nm) < 0.9).astype(float),
        (rng.random(nm) < 0.5).astype(float),
        (rng.random(nm) < np.where(discreto, 0.3, 0.5)).astype(float),
        np.where(discreto, rng.uniform(0.5, 4.0, nm), rng.uniform(1.0, 8.0, nm)),
        np.where(discreto, rng.choice([2, 3], nm), rng.choice([3, 4], nm)).astype(float),
        (rng.random(nm) < np.where(discreto, 0.15, 0.5)).astype(float),
        np.where(discreto, rng.choice([3, 4], nm), rng.choice([3, 4, 5], nm, p=[0.3, 0.35, 0.35])).astype(float),
    )
    return X, y


# ------------------------------------------------------------------ #
# Métricas
# ------------------------------------------------------------------ #

def brier(p: np.ndarray, y: np.ndarray) -> float:
    return float(np.mean((p - y) ** 2))


def curva_fiabilidade(p: np.ndarray, y: np.ndarray, n_bins: int = N_BINS) -> List[Dict]:
    """Por faixa de probabilidade prevista: nº de alertas, previsto médio e frequência observada."""
    bins = np.minimum((p * n_bins).astype(int), n_bins - 1)
    out = []
    for b in range(n_bins):
        sel = bins == b
        if not sel.any():
            continue
        out.append({
            "faixa": f"{b / n_bins:.1f}–{(b + 1) / n_bins:.1f}",
            "n": int(sel.sum()),
            "previsto_medio": round(float(p[sel].mean()), 3),
            "observado": round(float(y[sel].mean()), 3),
        })
    return out


def ece(p: np.ndarray, y: np.ndarray, n_bins: int = N_BINS) -> float:
    """Expected Calibration Error: média ponderada de |previsto - observado| por faixa."""
    total = len(p)
    return float(sum(
        f["n"] / total * abs(f["previsto_medio"] - f["observado"])
        for f in curva_fiabilidade(p, y, n_bins)
    ))


# ------------------------------------------------------------------ #
# Calibrador
# ------------------------------------------------------------------ #

class CalibradorConfianca:
    """score de anomalia (0-1) -> P(ameaça real), monótono (regressão isotónica)."""

    def __init__(self, seed: int = 7):
        self._seed = seed
        self._iso = None
        self._sint: Optional[Tuple[np.ndarray, np.ndarray]] = None   # (scores, rótulos) de treino
        self.n_feedback = 0
        self.fonte = "nao_calibrado"
        self.metricas: Dict = {}

    # -- ajuste ------------------------------------------------------ #

    @staticmethod
    def _ajustar(scores: np.ndarray, rotulos: np.ndarray, pesos: Optional[np.ndarray] = None):
        from sklearn.isotonic import IsotonicRegression
        iso = IsotonicRegression(y_min=P_MIN, y_max=P_MAX, out_of_bounds="clip", increasing=True)
        iso.fit(scores, rotulos, sample_weight=pesos)
        return iso

    def ajustar_sintetico(self, pontuar) -> None:
        """`pontuar(X_raw) -> scores 0-1` é a função do detetor (scaler + Isolation Forest)."""
        rng = np.random.default_rng(self._seed)
        X, y = amostrar_rotulado(N_SINTETICO, rng)
        s = pontuar(X)
        corte = int(len(s) * (1 - FRACAO_HOLDOUT))
        s_tr, y_tr, s_te, y_te = s[:corte], y[:corte], s[corte:], y[corte:]

        iso_validacao = self._ajustar(s_tr, y_tr)
        p_te = iso_validacao.predict(s_te)
        try:
            from sklearn.metrics import roc_auc_score
            auc = round(float(roc_auc_score(y_te, s_te)), 3)
        except ValueError:
            auc = None
        self.metricas = {
            "holdout_n": int(len(s_te)),
            "prevalencia_assumida": PRIOR_AMEACA,
            "auc_roc": auc,
            "brier_score_bruto": round(brier(s_te, y_te), 4),
            "brier_calibrado": round(brier(p_te, y_te), 4),
            "ece_score_bruto": round(ece(s_te, y_te), 4),
            "ece_calibrado": round(ece(p_te, y_te), 4),
            "curva_fiabilidade_calibrada": curva_fiabilidade(p_te, y_te),
            "curva_fiabilidade_bruta": curva_fiabilidade(s_te, y_te),
        }
        # Modelo final: todos os dados (a validação já foi feita no holdout).
        self._sint = (s, y)
        self._iso = self._ajustar(s, y)
        self.fonte = "sintetico"
        self.n_feedback = 0

    def recalibrar(self, feedback: Sequence[Tuple[float, int]]) -> bool:
        """Reajusta com decisões reais (score, 1=VP / 0=FP). Devolve True se recalibrou."""
        fb = np.array(feedback, dtype=float).reshape(-1, 2)
        if (len(fb) < MIN_FEEDBACK or (fb[:, 1] == 1).sum() < MIN_POR_CLASSE
                or (fb[:, 1] == 0).sum() < MIN_POR_CLASSE or self._sint is None):
            self.n_feedback = len(fb)
            return False
        s_sint, y_sint = self._sint
        scores = np.concatenate([s_sint, fb[:, 0]])
        rotulos = np.concatenate([y_sint, fb[:, 1]])
        pesos = np.concatenate([np.full(len(s_sint), PRIOR_PESO / len(s_sint)), np.ones(len(fb))])
        self._iso = self._ajustar(scores, rotulos, pesos)
        self.n_feedback = len(fb)
        self.fonte = "sintetico+analistas"
        # Métrica in-sample sobre as decisões reais (otimista; serve de sinal, não de validação).
        p_fb = self._iso.predict(fb[:, 0])
        self.metricas["feedback_real"] = {
            "n": int(len(fb)),
            "brier_in_sample": round(brier(p_fb, fb[:, 1]), 4),
            "brier_score_bruto": round(brier(fb[:, 0], fb[:, 1]), 4),
        }
        return True

    # -- utilização -------------------------------------------------- #

    def prob(self, score: float) -> float:
        if self._iso is None:
            return float(np.clip(score, P_MIN, P_MAX))
        return float(self._iso.predict([float(score)])[0])

    def descricao(self) -> str:
        if self.fonte == "sintetico+analistas":
            return (f"Regressão isotónica: conjunto sintético + {self.n_feedback} decisões reais de analistas "
                    f"(P = probabilidade de ameaça real)")
        return ("Regressão isotónica sobre conjunto rotulado sintético "
                f"(prevalência assumida {PRIOR_AMEACA:.0%}); recalibra com decisões dos analistas "
                f"a partir de {MIN_FEEDBACK} revisões")

    def info(self) -> Dict:
        return {
            "fonte": self.fonte,
            "n_feedback": self.n_feedback,
            "brier_calibrado": self.metricas.get("brier_calibrado"),
            "ece_calibrado": self.metricas.get("ece_calibrado"),
        }
