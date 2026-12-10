"""
risco.py — Escala única do Human Risk Score (HRS) em toda a aplicação.

Antes havia duas escalas: a operação (dashboard, portal) usava 30/60 e os
Resultados/métricas do estudo usavam 20/50, pelo que o mesmo colaborador podia
aparecer "Médio" num ecrã e "Alto" noutro. Fica a escala do estudo (20/50),
porque é a que está gravada nas capturas e ensaios (contagens `baixo_<20`,
`alto_>=50`) e mantém os resultados comparáveis com o T0.

    Baixo  : HRS < 20
    Médio  : 20 ≤ HRS < 50
    Alto   : HRS ≥ 50      (o T0 coloca toda a gente em 50 → começa em Alto)

Módulo sem dependências (nem Streamlit nem SQLAlchemy), para poder ser
importado pela API, pela dashboard e pelo portal.
"""

from typing import Optional

BAND_LOW = 20.0    # abaixo disto: risco baixo
BAND_HIGH = 50.0   # a partir disto: risco alto

NIVEIS = ("Baixo", "Médio", "Alto")
ICONES = {"Baixo": "🟢", "Médio": "🟡", "Alto": "🔴"}
INTERVALOS = {"Baixo": "<20", "Médio": "20–50", "Alto": "≥50"}
CORES_CSS = {"Baixo": "green", "Médio": "yellow", "Alto": "red"}   # classes do metric_card


def nivel(hrs: Optional[float]) -> str:
    """'Baixo' | 'Médio' | 'Alto' para um valor de HRS (None conta como 0)."""
    v = float(hrs or 0)
    if v >= BAND_HIGH:
        return "Alto"
    if v >= BAND_LOW:
        return "Médio"
    return "Baixo"


def icone(hrs: Optional[float]) -> str:
    return ICONES[nivel(hrs)]


def etiqueta(hrs: Optional[float], com_valor: bool = True) -> str:
    """'🟡 Médio (42)' — ícone + nível em texto (+ valor). Nunca só a cor."""
    n = nivel(hrs)
    base = f"{ICONES[n]} {n}"
    return f"{base} ({float(hrs or 0):.0f})" if com_valor else base


def banda(hrs: Optional[float]) -> str:
    """'Médio (20–50)' — nome da banda com o intervalo, para gráficos e legendas."""
    n = nivel(hrs)
    return f"{n} ({INTERVALOS[n]})"


BANDAS_ORDEM = [f"{n} ({INTERVALOS[n]})" for n in NIVEIS]
