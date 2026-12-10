"""
seed_tfm.py — Carrega no SOCHAI os 20 participantes do estudo do TFM
(UC-01…UC-10 e TI-01…TI-10): um ativo por participante, com a vulnerabilidade
crítica registada, e o utilizador correspondente ligado a esse ativo.

É idempotente: correr duas vezes não duplica nada e nunca retira o ativo a um
utilizador que já tenha um.

Uso:
    python seed_tfm.py            # via API (api_main.py tem de estar em execução)
    python seed_tfm.py --local    # direto na base de dados, sem a API a correr
"""

import sys

API = "http://localhost:8000"


def _via_api() -> dict:
    import requests
    try:
        r = requests.post(f"{API}/api/estudo/seed", timeout=30)
        r.raise_for_status()
        return r.json()
    except requests.exceptions.ConnectionError:
        print("ERRO: API offline. Corre primeiro: python api_main.py (ou usa --local)")
        sys.exit(1)


def _local() -> dict:
    from api_estudo import carregar_participantes
    from database import SessionLocal
    db = SessionLocal()
    try:
        return carregar_participantes(db)
    finally:
        db.close()


def main():
    res = _local() if "--local" in sys.argv else _via_api()
    print(f"Participantes no estudo:     {res['participantes']}")
    print(f"Ativos criados:              {res['ativos_criados']}")
    print(f"Utilizadores criados:        {res['utilizadores_criados']}")
    print(f"Utilizadores ligados a ativo: {res['utilizadores_ligados_a_ativo']}")
    for c in res.get("conflitos", []):
        print(f"  [!] {c['participante']}: o utilizador «{c['username']}» já existe, associado a "
              f"«{c['ja_associado_a']}» — mantido. Ativo do estudo: «{c['ativo_do_estudo']}».")


if __name__ == "__main__":
    main()
