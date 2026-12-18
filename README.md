# TinyTLS — Master CDSI (INSA Hauts-de-France / UPHF)

Canal TCP local inspiré de TLS 1.3 (X25519, Ed25519, HKDF-SHA-256, AES-256-GCM), démonstrations d'attaques (MITM, réutilisation de nonce GCM), mesures de performance et comparaison avec TLS 1.3[cite: 4, 11, 12, 13, 54].

## Membres du groupe

- Arame Pathe Samb (branche proposée : `aram-dashboard`)
- Ndeye Astou Ndiaye (branche proposée : `astou-cryptographie`)
- Fatoumatou Binta Diallo (branche proposée : `binta-securite`)
- Habib Camara (branche proposée : `habib-protocole`)[cite: 11, 59]

## Structure du dépôt

- `src/tinytls/` : `crypto.py`, `protocol.py`, `demo.py`, `cli.py`, `benchmark.py`, `dashboard.py`, `dashboard.html`
- `tests/` : `test_crypto.py`, `test_protocol.py`, `test_attacks.py`, `test_cli.py`, `test_dashboard.py`
- `output/` : `lecture.py`, `controles.py`, `repetitions.py`, `comparaison.py`, `trace.txt`, `serie.csv`, `serie.svg`
- `docs/` : `rapport.md` (et rapport PDF final `Rapport_tls.pdf` à vérifier/joindre)
- `pyproject.toml`[cite: 10, 11, 21, 51, 58]

## Installation

```bash
python -m venv .venv
# Windows PowerShell :
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```[cite: 22]

## Tests et commandes

```bash
python -m pytest -v
python -m tinytls.cli client
python -m tinytls.cli client --trace
python -m tinytls.cli mitm
python -m tinytls.cli nonce
python -m tinytls.cli dashboard --no-browser
```[cite: 44, 48, 58]

Scripts complémentaires :

```bash
python output/lecture.py output/trace.txt
python output/controles.py confirmation
python output/controles.py relais
python output/controles.py compteur
python output/controles.py controles
python output/repetitions.py
python -m tinytls.benchmark --iterations 100 --output output/reprise.csv
python output/comparaison.py
```[cite: 58]

## Résultats clés

- Suite `pytest` : 13/13 tests passés en 7,76 s
- Répétitions (10 paires) : MITM sans validation 10/10, avec validation 10/10, nonce répété 10/10, compteur normal 0/10
- Benchmark (300 connexions, 64 o / 1 Kio / 16 Kio) : médianes de 4,558 ms à 5,020 ms (100 % de succès)
- Extension réalisée : comparaison TLS 1.3 (`openssl s_client` + TShark + `SSLKEYLOGFILE`) ; extensions non implémentées : X25519 + ML-KEM-768 et reprise PSK[cite: 12, 43, 44, 51, 54, 56]
