"""Tableau de bord local pour lancer les tests et démonstrations TinyTLS."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
MAX_REQUEST_BYTES = 8_192
MAX_OUTPUT_CHARS = 60_000
RUN_LOCK = threading.Lock()

JOBS: tuple[dict[str, str], ...] = (
    {
        "id": "test_hkdf",
        "kind": "test",
        "category": "Crypto",
        "title": "HKDF et transcript",
        "description": "Vérifie que la dérivation de clés et Finished dépendent du transcript.",
        "concept": "HKDF · SHA-256",
        "selector": "tests/test_crypto.py::test_hkdf_handshake_secrets_are_deterministic_and_transcript_bound",
    },
    {
        "id": "test_sequence",
        "kind": "test",
        "category": "Crypto",
        "title": "AES-GCM et séquences",
        "description": "Teste le déchiffrement correct et le rejet d'une séquence rejouée.",
        "concept": "AES-256-GCM · anti-rejeu",
        "selector": "tests/test_crypto.py::test_aes_gcm_roundtrip_and_sequence_enforcement",
    },
    {
        "id": "test_tamper",
        "kind": "test",
        "category": "Crypto",
        "title": "Intégrité du chiffré",
        "description": "Un octet altéré doit provoquer l'échec de l'authentification GCM.",
        "concept": "AEAD · tag d'authentification",
        "selector": "tests/test_crypto.py::test_gcm_authenticates_ciphertext",
    },
    {
        "id": "test_handshake",
        "kind": "test",
        "category": "Protocole",
        "title": "Handshake et données",
        "description": "Établit un échange TCP local et valide la réponse chiffrée.",
        "concept": "X25519 · Ed25519 · Finished",
        "selector": "tests/test_protocol.py::test_local_handshake_and_application_data",
    },
    {
        "id": "test_trace",
        "kind": "test",
        "category": "Protocole",
        "title": "Trace des messages",
        "description": "Vérifie les directions et les octets consignés dans la trace.",
        "concept": "ClientHello · ServerHello · ApplicationData",
        "selector": "tests/test_protocol.py::test_trace_annotates_handshake_and_application_messages",
    },
    {
        "id": "test_mitm_blocked",
        "kind": "test",
        "category": "Attaques",
        "title": "MITM détecté",
        "description": "L'identité serveur épinglée fait échouer le handshake avec le proxy.",
        "concept": "Authentification · clé de confiance",
        "selector": "tests/test_protocol.py::test_mitm_is_detected_with_server_identity_validation",
    },
    {
        "id": "test_mitm_exposed",
        "kind": "test",
        "category": "Attaques",
        "title": "MITM sans validation",
        "description": "Montre qu'un proxy lit les messages si le client ignore l'identité.",
        "concept": "Homme du milieu · relais",
        "selector": "tests/test_protocol.py::test_mitm_reads_and_relays_plaintext_when_validation_is_disabled",
    },
    {
        "id": "test_bad_signature",
        "kind": "test",
        "category": "Protocole",
        "title": "CertificateVerify invalide",
        "description": "Le client rejette une signature de handshake falsifiée.",
        "concept": "Ed25519 · transcript signé",
        "selector": "tests/test_protocol.py::test_certificate_verify_signature_tampering_is_rejected",
    },
    {
        "id": "test_nonce_reuse",
        "kind": "test",
        "category": "Attaques",
        "title": "Nonce GCM réutilisé",
        "description": "Confirme l'égalité XOR qui fuit lorsque clé et nonce sont réutilisés.",
        "concept": "Nonce · confidentialité",
        "selector": "tests/test_attacks.py::test_nonce_reuse_reveals_xor_of_plaintexts",
    },
    {
        "id": "test_cli",
        "kind": "test",
        "category": "Interface",
        "title": "Commande en ligne",
        "description": "Vérifie que la commande nonce du module CLI produit ses résultats.",
        "concept": "CLI · exécution du module",
        "selector": "tests/test_cli.py::test_module_cli_executes_nonce_command",
    },
    {
        "id": "test_dashboard_catalog",
        "kind": "test",
        "category": "Interface",
        "title": "Catalogue des notions",
        "description": "Vérifie que les dix tests du cours sont présents dans le tableau de bord.",
        "concept": "Dashboard · couverture",
        "selector": "tests/test_dashboard.py::test_dashboard_catalog_contains_ten_targeted_tests",
    },
    {
        "id": "test_dashboard_allowlist",
        "kind": "test",
        "category": "Interface",
        "title": "Actions autorisées",
        "description": "Vérifie que seules les commandes prévues peuvent être exécutées.",
        "concept": "Allowlist · arguments sûrs",
        "selector": "tests/test_dashboard.py::test_dashboard_only_builds_allowlisted_commands",
    },
    {
        "id": "test_dashboard_http",
        "kind": "test",
        "category": "Interface",
        "title": "API locale du dashboard",
        "description": "Teste la page, le catalogue et le lancement d'un test via HTTP local.",
        "concept": "HTTP · loopback",
        "selector": "tests/test_dashboard.py::test_dashboard_serves_page_catalog_and_runs_a_test",
    },
    {
        "id": "all-tests",
        "kind": "suite",
        "category": "Tout tester",
        "title": "Lancer les 13 tests",
        "description": "Exécute toute la suite pytest du dépôt.",
        "concept": "pytest · suite complète",
        "selector": "",
    },
    {
        "id": "demo-client",
        "kind": "demo",
        "category": "Démonstrations",
        "title": "Handshake en direct",
        "description": "Démarre client et serveur locaux puis affiche les octets échangés.",
        "concept": "Socket loopback · trace",
        "selector": "client",
    },
    {
        "id": "demo-mitm",
        "kind": "demo",
        "category": "Démonstrations",
        "title": "Expérience MITM",
        "description": "Compare le handshake vérifié et celui qui fait confiance au proxy.",
        "concept": "Proxy local · deux sessions",
        "selector": "mitm",
    },
    {
        "id": "demo-nonce",
        "kind": "demo",
        "category": "Démonstrations",
        "title": "Expérience nonce GCM",
        "description": "Rejoue le nonce dans un scénario isolé et affiche la preuve XOR.",
        "concept": "AES-GCM · démonstration contrôlée",
        "selector": "nonce",
    },
)

JOBS_BY_ID = {job["id"]: job for job in JOBS}


def build_command(job_id: str) -> list[str]:
    """Construit une commande à partir de l'allowlist, sans interpréteur shell."""
    job = JOBS_BY_ID.get(job_id)
    if job is None:
        raise ValueError("Action de tableau de bord inconnue")
    if job["kind"] in {"test", "suite"}:
        command = [sys.executable, "-m", "pytest", "-v"]
        if job["selector"]:
            command.append(job["selector"])
        return command
    return [sys.executable, "-m", "tinytls.cli", job["selector"], "--trace"] if (
        job["selector"] == "client"
    ) else [sys.executable, "-m", "tinytls.cli", job["selector"]]


def run_job(job_id: str) -> dict[str, Any]:
    """Lance une action autorisée dans le dépôt courant et retourne son résultat."""
    job = JOBS_BY_ID.get(job_id)
    if job is None:
        raise ValueError("Action de tableau de bord inconnue")
    command = build_command(job_id)
    with RUN_LOCK:
        started = time.perf_counter()
        try:
            result = subprocess.run(
                command,
                cwd=PROJECT_ROOT,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=90,
                check=False,
            )
            output = result.stdout
            if result.stderr:
                output += ("\n" if output else "") + result.stderr
            return {
                "id": job_id,
                "title": job["title"],
                "success": result.returncode == 0,
                "exit_code": result.returncode,
                "duration_ms": round((time.perf_counter() - started) * 1000),
                "command": subprocess.list2cmdline(command),
                "output": output[-MAX_OUTPUT_CHARS:],
            }
        except subprocess.TimeoutExpired as exc:
            output = exc.stdout or ""
            if isinstance(output, bytes):
                output = output.decode("utf-8", errors="replace")
            return {
                "id": job_id,
                "title": job["title"],
                "success": False,
                "exit_code": None,
                "duration_ms": round((time.perf_counter() - started) * 1000),
                "command": subprocess.list2cmdline(command),
                "output": f"{output}\nAction interrompue : délai maximal de 90 secondes dépassé.",
            }


class DashboardHandler(BaseHTTPRequestHandler):
    """Endpoints strictement locaux pour l'interface et l'allowlist d'actions."""

    server_version = "TinyTLS-Dashboard/1.0"

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/":
            page = Path(__file__).with_name("dashboard.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(page)
            return
        if self.path == "/api/catalog":
            self._send_json(200, {"jobs": list(JOBS)})
            return
        self._send_json(404, {"error": "Route introuvable"})

    def do_POST(self) -> None:
        if self.path != "/api/run":
            self._send_json(404, {"error": "Route introuvable"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "Longueur de requête invalide"})
            return
        if length < 1 or length > MAX_REQUEST_BYTES:
            self._send_json(413, {"error": "Taille de requête invalide"})
            return
        try:
            request = json.loads(self.rfile.read(length))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "JSON invalide"})
            return
        if not isinstance(request, dict) or not isinstance(request.get("id"), str):
            self._send_json(400, {"error": "Un identifiant d'action est requis"})
            return
        try:
            result = run_job(request["id"])
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
            return
        self._send_json(200 if result["success"] else 500, result)

    def log_message(self, format: str, *args: object) -> None:
        print(f"[dashboard] {self.address_string()} - {format % args}")


def serve_dashboard(port: int = 8765, open_browser: bool = True) -> None:
    """Démarre l'interface uniquement sur l'interface loopback."""
    server = ThreadingHTTPServer(("127.0.0.1", port), DashboardHandler)
    url = f"http://127.0.0.1:{port}/"
    print(f"Tableau de bord TinyTLS : {url}")
    print("Serveur local uniquement. Ctrl+C pour arrêter.")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nArrêt du tableau de bord.")
    finally:
        server.server_close()
