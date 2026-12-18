"""Commandes locales du laboratoire TinyTLS."""

from __future__ import annotations

import argparse
import json

from tinytls.demo import (
    demonstrate_nonce_reuse,
    run_client,
    run_mitm_client,
    start_mitm_proxy,
    start_server,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Laboratoire éducatif TinyTLS (loopback uniquement)")
    commands = parser.add_subparsers(dest="command", required=True)
    client_parser = commands.add_parser("client", help="Lancer client et serveur local")
    client_parser.add_argument("--trace", action="store_true", help="Afficher les trames échangées")
    commands.add_parser("mitm", help="Démontrer MITM rejeté/accepté selon la validation")
    commands.add_parser("nonce", help="Démontrer l'impact de la réutilisation d'un nonce GCM")
    dashboard_parser = commands.add_parser("dashboard", help="Ouvrir le tableau de bord local des tests")
    dashboard_parser.add_argument("--port", type=int, default=8765)
    dashboard_parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()

    if args.command == "client":
        trace = (
            lambda label, payload: print(f"{label} [{len(payload)} octets] {payload.hex()}")
            if args.trace
            else None
        )
        server = start_server(trace=trace)
        response = run_client(server, trace=trace)
        server.thread.join(timeout=5)
        if server.errors:
            raise RuntimeError("Échec du serveur") from server.errors[0]
        print(f"Handshake valide; réponse déchiffrée : {response.decode()}")
    elif args.command == "mitm":
        secure_server = start_server()
        proxy_port, proxy_thread, observed, proxy_errors = start_mitm_proxy(secure_server)
        result, error = run_mitm_client(
            proxy_port, verify_certificate=True, trusted_server_key=secure_server.public_key
        )
        proxy_thread.join(timeout=5)
        secure_server.thread.join(timeout=5)
        print(f"Client vérifiant l'identité : handshake rejeté ({error})")

        insecure_server = start_server()
        proxy_port, proxy_thread, observed, proxy_errors = start_mitm_proxy(insecure_server)
        result, error = run_mitm_client(proxy_port, verify_certificate=False)
        proxy_thread.join(timeout=5)
        insecure_server.thread.join(timeout=5)
        if proxy_errors or insecure_server.errors:
            raise RuntimeError("Échec pendant la démonstration MITM") from (
                proxy_errors or insecure_server.errors
            )[0]
        print(f"Client ignorant CertificateVerify : réponse lisible {result!r}")
        print(f"Proxy a observé les clairs : {observed!r}")
    elif args.command == "nonce":
        print(json.dumps(demonstrate_nonce_reuse(), indent=2))
    elif args.command == "dashboard":
        from tinytls.dashboard import serve_dashboard

        serve_dashboard(port=args.port, open_browser=not args.no_browser)


if __name__ == "__main__":
    main()
