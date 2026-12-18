"""Démonstrations isolées sur loopback : proxy MITM et réutilisation GCM."""

from __future__ import annotations

import socket
import threading
from dataclasses import dataclass

from tinytls.crypto import TrafficCipher, ed25519_public_bytes, generate_signing_key
from tinytls.protocol import ProtocolError, TraceCallback, client_handshake, server_handshake


@dataclass
class DemoServer:
    host: str
    port: int
    public_key: bytes
    thread: threading.Thread
    errors: list[BaseException]


def start_server(
    trace: TraceCallback | None = None,
    response: bytes = b"reponse du serveur",
    requests: int = 1,
) -> DemoServer:
    if requests < 1:
        raise ValueError("Le serveur doit traiter au moins une requête")
    signing_key = generate_signing_key()
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(5)
    errors: list[BaseException] = []
    port = listener.getsockname()[1]

    def serve() -> None:
        try:
            for _ in range(requests):
                connection, _ = listener.accept()
                with connection:
                    session = server_handshake(connection, signing_key, trace)
                    session.receive(connection)
                    session.send(connection, response)
        except Exception as exc:
            errors.append(exc)
        finally:
            listener.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return DemoServer("127.0.0.1", port, ed25519_public_bytes(signing_key.public_key()), thread, errors)


def run_client(
    server: DemoServer, trace: TraceCallback | None = None, message: bytes = b"bonjour"
) -> bytes:
    with socket.create_connection((server.host, server.port), timeout=5) as connection:
        session = client_handshake(connection, server.public_key, trace=trace)
        session.send(connection, message)
        return session.receive(connection)


def start_mitm_proxy(
    upstream: DemoServer,
) -> tuple[int, threading.Thread, list[bytes], list[BaseException]]:
    """Termine deux sessions distinctes et relaie leur clair; écoute uniquement sur loopback."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(5)
    proxy_key = generate_signing_key()
    port = listener.getsockname()[1]
    observed: list[bytes] = []
    errors: list[BaseException] = []

    def proxy() -> None:
        try:
            downstream, _ = listener.accept()
            with downstream:
                client_session = server_handshake(downstream, proxy_key)
                with socket.create_connection((upstream.host, upstream.port), timeout=5) as origin:
                    origin_session = client_handshake(origin, upstream.public_key)
                    request = client_session.receive(downstream)
                    observed.append(request)
                    origin_session.send(origin, request)
                    response = origin_session.receive(origin)
                    observed.append(response)
                    client_session.send(downstream, response)
        except Exception as exc:
            errors.append(exc)
        finally:
            listener.close()

    thread = threading.Thread(target=proxy, daemon=True)
    thread.start()
    return port, thread, observed, errors


def run_mitm_client(
    port: int, *, verify_certificate: bool, trusted_server_key: bytes | None = None
) -> tuple[bytes | None, BaseException | None]:
    """Client de labo. La désactivation de validation est volontairement explicite."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
        try:
            session = client_handshake(
                connection,
                trusted_server_key=trusted_server_key,
                verify_certificate=verify_certificate,
            )
            session.send(connection, b"message prive")
            return session.receive(connection), None
        except (ProtocolError, OSError) as exc:
            return None, exc


def demonstrate_nonce_reuse() -> dict[str, str | bool]:
    """Rejoue le nonce 0 dans un contexte de test et expose XOR(C1,C2)=XOR(P1,P2)."""
    traffic_secret = bytes.fromhex("11" * 32)
    first = TrafficCipher(traffic_secret, "client")
    second = TrafficCipher(traffic_secret, "client")
    plaintext1 = b"message connu numero 1"
    plaintext2 = b"message connu numero 2"
    _, ciphertext1 = first.encrypt(plaintext1)
    _, ciphertext2 = second.encrypt(plaintext2)
    body1, body2 = ciphertext1[:-16], ciphertext2[:-16]
    xor_ciphertexts = bytes(a ^ b for a, b in zip(body1, body2, strict=True))
    xor_plaintexts = bytes(a ^ b for a, b in zip(plaintext1, plaintext2, strict=True))
    return {
        "nonce_reutilise": first._nonce(0) == second._nonce(0),
        "xor_des_chiffres_egale_xor_des_clairs": xor_ciphertexts == xor_plaintexts,
        "xor_chiffres_hex": xor_ciphertexts.hex(),
        "xor_clairs_hex": xor_plaintexts.hex(),
    }
