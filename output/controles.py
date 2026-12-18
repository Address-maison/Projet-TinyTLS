"""Vérifications propres au rapport. Depuis la racine du laboratoire installé.
Ne traiter que les messages factices de TinyTLS, sur loopback.
"""
import platform
import threading
import argparse
import hmac
from unittest.mock import patch

import cryptography
import pytest
from tinytls import __version__, demo, protocol
from tinytls.crypto import TrafficCipher

def versions():
    print(f"TinyTLS {__version__}  |  {platform.platform()}")
    print(f"Python {platform.python_version()}  |  cryptography {cryptography.__version__}  |  pytest {pytest.__version__}")

def relais():
    # Deux chaînes fixes seulement, dans le thread du mandataire de test.
    substitutions = {b"message prive": b"message modifie",
                     b"reponse du serveur": b"reponse modifiee"}
    send, receive = protocol.Session.send, protocol.Session.receive
    for verifier in (False, True):
        servis, changements = [], []
        origine = demo.start_server()
        port, proxy, lus, erreurs = demo.start_mitm_proxy(origine)

        def emettre(session, socket, message):
            if threading.current_thread() is proxy:
                message = substitutions[message]
                changements.append(message)
            return send(session, socket, message)

        def recevoir(session, socket):
            clair = receive(session, socket)
            if threading.current_thread() is origine.thread:
                servis.append(clair)
            return clair

        with patch.object(protocol.Session, "send", emettre), \
             patch.object(protocol.Session, "receive", recevoir):
            retour, erreur = demo.run_mitm_client(
                port, verify_certificate=verifier, trusted_server_key=origine.public_key)
            proxy.join(6)
            origine.thread.join(6)
        assert not proxy.is_alive() and not origine.thread.is_alive()
        if not verifier:
            assert erreur is None and not erreurs and not origine.errors
            assert lus == list(substitutions) and changements == list(substitutions.values())
            assert servis == [b"message modifie"] and retour == b"reponse modifiee"
            print("Sans vérification | clairs lus par le relais :", lus)
            print("Serveur a reçu    |", servis[0])
            print("Client a reçu     |", retour)
        else:
            assert isinstance(erreur, protocol.ProtocolError) and "non approuvé" in str(erreur)
            assert not lus and not changements and not servis and retour is None
            print("Avec vérification |", erreur)
            print("Clairs lus :", len(lus), "| remplacements :", len(changements),
                  "| requêtes reçues :", len(servis))

def compteur():
    def xor(a,b):
        return bytes(i ^ j for i,j in zip(a,b,strict=True))
    a, b = b"message connu numero 1", b"message connu numero 2"
    for reset in (True, False):
        premier = TrafficCipher(bytes.fromhex("11"*32), "client")
        second = TrafficCipher(bytes.fromhex("11"*32), "client") if reset else premier
        i,c = premier.encrypt(a)
        j,d = second.encrypt(b)
        meme = premier._nonce(i) == second._nonce(j)
        fuite = xor(c[:-16],d[:-16]) == xor(a,b)
        assert meme == reset and fuite == reset
        print(f"séquences {i},{j} | même nonce = {str(meme):5} | XOR identiques = {fuite}")
        print("XOR des corps :", xor(c[:-16],d[:-16]).hex())
    assert premier._nonce(0) == premier.iv
    print("Vérifié : nonce(0) = IV, nonce(1) différent.")

def controles():
    secret = b"x"*32
    e, r = (TrafficCipher(secret, "client") for _ in range(2))
    seq, c = e.encrypt(b"bonjour")
    def rejet(titre, fonction):
        try:
            fonction()
        except ValueError as exc:
            print(titre,"|",exc)
        else:
            raise AssertionError(titre)
    rejet("Saut", lambda: r.decrypt(1, c))
    rejet("Corps altéré", lambda: r.decrypt(seq, bytes([c[0]^1])+c[1:]))
    rejet("Sens incorrect", lambda: TrafficCipher(secret, "server").decrypt(seq,c))
    assert r.receive_sequence == 0 and r.decrypt(seq,c) == b"bonjour"
    print("Après refus | trame intacte acceptée à la séquence 0")
    rejet("Rejeu", lambda: r.decrypt(seq, c))
    rejet("Borne", lambda: e._nonce(2**64))
    assert e._nonce(2**64-1) != e._nonce(0)

def confirmation():
    # Mutation locale d'un seul Finished après le calcul du HMAC.
    original = protocol._send_message
    for sens in ("Client", "Serveur"):
        def envoyer(sock, message, trace=None, label=""):
            if message["type"] == "Finished" and label.startswith(sens):
                donnees = bytearray.fromhex(message["verify_data"])
                donnees[0] ^= 1
                message = dict(message, verify_data=donnees.hex())
            return original(sock, message, trace, label)
        with patch.object(protocol,"_send_message",envoyer):
            origine = demo.start_server()
            try:
                demo.run_client(origine)
            except (protocol.ProtocolError,OSError) as exc:
                cause = exc
            else:
                raise AssertionError("Finished accepté")
            origine.thread.join(6)
            assert not origine.thread.is_alive()
            erreur = origine.errors[0] if sens == "Client" else cause
            assert isinstance(erreur,protocol.ProtocolError)
            assert str(erreur) == "Finished " + sens.lower() + " invalide"
            print(f"Bit inversé côté {sens.lower():7} | {erreur} | aucun retour applicatif")

if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Exécuter sans -O pour conserver les assertions.")
    verifications = {f.__name__: f for f in (versions,relais,compteur,controles,confirmation)}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("verification",choices=verifications)
    verifications[parser.parse_args().verification]()

