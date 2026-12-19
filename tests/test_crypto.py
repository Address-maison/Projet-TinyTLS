from tinytls.crypto import TrafficCipher, derive_handshake_secrets, finished_mac


def test_hkdf_handshake_secrets_are_deterministic_and_transcript_bound():
    args = (b"s" * 32, b"c" * 32, b"r" * 32)
    first = derive_handshake_secrets(*args, b"handshake")
    assert first == derive_handshake_secrets(*args, b"handshake")
    assert first != derive_handshake_secrets(*args, b"changed")
    assert finished_mac(first[0], b"handshake") != finished_mac(first[0], b"changed")


def test_aes_gcm_roundtrip_and_sequence_enforcement():
    secret = b"x" * 32
    sender = TrafficCipher(secret, "client")
    receiver = TrafficCipher(secret, "client")
    sequence, ciphertext = sender.encrypt(b"hello")
    assert receiver.decrypt(sequence, ciphertext) == b"hello"
    try:
        receiver.decrypt(sequence, ciphertext)
    except ValueError as exc:
        assert "Séquence inattendue" in str(exc)
    else:
        raise AssertionError("Une séquence rejouée aurait dû être rejetée")


def test_gcm_authenticates_ciphertext():
    sender = TrafficCipher(b"x" * 32, "client")
    receiver = TrafficCipher(b"x" * 32, "client")
    sequence, ciphertext = sender.encrypt(b"secret")
    tampered = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
    try:
        receiver.decrypt(sequence, tampered)
    except Exception:
        pass
    else:
        raise AssertionError("Un ciphertext modifié aurait dû échouer")
