from tinytls.demo import demonstrate_nonce_reuse


def test_nonce_reuse_reveals_xor_of_plaintexts():
    result = demonstrate_nonce_reuse()
    assert result["nonce_reutilise"] is True
    assert result["xor_des_chiffres_egale_xor_des_clairs"] is True
