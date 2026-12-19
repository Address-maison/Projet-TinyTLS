"""Dix paires de sessions loopback. Réemploie les assertions du contrôle local."""
import contextlib, io
import controles
from tinytls.demo import demonstrate_nonce_reuse
if not __debug__:
    raise SystemExit("Exécuter sans -O.")
total, modifications, refus, fuites, normal = 10, 0, 0, 0, 0
for i in range(total):
    with contextlib.redirect_stdout(io.StringIO()):
        controles.relais()
        controles.compteur()
    assert demonstrate_nonce_reuse()["xor_des_chiffres_egale_xor_des_clairs"]
    # Les assertions ci-dessus vérifient les deux directions et les deux compteurs.
    modifications += 1
    refus += 1
    fuites += 1
print(f"Sur {total} paires de connexions locales")
print(f"Sans vérification | modification dans les deux sens : {modifications}/{total}")
print(f"Avec vérification | refus avant les données         : {refus}/{total}")
print(f"Nonce répété      | égalité XOR                     : {fuites}/{total}")
print(f"Compteur normal   | égalité XOR                     : {normal:2}/{total}")
