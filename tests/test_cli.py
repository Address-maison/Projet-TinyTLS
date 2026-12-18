import subprocess
import sys


def test_module_cli_executes_nonce_command():
    result = subprocess.run(
        [sys.executable, "-m", "tinytls.cli", "nonce"],
        capture_output=True,
        check=True,
        text=True,
    )
    assert '"nonce_reutilise": true' in result.stdout
    assert '"xor_des_chiffres_egale_xor_des_clairs": true' in result.stdout
