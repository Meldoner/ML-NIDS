"""Generate private, disposable credentials for a local Compose instance."""
import argparse
import os
from pathlib import Path
import secrets
import subprocess
import tempfile


def create(folder):
    folder = Path(folder).absolute()
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    # Containers use different numeric UIDs. Only individual files and leaf
    # directories are mounted. Their parent on the host stays owner-only.
    def write(name, value):
        file = folder / name
        file.write_text(value + "\n")
        file.chmod(0o444)

    for name in ("api_key", "metrics", "grafana", "postgres"):
        write(name, secrets.token_hex(32))
    password = secrets.token_hex(32)
    write("db_password", password)
    write("database_url", f"host=/var/run/postgresql user=nids dbname=nids password={password} sslmode=disable connect_timeout=2")

    with tempfile.TemporaryDirectory(dir=folder) as temp:
        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=temp, check=True, stdout=subprocess.DEVNULL)

        def key(path):
            openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", path)

        key("ca.key")
        openssl("req", "-new", "-x509", "-key", "ca.key", "-days", "90", "-subj", "/CN=ML-NIDS demo CA",
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-out", folder / "ca.crt")
        (folder / "ca.crt").chmod(0o444)
        for name in ("analyzer", "web", "ml", "client"):
            leaf = folder / name
            leaf.mkdir()
            leaf.chmod(0o755)
            key(leaf / "tls.key")
            openssl("req", "-new", "-key", leaf / "tls.key", "-subj", f"/CN={name}", "-out", "req")
            san = f"DNS:{name}"
            if name in ("analyzer", "web"):
                san += ",DNS:localhost,IP:127.0.0.1"
            use = "clientAuth" if name == "client" else "serverAuth"
            Path(temp, "extensions").write_text(
                f"basicConstraints=critical,CA:FALSE\nsubjectAltName={san}\nextendedKeyUsage={use}\n")
            openssl("x509", "-req", "-in", "req", "-days", "90", "-CA", folder / "ca.crt", "-CAkey", "ca.key",
                    "-set_serial", str(secrets.randbits(128)), "-extfile", "extensions", "-out", leaf / "tls.crt")
            (leaf / "ca.crt").write_bytes((folder / "ca.crt").read_bytes())
            for path in leaf.iterdir():
                path.chmod(0o444)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", default=os.environ.get("NIDS_SECRETS", "data/compose"))
    create(parser.parse_args().dir)
