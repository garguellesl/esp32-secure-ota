#!/usr/bin/env python3
"""
sign_firmware.py
Firma digitalmente un binario de firmware (.bin) con la clave privada RSA
generada por generate_keys.py.

Genera:
  - firmware.sig      -> firma binaria (raw, 256 bytes para RSA-2048)
  - manifest.json      -> versión + nombre de fichero + sha256, para que el
                           ESP32 sepa si hay una actualización disponible

Uso:
    python tools/sign_firmware.py --bin server/firmware/firmware.bin --version 3
"""

import argparse
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PRIVATE_KEY = ROOT / "keys" / "private_key.pem"


def sign_file(bin_path: Path, private_key_path: Path) -> bytes:
    private_key = serialization.load_pem_private_key(
        private_key_path.read_bytes(), password=None
    )
    data = bin_path.read_bytes()
    signature = private_key.sign(
        data,
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    return signature


def main():
    parser = argparse.ArgumentParser(description="Firma un binario de firmware ESP32")
    parser.add_argument("--bin", required=True, help="Ruta al firmware.bin")
    parser.add_argument("--version", required=True, type=int, help="Número de versión (entero, creciente)")
    parser.add_argument("--key", default=str(DEFAULT_PRIVATE_KEY), help="Ruta a la clave privada")
    parser.add_argument("--url-base", default="https://TU_SERVIDOR/firmware", help="URL base donde se servirá el firmware")
    args = parser.parse_args()

    bin_path = Path(args.bin)
    if not bin_path.exists():
        raise SystemExit(f"No existe el binario: {bin_path}")

    signature = sign_file(bin_path, Path(args.key))
    sig_path = bin_path.with_suffix(".sig")
    sig_path.write_bytes(signature)

    sha256 = hashlib.sha256(bin_path.read_bytes()).hexdigest()

    manifest = {
        "version": args.version,
        "file": bin_path.name,
        "sha256": sha256,
        "url": f"{args.url_base}/{bin_path.name}",
        "sig_url": f"{args.url_base}/{sig_path.name}",
    }
    manifest_path = bin_path.parent / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2))

    print(f"Firma generada     -> {sig_path}")
    print(f"Manifest generado   -> {manifest_path}")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
