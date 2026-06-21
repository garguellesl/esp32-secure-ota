#!/usr/bin/env python3
"""
generate_keys.py
Genera el par de claves RSA-2048 usado para firmar/verificar el firmware.

La clave PRIVADA (private_key.pem) se queda en tu máquina de desarrollo
y NUNCA debe subirse a GitHub (ya está en .gitignore).

La clave PÚBLICA se exporta además como un header de C
(firmware/secure_ota/public_key.h) para poder embeberla directamente
en el firmware del ESP32.
"""

from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

OUT_DIR = Path(__file__).resolve().parent.parent
KEYS_DIR = OUT_DIR / "keys"
FIRMWARE_DIR = OUT_DIR / "firmware" / "secure_ota"


def main():
    KEYS_DIR.mkdir(exist_ok=True)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    (KEYS_DIR / "private_key.pem").write_bytes(private_pem)
    (KEYS_DIR / "public_key.pem").write_bytes(public_pem)

    # Exporta la clave pública como header de C para el firmware
    c_array = ",\n  ".join(
        ", ".join(f"0x{b:02x}" for b in public_pem[i:i + 12])
        for i in range(0, len(public_pem), 12)
    )
    header = f"""// Generado automáticamente por tools/generate_keys.py
// Clave pública RSA usada por el ESP32 para verificar la firma del firmware.
#pragma once

const char PUBLIC_KEY_PEM[] = R"KEY(
{public_pem.decode()})KEY";
"""
    (FIRMWARE_DIR / "public_key.h").write_text(header)

    print(f"Clave privada -> {KEYS_DIR / 'private_key.pem'}  (NO subir a git)")
    print(f"Clave pública -> {KEYS_DIR / 'public_key.pem'}")
    print(f"Header C       -> {FIRMWARE_DIR / 'public_key.h'}")


if __name__ == "__main__":
    main()
