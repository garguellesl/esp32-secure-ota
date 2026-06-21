#!/usr/bin/env python3
"""
ota_server.py
Servidor OTA mínimo: sirve el manifest.json y los ficheros firmware.bin /
firmware.sig desde server/firmware/.

Para producción, ponlo detrás de un proxy HTTPS real (nginx + certbot, o
Caddy, que gestiona los certificados automáticamente) — el ESP32 valida
la cadena de certificados además de la firma del firmware, así que
necesitas TLS válido o cargar tu CA propia en el dispositivo.

Uso:
    python server/ota_server.py
    -> sirve en http://0.0.0.0:8000/firmware/<fichero>
"""

from pathlib import Path

from flask import Flask, send_from_directory, abort

FIRMWARE_DIR = Path(__file__).resolve().parent / "firmware"
FIRMWARE_DIR.mkdir(exist_ok=True)

app = Flask(__name__)


@app.route("/firmware/<path:filename>")
def serve_firmware(filename):
    safe_path = (FIRMWARE_DIR / filename).resolve()
    if FIRMWARE_DIR.resolve() not in safe_path.parents and safe_path != FIRMWARE_DIR.resolve():
        abort(403)
    if not safe_path.exists():
        abort(404)
    return send_from_directory(FIRMWARE_DIR, filename)


if __name__ == "__main__":
    print(f"Sirviendo firmware desde {FIRMWARE_DIR}")
    app.run(host="0.0.0.0", port=8000)
