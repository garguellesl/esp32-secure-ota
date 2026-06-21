# 🔐 ESP32 Secure OTA — Actualizaciones de firmware firmadas

![C++](https://img.shields.io/badge/firmware-C%2B%2B%20%2F%20Arduino-00599C?logo=cplusplus&logoColor=white)
![ESP32](https://img.shields.io/badge/ESP32-Arduino%20Core-E7352C?logo=espressif&logoColor=white)
![Python](https://img.shields.io/badge/tools-Python%203.10%2B-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-blue)

Sistema de actualización **Over-The-Air** para ESP32 en el que cada
firmware se **firma criptográficamente (RSA-2048)** antes de
publicarse, y el propio dispositivo **verifica la firma** antes de
aplicar la actualización. Incluye protección **anti-rollback**: un
atacante no puede forzar la instalación de una versión antigua y
vulnerable conocida.

Esto es exactamente el tipo de control que se exige en cualquier
checklist serio de seguridad IoT (OWASP IoT Top 10 — "Lack of Secure
Update Mechanism").

![Flujo OTA](docs/ota-flow.svg)

## ✨ Qué garantiza

| Propiedad | Cómo se consigue |
|---|---|
| **Autenticidad** | Solo quien tiene la clave privada puede generar una firma válida |
| **Integridad** | Cualquier modificación del binario invalida la firma (hash SHA-256) |
| **Anti-rollback** | El ESP32 guarda la versión instalada en NVS y rechaza versiones ≤ actual |
| **Fail-safe** | Si la firma no es válida, `Update.abort()` impide que el firmware nuevo llegue a ser arrancable; el dispositivo sigue en la versión anterior |

## 🧱 Cómo funciona

1. Firmas el `.bin` con tu clave privada → genera `firmware.sig` + `manifest.json`.
2. Subes `firmware.bin`, `firmware.sig` y `manifest.json` al servidor OTA.
3. El ESP32 consulta el manifest, compara versiones (anti-rollback).
4. Si hay versión nueva, descarga el firmware **en streaming directo a
   flash** mientras calcula su SHA-256 en paralelo (no necesita guardar
   el binario entero en RAM).
5. Descarga la firma y la verifica con `mbedtls_pk_verify()` usando la
   clave pública embebida en el propio firmware.
6. Solo si la firma es válida se finaliza la escritura y se reinicia
   con el nuevo firmware.

## 🔧 Hardware necesario

- Cualquier placa ESP32 (DevKit, WROOM, etc.) — necesita soporte de
  particiones OTA, que viene activado por defecto en el Arduino core.

## 🚀 Cómo usarlo

### 1. Generar el par de claves (solo una vez)

```bash
cd esp32-secure-ota
python3 -m venv .venv && source .venv/bin/activate
pip install -r tools/requirements.txt
python tools/generate_keys.py
```

Esto crea `keys/private_key.pem` (¡no la subas a git!) y
`firmware/secure_ota/public_key.h` (esta sí va en el firmware/repo).

### 2. Compilar y subir el firmware inicial (versión 1)

Abre `firmware/secure_ota/secure_ota.ino` en el IDE de Arduino o
PlatformIO, edita `SSID`, `PASSWORD` y `MANIFEST_URL`, compila y sube
por **USB** esta primera vez (las siguientes ya serán OTA).

### 3. Levantar el servidor OTA

```bash
python server/ota_server.py
```

### 4. Publicar una nueva versión (ej. versión 2)

```bash
# Compila firmware.bin con tu IDE/PlatformIO y cópialo a server/firmware/
python tools/sign_firmware.py \
  --bin server/firmware/firmware.bin \
  --version 2 \
  --url-base http://192.168.1.50:8000/firmware
```

El ESP32 detectará la nueva versión en su próximo ciclo de comprobación
(cada hora por defecto, configurable en `loop()`) y se actualizará solo.

### 5. Probar que el anti-rollback funciona

Vuelve a firmar el mismo binario con `--version 1` (una versión
anterior) y comprueba que el ESP32 lo ignora.

### 6. Probar que la verificación de firma funciona

Modifica un solo byte de `firmware.bin` **después** de firmarlo (sin
volver a firmarlo) y comprueba en el monitor serie que el ESP32
imprime `FIRMA INVÁLIDA` y no aplica la actualización.

## 🛡️ Limitaciones y siguientes pasos

- Este proyecto firma el binario, pero **no cifra** el transporte por
  defecto (usa HTTP en el ejemplo). Para producción, sirve todo por
  HTTPS y carga el certificado del servidor con
  `WiFiClientSecure::setCACert()`.
- Para protección contra acceso físico al dispositivo, combina esto
  con **Secure Boot v2** y **Flash Encryption** de Espressif (a nivel
  de bootloader, complementario a este proyecto).
- La clave privada de firma es el activo más crítico de todo el
  sistema: en un entorno real viviría en un HSM o como mínimo cifrada
  y fuera del repositorio.

## 📂 Estructura del repositorio

```
esp32-secure-ota/
├── firmware/secure_ota/   # sketch del ESP32 (verificación de firma)
├── tools/                  # generar claves y firmar binarios
├── server/                 # servidor OTA mínimo (Flask)
├── docs/                   # diagramas
└── keys/                   # (generado localmente, no se sube a git)
```

## Licencia

MIT.
