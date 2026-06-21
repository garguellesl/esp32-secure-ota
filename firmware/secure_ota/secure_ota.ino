/*
  secure_ota.ino
  ----------------------------------------------------------------------
  OTA seguro para ESP32: descarga firmware, verifica su FIRMA RSA-2048
  con la clave pública embebida y solo lo aplica si la firma es válida.
  Incluye protección anti-rollback (no permite instalar una versión
  igual o más antigua que la actual).

  Flujo:
    1. Descarga manifest.json  { version, file, sha256, url, sig_url }
    2. Si manifest.version <= versión_actual_guardada -> no hace nada
    3. Descarga firmware.bin en streaming, escribiéndolo directamente
       en la partición OTA inactiva (Update.write) MIENTRAS calcula
       su hash SHA-256 en paralelo
    4. Descarga firmware.sig (256 bytes, firma RSA-2048 del hash)
    5. Verifica la firma con la clave pública embebida (public_key.h)
       usando mbedtls
    6. Si la firma es VÁLIDA  -> Update.end() finaliza, se guarda la
       nueva versión y se reinicia
       Si la firma es INVÁLIDA -> Update.abort(): la partición nueva
       NUNCA se marca como arrancable. El dispositivo sigue en la
       versión anterior.

  Esto protege contra:
    - Un servidor de actualizaciones comprometido que sirva firmware
      malicioso (sin la clave privada no puede generar una firma válida)
    - Ataques de downgrade/rollback a una versión vulnerable conocida
    - Corrupción de la descarga (se detecta por el propio fallo de firma)

  No protege por sí solo contra:
    - Acceso físico al dispositivo (para eso hace falta Secure Boot +
      Flash Encryption de Espressif, ver README)
    - Robo de la clave privada de firma (trátala como un secreto crítico)
*/

#include <WiFi.h>
#include <HTTPClient.h>
#include <Update.h>
#include <Preferences.h>
#include <ArduinoJson.h>
#include "mbedtls/pk.h"
#include "mbedtls/md.h"
#include "public_key.h"   // generado por tools/generate_keys.py

const char* SSID     = "TU_WIFI";
const char* PASSWORD = "TU_PASSWORD";

// En un entorno real usa HTTPS con el certificado del servidor cargado
// (WiFiClientSecure::setCACert). Para el laboratorio puedes usar HTTP
// porque la seguridad real la aporta la FIRMA, no el transporte — pero
// HTTPS añade además confidencialidad e integridad en tránsito.
const char* MANIFEST_URL = "http://192.168.1.50:8000/firmware/manifest.json";

Preferences prefs;

// ---------------------------------------------------------------------
// Descarga un recurso pequeño (manifest o firma) entero en memoria.
// ---------------------------------------------------------------------
bool httpGetToBuffer(const String& url, uint8_t* buffer, size_t bufSize, size_t* outLen) {
  HTTPClient http;
  http.begin(url);
  int code = http.GET();
  if (code != 200) {
    Serial.printf("GET %s -> HTTP %d\n", url.c_str(), code);
    http.end();
    return false;
  }
  WiFiClient* stream = http.getStreamPtr();
  size_t total = 0;
  int len = http.getSize();
  while (http.connected() && (len > 0 || len == -1) && total < bufSize) {
    size_t avail = stream->available();
    if (avail) {
      size_t toRead = min(avail, bufSize - total);
      int read = stream->readBytes(buffer + total, toRead);
      total += read;
      if (len > 0) len -= read;
    }
    delay(1);
  }
  *outLen = total;
  http.end();
  return true;
}

// ---------------------------------------------------------------------
// Verifica firma RSA-2048 (PKCS#1 v1.5) de un hash SHA-256 con mbedtls.
// Devuelve true si la firma es válida.
// ---------------------------------------------------------------------
bool verifySignature(const uint8_t* hash, size_t hashLen,
                      const uint8_t* signature, size_t sigLen) {
  mbedtls_pk_context pk;
  mbedtls_pk_init(&pk);

  int ret = mbedtls_pk_parse_public_key(
      &pk, (const unsigned char*)PUBLIC_KEY_PEM, strlen(PUBLIC_KEY_PEM) + 1);
  if (ret != 0) {
    Serial.printf("Error parseando clave pública: -0x%04x\n", -ret);
    mbedtls_pk_free(&pk);
    return false;
  }

  ret = mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, hashLen,
                           signature, sigLen);
  mbedtls_pk_free(&pk);

  return ret == 0;
}

// ---------------------------------------------------------------------
// Descarga firmware.bin en streaming directo a la partición OTA,
// calculando su SHA-256 al vuelo.
// ---------------------------------------------------------------------
bool downloadAndFlash(const String& url, size_t expectedSize, uint8_t* outHash) {
  HTTPClient http;
  http.begin(url);
  int code = http.GET();
  if (code != 200) {
    Serial.printf("GET firmware -> HTTP %d\n", code);
    http.end();
    return false;
  }

  int contentLength = http.getSize();
  if (!Update.begin(contentLength > 0 ? contentLength : UPDATE_SIZE_UNKNOWN)) {
    Serial.println("No se pudo iniciar Update.begin()");
    http.end();
    return false;
  }

  mbedtls_md_context_t mdCtx;
  mbedtls_md_init(&mdCtx);
  mbedtls_md_setup(&mdCtx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 0);
  mbedtls_md_starts(&mdCtx);

  WiFiClient* stream = http.getStreamPtr();
  uint8_t buf[512];
  size_t written = 0;

  while (http.connected() && (written < (size_t)contentLength || contentLength <= 0)) {
    size_t avail = stream->available();
    if (avail) {
      size_t toRead = min(avail, sizeof(buf));
      int readLen = stream->readBytes(buf, toRead);
      if (readLen > 0) {
        Update.write(buf, readLen);
        mbedtls_md_update(&mdCtx, buf, readLen);
        written += readLen;
      }
    } else if (!http.connected()) {
      break;
    }
    delay(1);
  }

  mbedtls_md_finish(&mdCtx, outHash);
  mbedtls_md_free(&mdCtx);
  http.end();

  Serial.printf("Firmware descargado: %u bytes\n", (unsigned)written);
  return written > 0;
}

// ---------------------------------------------------------------------
void checkForUpdate() {
  uint8_t manifestBuf[1024];
  size_t manifestLen = 0;
  if (!httpGetToBuffer(MANIFEST_URL, manifestBuf, sizeof(manifestBuf), &manifestLen)) {
    Serial.println("No se pudo descargar el manifest");
    return;
  }

  StaticJsonDocument<512> doc;
  DeserializationError err = deserializeJson(doc, manifestBuf, manifestLen);
  if (err) {
    Serial.println("Manifest inválido (JSON malformado)");
    return;
  }

  int newVersion   = doc["version"] | -1;
  String fwUrl     = doc["url"].as<String>();
  String sigUrl    = doc["sig_url"].as<String>();

  int currentVersion = prefs.getInt("version", 0);
  Serial.printf("Versión actual: %d | Versión disponible: %d\n", currentVersion, newVersion);

  // --- Protección anti-rollback ---
  if (newVersion <= currentVersion) {
    Serial.println("Nada que actualizar (o intento de downgrade bloqueado).");
    return;
  }

  // --- Descarga firma (pequeña, cabe entera en RAM) ---
  uint8_t sigBuf[256];
  size_t sigLen = 0;
  if (!httpGetToBuffer(sigUrl, sigBuf, sizeof(sigBuf), &sigLen)) {
    Serial.println("No se pudo descargar la firma");
    return;
  }

  // --- Descarga + flasheo del firmware, calculando hash en paralelo ---
  uint8_t computedHash[32];
  if (!downloadAndFlash(fwUrl, 0, computedHash)) {
    Serial.println("Fallo descargando/escribiendo el firmware");
    Update.abort();
    return;
  }

  // --- Verificación criptográfica ---
  if (!verifySignature(computedHash, sizeof(computedHash), sigBuf, sigLen)) {
    Serial.println("FIRMA INVÁLIDA. Abortando actualización, el firmware NO se aplica.");
    Update.abort();
    return;
  }

  Serial.println("Firma válida. Finalizando actualización...");
  if (Update.end(true) && Update.isFinished()) {
    prefs.putInt("version", newVersion);
    Serial.println("Actualización completada. Reiniciando...");
    delay(500);
    ESP.restart();
  } else {
    Serial.printf("Error finalizando Update: %s\n", Update.errorString());
  }
}

void setup() {
  Serial.begin(115200);
  prefs.begin("ota", false);

  WiFi.mode(WIFI_STA);
  WiFi.begin(SSID, PASSWORD);
  Serial.print("Conectando a WiFi");
  while (WiFi.status() != WL_CONNECTED) {
    delay(400);
    Serial.print(".");
  }
  Serial.println("\nConectado: " + WiFi.localIP().toString());
  Serial.printf("Versión de firmware instalada: %d\n", prefs.getInt("version", 0));

  checkForUpdate();
}

void loop() {
  // Comprueba actualizaciones cada hora. Ajusta a tu caso de uso.
  static unsigned long lastCheck = 0;
  if (millis() - lastCheck > 3600000UL) {
    lastCheck = millis();
    checkForUpdate();
  }
  delay(1000);
}
