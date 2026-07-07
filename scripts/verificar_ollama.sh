#!/usr/bin/env bash
# Verificación de la el servicio `app` alcanza a `ollama` por nombre
# de servicio, los modelos están descargados y la generación/embeddings funcionan.
#
# Uso (desde la raíz del repo, con el compose levantado):
#   docker compose -f docker-compose.dev.yaml up -d ollama app
#   docker compose -f docker-compose.dev.yaml exec ollama ollama pull qwen2.5:7b-instruct
#   docker compose -f docker-compose.dev.yaml exec ollama ollama pull bge-m3
#   ./scripts/verificar_ollama.sh
#
# El script se ejecuta DESDE EL HOST y lanza la comprobación DENTRO de `app`
# (vía `docker compose exec`) usando solo la biblioteca estándar de Python
# (urllib): en la  `app` aún no tiene httpx (eso es la 0.3).
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.dev.yaml}"
DC=(docker compose -f "$COMPOSE_FILE")

# Valores: variables del entorno > .env > por defecto. Se pasan al
# contenedor `app` con `-e`, porque `app` todavía no consume un .env.
leer_env() { grep -E "^$1=" .env 2>/dev/null | tail -1 | cut -d= -f2-; }
OLLAMA_URL="${SGCA_OLLAMA_URL:-$(leer_env SGCA_OLLAMA_URL)}"
LLM_MODEL="${SGCA_LLM_MODEL:-$(leer_env SGCA_LLM_MODEL)}"
EMBED_MODEL="${SGCA_EMBED_MODEL:-$(leer_env SGCA_EMBED_MODEL)}"
OLLAMA_URL="${OLLAMA_URL:-http://ollama:11434}"
LLM_MODEL="${LLM_MODEL:-qwen2.5:7b-instruct}"
EMBED_MODEL="${EMBED_MODEL:-bge-m3}"

echo "== Verificación Ollama =="
echo "  URL   : $OLLAMA_URL  (nombre de servicio, no localhost)"
echo "  LLM   : $LLM_MODEL"
echo "  EMBED : $EMBED_MODEL"
echo

# El contenedor `app` debe estar en marcha para poder ejecutar dentro de él.
if ! "${DC[@]}" ps --status running app | grep -q app; then
  echo "ERROR: el servicio 'app' no está corriendo. Lanza primero:" >&2
  echo "  ${DC[*]} up -d ollama app" >&2
  exit 1
fi

"${DC[@]}" exec -T \
  -e SGCA_OLLAMA_URL="$OLLAMA_URL" \
  -e SGCA_LLM_MODEL="$LLM_MODEL" \
  -e SGCA_EMBED_MODEL="$EMBED_MODEL" \
  app python3 - <<'PY'
import json, os, sys, urllib.error, urllib.request

base = os.environ["SGCA_OLLAMA_URL"].rstrip("/")
llm = os.environ["SGCA_LLM_MODEL"]
embed = os.environ["SGCA_EMBED_MODEL"]

def pedir(ruta, payload=None, espera=120):
    url = f"{base}{ruta}"
    datos = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=datos,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=espera) as r:
        return json.loads(r.read().decode())

fallos = []

# 1) Conectividad app -> ollama POR NOMBRE DE SERVICIO.
try:
    tags = pedir("/api/tags")
    print(f"[1/4] Conectividad app -> {base}: OK")
except urllib.error.URLError as e:
    print(f"[1/4] Conectividad app -> {base}: FALLO ({e})")
    print("      ¿Está 'ollama' levantado y se usa el nombre de servicio, no localhost?")
    sys.exit(1)

# 2) Modelos descargados (coincidencia por prefijo, tolera el sufijo ':latest').
disponibles = [m["name"] for m in tags.get("models", [])]
print(f"      Modelos presentes: {disponibles or '(ninguno)'}")
for etiqueta, modelo in (("LLM", llm), ("EMBED", embed)):
    ok = any(n == modelo or n.split(":")[0] == modelo.split(":")[0] for n in disponibles)
    print(f"[2/4] Modelo {etiqueta} '{modelo}': {'OK' if ok else 'NO DESCARGADO'}")
    if not ok:
        fallos.append(f"falta el modelo {modelo} (descárgalo con: "
                      f"docker compose exec ollama ollama pull {modelo})")

# Sin modelos no tiene sentido continuar con generación/embeddings.
if fallos:
    print("\nRESULTADO: FALLO\n - " + "\n - ".join(fallos))
    sys.exit(1)

# 3) Generación de prueba en español.
try:
    r = pedir("/api/generate", {
        "model": llm,
        "prompt": "Responde en una sola frase y en español: ¿qué es la ciberseguridad?",
        "stream": False,
        "options": {"num_ctx": int(os.environ.get("SGCA_LLM_NUM_CTX", "8192")),
                    "num_predict": 64},
    })
    texto = r.get("response", "").strip()
    print(f"[3/4] Generación de prueba: OK\n      > {texto}")
    if not texto:
        fallos.append("la generación devolvió texto vacío")
except urllib.error.URLError as e:
    print(f"[3/4] Generación de prueba: FALLO ({e})")
    fallos.append("la generación falló")

# 4) Embeddings de prueba.
try:
    r = pedir("/api/embeddings", {"model": embed, "prompt": "prueba de embeddings"})
    vector = r.get("embedding", [])
    print(f"[4/4] Embeddings de prueba: OK (dimensión {len(vector)})")
    if not vector:
        fallos.append("los embeddings devolvieron un vector vacío")
except urllib.error.URLError as e:
    print(f"[4/4] Embeddings de prueba: FALLO ({e})")
    fallos.append("los embeddings fallaron")

if fallos:
    print("\nRESULTADO: FALLO\n - " + "\n - ".join(fallos))
    sys.exit(1)
print("\nRESULTADO: OK — app alcanza a ollama, modelos presentes, generación y embeddings funcionan.")
PY
