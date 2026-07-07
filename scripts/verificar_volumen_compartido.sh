#!/usr/bin/env bash
# Verificación del contrato de convivencia ADR-002: `app` y `vigilante` montan
# EXACTAMENTE el mismo volumen ./data. Escribe un archivo desde `app` y lo lee
# desde `vigilante`; falla ruidosamente si no coinciden (de lo contrario WAL de
# la Fase 1 y el watcher de la Fase 5 fallarían de forma confusa).
#
# Uso (desde la raíz del repo, con el compose levantado):
#   docker compose -f docker-compose.dev.yaml up -d app vigilante
#   ./scripts/verificar_volumen_compartido.sh
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.dev.yaml}"
DC=(docker compose -f "$COMPOSE_FILE")

marca="verif_volumen_$(date +%s)_$$"
ruta="/app/data/$marca"

echo "== Volumen compartido app <-> vigilante (/app/data) =="
echo "Escribiendo marca desde 'app': $marca"
"${DC[@]}" exec -T app sh -c "echo '$marca' > '$ruta'"

echo "Leyendo marca desde 'vigilante'…"
if "${DC[@]}" exec -T vigilante sh -c "cat '$ruta' 2>/dev/null" | grep -q "$marca"; then
  echo "OK: 'vigilante' ve el archivo creado por 'app' -> mismo volumen montado."
  "${DC[@]}" exec -T app sh -c "rm -f '$ruta'" || true
  exit 0
fi

echo "FALLO: 'vigilante' NO ve el archivo -> los volúmenes NO coinciden." >&2
echo "Revisa que ambos servicios monten ./data en /app/data en el compose." >&2
exit 1
