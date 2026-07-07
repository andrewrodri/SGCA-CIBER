# Docker — desarrollo vs. producción

SGCA-Ciber trae dos composiciones. Comparten los tres servicios (`app`,
`ollama`, `vigilante`) y el contrato **ADR-002** (mismo volumen **local**
`./data` para `app` y `vigilante`; nunca NFS/SMB), pero difieren en el
endurecimiento.

## Desarrollo — `docker-compose.dev.yaml`

```bash
docker compose -f docker-compose.dev.yaml up --build
```

- Imagen única `docker/Dockerfile.dev` (runtime **+** herramientas de calidad).
- **Recarga en caliente**: monta todo el repo (`.:/app`); editar código no
  reconstruye la imagen.
- `reflex run` en modo desarrollo. Sin healthchecks ni reinicio automático.

## Producción — `docker-compose.yaml`

```bash
docker compose -f docker-compose.yaml up --build
```

- Imágenes **multi-stage slim**: `docker/Dockerfile.app` y
  `docker/Dockerfile.vigilante`. Etapa `builder` con el toolchain de compilación
  → etapa `final` sin él (solo se copian los paquetes ya construidos, con sus
  extensiones nativas: `yara-python`, `sqlcipher3`). Solo dependencias de
  runtime (sin `pytest`/`ruff`/`mypy`).
- **Sin bind del repositorio**: el código va horneado en la imagen. Se montan
  solo los datos: `./data` (rw) y `./knowledge` + `./rules` en **solo lectura**.
- `reflex run --env prod` en `app`; el `vigilante` mantiene su comando Python.
- **Healthchecks** por servicio + `depends_on: condition: service_healthy` +
  `restart: unless-stopped`:
  - `app`: HTTP al frontend (`:3000`).
  - `ollama`: `ollama list` (habla con el servidor local).
  - `vigilante`: latido reciente en `data/vigilante.latido` (lo refresca su
    bucle en cada ciclo).
- **Siembra idempotente** al arrancar `app` (`python -m scripts.sembrar_base`):
  crea el esquema y los roles/usuarios de sistema si faltan.

### Verificación (tu paso de aceptación)

```bash
# 1) Levantar desde cero y esperar a que los tres queden 'healthy'
docker compose -f docker-compose.yaml up --build -d
docker compose -f docker-compose.yaml ps

# 2) Confirmar el volumen compartido de datos (ADR-002), como en la ,
#    ahora contra las imágenes de producción
bash scripts/verificar_volumen_compartido.sh

# 3) Persistencia: down/up no pierde datos
docker compose -f docker-compose.yaml down
docker compose -f docker-compose.yaml up -d

# 4) Tamaño de imagen sensiblemente menor que la 'dev'
docker images | grep -Ei 'sgca|app|vigilante'
```

## Notas

- **bun / frontend**: en el primer arranque de producción, Reflex descarga bun y
  construye el frontend; deja `start_period` holgado en el healthcheck de `app`.
- **GPU**: Ollama usa CPU por defecto. Para NVIDIA, instala el NVIDIA Container
  Toolkit en el host y descomenta el bloque `deploy:` de `ollama` en
  `docker-compose.yaml`.
- **`.env`**: ambas composiciones lo cargan (`env_file`). Para cifrado en reposo
  (ADR-008) fija `SGCA_DB_KEY` y ejecuta `python -m scripts.cifrar_base` sobre la
  base existente.
