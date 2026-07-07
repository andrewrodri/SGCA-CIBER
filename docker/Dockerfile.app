# Imagen de PRODUCCIÓN del servicio `app` (Reflex) — SGCA-Ciber.
# Multi-stage: una etapa `builder` con el toolchain de compilación instala las
# dependencias (incluidas extensiones nativas: yara-python, sqlcipher3), y una
# etapa `final` SLIM sin ese toolchain copia solo los paquetes ya construidos.
# Resultado: imagen menor y con menor superficie de ataque (endurecimiento 7.4).

# syntax=docker/dockerfile:1

# --------------------------- Etapa builder -------------------------------- #
FROM python:3.12-slim AS builder

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

# build-essential compila extensiones nativas (yara-python); curl/unzip/git son
# utilidades de construcción. Nada de esto viaja a la etapa final.
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential curl unzip git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Solo las dependencias de RUNTIME (no las de desarrollo: pytest/ruff/mypy…): la
# imagen de producción no ejecuta el quality gate.
COPY pyproject.toml ./
RUN pip install --upgrade pip \
    && python -c "import tomllib; d=tomllib.load(open('pyproject.toml','rb')); \
open('/tmp/req.txt','w').write('\n'.join(d['project']['dependencies']))" \
    && pip install -r /tmp/req.txt

# Modelo de PLN en español para el troceado semántico (se instala como paquete
# en site-packages, así viaja con la copia a la etapa final).
RUN python -m spacy download es_core_news_sm

# ---------------------------- Etapa final --------------------------------- #
FROM python:3.12-slim AS final

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# curl/unzip: Reflex descarga bun para construir el frontend de producción en el
# primer arranque. SIN build-essential ni git (no se necesitan en runtime).
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl unzip \
    && rm -rf /var/lib/apt/lists/*

# Copia los paquetes Python ya instalados (con sus .so nativos y el modelo spaCy)
# desde el builder: la imagen final no compila nada.
COPY --from=builder /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY --from=builder /usr/local/bin /usr/local/bin

WORKDIR /app
RUN useradd --create-home --uid 1000 sgca
COPY --chown=sgca:sgca . .

# .web con propiedad de `sgca` ANTES del volumen anónimo declarado en el compose,
# para que Reflex (no-root) pueda escribir el frontend compilado.
RUN mkdir -p /app/.web && chown sgca:sgca /app/.web

USER sgca

# Producción: siembra IDEMPOTENTE (crea esquema + roles/admin/agent si faltan) y
# arranque de Reflex en modo prod.
CMD ["sh", "-c", "python -m scripts.sembrar_base && reflex run --env prod"]
