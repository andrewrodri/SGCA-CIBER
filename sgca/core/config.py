"""Configuración del sistema cargada desde variables de entorno.

Centraliza rutas de persistencia y parámetros del motor de modelos locales
(Ollama). Usa solo la biblioteca estándar (dataclasses + os.environ) con
tipado y valores por defecto; no añade dependencias de configuración.

Recordatorio de red: dentro de Docker Compose, `app` alcanza a
Ollama por el NOMBRE DE SERVICIO `ollama`, no por `localhost`. De ahí que el
valor por defecto de SGCA_OLLAMA_URL sea ``http://ollama:11434``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _ruta_env(nombre: str, defecto: str) -> Path:
    """Lee una ruta desde el entorno y la devuelve como ``Path`` absoluta."""
    return Path(os.environ.get(nombre, defecto)).resolve()


@dataclass(frozen=True)
class Config:
    """Configuración inmutable del proyecto.

    Los campos se inicializan desde variables de entorno con valores por
    defecto seguros para el entorno de desarrollo en contenedores.
    """

    # --- Persistencia (carpeta data/, ignorada por git) ---
    data_dir: Path = field(default_factory=lambda: _ruta_env("SGCA_DATA_DIR", "data"))
    db_path: Path = field(
        default_factory=lambda: _ruta_env("SGCA_DB_PATH", "data/sgca.db")
    )
    chroma_dir: Path = field(
        default_factory=lambda: _ruta_env("SGCA_CHROMA_DIR", "data/chroma")
    )
    # Clave de cifrado en reposo de SQLite con SQLCipher (ADR-008). OPCIONAL:
    # vacía = base en texto plano (dev/pruebas). Producción DEBE fijarla. Solo en
    # .env (repr=False: nunca en logs ni en repr(config)).
    db_key: str = field(
        default_factory=lambda: os.environ.get("SGCA_DB_KEY", ""), repr=False
    )

    # --- Motor de modelos locales (Ollama) ---
    ollama_url: str = field(
        default_factory=lambda: os.environ.get("SGCA_OLLAMA_URL", "http://ollama:11434")
    )
    llm_model: str = field(
        default_factory=lambda: os.environ.get("SGCA_LLM_MODEL", "qwen2.5:7b-instruct")
    )
    embed_model: str = field(
        default_factory=lambda: os.environ.get("SGCA_EMBED_MODEL", "bge-m3")
    )
    llm_num_ctx: int = field(
        default_factory=lambda: int(os.environ.get("SGCA_LLM_NUM_CTX", "8192"))
    )
    # Temperatura de generación. BAJA por defecto (0.15): todas las tareas del
    # sistema son extractivas y fundamentadas (analizar logs, citar procedimientos
    # del RAG, redactar el plan sin inventar IDs ni marcos), nunca creativas. Una
    # temperatura baja reduce mucho las alucinaciones; se puede subir por entorno
    # para experimentar, jamás se necesita alta en producción.
    llm_temperatura: float = field(
        default_factory=lambda: float(os.environ.get("SGCA_LLM_TEMPERATURA", "0.15"))
    )

    # --- Troceado del RAG ---
    # Presupuesto de tokens por fragmento (NO caracteres) y solape como fracción.
    chunk_tokens: int = field(
        default_factory=lambda: int(os.environ.get("SGCA_CHUNK_TOKENS", "400"))
    )
    chunk_overlap: float = field(
        default_factory=lambda: float(os.environ.get("SGCA_CHUNK_OVERLAP", "0.12"))
    )

    # --- Detección (Vigilante, Fase 5) ---
    # Tope de caracteres del fragmento coincidente (raw_match) que se guarda y
    # que luego entra al prompt del agente (5.7); evita que un log gigante lo
    # desborde. Configurable con SGCA_RAW_MATCH_MAX.
    raw_match_max: int = field(
        default_factory=lambda: int(os.environ.get("SGCA_RAW_MATCH_MAX", "2000"))
    )
    # Motor YARA (5.4): tamaño máximo de archivo/buffer a escanear (bytes; por
    # defecto 32 MiB) y timeout por escaneo (segundos). Un archivo gigante se
    # omite y registra en vez de congelar el ciclo del Vigilante.
    yara_size_max: int = field(
        default_factory=lambda: int(
            os.environ.get("SGCA_YARA_SIZE_MAX", str(32 * 1024 * 1024))
        )
    )
    yara_timeout: int = field(
        default_factory=lambda: int(os.environ.get("SGCA_YARA_TIMEOUT", "60"))
    )
    # Escaneo dentro de ZIP (contra "zip bombs"): tope del total descomprimido
    # por archivo (bytes; por defecto 100 MiB) y profundidad máxima de zips
    # anidados (por defecto 2: un zip dentro de otro zip). Se comprueba el
    # tamaño DECLARADO de cada entrada antes de descomprimirla.
    yara_zip_max_bytes: int = field(
        default_factory=lambda: int(
            os.environ.get("SGCA_YARA_ZIP_MAX_BYTES", str(100 * 1024 * 1024))
        )
    )
    yara_zip_max_profundidad: int = field(
        default_factory=lambda: int(
            os.environ.get("SGCA_YARA_ZIP_MAX_PROFUNDIDAD", "2")
        )
    )

    # --- Capa de inteligencia de amenazas (Fase 6) ---
    # Timeout corto (segundos) de toda llamada a un proveedor online; el
    # disyuntor abre tras `umbral` fallos seguidos y queda abierto `ventana`
    # segundos (ni lo intenta). `ttl` por defecto de una entrada cacheada.
    intel_timeout: float = field(
        default_factory=lambda: float(os.environ.get("SGCA_INTEL_TIMEOUT", "4.0"))
    )
    intel_breaker_umbral: int = field(
        default_factory=lambda: int(os.environ.get("SGCA_INTEL_BREAKER_UMBRAL", "3"))
    )
    intel_breaker_ventana: int = field(
        default_factory=lambda: int(os.environ.get("SGCA_INTEL_BREAKER_VENTANA", "300"))
    )
    intel_ttl: int = field(
        default_factory=lambda: int(os.environ.get("SGCA_INTEL_TTL", "86400"))
    )
    # Piso local-first: directorio de feeds de reputación descargados
    # (URLhaus, OpenPhish, Spamhaus, Feodo, Tor). Ignorado por git (bajo data/).
    intel_local_dir: Path = field(
        default_factory=lambda: _ruta_env("SGCA_INTEL_LOCAL_DIR", "data/intel")
    )
    # Claves de proveedores online: OPCIONALES. Vacía = conector
    # deshabilitado limpio (no es error). Solo en .env (repr=False: no en logs).
    vt_api_key: str = field(
        default_factory=lambda: os.environ.get("SGCA_VT_API_KEY", ""), repr=False
    )
    otx_api_key: str = field(
        default_factory=lambda: os.environ.get("SGCA_OTX_API_KEY", ""), repr=False
    )
    sans_api_key: str = field(
        default_factory=lambda: os.environ.get("SGCA_SANS_API_KEY", ""), repr=False
    )
    shodan_api_key: str = field(
        default_factory=lambda: os.environ.get("SGCA_SHODAN_API_KEY", ""), repr=False
    )
    # URLs base de cada API (inyectables para apuntar a un doble en pruebas/dev).
    vt_api_url: str = field(
        default_factory=lambda: os.environ.get(
            "SGCA_VT_API_URL", "https://www.virustotal.com/api/v3"
        )
    )
    otx_api_url: str = field(
        default_factory=lambda: os.environ.get(
            "SGCA_OTX_API_URL", "https://otx.alienvault.com/api/v1"
        )
    )
    sans_api_url: str = field(
        default_factory=lambda: os.environ.get(
            "SGCA_SANS_API_URL", "https://isc.sans.edu/api"
        )
    )
    shodan_api_url: str = field(
        default_factory=lambda: os.environ.get(
            "SGCA_SHODAN_API_URL", "https://api.shodan.io"
        )
    )

    # --- Administrador inicial (siembra, ) ---
    admin_username: str = field(
        default_factory=lambda: os.environ.get("SGCA_ADMIN_USERNAME", "admin")
    )
    admin_email: str = field(
        default_factory=lambda: os.environ.get("SGCA_ADMIN_EMAIL", "admin@sgca.local")
    )
    # repr=False: no exponer la contraseña en logs ni en repr(config).
    admin_password: str = field(
        default_factory=lambda: os.environ.get("SGCA_ADMIN_PASSWORD", "cambiar"),
        repr=False,
    )


def cargar_config() -> Config:
    """Construye la configuración leyendo el entorno actual."""
    return Config()


# Instancia compartida del proceso (from sgca.core.config import config).
config: Config = cargar_config()


if __name__ == "__main__":
    # ponytail: autocomprobación mínima. Falla si los defaults o tipos se rompen.
    c = cargar_config()
    assert c.ollama_url == os.environ.get("SGCA_OLLAMA_URL", "http://ollama:11434")
    assert isinstance(c.llm_num_ctx, int)
    assert 0.0 <= c.llm_temperatura <= 2.0
    assert c.db_path.is_absolute()
    print("config OK:", c)
