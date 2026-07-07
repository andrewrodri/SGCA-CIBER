"""Dominio de inteligencia: THREAT_INTEL_CACHE.

Caché de enriquecimiento de inteligencia de amenazas (VT/OTX/Shodan), indexada
por el valor del indicador. NO tiene clave foránea: el enriquecimiento previo a
una investigación no requiere incidente (Sección 2, regla de orden v1.1).
"""

from datetime import datetime

from sqlmodel import Field, SQLModel

from sgca.models.base import ahora_utc


class CacheIntelAmenazas(SQLModel, table=True):
    """Respuesta cacheada de un proveedor de intel para un indicador."""

    __tablename__ = "threat_intel_cache"

    id: int | None = Field(default=None, primary_key=True)
    indicator: str = Field(index=True)  # se consulta por valor del indicador
    indicator_type: str
    provider: str
    response_json: str
    fetched_at: datetime = Field(default_factory=ahora_utc)
    ttl: int  # tiempo de vida de la entrada, en segundos
