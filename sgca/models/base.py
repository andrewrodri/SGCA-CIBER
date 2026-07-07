"""Utilidades compartidas por los modelos de datos.

Por ahora solo expone el generador de marcas temporales en UTC usado como
``default_factory`` en los campos de fecha-hora de los modelos.

ponytail: no se añade aún un mixin de timestamps; se introducirá si varios
modelos terminan repitiendo los mismos campos (created_at/updated_at).
"""

from datetime import UTC, datetime
from typing import Any

import sqlalchemy as sa


def ahora_utc() -> datetime:
    """Devuelve la fecha-hora actual con zona horaria UTC.

    Se usa como ``default_factory`` en los campos de tiempo (p. ej.
    ``AGENT_ALERTS.last_seen``). Evita ``datetime.utcnow()``, obsoleto y
    *naive* (sin zona), que provoca comparaciones incorrectas.
    """
    return datetime.now(UTC)


def columna_estado(enum_cls: Any) -> Any:
    """Columna que persiste un StrEnum por su VALOR (no por su nombre).

    Por defecto SQLAlchemy guarda los Enum por su NOMBRE ('NEW'); con
    ``values_callable`` se persisten los valores canónicos del contrato ('new').
    Así el índice único parcial ``WHERE status IN ('new','triaged')`` funciona y
    la columna queda RESTRINGIDA a los valores válidos vía CHECK.
    """
    return sa.Column(
        sa.Enum(enum_cls, values_callable=lambda _e: [m.value for m in enum_cls]),
        nullable=False,
    )


if __name__ == "__main__":
    # ponytail: autocomprobación mínima de que la marca es consciente de zona UTC.
    t = ahora_utc()
    assert t.tzinfo is UTC
    print("base OK:", t.isoformat())
