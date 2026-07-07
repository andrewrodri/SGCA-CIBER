"""Dominio de conocimiento: KNOWLEDGE_DOCUMENTS (corpus del RAG).

Mapea la clave foránea del ER v1.1:
- KNOWLEDGE_DOCUMENTS.incident_id -> INCIDENTS.id  (OPCIONAL, v1.1)

v1.1: incident_id es OPCIONAL. Lo rellenan las "lecciones capitalizadas"
(documentos derivados de un incidente, paso 10 del ciclo de vida); los
documentos normativos (ISO, manuales) lo dejan vacío. Cierra la trazabilidad
de la lección hacia el incidente que la originó.

role_scope y tlp habilitan el RBAC en la recuperación: un fragmento "solo
analista" jamás se devuelve al chat del Usuario Final.
"""

from datetime import datetime

from sqlmodel import Field, SQLModel

from sgca.models.base import ahora_utc

# v1.3 (ADR-010): taxonomía de curaduría/ingesta del corpus por marco/fuente.
# Son los 7 valores canónicos del contrato; NO es una máquina de estado.
FUENTES_VALIDAS: frozenset[str] = frozenset(
    {
        "iso",
        "ccn_cert",
        "nist",
        "mitre",
        "owasp",
        "manual_interno",
        "leccion_incidente",
    }
)


class DocumentoConocimiento(SQLModel, table=True):
    """Documento fuente del RAG (norma ISO, manual o lección capitalizada)."""

    __tablename__ = "knowledge_documents"

    id: int | None = Field(default=None, primary_key=True)
    title: str
    doc_type: str
    source_path: str
    version: str
    ingested_at: datetime = Field(default_factory=ahora_utc)
    chunk_count: int = Field(default=0)
    checksum: str
    role_scope: str  # alcance RBAC del documento (p. ej. 'analista', 'todos')
    tlp: str
    # v1.3 (ADR-010): marco/fuente de origen del documento (7 tipos canónicos de
    # FUENTES_VALIDAS). Clasificación estática de curaduría, no máquina de estado.
    fuente: str = Field(default="manual_interno", index=True)
    # v1.1: FK OPCIONAL hacia el incidente que originó la lección capitalizada.
    incident_id: int | None = Field(default=None, foreign_key="incidents.id")
