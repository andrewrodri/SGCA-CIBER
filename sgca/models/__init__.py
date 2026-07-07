"""API pública del paquete de modelos.

Importa cada módulo de dominio (lo que REGISTRA sus tablas en
``SQLModel.metadata``, requisito para que ``create_all`` cree las 15 tablas) y
reexporta las 15 entidades del ER v1.1 y los enums de estado.
"""

from sgca.models.auditoria import RegistroAuditoria
from sgca.models.chat import MensajeChat, SesionChat
from sgca.models.conocimiento import DocumentoConocimiento
from sgca.models.deteccion import AlertaAgente, FuenteLog, ReglaDeteccion
from sgca.models.enums import EstadoAlerta, EstadoMitigacion
from sgca.models.incidentes import Incidente, Ioc, PasoMitigacion
from sgca.models.inteligencia import CacheIntelAmenazas
from sgca.models.seguridad import Permiso, Rol, RolPermiso, Usuario

__all__ = [
    # Enums de estado
    "EstadoAlerta",
    "EstadoMitigacion",
    # Seguridad / RBAC
    "Rol",
    "Permiso",
    "RolPermiso",
    "Usuario",
    # Incidentes
    "Incidente",
    "Ioc",
    "PasoMitigacion",
    # Detección
    "ReglaDeteccion",
    "FuenteLog",
    "AlertaAgente",
    # Conocimiento
    "DocumentoConocimiento",
    # Chat
    "SesionChat",
    "MensajeChat",
    # Inteligencia
    "CacheIntelAmenazas",
    # Auditoría
    "RegistroAuditoria",
]
