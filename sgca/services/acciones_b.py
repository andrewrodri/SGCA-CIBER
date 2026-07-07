"""Opción B: catálogo cerrado de acciones de respuesta y su ejecución.

Estas acciones SÍ tocan producción (bloquear una IP, deshabilitar un usuario,
aislar un equipo) y por eso NO son herramientas del agente: viven fuera del lazo
de razonamiento del LLM (Exclusión #1). El LLM solo puede **referenciar** una
acción del catálogo y proponer sus parámetros (``command_suggested`` mapeado a
una acción, JAMÁS texto de shell libre).

Patrón absorbido de ZAK (``zak/core/tools/substrate.py``, Apache-2.0, ver NOTICE):
el mismo trío decorador + registro + ejecutor-auditado que en 4.2/4.3, ahora para
acciones de ESCRITURA. Diferencias frente a ZAK (autonomía invertida + estado
durable):
- el ejecutor NO lo invoca el LLM, sino el SISTEMA tras aprobación humana;
- la ejecución es una transición condicional atómica ``approved -> executed``
  (como 4.6), no un callback en memoria;
- cada acción declara su **acción inversa** (reversibilidad) y su **conector**
  (degrada con gracia si no está disponible; Exclusión #2: no sustituimos
  herramientas perimetrales, las integramos).

**Prohibido absoluto:** ejecutar comandos arbitrarios generados por el LLM o por
contenido no confiable. ``_parsear_referencia`` rechaza todo lo que no sea una
referencia válida a una acción del catálogo.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass

from sqlalchemy import update
from sqlmodel import Session, col

from sgca.models import PasoMitigacion
from sgca.models.base import ahora_utc
from sgca.models.enums import EstadoMitigacion
from sgca.services.auditoria import Accion, registrar
from sgca.services.mitigaciones import PasoNoEncontrado, TransicionInvalida


class AccionInvalida(ValueError):
    """La referencia no mapea a una acción válida del catálogo de Opción B."""


class ConectorNoDisponible(RuntimeError):
    """El conector subyacente de la acción no está disponible (degradación)."""


@dataclass(frozen=True)
class AccionB:
    """Una acción de respuesta predefinida del catálogo cerrado."""

    nombre: str
    conector: str
    parametros: tuple[str, ...]  # nombres de parámetros requeridos
    funcion: Callable[..., str]
    inversa: str | None  # nombre de la acción que la deshace (reversibilidad)


# Catálogo cerrado del proceso, indexado por nombre. Solo se llena con @accion_b.
_CATALOGO_B: dict[str, AccionB] = {}

# Conectores disponibles. En un despliegue real, cada uno integra con una
# herramienta perimetral (firewall, directorio, EDR, antivirus, CDR). Si uno no
# está, la acción degrada con gracia. Las pruebas lo sustituyen para simular una
# caída.
_CONECTORES_DISPONIBLES: set[str] = {
    "firewall",
    "directorio",
    "edr",
    "antivirus",
    "cdr",
}


def accion_b(
    nombre: str,
    *,
    conector: str,
    parametros: tuple[str, ...],
    inversa: str | None = None,
) -> Callable[[Callable[..., str]], Callable[..., str]]:
    """Registra una función como acción de respuesta del catálogo cerrado."""

    def decorador(fn: Callable[..., str]) -> Callable[..., str]:
        _CATALOGO_B[nombre] = AccionB(
            nombre=nombre,
            conector=conector,
            parametros=parametros,
            funcion=fn,
            inversa=inversa,
        )
        return fn

    return decorador


def _exigir_no_vacio(nombre_param: str, valor: str) -> str:
    """Valida que un parámetro de cadena no esté vacío."""
    if not valor or not valor.strip():
        raise AccionInvalida(f"el parámetro '{nombre_param}' es obligatorio")
    return valor.strip()


# --------------------------------------------------------------------------- #
# Las acciones predefinidas (con su acción inversa). Los conectores están
# simulados: registran la intención y devuelven el resultado; en producción
# integrarían con la herramienta perimetral correspondiente.
# --------------------------------------------------------------------------- #
@accion_b("block_ip", conector="firewall", parametros=("ip",), inversa="unblock_ip")
def block_ip(ip: str) -> str:
    ip = _exigir_no_vacio("ip", ip)
    return f"IP {ip} bloqueada en el firewall (conector simulado)."


@accion_b("unblock_ip", conector="firewall", parametros=("ip",), inversa="block_ip")
def unblock_ip(ip: str) -> str:
    ip = _exigir_no_vacio("ip", ip)
    return f"IP {ip} desbloqueada en el firewall (conector simulado)."


@accion_b(
    "disable_user",
    conector="directorio",
    parametros=("username",),
    inversa="enable_user",
)
def disable_user(username: str) -> str:
    username = _exigir_no_vacio("username", username)
    return f"Usuario {username} deshabilitado en el directorio (conector simulado)."


@accion_b(
    "enable_user",
    conector="directorio",
    parametros=("username",),
    inversa="disable_user",
)
def enable_user(username: str) -> str:
    username = _exigir_no_vacio("username", username)
    return f"Usuario {username} habilitado en el directorio (conector simulado)."


@accion_b(
    "isolate_host",
    conector="edr",
    parametros=("hostname",),
    inversa="reconnect_host",
)
def isolate_host(hostname: str) -> str:
    hostname = _exigir_no_vacio("hostname", hostname)
    return f"Equipo {hostname} aislado de la red vía EDR (conector simulado)."


@accion_b(
    "reconnect_host",
    conector="edr",
    parametros=("hostname",),
    inversa="isolate_host",
)
def reconnect_host(hostname: str) -> str:
    hostname = _exigir_no_vacio("hostname", hostname)
    return f"Equipo {hostname} reconectado a la red vía EDR (conector simulado)."


# Patrón de firewall de aplicación por conexión saliente (forma tomada de
# opensnitch; ver NOTICE). Reversible: cortar/permitir el egreso de un proceso.
@accion_b(
    "block_outbound_connection",
    conector="firewall",
    parametros=("process",),
    inversa="allow_outbound_connection",
)
def block_outbound_connection(process: str) -> str:
    process = _exigir_no_vacio("process", process)
    return (
        f"Conexiones salientes del proceso {process} bloqueadas en el firewall "
        "(conector simulado)."
    )


@accion_b(
    "allow_outbound_connection",
    conector="firewall",
    parametros=("process",),
    inversa="block_outbound_connection",
)
def allow_outbound_connection(process: str) -> str:
    process = _exigir_no_vacio("process", process)
    return (
        f"Conexiones salientes del proceso {process} permitidas en el firewall "
        "(conector simulado)."
    )


# Patrón de aislamiento de archivo del antivirus (forma tomada de ClamAV; ver
# NOTICE). Reversible: el archivo se mueve a cuarentena y puede restaurarse.
@accion_b(
    "quarantine_file",
    conector="antivirus",
    parametros=("path",),
    inversa="restore_file",
)
def quarantine_file(path: str) -> str:
    path = _exigir_no_vacio("path", path)
    return f"Archivo {path} movido a cuarentena por el antivirus (conector simulado)."


@accion_b(
    "restore_file",
    conector="antivirus",
    parametros=("path",),
    inversa="quarantine_file",
)
def restore_file(path: str) -> str:
    path = _exigir_no_vacio("path", path)
    return f"Archivo {path} restaurado desde cuarentena (conector simulado)."


# Patrón Content Disarm & Reconstruct (forma tomada de DocBleach; ver NOTICE).
# Reconstruye el documento sin su parte activa maliciosa; el original se conserva
# aparte, por lo que la acción es reversible (restaurar el original).
@accion_b(
    "sanitize_document",
    conector="cdr",
    parametros=("path",),
    inversa="restore_original_document",
)
def sanitize_document(path: str) -> str:
    path = _exigir_no_vacio("path", path)
    return (
        f"Documento {path} saneado (contenido activo eliminado por CDR; "
        "conector simulado)."
    )


@accion_b(
    "restore_original_document",
    conector="cdr",
    parametros=("path",),
    inversa="sanitize_document",
)
def restore_original_document(path: str) -> str:
    path = _exigir_no_vacio("path", path)
    return f"Documento {path} restaurado a su versión original (conector simulado)."


# --------------------------------------------------------------------------- #
# Acceso al catálogo y construcción de referencias.
# --------------------------------------------------------------------------- #
def obtener_accion(nombre: str) -> AccionB | None:
    """Devuelve la acción del catálogo o ``None`` si no existe."""
    return _CATALOGO_B.get(nombre)


def listar_acciones() -> list[AccionB]:
    """Devuelve el catálogo cerrado ordenado por nombre (para el selector de la UI).

    Solo lectura del registro: la interfaz ofrece EXACTAMENTE estas acciones y
    ninguna más; el analista nunca escribe un comando libre.
    """
    return [_CATALOGO_B[nombre] for nombre in sorted(_CATALOGO_B)]


def accion_inversa(nombre: str) -> str | None:
    """Devuelve el nombre de la acción que deshace ``nombre`` (o ``None``)."""
    accion = _CATALOGO_B.get(nombre)
    return accion.inversa if accion is not None else None


def referencia(nombre: str, **parametros: str) -> str:
    """Construye el ``command_suggested`` (JSON) de una acción del catálogo.

    Es la ÚNICA forma válida de referenciar una acción: si ``nombre`` no está en
    el catálogo, falla. Así el plan/analista nunca asigna un comando libre.
    """
    if nombre not in _CATALOGO_B:
        raise AccionInvalida(f"'{nombre}' no es una acción del catálogo de Opción B")
    return json.dumps({"accion": nombre, "parametros": parametros}, ensure_ascii=False)


def _parsear_referencia(
    command_suggested: str | None,
) -> tuple[AccionB, dict[str, str]]:
    """Resuelve ``command_suggested`` a una acción del catálogo y sus parámetros.

    Rechaza (``AccionInvalida``) cualquier cosa que no sea una referencia válida:
    texto de shell libre, JSON mal formado, acción fuera del catálogo o
    parámetros que no cuadran con la firma de la acción.
    """
    if not command_suggested or not command_suggested.strip():
        raise AccionInvalida("el paso no tiene una acción del catálogo asignada")
    try:
        datos = json.loads(command_suggested)
    except json.JSONDecodeError as exc:
        raise AccionInvalida(
            "command_suggested no es una acción del catálogo (¿comando libre?)"
        ) from exc
    if not isinstance(datos, dict) or "accion" not in datos:
        raise AccionInvalida("command_suggested mal formado")
    nombre = str(datos["accion"])
    parametros = datos.get("parametros", {})
    if not isinstance(parametros, dict):
        raise AccionInvalida("los parámetros de la acción están mal formados")

    accion = _CATALOGO_B.get(nombre)
    if accion is None:
        raise AccionInvalida(f"acción '{nombre}' fuera del catálogo de Opción B")

    faltan = set(accion.parametros) - set(parametros)
    sobran = set(parametros) - set(accion.parametros)
    if faltan or sobran:
        raise AccionInvalida(
            f"parámetros inválidos para '{nombre}' (faltan={faltan}, sobran={sobran})"
        )
    return accion, {k: str(v) for k, v in parametros.items()}


def _verificar_conector(conector: str) -> None:
    """Comprueba que el conector de la acción esté disponible (antes de ejecutar)."""
    if conector not in _CONECTORES_DISPONIBLES:
        raise ConectorNoDisponible(f"el conector '{conector}' no está disponible")


def _obtener_paso(session: Session, paso_id: int) -> PasoMitigacion:
    paso = session.get(PasoMitigacion, paso_id)
    if paso is None:
        raise PasoNoEncontrado(f"paso de mitigación {paso_id} inexistente")
    return paso


def ejecutar_paso_aprobado(
    session: Session, paso_id: int, *, actor_id: int
) -> PasoMitigacion:
    """Ejecuta un paso ``approved`` mediante su acción del catálogo (Opción B).

    Orden:
    1. Resuelve la referencia a una acción del catálogo (rechaza comando libre).
    2. Verifica el conector (degradación si no está disponible) — sin efecto.
    3. **Reclama** el paso con una transición condicional atómica
       ``approved -> executed`` (``WHERE status = 'approved'``): si no estaba
       aprobado o ya se ejecutó, ``rowcount == 0`` y se rechaza sin efecto. Esto
       garantiza exactamente-una-ejecución ante un doble clic.
    4. Ejecuta la acción del catálogo y captura el resultado en ``result``.
    5. Audita la ejecución con su autor.

    Nunca ejecuta un paso no aprobado ni una acción fuera del catálogo.
    """
    paso = _obtener_paso(session, paso_id)
    accion, parametros = _parsear_referencia(paso.command_suggested)
    _verificar_conector(accion.conector)

    # Reclamo atómico: solo un 'approved' pasa a 'executed' (gate de doble clic).
    sentencia = (
        update(PasoMitigacion)
        .where(col(PasoMitigacion.id) == paso_id)
        .where(col(PasoMitigacion.status) == EstadoMitigacion.APPROVED)
        .values(status=EstadoMitigacion.EXECUTED)
        .execution_options(synchronize_session=False)
    )
    if session.execute(sentencia).rowcount == 0:  # type: ignore[attr-defined]
        paso = _obtener_paso(session, paso_id)
        raise TransicionInvalida(
            f"el paso {paso_id} no está en 'approved' (está en '{paso.status}'); "
            "no se puede ejecutar"
        )

    # Ya reclamado: ejecutar la acción y capturar el resultado.
    resultado = accion.funcion(**parametros)

    paso = _obtener_paso(session, paso_id)
    session.refresh(paso)
    paso.result = resultado
    paso.executed_at = ahora_utc()
    session.add(paso)
    session.flush()

    registrar(
        session,
        actor_id=actor_id,
        accion=Accion.MITIGACION_EJECUTADA,
        entidad="paso_mitigacion",
        entidad_id=paso_id,
        detalle={"accion": accion.nombre, "conector": accion.conector},
    )
    return paso


if __name__ == "__main__":
    # ponytail: autocomprobación de coherencia del catálogo (inversas válidas).
    for _nombre, _accion in _CATALOGO_B.items():
        assert _accion.inversa is None or _accion.inversa in _CATALOGO_B, _nombre
    print("catálogo Opción B OK:", sorted(_CATALOGO_B))
