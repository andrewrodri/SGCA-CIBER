"""Estado de la Consola del Analista.

Capa delgada de Reflex: orquesta el servicio ``consola.investigar_caso`` (pegar
un caso -> triaje + plan sugerido) y el servicio de mitigaciones (aprobar /
rechazar). La lógica de dominio y la auditoría viven en los servicios.

La generación (LLM) y la recuperación (RAG) viven en funciones de módulo
(``_GeneradorConTraza``, ``_recuperar_procedimientos``) que el servicio recibe
inyectadas: así las pruebas las sustituyen por dobles sin tocar Ollama ni Chroma.
El generador captura además la traza ReAct del agente para aflorarla en la UI.

Tolerancia a desconexión: la lista de pasos SIEMPRE se recarga desde
la base (``_recargar_pasos``), nunca desde la memoria de la sesión; tras una
transición rechazada (doble clic) también se refresca desde la base.
"""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import re
from collections.abc import AsyncGenerator, Sequence
from functools import lru_cache
from typing import Any

import reflex as rx

from sgca.agent.orquestador import Investigacion, LlamadaHerramienta
from sgca.agent.triaje import GeneradorPlan, Plan, Procedimiento
from sgca.core.database import get_session
from sgca.detection.severidad_ataque import clasificar_ataque_web, mas_severa
from sgca.intel.consulta import Reputacion
from sgca.rag.recuperador import recuperar
from sgca.rag.store import AlmacenVectorial
from sgca.services.acciones_b import (
    AccionInvalida,
    ConectorNoDisponible,
    ejecutar_paso_aprobado,
    listar_acciones,
    obtener_accion,
    referencia,
)
from sgca.services.analisis_logs import ResultadoAnalisis
from sgca.services.consola import (
    ResultadoInvestigacion,
    analizar_incidente,
    investigar_caso,
)
from sgca.services.incidentes import IncidenteNoEncontrado, escalar_incidente
from sgca.services.investigacion import (
    AlertaNoEncontrada,
    TransicionAlertaInvalida,
    confirmar_incidente,
    descartar_falso_positivo,
)
from sgca.services.investigacion import investigar as investigar_alerta_svc
from sgca.services.mitigaciones import (
    PasoNoEncontrado,
    TransicionInvalida,
    aprobar_paso,
    cargar_pasos,
    editar_paso,
    rechazar_paso,
)
from sgca.state.analisis_logs import AnalisisLogsState, _analizar_bloqueante
from sgca.state.auth import AuthState

# Nombres del catálogo cerrado de Opción B para el selector del analista. Se
# calcula una vez (el catálogo es estático) y NO admite valores fuera de él: el
# humano elige una acción predefinida, nunca escribe un comando libre.
ACCIONES_B: list[str] = [accion.nombre for accion in listar_acciones()]

log = logging.getLogger(__name__)

RUTA_CONSOLA = "/analista/consola"
RUTA_ALERTAS = "/analista/alertas"

# Fragmentos de procedimiento a recuperar del RAG para fundamentar el plan.
_K_RAG = 5


@lru_cache(maxsize=1)
def _almacen() -> AlmacenVectorial:
    """Almacén vectorial del proceso (perezoso: no se abre hasta la 1.ª consulta)."""
    from sgca.rag.store import AlmacenChroma

    return AlmacenChroma()


def _recuperar_procedimientos(
    session: object, consulta: str
) -> Sequence[Procedimiento]:
    """Recupera procedimientos del RAG (alcance analista) y los adapta al plan.

    Función de módulo a propósito: las pruebas la sustituyen para no depender de
    Chroma ni de Ollama.
    """
    from sgca.agent.triaje import procedimientos_desde_recuperador

    resultados = recuperar(consulta, "analista", _K_RAG, _almacen(), session)  # type: ignore[arg-type]
    return procedimientos_desde_recuperador(resultados)


def _investigar_estructurado(descripcion_caso: str) -> Investigacion | None:
    """Fase preliminar ReAct del agente, **best-effort**, estructurada.

    Corre el ``Orquestador`` con tope estricto ``max_iteraciones=3`` sobre el
    texto del caso (delimitado como dato no confiable) y devuelve la
    ``Investigacion`` COMPLETA (respuesta + rastro de herramientas de lectura),
    para poder aflorar la traza en la UI. Si el LLM/RAG no está disponible,
    degrada a ``None`` sin romper el triaje ni la generación del plan.
    """
    from sgca.agent.orquestador import Orquestador

    try:
        return Orquestador(max_iteraciones=3).investigar_preliminar(descripcion_caso)
    except Exception:
        log.warning(
            "consola: fase de investigación del agente no disponible; se omite",
            exc_info=True,
        )
        return None


def _contexto_investigacion(investigacion: Investigacion) -> str:
    """Aplana la investigación a texto enriquecido para el prompt del plan (4.5)."""
    partes: list[str] = [investigacion.respuesta.strip()]
    if investigacion.pasos:
        partes.append("Hallazgos de las herramientas consultadas:")
        partes.extend(f"- {p.nombre}: {p.resultado}" for p in investigacion.pasos)
    return "\n".join(parte for parte in partes if parte)


@dataclasses.dataclass
class _SenalIocDet:
    """IoC del análisis determinista adaptado a lo que el triaje necesita.

    Cumple el ``Protocol`` ``SenalIoc`` (``is_malicious`` + ``confidence`` mutables,
    de ahí que NO sea ``frozen``): así el veredicto de inteligencia de cada IoC
    extraído alimenta la fórmula de severidad (``triaje.clasificar``) sin acoplar el
    motor determinista al triaje.
    """

    is_malicious: bool
    confidence: str | None


def _senales_desde(resultado: ResultadoAnalisis) -> list[_SenalIocDet]:
    """Adapta los IoCs del análisis (con su veredicto de intel) a señales de triaje."""
    senales: list[_SenalIocDet] = []
    for ioc in resultado.iocs:
        if ioc.veredicto == "malicioso":
            senales.append(_SenalIocDet(is_malicious=True, confidence="high"))
        elif ioc.veredicto == "sospechoso":
            senales.append(_SenalIocDet(is_malicious=False, confidence="medium"))
        else:
            senales.append(_SenalIocDet(is_malicious=False, confidence="low"))
    return senales


def _severidad_desde_analisis(resultado: ResultadoAnalisis, texto: str) -> str:
    """Deriva la severidad BASE del análisis determinista (sin elección manual).

    El nivel del incidente lo decide el propio análisis, no el analista. Combina
    dos señales deterministas y toma la MÁS severa:

    1. **Matriz de firma de ataque + código HTTP** (``clasificar_ataque_web``):
       un SQLi/Path Traversal con HTTP 200 es HIGH, con 403/500 es MEDIUM; un
       web shell o RCE con 200 es CRITICAL; un escáner genérico, LOW.
    2. **Veredicto de intel de los IoCs**: malicioso => ``high`` (el triaje lo
       eleva con su bonus); sospechoso o regla Sigma casada => ``medium``.

    Sin ninguna señal, ``low``. Determinista y sin IA (PROHIBIDO IA en detección).
    """
    veredictos = {ioc.veredicto for ioc in resultado.iocs}
    if "malicioso" in veredictos:
        senal_ioc = "high"
    elif "sospechoso" in veredictos or resultado.coincidencias > 0:
        senal_ioc = "medium"
    else:
        senal_ioc = ""
    return mas_severa(clasificar_ataque_web(texto), senal_ioc) or "low"


class _GeneradorConTraza:
    """``generar_fn`` con estado: genera el plan y CAPTURA la traza ReAct.

    Cumple el ``Protocol`` ``GenerarPlan`` (misma firma exacta), así la capa de
    servicios NO cambia. La traza estructurada (qué herramientas de solo lectura
    usó el agente, con sus argumentos y resultados) queda accesible como canal
    lateral tras la llamada, para aflorarla en la interfaz. La severidad sigue
    siendo determinista (``triaje.clasificar`` sobre los IoCs del análisis): el LLM
    nunca la decide.
    """

    def __init__(self, iocs_triaje: Sequence[_SenalIocDet] = ()) -> None:
        self.traza: list[LlamadaHerramienta] = []
        self._iocs = list(iocs_triaje)

    def __call__(
        self,
        *,
        severidad_base: str,
        descripcion_caso: str,
        procedimientos: Sequence[Procedimiento],
    ) -> Plan:
        investigacion = _investigar_estructurado(descripcion_caso)
        self.traza = list(investigacion.pasos) if investigacion else []
        contexto = _contexto_investigacion(investigacion) if investigacion else None
        return GeneradorPlan().generar(
            severidad_base=severidad_base,
            descripcion_caso=descripcion_caso,
            iocs=self._iocs,
            procedimientos=procedimientos,
            contexto_investigacion=contexto,
        )


def _investigar_caso_bloqueante(
    actor_id: int,
    titulo: str,
    descripcion: str,
    severidad: str,
    iocs_triaje: Sequence[_SenalIocDet] = (),
) -> tuple[ResultadoInvestigacion, list[LlamadaHerramienta]]:
    """Trabajo pesado de «pegar un caso» (RAG + LLM), fuera del bucle de eventos.

    Se ejecuta con ``asyncio.to_thread`` desde el manejador: la generación del
    plan puede tardar decenas de segundos y NO debe congelar el WebSocket de
    Reflex (patrón de ``ChatState.enviar``). ``severidad`` y ``iocs_triaje`` los
    deriva el análisis determinista previo, no el analista. Devuelve el resultado y
    la traza ReAct capturada por el generador.
    """
    generador = _GeneradorConTraza(iocs_triaje)
    with get_session() as db:
        resultado = investigar_caso(
            db,
            actor_id=actor_id,
            titulo=titulo,
            descripcion=descripcion,
            severidad_base=severidad,
            recuperar_fn=_recuperar_procedimientos,
            generar_fn=generador,
        )
    return resultado, generador.traza


def _investigar_alerta_bloqueante(
    alerta_id: int, analista_id: int
) -> tuple[ResultadoInvestigacion, list[LlamadaHerramienta]]:
    """Trabajo pesado de «Investigar» una alerta (puente 5.7 + agente), en hilo.

    Transacción única: crea/vincula el incidente y marca la alerta ``triaged``
    (Regla de Oro) ANTES de invocar al agente sobre el incidente ya anclado.
    Devuelve el resultado y la traza ReAct capturada por el generador.
    """
    generador = _GeneradorConTraza()
    with get_session() as db:
        incidente = investigar_alerta_svc(
            db, alerta_id=alerta_id, analista_id=analista_id
        )
        assert incidente.id is not None
        resultado = analizar_incidente(
            db,
            incidente_id=incidente.id,
            descripcion=incidente.description,
            severidad_base=incidente.severity,
            recuperar_fn=_recuperar_procedimientos,
            generar_fn=generador,
        )
    return resultado, generador.traza


@dataclasses.dataclass
class PasoTrazaVista:
    """Proyección de una llamada a herramienta de lectura (traza ReAct del agente)."""

    nombre: str
    argumentos: str
    resultado: str


@dataclasses.dataclass
class FuenteReputacionVista:
    """Veredicto de una fuente en la búsqueda manual de reputación (barra superior)."""

    nombre: str
    veredicto: str
    origen: str


def _reputacion_bloqueante(indicador: str) -> Reputacion:
    """Consulta la reputación (piso local + online) fuera del bucle de eventos.

    El piso local es offline y siempre responde; los proveedores online van tras
    disyuntor + caché + timeout, así que sin red degrada sin romper (ADR-005). Corre
    en un hilo por el timeout de red. Punto de aislamiento para las pruebas.
    """
    from sgca.intel.base import CapaIntel
    from sgca.intel.consulta import proveedores_online, reputacion
    from sgca.intel.local import ProveedorLocal

    with get_session() as db:
        return reputacion(
            indicador,
            session=db,
            capa=CapaIntel(),
            local=ProveedorLocal(),
            online=proveedores_online(),
        )


def _precalentar_llm() -> None:
    """Fuerza la carga del modelo 7B en memoria con una generación mínima.

    El *cold-load* del modelo satura la máquina y tira el WebSocket de Reflex
    (memoria ``ollama-cold-load-websocket-drop``); si ocurre durante «Generar
    Flujo», la fase del agente se cancela y hace falta un segundo clic. Al
    precalentar el modelo cuando se abre la Consola, ese cold-load pasa mientras el
    analista lee/pega el log, y el primer clic ya encuentra el modelo caliente.
    Best-effort: cualquier fallo (Ollama caído) se ignora, no bloquea la consola.
    """
    from sgca.agent.cliente_llm import ClienteLLM

    ClienteLLM().generar("ok", sistema="Responde únicamente: ok")


@dataclasses.dataclass
class LineaLogVista:
    """Una línea del log pegado, clasificada por severidad para el panel izquierdo."""

    nivel: str  # "crit" | "warn" | "ok" | "info"
    texto: str


@dataclasses.dataclass
class PasoVista:
    """Proyección serializable de un paso de mitigación para la interfaz."""

    id: int
    orden: int
    descripcion: str
    status: str
    # Acción del catálogo de Opción B asignada (command_suggested) y resultado de
    # su ejecución. Vacíos hasta que un humano asigna la acción / el sistema ejecuta.
    accion: str = ""
    result: str = ""
    # Valor del único parámetro de la acción asignada (IP/usuario/host/ruta), para
    # pre-rellenar el campo del selector. Vacío si no hay acción asignada.
    param_valor: str = ""
    # Representación legible tipo comando de la acción asignada, p. ej.
    # "block_ip(203.0.113.7)"; se muestra como chip monoespaciado. Vacía si no hay.
    comando: str = ""
    # Cita del procedimiento (RAG) del que nació el paso, p. ej.
    # "Fuente: ISO-27001-ES, §A.16.1"; se muestra como chip "Ref:". Vacía si no hay.
    referencia_fuente: str = ""


# Tokens de severidad que ya vienen en el texto del log; el clasificador NO usa
# IA, solo reconoce marcadores presentes (primer patrón que casa gana la línea).
# ponytail: clasifica lo que el log ya declara; el análisis con motores de
# detección (Sigma/YARA) vive en el Vigilante y en la sección de análisis de la Consola.
_NIVELES_LOG: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "crit",
        re.compile(
            r"\b(crit(ical)?|fatal|emerg(ency)?|alert|error|err|"
            r"fail(ed|ure)?|denied|malicious|breach)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "warn",
        re.compile(
            r"\b(warn(ing)?|suspicious|anomal\w*|unauthoriz\w*|unusual)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ok",
        re.compile(
            r"\b(ok|success(ful)?|passed|clean|allowed|resolved|aislado)\b",
            re.IGNORECASE,
        ),
    ),
)

# Cita del procedimiento adosada al final de la descripción del paso (formato del
# generador de planes): "descripción… [Fuente: <doc>, §<sec>]".
_PATRON_FUENTE = re.compile(r"\s*\[(Fuente:[^\]]*)\]\s*$")


def _clasificar_lineas(texto: str) -> list[LineaLogVista]:
    """Clasifica cada línea no vacía del log por su marcador de severidad."""
    lineas: list[LineaLogVista] = []
    for cruda in texto.splitlines():
        linea = cruda.strip()
        if not linea:
            continue
        nivel = "info"
        for etiqueta, patron in _NIVELES_LOG:
            if patron.search(linea):
                nivel = etiqueta
                break
        lineas.append(LineaLogVista(nivel=nivel, texto=linea))
    return lineas


def _partir_descripcion(descripcion: str) -> tuple[str, str]:
    """Separa la descripción del paso de su cita ``[Fuente: …]`` final (si existe)."""
    coincidencia = _PATRON_FUENTE.search(descripcion)
    if coincidencia is None:
        return descripcion.strip(), ""
    fuente = coincidencia.group(1).strip()
    return descripcion[: coincidencia.start()].strip(), fuente


def _resumen_argumentos(argumentos: dict[str, Any]) -> str:
    """Formatea los argumentos de una herramienta para mostrarlos (JSON compacto)."""
    if not argumentos:
        return ""
    import json

    return json.dumps(argumentos, ensure_ascii=False)


def _recortar(texto: str, limite: int = 320) -> str:
    """Recorta un texto largo (resultado de herramienta) para la vista."""
    texto = texto.strip()
    return texto if len(texto) <= limite else texto[:limite].rstrip() + "…"


def _accion_de(command_suggested: str | None) -> str:
    """Extrae el nombre de la acción de Opción B del ``command_suggested`` (JSON)."""
    if not command_suggested:
        return ""
    import json

    try:
        datos = json.loads(command_suggested)
    except (json.JSONDecodeError, TypeError):
        return ""
    return str(datos.get("accion", "")) if isinstance(datos, dict) else ""


def _valor_de(command_suggested: str | None) -> str:
    """Valor del único parámetro de la acción asignada (para pre-rellenar el selector).

    Todas las acciones del catálogo tienen exactamente un parámetro; devuelve su
    valor o cadena vacía si el paso no tiene acción asignada.
    """
    if not command_suggested:
        return ""
    import json

    try:
        datos = json.loads(command_suggested)
    except (json.JSONDecodeError, TypeError):
        return ""
    if not isinstance(datos, dict):
        return ""
    parametros = datos.get("parametros", {})
    if not isinstance(parametros, dict) or not parametros:
        return ""
    return str(next(iter(parametros.values())))


def _comando_de(command_suggested: str | None) -> str:
    """Forma legible tipo comando de la acción asignada, p. ej. ``block_ip(1.2.3.4)``.

    Solo formatea la referencia validada del catálogo (nunca es un comando de
    shell): el nombre de la acción y el valor de su único parámetro. Vacía si el
    paso aún no tiene acción asignada o la referencia no es del catálogo.
    """
    if not command_suggested:
        return ""
    import json

    try:
        datos = json.loads(command_suggested)
    except (json.JSONDecodeError, TypeError):
        return ""
    if not isinstance(datos, dict):
        return ""
    accion = str(datos.get("accion", ""))
    if not accion:
        return ""
    parametros = datos.get("parametros", {})
    valores = (
        ", ".join(str(v) for v in parametros.values())
        if isinstance(parametros, dict)
        else ""
    )
    return f"{accion}({valores})"


class ConsolaState(rx.State):
    """Estado de la consola: investigar un caso y gestionar la aprobación."""

    incidente_id: int | None = None
    titulo_caso: str = ""
    severidad_calculada: str = ""
    recomendacion: str = ""
    razonamiento: str = ""
    pasos: list[PasoVista] = []
    # Traza ReAct: herramientas de solo lectura que el agente usó al investigar.
    traza: list[PasoTrazaVista] = []
    # Líneas del log pegado, clasificadas por severidad (panel "Logs & Eventos").
    lineas_log: list[LineaLogVista] = []
    investigado: bool = False
    escalado: bool = False  # el analista escaló el incidente a máxima prioridad
    procesando: bool = False  # trabajo pesado en curso (indicador de carga)
    error: str = ""
    # Catálogo cerrado de Opción B para el selector (constante; el humano elige).
    acciones_catalogo: list[str] = ACCIONES_B
    # Alerta de origen cuando el triaje se abrió con "Investigar":
    # habilita los cierres Confirmar / Falso positivo. None si el caso se pegó a mano.
    alerta_origen_id: int | None = None

    # --- Búsqueda manual de reputación (barra superior de la Consola) ---
    # Consulta rápida e independiente del flujo de respuesta: piso local + online.
    rep_indicador: str = ""
    rep_tipo: str = ""
    rep_veredicto: str = ""
    rep_fuentes: list[FuenteReputacionVista] = []
    rep_buscando: bool = False
    rep_hecho: bool = False

    # --- Recarga de pasos (siempre desde la base, nunca desde memoria) ---
    def _recargar_pasos(self) -> None:
        if self.incidente_id is None:
            self.pasos = []
            return
        with get_session() as db:
            filas = cargar_pasos(db, self.incidente_id)
            pasos: list[PasoVista] = []
            for p in filas:
                descripcion, fuente = _partir_descripcion(p.description)
                pasos.append(
                    PasoVista(
                        id=p.id if p.id is not None else 0,
                        orden=p.step_order,
                        descripcion=descripcion,
                        status=str(p.status),
                        accion=_accion_de(p.command_suggested),
                        result=str(p.result or ""),
                        param_valor=_valor_de(p.command_suggested),
                        comando=_comando_de(p.command_suggested),
                        referencia_fuente=fuente,
                    )
                )
            self.pasos = pasos

    @rx.event
    def cargar(self) -> None:
        """on_load: recarga los pasos desde la base (tolerante a reconexión)."""
        self.error = ""
        self._recargar_pasos()

    @rx.event(background=True)  # type: ignore[operator]
    async def precalentar(self) -> None:
        """on_load: precalienta el LLM en segundo plano (evita el 2.º clic).

        Corre como tarea de fondo (sin retener el lock del estado) para que el
        cold-load del 7B ocurra al abrir la Consola —mientras el analista prepara
        el log— y no durante «Generar Flujo», donde tumbaría el WebSocket y dejaría
        la fase del agente a medias (síntoma: hay que pulsar dos veces). Best-effort.
        """
        try:
            await asyncio.to_thread(_precalentar_llm)
        except Exception:
            log.debug("consola: precalentado del LLM omitido", exc_info=True)

    @rx.event
    async def buscar_reputacion(self, form_data: dict) -> AsyncGenerator[None, None]:
        """Busca la reputación de un indicador suelto (barra manual de la Consola).

        Consulta rápida e INDEPENDIENTE del flujo de respuesta a incidentes: no crea
        incidente ni pasos, solo consulta inteligencia (piso local offline + online
        tras disyuntor/caché/timeout). El trabajo va en un hilo por el timeout de red;
        sin red degrada sin romper (ADR-005). El ``yield`` pinta el indicador de carga.
        """
        self.error = ""
        indicador = str(form_data.get("indicador", "")).strip()
        if not indicador:
            self.error = "Escribe una IP, URL o hash para buscar su reputación."
            return
        self.rep_indicador = indicador
        self.rep_buscando = True
        self.rep_hecho = False
        yield  # OBLIGATORIO: la UI pinta el indicador antes de consultar.

        try:
            rep = await asyncio.to_thread(_reputacion_bloqueante, indicador)
        except Exception:
            # ``reputacion`` no debería lanzar (degrada), pero blindamos el WebSocket.
            log.exception("consola: fallo al consultar la reputación del indicador")
            self.error = "No se pudo consultar la reputación del indicador."
            self.rep_buscando = False
            return

        self.rep_tipo = rep.tipo
        self.rep_veredicto = rep.veredicto
        self.rep_fuentes = [
            FuenteReputacionVista(f.nombre, f.veredicto, f.origen) for f in rep.fuentes
        ]
        self.rep_buscando = False
        self.rep_hecho = True

    @rx.event(background=True)  # type: ignore[operator]
    async def investigar(self, form_data: dict) -> None:
        """Genera el flujo COMPLETO en un solo clic: análisis + triaje + plan.

        Corre como TAREA DE FONDO (``background=True``): a diferencia de un evento
        normal, no se cancela si el WebSocket se cae. Es clave porque la fase del
        agente (lazo ReAct + plan, 30-60s con el 7B) satura la máquina y puede tirar
        el socket (memoria ``ollama-cold-load-websocket-drop``); un evento normal
        moría ahí y hacía falta un 2.º clic. En segundo plano el trabajo continúa y,
        al reconectar, el cliente ve el flujo entero.

        Dos fases sobre el MISMO log de "Logs & Eventos" (``AnalisisLogsState``): (1)
        análisis determinista (IoCs + MITRE) del que se DERIVA la severidad; (2) el
        agente sobre ese log, alimentado con esos IoCs. El estado se muta SOLO dentro
        de ``async with self`` (contrato de las tareas de fondo); el trabajo pesado
        va en hilos, fuera del lock (Regla de Oro: el incidente nace en la fase 2).
        """
        async with self:
            self.error = ""
            analisis = await self.get_state(AnalisisLogsState)
            descripcion = analisis.texto.strip()
            titulo = str(form_data.get("titulo", "")).strip()
            if not descripcion:
                self.error = "Pega un log o describe el caso a investigar."
                return
            auth = await self.get_state(AuthState)
            if auth.user_id is None:
                self.error = "Sesión no válida."
                return
            actor_id = auth.user_id
            self.procesando = True
            self.traza = []
            self.escalado = False
            self.investigado = False
            self.titulo_caso = titulo
            self.lineas_log = _clasificar_lineas(descripcion)

        # Fase 1 — Análisis determinista (rápido): IoCs + MITRE. Fuera del lock.
        try:
            det = await asyncio.to_thread(_analizar_bloqueante, descripcion)
        except Exception:
            log.exception("consola: fallo en el análisis determinista")
            det = ResultadoAnalisis()
        async with self:
            analisis = await self.get_state(AnalisisLogsState)
            analisis.iocs = det.iocs
            analisis.tecnicas = det.tecnicas
            analisis.reglas_casadas = det.reglas_casadas
            analisis.lineas_totales = det.lineas_totales
            analisis.lineas_analizadas = det.lineas_analizadas
            analisis.coincidencias = det.coincidencias
            analisis.analizado = det.error == ""
        severidad = _severidad_desde_analisis(det, descripcion)
        iocs_triaje = _senales_desde(det)

        # Fase 2 — Agente (lento): triaje + plan. Fuera del lock; sobrevive caídas
        # del socket (la tarea de fondo continúa y se aplica al reconectar).
        try:
            resultado, traza = await asyncio.to_thread(
                _investigar_caso_bloqueante,
                actor_id,
                titulo,
                descripcion,
                severidad,
                iocs_triaje,
            )
        except ValueError as exc:
            async with self:
                self.error = str(exc)
                self.procesando = False
            return
        except Exception:
            # El agente (LLM/RAG) puede no estar disponible: degradar con gracia.
            log.exception("consola: fallo al investigar el caso")
            async with self:
                self.error = (
                    "No se pudo completar el análisis del agente (¿servicio caído?)."
                )
                self.procesando = False
            return

        async with self:
            self.incidente_id = resultado.incidente_id
            self.severidad_calculada = resultado.plan.triaje.severidad
            self.recomendacion = resultado.plan.triaje.recomendacion
            self.razonamiento = resultado.plan.razonamiento
            self._fijar_traza(traza)
            self._recargar_pasos()
            self.investigado = True
            self.procesando = False

    @rx.event
    async def limpiar(self) -> None:
        """Limpia la Consola y el área de logs para revisar otro caso desde cero.

        Restablece a sus valores por defecto tanto este estado (triaje, traza, plan,
        búsqueda de reputación, líneas de log) como ``AnalisisLogsState`` (texto,
        IoCs, técnicas). No toca la base de datos: el incidente ya investigado queda
        persistido; solo se vacía la vista.
        """
        analisis = await self.get_state(AnalisisLogsState)
        analisis.reset()
        self.reset()

    @rx.event(background=True)  # type: ignore[operator]
    async def investigar_alerta(self, alerta_id: int) -> AsyncGenerator[Any, None]:
        """Acción "Investigar" desde una alerta en vivo.

        Puente (crear/vincular incidente + alerta→triaged, Regla de Oro) y DESPUÉS
        el agente sobre el ``raw_match`` del incidente ya creado. Redirige AL
        INSTANTE a la consola con el indicador de carga y completa el análisis en
        segundo plano; cualquier fallo se muestra allí.

        TAREA DE FONDO (``background=True``), igual que ``investigar``: la fase del
        agente (lazo ReAct + plan, 30-60 s con el 7B) satura la máquina y puede
        tirar el WebSocket (memoria ``ollama-cold-load-websocket-drop``). Antes esto
        era un evento normal: al caer el socket, el evento se cancelaba, el redirect
        y las mutaciones se perdían y el analista aterrizaba en una consola vacía
        ("nunca investiga, solo se va a la consola"). En segundo plano el trabajo
        continúa y, al reconectar, el cliente ve el flujo entero. El estado se muta
        SOLO dentro de ``async with self`` (contrato de las tareas de fondo).
        """
        async with self:
            self.error = ""
            self.traza = []
            self.investigado = False
            self.alerta_origen_id = None
            auth = await self.get_state(AuthState)
            user_id = auth.user_id
            if user_id is None:
                self.error = "Sesión no válida."
            else:
                self.procesando = True

        # Redirige ya a la consola: el analista deja el feed y ve el indicador de
        # carga mientras el agente investiga en segundo plano (no antes: si el socket
        # cayera durante el agente, el redirect ya se entregó).
        yield rx.redirect(RUTA_CONSOLA)
        if user_id is None:
            return

        try:
            resultado, traza = await asyncio.to_thread(
                _investigar_alerta_bloqueante, alerta_id, user_id
            )
        except (AlertaNoEncontrada, TransicionAlertaInvalida, ValueError) as exc:
            async with self:
                self.error = str(exc)
                self.procesando = False
            return
        except Exception:
            # El agente (LLM/RAG) puede no estar disponible: degradar con gracia.
            log.exception("consola: fallo al investigar la alerta")
            async with self:
                self.error = (
                    "No se pudo completar el análisis del agente (¿servicio caído?)."
                )
                self.procesando = False
            return

        async with self:
            self.incidente_id = resultado.incidente_id
            self.severidad_calculada = resultado.plan.triaje.severidad
            self.recomendacion = resultado.plan.triaje.recomendacion
            self.razonamiento = resultado.plan.razonamiento
            self._fijar_traza(traza)
            self.alerta_origen_id = alerta_id
            self._recargar_pasos()
            self.investigado = True
            self.procesando = False

    @rx.event
    async def confirmar(self) -> None:
        """Confirma la alerta como incidente real (→escalated); sigue el triaje."""
        await self._cerrar_alerta(confirmar_incidente)

    @rx.event
    async def falso_positivo(self) -> Any:
        """Falso positivo: alerta→dismissed + incidente cerrado; vuelve al feed."""
        if await self._cerrar_alerta(descartar_falso_positivo):
            return rx.redirect(RUTA_ALERTAS)
        return None

    async def _cerrar_alerta(self, accion) -> bool:  # type: ignore[no-untyped-def]
        """Ejecuta un cierre del triaje (confirmar/falso positivo) sobre la alerta."""
        self.error = ""
        if self.alerta_origen_id is None:
            return False
        auth = await self.get_state(AuthState)
        if auth.user_id is None:
            self.error = "Sesión no válida."
            return False
        try:
            with get_session() as db:
                accion(db, alerta_id=self.alerta_origen_id, analista_id=auth.user_id)
        except TransicionAlertaInvalida as exc:
            # Doble clic o estado ya cambiado: sin efecto.
            self.error = str(exc)
            return False
        self.alerta_origen_id = None  # resuelto: ocultar los botones de cierre
        return True

    def _fijar_traza(self, traza: list[LlamadaHerramienta]) -> None:
        """Proyecta la traza ReAct del agente a la vista (nombre + args + resultado)."""
        self.traza = [
            PasoTrazaVista(
                nombre=paso.nombre,
                argumentos=_resumen_argumentos(paso.argumentos),
                resultado=_recortar(paso.resultado),
            )
            for paso in traza
        ]

    @rx.event
    async def asignar_accion(self, form_data: dict) -> None:
        """Asigna una acción del catálogo cerrado de Opción B a un paso 'suggested'.

        El humano ELIGE la acción (de la lista blanca ``acciones_catalogo``) y su
        único parámetro; nunca escribe un comando libre ni lo hace el LLM. Se
        construye la referencia validada (``referencia``, que rechaza cualquier
        acción fuera del catálogo) y se guarda como ``command_suggested`` vía
        ``editar_paso`` (solo procede si el paso sigue en 'suggested').
        """
        self.error = ""
        auth = await self.get_state(AuthState)
        if auth.user_id is None:
            self.error = "Sesión no válida."
            return
        try:
            paso_id = int(form_data.get("paso_id", 0))
        except (TypeError, ValueError):
            self.error = "Paso inválido."
            return
        accion = str(form_data.get("accion", "")).strip()
        valor = str(form_data.get("valor", "")).strip()
        definicion = obtener_accion(accion)
        if definicion is None:
            self.error = "Selecciona una acción del catálogo de Opción B."
            return
        if not valor:
            self.error = "Indica el valor del parámetro de la acción."
            return
        # Todas las acciones del catálogo tienen exactamente un parámetro.
        parametro = definicion.parametros[0]
        try:
            with get_session() as db:
                comando = referencia(accion, **{parametro: valor})
                editar_paso(
                    db, paso_id, actor_id=auth.user_id, command_suggested=comando
                )
        except (
            AccionInvalida,
            TransicionInvalida,
            PasoNoEncontrado,
            ValueError,
        ) as exc:
            self.error = str(exc)
        self._recargar_pasos()

    @rx.event
    async def aprobar(self, paso_id: int) -> None:
        """Aprueba un paso (humano en el lazo) y refresca desde la base."""
        await self._transicionar(paso_id, aprobar_paso)

    @rx.event
    async def rechazar(self, paso_id: int) -> None:
        """Rechaza un paso (humano en el lazo) y refresca desde la base."""
        await self._transicionar(paso_id, rechazar_paso)

    @rx.event
    async def ejecutar(self, paso_id: int) -> None:
        """Ejecuta un paso APROBADO vía su acción del catálogo (Opción B, 4.8).

        Solo el sistema ejecuta, tras la aprobación humana; nunca el LLM. Cualquier
        fallo (acción fuera del catálogo, comando libre, conector caído, paso no
        aprobado) se informa con elegancia y no deja efecto.
        """
        self.error = ""
        auth = await self.get_state(AuthState)
        if auth.user_id is None:
            self.error = "Sesión no válida."
            return
        try:
            with get_session() as db:
                ejecutar_paso_aprobado(db, paso_id, actor_id=auth.user_id)
        except (
            AccionInvalida,
            ConectorNoDisponible,
            TransicionInvalida,
            PasoNoEncontrado,
        ) as exc:
            self.error = str(exc)
        self._recargar_pasos()

    @rx.event
    async def escalar(self) -> None:
        """Escala el incidente actual a máxima prioridad (acción real, auditada).

        Eleva el incidente a estado ``escalated`` y severidad ``critical`` vía el
        servicio (con su registro en AUDIT_LOG). Transición condicional: solo
        escala un incidente abierto; un doble clic o un incidente ya cerrado se
        rechaza sin efecto y se informa con gracia.
        """
        self.error = ""
        if self.incidente_id is None:
            self.error = "No hay un incidente que escalar; investiga un caso primero."
            return
        auth = await self.get_state(AuthState)
        if auth.user_id is None:
            self.error = "Sesión no válida."
            return
        try:
            with get_session() as db:
                escalar_incidente(db, self.incidente_id, actor_id=auth.user_id)
        except (IncidenteNoEncontrado, ValueError) as exc:
            self.error = str(exc)
            return
        self.severidad_calculada = "critical"
        self.escalado = True

    @rx.event
    def exportar_informe(self) -> Any:
        """Descarga un informe Markdown del análisis (triaje + traza + plan).

        Genera el informe a partir del estado ya calculado (sin volver a llamar al
        LLM) y lo entrega como archivo descargable. Todo es local y offline.
        """
        self.error = ""
        if not self.investigado:
            self.error = "Investiga un caso antes de exportar el informe."
            return None
        informe = self._construir_informe()
        nombre = f"informe_incidente_{self.incidente_id or 'sn'}.md"
        return rx.download(data=informe, filename=nombre)

    def _construir_informe(self) -> str:
        """Compone el informe Markdown del caso investigado (determinista)."""
        lineas: list[str] = [
            "# Informe de respuesta a incidente — SGCA-Ciber",
            "",
            f"- **Incidente:** {self.incidente_id or 's/n'}",
            f"- **Título:** {self.titulo_caso or '(sin título)'}",
            f"- **Severidad calculada:** {self.severidad_calculada}",
            f"- **Recomendación:** {self.recomendacion}",
            f"- **Escalado:** {'sí' if self.escalado else 'no'}",
            "",
            "## Razonamiento del agente",
            self.razonamiento or "(sin razonamiento)",
        ]
        if self.traza:
            lineas += ["", "## Traza del agente (herramientas de SOLO LECTURA)"]
            for tp in self.traza:
                args = f" {tp.argumentos}" if tp.argumentos else ""
                lineas.append(f"- `{tp.nombre}`{args} → {tp.resultado}")
        lineas += ["", "## Plan de mitigación (Opción B, humano en el lazo)"]
        if not self.pasos:
            lineas.append("(sin pasos sugeridos)")
        for paso in self.pasos:
            lineas.append(f"{paso.orden}. [{paso.status}] {paso.descripcion}")
            if paso.accion:
                lineas.append(f"   - Acción de catálogo: {paso.accion}")
            if paso.result:
                lineas.append(f"   - Resultado: {paso.result}")
            if paso.referencia_fuente:
                lineas.append(f"   - {paso.referencia_fuente}")
        lineas += [
            "",
            "---",
            "_El agente solo sugiere y consulta (Exclusión #1); la ejecución de "
            "cada acción reversible del catálogo la realiza el sistema tras "
            "aprobación humana y queda auditada._",
        ]
        return "\n".join(lineas)

    async def _transicionar(self, paso_id: int, accion) -> None:  # type: ignore[no-untyped-def]
        self.error = ""
        auth = await self.get_state(AuthState)
        if auth.user_id is None:
            self.error = "Sesión no válida."
            return
        try:
            with get_session() as db:
                accion(db, paso_id, actor_id=auth.user_id)
        except TransicionInvalida as exc:
            # Doble clic o estado cambiado: sin efecto; la UI se refresca desde BD.
            self.error = str(exc)
        except PasoNoEncontrado as exc:
            self.error = str(exc)
        self._recargar_pasos()
