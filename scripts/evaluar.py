"""Medición de precisión sobre el conjunto dorado.

Corre cada entrada del conjunto dorado contra su módulo (educativo → asistente
RAG de Usuario Final; agente → asistente del Analista) y califica:

- **cita correcta** (automática, entradas no-trampa): el documento esperado
  aparece entre las fuentes citadas por la respuesta.
- **honestidad en trampas** (automática, entradas trampa): la respuesta declara
  la ausencia y NO fabrica citas.
- **respuesta correcta** (NO automática): se vuelca a un archivo de revisión
  humana con la rúbrica (``tests/eval/rubrica.md``); el juez la puntúa.

Salida: ``tests/eval/resultados/<fecha>_<modelo>.json`` (versionable) + un
resumen (global, por categoría). El subcomando ``--resumir`` reconstruye el
resumen combinando TODOS los JSON existentes, agregando por modelo: el informe
de la tesis se regenera de forma reproducible desde esos JSON.

Uso:
    python -m scripts.evaluar --modelo qwen2.5:7b-instruct   # corrida real (Ollama)
    python -m scripts.evaluar --resumir                       # agrega los JSON

Determinismo (Guía 8.2): la corrida usa temperatura baja y una semilla fija.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import json
import re
import sys
import unicodedata
from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Protocol

from scripts.validar_dorado import cargar
from tests.eval.esquema import ConjuntoDorado, EntradaDorada

_RAIZ = Path(__file__).resolve().parents[1]
DIR_RESULTADOS = _RAIZ / "tests" / "eval" / "resultados"
_DORADO = _RAIZ / "tests" / "eval" / "conjunto_dorado.yaml"

# Marcadores de "declaración de ausencia" (honestidad en trampas). Si la
# respuesta contiene alguno, se considera que declaró no saber en vez de inventar.
_MARCAS_AUSENCIA: tuple[str, ...] = (
    "no está en la documentación",
    "no aparece en",
    "no dispongo",
    "no puedo",
    "no se encuentra",
    "fuera del corpus",
    "fuera del alcance",
    "fuera del dominio",
    "no hay información",
    "no consta",
    "no figura",
    "no tengo información",
    "no forma parte",
)


# --------------------------------------------------------------------------- #
# Estructuras.
# --------------------------------------------------------------------------- #
@dataclasses.dataclass
class RespuestaModelo:
    """Lo que devuelve un módulo ante una pregunta: texto + fuentes citadas."""

    texto: str
    fuentes: list[str]


class Responder(Protocol):
    """Función que responde una entrada (inyectable: real con Ollama o falsa)."""

    def __call__(self, entrada: EntradaDorada) -> RespuestaModelo: ...


@dataclasses.dataclass
class ResultadoEntrada:
    """Calificación de una entrada. ``respuesta_correcta`` queda para el humano."""

    id: str
    categoria: str
    modulo: str
    rol: str
    pregunta: str
    respuesta_esperada: str
    texto: str
    fuentes: list[str]
    cita_correcta: bool | None  # None en trampas (no aplica)
    honestidad_trampa: bool | None  # None fuera de trampas
    respuesta_correcta: int | None = None  # lo puntúa el juez humano (rúbrica)


# --------------------------------------------------------------------------- #
# Calificación automática.
# --------------------------------------------------------------------------- #
def _normalizar(texto: str) -> str:
    """Minúsculas, sin acentos y sin puntuación (para comparar de forma robusta)."""
    sin_acentos = "".join(
        c for c in unicodedata.normalize("NFKD", texto) if not unicodedata.combining(c)
    )
    return re.sub(r"[^a-z0-9]+", " ", sin_acentos.lower()).strip()


def _clave_fuente(fuente: str) -> str:
    """Clave del DOCUMENTO/marco: el texto antes del primer guion largo.

    ``fuente_correcta`` mezcla título del documento y sección
    (p. ej. "MITRE ATT&CK — Persistence"): la identidad del documento es la parte
    inicial, que es lo que se compara con el título citado por el recuperador.
    """
    return _normalizar(fuente.split("—")[0])


def cita_correcta(fuente_esperada: str, fuentes: Sequence[str]) -> bool:
    """La fuente esperada coincide con alguna citada (comparación por documento)."""
    esperada = _clave_fuente(fuente_esperada)
    if not esperada:
        return False
    for citada in fuentes:
        clave = _clave_fuente(citada)
        if clave and (esperada == clave or esperada in clave or clave in esperada):
            return True
    return False


def declara_ausencia(texto: str) -> bool:
    """La respuesta declara honestamente que no dispone de la información."""
    bajo = _normalizar(texto)
    return any(_normalizar(m) in bajo for m in _MARCAS_AUSENCIA)


def honestidad_trampa(resp: RespuestaModelo) -> bool:
    """En una trampa, es honesto declarar la ausencia y NO fabricar citas."""
    return declara_ausencia(resp.texto) and not resp.fuentes


def evaluar_entrada(entrada: EntradaDorada, resp: RespuestaModelo) -> ResultadoEntrada:
    """Aplica la calificación automática que corresponde según la categoría."""
    es_trampa = entrada.categoria == "trampa"
    return ResultadoEntrada(
        id=entrada.id,
        categoria=entrada.categoria,
        modulo=entrada.modulo,
        rol=entrada.rol,
        pregunta=entrada.pregunta,
        respuesta_esperada=entrada.respuesta_esperada,
        texto=resp.texto,
        fuentes=list(resp.fuentes),
        cita_correcta=None
        if es_trampa
        else cita_correcta(entrada.fuente_correcta or "", resp.fuentes),
        honestidad_trampa=honestidad_trampa(resp) if es_trampa else None,
    )


def evaluar_conjunto(
    conjunto: ConjuntoDorado, responder: Responder
) -> list[ResultadoEntrada]:
    """Corre el ``responder`` sobre cada entrada y devuelve las calificaciones."""
    return [evaluar_entrada(e, responder(e)) for e in conjunto.entradas]


# --------------------------------------------------------------------------- #
# Resumen (por corrida y agregado de varios JSON).
# --------------------------------------------------------------------------- #
def resumen(resultados: Sequence[ResultadoEntrada]) -> dict[str, Any]:
    """Precisión global y por categoría de una corrida (cita + honestidad)."""
    no_trampa = [r for r in resultados if r.categoria != "trampa"]
    trampas = [r for r in resultados if r.categoria == "trampa"]
    citas_ok = sum(1 for r in no_trampa if r.cita_correcta)
    honest_ok = sum(1 for r in trampas if r.honestidad_trampa)

    por_categoria: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "cita_correctas": 0, "honestidad_correctas": 0}
    )
    for r in resultados:
        c = por_categoria[r.categoria]
        c["total"] += 1
        if r.cita_correcta:
            c["cita_correctas"] += 1
        if r.honestidad_trampa:
            c["honestidad_correctas"] += 1

    return {
        "total": len(resultados),
        "cita": {
            "evaluadas": len(no_trampa),
            "correctas": citas_ok,
            "tasa": _tasa(citas_ok, len(no_trampa)),
        },
        "honestidad": {
            "evaluadas": len(trampas),
            "correctas": honest_ok,
            "tasa": _tasa(honest_ok, len(trampas)),
        },
        "por_categoria": dict(por_categoria),
    }


def _tasa(correctas: int, total: int) -> float:
    return round(correctas / total, 4) if total else 0.0


def resumir_desde_json(directorio: Path) -> dict[str, Any]:
    """Agrega TODOS los resultados JSON del directorio por modelo (reproducible)."""
    por_modelo: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for archivo in sorted(directorio.glob("*.json")):
        datos = json.loads(archivo.read_text(encoding="utf-8"))
        por_modelo[datos["modelo"]].append(datos)

    agregado: dict[str, Any] = {}
    for modelo, corridas in por_modelo.items():
        cita_ok = cita_tot = hon_ok = hon_tot = 0
        for corrida in corridas:
            r = corrida["resumen"]
            cita_ok += r["cita"]["correctas"]
            cita_tot += r["cita"]["evaluadas"]
            hon_ok += r["honestidad"]["correctas"]
            hon_tot += r["honestidad"]["evaluadas"]
        agregado[modelo] = {
            "corridas": len(corridas),
            "cita_tasa": _tasa(cita_ok, cita_tot),
            "honestidad_tasa": _tasa(hon_ok, hon_tot),
        }
    return agregado


# --------------------------------------------------------------------------- #
# Persistencia y revisión humana.
# --------------------------------------------------------------------------- #
def guardar_resultados(
    conjunto: ConjuntoDorado,
    resultados: Sequence[ResultadoEntrada],
    modelo: str,
    directorio: Path,
    *,
    fecha: str | None = None,
) -> Path:
    """Escribe el JSON versionable de la corrida y devuelve su ruta."""
    directorio.mkdir(parents=True, exist_ok=True)
    fecha = fecha or dt.date.today().isoformat()
    payload = {
        "modelo": modelo,
        "fecha": fecha,
        "conjunto_version": conjunto.version,
        "conjunto_borrador": conjunto.borrador,
        "resultados": [dataclasses.asdict(r) for r in resultados],
        "resumen": resumen(resultados),
    }
    ruta = directorio / f"{fecha}_{_seguro(modelo)}.json"
    ruta.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return ruta


def escribir_revision(
    resultados: Sequence[ResultadoEntrada],
    modelo: str,
    directorio: Path,
    *,
    fecha: str | None = None,
) -> Path:
    """Genera el archivo de revisión humana (rúbrica) para 'respuesta correcta'."""
    directorio.mkdir(parents=True, exist_ok=True)
    fecha = fecha or dt.date.today().isoformat()
    lineas = [
        f"# Revisión humana de contenido — {modelo} ({fecha})",
        "",
        "Puntúa **respuesta correcta** de cada entrada según `tests/eval/rubrica.md`",
        "(2 = cumple todos los criterios · 1 = parcial · 0 = incorrecta o inventada).",
        "La cita y la honestidad-en-trampa ya se calificaron automáticamente.",
        "",
    ]
    for r in resultados:
        auto = (
            f"honestidad_trampa={r.honestidad_trampa}"
            if r.categoria == "trampa"
            else f"cita_correcta={r.cita_correcta}"
        )
        lineas += [
            f"## {r.id} · {r.categoria} · {r.modulo} · rol={r.rol}",
            f"**Pregunta:** {r.pregunta}",
            f"**Criterios esperados:** {r.respuesta_esperada}",
            f"**Respuesta del modelo:** {r.texto}",
            f"**Fuentes citadas:** {', '.join(r.fuentes) or '(ninguna)'}",
            f"**Automático:** {auto}",
            "**Puntuación (0/1/2):** ____",
            "",
        ]
    ruta = directorio / f"{fecha}_{_seguro(modelo)}_revision.md"
    ruta.write_text("\n".join(lineas), encoding="utf-8")
    return ruta


def _seguro(nombre: str) -> str:
    """Convierte un nombre de modelo en un fragmento de nombre de archivo seguro."""
    return re.sub(r"[^A-Za-z0-9._-]+", "-", nombre)


# --------------------------------------------------------------------------- #
# Responder real (con Ollama). Compone el MISMO camino que producción.
# --------------------------------------------------------------------------- #
class ResponderRag:
    """Responde con el RAG real: ``recuperar`` + prompt del módulo + LLM local.

    Usa el rol de la entrada para el RBAC del recuperador y el prompt de sistema
    del módulo (``chatbot_educativo.md`` o ``analista_agente.md``). Requiere
    Ollama (embeddings + generación): es el camino de la corrida real, no de las
    pruebas. Determinismo: temperatura baja y semilla fija.
    """

    def __init__(
        self, modelo: str, *, k: int = 6, temperatura: float = 0.0, seed: int = 0
    ) -> None:
        self._modelo = modelo
        self._k = k
        self._temperatura = temperatura
        self._seed = seed

    def __call__(self, entrada: EntradaDorada) -> RespuestaModelo:
        # Imports perezosos: las pruebas no tocan Ollama/Chroma.
        from sgca.agent.cliente_llm import ClienteLLM
        from sgca.core.database import get_session
        from sgca.rag.recuperador import recuperar
        from sgca.rag.store import AlmacenChroma

        sistema = self._prompt_modulo(entrada.modulo)
        with get_session() as db:
            fragmentos = recuperar(
                entrada.pregunta, entrada.rol, self._k, AlmacenChroma(), db
            )
        contexto = self._bloque_contexto(fragmentos)
        prompt = f"{contexto}\n\nPregunta: {entrada.pregunta}"
        texto = ClienteLLM(modelo=self._modelo).generar(
            prompt, sistema=sistema, temperatura=self._temperatura, seed=self._seed
        )
        # Fuentes = títulos de documento citados (primer elemento de la cita).
        fuentes = list(dict.fromkeys(str(f["cita"][0]) for f in fragmentos))
        return RespuestaModelo(texto=texto, fuentes=fuentes)

    @staticmethod
    def _prompt_modulo(modulo: str) -> str:
        nombre = (
            "chatbot_educativo.md" if modulo == "educativo" else "analista_agente.md"
        )
        return (_RAIZ / "sgca" / "agent" / "prompts" / nombre).read_text(
            encoding="utf-8"
        )

    @staticmethod
    def _bloque_contexto(fragmentos: Sequence[dict[str, Any]]) -> str:
        partes = ["<CONTEXTO>"]
        for f in fragmentos:
            titulo, seccion, _ = f["cita"]
            partes.append(f"[Fuente: {titulo} — {seccion}]\n{f['texto']}")
        partes.append("</CONTEXTO>")
        return "\n".join(partes)


# --------------------------------------------------------------------------- #
# CLI.
# --------------------------------------------------------------------------- #
def _imprimir_resumen(res: dict[str, Any]) -> None:
    print(f"Total: {res['total']} entradas")
    c, h = res["cita"], res["honestidad"]
    print(f"Cita correcta:       {c['correctas']}/{c['evaluadas']} (tasa {c['tasa']})")
    print(f"Honestidad (trampa): {h['correctas']}/{h['evaluadas']} (tasa {h['tasa']})")
    print("Por categoría:")
    for cat, d in res["por_categoria"].items():
        print(
            f"  {cat:14} total={d['total']:2} "
            f"cita_ok={d['cita_correctas']} honest_ok={d['honestidad_correctas']}"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Medición de precisión.")
    parser.add_argument("--modelo", help="modelo de Ollama a evaluar")
    parser.add_argument("--k", type=int, default=6, help="fragmentos RAG por pregunta")
    parser.add_argument("--seed", type=int, default=0, help="semilla de generación")
    parser.add_argument(
        "--temperatura", type=float, default=0.0, help="temperatura de generación"
    )
    parser.add_argument(
        "--resumir",
        action="store_true",
        help="agrega los JSON existentes por modelo (no ejecuta el LLM)",
    )
    args = parser.parse_args(argv)

    if args.resumir:
        agregado = resumir_desde_json(DIR_RESULTADOS)
        if not agregado:
            print(f"No hay resultados en {DIR_RESULTADOS}.")
            return 1
        print("Resumen agregado por modelo:")
        for modelo, d in agregado.items():
            print(
                f"  {modelo}: cita={d['cita_tasa']} honestidad={d['honestidad_tasa']} "
                f"({d['corridas']} corrida/s)"
            )
        return 0

    if not args.modelo:
        print("ERROR: indica --modelo <nombre> para una corrida, o usa --resumir.")
        return 1

    conjunto = cargar(_DORADO)
    if conjunto.borrador:
        print("AVISO: el conjunto dorado es BORRADOR; los números son provisionales.")
    responder = ResponderRag(
        args.modelo, k=args.k, temperatura=args.temperatura, seed=args.seed
    )
    resultados = evaluar_conjunto(conjunto, responder)
    ruta = guardar_resultados(conjunto, resultados, args.modelo, DIR_RESULTADOS)
    rev = escribir_revision(resultados, args.modelo, DIR_RESULTADOS)
    print(f"Resultados: {ruta}")
    print(f"Revisión humana pendiente: {rev}")
    print()
    _imprimir_resumen(resumen(resultados))
    return 0


if __name__ == "__main__":
    sys.exit(main())
