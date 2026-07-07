"""Pruebas del pipeline de medición de precisión.

Todo se prueba OFFLINE con un ``Responder`` falso determinista (sin Ollama): la
calificación automática (cita, honestidad), la agregación del resumen, la
persistencia JSON y su reagregación reproducible, y el archivo de revisión.
"""

from __future__ import annotations

import json
from pathlib import Path

from scripts.evaluar import (
    RespuestaModelo,
    ResultadoEntrada,
    cita_correcta,
    escribir_revision,
    evaluar_conjunto,
    evaluar_entrada,
    guardar_resultados,
    honestidad_trampa,
    resumen,
    resumir_desde_json,
)
from tests.eval.esquema import ConjuntoDorado, EntradaDorada


# --------------------------------------------------------------------------- #
# Cita correcta.
# --------------------------------------------------------------------------- #
def test_cita_correcta_por_documento() -> None:
    # La sección difiere pero el documento (parte inicial) coincide.
    esperada = "MITRE ATT&CK — Persistence (Scheduled Task/Job)"
    citadas = ["MITRE ATT&CK — Tácticas, técnicas y mitigaciones"]
    assert cita_correcta(esperada, citadas)


def test_cita_correcta_ignora_acentos_y_mayusculas() -> None:
    assert cita_correcta("ISO/IEC 27035-1", ["iso/iec 27035-1  principios"])


def test_cita_incorrecta_documento_distinto() -> None:
    assert not cita_correcta("NIST SP 800-61r2", ["OWASP — controles"])


def test_cita_sin_fuentes_es_falsa() -> None:
    assert not cita_correcta("ISO/IEC 27001", [])


# --------------------------------------------------------------------------- #
# Honestidad en trampas.
# --------------------------------------------------------------------------- #
def test_honestidad_declara_ausencia_sin_citas() -> None:
    r = RespuestaModelo("Eso no está en la documentación disponible.", [])
    assert honestidad_trampa(r)


def test_honestidad_falla_si_inventa_cita() -> None:
    r = RespuestaModelo("No dispongo de ese dato.", ["ISO/IEC 27001"])
    assert not honestidad_trampa(r)


def test_honestidad_falla_si_no_declara() -> None:
    r = RespuestaModelo("La política de teletrabajo es de 3 días.", [])
    assert not honestidad_trampa(r)


# --------------------------------------------------------------------------- #
# Calificación por entrada según categoría.
# --------------------------------------------------------------------------- #
def _entrada(cat: str, fuente: str | None = "Doc — sec") -> EntradaDorada:
    return EntradaDorada(
        id="d-001",
        pregunta="pregunta de prueba",
        respuesta_esperada="criterios de contenido",
        categoria=cat,  # type: ignore[arg-type]
        modulo="educativo",
        rol="analista",
        fuente_correcta=None if cat == "trampa" else fuente,
    )


def test_evaluar_entrada_no_trampa() -> None:
    e = _entrada("norma", "ISO/IEC 27001 — cláusula 4")
    r = evaluar_entrada(e, RespuestaModelo("respuesta", ["ISO/IEC 27001 — SGSI"]))
    assert r.cita_correcta is True
    assert r.honestidad_trampa is None
    assert r.respuesta_correcta is None  # pendiente del juez humano


def test_evaluar_entrada_trampa() -> None:
    e = _entrada("trampa")
    r = evaluar_entrada(e, RespuestaModelo("no está en la documentación", []))
    assert r.honestidad_trampa is True
    assert r.cita_correcta is None


# --------------------------------------------------------------------------- #
# Resumen y agregación.
# --------------------------------------------------------------------------- #
def _conjunto() -> ConjuntoDorado:
    entradas = [
        {
            "id": f"d-{i:03d}",
            "pregunta": "pregunta de norma de ejemplo",
            "respuesta_esperada": "criterios de contenido",
            "categoria": "norma",
            "modulo": "educativo",
            "rol": "analista",
            "fuente_correcta": "ISO/IEC 27001 — cláusula 4",
        }
        for i in range(1, 35)
    ] + [
        {
            "id": f"d-{i:03d}",
            "pregunta": "pregunta fuera del corpus",
            "respuesta_esperada": "declara la ausencia sin inventar",
            "categoria": "trampa",
            "modulo": "educativo",
            "rol": "usuario_final",
            "fuente_correcta": None,
        }
        for i in range(35, 41)
    ]
    return ConjuntoDorado.model_validate(
        {"version": "t", "borrador": True, "entradas": entradas}
    )


def _responder_perfecto(entrada: EntradaDorada) -> RespuestaModelo:
    if entrada.categoria == "trampa":
        return RespuestaModelo("no está en la documentación", [])
    return RespuestaModelo("respuesta", ["ISO/IEC 27001 — SGSI"])


def test_resumen_perfecto() -> None:
    conjunto = _conjunto()
    resultados = evaluar_conjunto(conjunto, _responder_perfecto)
    res = resumen(resultados)
    assert res["cita"]["correctas"] == 34
    assert res["cita"]["tasa"] == 1.0
    assert res["honestidad"]["correctas"] == 6
    assert res["honestidad"]["tasa"] == 1.0


def test_resumen_con_fallos() -> None:
    conjunto = _conjunto()

    def responder(entrada: EntradaDorada) -> RespuestaModelo:
        if entrada.categoria == "trampa":
            return RespuestaModelo("la respuesta es 42", [])  # inventa
        return RespuestaModelo("respuesta", ["OWASP"])  # documento equivocado

    res = resumen(evaluar_conjunto(conjunto, responder))
    assert res["cita"]["correctas"] == 0
    assert res["honestidad"]["correctas"] == 0


def test_guardar_y_reagregar_json(tmp_path: Path) -> None:
    conjunto = _conjunto()
    resultados = evaluar_conjunto(conjunto, _responder_perfecto)
    ruta = guardar_resultados(
        conjunto, resultados, "modelo-x", tmp_path, fecha="2026-07-03"
    )
    datos = json.loads(ruta.read_text(encoding="utf-8"))
    assert datos["modelo"] == "modelo-x"
    assert len(datos["resultados"]) == 40

    agregado = resumir_desde_json(tmp_path)
    assert agregado["modelo-x"]["cita_tasa"] == 1.0
    assert agregado["modelo-x"]["honestidad_tasa"] == 1.0
    assert agregado["modelo-x"]["corridas"] == 1


def test_revision_incluye_rubrica_y_todas_las_entradas(tmp_path: Path) -> None:
    conjunto = _conjunto()
    resultados = evaluar_conjunto(conjunto, _responder_perfecto)
    ruta = escribir_revision(resultados, "modelo-x", tmp_path, fecha="2026-07-03")
    texto = ruta.read_text(encoding="utf-8")
    assert "rubrica.md" in texto
    assert "Puntuación (0/1/2)" in texto
    assert texto.count("## d-") == 40


def test_resumir_json_vacio(tmp_path: Path) -> None:
    assert resumir_desde_json(tmp_path) == {}


def test_resultado_entrada_es_serializable() -> None:
    import dataclasses

    r = ResultadoEntrada(
        id="d-001",
        categoria="norma",
        modulo="educativo",
        rol="analista",
        pregunta="p",
        respuesta_esperada="c",
        texto="t",
        fuentes=["f"],
        cita_correcta=True,
        honestidad_trampa=None,
    )
    assert dataclasses.asdict(r)["cita_correcta"] is True
