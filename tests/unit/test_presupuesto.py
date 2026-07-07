"""Pruebas del presupuesto de contexto y la guarda de truncado.

Cubre la aritmética del presupuesto, la prueba canaria de truncado (un dato
clave + relleno enorme que excede num_ctx), la integración en el recuperador y
que el cliente LLM fuerza ``num_ctx`` en cada llamada a Ollama.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlmodel import Session

from sgca.agent.cliente_llm import ClienteLLM
from sgca.core.database import crear_engine, crear_esquema
from sgca.rag.presupuesto import PresupuestoContexto
from sgca.rag.recuperador import recuperar


# Contador de tokens determinista para las pruebas: 1 token por palabra.
# (El real aproxima palabras × 1.4; aquí no nos importa el factor, sino la regla.)
def _palabras(texto: str) -> int:
    return len(texto.split())


# --- Aritmética del presupuesto ---


def test_presupuesto_fragmentos_es_lo_que_sobra() -> None:
    p = PresupuestoContexto(1000, 100, 200, 300, contador=_palabras)
    assert p.presupuesto_fragmentos == 400


def test_reservas_que_no_dejan_espacio_lanzan_error() -> None:
    with pytest.raises(ValueError, match="no dejan presupuesto"):
        PresupuestoContexto(500, 200, 200, 200, contador=_palabras)


def test_num_ctx_no_positivo_lanza_error() -> None:
    with pytest.raises(ValueError, match="num_ctx"):
        PresupuestoContexto(0, 0, 0, 0, contador=_palabras)


def test_max_fragmentos_divide_el_presupuesto() -> None:
    p = PresupuestoContexto(1000, 100, 200, 300, contador=_palabras)  # 400 libres
    assert p.max_fragmentos(100) == 4
    assert p.max_fragmentos(150) == 2  # 400 // 150
    with pytest.raises(ValueError):
        p.max_fragmentos(0)


def test_ajustar_recorta_por_fragmentos_completos() -> None:
    p = PresupuestoContexto(1000, 100, 200, 300, contador=_palabras)  # 400 libres
    fragmentos = [
        "uno " * 150,  # 150 tokens  (acumulado 150)
        "dos " * 150,  # 150 tokens  (acumulado 300)
        "tres " * 150,  # 150 -> 450 > 400: NO cabe
        "cuatro " * 10,  # aunque cabría suelto, ya se cortó: excluido
    ]
    incluidos, excluidos = p.ajustar(fragmentos, tamano=_palabras)
    assert incluidos == fragmentos[:2]
    assert excluidos == fragmentos[2:]
    # Invariante estricto: los incluidos jamás superan el presupuesto.
    assert sum(_palabras(f) for f in incluidos) <= p.presupuesto_fragmentos


# --- Tests independientes exigidos por la guía ---


def test_aritmetica_presupuesto_independiente() -> None:
    """Aritmética pura del presupuesto, sin Ollama ni ChromaDB.

    Valores fijos y conocidos: num_ctx=1000 con tres reservas de 100 dejan
    exactamente 700 para fragmentos; 700 // 350 = 2; reservas que superan
    num_ctx lanzan ValueError.
    """
    p = PresupuestoContexto(1000, 100, 100, 100, contador=_palabras)
    assert p.presupuesto_fragmentos == 700  # 1000 - 100 - 100 - 100
    assert p.max_fragmentos(350) == 2  # 700 // 350

    with pytest.raises(ValueError):
        PresupuestoContexto(1000, 500, 400, 300, contador=_palabras)  # suma 1200 > 1000


def test_recorte_nunca_parte_fragmentos() -> None:
    """``ajustar`` recorta por fragmentos completos, sin perder ni duplicar.

    5 fragmentos de 200 tokens y un presupuesto de 600 (solo caben 3). Verifica
    que (a) los incluidos son los objetos originales completos, (b) incluidos +
    excluidos == total, (c) cada incluido cabía en el presupuesto restante en el
    momento de su inclusión. Sin Ollama ni ChromaDB.
    """
    fragmentos = [f"frag{i} " + ("tok " * 199) for i in range(5)]  # 200 tokens c/u
    p = PresupuestoContexto(1000, 100, 100, 200, contador=_palabras)  # 600 libres
    assert p.presupuesto_fragmentos == 600  # solo caben 3 de 200

    incluidos, excluidos = p.ajustar(fragmentos, tamano=_palabras)

    # Solo caben 3 (3 * 200 = 600; el 4.º desbordaría).
    assert len(incluidos) == 3

    # (a) Cada incluido es un objeto original COMPLETO (nunca un corte).
    for frag in incluidos:
        assert frag in fragmentos
        assert _palabras(frag) == 200  # intacto, no partido a la mitad

    # (b) No se pierde ni se duplica ninguno.
    assert len(incluidos) + len(excluidos) == len(fragmentos)
    assert incluidos + excluidos == fragmentos  # mismos objetos, mismo orden

    # (c) Cada incluido cabía en el presupuesto restante en su momento.
    restante = p.presupuesto_fragmentos
    for frag in incluidos:
        tam = _palabras(frag)
        assert tam <= restante
        restante -= tam
    assert restante >= 0


# --- Prueba canaria de truncado ---


def test_canaria_dato_clave_sobrevive_al_relleno() -> None:
    """El dato clave va primero; un relleno enorme excede num_ctx.

    La guarda debe recortar el exceso ANTES de enviar, conservando el dato clave
    y garantizando que la suma total (sistema + historial + incluidos +
    respuesta) nunca supera num_ctx: el modelo jamás trunca en silencio.
    """
    num_ctx, r_sis, r_hist, r_resp = 1000, 100, 100, 300  # 500 libres
    p = PresupuestoContexto(num_ctx, r_sis, r_hist, r_resp, contador=_palabras)

    dato_clave = "La clave del incidente es ROJO-7."  # ~6 tokens
    relleno = "relleno " * 5000  # 5000 tokens: revienta cualquier ventana
    fragmentos = [dato_clave, relleno]

    incluidos, excluidos = p.ajustar(fragmentos, tamano=_palabras)

    # El dato clave sobrevive; el relleno gigante se excluye entero.
    assert dato_clave in incluidos
    assert relleno in excluidos
    # La regla estricta del prompt completo se respeta.
    tokens_incluidos = sum(_palabras(f) for f in incluidos)
    assert r_sis + r_hist + tokens_incluidos + r_resp <= num_ctx


def test_canaria_fragmento_unico_gigante_no_se_envia() -> None:
    """Si hasta el primer fragmento excede el presupuesto, no se envía nada
    (seguro: vale más una respuesta sin contexto que un prompt truncado)."""
    p = PresupuestoContexto(1000, 100, 100, 300, contador=_palabras)  # 500 libres
    gigante = "x " * 5000
    incluidos, excluidos = p.ajustar([gigante], tamano=_palabras)
    assert incluidos == []
    assert excluidos == [gigante]


# --- Integración en el recuperador ---


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "presupuesto.db")
    crear_esquema(eng)
    with Session(eng) as s:
        yield s


class AlmacenFijo:
    """Doble de almacén que devuelve fragmentos prefijados."""

    def __init__(self, fragmentos: list[dict[str, Any]]) -> None:
        self._fragmentos = fragmentos

    def insertar(self, *a: Any, **k: Any) -> None:  # pragma: no cover
        raise AssertionError("no usado")

    def consultar(self, *a: Any, **k: Any) -> list[dict[str, Any]]:
        return self._fragmentos

    def eliminar_documento(self, doc_id: str) -> None:  # pragma: no cover
        raise AssertionError("no usado")


def _frag(idx: int, texto: str) -> dict[str, Any]:
    return {
        "id": f"1#{idx}",
        "documento": texto,
        "metadatos": {"doc_id": "1", "seccion": "1", "indice_fragmento": idx},
        "distancia": 0.1 * idx,
    }


def test_recuperar_aplica_presupuesto(session: Session) -> None:
    almacen = AlmacenFijo(
        [
            _frag(0, "clave " * 100),  # 100 tokens
            _frag(1, "relleno " * 100),  # 100 tokens (acumulado 200)
            _frag(2, "sobra " * 100),  # 300 > 250: excluido
        ]
    )
    # 250 tokens libres -> caben los dos primeros, no el tercero.
    presupuesto = PresupuestoContexto(1000, 250, 200, 300, contador=_palabras)

    resultados = recuperar(
        "consulta",
        "Administrador",
        5,
        almacen,  # type: ignore[arg-type]
        session,
        presupuesto=presupuesto,
        vectorizar_fn=lambda textos: [[0.1] for _ in textos],
    )

    assert len(resultados) == 2
    assert [r["metadatos"]["indice_fragmento"] for r in resultados] == [0, 1]


def test_recuperar_sin_presupuesto_devuelve_todo(session: Session) -> None:
    almacen = AlmacenFijo([_frag(0, "a " * 9999), _frag(1, "b " * 9999)])
    resultados = recuperar(
        "consulta",
        "Administrador",
        5,
        almacen,  # type: ignore[arg-type]
        session,
        vectorizar_fn=lambda textos: [[0.1] for _ in textos],
    )
    assert len(resultados) == 2  # sin guarda, no se recorta


# --- Cliente LLM: num_ctx explícito en cada llamada ---


class ClienteChatEspia:
    """Captura los kwargs de cada llamada a chat y devuelve una respuesta fija."""

    def __init__(self) -> None:
        self.llamadas: list[dict[str, Any]] = []

    def chat(self, **kwargs: Any) -> Any:
        self.llamadas.append(kwargs)
        from types import SimpleNamespace

        return SimpleNamespace(message=SimpleNamespace(content="respuesta del modelo"))


def test_cliente_llm_fuerza_num_ctx_en_cada_llamada() -> None:
    espia = ClienteChatEspia()
    cliente = ClienteLLM(
        cliente=espia, modelo="qwen2.5:7b-instruct", num_ctx=8192, temperatura=0.15
    )

    salida = cliente.generar("¿cómo respondo a un incidente?", sistema="Eres SGCA.")

    assert salida == "respuesta del modelo"
    assert len(espia.llamadas) == 1
    llamada = espia.llamadas[0]
    # CLAVE: num_ctx y temperatura BAJA explícitos (no los defectos 2048/0.8 de Ollama).
    assert llamada["options"] == {"num_ctx": 8192, "temperature": 0.15}
    # Mensajes en orden: sistema y luego usuario.
    roles = [m["role"] for m in llamada["messages"]]
    assert roles == ["system", "user"]


def test_cliente_llm_incluye_historial_en_orden() -> None:
    espia = ClienteChatEspia()
    cliente = ClienteLLM(cliente=espia, num_ctx=4096)
    historial = [
        {"role": "user", "content": "hola"},
        {"role": "assistant", "content": "buenas"},
    ]
    cliente.generar("siguiente", sistema="sis", historial=historial)

    mensajes = espia.llamadas[0]["messages"]
    assert [m["role"] for m in mensajes] == ["system", "user", "assistant", "user"]
    assert mensajes[-1]["content"] == "siguiente"


def test_cliente_llm_propaga_errores() -> None:
    class ClienteRoto:
        def chat(self, **kwargs: Any) -> Any:
            raise RuntimeError("ollama caído")

    cliente = ClienteLLM(cliente=ClienteRoto())
    with pytest.raises(RuntimeError, match="ollama caído"):
        cliente.generar("hola")
