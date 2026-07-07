"""Prueba de las opciones de generación de ClienteLLM (num_ctx + temperatura).

Verifica que ``num_ctx`` y una ``temperatura`` BAJA van SIEMPRE en las ``options``
de Ollama (nunca los defectos silenciosos 2048/0.8, que truncan el prompt y
disparan alucinaciones), que una ``temperatura``/``seed`` por llamada las
sobrescribe (determinismo, ) y que el lazo ``chat`` también fija ambas.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from sgca.agent.cliente_llm import ClienteLLM


class _ChatFalso:
    """Doble del cliente de Ollama que captura las opciones de la última llamada."""

    def __init__(self) -> None:
        self.opciones: dict[str, Any] = {}

    def chat(
        self,
        *,
        model: str,
        messages: list[Any],
        options: dict[str, Any],
        tools: list[dict[str, Any]] | None = None,
    ) -> Any:
        self.opciones = options
        return SimpleNamespace(message=SimpleNamespace(content="ok"))


def test_generar_fija_num_ctx_y_temperatura_baja_del_cliente() -> None:
    fake = _ChatFalso()
    cli = ClienteLLM(cliente=fake, modelo="m", num_ctx=4096, temperatura=0.15)
    cli.generar("hola")
    assert fake.opciones == {"num_ctx": 4096, "temperature": 0.15}


def test_generar_override_de_temperatura_y_seed() -> None:
    fake = _ChatFalso()
    cli = ClienteLLM(cliente=fake, modelo="m", num_ctx=4096, temperatura=0.15)
    cli.generar("hola", temperatura=0.0, seed=7)
    assert fake.opciones == {"num_ctx": 4096, "temperature": 0.0, "seed": 7}


def test_chat_fija_num_ctx_y_temperatura() -> None:
    fake = _ChatFalso()
    cli = ClienteLLM(cliente=fake, modelo="m", num_ctx=4096, temperatura=0.15)
    cli.chat([{"role": "user", "content": "hola"}])
    assert fake.opciones == {"num_ctx": 4096, "temperature": 0.15}
