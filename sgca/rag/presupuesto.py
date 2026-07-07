"""Presupuesto de contexto y guarda de truncado.

Garantiza ARITMÉTICAMENTE que lo que se envía al LLM nunca excede su ventana de
tokens (``num_ctx``). Es la guarda que impide el fallo silencioso de las
arquitecturas ingenuas como *sovereign-rag*: aquel trocea a 1800 caracteres
(``ingest.py``, ``chunk_size_chars=1800`` ≈ el doble de nuestro presupuesto) y
mete los fragmentos a ciegas, de modo que el modelo trunca el contexto sin
avisar y pierde justo el dato del principio. Aquí presupuestamos: reservamos
espacio para el sistema, el historial y la respuesta, y solo caben los
fragmentos que entren en lo que sobra.

Regla estricta que se cumple siempre:

    tokens_sistema + tokens_historial + tokens_fragmentos_incluidos
        + reserva_respuesta  <=  num_ctx

Las reservas de sistema/historial son COTAS SUPERIORES que el llamador debe
respetar al armar el prompt; el presupuesto solo decide cuántos fragmentos caben
en el espacio restante, recortando SIEMPRE por fragmentos completos (nunca parte
uno a la mitad, lo que rompería su cita). La clase es aritmética pura y sin
estado global; quien recorta (el recuperador, ) registra los excluidos.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TypeVar

from sgca.rag.troceado import contar_tokens

T = TypeVar("T")


class PresupuestoContexto:
    """Reparte la ventana de ``num_ctx`` tokens entre sistema, historial,
    fragmentos y respuesta, y recorta los fragmentos que no quepan."""

    def __init__(
        self,
        num_ctx: int,
        reserva_sistema: int,
        reserva_historial: int,
        reserva_respuesta: int,
        *,
        contador: Callable[[str], int] = contar_tokens,
    ) -> None:
        if num_ctx <= 0:
            raise ValueError("num_ctx debe ser positivo")
        reservas = (reserva_sistema, reserva_historial, reserva_respuesta)
        if any(r < 0 for r in reservas):
            raise ValueError("las reservas no pueden ser negativas")
        total_reservado = sum(reservas)
        if total_reservado >= num_ctx:
            raise ValueError(
                f"las reservas ({total_reservado}) no dejan presupuesto para "
                f"fragmentos dentro de num_ctx ({num_ctx})"
            )
        self._num_ctx = num_ctx
        self._reserva_sistema = reserva_sistema
        self._reserva_historial = reserva_historial
        self._reserva_respuesta = reserva_respuesta
        self._contar = contador

    def contar(self, texto: str) -> int:
        """Cuenta los tokens de ``texto`` con el contador configurado.

        El recuperador la usa para medir cada fragmento con el MISMO criterio que
        el presupuesto, sin acoplarse al contador concreto.
        """
        return self._contar(texto)

    @property
    def presupuesto_fragmentos(self) -> int:
        """Tokens disponibles para fragmentos (num_ctx menos todas las reservas)."""
        return (
            self._num_ctx
            - self._reserva_sistema
            - self._reserva_historial
            - self._reserva_respuesta
        )

    def max_fragmentos(self, tamano_promedio_fragmento: int) -> int:
        """Cuántos fragmentos de tamaño promedio dado caben en el presupuesto."""
        if tamano_promedio_fragmento <= 0:
            raise ValueError("tamano_promedio_fragmento debe ser positivo")
        return self.presupuesto_fragmentos // tamano_promedio_fragmento

    def ajustar(
        self,
        fragmentos: list[T],
        *,
        tamano: Callable[[T], int] | None = None,
    ) -> tuple[list[T], list[T]]:
        """Divide ``fragmentos`` en ``(incluidos, excluidos)`` por presupuesto.

        Recorre en orden (de más a menos relevante) acumulando tokens; en cuanto
        un fragmento no cabe, ese y TODOS los siguientes se excluyen (preserva la
        relevancia: nunca incluye uno menos relevante saltándose otro que no
        cupo). Nunca parte un fragmento. ``tamano`` mide los tokens de cada
        elemento; por defecto cuenta el propio elemento como texto.
        """
        medir = tamano if tamano is not None else (lambda f: self._contar(str(f)))
        presupuesto = self.presupuesto_fragmentos
        incluidos: list[T] = []
        excluidos: list[T] = []
        usados = 0
        recortando = False
        for fragmento in fragmentos:
            if recortando or usados + medir(fragmento) > presupuesto:
                recortando = True
                excluidos.append(fragmento)
            else:
                usados += medir(fragmento)
                incluidos.append(fragmento)
        return incluidos, excluidos
