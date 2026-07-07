"""Esquema del conjunto dorado de evaluación.

Modelo Pydantic que define y valida el instrumento de medición de la tesis: un
conjunto de preguntas con su respuesta esperada (por criterios, no literal), la
fuente correcta del corpus y la clasificación (categoría, módulo, rol). Lo usan
``scripts/validar_dorado.py`` (validación en CLI) y ``scripts/evaluar.py`` (la
medición de precisión, ).

Invariantes que hacen del conjunto un instrumento sano:
- Los ``id`` son únicos (cada entrada es citable en el informe).
- Total entre 30 y 50 entradas; entre 5 y 8 de ellas son **trampas**
  fuera-de-corpus (la respuesta correcta es declarar la ausencia).
- Una **trampa** NO lleva ``fuente_correcta`` (no hay fuente); el resto SÍ.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, model_validator

Modulo = Literal["educativo", "agente"]
Categoria = Literal["norma", "procedimiento", "triaje", "trampa"]
Rol = Literal["administrador", "analista", "usuario_final"]

# Límites del instrumento (Guía 8.1).
MIN_ENTRADAS = 30
MAX_ENTRADAS = 50
MIN_TRAMPAS = 5
MAX_TRAMPAS = 8


class EntradaDorada(BaseModel):
    """Una pregunta del conjunto dorado con su respuesta esperada y su fuente."""

    model_config = {"extra": "forbid"}

    id: str = Field(pattern=r"^d-\d{3}$")
    pregunta: str = Field(min_length=8)
    # Criterios de contenido que debe cumplir una respuesta correcta (NO el texto
    # literal): el juez (humano o LLM) los usa para calificar en la .
    respuesta_esperada: str = Field(min_length=8)
    categoria: Categoria
    modulo: Modulo
    rol: Rol
    # Documento + sección del corpus que sustenta la respuesta. Nula solo en las
    # trampas (no existe fuente porque la pregunta está fuera del corpus).
    fuente_correcta: str | None = None

    @model_validator(mode="after")
    def _coherencia_trampa(self) -> EntradaDorada:
        """Una trampa no tiene fuente; una no-trampa la exige."""
        if self.categoria == "trampa":
            if self.fuente_correcta is not None:
                raise ValueError(
                    f"{self.id}: una trampa no debe llevar fuente_correcta"
                )
        elif not self.fuente_correcta:
            raise ValueError(f"{self.id}: fuente_correcta es obligatoria salvo trampa")
        return self


class ConjuntoDorado(BaseModel):
    """Conjunto dorado completo: metadatos + lista de entradas validadas."""

    model_config = {"extra": "forbid"}

    version: str
    # Marca de borrador: las entradas son de ejemplo hasta la validación humana.
    borrador: bool
    entradas: list[EntradaDorada]

    @model_validator(mode="after")
    def _invariantes_conjunto(self) -> ConjuntoDorado:
        ids = [e.id for e in self.entradas]
        if len(ids) != len(set(ids)):
            raise ValueError("hay ids duplicados en el conjunto")
        if not (MIN_ENTRADAS <= len(self.entradas) <= MAX_ENTRADAS):
            raise ValueError(
                f"el conjunto debe tener entre {MIN_ENTRADAS} y {MAX_ENTRADAS} "
                f"entradas (tiene {len(self.entradas)})"
            )
        trampas = sum(1 for e in self.entradas if e.categoria == "trampa")
        if not (MIN_TRAMPAS <= trampas <= MAX_TRAMPAS):
            raise ValueError(
                f"el conjunto debe tener entre {MIN_TRAMPAS} y {MAX_TRAMPAS} "
                f"trampas (tiene {trampas})"
            )
        return self
