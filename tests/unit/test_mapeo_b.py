"""Pruebas del mapeo DETERMINISTA paso → acción del catálogo Opción B.

Criterios: cada verbo de respuesta con su indicador concreto casa con la acción
correcta y su parámetro; un paso sin indicador (o solo prosa genérica) NO recibe
sugerencia; el mapeo nunca produce una acción fuera del catálogo. Determinista:
mismo texto → misma salida, sin LLM.
"""

from __future__ import annotations

import json

import pytest

from sgca.agent.mapeo_b import sugerir_command_suggested


def _accion(cmd: str | None) -> str | None:
    return json.loads(cmd)["accion"] if cmd else None


def _valor(cmd: str) -> str:
    parametros = json.loads(cmd)["parametros"]
    return str(next(iter(parametros.values())))


# --------------------------------------------------------------------------- #
# Cada acción del catálogo se alcanza con su verbo + su indicador.
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("descripcion", "accion", "valor"),
    [
        (
            "Bloquear en el firewall la IP de origen 203.0.113.7.",
            "block_ip",
            "203.0.113.7",
        ),
        (
            "Deshabilitar la cuenta usuario=jdoe en el directorio.",
            "disable_user",
            "jdoe",
        ),
        ("Aislar el equipo WIN-SRV01 de la red vía EDR.", "isolate_host", "WIN-SRV01"),
        (
            "Poner en cuarentena el archivo C:\\Temp\\mal.exe.",
            "quarantine_file",
            "C:\\Temp\\mal.exe",
        ),
        (
            "Sanear el documento adjunto /home/user/factura.docx.",
            "sanitize_document",
            "/home/user/factura.docx",
        ),
        (
            "Cortar la conexión saliente del proceso svchost.exe hacia el C2.",
            "block_outbound_connection",
            "svchost.exe",
        ),
    ],
)
def test_mapea_verbo_e_indicador(descripcion: str, accion: str, valor: str) -> None:
    cmd = sugerir_command_suggested(descripcion)
    assert cmd is not None
    assert _accion(cmd) == accion
    assert _valor(cmd) == valor


# --------------------------------------------------------------------------- #
# Sin indicador concreto o solo prosa genérica → SIN sugerencia (nada genérico).
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "descripcion",
    [
        "Revisar los procedimientos de respuesta a incidentes.",
        "Notificar al responsable del sistema afectado.",
        "Documentar la línea de tiempo del incidente.",
        "Bloquear el acceso del usuario comprometido.",  # "comprometido" es ruido
        "Aislar el equipo afectado de la red.",  # "afectado" es ruido, no un host
    ],
)
def test_sin_indicador_no_sugiere(descripcion: str) -> None:
    assert sugerir_command_suggested(descripcion) is None


# --------------------------------------------------------------------------- #
# Determinismo y validez de la referencia.
# --------------------------------------------------------------------------- #
def test_es_determinista() -> None:
    texto = "Bloquear la IP 198.51.100.23 en el perímetro."
    assert sugerir_command_suggested(texto) == sugerir_command_suggested(texto)


def test_ip_invalida_no_se_mapea() -> None:
    # 999.1.1.1 no es una IPv4 válida: no debe mapearse a block_ip.
    assert sugerir_command_suggested("Bloquear la IP 999.1.1.1 del ataque.") is None


def test_prioridad_usuario_sobre_ip() -> None:
    # Un paso que menciona cuenta e IP se mapea a disable_user (verbo sobre la cuenta).
    cmd = sugerir_command_suggested(
        "Deshabilitar la cuenta usuario=svc-sql que inició sesión desde 203.0.113.7."
    )
    assert _accion(cmd) == "disable_user"
    assert cmd is not None and _valor(cmd) == "svc-sql"
