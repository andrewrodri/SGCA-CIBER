"""Pruebas de los conectores online de intel.

CERO red: se prueban las funciones de normalización con respuestas GRABADAS (la
forma real de cada API) y el contrato de clave opcional. Ninguna prueba hace una
petición HTTP; usar la red agotaría la cuota gratuita y fallaría offline (lo que
contradice el propio local-first).
"""

from __future__ import annotations

from typing import Any

from sgca.intel.otx import ConectorOTX, normalizar_otx
from sgca.intel.sans import ConectorSANS, normalizar_sans
from sgca.intel.shodan import ConectorShodan, normalizar_shodan
from sgca.intel.veredicto import DESCONOCIDO, LIMPIO, MALICIOSO, SOSPECHOSO
from sgca.intel.virustotal import ConectorVirusTotal, normalizar_vt

TIMEOUT = 2.0


# --------------------------------------------------------------------------- #
# VirusTotal.
# --------------------------------------------------------------------------- #
def _vt(malicious: int, suspicious: int, harmless: int) -> dict[str, Any]:
    return {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": 10,
                }
            }
        }
    }


def test_vt_malicioso() -> None:
    r = normalizar_vt(_vt(5, 1, 60))
    assert r["veredicto"] == MALICIOSO
    assert r["fuente"] == "virustotal"


def test_vt_sospechoso_y_limpio() -> None:
    assert normalizar_vt(_vt(0, 2, 60))["veredicto"] == SOSPECHOSO
    assert normalizar_vt(_vt(0, 0, 80))["veredicto"] == LIMPIO


def test_vt_sin_stats_es_desconocido() -> None:
    assert normalizar_vt({})["veredicto"] == DESCONOCIDO


# --------------------------------------------------------------------------- #
# OTX.
# --------------------------------------------------------------------------- #
def test_otx_por_recuento_de_pulsos() -> None:
    assert normalizar_otx({"pulse_info": {"count": 7}})["veredicto"] == MALICIOSO
    assert normalizar_otx({"pulse_info": {"count": 2}})["veredicto"] == SOSPECHOSO
    assert normalizar_otx({"pulse_info": {"count": 0}})["veredicto"] == LIMPIO


# --------------------------------------------------------------------------- #
# SANS / DShield.
# --------------------------------------------------------------------------- #
def test_sans_threatfeed_es_sospechoso() -> None:
    # DShield es ruidoso: un threatfeed => sospechoso, NO malicioso en solitario
    # (evita falsos positivos en IPs muy conocidas como 8.8.8.8).
    payload = {"ip": {"count": 5, "attacks": 3, "threatfeeds": {"blocklistde": {}}}}
    assert normalizar_sans(payload)["veredicto"] == SOSPECHOSO


def test_sans_ataques_sin_feed_es_sospechoso() -> None:
    # ISC a veces devuelve los números como cadena: _entero lo tolera.
    payload = {"ip": {"count": "2", "attacks": "1", "threatfeeds": None}}
    assert normalizar_sans(payload)["veredicto"] == SOSPECHOSO


def test_sans_sin_actividad_es_limpio() -> None:
    payload = {"ip": {"count": 0, "attacks": 0, "threatfeeds": None}}
    assert normalizar_sans(payload)["veredicto"] == LIMPIO


# --------------------------------------------------------------------------- #
# Shodan.
# --------------------------------------------------------------------------- #
def test_shodan_vulns_es_sospechoso() -> None:
    payload = {"ports": [22, 443], "vulns": ["CVE-2021-44228"]}
    assert normalizar_shodan(payload)["veredicto"] == SOSPECHOSO


def test_shodan_sin_vulns_es_limpio_o_desconocido() -> None:
    assert normalizar_shodan({"ports": [80]})["veredicto"] == LIMPIO
    assert normalizar_shodan({})["veredicto"] == DESCONOCIDO


# --------------------------------------------------------------------------- #
# Contrato de clave opcional (sin red).
# --------------------------------------------------------------------------- #
def test_sin_clave_deshabilitado_limpio() -> None:
    # VT/OTX/Shodan requieren clave; sin ella se auto-deshabilitan (no es error).
    for cls in (ConectorVirusTotal, ConectorOTX, ConectorShodan):
        assert cls(clave="").habilitado is False
        assert cls(clave="una-clave").habilitado is True


def test_sans_habilitado_sin_clave() -> None:
    # DShield tiene endpoint público: habilitado con o sin clave (reputación de IP
    # online gratuita). La clave solo eleva límites de tasa.
    assert ConectorSANS(clave="").habilitado is True
    assert ConectorSANS(clave="una-clave").habilitado is True


def test_tipo_no_soportado_no_pega_a_la_red() -> None:
    # SANS/Shodan solo cubren IP: con un dominio devuelven desconocido ANTES de
    # cualquier petición HTTP (si intentaran la red, esto fallaría/colgaría).
    sans = ConectorSANS(clave="x")
    shodan = ConectorShodan(clave="x")
    assert (
        sans.consultar("evil.com", "domain", timeout=TIMEOUT)["veredicto"]
        == DESCONOCIDO
    )
    assert (
        shodan.consultar("evil.com", "domain", timeout=TIMEOUT)["veredicto"]
        == DESCONOCIDO
    )
