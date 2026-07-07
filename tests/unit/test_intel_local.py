"""Pruebas del piso local-first.

Se construye un ``data/intel`` en miniatura con la forma REAL de cada feed y se
verifica la membresía por tipo de indicador (IP exacta, IP dentro de CIDR, ASN,
URL, dominio), la cita de fuente, y que sin red nunca falla. Cero red.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sgca.intel.local import ProveedorLocal
from sgca.intel.veredicto import DESCONOCIDO, MALICIOSO, SOSPECHOSO

TIMEOUT = 1.0


@pytest.fixture
def directorio(tmp_path: Path) -> Path:
    """Escribe feeds mínimos con el formato exacto de cada fuente."""
    (tmp_path / "torbulkexitlist.txt").write_text(
        "9.9.9.9\n# comentario\n", encoding="utf-8"
    )
    (tmp_path / "ipblocklist.json").write_text(
        '[{"ip_address": "1.2.3.4", "port": 443, "status": "online"}]', encoding="utf-8"
    )
    (tmp_path / "drop_v4.json").write_text(
        '{"cidr":"10.10.0.0/16","sblid":"SBL1","rir":"x"}\n', encoding="utf-8"
    )
    (tmp_path / "asndrop.json").write_text(
        '{"asn":64500,"rir":"x","asname":"MALO"}\n', encoding="utf-8"
    )
    (tmp_path / "urls_full.txt").write_text(
        "# cabecera URLhaus\nhttp://evil.example/malware.bin\n", encoding="utf-8"
    )
    (tmp_path / "feed.txt").write_text("http://phish.example/login\n", encoding="utf-8")
    return tmp_path


def test_ip_exacta_en_blocklist(directorio: Path) -> None:
    r = ProveedorLocal(directorio=directorio).consultar(
        "1.2.3.4", "ip", timeout=TIMEOUT
    )
    assert r["veredicto"] == MALICIOSO
    assert r["fuente"] == "abuse.ch Feodo Tracker"


def test_ip_dentro_de_cidr_spamhaus(directorio: Path) -> None:
    r = ProveedorLocal(directorio=directorio).consultar(
        "10.10.5.5", "ip", timeout=TIMEOUT
    )
    assert r["veredicto"] == MALICIOSO
    assert r["fuente"] == "Spamhaus DROP"


def test_ip_nodo_tor(directorio: Path) -> None:
    r = ProveedorLocal(directorio=directorio).consultar(
        "9.9.9.9", "ip", timeout=TIMEOUT
    )
    assert r["veredicto"] == MALICIOSO
    assert r["fuente"] == "Tor Exit List"


def test_ip_limpia_es_desconocido(directorio: Path) -> None:
    # Ausencia en blocklists NO es "limpio": es desconocido (se delega a online).
    r = ProveedorLocal(directorio=directorio).consultar(
        "8.8.8.8", "ip", timeout=TIMEOUT
    )
    assert r["veredicto"] == DESCONOCIDO


def test_asn_en_asndrop(directorio: Path) -> None:
    prov = ProveedorLocal(directorio=directorio)
    assert prov.consultar("64500", "asn", timeout=TIMEOUT)["veredicto"] == MALICIOSO
    # Acepta el prefijo AS.
    assert prov.consultar("AS64500", "asn", timeout=TIMEOUT)["veredicto"] == MALICIOSO


def test_url_exacta_y_dominio(directorio: Path) -> None:
    prov = ProveedorLocal(directorio=directorio)
    exacta = prov.consultar("http://evil.example/malware.bin", "url", timeout=TIMEOUT)
    assert exacta["veredicto"] == MALICIOSO
    assert exacta["fuente"] == "abuse.ch URLhaus"
    # Misma familia de dominio, otra ruta: coincidencia por dominio = sospechoso.
    otra = prov.consultar("http://phish.example/otra-ruta", "url", timeout=TIMEOUT)
    assert otra["veredicto"] == SOSPECHOSO
    # Consulta directa de dominio.
    dom = prov.consultar("phish.example", "domain", timeout=TIMEOUT)
    assert dom["veredicto"] == MALICIOSO


def test_indicador_invalido_o_tipo_no_soportado(directorio: Path) -> None:
    prov = ProveedorLocal(directorio=directorio)
    assert prov.consultar("no-es-ip", "ip", timeout=TIMEOUT)["veredicto"] == DESCONOCIDO
    assert prov.consultar("algo", "hash", timeout=TIMEOUT)["veredicto"] == DESCONOCIDO


def test_directorio_vacio_no_falla(tmp_path: Path) -> None:
    # Sin feeds: deshabilitado y desconocido, pero JAMÁS una excepción (ADR-005).
    prov = ProveedorLocal(directorio=tmp_path)
    assert prov.habilitado is False
    assert prov.consultar("1.2.3.4", "ip", timeout=TIMEOUT)["veredicto"] == DESCONOCIDO


def test_habilitado_con_feeds(directorio: Path) -> None:
    assert ProveedorLocal(directorio=directorio).habilitado is True
