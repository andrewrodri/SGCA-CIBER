"""Pruebas del motor de escaneo YARA.

Criterio de aceptación:
- un archivo con la firma de prueba se detecta; un archivo limpio no;
- el escaneo de buffer funciona igual;
- un archivo que supera el límite de tamaño se omite y se registra;
- una firma que no compila se salta al cargar, sin abortar el resto;
- la compilación de firmas ocurre UNA vez (al cargar);
- un ZIP se escanea por dentro (recursivo, con tope de tamaño y profundidad).
"""

from __future__ import annotations

import io
import logging
import zipfile
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlmodel import Session, select

from scripts.registrar_reglas import registrar_firmas_yara
from sgca.core.database import crear_engine, crear_esquema
from sgca.detection.motor_yara import cargar_motor_yara
from sgca.models import ReglaDeteccion

# Firma de prueba: casa un marcador que no aparece en archivos benignos.
_FIRMA_FIXTURE = """\
rule SGCA_Test_Malware
{
    meta:
        description = "Firma de prueba del motor YARA"
    strings:
        $marca = "cadena_maliciosa_sgca"
    condition:
        $marca
}
"""

_MARCADOR = b"contenido con cadena_maliciosa_sgca dentro"
_BENIGNO = b"documento perfectamente normal y aburrido"


@pytest.fixture
def entorno(tmp_path: Path) -> Iterator[tuple[Session, Path]]:
    """BD temporal con la firma fixture registrada y su carpeta ``rules/yara``."""
    reglas_dir = tmp_path / "rules" / "yara"
    reglas_dir.mkdir(parents=True)
    (reglas_dir / "sgca_test.yar").write_text(_FIRMA_FIXTURE, encoding="utf-8")

    eng = crear_engine(tmp_path / "yara.db")
    crear_esquema(eng)
    with Session(eng) as s:
        registrar_firmas_yara(s, reglas_dir, repo_raiz=tmp_path)
        s.commit()
        yield s, tmp_path


def test_archivo_malicioso_detectado(
    entorno: tuple[Session, Path], tmp_path: Path
) -> None:
    session, raiz = entorno
    motor = cargar_motor_yara(session, raiz=raiz)
    assert motor.num_firmas == 1

    objetivo = tmp_path / "muestra.bin"
    objetivo.write_bytes(_MARCADOR)

    coincidencias = motor.escanear_archivo(objetivo)

    assert len(coincidencias) == 1
    c = coincidencias[0]
    assert c.yara_rule == "SGCA_Test_Malware"
    assert c.severity == "high"
    rule_id = session.exec(select(ReglaDeteccion.id)).one()
    assert c.rule_id == rule_id
    assert "SGCA_Test_Malware" in c.raw_match


def test_archivo_limpio_no_detectado(
    entorno: tuple[Session, Path], tmp_path: Path
) -> None:
    session, raiz = entorno
    motor = cargar_motor_yara(session, raiz=raiz)

    limpio = tmp_path / "limpio.txt"
    limpio.write_bytes(_BENIGNO)

    assert motor.escanear_archivo(limpio) == []


def test_escanear_buffer(entorno: tuple[Session, Path]) -> None:
    session, raiz = entorno
    motor = cargar_motor_yara(session, raiz=raiz)

    assert len(motor.escanear_buffer(_MARCADOR)) == 1
    assert motor.escanear_buffer(_BENIGNO) == []


def test_archivo_sobredimensionado_se_omite_y_registra(
    entorno: tuple[Session, Path], tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    session, raiz = entorno
    # Límite minúsculo para forzar la omisión sin escribir un archivo enorme.
    motor = cargar_motor_yara(session, raiz=raiz, size_max=8)

    grande = tmp_path / "grande.bin"
    grande.write_bytes(_MARCADOR)  # > 8 bytes, y además contiene la firma

    with caplog.at_level(logging.WARNING):
        resultado = motor.escanear_archivo(grande)

    assert resultado == []  # se omitió pese a contener la firma
    assert any("supera el límite" in m for m in caplog.messages)


def test_buffer_sobredimensionado_se_omite(entorno: tuple[Session, Path]) -> None:
    session, raiz = entorno
    motor = cargar_motor_yara(session, raiz=raiz, size_max=8)
    assert motor.escanear_buffer(_MARCADOR) == []


def _zip_bytes(entradas: dict[str, bytes], *, comprimido: bool = True) -> bytes:
    """Arma un ZIP en memoria; ``comprimido`` usa DEFLATE real (no STORED)."""
    buf = io.BytesIO()
    modo = zipfile.ZIP_DEFLATED if comprimido else zipfile.ZIP_STORED
    with zipfile.ZipFile(buf, "w", compression=modo) as zf:
        for nombre, contenido in entradas.items():
            zf.writestr(nombre, contenido)
    return buf.getvalue()


def test_zip_comprimido_con_muestra_maliciosa_se_detecta(
    entorno: tuple[Session, Path],
) -> None:
    """Con DEFLATE real, la firma no está en crudo: hace falta descomprimir."""
    session, raiz = entorno
    motor = cargar_motor_yara(session, raiz=raiz)

    paquete = _zip_bytes({"muestra.bin": _MARCADOR, "limpio.txt": _BENIGNO})
    coincidencias = motor.escanear_buffer(paquete)

    assert len(coincidencias) == 1
    assert coincidencias[0].yara_rule == "SGCA_Test_Malware"


def test_zip_anidado_dentro_del_tope_se_detecta(
    entorno: tuple[Session, Path],
) -> None:
    session, raiz = entorno
    motor = cargar_motor_yara(session, raiz=raiz, zip_max_profundidad=2)

    interior = _zip_bytes({"muestra.bin": _MARCADOR})
    exterior = _zip_bytes({"interior.zip": interior})

    assert len(motor.escanear_buffer(exterior)) == 1


def test_zip_anidado_supera_profundidad_se_omite(
    entorno: tuple[Session, Path], caplog: pytest.LogCaptureFixture
) -> None:
    session, raiz = entorno
    motor = cargar_motor_yara(session, raiz=raiz, zip_max_profundidad=1)

    interior = _zip_bytes({"muestra.bin": _MARCADOR})
    exterior = _zip_bytes({"interior.zip": interior})

    with caplog.at_level(logging.WARNING):
        resultado = motor.escanear_buffer(exterior)

    assert resultado == []
    assert any("profundidad máxima" in m for m in caplog.messages)


def test_zip_supera_tope_de_tamano_total_se_omite(
    entorno: tuple[Session, Path], caplog: pytest.LogCaptureFixture
) -> None:
    session, raiz = entorno
    motor = cargar_motor_yara(session, raiz=raiz, zip_max_bytes=100)

    grande = _MARCADOR + b"x" * 1000  # > 100 bytes declarados en el ZIP
    paquete = _zip_bytes({"grande.bin": grande})

    with caplog.at_level(logging.WARNING):
        resultado = motor.escanear_buffer(paquete)

    assert resultado == []  # se omitió antes de descomprimir pese a contener la firma
    assert any("tamaño descomprimido total" in m for m in caplog.messages)


def test_firma_que_no_compila_se_salta_al_cargar(
    entorno: tuple[Session, Path], caplog: pytest.LogCaptureFixture
) -> None:
    """Una firma registrada que luego deja de compilar se salta al cargar."""
    session, raiz = entorno
    # Corromper el archivo en disco después de haberlo registrado.
    ruta = raiz / "rules" / "yara" / "sgca_test.yar"
    ruta.write_text("rule Rota { condition: $inexistente }", encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        motor = cargar_motor_yara(session, raiz=raiz)

    assert motor.num_firmas == 0
    assert motor.escanear_buffer(_MARCADOR) == []
    assert any("omitida" in m for m in caplog.messages)
