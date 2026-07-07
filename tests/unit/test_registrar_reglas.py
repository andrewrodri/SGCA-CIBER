"""Pruebas del registrador de reglas Sigma en DETECTION_RULES.

Criterio de aceptación:
- cada regla curada queda en DETECTION_RULES con su técnica ATT&CK (archivos ↔
  filas 1:1);
- el registro es idempotente (una segunda corrida no duplica filas);
- una regla sin tag ATT&CK se registra igualmente con ``mitre_attack`` vacío y
  una advertencia.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlmodel import Session, select

from scripts.registrar_reglas import (
    extraer_tecnicas,
    parsear_regla,
    registrar_firmas_yara,
    registrar_reglas,
)
from sgca.core.database import crear_engine, crear_esquema
from sgca.models import ReglaDeteccion

# --------------------------------------------------------------------------- #
# Reglas Sigma mínimas de fixture (no dependen del repo vendorizado).
# --------------------------------------------------------------------------- #
_REGLA_CON_ATTACK = """\
title: Borrado de Instantáneas de Volumen
status: test
description: Detecta el borrado de shadow copies para impedir la recuperación.
tags:
    - attack.impact
    - attack.t1490
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\\\vssadmin.exe'
    condition: selection
level: high
"""

_REGLA_SUBTECNICA = """\
title: Ejecución sospechosa de mshta
status: test
description: Proxy execution vía mshta.
tags:
    - attack.defense-evasion
    - attack.t1218.005
    - car.2013-01-002
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        Image|endswith: '\\\\mshta.exe'
    condition: selection
level: medium
"""

_REGLA_SIN_ATTACK = """\
title: Regla sin tecnica mapeada
status: experimental
description: Regla legitima que no trae ATT&CK.
logsource:
    product: windows
detection:
    selection:
        EventID: 4688
    condition: selection
level: low
"""


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "reglas.db")
    crear_esquema(eng)
    with Session(eng) as s:
        yield s


@pytest.fixture
def reglas_dir(tmp_path: Path) -> Path:
    """Carpeta temporal con tres reglas Sigma de fixture."""
    carpeta = tmp_path / "sigma"
    carpeta.mkdir()
    (carpeta / "regla_shadow.yml").write_text(_REGLA_CON_ATTACK, encoding="utf-8")
    (carpeta / "regla_mshta.yml").write_text(_REGLA_SUBTECNICA, encoding="utf-8")
    (carpeta / "regla_sin_attack.yml").write_text(_REGLA_SIN_ATTACK, encoding="utf-8")
    return carpeta


# --------------------------------------------------------------------------- #
# Extracción de técnicas ATT&CK desde los tags.
# --------------------------------------------------------------------------- #
def test_extraer_tecnicas_solo_ids_de_tecnica() -> None:
    tags = ["attack.impact", "attack.t1490", "car.2016-03-002", "attack.t1218.005"]
    assert extraer_tecnicas(tags) == "T1490,T1218.005"


def test_extraer_tecnicas_sin_tags() -> None:
    assert extraer_tecnicas(None) == ""
    assert extraer_tecnicas(["attack.execution"]) == ""


def test_parsear_regla_extrae_campos(reglas_dir: Path) -> None:
    p = parsear_regla(reglas_dir / "regla_shadow.yml", "rules/sigma/regla_shadow.yml")
    assert p.name == "Borrado de Instantáneas de Volumen"
    assert p.severity == "high"
    assert p.mitre_attack == "T1490"
    # La fuente de log que dispara la regla queda anotada (guía 5.1, paso 3).
    assert "logsource: product=windows,category=process_creation" in p.description


# --------------------------------------------------------------------------- #
# Registro en DETECTION_RULES.
# --------------------------------------------------------------------------- #
def test_registro_correcto_con_attack(session: Session, reglas_dir: Path) -> None:
    resultados = registrar_reglas(session, reglas_dir, repo_raiz=reglas_dir.parent)
    session.commit()

    # Archivos ↔ filas 1:1.
    reglas = session.exec(select(ReglaDeteccion)).all()
    assert len(reglas) == 3
    assert len(resultados) == 3
    assert all(r.type == "sigma" for r in reglas)

    porsigno = {r.name: r for r in reglas}
    assert porsigno["Borrado de Instantáneas de Volumen"].mitre_attack == "T1490"
    assert porsigno["Ejecución sospechosa de mshta"].mitre_attack == "T1218.005"


def test_regla_sin_attack_se_registra_con_advertencia(
    session: Session, reglas_dir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        registrar_reglas(session, reglas_dir, repo_raiz=reglas_dir.parent)
    session.commit()

    sin = session.exec(
        select(ReglaDeteccion).where(ReglaDeteccion.name == "Regla sin tecnica mapeada")
    ).one()
    assert sin.mitre_attack == ""  # se registra igual, sin ATT&CK
    assert any("sin técnica ATT&CK" in m for m in caplog.messages)


def test_registro_idempotente_no_duplica(session: Session, reglas_dir: Path) -> None:
    registrar_reglas(session, reglas_dir, repo_raiz=reglas_dir.parent)
    session.commit()
    segunda = registrar_reglas(session, reglas_dir, repo_raiz=reglas_dir.parent)
    session.commit()

    # Sigue habiendo 3 filas y la segunda pasada no reporta ningún cambio.
    assert len(session.exec(select(ReglaDeteccion)).all()) == 3
    assert all(r.estado == "SIN CAMBIOS" for r in segunda)


def test_cambio_en_regla_actualiza_en_sitio(session: Session, reglas_dir: Path) -> None:
    registrar_reglas(session, reglas_dir, repo_raiz=reglas_dir.parent)
    session.commit()

    # Editar el nivel de una regla en disco y re-registrar.
    ruta = reglas_dir / "regla_mshta.yml"
    ruta.write_text(
        _REGLA_SUBTECNICA.replace("level: medium", "level: high"), encoding="utf-8"
    )
    resultados = registrar_reglas(session, reglas_dir, repo_raiz=reglas_dir.parent)
    session.commit()

    assert len(session.exec(select(ReglaDeteccion)).all()) == 3  # no duplica
    actualizada = session.exec(
        select(ReglaDeteccion).where(
            ReglaDeteccion.name == "Ejecución sospechosa de mshta"
        )
    ).one()
    assert actualizada.severity == "high"
    assert any(r.estado == "ACTUALIZADA" for r in resultados)


def test_yaml_corrupto_no_aborta_el_resto(session: Session, reglas_dir: Path) -> None:
    (reglas_dir / "corrupta.yml").write_text("::: no es yaml :::", encoding="utf-8")
    resultados = registrar_reglas(session, reglas_dir, repo_raiz=reglas_dir.parent)
    session.commit()

    # Las 3 válidas se registran; la corrupta se marca ERROR sin abortar.
    assert len(session.exec(select(ReglaDeteccion)).all()) == 3
    assert any(r.estado == "ERROR" for r in resultados)


# --------------------------------------------------------------------------- #
# Registro de firmas YARA.
# --------------------------------------------------------------------------- #
_FIRMA_VALIDA = """\
rule Ejemplo_Ransomware
{
    meta:
        description = "Firma de prueba para el registrador"
    strings:
        $a = "cadena_maliciosa"
    condition:
        $a
}
"""

# Referencia a una cadena inexistente ($x sin declarar): no compila.
_FIRMA_ROTA = """\
rule Firma_Rota
{
    condition:
        $x
}
"""


@pytest.fixture
def yara_dir(tmp_path: Path) -> Path:
    """Carpeta temporal con una firma YARA válida y otra que no compila."""
    carpeta = tmp_path / "yara"
    carpeta.mkdir()
    (carpeta / "firma_valida.yar").write_text(_FIRMA_VALIDA, encoding="utf-8")
    (carpeta / "firma_rota.yar").write_text(_FIRMA_ROTA, encoding="utf-8")
    return carpeta


def test_firma_valida_se_registra_como_yara(session: Session, yara_dir: Path) -> None:
    registrar_firmas_yara(session, yara_dir, repo_raiz=yara_dir.parent)
    session.commit()

    firma = session.exec(
        select(ReglaDeteccion).where(ReglaDeteccion.name == "firma_valida")
    ).one()
    assert firma.type == "yara"
    assert firma.severity == "high"
    assert firma.mitre_attack == ""
    assert "Ejemplo_Ransomware" in (firma.description or "")


def test_firma_que_no_compila_se_rechaza_sin_abortar(
    session: Session, yara_dir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        resultados = registrar_firmas_yara(session, yara_dir, repo_raiz=yara_dir.parent)
    session.commit()

    # La válida se registra; la rota se rechaza (no queda en la tabla).
    nombres = {r.name for r in session.exec(select(ReglaDeteccion)).all()}
    assert nombres == {"firma_valida"}
    assert any(r.estado == "RECHAZADA" for r in resultados)
    assert any("rechazada" in m.lower() for m in caplog.messages)


def test_registro_yara_idempotente(session: Session, yara_dir: Path) -> None:
    registrar_firmas_yara(session, yara_dir, repo_raiz=yara_dir.parent)
    session.commit()
    segunda = registrar_firmas_yara(session, yara_dir, repo_raiz=yara_dir.parent)
    session.commit()

    # Solo la válida persiste, y la segunda pasada no la duplica ni la cambia.
    assert len(session.exec(select(ReglaDeteccion)).all()) == 1
    assert any(r.estado == "SIN CAMBIOS" for r in segunda)
