"""Pruebas del orquestador de ingesta y puente de trazabilidad.

Usan SQLite real (sobre fichero temporal) y dobles para el almacén vectorial,
el troceado y la vectorización: así se verifica la lógica de versiones y el
puente relacional-vectorial sin Ollama ni ChromaDB ni spaCy.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlmodel import Session, select

from sgca.core.database import crear_engine, crear_esquema
from sgca.models import DocumentoConocimiento
from sgca.rag.troceado import Fragmento
from sgca.services.conocimiento import agregar_leccion, registrar_documento


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "conocimiento.db")
    crear_esquema(eng)
    with Session(eng) as s:
        yield s


class AlmacenFalso:
    """Doble de ``AlmacenVectorial`` que registra inserciones y borrados."""

    def __init__(self) -> None:
        self.insertados: list[dict[str, Any]] = []
        self.eliminados: list[str] = []
        self.orden: list[str] = []

    def insertar(
        self,
        fragmentos: list[str],
        vectores: list[list[float]],
        metadatos: list[dict[str, Any]],
        ids: list[str],
    ) -> None:
        self.orden.append("insertar")
        self.insertados.append(
            {
                "fragmentos": fragmentos,
                "vectores": vectores,
                "metadatos": metadatos,
                "ids": ids,
            }
        )

    def consultar(
        self, vector: list[float], k: int = 5, filtros: dict[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        return []

    def eliminar_documento(self, doc_id: str) -> None:
        self.orden.append("eliminar")
        self.eliminados.append(doc_id)


def _manifiesto(role_scope: str = "analista") -> dict[str, Any]:
    return {
        "titulo": "ISO/IEC 27035-1",
        "doc_type": "norma",
        "role_scope": role_scope,
        "tlp": "clear",
        "idioma": "en",  # las normas ISO/IEC están en inglés
        "confianza": "alta",
    }


def _trocear_dos(_texto: str, doc_id: str) -> list[Fragmento]:
    """Doble de troceado: dos fragmentos deterministas para el doc dado."""
    return [
        Fragmento(doc_id, "4.2", 0, "gestión de incidentes de seguridad"),
        Fragmento(doc_id, "4.3", 1, "respuesta y recuperación ante incidentes"),
    ]


def _vectorizar(textos: list[str]) -> list[list[float]]:
    """Doble de embeddings: un vector de dos componentes por texto."""
    return [[float(i), 1.0] for i, _ in enumerate(textos)]


def _crear_archivo(tmp_path: Path, contenido: str) -> str:
    ruta = tmp_path / "doc.pdf"
    ruta.write_text(contenido, encoding="utf-8")
    return str(ruta)


def test_ingesta_nueva_crea_fila_e_inserta_fragmentos(
    session: Session, tmp_path: Path
) -> None:
    ruta = _crear_archivo(tmp_path, "contenido v1")
    almacen = AlmacenFalso()

    doc = registrar_documento(
        session,
        ruta,
        _manifiesto(),
        almacen,  # type: ignore[arg-type]
        leer=lambda _: "texto leído",
        trocear=_trocear_dos,
        vectorizar_fn=_vectorizar,
    )

    # Fila en SQLite con el puente completo.
    assert doc is not None
    assert doc.id is not None
    assert doc.version == "1"
    assert doc.chunk_count == 2
    assert doc.role_scope == "analista"
    assert doc.tlp == "clear"

    fila = session.exec(
        select(DocumentoConocimiento).where(DocumentoConocimiento.source_path == ruta)
    ).one()
    assert fila.chunk_count == 2

    # Una inserción en el almacén con dos fragmentos etiquetados con el doc_id.
    assert len(almacen.insertados) == 1
    insercion = almacen.insertados[0]
    assert insercion["ids"] == [f"{doc.id}#0", f"{doc.id}#1"]
    assert all(m["doc_id"] == str(doc.id) for m in insercion["metadatos"])
    assert all(m["role_scope"] == "analista" for m in insercion["metadatos"])
    assert [m["version"] for m in insercion["metadatos"]] == ["1", "1"]
    assert not almacen.eliminados  # alta nueva: no se borra nada


def test_reingesta_identica_es_noop(session: Session, tmp_path: Path) -> None:
    ruta = _crear_archivo(tmp_path, "contenido estable")
    almacen = AlmacenFalso()

    registrar_documento(
        session,
        ruta,
        _manifiesto(),
        almacen,  # type: ignore[arg-type]
        leer=lambda _: "texto",
        trocear=_trocear_dos,
        vectorizar_fn=_vectorizar,
    )

    # Segunda llamada con el MISMO archivo: no debe tocar ningún módulo del pipeline.
    def _no_leer(_: Path) -> str:
        raise AssertionError("no debe leerse el documento en un no-op")

    def _no_trocear(_texto: str, _doc: str) -> list[Fragmento]:
        raise AssertionError("no debe trocearse en un no-op")

    def _no_vectorizar(_textos: list[str]) -> list[list[float]]:
        raise AssertionError("no debe vectorizarse en un no-op")

    resultado = registrar_documento(
        session,
        ruta,
        _manifiesto(),
        almacen,  # type: ignore[arg-type]
        leer=_no_leer,
        trocear=_no_trocear,
        vectorizar_fn=_no_vectorizar,
    )

    assert resultado is None
    assert len(almacen.insertados) == 1  # sigue habiendo solo la inserción inicial
    assert not almacen.eliminados

    # Una sola fila en SQLite (no se duplicó).
    filas = session.exec(select(DocumentoConocimiento)).all()
    assert len(filas) == 1


def test_reingesta_modificada_purga_y_versiona(
    session: Session, tmp_path: Path
) -> None:
    ruta = _crear_archivo(tmp_path, "contenido v1")
    almacen = AlmacenFalso()

    primero = registrar_documento(
        session,
        ruta,
        _manifiesto(),
        almacen,  # type: ignore[arg-type]
        leer=lambda _: "texto v1",
        trocear=_trocear_dos,
        vectorizar_fn=_vectorizar,
    )
    assert primero is not None
    doc_id = str(primero.id)

    # Cambia el contenido del archivo -> nuevo checksum.
    Path(ruta).write_text("contenido v2 distinto", encoding="utf-8")

    def _trocear_tres(_texto: str, doc: str) -> list[Fragmento]:
        return [
            Fragmento(doc, "4.2", 0, "uno"),
            Fragmento(doc, "4.3", 1, "dos"),
            Fragmento(doc, "4.4", 2, "tres"),
        ]

    segundo = registrar_documento(
        session,
        ruta,
        _manifiesto(),
        almacen,  # type: ignore[arg-type]
        leer=lambda _: "texto v2",
        trocear=_trocear_tres,
        vectorizar_fn=_vectorizar,
    )

    # Misma fila (mismo id), versión incrementada y chunk_count actualizado.
    assert segundo is not None
    assert str(segundo.id) == doc_id
    assert segundo.version == "2"
    assert segundo.chunk_count == 3

    # Se eliminó la versión vieja ANTES de reinsertar.
    assert almacen.eliminados == [doc_id]
    assert almacen.orden == ["insertar", "eliminar", "insertar"]

    # No se duplicó la fila.
    filas = session.exec(select(DocumentoConocimiento)).all()
    assert len(filas) == 1


# --------------------------------------------------------------------------- #
# Campo ``fuente`` (ADR-010, v1.3): taxonomía de 7 tipos por marco de origen.
# --------------------------------------------------------------------------- #
def test_ingesta_persiste_fuente_y_la_etiqueta_en_fragmentos(
    session: Session, tmp_path: Path
) -> None:
    ruta = _crear_archivo(tmp_path, "contenido v1")
    almacen = AlmacenFalso()
    manifiesto = _manifiesto() | {"fuente": "iso"}

    doc = registrar_documento(
        session,
        ruta,
        manifiesto,
        almacen,  # type: ignore[arg-type]
        leer=lambda _: "texto leído",
        trocear=_trocear_dos,
        vectorizar_fn=_vectorizar,
    )

    assert doc is not None
    assert doc.fuente == "iso"
    # La fuente viaja a los metadatos de CADA fragmento (cita con marco de origen).
    assert all(m["fuente"] == "iso" for m in almacen.insertados[0]["metadatos"])


def test_ingesta_sin_fuente_declarada_usa_defecto(
    session: Session, tmp_path: Path
) -> None:
    ruta = _crear_archivo(tmp_path, "contenido v1")
    almacen = AlmacenFalso()

    doc = registrar_documento(
        session,
        ruta,
        _manifiesto(),  # sin clave 'fuente'
        almacen,  # type: ignore[arg-type]
        leer=lambda _: "texto leído",
        trocear=_trocear_dos,
        vectorizar_fn=_vectorizar,
    )

    assert doc is not None
    assert doc.fuente == "manual_interno"


def test_ingesta_rechaza_fuente_fuera_de_taxonomia(
    session: Session, tmp_path: Path
) -> None:
    ruta = _crear_archivo(tmp_path, "contenido v1")
    almacen = AlmacenFalso()

    with pytest.raises(ValueError, match="ADR-010"):
        registrar_documento(
            session,
            ruta,
            _manifiesto() | {"fuente": "wikipedia"},
            almacen,  # type: ignore[arg-type]
            leer=lambda _: "texto leído",
            trocear=_trocear_dos,
            vectorizar_fn=_vectorizar,
        )
    # Rechazo temprano: nada llegó al almacén vectorial.
    assert not almacen.insertados


# --------------------------------------------------------------------------- #
# Lecciones capitalizadas desde la interfaz (única fuente que se da de alta sin
# pasar por el manifiesto: resoluciones de incidentes y patrones de ataque ya
# vistos). ``agregar_leccion`` reutiliza ``registrar_documento`` de punta a punta.
# --------------------------------------------------------------------------- #
def test_agregar_leccion_escribe_archivo_e_ingiere(
    session: Session, tmp_path: Path
) -> None:
    almacen = AlmacenFalso()

    doc = agregar_leccion(
        session,
        titulo="Contención de ransomware Qilin",
        contenido="Se aisló el host afectado y se revocaron credenciales.",
        tlp="amber",
        role_scope="analista",
        almacen=almacen,  # type: ignore[arg-type]
        raiz=tmp_path,
        trocear=_trocear_dos,
        vectorizar_fn=_vectorizar,
    )

    assert doc.fuente == "leccion_incidente"
    assert doc.tlp == "amber"
    assert doc.role_scope == "analista"
    assert doc.chunk_count == 2

    ruta = tmp_path / "knowledge" / "lessons" / "contencion-de-ransomware-qilin.md"
    assert ruta.is_file()
    texto = ruta.read_text(encoding="utf-8")
    assert "# Contención de ransomware Qilin" in texto
    assert "aisló el host afectado" in texto
    assert len(almacen.insertados) == 1


def test_agregar_leccion_vincula_incidente(session: Session, tmp_path: Path) -> None:
    from scripts.sembrar_base import sembrar
    from sgca.core.config import config
    from sgca.models import Usuario
    from sgca.services.incidentes import crear_incidente

    sembrar(session)
    session.commit()
    admin_id = session.exec(
        select(Usuario.id).where(Usuario.username == config.admin_username)
    ).one()
    incidente = crear_incidente(
        session,
        actor_id=admin_id,
        title="Phishing con adjunto ISO",
        description="Adjunto .iso con LNK que ejecuta PowerShell oculto.",
        severity="high",
        category="phishing",
        source="soc",
    )
    session.flush()

    almacen = AlmacenFalso()
    doc = agregar_leccion(
        session,
        titulo="Patrón de phishing con adjunto ISO",
        contenido="El adjunto .iso montaba un LNK que ejecutaba PowerShell oculto.",
        tlp="green",
        role_scope="publico",
        almacen=almacen,  # type: ignore[arg-type]
        incident_id=incidente.id,
        raiz=tmp_path,
        trocear=_trocear_dos,
        vectorizar_fn=_vectorizar,
    )

    assert doc.incident_id == incidente.id


def test_agregar_leccion_nombres_duplicados_no_chocan(
    session: Session, tmp_path: Path
) -> None:
    almacen = AlmacenFalso()
    kwargs: dict[str, Any] = {
        "tlp": "amber",
        "role_scope": "analista",
        "almacen": almacen,
        "raiz": tmp_path,
        "trocear": _trocear_dos,
        "vectorizar_fn": _vectorizar,
    }

    primero = agregar_leccion(
        session, titulo="Fuerza bruta SSH", contenido="Primer caso.", **kwargs
    )
    segundo = agregar_leccion(
        session, titulo="Fuerza bruta SSH", contenido="Segundo caso distinto.", **kwargs
    )

    assert primero.source_path != segundo.source_path
    assert (tmp_path / "knowledge" / "lessons" / "fuerza-bruta-ssh.md").is_file()
    assert (tmp_path / "knowledge" / "lessons" / "fuerza-bruta-ssh-2.md").is_file()


def test_agregar_leccion_exige_titulo_y_contenido(
    session: Session, tmp_path: Path
) -> None:
    almacen = AlmacenFalso()

    with pytest.raises(ValueError, match="título"):
        agregar_leccion(
            session,
            titulo="   ",
            contenido="algo",
            tlp="amber",
            role_scope="analista",
            almacen=almacen,  # type: ignore[arg-type]
            raiz=tmp_path,
        )
    with pytest.raises(ValueError, match="contenido"):
        agregar_leccion(
            session,
            titulo="Título válido",
            contenido="   ",
            tlp="amber",
            role_scope="analista",
            almacen=almacen,  # type: ignore[arg-type]
            raiz=tmp_path,
        )
    assert not almacen.insertados


def test_agregar_manual_interno_va_a_su_carpeta_y_tipo(
    session: Session, tmp_path: Path
) -> None:
    """La fuente ``manual_interno`` escribe en knowledge/manuals con doc_type manual."""
    almacen = AlmacenFalso()

    doc = agregar_leccion(
        session,
        titulo="Procedimiento de respuesta a ransomware",
        contenido="## Contención\n- Aislar el host.\n- Revocar credenciales.",
        tlp="amber",
        role_scope="analista",
        almacen=almacen,  # type: ignore[arg-type]
        fuente="manual_interno",
        raiz=tmp_path,
        trocear=_trocear_dos,
        vectorizar_fn=_vectorizar,
    )

    assert doc.fuente == "manual_interno"
    assert doc.doc_type == "manual"
    ruta = (
        tmp_path
        / "knowledge"
        / "manuals"
        / "procedimiento-de-respuesta-a-ransomware.md"
    )
    assert ruta.is_file()


def test_agregar_leccion_rechaza_fuente_normativa(
    session: Session, tmp_path: Path
) -> None:
    """No se pueden dar de alta fuentes normativas desde la interfaz (contrato)."""
    almacen = AlmacenFalso()

    with pytest.raises(ValueError, match="normativas"):
        agregar_leccion(
            session,
            titulo="ISO falsa",
            contenido="contenido",
            tlp="clear",
            role_scope="analista",
            almacen=almacen,  # type: ignore[arg-type]
            fuente="iso",
            raiz=tmp_path,
        )
    assert not almacen.insertados
