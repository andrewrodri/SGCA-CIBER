"""Base de Conocimiento del analista: catálogo del corpus RAG.

Muestra los documentos realmente ingeridos en KNOWLEDGE_DOCUMENTS (título,
fuente/marco, tipo, versión y nº de fragmentos vectorizados) y el resumen real
del corpus. Un clic en una tarjeta abre el VISOR con el texto real que se
indexó de ese documento (mismo lector que usa la ingesta). El botón "Cargar"
abre el alta de contenido interno propio: una LECCIÓN capitalizada (patrón de
ataque / resolución de un incidente) o un MANUAL/procedimiento interno. Las
fuentes normativas (ISO/CCN-CERT/NIST/MITRE/OWASP) NO se suben aquí: siguen
curándose por script sobre el manifiesto. Estado en
``sgca.state.conocimiento``; estilos en ``assets/sgca.css`` (clases
``sgca-kb-*`` y ``sgca-modal-*``).
"""

import reflex as rx

from sgca.components.layout import layout
from sgca.state.conocimiento import ConocimientoState, DocumentoVista

_ICONO_FUENTE: dict[str, str] = {
    "iso": "📘",
    "ccn_cert": "🛡️",
    "nist": "📗",
    "mitre": "🎯",
    "owasp": "🕸️",
    "manual_interno": "📄",
    "leccion_incidente": "📁",
}


def _cabecera() -> rx.Component:
    """Resumen real del corpus + buscador y el botón de alta de lección."""
    return rx.el.div(
        rx.el.div(
            rx.el.b(ConocimientoState.total_docs),
            " documentos indexados · ",
            rx.el.b(ConocimientoState.total_chunks),
            " fragmentos vectorizados · ChromaDB + ",
            ConocimientoState.modelo_embed,
            class_name="sgca-kb-stats",
        ),
        rx.el.div(
            rx.el.input(
                value=ConocimientoState.filtro,
                on_change=ConocimientoState.set_filtro,
                placeholder="🔍 Buscar por título o fuente…",
                class_name="sgca-input sgca-kb-buscar",
            ),
            rx.el.button(
                "📤 Cargar",
                type="button",
                on_click=ConocimientoState.abrir_form,
                class_name="sgca-btn-primary",
            ),
            class_name="sgca-kb-head-acciones",
        ),
        class_name="sgca-kb-head",
    )


def _tarjeta(doc: DocumentoVista) -> rx.Component:
    """Tarjeta de un documento; un clic abre el visor con su contenido real."""
    return rx.el.div(
        rx.el.span(
            rx.match(doc.fuente_clave, *_ICONO_FUENTE.items(), "📄"),
            " ",
            doc.fuente,
            class_name=rx.match(
                doc.fuente_clave,
                ("iso", "sgca-kb-badge sgca-kb-iso"),
                ("ccn_cert", "sgca-kb-badge sgca-kb-ccn"),
                ("nist", "sgca-kb-badge sgca-kb-nist"),
                ("mitre", "sgca-kb-badge sgca-kb-mitre"),
                ("owasp", "sgca-kb-badge sgca-kb-owasp"),
                ("manual_interno", "sgca-kb-badge sgca-kb-manual"),
                ("leccion_incidente", "sgca-kb-badge sgca-kb-leccion"),
                "sgca-kb-badge",
            ),
        ),
        rx.el.div(doc.title, class_name="sgca-kb-title"),
        rx.el.div(
            rx.el.span(doc.doc_type, class_name="sgca-kb-meta-tipo"),
            rx.el.span(" · v", doc.version),
            rx.el.span(" · ", doc.chunk_count, " fragmentos"),
            rx.el.span(" · TLP:", doc.tlp, class_name="sgca-kb-tlp"),
            class_name="sgca-kb-meta",
        ),
        rx.el.div("Ver contenido →", class_name="sgca-kb-card-hint"),
        on_click=ConocimientoState.ver_documento(  # type: ignore[operator]
            doc.title, doc.fuente, doc.version, doc.chunk_count, doc.source_path
        ),
        class_name="sgca-kb-card sgca-kb-card-clic",
    )


def _grid() -> rx.Component:
    """Rejilla de tarjetas (o aviso si el corpus está vacío / sin coincidencias)."""
    return rx.cond(
        ConocimientoState.documentos_filtrados,
        rx.el.div(
            rx.foreach(ConocimientoState.documentos_filtrados, _tarjeta),
            class_name="sgca-kb-grid",
        ),
        rx.el.div(
            "No hay documentos que coincidan. El corpus normativo se ingiere por "
            "script (knowledge/manifiesto.yaml); las lecciones se suben con "
            "«📤 Cargar».",
            class_name="sgca-kb-vacio",
        ),
    )


def _visor_modal() -> rx.Component:
    """Overlay con el texto real (ya limpiado) que se indexó del documento."""
    return rx.cond(
        ConocimientoState.mostrando_visor,
        rx.el.div(
            rx.el.div(
                rx.el.div(
                    rx.el.div(
                        rx.el.div(
                            ConocimientoState.titulo_visor,
                            class_name="sgca-modal-title",
                        ),
                        rx.el.div(
                            ConocimientoState.meta_visor, class_name="sgca-modal-meta"
                        ),
                    ),
                    rx.el.button(
                        "✕",
                        type="button",
                        on_click=ConocimientoState.cerrar_visor,
                        class_name="sgca-btn-soft",
                    ),
                    class_name="sgca-modal-head",
                ),
                rx.cond(
                    ConocimientoState.cargando_visor,
                    rx.el.div(rx.spinner(size="2"), class_name="sgca-modal-body"),
                    rx.cond(
                        ConocimientoState.error_visor != "",
                        rx.el.div(
                            ConocimientoState.error_visor, class_name="sgca-modal-body"
                        ),
                        rx.cond(
                            ConocimientoState.visor_es_markdown,
                            rx.el.div(
                                rx.markdown(ConocimientoState.contenido_visor),
                                class_name="sgca-modal-body sgca-modal-md",
                            ),
                            rx.el.div(
                                ConocimientoState.contenido_visor,
                                class_name="sgca-modal-body",
                            ),
                        ),
                    ),
                ),
                class_name="sgca-modal",
                on_click=rx.stop_propagation,
            ),
            class_name="sgca-modal-backdrop",
            on_click=ConocimientoState.cerrar_visor,
        ),
    )


def _form_modal() -> rx.Component:
    """Overlay de alta de contenido interno: lección o manual/procedimiento."""
    return rx.cond(
        ConocimientoState.mostrando_form,
        rx.el.div(
            rx.el.div(
                rx.el.div(
                    rx.el.div("Cargar al conocimiento", class_name="sgca-modal-title"),
                    rx.el.button(
                        "✕",
                        type="button",
                        on_click=ConocimientoState.cerrar_form,
                        class_name="sgca-btn-soft",
                    ),
                    class_name="sgca-modal-head",
                ),
                rx.el.div(
                    "Guarda contenido interno propio y queda disponible para el "
                    "RAG: una lección (cómo se resolvió un incidente o un patrón de "
                    "ataque ya visto) o un manual/procedimiento interno (guía, "
                    "política…). Se escribe en Markdown, así que puedes usar "
                    "títulos (#), listas (-) y negritas (**).",
                    class_name="sgca-modal-meta",
                ),
                rx.form(
                    rx.el.select(
                        rx.el.option(
                            "Tipo: lección de incidente", value="leccion_incidente"
                        ),
                        rx.el.option(
                            "Tipo: manual / procedimiento interno",
                            value="manual_interno",
                        ),
                        name="fuente",
                        class_name="sgca-input sgca-select",
                    ),
                    rx.el.input(
                        placeholder="Título (p. ej. Contención de ransomware Qilin)",
                        name="titulo",
                        class_name="sgca-input",
                    ),
                    rx.el.textarea(
                        placeholder=(
                            "Contenido (Markdown). P. ej.:\n"
                            "## Detección\n- Cómo se detectó…\n\n"
                            "## Contención\n- Pasos aplicados…"
                        ),
                        name="contenido",
                        rows="8",
                        class_name="sgca-input sgca-textarea",
                    ),
                    rx.el.div(
                        rx.el.select(
                            rx.el.option("TLP: ámbar (interno)", value="amber"),
                            rx.el.option("TLP: verde", value="green"),
                            rx.el.option("TLP: rojo (muy sensible)", value="red"),
                            rx.el.option("TLP: claro", value="clear"),
                            name="tlp",
                            class_name="sgca-input sgca-select",
                        ),
                        rx.el.select(
                            rx.el.option("Alcance: solo analistas", value="analista"),
                            rx.el.option("Alcance: público", value="publico"),
                            name="role_scope",
                            class_name="sgca-input sgca-select",
                        ),
                        class_name="sgca-modal-form-fila",
                    ),
                    rx.el.input(
                        placeholder="Nº de incidente vinculado (opcional)",
                        name="incident_id",
                        class_name="sgca-input",
                    ),
                    rx.cond(
                        ConocimientoState.error_form != "",
                        rx.el.div(
                            ConocimientoState.error_form,
                            class_name="sgca-error-callout",
                        ),
                    ),
                    rx.el.div(
                        rx.el.button(
                            "Cancelar",
                            type="button",
                            on_click=ConocimientoState.cerrar_form,
                            class_name="sgca-btn-soft",
                        ),
                        rx.el.button(
                            rx.cond(
                                ConocimientoState.guardando,
                                "Guardando…",
                                "Guardar lección",
                            ),
                            type="submit",
                            disabled=ConocimientoState.guardando,
                            class_name="sgca-btn-primary",
                        ),
                        class_name="sgca-modal-actions",
                    ),
                    on_submit=ConocimientoState.guardar_leccion,
                    class_name="sgca-modal-form",
                ),
                class_name="sgca-modal",
            ),
            class_name="sgca-modal-backdrop",
        ),
    )


def conocimiento_page() -> rx.Component:
    """Base de Conocimiento del analista; protegida por ``requiere_rol``."""
    return layout(
        "analista",
        "Base de Conocimiento",
        rx.el.div(
            _cabecera(),
            _grid(),
            _visor_modal(),
            _form_modal(),
            class_name="sgca-kb",
        ),
    )
