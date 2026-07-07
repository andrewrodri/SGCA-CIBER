"""Guía de Prevención de Ciberseguridad para el Usuario Final.

Página ESTÁTICA (sin estado ni LLM): material de concienciación para empleados.
La guarda ``requiere_rol("usuario_final")`` se aplica en el ``on_load`` al
registrar la ruta (``sgca/sgca.py``). Los estilos viven en ``assets/sgca.css``
(clases ``sgca-guia-*``/``sgca-tips``).
"""

import reflex as rx

from sgca.components.layout import layout

# Cada tarjeta: (icono, tono, título, viñetas). El ``tono`` mapea el color del
# recuadro del icono y de los puntos de la lista (rojo para lo que se debe
# evitar, verde para las buenas prácticas).
_TARJETAS: list[tuple[str, str, str, list[str]]] = [
    (
        "🚫",
        "prohibido",
        "Qué NO abrir",
        [
            "Correos de remitentes desconocidos o dominios sospechosos "
            "(ej: @empresa-seguridad.co en vez de @empresa.com).",
            "Adjuntos inesperados: .exe, .scr, .js, .vbs, .zip con contraseña "
            "o documentos con macros.",
            "Enlaces acortados (bit.ly, tinyurl) sin verificar su destino real "
            "pasando el cursor por encima.",
            "Mensajes de WhatsApp/Telegram con «ofertas», «premios» o enlaces de "
            "restablecimiento no solicitados.",
            "Ventanas emergentes que afirman que «su equipo está infectado» con "
            "números de soporte.",
            "USBs, discos externos o CDs encontrados en áreas comunes o recibidos "
            "sin aviso previo.",
        ],
    ),
    (
        "⚠️",
        "cuidado",
        "Qué NO hacer",
        [
            "Reutilizar la contraseña corporativa en cuentas personales, redes "
            "sociales o servicios externos.",
            "Compartir credenciales de acceso con compañeros, aunque sea «solo "
            "por esta vez».",
            "Conectarse a redes WiFi públicas sin usar la VPN corporativa.",
            "Instalar software no autorizado ni extensiones de navegador sin "
            "revisión de TI.",
            "Descargar información sensible a dispositivos personales sin cifrado.",
            "Ignorar alertas de seguridad del sistema o actualizaciones pendientes.",
        ],
    ),
    (
        "✅",
        "bien",
        "Buenas prácticas",
        [
            "Active la verificación en dos pasos (MFA) en todos los servicios que "
            "lo permitan.",
            "Use un gestor de contraseñas aprobado por la organización para "
            "generar claves únicas.",
            "Bloquee siempre su equipo al alejarse del escritorio "
            "(Win+L, o Ctrl+Cmd+Q en Mac).",
            "Verifique por un canal alternativo cualquier solicitud urgente de "
            "datos o pagos.",
            "Reporte de inmediato al equipo de seguridad cualquier actividad "
            "sospechosa.",
            "Mantenga actualizado su sistema operativo, antivirus y aplicaciones "
            "corporativas.",
        ],
    ),
]

# Consejos rápidos como pares (tema, explicación). El tema se resalta en negrita.
_CONSEJOS: list[tuple[str, str]] = [
    (
        "Phishing",
        "Si un correo le genera urgencia, miedo o curiosidad excesiva, desconfíe. "
        "Las organizaciones legítimas nunca piden contraseñas ni datos sensibles "
        "por correo.",
    ),
    (
        "Contraseñas",
        "Largas y únicas por servicio. Una frase de varias palabras es más segura "
        "y fácil de recordar que «Empresa2026!».",
    ),
    (
        "Ingeniería social",
        "Ante una llamada o mensaje que pide datos o accesos «urgentes», cuelgue y "
        "verifique por el canal oficial. La prisa es la herramienta del atacante.",
    ),
    (
        "Verifique el remitente",
        "Revise la dirección completa, no solo el nombre mostrado. Un carácter "
        "cambiado (rn por m, o un dominio extra) delata la suplantación.",
    ),
    (
        "Actualizaciones",
        "Instale los parches de seguridad cuanto antes: cierran los agujeros que "
        "el malware más común explota.",
    ),
    (
        "Ante la duda, reporte",
        "Es mejor reportar un correo legítimo por precaución que ignorar uno "
        "malicioso. Reportar nunca es un error.",
    ),
]


def _tarjeta(icono: str, tono: str, titulo: str, items: list[str]) -> rx.Component:
    """Tarjeta de una categoría (icono con tinte + lista con puntos de color)."""
    dot = "sgca-guia-dot-bien" if tono == "bien" else "sgca-guia-dot-malo"
    return rx.el.div(
        rx.el.div(icono, class_name=f"sgca-guia-ico sgca-guia-ico-{tono}"),
        rx.el.div(titulo, class_name="sgca-guia-card-title"),
        rx.el.ul(
            *[
                rx.el.li(
                    rx.el.span(class_name=f"sgca-guia-dot {dot}"),
                    rx.el.span(texto),
                    class_name="sgca-guia-item",
                )
                for texto in items
            ],
            class_name="sgca-guia-list",
        ),
        class_name="sgca-guia-card",
    )


def _consejo(tema: str, texto: str) -> rx.Component:
    """Consejo rápido: tema en negrita seguido de la explicación."""
    return rx.el.div(rx.el.b(tema, ": "), texto, class_name="sgca-tip")


def _panel_guia() -> rx.Component:
    """Encabezado + rejilla de tarjetas + bloque de consejos rápidos."""
    return rx.el.div(
        rx.el.div(
            rx.el.div(
                "🛡️ Guía de Prevención de Ciberseguridad",
                class_name="sgca-guia-title",
            ),
            rx.el.div(
                "Manual práctico para empleados · Actualizado mayo 2026",
                class_name="sgca-guia-sub",
            ),
            class_name="sgca-guia-head",
        ),
        rx.el.div(
            *[_tarjeta(ico, tono, tit, items) for ico, tono, tit, items in _TARJETAS],
            class_name="sgca-guia-grid",
        ),
        rx.el.div(
            rx.el.div("💡", class_name="sgca-guia-ico sgca-guia-ico-tip"),
            rx.el.div(
                "Consejos rápidos para el día a día", class_name="sgca-guia-card-title"
            ),
            rx.el.div(
                *[_consejo(tema, texto) for tema, texto in _CONSEJOS],
                class_name="sgca-tips-grid",
            ),
            class_name="sgca-tips",
        ),
        class_name="sgca-guia",
    )


def guia_page() -> rx.Component:
    """Guía de prevención del usuario final; protegida por ``requiere_rol``."""
    return layout(
        "usuario_final", "Guía de Prevención · Buenas Prácticas", _panel_guia()
    )
