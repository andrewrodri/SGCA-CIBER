"""Validación del corpus defensivo curado.

Sin Ollama ni Chroma: comprueba que el subconjunto DEFENSIVO de skills
(Anthropic-Cybersecurity-Skills, Apache-2.0) esté correctamente incorporado como
documentos del corpus —entradas del manifiesto que resuelven a archivos reales,
con los metadatos que la ingesta y el RBAC necesitan— y que la CURACIÓN se
respete: nada ofensivo entre los manuales copiados.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

_RAIZ = Path(__file__).resolve().parents[2]
_KNOWLEDGE = _RAIZ / "knowledge"
_MANUALS = _KNOWLEDGE / "manuals"

# Los 12 playbooks defensivos curados (blue-team) esperados en manuals/.
_PLAYBOOKS_ESPERADOS = {
    "triaging-security-incident-with-ir-playbook.md",
    "performing-alert-triage-with-elastic-siem.md",
    "analyzing-indicators-of-compromise.md",
    "collecting-indicators-of-compromise.md",
    "analyzing-email-headers-for-phishing-investigation.md",
    "investigating-phishing-email-incident.md",
    "analyzing-dns-logs-for-exfiltration.md",
    "analyzing-linux-audit-logs-for-intrusion.md",
    "building-incident-response-playbook.md",
    "containing-active-breach.md",
    "eradicating-malware-from-infected-systems.md",
    "performing-log-analysis-for-forensic-investigation.md",
}

# Marcadores de contenido OFENSIVO que la curación debe haber excluido.
_PALABRAS_OFENSIVAS = (
    "abusing",
    "exploiting",
    "cobalt",
    "c2-",
    "privesc",
    "bypassing",
    "red-team",
    "simulation",
    "phishing-simulation",
    "gophish",
    "shellcode",
    "payload",
)


def _entradas_manuals() -> list[dict[str, object]]:
    datos = yaml.safe_load((_KNOWLEDGE / "manifiesto.yaml").read_text(encoding="utf-8"))
    return [
        e
        for e in (datos.get("documentos") or [])
        if str(e.get("ruta", "")).startswith("manuals/")
    ]


def test_los_12_playbooks_estan_en_disco() -> None:
    presentes = {p.name for p in _MANUALS.glob("*.md")}
    assert _PLAYBOOKS_ESPERADOS <= presentes


def test_curacion_sin_material_ofensivo() -> None:
    """Ningún manual copiado tiene nombre de skill ofensivo (guardián de curación)."""
    for archivo in _MANUALS.glob("*.md"):
        bajo = archivo.name.lower()
        ofensivos = [p for p in _PALABRAS_OFENSIVAS if p in bajo]
        assert not ofensivos, f"{archivo.name} parece ofensivo: {ofensivos}"


def test_entradas_manifiesto_resuelven_y_tienen_metadatos() -> None:
    entradas = {str(e["ruta"]): e for e in _entradas_manuals()}
    # Cada playbook esperado tiene entrada en el manifiesto.
    esperadas = {f"manuals/{n}" for n in _PLAYBOOKS_ESPERADOS}
    assert esperadas <= set(entradas)

    for ruta in esperadas:
        entrada = entradas[ruta]
        # La ruta declarada existe en disco (la ingesta la leerá).
        assert (_KNOWLEDGE / ruta).is_file(), f"{ruta} no existe en disco"
        # Metadatos que necesitan la ingesta (2.6) y el RBAC (2.7).
        assert entrada["doc_type"] == "playbook"
        assert entrada["role_scope"] == "analista"
        assert entrada["tlp"] == "green"
        assert str(entrada.get("titulo", "")).strip()


@pytest.mark.parametrize("nombre", sorted(_PLAYBOOKS_ESPERADOS))
def test_playbook_tiene_contenido_para_trocear(nombre: str) -> None:
    """Cada playbook trae texto sustancial (si no, la ingesta no lo trocearía)."""
    texto = (_MANUALS / nombre).read_text(encoding="utf-8")
    assert len(texto) > 500
    assert "## " in texto  # tiene secciones de contenido (no solo frontmatter)
