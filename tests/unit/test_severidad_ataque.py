"""Pruebas del clasificador determinista de severidad por firma de ataque (web).

Cada prueba fija un peldaño de la matriz con un log de ejemplo realista. El eje
crítico es el CÓDIGO HTTP: el mismo payload sube de MEDIUM (rechazado) a HIGH/
CRITICAL (200, éxito). Sin red, sin IA: solo firma + código.
"""

from __future__ import annotations

from sgca.detection.severidad_ataque import (
    clasificar_ataque_web,
    mas_severa,
    tecnicas_ataque_web,
)


# --------------------------------------------------------------------------- #
# LOW: escaneos genéricos.
# --------------------------------------------------------------------------- #
def test_escaner_generico_es_low() -> None:
    log = '127.0.0.1 - - "GET / HTTP/1.1" 404 12 "-" "Mozilla/5.0 (Nikto/2.5.0)"'
    assert clasificar_ataque_web(log) == "low"


def test_sin_firma_es_vacio() -> None:
    log = '10.0.0.5 - - "GET /index.html HTTP/1.1" 200 5120 "-" "Mozilla/5.0"'
    assert clasificar_ataque_web(log) == ""


# --------------------------------------------------------------------------- #
# MEDIUM: ataque rechazado (403/500) o sin evidencia de éxito.
# --------------------------------------------------------------------------- #
def test_sqli_rechazado_es_medium() -> None:
    log = '1.2.3.4 - - "GET /p?id=1 UNION SELECT * FROM users HTTP/1.1" 403 0'
    assert clasificar_ataque_web(log) == "medium"


def test_path_traversal_error_500_es_medium() -> None:
    log = '1.2.3.4 - - "GET /d?f=../../../../etc/hosts HTTP/1.1" 500 0'
    assert clasificar_ataque_web(log) == "medium"


def test_xss_es_medium_aunque_haya_200() -> None:
    log = '1.2.3.4 - - "GET /s?q=<script>alert(1)</script> HTTP/1.1" 200 300'
    assert clasificar_ataque_web(log) == "medium"


# --------------------------------------------------------------------------- #
# HIGH: ataque con éxito (HTTP 200) o fichero sensible / fuerza bruta exitosa.
# --------------------------------------------------------------------------- #
def test_sqli_con_200_es_high() -> None:
    log = '1.2.3.4 - - "GET /p?id=1 UNION SELECT pass FROM users HTTP/1.1" 200 900'
    assert clasificar_ataque_web(log) == "high"


def test_acceso_a_passwd_con_200_es_high() -> None:
    log = '1.2.3.4 - - "GET /d?f=../../../../etc/passwd HTTP/1.1" 200 2048'
    # Traversal + fichero sensible + 200: HIGH.
    assert clasificar_ataque_web(log) == "high"


def test_fuerza_bruta_exitosa_es_high() -> None:
    log = "\n".join(
        [
            '5.5.5.5 - - "POST /login HTTP/1.1" 401 0',
            '5.5.5.5 - - "POST /login HTTP/1.1" 401 0',
            '5.5.5.5 - - "POST /login HTTP/1.1" 401 0',
            '5.5.5.5 - - "POST /login HTTP/1.1" 200 1500',
        ]
    )
    assert clasificar_ataque_web(log) == "high"


def test_fuerza_bruta_solo_fallos_es_medium() -> None:
    log = "\n".join(
        '5.5.5.5 - - "POST /login HTTP/1.1" 403 0 invalid password' for _ in range(4)
    )
    assert clasificar_ataque_web(log) == "medium"


# --------------------------------------------------------------------------- #
# CRITICAL: web shell / RCE / inyección de comandos con éxito.
# --------------------------------------------------------------------------- #
def test_rce_cmd_es_critical() -> None:
    log = '1.2.3.4 - - "GET /vuln.php?cmd=ls HTTP/1.1" 200 640'
    assert clasificar_ataque_web(log) == "critical"


def test_inyeccion_whoami_es_critical() -> None:
    log = '1.2.3.4 - - "GET /ping?host=127.0.0.1;whoami HTTP/1.1" 200 44'
    assert clasificar_ataque_web(log) == "critical"


def test_webshell_subida_es_critical() -> None:
    log = '1.2.3.4 - - "POST /uploads/shell.php HTTP/1.1" 200 12'
    assert clasificar_ataque_web(log) == "critical"


def test_rce_intento_sin_exito_es_high_no_critical() -> None:
    # Un RCE que el servidor rechazó (403) no llega a CRITICAL, pero sí a HIGH.
    log = '1.2.3.4 - - "GET /vuln.php?cmd=ls HTTP/1.1" 403 0'
    assert clasificar_ataque_web(log) == "high"


# --------------------------------------------------------------------------- #
# JSON y utilidades.
# --------------------------------------------------------------------------- #
def test_reconoce_codigo_en_json() -> None:
    log = '{"url":"/p?id=1 UNION SELECT x","status":200,"ip":"1.2.3.4"}'
    assert clasificar_ataque_web(log) == "high"


def test_el_lote_toma_la_mas_severa() -> None:
    log = "\n".join(
        [
            '1.1.1.1 - - "GET / HTTP/1.1" 404 0 "-" "nmap"',  # low
            '2.2.2.2 - - "GET /p?id=1 OR 1=1 HTTP/1.1" 403 0',  # medium
            '3.3.3.3 - - "GET /x.php?cmd=id HTTP/1.1" 200 20',  # critical
        ]
    )
    assert clasificar_ataque_web(log) == "critical"


def test_mas_severa() -> None:
    assert mas_severa("low", "critical", "medium") == "critical"
    assert mas_severa("", "low") == "low"
    assert mas_severa() == ""


# --------------------------------------------------------------------------- #
# Correlación MITRE ATT&CK por firma de ataque (llena la caja sin regla Sigma).
# --------------------------------------------------------------------------- #
def test_tecnicas_sqli_y_traversal() -> None:
    log = "\n".join(
        [
            '1.2.3.4 - - "GET /p?id=1 UNION SELECT x HTTP/1.1" 200 10',
            '1.2.3.4 - - "GET /d?f=../../../../etc/passwd HTTP/1.1" 200 10',
        ]
    )
    ids = [tid for tid, _ in tecnicas_ataque_web(log)]
    assert "T1190" in ids  # SQLi
    assert "T1083" in ids  # Path Traversal
    assert "T1552" in ids  # fichero sensible (/etc/passwd)


def test_tecnicas_webshell_y_rce() -> None:
    log = '1.2.3.4 - - "GET /uploads/webshell.php?cmd=ls HTTP/1.1" 200 10'
    ids = [tid for tid, _ in tecnicas_ataque_web(log)]
    assert "T1505.003" in ids  # web shell
    assert "T1059" in ids  # RCE / inyección de comandos


def test_sqli_url_encoded_se_detecta() -> None:
    # Payload cifrado en URL (como en un log real): ' OR '1'='1 => %20/%27.
    log = (
        "{\"url\":\"/login.php?user=admin '%20OR%20'1'='1&password=\","
        '"status":200,"http_user_agent":"Nmap Scripting Engine"}'
    )
    assert "T1190" in [tid for tid, _ in tecnicas_ataque_web(log)]
    assert clasificar_ataque_web(log) == "high"  # SQLi con 200 = éxito


def test_tecnicas_vacias_sin_ataque() -> None:
    log = '10.0.0.5 - - "GET /index.html HTTP/1.1" 200 5120'
    assert tecnicas_ataque_web(log) == []


def test_tecnicas_ordenadas_y_sin_duplicados() -> None:
    # Dos líneas de SQLi no duplican T1190; la salida va ordenada por ID.
    log = "\n".join(
        [
            '1.2.3.4 - - "GET /a?id=1 OR 1=1 HTTP/1.1" 403 0',
            '1.2.3.4 - - "GET /b?id=2 UNION SELECT y HTTP/1.1" 403 0',
        ]
    )
    tecnicas = tecnicas_ataque_web(log)
    ids = [tid for tid, _ in tecnicas]
    assert ids == ["T1190"]
