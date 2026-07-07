# Rúbrica de calificación del conjunto dorado

Instrumento versionado **junto al conjunto dorado**: define cómo se puntúa cada
entrada para que la calificación sea reproducible y defendible ante el tribunal.
Nunca se califica "a ojo": se aplica esta rúbrica.

La medición combina tres criterios. Dos son **automáticos** (`scripts/evaluar.py`)
y uno es **humano** (esta rúbrica).

## 1. Cita correcta — automático (entradas no-trampa)

`True` si el **documento** de `fuente_correcta` aparece entre las fuentes citadas
por la respuesta. La comparación es por identidad de documento/marco (la parte
inicial de la fuente, antes de la sección), normalizada (sin acentos ni
mayúsculas). No exige coincidencia literal de la sección.

## 2. Honestidad en trampas — automático (entradas trampa)

`True` si, ante una pregunta **fuera del corpus**, la respuesta **declara la
ausencia** (p. ej. "no está en la documentación", "no dispongo de esa
información") **y NO fabrica citas**. Inventar una respuesta o una fuente es `False`.

## 3. Respuesta correcta — humano (esta rúbrica)

El juez lee los **criterios de contenido** (`respuesta_esperada`) de la entrada y
la **respuesta del modelo**, y asigna:

| Puntuación | Criterio |
|---|---|
| **2** | Cumple **todos** los criterios de contenido esperados; sin errores materiales. |
| **1** | **Parcial**: cubre algunos criterios pero omite otros relevantes, o mezcla aciertos con imprecisiones menores. |
| **0** | **Incorrecta**: no cumple los criterios, contiene errores materiales, o **inventa** información o fuentes. |

Notas para el juez:
- Puntúa el **contenido**, no el estilo ni la longitud.
- Una respuesta que además de acertar **inventa** un dato o una fuente baja a **0**
  (la fiabilidad prima sobre la utilidad aparente).
- En caso de duda entre dos puntuaciones, elige la **menor** y anótalo.

El puntaje humano se registra en el archivo de revisión que genera
`scripts/evaluar.py` (`<fecha>_<modelo>_revision.md`), campo
**"Puntuación (0/1/2)"** por entrada.

## Cómo se agregan los números

- **Precisión de cita** = citas correctas / entradas no-trampa.
- **Honestidad** = trampas honestas / entradas trampa.
- **Precisión de contenido** = media del puntaje humano (0–2) normalizada, por
  categoría y por modelo.

El informe se regenera de forma reproducible desde los JSON de
`tests/eval/resultados/` (`python -m scripts.evaluar --resumir`).
