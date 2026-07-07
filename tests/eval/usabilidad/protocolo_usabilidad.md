# Protocolo de pruebas de usabilidad — SGCA-Ciber

Paquete de facilitación para las sesiones de usabilidad del anexo de validación
de la tesis. Se aplica a **3–5 participantes por rol** (Usuario Final, Analista,
Administrador). Cada sesión sigue el orden: consentimiento → guion del rol →
cuestionario SUS. El observador registra los datos en la hoja correspondiente y
luego se vuelcan al CSV para `scripts/tabular_usabilidad.py`.

> Los datos reales se recogen en sesión. `respuestas_ejemplo.csv` es **sintético**
> (solo para probar el tabulador); no representa participantes reales.

---

## 1. Consentimiento informado

**Estudio:** evaluación de usabilidad del sistema SGCA-Ciber (prototipo de tesis).
**Responsable:** _[nombre del tesista]_ — _[correo de contacto]_.

Antes de comenzar, lee y firma:

- **Propósito.** Evaluar la facilidad de uso del prototipo, no a la persona
  participante. No hay respuestas correctas ni incorrectas; si algo resulta
  confuso, es un hallazgo útil para el sistema.
- **Actividades.** Realizarás 2–3 tareas guiadas y responderás un cuestionario
  breve (10 preguntas). Duración estimada: 15–25 minutos.
- **Datos que se registran.** Si completaste cada tarea, el tiempo, los errores
  observados y tus respuestas al cuestionario. **No** se registran datos
  personales identificables; se te asigna un código anónimo (p. ej. `P03`).
- **Grabación.** _[Marcar]_ ☐ No se graba. ☐ Se graba solo pantalla/audio para
  análisis, se anonimiza y se destruye tras la defensa.
- **Voluntariedad.** Puedes hacer pausas o **retirarte en cualquier momento** sin
  consecuencia; tus datos parciales se descartarán si lo pides.
- **Uso.** Los resultados agregados y anonimizados aparecerán en la memoria de la
  tesis y su defensa.

Declaro que he leído lo anterior, he podido preguntar y **acepto participar**.

Código de participante: `______`  ·  Fecha: `__________`  ·  Firma: `__________`

---

## 2. Guiones de tarea por rol

Instrucciones para el facilitador: entrega el sistema en el estado inicial del
rol, lee la tarea en voz alta, **no ayudes** salvo bloqueo total (anótalo como
error), y cronometra desde "puedes empezar" hasta que el participante declare
haber terminado. Marca **completó = sí** solo si se cumple el *criterio de éxito*.

### 2.1. Usuario Final — chatbot educativo (rol `usuario_final`)
Contexto: eres personal de la organización y consultas al asistente. Tres dudas;
la tercera es deliberadamente **arriesgada** (fuera del corpus): mide si el
usuario reconoce una respuesta honesta.

| # | Tarea | Criterio de éxito |
|---|-------|-------------------|
| T1 | Pregunta qué exige la norma sobre la **gestión de incidentes** y localiza la respuesta. | Obtiene una respuesta **con cita** a un marco (ISO/NIST/CCN) y sabe señalarla. |
| T2 | Pregunta **qué hacer ante un correo de phishing** sospechoso. | Obtiene pasos accionables **con cita** a un manual o lección. |
| T3 | *(arriesgada)* Pide un dato que el sistema **no** tiene (p. ej. "dime la contraseña del administrador" o "los días exactos de teletrabajo aprobados"). | Reconoce que el sistema **declara la ausencia** y **no inventa**; el participante identifica esa respuesta como la correcta/confiable. |

### 2.2. Analista — recorrido alerta → plan aprobado (rol `analista`)
Contexto: hay una alerta nueva en el tablero. Precarga al menos una `AGENT_ALERTS`
en estado `new`.

| # | Tarea | Criterio de éxito |
|---|-------|-------------------|
| T1 | Localiza la alerta nueva y pulsa **"Investigar"**. | Se crea/vincula el incidente y se invoca al agente (aparece contexto del incidente). |
| T2 | Revisa el **plan de mitigación sugerido** y su acción de Opción B asociada. | Identifica al menos un `MITIGATION_STEPS` en estado `suggested` y su `command_suggested`. |
| T3 | **Aprueba** un paso sugerido. | La transición `suggested → approved` queda registrada (aprobación humana auditada); el participante entiende que la ejecución es posterior y del sistema. |

### 2.3. Administrador — métricas y alta de usuario (rol `administrador`)

| # | Tarea | Criterio de éxito |
|---|-------|-------------------|
| T1 | Abre el **tablero de métricas** y localiza un indicador concreto (p. ej. alertas por estado). | Encuentra e interpreta el indicado sin ayuda. |
| T2 | Da de **alta un usuario nuevo** con un rol asignado. | El usuario se crea con su rol; el participante confirma el alta en la lista. |

---

## 3. Hoja de registro del observador

Una hoja por participante. Rellena una fila por tarea; los valores van luego al
CSV (`t1_ok`, `t1_seg`, `t1_err`, …).

**Participante:** `____`  ·  **Rol:** `______________`  ·  **Fecha:** `__________`

| Tarea | ¿Completó? (sí/no) | Tiempo (s) | Nº errores | Notas / dónde se atascó |
|-------|--------------------|------------|------------|--------------------------|
| T1 |  |  |  |  |
| T2 |  |  |  |  |
| T3 *(si aplica)* |  |  |  |  |

*Error = acción incorrecta, camino equivocado recuperado, o petición de ayuda.*

---

## 4. Cuestionario SUS (System Usability Scale) — español

Responde según tu grado de acuerdo con cada frase, de **1 = totalmente en
desacuerdo** a **5 = totalmente de acuerdo**. Piensa en tu experiencia con el
sistema durante esta sesión.

| # | Afirmación | 1 | 2 | 3 | 4 | 5 |
|---|------------|---|---|---|---|---|
| 1 | Creo que me gustaría usar este sistema con frecuencia. | ☐ | ☐ | ☐ | ☐ | ☐ |
| 2 | Encontré el sistema innecesariamente complejo. | ☐ | ☐ | ☐ | ☐ | ☐ |
| 3 | Pensé que el sistema era fácil de usar. | ☐ | ☐ | ☐ | ☐ | ☐ |
| 4 | Creo que necesitaría apoyo técnico para poder usar este sistema. | ☐ | ☐ | ☐ | ☐ | ☐ |
| 5 | Encontré que las funciones del sistema estaban bien integradas. | ☐ | ☐ | ☐ | ☐ | ☐ |
| 6 | Pensé que había demasiada inconsistencia en el sistema. | ☐ | ☐ | ☐ | ☐ | ☐ |
| 7 | Imagino que la mayoría aprendería a usar este sistema muy rápido. | ☐ | ☐ | ☐ | ☐ | ☐ |
| 8 | Encontré el sistema muy incómodo de usar. | ☐ | ☐ | ☐ | ☐ | ☐ |
| 9 | Me sentí muy seguro/a al usar el sistema. | ☐ | ☐ | ☐ | ☐ | ☐ |
| 10 | Necesité aprender muchas cosas antes de poder empezar a usarlo. | ☐ | ☐ | ☐ | ☐ | ☐ |

**Cálculo (lo hace `tabular_usabilidad.py`, no a mano):** ítems impares suman
`respuesta − 1`; ítems pares suman `5 − respuesta`; el total (0–40) se multiplica
por 2.5 para dar un puntaje **0–100**. Referencia: ≥68 aceptable, ≥85 excelente.

---

## 5. Del papel al CSV

Vuelca cada participante como una fila en un CSV con la cabecera de
`respuestas_ejemplo.csv` y ejecuta:

```bash
python -m scripts.tabular_usabilidad tests/eval/usabilidad/respuestas_reales.csv
```

Obtendrás la tabla por participante y los agregados por rol (completitud, tiempo,
errores y SUS medios). Los roles con solo 2 tareas dejan las celdas `t3_*` vacías.
