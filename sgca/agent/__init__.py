"""Agente de IA del sistema (solo lectura, Exclusión #1 del contrato).

El agente JAMÁS ejecuta acciones sobre producción: solo consulta conocimiento y
genera texto. Toda la generación con el LLM local (Ollama) pasa por
``cliente_llm.ClienteLLM``, que fuerza el tamaño de ventana de contexto en cada
llamada.
"""
