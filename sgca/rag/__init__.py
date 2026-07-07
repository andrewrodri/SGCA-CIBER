"""Motor RAG de SGCA-Ciber (Fase 2).

Lectores de documentos, troceado, embeddings, almacén vectorial tras interfaz
y recuperador con RBAC. Absorbe el pipeline de *sovereign-rag* (BSD-3, ver
NOTICE) adaptándolo al stack del proyecto: pypdf en lugar de PyMuPDF, embeddings
locales vía Ollama, sin variables globales ni dependencias de consola.
"""
