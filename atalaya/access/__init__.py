"""Broker de acceso remoto (etapa 7): plano de control de quién entra a qué equipo, cuándo y por qué.

Atalaya no transporta el tráfico de la sesión: decide, aprueba, emite credenciales de un solo uso,
registra todo en un log de auditoría encadenado y cruza los accesos con el modelo y la detección.
"""
from .audit import verify
from .broker import (AccessError, approve, close_session, deny, import_config, is_critical, issue_credential,
                     request_access, revoke, start_session, sweep)
from .analyze import analyze
from .store import normalize

__all__ = ["AccessError", "analyze", "approve", "close_session", "deny", "import_config", "is_critical",
           "issue_credential", "normalize", "request_access", "revoke", "start_session", "sweep", "verify"]
