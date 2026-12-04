"""Describe Nmap-reported identification methods without asserting certainty."""


def service_provenance(row: dict, language: str = "en") -> str:
    method = row.get("service_method")
    confidence = row.get("service_confidence")
    es = language == "es"
    if row.get("port_based_label") or method == "table":
        result = "etiqueta por puerto" if es else "port-based label"
        if confidence is not None:
            result += f"; {'confianza' if es else 'confidence'} {confidence}/10"
        return result
    if method == "probed":
        result = "sondas según Nmap" if es else "probe-reported by Nmap"
        if confidence is not None:
            result += f"; {'confianza' if es else 'confidence'} {confidence}/10"
        if not row.get("service"):
            result += "; " + ("nombre de servicio ausente" if es else "service name missing")
        if not row.get("product") or not row.get("version"):
            result += "; " + (
                "producto o versión incompletos" if es else "product or version incomplete"
            )
        return result
    return "método desconocido" if es else "method unknown"
