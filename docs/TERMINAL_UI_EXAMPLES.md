# Ejemplos de presentación en terminal

Estos fragmentos proceden del workspace sintético `tests/overview_data.py`. Se generaron a partir
de los registros locales del fixture. La recomendación vigente para el OSCP+ es no usar ZeroScope
durante el examen.

## Comparación del rediseño

Se generó la vista predeterminada con la misma evidencia antes y después, con la salida
redirigida y sin color. El número de líneas incluye encabezados y separadores.

| Salida | Antes | Después |
| --- | ---: | ---: |
| Consola de 34 columnas | 370 | 146 |
| Consola de 80 columnas | 173 | 90 |
| Consola de 118 columnas | 143 | 77 |
| Informe Markdown | 178 | 135 |

### Consola de 80 columnas

Antes, el panel, las advertencias y las tarjetas repetían el inventario y los límites.
Fragmento del panel anterior.

```text
│ Open       21 FTP · 22 SSH · 80 http · 443 https · 445 smb2 · 3389           │
│            ms-wbt-server?                                                    │
│ Coverage   incomplete: the run was partial; 1 step did not finish; 1 open    │
│            port without an identified service                                │
╰──────────────────────────────────────────────────────────────────────────────╯
╭─ INCOMPLETE COVERAGE ────────────────────────────────────────────────────────╮
│ ▲ tcp-basic examined 16 of 65535 TCP ports; the state of the others is       │
│   unknown, not closed.                                                       │
```

Después, el resumen precede a los hallazgos y al inventario. Los pasos se agrupan por
estado y motivo. Se muestran extractos de ambas secciones.

```text
ZEROSCOPE                              v0.1.0 · ● recorded · coverage incomplete
OSCP+: compliance not confirmed. Do not use ZeroScope during the exam.

EXECUTIVE SUMMARY ──────────────────────────────────────────────────────────────
Target    192.0.2.10
Run       2026-12-06 18:22 UTC · 1m 42s · partial
Profile   tcp-basic
6 recorded open ports · 5 protocols confirmed
Still unknown: 1 step did not finish. 1 open port without an identified service

OPERATIONS ─────────────────────────────────────────────────────────────────────
Recorded steps: completed 3 | partial 1 | skipped 1
Partial (1)  gobuster http://192.0.2.10:80 (3 failed requests)
Skipped (1)  greeting tcp/3389 (not selected)
```

En una terminal estrecha la tabla se convierte en filas apiladas. El estado escrito distingue
el protocolo observado de una etiqueta convencional incluso con el color desactivado.

```text
21/tcp open  FTP
  vsFTPd 3.0.5  Protocol confirmed
  | declared by banner #3 | #1
```

`summary --all` conserva la cobertura paso a paso, otros protocolos y detalles web.
`inventory`, `map` y `target show --verbose` permiten consultar el inventario y las
observaciones originales que respaldan el resumen.

### Informe Markdown

Antes, el informe presentaba las respuestas brutas al principio y los identificadores de
importación eran texto. Fragmento de esa tabla.

```markdown
| Target | Port | Query | Attribute | Value | Import |
| --- | --- | --- | --- | --- | --- |
| 192\.0\.2\.10 | 22 | greeting | protocol\_from\_greeting | SSH | 2 |
| 192\.0\.2\.10 | 22 | greeting | bytes | 42 | 2 |
```

Después, el informe dedica la primera sección al alcance, la cobertura y la integridad.
La fila de servicio distingue la confirmación del protocolo y la declaración de versión.
Los enlaces numéricos llevan al manifiesto del informe. Los originales conservados
siguen disponibles en el workspace mediante `evidence`.

```markdown
| Target | Port | State | Service / product / version | Identification | Source | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| 192\.0\.2\.10 | 22/tcp | open | SSH OpenSSH 9\.6p1 | Protocol confirmed | banner; product/version declared: banner \#2 | [#1](#evidence-1), [#2](#evidence-2) |
```

## Ejemplos anteriores de seguridad de presentación

### Cobertura, terminal de 80 columnas

Antes, un salto de línea creado por la interfaz se mostraba como un carácter escapado:

```text
│ Coverage   incomplete: the run was partial; 1 step did not finish; 1 open    │
│            port without an identified service\x0aNot requested: TCP: 16 of   │
│            65535 ports; UDP not scanned; ...                                 │
```

Después, el separador creado por la interfaz ocupa su propia línea y se muestra la recomendación
vigente sobre el examen:

```text
ZEROSCOPE                              v0.1.0 · ● recorded · coverage incomplete
────────────────────────────────────────────────────────────────────────────────
OSCP+: compliance not confirmed. Do not use ZeroScope during the exam.
│ Coverage   incomplete: the run was partial; 1 step did not finish; 1 open    │
│            port without an identified service                                │
│            Not requested: TCP: 16 of 65535 ports; UDP not scanned; ...        │
```

El tratamiento de los datos de origen es distinto: un carácter de control recibido de una
evidencia se sigue representando de forma visible, por ejemplo `\x1b`, sin ejecutarlo en la
terminal. La presentación no modifica la evidencia almacenada ni interpreta secuencias de escape
textuales como instrucciones.

### Auditoría de una referencia externa no verificada

Antes, la referencia y la incidencia se repetían como dos objetos JSON:

```text
{"category": "external-generated", "event_id": "fictional", "path": "/tmp/report.md", "sha256": "0000000000000000000000000000000000000000000000000000000000000000", "status": "unverified"}
{"category": "external-generated", "event_id": "fictional", "kind": "unverified-file-reference", "path": "/tmp/report.md", "sha256": "0000000000000000000000000000000000000000000000000000000000000000", "status": "unverified"}
```

Después, se muestran una vez todos los campos asociados a la incidencia:

```text
Audit: discrepancies
Audit cannot guarantee that all original outputs were captured or retained;
review the evidence and documentation manually.
Issues (1)
- kind: unverified-file-reference
  status: unverified
  category: external-generated
  event_id: fictional
  path: /tmp/report.md
  sha256: 0000000000000000000000000000000000000000000000000000000000000000
```

Una referencia no verificada no se presenta como ausente o dañada. Los colores refuerzan los
estados cuando están disponibles; sus nombres también aparecen en terminales sin color.
