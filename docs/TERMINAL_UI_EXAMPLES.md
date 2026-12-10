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

Las cifras comparan la versión anterior con el rediseño inicial. Los ejemplos de color
de esta página usan la jerarquía actual.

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

## Color de terminal

Verde indica confirmación, ejecución completada o integridad verificada. Amarillo señala
indicios tentativos, advertencias o cobertura incompleta. Rojo marca errores. Cian destaca
estructura e información técnica. El gris acompaña referencias y otros metadatos.

Extracto del mismo workspace sintético, con color a 96 columnas.

![Consola ZeroScope con cobertura incompleta en amarillo, protocolo confirmado en verde y procedencia en gris](assets/terminal-color.svg)

El recuento de operaciones conserva las etiquetas en la versión sin color.

```text
OPERATIONS ─────────────────────────────────────────────────────────────────────────────────────
Recorded steps: completed 3 | partial 1 | skipped 1
Partial (1)  gobuster http://192.0.2.10:80 (3 failed requests)
Skipped (1)  greeting tcp/3389 (not selected)
```

`--color` va antes del subcomando. `auto` detecta la terminal y es el valor predeterminado.
`never` produce salida plana. `always` emite color incluso si stdout pasa por una tubería.
Un `NO_COLOR` con valor o `TERM=dumb` desactiva el color en los tres modos. Cada terminal
determina los tonos concretos.

```bash
zeroscope --color auto summary -w "$WORKSPACE" | tee resumen.txt
zeroscope --color never summary -w "$WORKSPACE"
```

Para ver colores y guardar un archivo limpio en Bash o Zsh, este filtro muestra la salida
original por stderr y entrega a `tee` el texto sin formato de Rich.

```bash
zeroscope --color always summary -w "$WORKSPACE" |
  python3 -u -c '
import re, sys
for line in sys.stdin.buffer:
    sys.stderr.buffer.write(line)
    sys.stdout.buffer.write(re.sub(rb"\x1b\[[0-9;]*m", b"", line))
' | tee resumen.txt >/dev/null
```

Un `tee resumen.txt` aplicado directamente a `--color always` guarda las secuencias ANSI
que recibe. Los campos `stdout` y `stderr` de la auditoría de la CLI se guardan en texto
plano también en el modo forzado. Las salidas originales de herramientas externas siguen
conservándose según la política de evidencias del workspace.

En Windows PowerShell, `zeroscope --color never summary -w $workspace | Tee-Object -FilePath resumen.txt`
es la variante de archivo plano. En una terminal interactiva compatible, pruebe `auto`
directamente, también en la terminal integrada de VS Code.

## Informes de Obsidian

`report export --format obsidian` genera notas con callouts nativos. Los informes Markdown
convencionales conservan el formato habitual. Fuera de Obsidian los callouts se leen como
citas Markdown con su etiqueta de tipo. [Sintaxis de callouts de Obsidian](https://obsidian.md/help/callouts)

> [!info] Estado general
> **Cobertura registrada.** incomplete

> [!warning] Cobertura e indicios
> Revise las incógnitas y el alcance registrado.

> [!success] Protocolos confirmados
> Confirmaciones de protocolo registradas: **5**. La procedencia de productos y versiones
> se indica en la tabla.

> [!danger] Error de integridad
> Importaciones con error: **1**. Revise sus referencias en el manifiesto.

> [!note] Lectura del informe
> Revise posibles datos sensibles antes de compartirlo.

El ejemplo de integridad corresponde a una copia sintética con un original alterado para
probar la detección. La tabla distingue 🟢 protocolo confirmado, 🟡 tentativo, ⚪ desconocido
o etiqueta de puerto y 🔵 reportado por una fuente. 🔴 identifica errores en los estados de
operaciones e integridad.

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
