# Ejemplos de presentación en terminal

Estos fragmentos proceden de datos sintéticos locales. Son ejemplos de presentación, no evidencias
de una evaluación real ni una aprobación de ZeroScope para OSCP+.

## Cobertura, terminal de 80 columnas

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

## Auditoría de una referencia externa no verificada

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
