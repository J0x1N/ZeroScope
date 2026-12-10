# Revisión conservadora de OSCP+ y ZeroScope

> **Actualización posterior:** esta revisión describe el comportamiento anterior al
> endurecimiento. NFS automático y la ejecución UDP de Nmap están bloqueados, y `--ports-only`
> rechaza combinaciones incompatibles. Continúan existiendo otras operaciones activas. No se ha
> construido ni verificado una distribución local aislada: se recomienda no utilizar ZeroScope
> durante el examen. Las entradas históricas siguientes no describen esos bloqueos actuales.

Fecha: 9 de diciembre de 2026. Revisión estática del árbol de trabajo sobre el commit
`8f0f9f8e1d1a2e71ce9d54451feec5c0e30cc3ee`. No se han ejecutado escaneos ni pruebas de red.
Este documento describe el código revisado; no configura ni desactiva técnicamente nada.
No es una aprobación de ZeroScope ni una garantía de cumplimiento. Las reglas y las instrucciones
individuales del examen pueden cambiar: el candidato debe comprobarlas antes de comenzar.

## Fuentes y alcance de las aclaraciones

- [Guía oficial OSCP+](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide),
  consultada el 9 de diciembre: permite herramientas de enumeración dentro de sus restricciones;
  prohíbe, entre otras cosas, explotación automática, escáneres masivos de vulnerabilidades,
  spoofing y el uso de chatbots de IA. La presencia de una herramienta en la guía no aprueba
  automáticamente todas sus opciones o funcionalidades.
- [FAQ oficial](https://help.offsec.com/hc/en-us/articles/4412170923924-OSCP-Exam-FAQ):
  los chatbots no están permitidos durante el examen **ni durante la elaboración del informe**.
  Esta revisión asistida se realiza antes del examen; no se debe usar este asistente entonces.
- El usuario ha facilitado el texto de dos respuestas privadas del ticket **460397**. No son
  documentos públicos ni se han comprobado independientemente. El 3 de diciembre de 2026 a
  las 08:35 UTC, OffSec indicó que se pueden usar herramientas y scripts propios, incluida la
  enumeración automática, sujetos a las restricciones, que el candidato debe conocer sus funciones
  y herramientas externas y documentar el código, los comandos y las salidas completos. El 5 de
  diciembre a las 00:29 UTC confirmó que el desarrollo previo con asistencia de IA está permitido
  si la herramienta resultante no contiene IA ni LLM y cumple todas las restricciones; también
  indicó que código completo, comandos y salidas pueden incluirse como apéndice del informe.
  El usuario señala que el 9 de diciembre OffSec reiteró esencialmente la respuesta general sin
  revisar el repositorio ni aprobar el proyecto. Ninguna respuesta aportada aprueba una función
  concreta de ZeroScope.

La categoría **1** significa respaldo expreso de una condición general en esas aclaraciones, no
aprobación del proyecto. **2** significa aparentemente compatible, sin confirmación individual;
**3**, cuestión dudosa que requiere consulta; **4**, excluido de la configuración propuesta. Las
categorías 3 y 4 no implican por sí mismas que OffSec haya prohibido la función. A efectos del
examen se excluyen todas las operaciones de las categorías 3 y 4, hasta recibir una respuesta
escrita aplicable. La categoría se refiere al uso y contexto indicados, no a una certeza jurídica.

## Configuración propuesta

**Examen:** no usar ZeroScope para contactar máquinas del examen ni ejecutar sus comandos de red.
Limitar su posible uso a funciones locales de categoría 2, después de comprobar las condiciones
de adquisición y conservación de los datos. No hay un perfil de examen aplicado por el programa:
esta exclusión es una decisión operativa del candidato, no un bloqueo técnico. Si no se puede
asegurar la procedencia de un archivo o cumplir la obligación de documentación, no importarlo.
No se prescribe ninguna secuencia de escaneo. Para una propuesta menos restrictiva es necesaria
una aclaración escrita sobre las funciones concretas y una nueva revisión del comportamiento real.

**Laboratorio:** el catálogo existente y `scripts/lab/` pueden evaluarse en un entorno desechable,
aislado y autorizado, separado de los datos y la configuración del examen. Su resultado no demuestra
admisibilidad en el examen. No usar el laboratorio contra objetivos del examen.

## Evaluación de una variante exclusivamente local

No se ha producido una distribución local separada. El punto de entrada actual registra comandos
de enumeración y funciones locales en la misma aplicación, que conserva módulos de sockets y de
ejecución de herramientas externas. Ocultar comandos, usar `--dry-run` o una variable de entorno
no constituye una frontera de aislamiento. Las pruebas simuladas bloquean conexiones durante
las pruebas, no en una instalación normal. Sin una distribución separada, inspección de sus
dependencias y una barrera de ejecución verificable frente a acceso a red, no puede garantizarse
que la variante sea exclusivamente local. Por el criterio del usuario, **no usar ZeroScope durante
el examen**, tampoco como organizador local. El proyecto de laboratorio sigue separado de esa
recomendación y conserva sus demás capacidades; estos bloqueos también se aplican al programa
compartido que usa el laboratorio.

## Clasificación de funciones y efectos

| Categoría | Función y argumentos relevantes | Efectos y criterio | Código |
| --- | --- | --- | --- |
| 1 | Herramientas propias de enumeración; desarrollo previo asistido por IA | Respaldo **general y condicionado** del ticket aportado, siempre sin IA/LLM en la herramienta y cumpliendo las restricciones y la documentación completa. No es aprobación de ZeroScope ni de una operación concreta. | [Catálogo](../src/zeroscope/cli/enumeration.py), [declaración del proyecto](../pyproject.toml) |
| 2 | `--help`, `--version`, `doctor`, `--dry-run` | Inspección local de ayuda, versiones o planes; `doctor` puede ejecutar herramientas locales para consultar versiones. `--dry-run` no ejecuta herramientas ni conexiones, pero con un workspace existente la auditoría puede escribir eventos y capturas locales. No demuestra qué responderá un objetivo. | [CLI](../src/zeroscope/cli/main.py), [enumeración](../src/zeroscope/cli/enumeration.py), [auditoría](../src/zeroscope/reporting/audit.py) |
| 2 | `init`, `status`, vistas `targets`, `services`, `resources`, `imports`, `import-info`, `summary`, `inventory`, `windows`, `map`, `dashboard`, `target show`, `findings` | Tratamiento local; varias operaciones registran comandos y pueden escribir auditoría. `analyze` y `findings review` actualizan datos locales; sus hallazgos son interpretación, no pruebas independientes ni verificación automática de vulnerabilidades. | [CLI principal](../src/zeroscope/cli/main.py), [resúmenes](../src/zeroscope/cli/summary.py), [motor local](../src/zeroscope/findings/engine.py) |
| 2 | Importación de Nmap, Gobuster, curl, HAR, Burp, LDAP y DNS; `--omit-body` cuando disponible | Lee y procesa archivos existentes, sin ejecutar las operaciones de origen. La admisibilidad de su obtención, contenido y conservación debe comprobarse por separado. Omitir cuerpos no borra el original externo ni garantiza la eliminación de secretos de metadatos o cabeceras. | [Importación](../src/zeroscope/cli/main.py), [almacenamiento](../src/zeroscope/storage/database.py) |
| 2 | `evidence`, `audit check`, `audit permissions`, `audit reconcile`, `audit export`, `report`, `report export`, `retention`, `sanitize-workspace` | Funciones locales con efectos distintos: comprobación, restauración o exportación de archivos, adición de eventos de reconciliación y creación de una copia saneada que omite datos, sin borrar el original. `audit check` solo verifica referencias externas indicadas explícitamente. Las exportaciones privadas pueden contener datos sensibles y la redacción es limitada. Verificar permisos y destinos y valorar documentación y conservación antes de usarlos. | [CLI](../src/zeroscope/cli/main.py), [reconciliación](../src/zeroscope/reporting/reconciliation.py), [paquetes](../src/zeroscope/reporting/package.py) |
| 3 | Inventario TCP Nmap: `tcp-basic`, `tcp-common`, `tcp-full`, `--ports-only`, `--no-service-detection` | Nmap usa conexión TCP, `-n`, `-Pn`, `--disable-arp-ping`, `-sT` y límites de tasa/paralelismo. Los perfiles cubren 16, 1.000 o 65.535 puertos; el predeterminado es el completo. La guía y el ticket respaldan la enumeración en general, sin confirmar cada combinación de ZeroScope. Incluso conectar puede afectar servicios; excluir hasta aclaración escrita según el criterio adoptado. | [Plan Nmap](../src/zeroscope/execution/nmap.py), [descubrimiento](../src/zeroscope/cli/discovery.py) |
| 3 | Lectura de saludo `banner`; sondeos TLS `tls` | Abren conexiones; la lectura de banner no envía datos de aplicación, TLS negocia y obtiene certificado sin validar confianza. No hay confirmación individual; excluir por prudencia. | [Sondas](../src/zeroscope/execution/probes.py), [TLS](../src/zeroscope/execution/tls.py) |
| 3 | DNS `dns`, `--domain`, `--ad-srv`; LDAP `ldap` | `dig` consulta al objetivo con `+norecurse`, `+nosearch`, `+tcp` y reintentos limitados; puede solicitar reverso, SOA/NS y SRV fijos. `ldapsearch -x` consulta rootDSE anónimamente y no valida el certificado en LDAPS. No son consultas pasivas y no están confirmadas individualmente. | [Protocolos](../src/zeroscope/execution/protocols.py), [CLI](../src/zeroscope/cli/enumeration.py) |
| 3 | SMTP/POP3/IMAP/FTP y STARTTLS; `smb`, SMB2 y NetBIOS | Las consultas automáticas solicitan capacidades o negocian protocolos; SMB2 negocia sin iniciar sesión, NetBIOS realiza una consulta UDP. Sus posibles efectos y categorías concretas no tienen confirmación escrita individual. | [Selección](../src/zeroscope/execution/selection.py), [metadatos](../src/zeroscope/execution/metadata.py), [sondas](../src/zeroscope/execution/probes.py) |
| 3 | RDP, RPC y NFS; SNMPv3 | RDP negocia y puede iniciar TLS; RPC consulta el portmapper; si aparece mountd, se puede solicitar la lista de exportaciones NFS sin montarlas. Tras UDP puede solicitarse descubrimiento SNMPv3. No se ha confirmado cada operación; excluir. La advertencia del programa que declara deshabilitada la lista NFS **contradice el código**. | [Mensaje](../src/zeroscope/cli/enumeration.py), [encadenamiento](../src/zeroscope/cli/session.py), [sondas](../src/zeroscope/execution/probes.py) |
| 3 | HTTP `HEAD`; `--metadata-only` | Solicita cabeceras activamente; no garantiza que un servidor se comporte sin efectos secundarios. En `scan`, restringe operaciones web y desactiva detección de servicios, pero no desactiva todos los demás seguimientos de protocolo. No confirma admisibilidad ni elimina datos sensibles de cabeceras. | [Ejecución web](../src/zeroscope/execution/web.py), [sesión](../src/zeroscope/cli/session.py), [CLI](../src/zeroscope/cli/enumeration.py) |
| 4 | `scan` predeterminado, secuencias automáticas, `--resume`, `--skip` | Combina inventario completo, identificación y seguimientos seleccionados por puertos o etiquetas, sin confirmación por etapa; también puede hacer conexiones de salud. La reanudación conserva pasos anteriores y avisa si cambiaron opciones. `--skip` afecta tipos seleccionados, no es una política general verificada. Excluido por amplitud y efectos condicionados. | [Flujo](../src/zeroscope/cli/enumeration.py), [selección](../src/zeroscope/execution/selection.py), [salud](../src/zeroscope/execution/health.py) |
| 4 | Detección Nmap `--service-detection`, `-sV`, `--datadir` | Envía sondas activas, incluidas consultas de protocolo, HTTP y sondas relacionadas con Kerberos y LDAP. El programa limita sondas y comprueba la ausencia de scripts de versión; ello no convierte cada sonda en aprobada por OffSec. Excluida hasta aclaración y revisión de bytes y herramientas efectivamente instaladas. | [Nmap](../src/zeroscope/execution/nmap.py), [datos](../src/zeroscope/execution/nmapdata.py) |
| 4 | `udp`, `--udp`, Nmap `-sU` | 22 puertos seleccionados y posibles sondeos dependientes de protocolo; requiere privilegios apropiados. La procedencia de la base de cargas de UDP no queda demostrada por la lista de sondas de versión. Excluido por la incertidumbre documentada más abajo. | [Nmap](../src/zeroscope/execution/nmap.py), [datos](../src/zeroscope/execution/nmapdata.py) |
| 4 | `web`, `--get`, `--check-references`, `--max-references`, `--web-url` | Puede solicitar raíz, robots, OPTIONS, sitemap, security.txt, rutas de prueba y referencias del mismo origen, incluidos scripts y mapas fuente. Puede conservar contenido y cabeceras. No hay redirecciones automáticas de curl; las referencias pueden provocar solicitudes posteriores. Excluido por la duda sobre contenido descargado y alcance. | [Web](../src/zeroscope/execution/web.py), [sesión](../src/zeroscope/cli/session.py) |
| 4 | Gobuster, `--wordlist`, `--no-wordlist`, `--gobuster-method`, `--threads`, `--delay`, `--extensions`, `--max-requests` | Enumeración de rutas con HEAD o GET; si está disponible puede usarse una lista predeterminada. Límites y filtros reducen carga o alcance, pero no prueban admisibilidad ni ausencia de efectos. `--no-wordlist` no desactiva las demás solicitudes web. Excluido por prudencia. | [Web](../src/zeroscope/execution/web.py), [listas](../src/zeroscope/execution/wordlist.py), [CLI](../src/zeroscope/cli/enumeration.py) |
| 4 | `scripts/lab/` y evaluador | Los servicios ficticios y su evaluación son para laboratorio; no son una configuración de examen. Su uso activo puede generar tráfico local y debe quedar aislado. | [Laboratorio](../scripts/lab/) |

El catálogo revisado no expone argumentos arbitrarios a herramientas externas ni una función
integrada de explotación automática, ataques de credenciales, escáner de vulnerabilidades,
spoofing, poisoning o IA/LLM. Es una conclusión limitada a la revisión estática, no una prueba
exhaustiva de todas las dependencias, bibliotecas y estados de ejecución. La guía regula las
funciones reales, no solo el nombre de la herramienta.

Las opciones de carga `--load`, `--max-rate`, `--max-parallelism`, `--max-connections`,
`--threads`, `--delay` y `--gobuster-timeout` ajustan límites o esperas; ninguna sustituye una
evaluación de efectos o autorización. Los filtros `--exclude-status`, `--exclude-length`,
`--strict-wordlist` y `--skip-unsafe-words` afectan selección o presentación y no convierten una
enumeración en pasiva. `--workspace` selecciona almacenamiento, `--create-workspace` se acepta por
compatibilidad y la creación puede ser automática, y `--verbose` modifica detalle de presentación.
Una ejecución real puede guardar resultados parciales y actualizar automáticamente el análisis
local incluso después de una interrupción; un resumen no sustituye los comandos y salidas originales.
Los scripts auxiliares de distribución y manifiestos son preparación local, no una operación de
examen aprobada; cualquier descarga de dependencias requiere considerar su propia conexión y el
entorno. Los scripts de benchmark y laboratorio no forman parte de la configuración de examen.

## Hallazgos que requieren atención

1. **NFS contradice el mensaje de desactivación.** `DISABLED` en
   [enumeration.py](../src/zeroscope/cli/enumeration.py) declara deshabilitada la enumeración de
   exportaciones NFS, pero [session.py](../src/zeroscope/cli/session.py) puede solicitarla tras
   identificar mountd mediante RPC, salvo que se omita NFS. La tabla histórica de operaciones ya
   describe esa consulta. No confiar en el mensaje para decidir el alcance. La corrección del
   mensaje o del comportamiento queda pendiente y fuera de esta revisión de documentación.
2. **`--ports-only` no es una barrera global.** En el flujo de `scan`, la identificación de
   servicios explícitamente solicitada, `--web-url` y `--tls-port` se procesan antes de omitir
   seguimientos; `--udp` puede añadir UDP después. `--metadata-only` también permite otros
   protocolos. No combinar opciones suponiendo que estos nombres imponen un perfil seguro.
3. **La garantía histórica sobre UDP necesita verificarse.** La lista y hashes de
   [nmapdata.py](../src/zeroscope/execution/nmapdata.py) filtran `nmap-service-probes`, pero no
   incluyen explícitamente `nmap-payloads` entre los datos de las versiones declaradas en
   [nmapreleases.py](../src/zeroscope/execution/nmapreleases.py). El inventario también detecta
   archivos `nmap-*` adicionales en el directorio de instalación y puede rechazar una instalación
   diferente: no se afirma que los acepte sin verificar. Nmap documenta que
   [`nmap-payloads` contiene cargas de algunas sondas UDP](https://nmap.org/book/nmap-payloads.html)
   y que [busca datos fuera de `--datadir` cuando faltan](https://nmap.org/book/man-misc-options.html).
   La ruta realmente consultada para ese archivo y los bytes emitidos por las compilaciones
   concretas no se han comprobado en esta revisión; por ello no se puede asegurar que todas las
   cargas UDP efectivas estén cubiertas por el filtro. Excluir UDP, sin afirmar que se haya
   observado una carga concreta ni que su presencia demuestre un incumplimiento.
4. **Contenido del examen.** La guía restringe descargar aplicaciones, archivos y código fuente
   del entorno del examen, con una excepción condicionada a la necesidad para comprometer una
   máquina y a su eliminación posterior. No se deduce de ello una prohibición automática de cada
   respuesta HTTP, pero la conservación de páginas, scripts y otros archivos requiere una
   aclaración específica. Excluir la recuperación y conservación automática de esos contenidos
   mientras exista duda; respetar además las instrucciones particulares del examen.
5. **Herramientas y TLS.** ZeroScope llama a Nmap, curl, Gobuster, dig y ldapsearch y utiliza
   sockets/TLS de Python. La versión y opciones reales importan. Las consultas HTTPS y LDAPS
   indicadas no validan la confianza del certificado; no se debe interpretar el resultado como
   autenticación del servidor. Los controles de datos de Nmap no verifican íntegramente el sistema,
   bibliotecas compartidas ni todas las reglas de identificación.

## Trazabilidad y entrega

El ticket exige código, comandos y salidas completos. La auditoría conserva eventos y evidencias,
pero puede haber interrupciones, fallos de escritura, límites de captura, omisiones intencionadas,
datos externos no registrados o salidas anteriores a la auditoría. La captura de código toma los
archivos Python instalados y, si están disponibles, la declaración y los metadatos de distribución;
no demuestra por sí sola el código completo de todas las herramientas externas o del entorno.
La reconciliación registra discrepancias, no reconstruye lo que nunca se guardó. Los hashes
detectan algunas alteraciones con una referencia fiable, pero no prueban autenticidad frente a
quien pueda modificar simultáneamente registros y hashes. `audit` no se audita a sí mismo del
mismo modo que otros comandos. Una exportación redactada puede omitir información necesaria y
también retener secretos; una privada puede incluir evidencias y rutas sensibles.

El candidato debe revisar manualmente la integridad y completitud frente a la obligación escrita,
conservar los originales permitidos, añadir al informe código, comandos y salidas completos según
las instrucciones vigentes, y seguir el formato y procedimiento oficiales de entrega. Un paquete
de auditoría local no sustituye automáticamente el informe exigido ni demuestra cumplimiento.
No usar ningún chatbot durante el examen ni la fase de redacción del informe.

## Consultas pendientes a OffSec

Pedir aclaración escrita sobre los efectos concretos de sondas TCP y de protocolo, las consultas
anónimas LDAP/SMB/RPC/NFS/NetBIOS/SNMPv3, las cargas UDP efectivas y la conservación de respuestas
HTTP, scripts y mapas fuente. Describir la automatización y herramientas externas sin presentar
una respuesta general como aprobación individual. Confirmar qué archivos, evidencias y código
pueden retenerse y cómo documentar salidas truncadas o omitidas. Hasta recibir una aclaración
aplicable, mantener las exclusiones propuestas.

## Limitación registrada para la auditoría definitiva

El 10 de diciembre de 2026, una nueva consulta automática a la guía oficial devolvió HTTP 403 (la
anterior ya lo había hecho). La guía no se consultó y esta fase no se apoya en su texto vigente:
debe comprobarse manualmente antes de la auditoría definitiva. La fase de espacio de trabajo y
presentación no amplía capacidades ni operaciones de red; se mantienen todos los bloqueos,
incluidos UDP por Nmap y la enumeración de exportaciones NFS, y la recomendación de no utilizar
ZeroScope durante el examen. Superficie nueva para revisar, sin red: `--tee FILE` y
`report export --migrate-legacy` (opcional y reversible).
