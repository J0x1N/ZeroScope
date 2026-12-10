# Preparación de la release de laboratorio

Fecha de revisión: 9 de diciembre de 2026. Destino: laboratorios autorizados y desarrollo. No se
ha publicado ni etiquetado una versión. El proyecto conserva operaciones activas de red: debe
utilizarse únicamente en entornos autorizados. **Se recomienda no utilizar ZeroScope durante el
examen OSCP+.** Las respuestas privadas del ticket 460397, facilitadas por el usuario, son
aclaraciones generales condicionadas y no aprueban ZeroScope. La
[guía oficial](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide) se consultó
para esta revisión.

## Identidad de la candidata

Se propone `0.1.0rc1` como versión candidata PEP 440 para laboratorio, seguida de `0.1.0` estable
solo después de cerrar la lista siguiente. Es una propuesta: `pyproject.toml`, `uv.lock` y la
CLI indican actualmente `0.1.0`. No se ha modificado la versión ni creado un artefacto con la
identidad propuesta. Una prerelease `0.1.0rc1` ordena antes que `0.1.0`; para probarla, usar un
entorno nuevo y no suponer que un instalador actualizará una `0.1.0` existente a la candidata.

El código revisado parte de `f2be382bbfd9203076b59641a7ce7309aa605dbb`. Esta preparación añade
documentación y corrige una expectativa del guion de laboratorio, por lo que la futura revisión
congelada de la candidata tendrá su propia identidad y deberá validarse. No se ha modificado el
motor. El directorio `dist/` existente contiene candidatos históricos de macOS: el manifiesto
inspeccionado declara un árbol modificado basado en `2d7d60a`, versión `0.1.0`; **no es un
artefacto de esta candidata ni evidencia de que se haya validado**.

Las dependencias directas de ejecución y desarrollo están fijadas en `pyproject.toml`; las
transitivas y hashes constan en `uv.lock` y en los archivos separados de `requirements/`. La
metadata declara Python `>=3.11`, lo que no equivale a haber validado todas sus versiones y
plataformas. La matriz CI está configurada para Linux, Windows y macOS con Python 3.11, 3.13 y
3.14; no se han consultado resultados de CI para la candidata. Las instalaciones de Nmap para
identificación de versiones están restringidas a compilaciones revisadas concretas; una
actualización de Nmap puede provocar que esa identificación se rechace.

## Registro de validación

| Entorno | Evidencia y alcance | Estado para la candidata |
| --- | --- | --- |
| Kali Linux amd64 | El usuario informa de 937 pruebas superadas el 9 de diciembre en `master`, árbol limpio, commit `f2be382`, ZeroScope 0.1.0 y Nmap `7.991+dfsg-1kali1`; sin fallos ni skips reportados. Ejecutó `PYTHONPATH="$PWD/src" .venv/bin/python -m pytest -q`, con resultado `937 passed in 94.51s (0:01:34)`, Ruff check correcto y 134 archivos correctamente formateados. pipx funcionó con Python 3.14.10; no se imprimió la versión exacta de Python de la `.venv` de pytest. | Validación comunicada por el usuario para ese commit, no reejecutada ni contrastada aquí con el log original. Falta validar la revisión de publicación y el guion de laboratorio modificado. |
| Kali: privacidad POSIX | El usuario comprobó un workspace nuevo con `umask 000`, sin permisos inseguros detectados. | Comprobación técnica puntual, no garantía para archivos antiguos, otras cuentas o sistemas. |
| Windows | El usuario revisó manualmente la ACL de un workspace nuevo con `f2be382`: herencia protegida, acceso limitado al propietario, SYSTEM y Administradores; el directorio padre tenía permisos más amplios. Existen resultados históricos de pruebas en Windows para versiones anteriores en [la auditoría](SECURITY_AUDIT.md). | No hay una ejecución completa ni instalación limpia de la candidata verificadas en Windows. La inspección automática de ACL sigue sin implementarse y muestra `unverified`; no extrapolar la revisión manual a otros workspaces. |
| macOS ARM64 | En esta revisión se comprobaron localmente `--version`, `--help`, dependencias instaladas, Ruff y pruebas simuladas de los bloqueos con CPython 3.14.10. | No se validó una instalación limpia, Nmap real ni la candidata en este Mac. La `.venv` actual no contiene `pip`. |
| Laboratorio avanzado | El usuario informa de una ejecución sintética de `368a53f` y reevaluación sin nuevo escaneo en `dd8d8e0`: 65.535 TCP examinados, 10/10 abiertos, 5 protocolos correctos, 1 indicio tentativo compatible, 4 desconocidos por evidencia insuficiente, 0 identificaciones incorrectas, 5 versiones correctas aplicables, 27/27 importaciones verificadas, 69 eventos y 705,6 s. | No atribuir este resultado a `f2be382` ni a una candidata posterior. Los artefactos permanecen en la VM Kali del usuario. Ver [detalle y limitaciones](ADVANCED_RECON_LAB.md#kali-run-and-later-reevaluation-reported-by-the-user). |

Las comprobaciones de esta revisión no ejecutaron escaneos ni la batería de 937 pruebas. Se
ejecutaron 43 pruebas locales simuladas de los bloqueos NFS, UDP y combinaciones incompatibles;
Ruff check y Ruff format pasaron. También se revisaron las ayudas locales, la versión y los
puntos de bloqueo. Estas verificaciones no sustituyen la ejecución completa de la release.

## Instalación conectada de laboratorio

Los pasos siguientes preparan entornos nuevos desde un checkout revisado y **no se han validado
como instalación limpia de esta candidata** en Kali o Windows. Requieren Python y `venv` con pip
funcional, acceso a las dependencias fijadas y herramientas externas instaladas por separado.
No instalan las dependencias de desarrollo en el entorno de ejecución. No ejecutar operaciones de
red de ZeroScope como comprobación de instalación.

En Kali, desde la raíz de la revisión elegida:

```sh
python3 -m venv .venv-lab
.venv-lab/bin/python -m pip install --require-hashes -r requirements/build.txt
.venv-lab/bin/python -m pip install --require-hashes -r requirements/runtime.txt
.venv-lab/bin/python -m pip install --no-build-isolation --no-deps .
.venv-lab/bin/python -m pip check
.venv-lab/bin/zeroscope --version
.venv-lab/bin/zeroscope --help
```

En Windows PowerShell, con el lanzador de Python y, por ejemplo, CPython 3.13 instalado:

```powershell
py -3.13 -m venv .venv-lab
.\.venv-lab\Scripts\python.exe -m pip install --require-hashes -r requirements/build.txt
.\.venv-lab\Scripts\python.exe -m pip install --require-hashes -r requirements/runtime.txt
.\.venv-lab\Scripts\python.exe -m pip install --no-build-isolation --no-deps .
.\.venv-lab\Scripts\python.exe -m pip check
.\.venv-lab\Scripts\zeroscope.exe --version
.\.venv-lab\Scripts\zeroscope.exe --help
```

En Windows hay que revisar las ACL efectivas del workspace, su directorio padre, archivos
temporales, copias y exportaciones con herramientas del sistema. La revisión manual comunicada
arriba cubrió un workspace concreto; ZeroScope no garantiza una ACL privada por sí solo.

## Actualización y recuperación

1. Identificar y conservar el código, versión y dependencias de la instalación que funciona.
   Hacer una copia privada y comprobable de cada workspace antes de actualizar: `analyze` puede
   migrar la base de datos y una versión anterior puede no leer la base migrada.
2. Obtener la nueva revisión por un canal de confianza; preparar un entorno nuevo separado usando
   los pasos de la plataforma, con sus propios archivos de dependencias. Comprobar versión, ayuda,
   `pip check` y operaciones locales con una copia sintética. No reutilizar como prueba los
   artefactos históricos de `dist/`.
3. Usar el entorno nuevo solo después de comprobarlo y conservar el anterior y sus dependencias.
   Si falla, volver al entorno anterior y restaurar la copia del workspace previa a la migración,
   en una ruta separada. No asumir que desinstalar o reinstalar revierte cambios de SQLite.
4. Proteger y revisar copias, comandos, rutas, cabeceras, informes y exportaciones, que pueden
   contener secretos. Los hashes ayudan a detectar cambios respecto de una referencia fiable, pero
   no prueban autenticidad si también se puede cambiar esa referencia. La auditoría no garantiza
   que todas las salidas originales se hayan capturado; la redacción es limitada.

## Checklist antes de publicar

- [ ] Revisar y aprobar la identidad `0.1.0rc1`; actualizar de forma coordinada la metadata y el
  lock cuando se autorice preparar el artefacto, sin añadir dependencias innecesarias.
- [ ] Congelar una revisión limpia con las correcciones de esta auditoría; guardar el commit y
  vincularlo con código, dependencias, plataforma, intérprete y resultados de cada validación.
- [ ] Confirmar la disponibilidad y procedencia de los logs de las 937 pruebas y del laboratorio
  avanzado. El resumen facilitado no sustituye los artefactos originales.
- [ ] Validar la revisión congelada con la batería completa y Ruff en la fase final autorizada;
  revisar los resultados reales de CI, sin inferirlos de la configuración.
- [ ] Validar instalación y actualización limpias de la revisión congelada en Kali y Windows;
  revisar el alcance de las ACL de Windows y las limitaciones de Nmap por plataforma.
- [ ] En un laboratorio aislado y cuando se autorice, ejecutar y revisar el guion corregido de
  extremo a extremo. La prueba anterior de `--ports-only --resume` era incompatible con el
  bloqueo; ahora comprueba su rechazo y ya no comprueba una reanudación exitosa.
- [ ] Revisar dependencias y procedencia de herramientas externas por un procedimiento aprobado;
  no se ha hecho una evaluación actual de vulnerabilidades de dependencias en esta revisión.
- [ ] Verificar que la documentación histórica no se interpreta como comportamiento actual y
  que las advertencias de privacidad, auditoría y OSCP+ acompañan al artefacto.
- [ ] Preparar copia de recuperación, evidencias de integridad verificables independientemente y
  notas de cambios; autorizar por separado cualquier etiqueta o publicación.

## Resultado de la revisión

Todavía **no se recomienda declarar la versión estable**. Faltan, como mínimo, la identidad y
artefacto de candidata vinculados a una revisión limpia, la validación del guion corregido y una
instalación limpia en cada plataforma que se quiera ofrecer. La comprobación de ACL de Windows es
manual y limitada. Las pruebas Kali y el laboratorio anteriores son evidencia útil de sus commits
respectivos, no una prueba automática de la revisión futura.
