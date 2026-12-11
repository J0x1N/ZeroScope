# Preparación de la release de laboratorio

Revisión inicial: 9 de diciembre de 2026; preparación final: 10 de diciembre de 2026. Destino:
laboratorios autorizados y desarrollo. No se
ha publicado ni etiquetado una versión. El proyecto conserva operaciones activas de red: debe
utilizarse únicamente en entornos autorizados. **Se recomienda no utilizar ZeroScope durante el
examen OSCP+.** Las respuestas privadas del ticket 460397, facilitadas por el usuario, son
aclaraciones generales condicionadas y no aprueban ZeroScope. La
[guía oficial](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide) se consultó
para esta revisión.

## Identidad de la candidata

Se mantiene `0.1.0` por decisión del usuario: coincide con `pyproject.toml`, `uv.lock` y la CLI.
La propuesta anterior `0.1.0rc1` queda sustituida; no se ha cambiado la versión, creado una
etiqueta ni publicado una release. La versión `0.1.0` se refiere a uso en laboratorio y no
convierte las validaciones pendientes en pruebas realizadas.

Las 937 pruebas comunicadas corresponden a `f2be382bbfd9203076b59641a7ce7309aa605dbb`. La
preparación documental y la corrección del guion de laboratorio se incorporaron después en
`7dd2e5d544028a84df0f935f3828da2871f9d8fb`. La revisión final incluirá los cambios pendientes y
tendrá su propia identidad. No se ha modificado el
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

**Actualización del 10 de diciembre de 2026 (correcciones finales).** La batería completa se
ejecutó en macOS ARM64: 1022 pruebas superadas y 1 omitida (requiere `dnsmasq` y `dig` reales);
`ruff check` y `ruff format --check` sin incidencias; sin escaneos ni herramientas externas
reales. Reproducción mínima en Kali (o Windows), desde la raíz del proyecto: crear el entorno
virtual y seguir la instalación del README (`pip install --require-hashes` sobre
`requirements/build.txt` y `requirements/development.txt`, y `pip install --no-build-isolation
--no-deps -e .`); después `python -m pytest -q`, `python -m ruff check .` y `python -m ruff
format --check .`. En Windows, `scripts\test-windows.ps1` ejecuta la batería con un directorio
temporal propio. Cualquier fallo distinto de la omisión indicada debe notificarse con la
versión de Python y de Nmap. Detalle en [la auditoría final](OSCP_FINAL_REVIEW.md#10-validación-definitiva-10-de-diciembre-de-2026).

Las comprobaciones de la revisión anterior no ejecutaron escaneos ni la batería de 937 pruebas. Se
ejecutaron 43 pruebas locales simuladas de los bloqueos NFS, UDP y combinaciones incompatibles;
Ruff check y Ruff format pasaron. También se revisaron las ayudas locales, la versión y los
puntos de bloqueo. Estas verificaciones no sustituyen la ejecución completa de la release.

El 10 de diciembre se modificó únicamente el laboratorio avanzado para generar su material TLS
temporal con OpenSSL. En macOS ARM64 y CPython 3.14.10 pasaron 23 pruebas de
`tests/test_advanced_lab.py`, incluyendo generación real local, permisos POSIX bajo `umask 000`,
rechazo de permisos inseguros, material distinto y limpieza en éxito y fallos simulados. Las pruebas no abrieron sockets ni
hicieron un escaneo. No se ha ejecutado el laboratorio completo tras este cambio ni se ha probado
esa generación en Kali o Windows; los resultados anteriores pertenecen a los commits indicados.

### Comprobación local de los informes de TCP y UDP almacenados

Desde la raíz del proyecto y con las dependencias de desarrollo ya instaladas, ejecute las
pruebas enfocadas. Usan fixtures y dobles de prueba. No requieren privilegios de administrador.

Kali:

```bash
PYTHONPATH=.:src:tests .venv/bin/python -m pytest -q tests/test_imported_udp.py tests/test_reporting.py tests/test_conservative_safety.py
.venv/bin/python -m ruff check .
.venv/bin/python -m ruff format --check .
```

Windows PowerShell:

```powershell
$env:PYTHONPATH = ".;src;tests"
.\.venv\Scripts\python.exe -m pytest -q tests/test_imported_udp.py tests/test_reporting.py tests/test_conservative_safety.py
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m ruff format --check .
```

Estas comprobaciones cubren la presentación local de evidencias UDP y los bloqueos existentes.
La revisión de informes del 11 de diciembre se comprobó en macOS. El registro de Kali que figura
arriba y la comprobación anterior de ACL en Windows corresponden a revisiones previas.

## Privacidad antes de publicar

La revisión del 10 de diciembre identificó un correo de autor personal en el historial Git. El
usuario desea mantenerlo privado y conservar los commits y hashes existentes: **no se ha reescrito
el historial**. Si ese historial se hace público, el correo seguirá presente aunque se configure
otro para futuros commits. No se ha comprobado ni cambiado la visibilidad del repositorio remoto.
El usuario ha pedido no reescribir el historial, cambiar su visibilidad ni crear otro repositorio.
Una publicación que exponga esos commits no puede garantizar la privacidad del correo ni excluir
la clave antigua. Esta revisión no crea repositorios ni commits y conserva los hashes históricos.

El archivo `LICENSE` conserva un seudónimo en el aviso de copyright. Su publicación y posible
relación con la identidad del autor deben revisarse por separado; esta preparación no altera el
aviso de licencia.

El 10 de diciembre se configuró la dirección `noreply` indicada por el usuario como `user.email`
local de este repositorio. En la sesión de comprobación, `git var GIT_AUTHOR_IDENT` y
`git var GIT_COMMITTER_IDENT` resolvieron ambos esa dirección. Variables de entorno u opciones
específicas de autor o committer pueden sobrescribirla en otra sesión.

Para otra copia, consultar en GitHub **Settings → Emails** la dirección `noreply` asignada y
activar la opción de mantener privado el correo. El usuario puede configurar esa dirección para
esa copia y comprobarla:

```sh
git config --local user.email "TU_DIRECCION_NOREPLY_DE_GITHUB"
git config --local --get user.email
```

Esto no modifica autores ni correos de commits anteriores. Véase la
[documentación de GitHub sobre el correo de los commits](https://docs.github.com/en/account-and-profile/how-tos/email-preferences/setting-your-commit-email-address).

La inspección local de los archivos versionados y de los objetos alcanzables en 36 commits no
encontró coincidencias con los patrones específicos revisados de tokens de proveedores ni JWT. Es
una búsqueda limitada, no una garantía de ausencia de secretos o datos personales. No se
identificaron bases de datos de workspace ni evidencias privadas por los nombres revisados. El
historial Git contiene una clave privada ficticia que el usuario no desea distribuir. Se han
eliminado la clave y el certificado asociados de la instantánea de trabajo y se han sustituido en
el laboratorio avanzado por generación local temporal mediante OpenSSL, autorizado por el usuario.
Los commits anteriores no han cambiado y siguen conteniendo la clave. El commit revisado `7dd2e5d`
también la contiene. Publicar ese historial distribuiría igualmente la clave.

Los directorios locales ignorados `dist/`, `build/`, `.venv/` y cachés no se incluyen en el código
fuente versionado, pero `.gitignore` no impide adjuntarlos manualmente a una release ni excluye
archivos que ya estén versionados. Los paquetes antiguos de `dist/` no corresponden a esta
revisión. No adjuntar workspaces, evidencias, logs, paquetes históricos ni archivos no revisados.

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

- [ ] Confirmar que la etiqueta y la metadata permanecen en `0.1.0`; la creación de la etiqueta y
  la publicación se harán solo cuando el usuario las autorice.
- [ ] Congelar una revisión limpia con las correcciones de esta auditoría; guardar el commit y
  vincularlo con código, dependencias, plataforma, intérprete y resultados de cada validación.
- [ ] Confirmar la disponibilidad y procedencia de los logs de las 937 pruebas y del laboratorio
  avanzado. El resumen facilitado no sustituye los artefactos originales.
- [ ] Vincular a la revisión congelada las pruebas afectadas y Ruff, y revisar los resultados
  reales de CI sin inferirlos de la configuración. Las 937 pruebas del commit anterior no se han
  repetido ni deben presentarse como una ejecución de esta revisión.
- [ ] Validar instalación y actualización limpias de la revisión congelada en Kali y Windows;
  revisar el alcance de las ACL de Windows y las limitaciones de Nmap por plataforma.
- [ ] En un laboratorio aislado y cuando se autorice, ejecutar y revisar el guion corregido de
  extremo a extremo. La prueba anterior de `--ports-only --resume` era incompatible con el
  bloqueo; ahora comprueba su rechazo y ya no comprueba una reanudación exitosa.
- [ ] Revisar dependencias y procedencia de herramientas externas por un procedimiento aprobado;
  no se ha hecho una evaluación actual de vulnerabilidades de dependencias en esta revisión.
- [ ] Resolver la privacidad del correo en el historial sin modificar los commits existentes;
  revisar la visibilidad del repositorio y decidir el alcance público antes de publicar.
- [ ] Confirmar que la instantánea exacta que se publicará no contiene claves privadas ni otros
  datos no deseados; no exponer el historial que conserva la clave antigua y el correo de autor.
- [ ] Verificar que la documentación histórica no se interpreta como comportamiento actual y
  que las advertencias de privacidad, auditoría y OSCP+ acompañan al artefacto.
- [ ] Preparar copia de recuperación, evidencias de integridad verificables independientemente y
  notas de cambios; autorizar por separado cualquier etiqueta o publicación.

## Resultado de la revisión

Una publicación pública del repositorio con su historial actual expondría el correo de autor que
el usuario quiere mantener privado; esa decisión de privacidad sigue bloqueada sin reescribir la
historia. El historial también contiene la antigua clave TLS ficticia que el usuario no quiere
distribuir. Los archivos se han eliminado de la instantánea de trabajo, pero no del commit revisado
`7dd2e5d` ni de los commits anteriores. El guion de laboratorio corregido no se ha ejecutado
de extremo a extremo y faltan instalaciones limpias de la revisión final en las plataformas que se
quieran ofrecer; son límites de validación que deben comunicarse, no pruebas superadas. La
comprobación de ACL de Windows es manual y limitada. Las pruebas Kali y el laboratorio anteriores
son evidencia útil de sus commits respectivos, no una prueba automática de la revisión futura.
