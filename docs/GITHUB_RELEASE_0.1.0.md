# Publicación manual de ZeroScope 0.1.0 en GitHub

> **Bloqueada:** la copia actual aún contiene mecanismos activos y privilegiados que deben
> excluirse de la distribución. Véase [bloqueos de release](RELEASE_BLOCKERS_0.1.0.md). No
> publiques esta revisión ni adjuntes los paquetes históricos de `dist/`.

Esta guía es una preparación. En esta revisión no se ha hecho commit, push, etiqueta ni
publicación. Se ha consultado la [guía de GitHub para gestionar releases](https://docs.github.com/en/repositories/releasing-projects-on-github/managing-releases-in-a-repository#creating-a-release).

## Antes de abrir el formulario

1. Resolver el alcance de privacidad: los commits existentes contienen un correo de autor que su
   propietario desea mantener privado y una clave antigua que no desea distribuir. El historial no
   debe reescribirse. `noreply` ya está configurado en esta copia para futuros commits; no elimina
   los datos anteriores. No se ha comprobado ni cambiado la visibilidad actual del repositorio, y
   el usuario ha pedido no cambiarla ni crear otro repositorio.
2. Confirmar que la instantánea exacta no contiene claves privadas ni evidencias privadas. El
   antiguo certificado y clave ficticios se han eliminado del árbol de trabajo, pero la clave sigue
   en el commit revisado `7dd2e5d` y en el historial; no publicar ese historial. Revisar el alcance
   público del repositorio, el seudónimo del aviso de copyright en `LICENSE` y los activos que se
   pretendan adjuntar. No alterar el aviso de licencia sin la revisión correspondiente.
3. Revisar los cambios locales, integrarlos mediante el flujo de commit y push que el propietario
   elija y comprobar que la rama de GitHub termina exactamente en la revisión que se quiere
   publicar. Esta preparación no ha enviado esos cambios a GitHub.
4. Confirmar que `0.1.0` coincide con la metadata y que `v0.1.0` no existe ya en el repositorio de
   destino. Revisar las limitaciones y validaciones pendientes en
   [laboratory release readiness](LAB_RELEASE_READINESS.md). No adjuntar el contenido histórico de
   `dist/`; no se ha validado para esta revisión.

## Formulario de GitHub

1. Abrir la página principal del repositorio de destino y seleccionar **Releases → Draft a new
   release**.
2. En **Choose a tag**, escribir `v0.1.0` y seleccionar **Create new tag**. En **Target**, elegir
   la rama cuyo último commit sea la revisión comprobada. La creación de la etiqueta y la release
   son acciones externas; volver a comprobar la rama si cambia antes de publicar.
3. En **Release title**, escribir `ZeroScope 0.1.0 — Laboratory Release`. Copiar el contenido de
   [RELEASE_NOTES_0.1.0.md](RELEASE_NOTES_0.1.0.md), sin repetir su primer título, en
   **Describe this release**.
4. No adjuntar paquetes, logs, bases de datos, workspaces, salidas ni otros archivos sin revisión.
   GitHub proporciona archivos de código fuente del tag; incluyen el material versionado de la
   revisión seleccionada. Confirmar que esa revisión incorpora la eliminación de la clave antigua;
   el commit revisado `7dd2e5d` la contiene. Los archivos ignorados localmente no aparecen en esa
   instantánea por estar en el disco, pero sí podrían filtrarse mediante un adjunto manual.
5. Si se decide publicar con las validaciones abiertas, valorar **This is a pre-release** y mantener
   visibles las limitaciones. Esa marca clasifica la release en GitHub: la metadata Python seguirá
   siendo `0.1.0`, no una versión PEP 440 preliminar. Usar **Save draft** para revisar el
   formulario; guardar el borrador es una acción que el propietario debe realizar manualmente.
6. Únicamente cuando se hayan resuelto privacidad, identidad y condiciones de publicación, pulsar
   **Publish release**. Revisar después la etiqueta, el commit objetivo, las notas, la visibilidad
   y los archivos ofrecidos para descarga.

No se garantiza que una búsqueda de secretos detecte todo. Si una credencial real se descubre en
un repositorio ya accesible, debe revocarse o rotarse y evaluarse su exposición; no basta con
eliminarla del último commit.
