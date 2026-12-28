# SPDX-License-Identifier: AGPL-3.0-only
# Las palabras de la ventana de un inicio rechazado. $name es la ruta de la que
# habla la frase.

start-refusal-in-use = Pigeon Swarm ya está en marcha con esta carpeta de perfil: { $name }. Usa la ventana que está abierta. Si no ves ninguna, espera un momento y vuelve a abrir la aplicación.
start-refusal-lock-broken = Pigeon Swarm no pudo usar el archivo client.lock de { $name }. No se abrió ninguna cuenta. Comprueba que el disco no esté lleno ni sea de solo lectura y que el archivo sea tuyo.
start-refusal-not-private = Pigeon Swarm no abrió la carpeta de perfil, porque otro usuario de este equipo podría leer o cambiar { $name }. No se abrió ninguna cuenta. Usa una carpeta privada tuya o pregunta a la persona que administra este equipo.
start-refusal-access-not-checked = Pigeon Swarm no abrió la carpeta de perfil, porque no pudo comprobar quién tiene acceso a { $name }. No se abrió ninguna cuenta. Usa una carpeta privada tuya o pregunta a la persona que administra este equipo.
start-refusal-second-name = Pigeon Swarm no abrió la carpeta de perfil, porque un archivo que hay en ella tiene un segundo nombre en este disco: { $name }. Puede crearlo un programa de copias, y también una persona que haya tenido acceso a la carpeta. No se abrió ninguna cuenta. No borres el archivo: tu cuenta puede necesitarlo. Cierra cualquier otro programa que use esta carpeta y vuelve a abrir la aplicación.
start-refusal-leftover = Pigeon Swarm no pudo quitar un archivo temporal que una configuración anterior dejó en la carpeta de perfil: { $name }. No se abrió ninguna cuenta. Comprueba que el disco y la carpeta no sean de solo lectura y vuelve a abrir la aplicación.
start-refusal-link-or-file = Hay un enlace o un archivo en el lugar de la carpeta de perfil: { $name }. Pigeon Swarm no lo sigue. No se abrió ninguna cuenta.
start-refusal-no-access = Pigeon Swarm no pudo crear ni abrir la carpeta de perfil: { $name }. No se abrió ninguna cuenta. Comprueba que su disco esté conectado y no esté lleno.
start-refusal-no-base = El sistema no dio un lugar válido para la carpeta de perfil. Si XDG_DATA_HOME está definida, debe ser una ruta completa. No se abrió ninguna cuenta.
start-refusal-settings = El archivo settings.toml de { $name } no se puede usar. Pigeon Swarm no lo cambió. No se abrió ninguna cuenta. Corrígelo y vuelve a abrir la aplicación.
start-refusal-sandbox = Pigeon Swarm no puede iniciarse en este equipo. La parte que dibuja su ventana solo funciona dentro de un entorno aislado (sandbox), que limita a qué puede acceder esa parte. Este sistema no permite ese entorno, o falta un programa que necesita. No se abrió ninguna cuenta y no se cambió nada. Pide a la persona que administra este equipo que instale bubblewrap y xdg-dbus-proxy, y que permita a bubblewrap crear user namespaces (espacios de nombres de usuario).
