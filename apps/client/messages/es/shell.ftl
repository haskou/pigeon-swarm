# SPDX-License-Identifier: AGPL-3.0-only
# Las palabras del shell: las pantallas posteriores al primer uso.

## La barra izquierda

shell-bar-home = Inicio

## El inicio

shell-home-quiet-title = Aquí hay silencio
shell-home-quiet-body = Añade a alguien para empezar a hablar. Envíale tu invitación o búscalo por nombre de usuario.
shell-home-add-contact = Añadir un contacto
shell-home-share-invite = Compartir mi invitación
shell-home-publish-username = Publicar mi nombre de usuario
shell-home-not-published-title = Tu nombre de usuario no está publicado
shell-home-not-published-text = Nadie puede buscarte por nombre de usuario hasta que lo publiques. La gente aún puede añadirte con tu tarjeta de contacto.

## La columna lateral y la barra de usuario

shell-side-direct-messages = Mensajes directos
shell-side-new-message = Mensaje nuevo
shell-side-no-chats = Aún no hay chats.
shell-side-user-settings = Ajustes de usuario
shell-user-menu-label = Menú de usuario
shell-user-menu-lock = Bloquear Pigeon Swarm
shell-side-no-own-name = Tú
shell-side-contacts-fault = No se han podido leer tus contactos.
shell-side-show-more-contacts = Mostrar más contactos
shell-side-loading-more-contacts = Cargando más contactos…
shell-side-unreadable =
    { $count ->
        [one] { $count } contacto no se puede leer en este dispositivo
       *[other] { $count } contactos no se pueden leer en este dispositivo
    }

## El estado del enlace con el nodo, en la barra de usuario

shell-link-connecting = Conectando…
shell-link-not-connected = Sin conexión
shell-link-connected = Conectado
shell-link-unreachable = No se puede llegar a tu nodo
shell-link-device-removed = Este dispositivo se quitó de tu cuenta
shell-link-closed = Tu cuenta está cerrada. Vuelve a abrir Pigeon Swarm.

## Avisos que muestra más de una pantalla del shell

shell-notice-open-not-open-title = Tu cuenta no está abierta
shell-notice-open-not-open-text = Cierra Pigeon Swarm y ábrelo de nuevo con una carpeta de perfil nueva.
shell-notice-open-unreachable-title = No se puede llegar a este nodo
shell-notice-open-unreachable-text = Comprueba la dirección y tu conexión a internet, y vuelve a intentarlo.
shell-notice-open-refused-title = Tu nodo no abrió tu bandeja de entrada
shell-notice-try-again-text = Inténtalo de nuevo.
shell-notice-open-device-removed-title = Este dispositivo se quitó de tu cuenta
shell-notice-open-device-removed-text = Cierra Pigeon Swarm. Este dispositivo ya no puede usar la cuenta.
shell-notice-closed-title = Tu cuenta está cerrada
shell-notice-start-again-text = Vuelve a abrir Pigeon Swarm.
shell-notice-closed-dot-title = Tu cuenta está cerrada.
shell-notice-transport-title = No se pudo llegar al nodo.
shell-notice-transport-text = Comprueba tu conexión y vuelve a intentarlo.
shell-notice-try-later-text = Inténtalo de nuevo más tarde.
shell-notice-unnamed-title = Un mensaje de alguien a quien esta aplicación aún no sabe nombrar
shell-notice-unnamed-text = No se conserva cuando cierras la aplicación. Para hablar, pide al remitente su tarjeta de contacto y añádela.

## Lo que cada marca del shell dice que aún no está hecho

shell-not-built-full-handle = Buscar por nombre de usuario completo
shell-not-built-publish-flow = Publicar tu nombre de usuario
shell-not-built-settings-pages = Tu cuenta, dispositivos, seguridad, redes y nodo
shell-not-built-previews = El último mensaje y la hora de cada chat
shell-not-built-unreadable-reset = Restablecer un contacto que no se puede leer
shell-not-built-requests = Solicitudes de mensajes
shell-not-built-scan = Escanear un código
shell-not-built-keys-devices = Claves y dispositivos de un contacto
shell-not-built-block = Bloquear un contacto
shell-not-built-held-confirm = Confirmar un contacto añadido por nombre de usuario
shell-not-built-held-profile = El perfil de un contacto añadido por nombre de usuario
shell-not-built-delivered = Entregado: un acuse de recibo del contacto

## El flujo de añadir y la tarjeta de contacto propia

shell-add-title = Añadir un contacto
shell-add-way-username = Nombre de usuario
shell-add-way-card = Tarjeta de contacto
shell-add-ways = Cómo añadir
shell-add-search-label = Nombre de usuario
shell-add-search = Buscar
shell-add-searching = Buscando…
shell-add-not-found = Nadie tiene este nombre de usuario. Comprueba cómo está escrito, o pide su tarjeta de contacto.
shell-add-fingerprint = Huella
shell-add-add-named = Añadir a { $name }
shell-add-not-unique-title = Los nombres no son únicos.
shell-add-not-unique = Cualquiera puede llamarse { $name }. Compara la huella y, después de añadir, el número de seguridad. Una búsqueda por nombre también puede pasar por alto a personas.
shell-add-result-line =
    { $count ->
        [one] 1 persona llamada “{ $name }” en la red Pública. Esta búsqueda mira solo en esa red.
       *[other] { $count } personas llamadas “{ $name }” en la red Pública. Esta búsqueda mira solo en esa red.
    }
shell-add-find-format-help = Esto no es un nombre de usuario. Letras minúsculas, números, punto y guion bajo.
shell-add-find-full-handle-help = Busca por el nombre anterior al #. Los nombres de usuario completos llegarán más adelante.
shell-add-find-not-complete-title = La búsqueda no terminó.
shell-add-find-refused-title = Tu nodo no respondió a la búsqueda.
shell-add-card-label = Tarjeta de contacto
shell-add-card-help = Pega la tarjeta que te envió tu amistad.
shell-add-read-card = Leer la tarjeta
shell-add-paste-whole = Pega la tarjeta entera, sin nada antes ni después.
shell-add-card-for = Esta tarjeta es de
shell-add-add-card = Añadir este contacto
shell-add-paste-not-a-card = Esto no es una tarjeta de contacto. Copia entera la tarjeta que te envió tu amistad y vuelve a pegarla.
shell-add-paste-too-large = Eso es demasiado largo para ser una tarjeta de contacto. Copia solo la tarjeta, sin nada antes ni después, y vuelve a intentarlo.
shell-add-paste-truncated = La tarjeta está cortada. Falta una parte. Pide la tarjeta otra vez y cópiala entera.
shell-add-paste-unknown-version = Esta tarjeta es de una versión que esta aplicación no conoce. Pide a tu amistad que actualice Pigeon Swarm y te envíe una tarjeta nueva.
shell-add-paste-invalid-count = La tarjeta no dice dónde llegar a esta persona. Pide una tarjeta nueva.
shell-add-paste-unusable = Esta tarjeta no se puede usar. Puede que se haya dañado o cambiado por el camino. Pide una tarjeta nueva. Si vuelve a ocurrir, algo va mal en la aplicación de tu amistad.
shell-add-paste-trailing-bytes = Hay texto de más después de la tarjeta. Quita lo que va detrás y vuelve a intentarlo.
shell-add-paste-closed = Tu cuenta está cerrada. Vuelve a abrir Pigeon Swarm.
shell-add-records-title = No se pudo confiar en este resultado.
shell-add-records-text = No se añadió a nadie. Pide en su lugar la tarjeta de contacto de la persona.
shell-add-own-title = Esa es tu propia cuenta.
shell-add-own-text = Elige a otra persona.
shell-add-gone-title = Esta entrada está desactualizada.
shell-add-gone-text = Busca de nuevo. Puede que la persona haya cambiado su nombre de usuario.
shell-add-refused-title = El nodo no respondió por esta cuenta.
shell-add-device-removed-title = Este dispositivo se quitó de tu cuenta.
shell-add-store-title = No se pudo guardar el contacto.
shell-add-store-text = Libera espacio o reinicia la aplicación, y vuelve a intentarlo.
shell-add-unclassified-title = No se añadió el contacto.
shell-add-your-card = Tu tarjeta de contacto
shell-add-card-loading = Obteniendo tu tarjeta…
shell-add-copy-hint = Haz clic en la tarjeta para seleccionarla y pulsa ⌘C. Envíasela a la persona con la que quieres hablar.
shell-add-copied = Copiada. Envíasela a la persona con la que quieres hablar.
shell-add-qr-label = Tu tarjeta de contacto como código QR
shell-add-qr-unavailable = Tu tarjeta es demasiado larga para un código QR. Envía el texto en su lugar.
shell-add-scan = Escanear un código
shell-add-card-not-open-title = Tu cuenta no está abierta.
shell-add-card-refused-title = Tu nodo aún no tiene tus claves.
shell-add-card-unclassified-title = No se pudo crear tu tarjeta.

## Una conversación

shell-chat-details = Detalles del chat
shell-chat-show-older = Mostrar mensajes anteriores
shell-chat-loading-older = Cargando mensajes anteriores…
shell-chat-private = Solo tú y { $name } podéis leer lo que pasa aquí.
shell-chat-send = Enviar
shell-chat-placeholder = Mensaje para { $name }
shell-chat-composer-off = El envío está desactivado en este chat
shell-chat-compare-number = Comparar número
shell-chat-not-saved = No guardado en este dispositivo
shell-chat-waiting = Esperando para enviar. Sale en cuanto se pueda llegar a un nodo.
shell-chat-sent = Enviado
shell-chat-sending = Enviando…
shell-chat-not-delivered = No entregado. Puede que { $name } no lo tenga.
shell-chat-why-expired = Esperó demasiado.
shell-chat-why-revoked = { $name } quitó ese dispositivo.
shell-chat-why-device-not-active = Ese dispositivo ya no está activo.
shell-chat-why-contact-gone = { $name } ya no es tu contacto.
shell-chat-why-account-sealed = La cuenta de { $name } está cerrada.
shell-chat-why-unacknowledged = { $name } no confirmó que llegara.
shell-chat-why-history-gone = El mensaje ya no está en este dispositivo.
shell-chat-damaged-title = Esta conversación no se puede leer en este dispositivo
shell-chat-damaged-text = El envío está desactivado en este chat.
shell-chat-history-unreadable-title = No se pudieron leer los mensajes
shell-chat-history-unreadable-text = Abre el chat de nuevo para intentarlo una vez más.
shell-chat-held-note-title = { $name } aún no ha respondido
shell-chat-held-note-text = Tus mensajes llegan a { $name } como una solicitud. Puede aceptarla o ignorarla. No se te avisa si la ignora.
shell-chat-held-private = Solo tú y la persona dueña de este nombre de usuario podéis leer lo que pasa aquí.
shell-chat-held-empty = Saluda. { $name } recibe tu primer mensaje como una solicitud.
shell-chat-send-not-sent-title = No enviado.
shell-chat-send-not-sent-text = Ningún nodo aceptó tu mensaje. Inténtalo de nuevo.
shell-chat-send-not-saved-title = No se pudo guardar el mensaje en este dispositivo.
shell-chat-send-not-saved-text = Revisa la conversación antes de volver a enviarlo.
shell-chat-send-unreachable-text = No se puede llegar a tu nodo. Inténtalo de nuevo.
shell-chat-send-refused-text = Tu nodo rechazó el mensaje. Inténtalo de nuevo más tarde.
shell-chat-send-outbox-full-title = Hay demasiados mensajes esperando para enviarse.
shell-chat-send-outbox-full-text = Espera a que se envíen algunos y vuelve a intentarlo.
shell-chat-send-records-title = Los registros de este contacto no superaron la comprobación.
shell-chat-nothing-was-sent = No se ha enviado nada.
shell-chat-send-own-title = Esa es tu propia cuenta.
shell-chat-send-device-removed-title = Este dispositivo se quitó de tu cuenta.
shell-chat-send-device-removed-text = Ya no se puede enviar nada desde él.
shell-chat-send-paused-title = El envío está en pausa.
shell-chat-send-paused-text = Las claves de este contacto cambiaron. Compara primero el número.
shell-chat-send-too-long-title = Este mensaje es demasiado largo.
shell-chat-send-too-long-text = Acórtalo y envíalo.
shell-chat-send-empty-title = No hay nada que enviar.
shell-chat-send-empty-text = Escribe un mensaje y envíalo.
shell-chat-send-busy-title = Aún no se ha enviado.
shell-chat-send-busy-text = Pigeon Swarm estaba ocupado. Inténtalo de nuevo.

## La confianza en un contacto: la tarjeta de un contacto recién añadido, los detalles y la comparación del número

shell-trust-number-with = Tu número de seguridad con { $name }
shell-trust-same-number = { $name } ve el mismo número. Comparadlo juntos en una llamada de confianza antes de fiaros de este chat.
shell-trust-type-number = Escribe el número de { $name }
shell-trust-send-message = Enviar un mensaje
shell-trust-chip-verified = Verificado
shell-trust-chip-not-verified = Sin verificar
shell-trust-chip-keys-changed = Claves cambiadas
shell-trust-verdict-verified = Verificado por ti
shell-trust-verdict-not-verified = Aún sin verificar
shell-trust-keys-changed-title = La clave de { $name } puede haber sido robada o estar rota
shell-trust-keys-changed-verified-text = El envío está en pausa. Habla con { $name } fuera de Pigeon Swarm, por ejemplo en una llamada de confianza, antes de fiarte de este chat. Después vuelve a comparar el número.
shell-trust-keys-changed-not-verified-text = Aún puedes escribir, pero no te fíes de este chat hasta que hayas hablado con { $name } fuera de Pigeon Swarm.
shell-trust-hold-bar-text = El envío está en pausa. Habla con { $name } fuera de Pigeon Swarm, por ejemplo en una llamada de confianza, antes de fiarte de este chat.
shell-trust-compare-row-verify = Verificar a { $name }
shell-trust-compare-row-verify-line = Compara un número, una sola vez
shell-trust-compare-row-safety-number = Número de seguridad
shell-trust-compare-row-compared-line = Lo comparaste
shell-trust-compare-row-again = Comparar el número otra vez
shell-trust-keys-devices = Claves y dispositivos
shell-trust-held-confirm-row = Confirmar a { $name }
shell-trust-held-profile-label = Perfil
shell-trust-block = Bloquear a { $name }
shell-trust-block-line = Le impide escribirte
shell-trust-delete = Eliminar a { $name }
shell-trust-delete-line = Lo quita de tus contactos
shell-trust-compare-title = Comprueba que de verdad es { $name }
shell-trust-compare-intro = { $name } ve un número en su pantalla. Pídele que te lo lea o que te lo enseñe en una llamada de confianza, no en este chat. Escríbelo aquí. Solo lo haces una vez.
shell-trust-your-screen = Tu pantalla
shell-trust-number-field = Número en su pantalla
shell-trust-number-help = Doce grupos de cinco dígitos. Escríbelos tal como te los enseñen.
shell-trust-compare = Comparar
shell-trust-not-now = Ahora no
shell-trust-number-loading = Calculando el número de seguridad…
shell-trust-verified-done = Has verificado a { $name }.
shell-trust-mismatch-title = Ese no es el número de seguridad entre tú y { $name }.
shell-trust-mismatch-text = Revisa cada grupo con { $name } y escríbelo de nuevo. Si sigue sin coincidir, no te fíes de este chat.
shell-trust-not-a-contact-title = { $name } no está en tus contactos.
shell-trust-not-a-contact-text = Añade primero a { $name } y después compara los números.
shell-trust-retry-title = Este contacto cambió mientras comprobabas.
shell-trust-retry-text = Ábrelo de nuevo e inténtalo una vez más.
shell-trust-not-changed-title = No hay nada que confirmar.
shell-trust-not-changed-text = La clave de { $name } no ha cambiado desde la última vez que la comprobaste.
shell-trust-number-unclassified-title = No se pudo comparar el número.
shell-delete-title = ¿Eliminar a { $name }?
shell-delete-body = Esto quita a { $name } de tus contactos en este dispositivo, junto con tu chat. Para volver a escribirle, tendrás que añadirle de nuevo. No se puede deshacer.
shell-delete-note-title = { $name } todavía puede escribirte
shell-delete-note-text = Eliminar a { $name } no le impide escribirte.
shell-delete-cancel = Cancelar
shell-delete-confirm = Eliminar contacto
shell-delete-failed-title = No se eliminó el contacto
shell-delete-failed-text = No se quitó nada. Inténtalo de nuevo.
shell-delete-not-a-contact-text = Este contacto no está en tu lista en este dispositivo. Cancela y revisa tus contactos.
shell-alias-set = Poner un alias
shell-alias-set-line = Solo tú ves el alias
shell-alias-remove = Quitar el alias
shell-alias-remove-line = Vuelve a mostrar a { $name }
shell-alias-title = Alias de { $name }
shell-alias-field = Alias que solo ves tú
shell-alias-help = Solo tú ves esto. El nombre propio de { $name } sigue igual para todos los demás.
shell-alias-chosen-line = Su propio nombre: { $name }
shell-alias-cancel = Cancelar
shell-alias-save = Guardar
shell-alias-empty-help = Escribe un alias para guardarlo.
shell-alias-too-long-help = Este alias es demasiado largo. Usa uno más corto.
shell-alias-control-help = Un alias no puede contener un tabulador, un salto de línea ni otro carácter que no se imprima. Quítalo e inténtalo de nuevo.
shell-alias-failed-title = No se guardó el alias
shell-alias-failed-text = No se cambió nada. Inténtalo de nuevo.
shell-alias-remove-failed-title = No se quitó el alias
shell-alias-not-a-contact-text = Este contacto no está en tu lista en este dispositivo. Cancela y revisa tus contactos.

## La hora de un mensaje

shell-time-clock =
    { $hour ->
        [0] 00
        [1] 01
        [2] 02
        [3] 03
        [4] 04
        [5] 05
        [6] 06
        [7] 07
        [8] 08
        [9] 09
       *[other] { $hour }
    }:{ $minute }
shell-time-day =
    { $weekday ->
        [1] lunes
        [2] martes
        [3] miércoles
        [4] jueves
        [5] viernes
        [6] sábado
       *[7] domingo
    }, { $day } de { $month ->
        [1] enero
        [2] febrero
        [3] marzo
        [4] abril
        [5] mayo
        [6] junio
        [7] julio
        [8] agosto
        [9] septiembre
        [10] octubre
        [11] noviembre
       *[12] diciembre
    } de { $year }

## La página de idioma

language-menu-heading = Ajustes de usuario
language-menu-language = Idioma
language-page-title = Idioma
language-intro = Elige el idioma de Pigeon Swarm en este dispositivo.
language-card = Idioma de la aplicación
language-english-title = English
language-english-text = Menús, mensajes y avisos en inglés.
language-spanish-title = Español
language-spanish-text = Menús, mensajes y avisos en español.
language-start = Pigeon Swarm se abre en el idioma de este ordenador cuando es inglés o español, y en inglés en cualquier otro caso. Lo que elijas aquí lo sustituye.
language-device = La elección se guarda en este dispositivo. Cada dispositivo tiene la suya.
language-not-translated = Tus mensajes no se traducen. Solo cambia el idioma de Pigeon Swarm.
language-saved-english = Idioma: English. Guardado en este dispositivo.
language-saved-spanish = Idioma: Español. Guardado en este dispositivo.
language-failed-title = No se ha cambiado el idioma
language-failed-text = Pigeon Swarm no ha podido guardar tu elección, así que mantiene el idioma que tenía. Inténtalo de nuevo. Si sigue pasando, comprueba que este dispositivo tiene espacio libre.
