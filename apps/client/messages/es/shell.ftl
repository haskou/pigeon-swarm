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
shell-home-not-published-title = Ningún nombre de usuario publicado desde este dispositivo
shell-home-not-published-text = Este dispositivo no tiene ningún nombre de usuario publicado. La gente aún puede añadirte con tu tarjeta de contacto.

## La página mientras se cierra la cuenta

shell-locking-title = Bloqueando Pigeon Swarm
shell-locking-text = Tu cuenta se está cerrando en este dispositivo. Cuando termine, se abrirá la pantalla de desbloqueo.

## La columna lateral y la barra de usuario

shell-side-direct-messages = Mensajes directos
shell-side-new-message = Mensaje nuevo
shell-side-no-chats = Aún no hay chats.
shell-side-user-settings = Ajustes de usuario
shell-user-menu-label = Menú de usuario
shell-user-menu-lock = Bloquear Pigeon Swarm
shell-side-no-own-name = Tú
shell-side-chats-fault = No se han podido leer tus chats, así que esta lista puede estar incompleta o sin actualizar.
shell-side-contacts-fault = No se han podido leer tus contactos.
shell-side-show-more-contacts = Mostrar más contactos
shell-side-loading-more-contacts = Cargando más contactos…
shell-side-unreadable =
    { $count ->
        [one] { $count } contacto no se puede leer en este dispositivo
       *[other] { $count } contactos no se pueden leer en este dispositivo
    }
shell-side-unreadable-chats =
    { $count ->
        [one] { $count } chat no se puede leer en este dispositivo
       *[other] { $count } chats no se pueden leer en este dispositivo
    }

## El estado del enlace con el nodo, en la barra de usuario

shell-link-connecting = Conectando…
shell-link-not-connected = Sin conexión
shell-link-connected = Conectado
shell-link-partly = Conectado, pero hay mensajes que ahora no pueden llegar
shell-link-unreachable = No se puede llegar a tu nodo
shell-link-device-removed = Este dispositivo se quitó de tu cuenta
shell-link-closed = Tu cuenta está cerrada. Vuelve a abrir Pigeon Swarm.

## Avisos que muestra más de una pantalla del shell

shell-notice-open-not-open-title = Tu cuenta no está abierta
shell-notice-open-not-open-text = Cierra Pigeon Swarm y ábrelo de nuevo con la misma carpeta de perfil.
shell-notice-open-unreachable-title = No se puede llegar a este nodo
shell-notice-open-unreachable-text = Puedes leer los chats guardados en este dispositivo mientras Pigeon Swarm sigue intentando llegar al nodo. Comprueba la dirección y tu conexión a internet, o inténtalo de nuevo ahora.
shell-notice-open-refused-title = Tu nodo no abrió tu buzón
shell-notice-partly-title = Algunos mensajes no pueden llegarte ahora
shell-notice-partly-text = Tu nodo no entregó algunos mensajes, por ejemplo de personas que te escriben por primera vez. Pigeon Swarm lo sigue intentando.
shell-notice-try-again-text = Inténtalo de nuevo.
shell-notice-open-device-removed-title = Este dispositivo se quitó de tu cuenta
shell-notice-open-device-removed-text = Pigeon Swarm está bloqueando tu cuenta. Desbloquéala para ver el aviso.
shell-notice-closed-title = Tu cuenta está cerrada
shell-notice-start-again-text = Vuelve a abrir Pigeon Swarm.
shell-notice-closed-dot-title = Tu cuenta está cerrada.
shell-notice-transport-title = No se pudo llegar al nodo.
shell-notice-transport-text = Comprueba tu conexión y vuelve a intentarlo.
shell-notice-try-later-text = Inténtalo de nuevo más tarde.
shell-notice-unnamed-title = Un mensaje de alguien a quien esta aplicación aún no sabe nombrar
shell-notice-unnamed-text = No se conserva cuando cierras la aplicación. Para hablar, pide al remitente su tarjeta de contacto y añádela.

## Lo que cada marca del shell dice que aún no está hecho

shell-not-built-settings-pages = Tus redes
shell-not-built-unreadable-reset = Restablecer un contacto que no se puede leer
shell-not-built-scan = Escanear un código
shell-not-built-keys-devices = Claves y dispositivos de un contacto
shell-not-built-block = Bloquear un contacto

## El flujo de añadir y la tarjeta de contacto propia

shell-add-title = Añadir un contacto
shell-add-way-username = Nombre de usuario
shell-add-way-card = Tarjeta de contacto
shell-add-ways = Cómo añadir
shell-add-search-label = Nombre de usuario
shell-add-search = Buscar
shell-add-searching = Buscando…
shell-add-not-found = No se encontró a nadie con este nombre de usuario. Comprueba cómo está escrito. A algunas personas solo se las encuentra por su nombre de usuario completo, el que lleva #. También puedes pedir su tarjeta de contacto.
shell-add-not-unique-title = Más de una persona puede usar el mismo nombre.
shell-add-not-unique = Cualquiera puede usar este nombre. Pide a la persona, en una llamada de confianza, su número de cuenta (Ajustes de usuario, Mi cuenta) y compáralo con el que ves aquí. Después de añadirla, compara el número de seguridad. Una búsqueda por nombre también puede pasar por alto a personas.
shell-add-result-line =
    { $count ->
        [one] 1 cuenta encontrada con este nombre de usuario en la red Pública. Esta búsqueda mira solo en esa red.
       *[other] { $count } cuentas encontradas con este nombre de usuario en la red Pública. Esta búsqueda mira solo en esa red.
    }
shell-add-find-format-help = Esto no es un nombre de usuario. Letras minúsculas, números, punto y guion bajo.
shell-add-find-suffix-help = La parte después de # no está bien escrita. Se parece a K7Q2-M9XD-3F6T-HW48, nunca lleva I, L, O ni U y no tiene otro #. Compruébala o pídela de nuevo.
shell-add-find-not-complete-title = La búsqueda no terminó.
shell-add-find-refused-title = Tu nodo no respondió a la búsqueda.
shell-add-card-label = Tarjeta de contacto
shell-add-card-help = Pega la tarjeta de contacto que te han enviado.
shell-add-read-card = Leer la tarjeta
shell-add-paste-whole = Pega la tarjeta entera, sin nada antes ni después.
shell-add-card-for = Esta tarjeta es de
shell-add-card-nodes-title = Los nodos de esta tarjeta pueden ver que te conectas.
shell-add-card-nodes-text = Si añades este contacto, Pigeon Swarm se conecta ahora a uno o varios de estos nodos. Después se conecta a ellos, o al nodo que usa esta persona, cada vez que tiene que llegar a esta persona, también por su cuenta mientras un mensaje espera. Los propietarios de los nodos pueden ver cuándo y desde qué dirección de internet te conectas, y por qué cuenta preguntas. No pueden leer tus mensajes. La tarjeta no demuestra quién la hizo.
shell-add-person-node = Tus mensajes pueden ir al nodo que usa esta persona. Su propietario puede ver cuándo y desde qué dirección de internet te conectas. No puede leer tus mensajes.
shell-add-add-card = Añadir este contacto
shell-add-adding = Añadiendo el contacto…
shell-add-nodes-changed = Pigeon Swarm busca ahora a esta persona a través de los nodos de la tarjeta que acabas de añadir.
shell-add-nodes-own = Pigeon Swarm busca ahora a esta persona a través de tu nodo, no a través de los nodos de la tarjeta anterior.
shell-add-paste-not-a-card = Esto no es una tarjeta de contacto. Copia entera la tarjeta que te han enviado y vuelve a pegarla.
shell-add-paste-too-large = Eso es demasiado largo para ser una tarjeta de contacto. Copia solo la tarjeta, sin nada antes ni después, y vuelve a intentarlo.
shell-add-paste-truncated = La tarjeta está cortada. Falta una parte. Pide la tarjeta otra vez y cópiala entera.
shell-add-paste-unknown-version = Esta tarjeta es de una versión de Pigeon Swarm que esta aplicación no conoce. Actualiza Pigeon Swarm aquí, y pide a quien te envió la tarjeta que actualice el suyo y te mande una nueva.
shell-add-paste-invalid-count = La tarjeta no dice dónde llegar a esta persona. Pide una tarjeta nueva.
shell-add-paste-unusable = Esta tarjeta no se puede usar. Puede que se haya dañado o cambiado por el camino. Pide una tarjeta nueva. Si vuelve a ocurrir, puede haber un problema en la aplicación de quien te la envió.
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
shell-add-not-known-title = No se sabe si el contacto se añadió.
shell-add-not-known-text = Pigeon Swarm no pudo leer tus contactos para comprobarlo. Bloquea Pigeon Swarm y desbloquéalo; después busca a esta persona en tus chats. Vuelve a añadirla solo si no está ahí.
shell-add-request-title = No se añadió el contacto: hay una solicitud de mensaje que no se puede leer.
shell-add-request-text = Esta persona tiene una solicitud de mensaje que este dispositivo no puede leer. Elimina esa solicitud y vuelve a añadir a esta persona.
shell-add-history-title = No se añadió el contacto: el historial de mensajes está lleno.
shell-add-history-text = El historial de mensajes de este dispositivo está lleno y hay mensajes de esta persona en espera. Libera espacio y vuelve a añadir a esta persona.
shell-add-unclassified-title = No se añadió el contacto.
shell-add-keys-compare-text = La clave de esta cuenta puede haber sido robada o estar rota. Esta persona tiene una solicitud de mensaje en este dispositivo: compara primero el número allí y después vuelve a añadir a esta persona.
shell-add-keys-text = La clave de esta cuenta puede haber sido robada o estar rota, y aquí no puedes comparar el número. Habla con esta persona fuera de Pigeon Swarm, por ejemplo en una llamada de confianza, antes de fiarte de esta cuenta.
shell-add-keys-first-text = La clave de esta cuenta puede haber sido robada o estar rota. Habla con esta persona fuera de Pigeon Swarm, por ejemplo en una llamada de confianza, y compara el número con ella. Podrás añadirla cuando los números coincidan.
shell-add-compare-intro = Pide a esta persona el número de seguridad que ve en su aplicación. Puede leértelo o enseñártelo en una llamada de confianza, no en un mensaje. Escríbelo aquí.
shell-add-compare-mismatch-text = No se añadió a esta persona. Revisa cada grupo con ella y escríbelo de nuevo. Si sigue sin coincidir, no añadas esta cuenta.
shell-add-compare-matched = Los números coinciden. Esta persona todavía no está añadida.
shell-add-compare-changed-title = Esta cuenta cambió mientras comprobabas.
shell-add-compare-changed-text = Compara el número una vez más.
shell-add-address-text = El nodo de esta tarjeta está en una dirección que no es pública, así que Pigeon Swarm no se conectó a él. Pide a esta persona una tarjeta con una dirección pública.
shell-add-your-card = Tu tarjeta de contacto
shell-add-card-loading = Obteniendo tu tarjeta…
shell-add-copy-hint = Haz clic en la tarjeta para seleccionarla y pulsa Ctrl+C. Envíasela a la persona con la que quieres hablar.
shell-add-copy-hint-mac = Haz clic en la tarjeta para seleccionarla y pulsa Comando+C. Envíasela a la persona con la que quieres hablar.
shell-add-copied = Copiada. Envíasela a la persona con la que quieres hablar.
shell-add-qr-label = Tu tarjeta de contacto como código QR
shell-add-qr-unavailable = Tu tarjeta es demasiado larga para un código QR. Envía el texto en su lugar.
shell-add-scan = Escanear un código
shell-add-card-not-open-title = Tu cuenta no está abierta.
shell-add-card-refused-title = Tu nodo no aceptó la solicitud.
shell-add-card-keys-title = Tu nodo no confirmó las claves de este dispositivo.
shell-add-card-unclassified-title = No se pudo crear tu tarjeta.

## Una conversación

shell-chat-details = Detalles del chat
shell-chat-show-older = Mostrar mensajes anteriores
shell-chat-loading = Cargando mensajes…
shell-chat-loading-older = Cargando mensajes anteriores…
shell-chat-cut-text = Este mensaje es más largo de lo que se muestra aquí.
shell-chat-cut-more = Mostrar más
shell-chat-cut-spoken-more = Ahora se muestra más de este mensaje.
shell-chat-cut-spoken-all = Ahora se muestra el mensaje completo.
shell-chat-spoken-new = Mensaje nuevo en este chat
shell-chat-newest = Ir al mensaje más reciente
shell-chat-new-line =
    { $count ->
        [one] Mensaje nuevo
       *[other] Mensajes nuevos
    }
shell-chats-new-count =
    { $count ->
        [one] { $count } mensaje nuevo
       *[other] { $count } mensajes nuevos
    }
shell-chats-new-many = Más de 99 mensajes nuevos
shell-chats-new-cap = 99+
shell-chat-private = Solo tú y quien tiene esta cuenta podéis leer los mensajes de este chat. Solo el número de seguridad demuestra quién es.
shell-chat-send = Enviar
shell-chat-placeholder = Escribe un mensaje
shell-chat-composer-off = El envío está desactivado en este chat
shell-chat-compare-number = Comparar número
shell-chat-device-removed =
    { $count ->
        [one] Se quitó un dispositivo de la cuenta de esta persona.
       *[other] Se quitaron { $count } dispositivos de la cuenta de esta persona.
    }
shell-chat-device-removed-text =
    { $count ->
        [one] Aquí ya no se aceptan mensajes de ese dispositivo.
       *[other] Aquí ya no se aceptan mensajes de esos dispositivos.
    }
shell-chat-device-removed-seen =
    { $count ->
        [one] Visto en este dispositivo el
       *[other] La última retirada se vio en este dispositivo el
    }
shell-chat-device-added =
    { $count ->
        [one] Se añadió un dispositivo a la cuenta de esta persona.
       *[other] Se añadieron { $count } dispositivos a la cuenta de esta persona.
    }
shell-chat-device-added-seen =
    { $count ->
        [one] Visto en este dispositivo el
       *[other] La última incorporación se vio en este dispositivo el
    }
shell-chat-device-close = Entendido
shell-chat-device-close-failed = No se ha guardado, así que la línea sigue aquí. Inténtalo de nuevo.
shell-chat-device-unread = Pigeon Swarm no pudo leer los cambios en los dispositivos de la cuenta de esta persona. Puede que se haya quitado o añadido alguno.
shell-chat-not-saved = No guardado en este dispositivo
shell-chat-other-devices = Los mensajes que envías desde otro de tus dispositivos todavía no se muestran aquí. Tampoco los anteriores a que añadieras este dispositivo.
shell-chat-waiting = Esperando para enviar. Pigeon Swarm sigue intentándolo durante unos días mientras está abierto y desbloqueado.
shell-chat-waiting-answer = Hasta que esta persona te responda, solo pueden salir unos pocos mensajes. Los demás esperan.
shell-chat-same-text-below = El mismo texto está en un mensaje más abajo.
shell-chats-waiting = Esperando para enviar
shell-chat-paused = Este mensaje está en pausa.
shell-chats-paused = En pausa
shell-chat-partly-paused = Este mensaje está en pausa para algunos de los sitios donde esta persona usa Pigeon Swarm.
shell-chats-partly-paused = En pausa para algunos sitios
shell-chats-partly-waiting = No enviado a todos los sitios
shell-chats-partly-no-answer = Sin confirmar en todos los sitios
shell-chats-partly-lost = Puede que no llegara a todos los sitios
shell-chats-no-answer = Sin confirmación por ahora
shell-chats-not-known = No se sabe si llegó
shell-chats-not-delivered = No se pudo enviar
shell-chats-unsent = No enviado
shell-chats-unsent-beside = Sin enviar
shell-chats-other-not-saved = Otro mensaje no se guardó
shell-chat-partly-waiting = No se ha enviado a todos los sitios donde esta persona usa Pigeon Swarm. La aplicación sigue intentándolo durante unos días mientras está abierta y desbloqueada.
shell-chat-partly-no-answer = Por ahora no hay confirmación de que haya llegado a todos los sitios donde esta persona usa Pigeon Swarm.
shell-chat-partly-lost = Puede que no haya llegado a todos los sitios donde esta persona usa Pigeon Swarm.
shell-chat-partly-lost-more = Si lo envías otra vez, puede que llegue dos veces.
shell-chat-no-answer = Sin confirmación por ahora. Puede que esta persona lo tenga.
shell-chat-not-known = No se sabe si llegó.
shell-chat-not-known-above = No se sabe si llegaron tus mensajes que están por encima de esta línea.
shell-chat-sent = Enviado
shell-chat-sending = Enviando…
shell-chat-not-delivered = No se pudo enviar este mensaje.
shell-chat-why-expired = Esperó demasiado.
shell-chat-why-contact-gone = Esta persona ya no es tu contacto.
shell-chat-why-account-sealed = La cuenta de esta persona está cerrada.
shell-chat-why-history-gone = El mensaje ya no está en este dispositivo.
shell-chat-damaged-title = Esta conversación no se puede leer en este dispositivo
shell-chat-damaged-text = El envío está desactivado en este chat.
shell-chat-history-unreadable-title = No se pudieron leer los mensajes
shell-chat-history-unreadable-text = Abre el chat de nuevo para intentarlo una vez más.
shell-chat-held-note-title = Aún no hay ningún mensaje de esta persona en este dispositivo
shell-chat-held-note-text = Hasta que esta persona te acepte, tus mensajes llegan como una solicitud, que se puede aceptar o ignorar. No se te avisa si se ignora.
shell-chat-held-empty = Saluda.
shell-chat-send-not-sent-title = No enviado.
shell-chat-unsent-text = Pigeon Swarm se bloqueó o se cerró antes de enviar este mensaje. Se queda en este dispositivo hasta que lo envíes o lo elimines.
shell-chat-unsent-delete = Eliminar mensaje
shell-chat-unsent-full-text = Envía o elimina los mensajes que no se enviaron, o espera a que salgan otros. Luego inténtalo de nuevo.
shell-chat-unsent-unreadable =
    { $count ->
        [one] 1 mensaje que no se envió no se puede leer en este dispositivo
       *[other] { $count } mensajes que no se enviaron no se pueden leer en este dispositivo
    }
shell-chat-send-not-sent-text = Ningún nodo aceptó tu mensaje. Inténtalo de nuevo.
shell-chat-send-not-saved-title = No se pudo guardar el mensaje en este dispositivo.
shell-chat-send-not-saved-text = Puede que se haya enviado. Revisa el chat antes de volver a enviarlo.
shell-chat-send-unreachable-text = No se puede llegar a un nodo que este mensaje necesita. Inténtalo de nuevo.
shell-chat-send-refused-text = Un nodo no dio la respuesta que este mensaje necesita. Inténtalo de nuevo más tarde.
shell-chat-send-outbox-full-title = Hay demasiados mensajes esperando para enviarse.
shell-chat-send-outbox-full-text = Espera a que se envíen algunos y vuelve a intentarlo.
shell-chat-send-unconfirmed-title = Hay demasiados mensajes anteriores sin confirmación.
shell-chat-send-records-title = Los registros de este contacto no superaron la comprobación.
shell-chat-nothing-was-sent = No se ha enviado nada.
shell-chat-send-own-title = Esa es tu propia cuenta.
shell-chat-send-device-removed-title = Este dispositivo se quitó de tu cuenta.
shell-chat-send-device-removed-text = Ya no se puede enviar nada desde él.
shell-chat-send-paused-title = El envío está en pausa.
shell-chat-send-paused-text = Las claves de este contacto cambiaron. Compara primero el número.
shell-chat-send-keys-changed-title = Las claves de este contacto cambiaron.
shell-chat-send-keys-changed-text = No se ha enviado nada. Compara el número y vuelve a intentarlo. Hasta que lo hagas, un mensaje nuevo para este contacto no puede esperar aquí para enviarse más tarde.
shell-chat-send-no-inbox-text = Hasta donde sabe este dispositivo, aún no tiene un buzón en tu nodo, así que los mensajes no pueden esperar aquí para salir. Inténtalo de nuevo cuando Pigeon Swarm esté conectado.
shell-chat-send-not-accepted-title = No has aceptado a esta persona en este dispositivo.
shell-chat-send-not-accepted-text = No se ha enviado nada. Acepta su solicitud o añádela como contacto y vuelve a intentarlo.
shell-chat-send-not-a-contact-text = No se ha enviado nada. Para escribir a esta persona, añádela primero.
shell-chat-send-no-device-text = Este dispositivo no sabe de ningún dispositivo de esta persona que ahora pueda recibir mensajes. Inténtalo de nuevo cuando Pigeon Swarm esté conectado.
shell-chat-send-store-failed-text = Pigeon Swarm no ha podido leer o escribir sus datos en este dispositivo. Comprueba que el disco no esté lleno y vuelve a intentarlo. Si sigue pasando, puede que esos datos estén dañados.
shell-chat-send-too-long-title = Este mensaje es demasiado largo.
shell-chat-send-too-long-text = Acórtalo y envíalo.
shell-chat-send-too-long-by =
    { $count ->
        [one] El último carácter no cabe. Acorta el mensaje y envíalo.
       *[other] Los últimos { $count } caracteres no caben. Acorta el mensaje y envíalo.
    }
shell-chat-send-empty-title = No hay nada que enviar.
shell-chat-send-empty-text = Escribe un mensaje y envíalo.
shell-chat-send-busy-title = Aún no se ha enviado.
shell-chat-send-busy-text = Pigeon Swarm estaba ocupado. Inténtalo de nuevo.
shell-chat-send-not-known-title = No se sabe si esto se envió.
shell-chat-send-not-known-text = Tu cuenta se cerró mientras se enviaba. Cierra Pigeon Swarm del todo, vuelve a abrirlo y mira en este chat antes de escribir el mensaje otra vez.

## El nombre de otra persona en un diálogo, junto al número de cuenta

shell-name-shown-as = Se muestra como
shell-name-ask = Si tienes dudas, llama a esa persona a un número que ya conozcas. Pídele que te lea su número de cuenta desde Ajustes de usuario → Mi cuenta y compáralo con el que aparece aquí.
shell-name-shared-title = Otra cuenta de aquí tiene este nombre o uno parecido
shell-name-late-title = Acaba de aparecer otra cuenta con un nombre parecido. Revisa la cuenta y pulsa otra vez.
shell-name-chat-line = Otro de tus contactos tiene este nombre o uno parecido. Mira la cuenta en los detalles del chat antes de escribir, o ponle ahí un alias.

## La confianza en un contacto: la tarjeta de un contacto recién añadido, los detalles y la comparación del número

shell-trust-number-with = Tu número de seguridad con esta persona
shell-trust-same-number = Esta persona tiene que ver el mismo número. Comparadlo juntos en una llamada de confianza antes de fiaros de este chat.
shell-trust-send-message = Enviar un mensaje
shell-trust-chip-verified = Verificado
shell-trust-chip-not-verified = Sin verificar
shell-trust-chip-keys-changed = Claves cambiadas
shell-trust-chip-not-official = No oficial
shell-trust-verdict-verified = Verificado por ti
shell-trust-verdict-not-verified = Aún sin verificar
shell-trust-keys-changed-title = La clave de esta persona puede haber sido robada o estar rota
shell-trust-keys-changed-verified-text = El envío está en pausa. Habla con esta persona fuera de Pigeon Swarm, por ejemplo en una llamada de confianza, antes de fiarte de este chat. Después vuelve a comparar el número.
shell-trust-keys-changed-not-verified-text = Aún puedes escribir, pero no te fíes de este chat hasta que hayas hablado con esta persona fuera de Pigeon Swarm.
shell-trust-keys-changed-cannot-wait-text = No te fíes de este chat hasta que hayas hablado con esta persona fuera de Pigeon Swarm.
shell-trust-hold-bar-text = El envío está en pausa. Habla con esta persona fuera de Pigeon Swarm, por ejemplo en una llamada de confianza, antes de fiarte de este chat.
shell-trust-compare-row-verify = Verificar a esta persona
shell-trust-compare-row-verify-line = Compara un número
shell-trust-compare-row-safety-number = Número de seguridad
shell-trust-compare-row-compared-line = Lo comparaste
shell-trust-compare-row-again = Comparar el número otra vez
shell-trust-keys-devices = Claves y dispositivos
shell-trust-block = Bloquear a esta persona
shell-trust-block-line = Todavía no es posible. Eliminar un contacto no es bloquearlo.
shell-trust-delete-line = Lo quita de tus contactos
shell-trust-compare-title = Compara el número con esta persona
shell-trust-compare-intro = Pide a esta persona el número de seguridad que ve en su aplicación. Puede leértelo o enseñártelo en una llamada de confianza, no en este chat. Escríbelo aquí.
shell-trust-your-screen = Tu pantalla
shell-trust-where-title = ¿Dónde lo encuentra la otra persona?
shell-trust-where-text = En su chat contigo: Detalles del chat y después la fila del número. Ese chat aparece cuando te ha añadido o ha aceptado tu solicitud. Si no lo encuentra, pídele que te añada con tu tarjeta de contacto. Los dos números tienen que ser iguales.
shell-trust-where-seen-as = Puede que te vea como
shell-trust-number-field = Número en su pantalla
shell-trust-number-help = Doce grupos de cinco dígitos. Escríbelos tal como te los enseñen.
shell-trust-compare = Comparar
shell-trust-not-now = Ahora no
shell-trust-number-loading = Calculando el número de seguridad…
shell-trust-verified-done = Has verificado a esta persona.
shell-trust-mismatch-title = Ese no es el número de seguridad entre tú y esta persona.
shell-trust-mismatch-text = Revisa cada grupo con esta persona y escríbelo de nuevo. Si sigue sin coincidir, no te fíes de este chat ni escribas nada privado en él.
shell-trust-not-a-contact-title = Esta persona no está en tus contactos.
shell-trust-not-a-contact-text = Añade primero a esta persona y después compara los números.
shell-trust-retry-title = Este contacto cambió mientras comprobabas.
shell-trust-retry-text = Ábrelo de nuevo e inténtalo una vez más.
shell-trust-not-changed-title = No hay nada que confirmar.
shell-trust-not-changed-text = La clave de esta persona no ha cambiado desde la última vez que la comprobaste.
shell-trust-number-unclassified-title = No se pudo comparar el número.
shell-delete-title = ¿Eliminar este contacto?
shell-delete-body = Esto quita el contacto de este dispositivo, junto con tu chat. Esta persona todavía puede escribirte. Para volver a escribirle, tendrás que añadirla de nuevo. No se puede deshacer.
shell-delete-cancel = Cancelar
shell-delete-confirm = Eliminar contacto
shell-delete-failed-title = No se eliminó el contacto
shell-delete-failed-text = No se quitó nada. Inténtalo de nuevo.
shell-delete-not-a-contact-text = Este contacto no está en tu lista en este dispositivo. Cancela y revisa tus contactos.
shell-alias-set = Poner un alias
shell-alias-set-line = Solo tú ves el alias
shell-alias-remove = Quitar el alias
shell-alias-remove-line = Muestra el contacto sin tu alias
shell-alias-field = Alias que solo ves tú
shell-alias-help = Solo tú ves esto. No cambia nada para los demás.
shell-alias-chosen-line = Nombre sin tu alias
shell-alias-cancel = Cancelar
shell-alias-save = Guardar
shell-alias-saving = Guardando el alias…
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
shell-time-yesterday = Ayer
shell-time-weekday-short =
    { $weekday ->
        [1] lun
        [2] mar
        [3] mié
        [4] jue
        [5] vie
        [6] sáb
       *[7] dom
    }
shell-time-date-short =
    { $day } { $month ->
        [1] ene
        [2] feb
        [3] mar
        [4] abr
        [5] may
        [6] jun
        [7] jul
        [8] ago
        [9] sept
        [10] oct
        [11] nov
       *[12] dic
    }
shell-time-date-year-short =
    { $day } { $month ->
        [1] ene
        [2] feb
        [3] mar
        [4] abr
        [5] may
        [6] jun
        [7] jul
        [8] ago
        [9] sept
        [10] oct
        [11] nov
       *[12] dic
    } { $year }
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

# La página de nodos de los ajustes.
shell-nodes-title = Nodos de tu cuenta
shell-nodes-intro = Tu cuenta es tuya, no de un nodo. Puede publicarse en uno a cuatro nodos, y hoy Pigeon Swarm se conecta por uno de ellos: el nodo de entrada.
shell-nodes-entry-title = Nodo de entrada
shell-nodes-chip-answered = Respondió
shell-nodes-chip-checking = Comprobando
shell-nodes-chip-not-answering = No responde
shell-nodes-chip-different = El ID no coincide
shell-nodes-no-node = Este perfil no tiene un nodo de entrada guardado. Usa otro nodo como entrada para elegir uno.
shell-nodes-unreadable-title = No se puede mostrar el nodo guardado
shell-nodes-unreadable-text = Pigeon Swarm no pudo leer el nodo guardado de esta cuenta. Elige el nodo que tiene tu cuenta.
shell-nodes-saved-id = ID del nodo guardado
shell-nodes-answered-id = ID del nodo que respondió
shell-nodes-new-id = ID del nodo nuevo
shell-nodes-copy-saved-id = Copiar ID del nodo guardado
shell-nodes-copy-answered-id = Copiar ID del nodo que respondió
shell-nodes-copy-new-id = Copiar ID del nodo nuevo
shell-nodes-use-another = Usar otro nodo como entrada
shell-nodes-others-title = Otros nodos de tu cuenta
shell-nodes-others-none = Tu cuenta aún no está publicada en otros nodos. Usar más de un nodo, para que tu cuenta siga funcionando cuando uno caiga, llegará más adelante.
shell-nodes-keep = Tu cuenta está en un solo nodo. Mientras ese nodo no funcione, la gente nueva no puede encontrar tu cuenta y tu semilla de recuperación no puede restaurarla. Los mensajes de este dispositivo siguen contigo.
shell-nodes-switching-title = Cambiar de nodo hoy
shell-nodes-switching-text = Tu cuenta todavía no se puede mover a otro nodo. Antes de guardar un nodo, Pigeon Swarm le pregunta por tu cuenta, así que su propietario puede ver que alguien preguntó por ella y desde qué dirección de internet. Si cambias de nodo, los mensajes de tus contactos pueden seguir yendo a tu nodo anterior, que los guarda solo un tiempo limitado: vuelve a él para leerlos. Cambiar de nodo no borra nada de este dispositivo. Pigeon Swarm sigue comprobando tu nodo anterior una vez en cada arranque, así que su propietario puede ver cuándo y desde qué dirección de internet lo arrancas. Después de cambiar, puedes quitar el nodo anterior en esta página.
shell-nodes-saved-title = Guardado
shell-nodes-saved-text = Pigeon Swarm se conectará por este nodo la próxima vez que lo desbloquees. Los mensajes de tus contactos pueden seguir yendo a tu nodo anterior, que los guarda solo un tiempo limitado: vuelve a él para leerlos. No se borra nada de este dispositivo.
shell-nodes-saved-same-text = Pigeon Swarm se conectará por este nodo la próxima vez que lo desbloquees. No se borra nada de este dispositivo.
shell-nodes-change-intro = Escribe el nombre y el puerto del nodo, por ejemplo minodo.example.org:2049. También puedes pegar la dirección larga que incluye el ID del nodo, o elegir el archivo de dirección que te dieron.
shell-nodes-new-title = Nodo nuevo
shell-nodes-box-help = Letras, dígitos, guiones y puntos, luego dos puntos y el puerto.
shell-nodes-box-help-empty = Escribe o pega el nombre y el puerto para comprobar el nodo.
shell-nodes-box-help-full = Esta dirección incluye el ID del nodo, así que Pigeon Swarm comprueba el nodo con ella.
shell-nodes-check = Comprobar el nodo
shell-nodes-check-again = Comprobar de nuevo
shell-nodes-staying-title = Por ahora conservas tu nodo actual
shell-nodes-staying-text = Pigeon Swarm sigue usando tu nodo de entrada actual hasta que guardes el nuevo y vuelvas a desbloquear. Tu cuenta y tu semilla de recuperación no cambian.
shell-nodes-checking-title = Comprobando el nodo
shell-nodes-checking-text = Pigeon Swarm se está conectando al nodo y le pide su ID. Puede tardar unos segundos.
shell-nodes-save = Guardar y usar este nodo
shell-nodes-old-messages-title = Los mensajes pueden seguir yendo a tu nodo anterior
shell-nodes-old-messages-text = Los mensajes de tus contactos pueden seguir yendo a tu nodo anterior, que los guarda solo un tiempo limitado: vuelve a él para leerlos. Cambiar de nodo no borra nada de este dispositivo.
shell-nodes-different-title = Respondió otro nodo
shell-nodes-different-text = Este nombre respondió con un ID de nodo distinto del que guardaste, así que Pigeon Swarm no lo usó. El propietario puede haber vuelto a montar el nodo, o puede que otra persona responda por este nombre. Pregunta al propietario antes de usarlo.
shell-nodes-banner-title = Respondió otro nodo en { $name }
shell-nodes-banner-text = Pigeon Swarm no lo usó. Abre Ajustes, Nodos.
shell-nodes-use-new = Usar el nodo nuevo
shell-nodes-use-new-title = ¿Usar el nodo nuevo?
shell-nodes-use-new-text = Continúa solo si el propietario del nodo te dijo que su ID cambió. Si otra persona responde por este nombre, puede ver cuándo y desde qué dirección de internet te conectas y puede retener tus mensajes. No puede leerlos.
shell-nodes-use-new-confirm = El propietario me dijo que el ID del nodo nuevo termina en …{ $name }
shell-nodes-keep-saved = Conservar el ID guardado
shell-nodes-cancel = Cancelar
shell-nodes-listed-title = Otros nodos guardados
shell-nodes-listed-text = Estos nodos están guardados en este dispositivo y ninguno es tu nodo de entrada. Puedes quitar los que no uses.
shell-nodes-listed-locked = Ahora no puedes quitar ningún nodo, porque Pigeon Swarm no sabe cuál usa tu cuenta.
shell-nodes-remove = Quitar
shell-nodes-remove-named = Quitar { $name }
shell-nodes-remove-title = ¿Quitar este nodo?
shell-nodes-remove-text = Desde el próximo arranque, Pigeon Swarm dejará de comprobar este nodo. Tu cuenta y los mensajes de este dispositivo no cambian. En el nodo no se borra nada.
shell-nodes-remove-seen = Puede que el propietario de este nodo ya haya visto cuándo y desde qué dirección de internet arrancaste Pigeon Swarm. Quitarlo no deshace eso.
shell-nodes-remove-again = Si tus contactos todavía envían mensajes a este nodo, solo podrás leerlos si vuelves a usarlo. Para eso necesitas su nombre y su puerto, y tendrás que comparar su ID otra vez.
shell-nodes-remove-keep = Conservar el nodo
shell-nodes-removed-title = Nodo quitado
shell-nodes-removed-text = Desde el próximo arranque, Pigeon Swarm dejará de comprobar { $name }.
shell-nodes-not-removed-title = No se ha quitado el nodo
shell-nodes-not-removed-text = Pigeon Swarm no pudo escribir el archivo de ajustes de este perfil. Comprueba que la carpeta del perfil es tuya y está cerrada a otros usuarios, y vuelve a intentarlo.
shell-nodes-full-title = Ya hay cuatro nodos guardados
shell-nodes-full-text = Vuelve a la lista y quita uno; luego guarda este.
shell-nodes-full-locked = Ya hay cuatro nodos guardados en este dispositivo. Usa uno de ellos.
shell-nodes-not-removed-refused-text = No se ha cambiado nada.
shell-not-built-nodes-file = Elegir el archivo que contiene la dirección de un nodo
shell-not-built-nodes-admin = Administrar un nodo que gestionas tú
shell-not-built-nodes-closed = Avisar de que un nodo no acepta cuentas nuevas, cuando lo eliges como nodo de entrada

# Las páginas de cuenta y dispositivos de los ajustes.
shell-account-handle-label = Nombre de usuario
shell-account-handle-none = Ningún nombre de usuario publicado desde este dispositivo
shell-account-handle-by-name = Cualquiera puede encontrarte con este nombre
shell-account-handle-full-only = Solo quien tenga tu nombre de usuario completo puede encontrarte
shell-account-handle-withdrawn = No publicado
shell-account-number-missing = Tu número de cuenta no está disponible ahora. Bloquea Pigeon Swarm y desbloquéalo de nuevo para verlo.

## Los últimos mensajes de la lista de chats, en la página de privacidad

shell-previews-card = Lista de chats
shell-previews-title = Mostrar el último mensaje de cada chat
shell-previews-text = Si lo desactivas, la lista de chats muestra los nombres y el número de mensajes nuevos, pero ni el texto ni la hora.
shell-previews-state = Aunque ocultes las vistas previas, verás un aviso en la lista si hay dudas sobre la entrega del último mensaje de un chat.
shell-devices-intro = Estos dispositivos pueden usar tu cuenta. Cada uno guarda su clave de una forma distinta.
shell-devices-loading = Leyendo tus dispositivos
shell-devices-empty = Todavía no hay dispositivos en la lista de tu cuenta en este dispositivo.
shell-devices-this-device = Este dispositivo
shell-devices-fingerprint = Huella
shell-devices-state-standby = En espera
shell-devices-state-revoked = Revocado
shell-devices-state-removed = Quitado
shell-devices-remove-here = Esta aplicación todavía no puede quitar este dispositivo.
shell-devices-remove = Quitar
shell-devices-link = Vincular un dispositivo
shell-devices-removal-no-answer = Todavía no se ha terminado de quitar un dispositivo. Este dispositivo aún no ha podido cambiar la clave de tu buzón en tu nodo. Hasta entonces, el dispositivo quitado puede seguir dejando mensajes en este buzón. Pigeon Swarm lo vuelve a intentar solo mientras esté abierto.
shell-devices-removal-refused = Todavía no se ha terminado de quitar un dispositivo. Tu nodo no ha aceptado la clave nueva de tu buzón. Hasta entonces, el dispositivo quitado puede seguir dejando mensajes en este buzón. Pigeon Swarm lo vuelve a intentar solo mientras esté abierto.
shell-devices-removal-messages = El buzón de este dispositivo es nuevo o ha cambiado. Algunos contactos aún no lo saben, así que sus mensajes pueden tardar más en llegar. Pigeon Swarm lo vuelve a intentar solo mientras esté abierto.
shell-devices-removal-local = Todavía no se ha terminado de quitar un dispositivo. Pigeon Swarm no ha podido leer o guardar datos en este dispositivo. Comprueba que tiene espacio libre. Lo vuelve a intentar solo mientras esté abierto.
shell-devices-not-read-title = No se han podido leer tus dispositivos
shell-devices-store-text = Pigeon Swarm no ha podido leer los datos guardados en este dispositivo. Inténtalo de nuevo. Si sigue pasando, comprueba que este dispositivo tiene espacio libre.
shell-device-name-stays = Solo el dispositivo que usas ahora guarda el nombre que pongas. Tus otros dispositivos y tus contactos no lo ven.
shell-device-name-give = Poner nombre
shell-device-name-change = Cambiar el nombre
shell-device-name-remove = Quitar el nombre
shell-device-name-title = Nombre del dispositivo
shell-device-name-field = Nombre
shell-device-name-saving = Guardando el nombre…
shell-device-name-empty-help = Escribe un nombre para guardarlo.
shell-device-name-too-long-help = Este nombre es demasiado largo. Usa uno más corto.
shell-device-name-control-help = Un nombre no puede contener un tabulador, un salto de línea ni otro carácter que no se imprima. Quítalo e inténtalo de nuevo.
shell-device-name-failed-title = No se guardó el nombre
shell-device-name-failed-text = No se cambió nada. Inténtalo de nuevo.
shell-device-name-remove-failed-title = No se quitó el nombre
shell-device-name-not-listed-text = El dispositivo ya no está en la lista. Abre otra página y vuelve a esta.
shell-not-built-link-device = Vincular un dispositivo nuevo
shell-not-built-remove-device = Quitar un dispositivo

## La página de accesibilidad de los ajustes

shell-accessibility-title = Accesibilidad
shell-accessibility-card = Nombre y avatar en un chat
shell-accessibility-intro = Elige dónde aparecen cuando una persona envía varios mensajes seguidos.
shell-accessibility-each-title = En cada mensaje
shell-accessibility-each-text = Encima de cada mensaje, con su hora.
shell-accessibility-first-title = En el primer mensaje
shell-accessibility-first-text = Encima del primer mensaje del grupo, con su hora.
shell-accessibility-last-title = En el último mensaje
shell-accessibility-last-text = Debajo del último mensaje del grupo, con su hora.
shell-accessibility-group = Un mensaje de otra persona, otro día o un aviso en medio empiezan un grupo nuevo.
shell-accessibility-reader = Un lector de pantalla dice el nombre en todos los mensajes, elijas lo que elijas.
