# SPDX-License-Identifier: AGPL-3.0-only
# The words of the page of the own username: the page, its two questions, how a
# change ended, and what is said of each fault.

## The page

username-title = Tu nombre de usuario
username-intro = La gente lo usa para encontrarte y para añadirte. No desbloquea nada.
username-full-label = Tu nombre de usuario completo
username-full-text = La segunda parte sale de tu cuenta. Es extremadamente difícil que otra persona consiga este mismo nombre de usuario completo, pero solo el número de seguridad demuestra quién es alguien.
username-rule = Tus contactos te conservan cuando lo cambias. Puedes cambiarlo una vez cada 24 horas.
username-by-name-text = Cualquiera que busque este nombre puede encontrarte.
username-chip-waiting = Esperando a tu nodo
username-save = Guardar y publicar
username-publish = Publicar
username-loading = Leyendo tu nombre de usuario
username-not-read-title = No se ha podido leer tu nombre de usuario

## What a screen reader says for the marks of a username

username-spoken-hash = almohadilla
username-spoken-dot = punto
username-spoken-underscore = guion bajo

## A change that is sent, and how it ended

username-sending-title = Enviando el cambio a tu nodo
username-sending-text = Pigeon Swarm está firmando tu nombre de usuario y enviándolo. Puede tardar unos segundos.
username-published-title = Tu nombre de usuario está publicado
username-published-by-name-text = Quien use tu mismo nodo ya puede encontrarte por el nombre { $name }.
username-published-full-text = Quien use tu mismo nodo y tenga tu nombre de usuario completo ya puede encontrarte.
username-keep-text = Solo este dispositivo lo renueva, mientras Pigeon Swarm está abierto y desbloqueado. Abre la aplicación aquí al menos una vez cada cuatro semanas. Si no lo haces, puede que la gente deje de encontrarte hasta que la abras de nuevo.
username-renamed-title = Tu nombre de usuario ahora es { $name }
username-renamed-text = La gente ya no puede añadirte con tu nombre de usuario anterior, así que dale el nuevo. Tus contactos se quedan.
username-withdrawn-title = Tu nombre de usuario ya no está publicado

## The two questions

username-withdraw-title = ¿Dejar de publicar { $name }?
username-withdraw-text = La gente ya no te encontrará por este nombre de usuario. Tus contactos y tus chats se quedan. Puedes volver a publicarlo más adelante si tu nodo tiene sitio para el nombre.
username-withdraw-note = Durante un máximo de tres meses, quien busque este nombre de usuario aún puede ver que era tuyo y que lo retiraste.
username-withdraw-keep = Mantenerlo publicado
username-withdraw-confirm = Dejar de publicar
username-rename-title = ¿Cambiar tu nombre de usuario a { $name }?
username-rename-text = Primero se retira { $name } y después se publica el nombre de usuario nuevo. Si tu nodo rechaza el nuevo, puede que la gente no te encuentre hasta que publiques otra vez.
username-rename-note = Durante un máximo de tres meses, quien busque tu nombre de usuario anterior aún puede ver que era tuyo y que lo retiraste. La segunda parte de tu nombre de usuario completo no cambia. Tus contactos se quedan. Puedes volver a cambiar tu nombre de usuario pasadas 24 horas.
username-rename-confirm = Cambiar nombre de usuario

## What the node has not confirmed

username-waiting-title = Tu nodo aún no ha confirmado esto
username-waiting-text = Hasta que lo haga, lo que encuentra la gente puede ser distinto de lo que elegiste. Pigeon Swarm lo envía otra vez por su cuenta mientras está abierto y desbloqueado. Si estabas cambiando tu nombre de usuario, abre esta página de nuevo más tarde: puede que el nuevo aún no esté publicado.
username-renewing-title = Tu nombre de usuario se está renovando
username-renewing-text = Hasta que tu nodo lo confirme, puede que la gente no te encuentre por él. Ocurre por sí solo mientras Pigeon Swarm está abierto.
username-renew-refused-title = Tu nombre de usuario no se renovó
username-renew-refused-text = Tu nodo no lo aceptó otra vez, así que puede que la gente ya no te encuentre por él. Elige quién puede encontrarte para publicarlo de nuevo.

## A name that breaks a rule

username-too-short-help = Usa al menos 3 caracteres.
username-too-long-help = Usa 24 caracteres como máximo.
username-character-help = Usa solo las letras de la a a la z sin acentos ni ñ, números, punto y guion bajo.
username-first-letter-help = Empieza con una letra de la a a la z.
username-ends-help = No termines con un punto ni con un guion bajo.
username-separators-help = Pon una letra o un número entre dos puntos o guiones bajos.
username-email-help = Un nombre de usuario no puede ser una dirección de correo. Elige un nombre sin @.
username-phone-help = Usa 6 dígitos como máximo, para que nadie confunda tu nombre de usuario con un número de teléfono.
username-reserved-help = Ese nombre está reservado para Pigeon Swarm. Elige otro.
username-too-soon-title = Inténtalo de nuevo más tarde
username-too-soon-text =
    { $count ->
        [one] Tu último nombre de usuario se publicó hace menos de 24 horas. Podrás cambiarlo dentro de { $count } hora, más o menos. Este cambio no se hizo.
       *[other] Tu último nombre de usuario se publicó hace menos de 24 horas. Podrás cambiarlo dentro de unas { $count } horas. Este cambio no se hizo.
    }

## A change the node did not take

username-refused-title = Este cambio no terminó
username-key-full-title = No queda sitio para este nombre
username-key-full-text = Tu nodo no puede incluir otra cuenta con el nombre { $name }. Elige otro nombre, o deja que la gente te encuentre solo con tu nombre de usuario completo. Puede que tu nombre de usuario completo ya esté publicado.
username-choose-another = Elegir otro nombre
username-account-cap-title = Tu cuenta no tiene sitio para otro cambio
username-account-cap-text = Tu nodo guarda un número limitado de nombres de usuario por cuenta. Los antiguos ocupan su sitio durante un máximo de tres meses, aunque los retires. Inténtalo de nuevo en unas semanas. La gente aún puede añadirte con tu tarjeta de contacto.
username-network-full-title = Tu nodo no tiene sitio para más nombres de usuario ahora mismo
username-network-full-text = No puede guardar más nombres de usuario en este momento. Inténtalo de nuevo más tarde.
username-node-limit-title = Tu nodo no puede aceptar más cuentas
username-node-limit-text = Ha llegado a su límite de cuentas. Pide al propietario del nodo que lo suba.
username-not-admitted-title = Tu nodo no aceptó este cambio
username-not-admitted-text = Tu nodo no acepta ahora cuentas nuevas, o no da servicio a esta red. El nombre que elegiste no es el motivo. Pregunta al propietario del nodo. Puede que tu nombre de usuario completo ya esté publicado.
username-name-kept-title = Tu nodo no permite este nombre
username-name-kept-text = Nadie puede publicar ahora { $name } en este nodo. Elige otro nombre.
username-withdraw-kept-title = Puede que aún te encuentren por tu nombre de usuario
username-withdraw-kept-text = Tu nodo no retiró { $name }, porque ahora no permite este nombre. Puede que la gente aún te encuentre por él durante un máximo de tres meses. Pregunta al propietario del nodo.
username-not-accepted-title = Tu nodo no aceptó tu nombre de usuario
username-not-accepted-text = Algo del cambio no pasó las comprobaciones de tu nodo. Vuelve a intentarlo. Si no sirve, pregunta al propietario del nodo. Puede que una parte del cambio ya esté publicada.
username-time-refused-text = Comprueba que la fecha y la hora de este dispositivo son correctas y vuelve a intentarlo. Si no sirve, pregunta al propietario del nodo. Puede que una parte del cambio ya esté publicada.
username-newer-held-title = Tu nodo tiene una versión más reciente
username-newer-held-text = Puede que otro de tus dispositivos cambiara tu nombre de usuario, o que la fecha o la hora de este dispositivo no sean correctas. Comprueba las dos cosas y vuelve a intentarlo. Puede que una parte del cambio ya esté publicada.
username-rename-stopped-title = No se aceptó tu nombre de usuario nuevo
username-rename-stopped-text = { $name } se ha retirado, y tu nodo no aceptó del todo el nombre de usuario nuevo. Puede que la gente no te encuentre hasta que publiques otra vez.
username-take-back = Recuperar { $name }

## Any other fault

username-none-title = Este dispositivo no tiene ningún nombre de usuario publicado que cambiar
username-none-text = Escribe un nombre de usuario, elige quién puede encontrarte y publícalo.
username-store-title = Este dispositivo no pudo guardar el cambio
username-store-text = No se sabe si el cambio está completo. Si el disco está lleno, libera espacio. Después abre esta página de nuevo.
username-busy-title = Tu nombre de usuario no se cambió
username-busy-text = Pigeon Swarm estaba ocupado y no envió el cambio. Espera un momento e inténtalo de nuevo.
username-unclassified-title = Algo salió mal
username-unclassified-text = No se sabe si tu nombre de usuario cambió. Abre esta página de nuevo para verlo y vuelve a intentarlo.
