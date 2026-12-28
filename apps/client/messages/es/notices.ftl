# SPDX-License-Identifier: AGPL-3.0-only
# The words about a change of the devices of the account.

## What a change is

notices-added-title = Se añadió un dispositivo a tu cuenta
notices-added-text = Un dispositivo añadido puede enviar y recibir mensajes en tu nombre.
notices-added-removed-title = Se añadió un dispositivo a tu cuenta y se volvió a quitar
notices-added-removed-text = Este dispositivo vio el cambio cuando ya se había quitado. Hasta entonces, aquel dispositivo podía enviar y recibir mensajes en tu nombre.
notices-added-removed-many-title =
    { $count ->
        [one] Se añadió { $count } dispositivo a tu cuenta y se volvió a quitar
       *[other] Se añadieron { $count } dispositivos a tu cuenta y se volvieron a quitar
    }
notices-added-removed-many-text = Este dispositivo solo sabe cuántos fueron, no sus huellas. Hasta que se quitó, un dispositivo añadido podía enviar y recibir mensajes en tu nombre.
notices-sibling-title = Se quitó otro dispositivo de tu cuenta
notices-sibling-text = Para volver a usar ese dispositivo con tu cuenta, hay que vincularlo de nuevo.
notices-removed-text = Ya no puede enviar mensajes ni recibir otros nuevos. Que se haya quitado no borra nada en este dispositivo.
notices-removed-read = Leer los mensajes de este dispositivo
notices-displaced-title = Otro dispositivo puede ocupar el lugar de este
notices-displaced-text = Si ocurre, puede que este dispositivo ya no pueda enviar ni recibir mensajes de tu cuenta. La huella de abajo puede ser la del otro dispositivo o la de este.
notices-full-title = Hay más cambios de dispositivos de los que este dispositivo puede mostrar
notices-full-text = La lista de cambios de este dispositivo está llena y le falta al menos un cambio. Puede que tu cuenta tenga un dispositivo que no aparece aquí.

## A change with several parts, and the ones after it

notices-change-title = Cambiaron los dispositivos de tu cuenta
notices-parts = Este cambio tiene { $count } partes. Léelas todas: tu respuesta vale para el cambio entero.
notices-more =
    { $count ->
        [one] Después de este espera { $count } cambio más
       *[other] Después de este esperan { $count } cambios más
    }

## The fact list

notices-seen = Visto en este dispositivo el

## The recovery seed

notices-seed-line = Si no hiciste este cambio, otra persona tiene tu semilla de recuperación.
notices-help-link = Qué hacer si tu semilla puede haber quedado expuesta

## The answers

notices-question = ¿Hiciste tú este cambio?
notices-not-mine = No fui yo
notices-mine = Lo hice yo en otro de mis dispositivos
notices-answer-note = No podrás cambiar tu respuesta más tarde. Se queda en este dispositivo y no cambia nada en tu cuenta.
notices-later = Decidir más tarde
notices-later-note = El aviso queda pendiente y vuelve a salir primero cuando desbloquees la próxima vez.
notices-saving = Guardando tu respuesta
notices-not-saved-title = No se guardó tu respuesta
notices-not-saved-text = El aviso sigue aquí hasta que se guarde una respuesta. Responde otra vez. Si sigue pasando, comprueba que este dispositivo tiene espacio libre.
notices-changed = La lista de cambios es distinta ahora. Lee este cambio antes de responder.

## The bar of the window

notices-bar =
    { $count ->
        [one] { $count } cambio en los dispositivos de tu cuenta espera tu respuesta.
       *[other] { $count } cambios en los dispositivos de tu cuenta esperan tu respuesta.
    }
notices-bar-open = Ver ahora
notices-bar-spoken = Un cambio en los dispositivos de tu cuenta espera tu respuesta. El botón «Ver ahora» está en la parte de arriba de la ventana.

## A list that cannot be read

notices-unreadable-title = No se pueden leer los cambios de tus dispositivos
notices-unreadable-text = Un aviso puede decir que se añadió un dispositivo a tu cuenta, o que este se quitó. Pigeon Swarm solo continúa cuando los ha leído. Si sigue pasando, puede que los datos de este dispositivo estén dañados.
notices-unreadable-removed-text = Puede haber otros cambios en tus dispositivos que ahora no se pueden mostrar.
notices-reading = Leyendo los avisos

## What to do when the seed may be exposed

notices-help-saved = Tu respuesta está guardada en este dispositivo.
notices-help-title = Si tu semilla de recuperación puede haber quedado expuesta
notices-help-new-title = Solo te protege una cuenta nueva con una semilla nueva
notices-help-new-text = Quien tenga tu semilla de recuperación puede usar tu cuenta en tu nombre. Cambiar tu contraseña no sirve de nada: solo protege este dispositivo. Quitar un dispositivo tampoco se lo impide.
notices-help-how-title = Cómo crear una cuenta nueva
notices-help-how-text = Abre un terminal, copia en él esta línea y cambia la ruta. Lee los puntos de debajo antes de ejecutarla:
notices-help-how-path = Pon la ruta completa de una carpeta nueva, que empieza por /, en lugar del ejemplo. Deja las comillas y no uses ' en la ruta. La carpeta que la contiene tiene que existir. La carpeta nueva la crea Pigeon Swarm: no uses una que haya tenido una cuenta.
notices-help-how-new = Cierra Pigeon Swarm y ejecuta la línea. En la ventana que se abre, elige «Crear una cuenta nueva» y apunta la semilla nueva. No restaures ni vincules tu cuenta anterior: usarías otra vez la misma semilla.
notices-help-how-wrong = Si esa ventana te pide desbloquear Pigeon Swarm, la carpeta ya tiene una cuenta: cierra la ventana y usa otra ruta. Si dice que no pudo abrir la carpeta, o no se abre nada, comprueba la ruta.
notices-help-how-again = Guarda la línea con tu ruta y abre Pigeon Swarm siempre con ella. Sin ella, también con un doble clic, Pigeon Swarm abre su carpeta habitual, donde puede estar tu cuenta anterior. Si vuelves a ver «Crear una cuenta nueva», la ruta no es la misma: cierra la ventana y compruébala.
notices-help-old-title = Tu cuenta anterior sigue activa
notices-help-old-text = Quien tenga la semilla todavía puede usar tu cuenta anterior y escribir a tus contactos en tu nombre. Una cuenta nueva no cambia eso. Te da una identidad que esa persona no tiene.
notices-help-lose-title = Lo que pierdes
notices-help-lose-contacts-title = Tus contactos
notices-help-lose-contacts-text = Cada contacto tiene que aceptar tu cuenta nueva y verificarla otra vez. Hasta que lo haga, le aparece como no verificada.
notices-help-lose-username-title = Tu nombre de usuario
notices-help-lose-username-text = Tu nombre de usuario completo se queda con tu cuenta anterior, y quien tenga la semilla todavía puede usarlo. El de tu cuenta nueva es distinto, aunque elijas el mismo nombre.
notices-help-lose-history-title = Tu historial
notices-help-lose-history-text = No se traslada ningún mensaje. Tu cuenta nueva empieza vacía.
notices-help-check-title = Comprueba tú cada contacto
notices-help-check-text = Avisa a tus contactos fuera de Pigeon Swarm, dales tu nueva tarjeta de contacto y compara el número de seguridad con cada uno. Queda con cada contacto en persona o llámalo a un número que ya conozcas. Diles que ya no se fíen de tu cuenta anterior: un mensaje de esa cuenta no demuestra nada, porque cualquiera que tenga la semilla anterior puede enviarlo en tu nombre. Diles que tampoco escriban a esa cuenta: cualquiera que tenga la semilla anterior puede recibir esos mensajes.
