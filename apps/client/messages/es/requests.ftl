# SPDX-License-Identifier: AGPL-3.0-only
# Las palabras de las solicitudes de mensaje: la lista, una solicitud y sus
# respuestas.

## La entrada en la columna lateral

requests-entry = Solicitudes de mensaje
requests-entry-none = Ninguna
requests-entry-count =
    { $count ->
        [one] 1 pendiente
       *[other] { $count } pendientes
    }

## La lista

requests-intro = Estas personas no están en tus contactos. No se ha confirmado quién escribe.
requests-intro-compared = Estas personas no están en tus contactos.
requests-no-notify = No recibes avisos de las solicitudes. Mira aquí cuando quieras.
requests-loading = Cargando las solicitudes…
requests-list-failed-title = No se pudieron leer las solicitudes
requests-list-failed-text = Inténtalo de nuevo. Si sigue pasando, cierra Pigeon Swarm y vuelve a abrirlo.
requests-not-readable =
    { $count ->
        [one] 1 solicitud no se puede leer en este dispositivo
       *[other] { $count } solicitudes no se pueden leer en este dispositivo
    }
requests-delete-unreadable = Eliminar lo que no se puede leer
requests-empty-title = No hay solicitudes de mensaje
requests-empty-text = Cuando alguien a quien no has añadido te escriba primero, puede aparecer aquí una solicitud. No recibes ningún aviso.
requests-empty-refusing = Rechazas las solicitudes de personas que no has añadido. Puedes cambiarlo en los ajustes de privacidad.
requests-delete-all = Eliminar todas
requests-privacy-hint = Puedes rechazar las solicitudes de personas que no has añadido.
requests-privacy-link = Ajustes de privacidad

## Una solicitud

requests-no-name = Sin nombre
requests-name-note = Este nombre lo ha elegido quien escribe.
requests-account-label = Cuenta
requests-received-today = Recibida hoy,
requests-received-yesterday = Recibida ayer,
requests-received-on = Recibida el
requests-not-confirmed = Sin confirmar
requests-compared = Número comparado
requests-first-message = Primer mensaje
requests-message-note = Este texto es de alguien sin confirmar. Se muestra como texto sin formato: los enlaces no se abren y no se carga nada.
requests-messages-many = { $count } mensajes, del más antiguo al más reciente
requests-messages-note-many = Estos textos son de alguien sin confirmar. Se muestran como texto sin formato: los enlaces no se abren y no se carga nada.
requests-message-not-checked = Pigeon Swarm aún no ha comprobado que el dispositivo que envió esto siga siendo de esta persona. Lo hace cuando aceptas. Los enlaces no se abren y no se carga nada.
requests-no-text = Esta solicitud no tiene ningún mensaje.
requests-not-kept = Algunos mensajes de esta solicitud no se han guardado en este dispositivo.
requests-texts-not-read = No se han podido leer los mensajes de esta solicitud. Inténtalo de nuevo o elimina la solicitud. Podrás aceptarla cuando se puedan leer.
requests-matched-title = Los números coinciden.
requests-matched-text = Comparaste el número y coincide. Esta cuenta es de la persona con la que lo comparaste.
requests-keys-title = La clave de esta cuenta puede haber sido robada o estar rota
requests-keys-text = Habla con quien escribe fuera de Pigeon Swarm, por ejemplo en una llamada de confianza, y compara el número antes de aceptar.
requests-keys-wait = Podrás aceptar cuando los números coincidan.
requests-accept = Aceptar
requests-accept-hint = Si aceptas, añadirás a esta persona a tus contactos y podrá escribirte. No podrás deshacer la aceptación.
requests-delete = Eliminar
requests-delete-hint = Al eliminarla se borra la solicitud y lo que este dispositivo guardó de ella. No se lo decimos a la persona. Puede volver a escribir y es posible que aparezca una solicitud nueva.
requests-gone-title = Esta solicitud ya no está en la lista.
requests-gone-text = La lista ha cambiado mientras la tenías abierta.

## La comparación del número

requests-compare-title = Compara el número con quien escribe
requests-compare-intro = Pide a quien escribe el número de seguridad que ve en su aplicación. Puede leértelo o enseñártelo en una llamada de confianza, no en un mensaje. Escríbelo aquí.
requests-compare-number = Tu número de seguridad con quien escribe
requests-compare-mismatch-title = Ese no es el número de seguridad entre tú y quien escribe.
requests-compare-mismatch-text = Revisa cada grupo con esa persona y escríbelo de nuevo. Si sigue sin coincidir, no aceptes esta solicitud.
requests-compare-changed-title = Esta solicitud cambió mientras comprobabas.
requests-compare-changed-text = Ábrela de nuevo y compara el número una vez más.
requests-compare-nothing-text = La clave de esta cuenta no está marcada como cambiada.

## Aceptar una solicitud

requests-accept-title = ¿Aceptar esta solicitud?
requests-accept-body = No se ha confirmado quién te envió esta solicitud. Si aceptas, añadirás a esta persona a tus contactos y podrá escribirte. No podrás deshacer la aceptación.
requests-accept-confirm = Aceptar y añadir
requests-accepting = Aceptando la solicitud…
requests-accepted = Se ha añadido a tus contactos. Sus mensajes ya están en el chat.
requests-accepted-no-text = Se ha añadido a tus contactos.
requests-accepted-no-reply = No se ha enviado la respuesta automática a esta persona. Puede ir con el próximo mensaje que le escribas.
requests-accepted-removed =
    { $count ->
        [one] Se eliminó 1 mensaje de un dispositivo que esa persona ha quitado desde entonces.
       *[other] Se eliminaron { $count } mensajes de un dispositivo que esa persona ha quitado desde entonces.
    }
requests-accept-failed-title = No se ha aceptado la solicitud.
requests-accept-failed-refused = Tu nodo no lo ha permitido. Inténtalo de nuevo más tarde.
requests-accept-failed-records = Los registros de esta cuenta no superaron la comprobación. Puedes intentarlo de nuevo más tarde. Si vuelve a pasar, no aceptes esta solicitud.
requests-accept-failed-keys = La clave de esta cuenta puede haber sido robada o estar rota. Cancela y compara el número.
requests-accept-failed-other = Inténtalo de nuevo. Si sigue pasando, cierra Pigeon Swarm y vuelve a abrirlo.

## Eliminar una solicitud o varias

requests-delete-title = ¿Eliminar esta solicitud?
requests-delete-body = Se borra la solicitud y lo que este dispositivo guardó de ella. No se lo decimos a la persona. Puede volver a escribir y es posible que aparezca una solicitud nueva.
requests-delete-all-title =
    { $count ->
        [one] ¿Eliminar 1 solicitud?
       *[other] ¿Eliminar { $count } solicitudes?
    }
requests-delete-all-body =
    { $count ->
        [one] Se borra la solicitud y lo que este dispositivo guardó de ella. No se lo decimos a la persona. Puede volver a escribir y es posible que aparezca una solicitud nueva. Una solicitud que llegue mientras decides no se elimina.
       *[other] Se borran las solicitudes y lo que este dispositivo guardó de ellas. No se lo decimos a nadie. Esas personas pueden volver a escribir y es posible que aparezcan solicitudes nuevas. Una solicitud que llegue mientras decides no se elimina.
    }
requests-delete-unreadable-title =
    { $count ->
        [one] ¿Eliminar 1 solicitud que no se puede leer?
       *[other] ¿Eliminar { $count } solicitudes que no se pueden leer?
    }
requests-delete-unreadable-body =
    { $count ->
        [one] Aquí no puedes ver quién la envió. Se borra la solicitud y lo que este dispositivo guardó de ella. No se lo decimos a la persona. Puede volver a escribir y es posible que aparezca una solicitud nueva.
       *[other] Aquí no puedes ver quién las envió. Se borran las solicitudes y lo que este dispositivo guardó de ellas. No se lo decimos a nadie. Esas personas pueden volver a escribir y es posible que aparezcan solicitudes nuevas.
    }
requests-deleted = Solicitud eliminada.
requests-deleted-many =
    { $count ->
        [one] Se ha eliminado 1 solicitud.
       *[other] Se han eliminado { $count } solicitudes.
    }
requests-delete-rest-title =
    { $count ->
        [one] Queda 1 sin eliminar
       *[other] Quedan { $count } sin eliminar
    }
requests-delete-rest-text =
    { $count ->
        [one] Este dispositivo no puede leerla, así que no se ha eliminado.
       *[other] Este dispositivo no puede leerlas, así que no se han eliminado.
    }
requests-delete-failed-title = No se ha eliminado nada.
requests-delete-failed-unreadable = Este dispositivo no puede leer esta solicitud.
requests-delete-failed-history = No hemos podido comprobar el historial guardado en este dispositivo.
requests-delete-failed-other = Inténtalo de nuevo. Si sigue pasando, cierra Pigeon Swarm y vuelve a abrirlo.

## El ajuste que rechaza a desconocidos, en la página de privacidad

requests-setting-intro = Elige quién puede enviarte un primer mensaje.
requests-setting-card = Solicitudes de mensaje
requests-setting-title = Rechazar solicitudes de personas que no has añadido
requests-setting-text = Si lo activas, se descartan los primeros mensajes de personas que no has añadido. No puedes recuperarlos.
requests-setting-off = Desactivado
requests-setting-on = Activado
requests-setting-added = Las personas que añadiste en este dispositivo pueden seguir escribiéndote.
requests-setting-dropped-too = Si lo activas, también pueden descartarse los primeros mensajes de una persona que aceptaste solo en otro de tus dispositivos o de un contacto que eliminaste. Este dispositivo no te avisa.
requests-setting-list = Las solicitudes que ya están en la lista se quedan hasta que las aceptes o las elimines.
requests-setting-device = Este ajuste se aplica a este dispositivo.
requests-setting-not-block = No bloquea a una persona concreta. Afecta a todas las personas que no has añadido y a las que has eliminado.
requests-setting-on-note = Los mensajes que se descartan ahora se pierden. Si quieres saber de alguien, añade antes a esa persona.
requests-setting-not-read = No se ha podido leer este ajuste. Hasta que elijas otra vez, puede que se descarten los primeros mensajes de personas que no has añadido.
requests-setting-not-saved = No se ha guardado el ajuste.
