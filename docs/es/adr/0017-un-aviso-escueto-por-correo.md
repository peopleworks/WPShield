# ADR 0017 — Un aviso escueto por correo

- **Estado:** Pedido por Pedro Hernández (2026-12-16). **Aceptado y construido** (2026-12-16).
  - El mantenedor eligió el contenido (un aviso escueto), las cuatro señales y los dos puertos de correo.
  - Este ADR propone el resto, y fusionar el pull request que lo construye lo acepta: quién envía, dónde vive la
    contraseña y la biblioteca de correo.
- **Decide:** Pedro Hernández (mantenedor)
- **Afecta a:**
  - `wpshield notify`, un verbo nuevo de la CLI;
  - una tarea programada, que el operador crea a mano;
  - la carpeta `%ProgramData%\WPShield\notify`;
  - dos dependencias, MailKit y `System.Security.Cryptography.ProtectedData`;
  - AGENTS.md, el modelo de amenazas y el párrafo «Lo que no se construyó» de la enmienda 12 del ADR 0010.

## Contexto

Todo lo que WPShield sabe se queda en el servidor: el escritorio, la CLI y el analista responden allí. El operador no
siempre está. Una entrada por Escritorio remoto después de muchos intentos fallidos, o un colector que se detuvo, esperan
a que alguien abra el escritorio.

El ADR 0010 dejó algo fuera a propósito. Enviar la revisión del analista por correo «pondría una descripción de los puntos
débiles del servidor en un lugar que WPShield no protege». Sigue siendo cierto. Un correo sale hacia un buzón, un proveedor
y la pantalla de bloqueo de un teléfono, y quien lea cualquiera de ellos se entera de lo que dice. Un atacante que sabe lo
que WPShield vio también sabe lo que no vio.

Así que el contenido decide todo lo demás. El mantenedor eligió un **aviso escueto**: qué clase de cosa pasó y cuántas
veces, y nada que diga quién, desde dónde ni qué está débil. Los detalles se quedan en el servidor.

Dos reglas enmarcan el canal:

- **Ninguna orden entra al servidor desde fuera.** El correo solo sale; WPShield nunca lee una respuesta.
- **Solo sale lo mínimo, y se declara.** La tabla de abajo lo declara.

## Decisión

### Qué dice un correo

| Señal | Se envía cuando | El correo dice |
| --- | --- | --- |
| Entrada por Escritorio remoto tras fallos | Una entrada más reciente que la última avisada, desde una dirección que falló 5 veces o más en las 24 horas anteriores ([ADR 0013, enmienda 3](0013-datos-del-host-y-centro-de-mando.md)) | Cuántas, y la hora de la última, en UTC |
| Dejó de registrar | El colector de inicios de sesión no registra nada desde hace 30 minutos | La hora del último registro |
| Vuelve a registrar | Registra de nuevo después de un correo que dijo que se detuvo | Que lo hace |
| Almacén de evidencia ilegible | No se puede abrir el almacén | Un código fijo: `missing`, `not-elevated`, `access-denied`, `schema` o `unreadable` |
| Sitios sin leer (enmienda 1) | Hay más sitios de IIS que en la última ejecución con un log que WPShield no puede leer; una vez más cuando no queda ninguno; y una vez cuando ya no se puede saber | Cuántos, y nada más |
| La tarea de la lista web necesita a alguien | La tarea `WPShield web refresh` ([ADR 0016, enmienda 1](0016-bloqueo-automatico.md)) está deshabilitada, su último resultado no es 0 ni 1, lleva una hora sin ejecutarse, hace otra cosa, otros pueden cambiar su programa, o desapareció después de haberse visto | Cuál de ellas |
| Los conteos del día | Una vez al día, después de una hora local que elige el operador (las 07:00 por defecto) | Inicios de sesión fallidos, las direcciones de origen, peticiones web de ataque, entradas por Escritorio remoto tras fallos, y si WPShield está registrando |

Un conteo se escribe de una de tres formas, y nunca como cero cuando nadie contó:

- un número;
- un número marcado «como mínimo», cuando el almacén cubre solo parte del día;
- «sin registro» o «no se pudo revisar».

Un correo nunca lleva:

- una dirección, una red, una cuenta ni un nombre de usuario;
- el nombre del equipo, el de un sitio, una ruta ni un agente de usuario;
- un ID de regla, una debilidad, un ajuste ni nada más de lo que guarda el almacén;
- un enlace.

El asunto es fijo. El único texto libre es una etiqueta de hasta 40 caracteres ASCII que escribe el operador, para
distinguir varios servidores.

Los encabezados tampoco nombran nada del equipo:

- El cliente saluda al servidor con `[127.0.0.1]` y no con la dirección propia del equipo.
- `Message-Id` toma el dominio del remitente.
- `Date` va en UTC.

El servidor de correo sigue viendo la dirección desde la que llega la conexión, como con cualquier correo.

### Quién lo envía

`wpshield notify run`, una vez por ejecución, iniciado por una tarea programada llamada `WPShield notify`:

- se ejecuta como SYSTEM, cada 15 minutos;
- el Programador de tareas detiene una ejecución a los 10 minutos, nunca inicia una segunda al lado, y arranca una
  ejecución perdida en cuanto puede.

El operador crea la tarea a mano con la línea que imprime `wpshield notify task`. Esa línea solo se imprime cuando nadie
más que los administradores puede cambiar la carpeta del programa, que es la comprobación de la enmienda 1 del ADR 0016.
WPShield nunca crea, cambia ni elimina la tarea. Una ejecución que no está elevada se rechaza.

Se consideraron y se rechazaron otros tres remitentes:

- **No el servicio.** Se ejecuta como `NT SERVICE\WPShield` y es el proceso al que un atacante llega primero. Una contraseña
  de correo en él estaría a un error de distancia. El correo tampoco justifica darle al servicio una conexión de salida.
- **No la cuenta del operador.** Windows guarda una credencial por usuario. Una tarea que se ejecuta como el operador
  obligaría al Programador de tareas a guardar la contraseña de Windows del operador.
- **No el escritorio.** Solo está abierto a veces.

### Dónde vive la contraseña

Los ajustes y la contraseña se guardan en `%ProgramData%\WPShield\notify\mail.bin`:

- cifrados con DPAPI para esta máquina, con una entropía fija;
- en una carpeta cuyos permisos se reemplazan: SYSTEM y Administradores, por SID, con Administradores como propietario y
  sin herencia.

**DPAPI de máquina no es un secreto para este equipo.** Cualquier proceso que pueda leer el archivo puede descifrarlo, así
que los permisos de la carpeta son la protección. Por eso:

- Cada ejecución comprueba primero que nadie más que los administradores puede leer ni cambiar la carpeta, y que nada
  por encima de ella puede moverla. Si falla, la ejecución no lee nada y termina con el código 5.
- La configuración nunca se apropia de una carpeta que es un enlace, ni de una que otra persona creó antes. Cualquier
  cuenta local puede crear carpetas bajo `ProgramData`. Apropiarse de una unión reemplazaría los permisos de la carpeta a
  la que apunta.
- La contraseña se pide sin mostrarla, o se lee de la primera línea de la entrada. Nunca es un argumento de la línea de
  comandos.
- **Nunca es un ajuste ni está en el almacén de evidencia.** Los ajustes llegan al analista por `list_settings`, y
  `settings_history` guarda cada valor.

Use un buzón que solo pueda enviar: cualquiera que llegue a ser administrador del servidor puede leer la contraseña.

### Cómo se envía

El correo se envía con [MailKit](https://github.com/jstedfast/MailKit), con licencia MIT:

- El puerto 465 habla TLS desde el primer byte.
- Cualquier otro puerto tiene que ofrecer STARTTLS. Un servidor que no lo ofrece se rechaza antes de enviar la
  contraseña.
- El certificado se comprueba como lo comprueba Windows, revocación incluida, y nunca se omite. Son los valores por
  defecto de MailKit, escritos explícitamente para que una edición posterior no pueda quitarlos por omisión.
- Lo que falla se informa como un código (`no-tls`, `certificate`, `auth`, `refused`, `timeout`, `connect`), nunca con
  las palabras del servidor.

`MailSender.cs` es el único archivo que nombra el cliente de correo, `MailVault.cs` el único que nombra DPAPI, y una
prueba lo comprueba.

### Límites

Un atacante puede causar cada uno de estos eventos, así que:

- Una ejecución envía como mucho un correo.
- Como mucho 4 correos por hora y 24 al día. Una señal que el límite retiene la vuelve a levantar la siguiente ejecución,
  y se envía cuando el límite lo permite: llega tarde, nunca se pierde.
- Un correo que el servidor no acepta no se marca como dicho, así que la siguiente ejecución lo intenta de nuevo. Una
  entrada se acota por la última avisada, no por el día, así que un servidor de correo que rechaza durante más de un día no
  la hace desaparecer.

### Códigos de salida de `notify run`

El Programador de tareas muestra el código como el último resultado de la tarea.

| Código | Significado |
| --- | --- |
| 0 | Enviado, nada nuevo, o retenido por el límite hasta una ejecución posterior |
| 1 | No está configurado |
| 2 | El servidor de correo no aceptó el correo; la siguiente ejecución lo intenta de nuevo |
| 3 | Algo imprevisto detuvo la ejecución |
| 4 | No se pudieron leer los ajustes |
| 5 | Alguien que no es administrador puede cambiar el programa, o leer o cambiar la carpeta de los ajustes |
| 6 | No está elevado |

### Lo que un correo no puede decir

El correo lo envía el servidor. Un servidor apagado, aislado o averiado no envía nada, y ese silencio parece un día
tranquilo. Los conteos del día son lo que hace notar el silencio: **un día sin ellos es un día para revisar.** Notar el
silencio por el operador necesita algo fuera del servidor, y eso no forma parte de esta decisión.

### El analista

El analista sabe que el aviso existe y que no puede ver si está configurado, si se ejecutó ni si envió algo:

- Nunca dice que se avisó o se avisará al operador por correo.
- Cuando le preguntan cómo enterarse de los eventos lejos del servidor, nombra `wpshield notify`.
- Cuando le preguntan si el correo funciona, nombra el último resultado de `WPShield notify` en el Programador de
  tareas.
- Nunca sugiere poner direcciones, nombres ni hallazgos en un correo.

Ninguna herramienta ni respuesta MCP cambia.

## Enmienda 1 — Sitios que nadie está leyendo (2026-12-19)

**Pedida por** Pedro Hernández ([issue 238](https://github.com/peopleworks/WPShield/issues/238)). Fusionar el pull request
que la construye la acepta.

Un sitio agregado a IIS después de instalar WPShield tiene una carpeta de log sin el permiso de lectura del servicio.
WPShield registraba ese hueco y mostraba el remedio solo a quien abría la página Web y miraba ese sitio. Hasta entonces, un
ataque contra ese sitio no está en ningún conteo.

**Una sola respuesta para todos los lectores.** `WebSiteWatch` decide qué significa el estado de cada sitio. Se lo
preguntan el escritorio, `wpshield web`, este correo y el analista:

| Estado | Significado | Pide atención |
| --- | --- | --- |
| Sin leer | La carpeta rechaza al servicio, el registro está apagado, el formato no es W3C, o desapareció el log de un sitio que antes se leía | Sí |
| Sin leer a propósito | Lo mismo, y el operador nombró el sitio en `http.unwatched_sites` | No; sigue en la lista |
| Sin peticiones aún | IIS no ha escrito ningún log, porque el sitio no respondió ninguna petición | No |
| Sin enlace HTTP, o quitado de IIS | No hay log que leer | No; no se cuenta |
| Desconocido | No se puede leer la configuración de IIS, IIS escribe un solo archivo para todos los sitios, o el sensor no está registrando | Se dice que se desconoce, nunca cero |

- **Un sitio detenido cuya carpeta rechaza al servicio también pide atención.** El servicio no puede ver con certeza si un
  sitio está en marcha, y ese sitio quedaría sin leer desde su primera petición. Si eso está bien, nómbrelo en el ajuste.
- **El correo lleva solo el número.** El motivo, la carpeta y el nombre se quedan en el servidor. Lo que recuerda una
  ejecución también es solo el número: si entre dos ejecuciones se arregla un sitio y falla otro, nada cambia y no se
  avisa.
- **«Sin peticiones aún» es una deducción.** WPShield no ve ningún log donde IIS debe escribirlo. Un sitio que registra en
  otro lugar, por ejemplo solo en el seguimiento de eventos de Windows (ETW), se ve igual y no pide atención.
- **Lo desconocido se avisa una vez,** y solo donde antes se conocía el número: un equipo sin IIS se lee igual que uno con
  la configuración cerrada.
- **El conteo web del día dice «como mínimo» mientras haya un sitio sin leer.** El sensor sigue en marcha aunque una
  carpeta lo rechace, y la primera versión daba ese conteo por completo.

**WPShield sigue sin conceder nada.** El escritorio y `wpshield web` dan las líneas para ejecutarlas a mano. Solo llevan
identificadores de sitio: las carpetas salen de la configuración de IIS cuando el operador las ejecuta, así que un nombre o
una ruta nunca puede pasar a formar parte de un comando.

## Enmienda 2 — Si el correo está saliendo (2026-12-24)

Fusionar el pull request que la construye la acepta.

Una contraseña de buzón cambiada, una tarea que nadie creó y una tarea deshabilitada acaban con el correo, y en el buzón las
tres se ven igual: nada. La ejecución dejaba escrito su último error, y solo lo mostraba `wpshield notify status`.

**Lo dice el centro de mando.** La tarjeta **WPShield** tiene una línea, **Aviso por correo**, y lo que necesita a una persona
se dice también encima de las tarjetas:

| Línea | Significado | Necesita a una persona |
| --- | --- | --- |
| Funciona | Una ejecución de los últimos 45 minutos envió su correo, o no tenía nada que decir | No |
| No salió | La última ejecución tenía algo que decir y el servidor de correo no lo aceptó; el motivo va en palabras | Sí |
| Detenido | Ninguna ejecución anotada en 45 minutos, que son tres de la tarea, o no solo los administradores pueden abrir la carpeta de los ajustes | Sí |
| Nunca salió | Los ajustes están guardados y nunca hubo una ejecución | Sí |
| Sin configurar | Nadie pidió el correo | No |
| Desconocido | No se pudo leer | No |

- **Lee la memoria de las ejecuciones y nada más.** La contraseña nunca se descifra para contestar esto. Antes se comprueban
  los permisos de la carpeta, como hace cada ejecución: quien pueda escribir ahí podría escribir que todo va bien.
- **No le pregunta al Programador de tareas.** Una tarea que falta, está deshabilitada o cambió, o a la que se rechaza antes de
  que pueda escribir algo, tienen una cosa en común: no hay ninguna ejecución reciente anotada.
- **Después de un reinicio puede decir Detenido hasta 15 minutos,** mientras la tarea vuelve a ejecutarse.
- **El analista sigue sin poder verlo,** y no cambia ninguna herramienta ni respuesta MCP. Los ajustes del correo y su estado se
  quedan fuera del almacén.
- **No sustituye a los conteos del día.** Un servidor apagado no le enseña a nadie su centro de mando. Un día sin los conteos
  sigue siendo un día para revisar.

## Alternativas consideradas

- **Enviar por correo la revisión o los hallazgos.** Es lo que el ADR 0010 dejó fuera. Se rechaza por el mismo motivo:
  WPShield no protege un buzón.
- **Un bot de chat.** Un bot que lee mensajes es un canal por el que podría entrar una orden. Un canal así necesita una
  decisión propia.
- **`System.Net.Mail.SmtpClient`.** Microsoft no lo recomienda para desarrollo nuevo y remite a MailKit.
- **Enviar desde el servicio.** Rechazado arriba.

## Cómo se prueba

Las pruebas unitarias cubren:

- **Lo que dice un correo:**
  - cada señal y el paso de «dejó de registrar» a «vuelve a registrar»;
  - los problemas de la tarea web;
  - el correo diario, una vez al día;
  - con una dirección y un nombre de cuenta sembrados en el almacén, ni el correo ni la memoria de la ejecución los
    llevan;
  - el texto en inglés y en español, sin enlaces;
  - un conteo que nadie pudo tomar nunca se escribe como cero.
- **Los límites:**
  - los límites por hora y por día;
  - una señal retenida se envía después y no se pierde;
  - un correo rechazado lo reintenta la siguiente ejecución.
- **Los encabezados:** la fecha va en UTC, y ningún encabezado nombra el equipo ni el usuario.
- **Lo que se rechaza:**
  - cada código de salida;
  - los ajustes que podrían llevar un encabezado;
  - la configuración sobre una unión, o en una carpeta de otro propietario.
- **La contraseña:** queda cifrada para la máquina, y se rechaza un archivo que esta máquina no escribió.
- **Dos servidores de correo en loopback:**
  - uno que no ofrece TLS: el cliente se detiene ahí, y nunca envía AUTH ni la contraseña;
  - uno con un certificado en el que nadie confía: el cliente lo rechaza antes de decir nada;
  - el saludo es `[127.0.0.1]`.

Un paso de CI necesita un equipo desechable (`WPSHIELD_SCHEDULED_TASK_TEST=1`) y lo hace como lo ejecuta Windows:

1. Un administrador ejecuta la configuración.
2. La prueba lee los permisos reales de la carpeta.
3. La línea que imprime `task` crea la tarea.
4. La tarea se ejecuta como SYSTEM. Descifra lo que guardó el administrador, llega a un servidor en loopback que no
   ofrece TLS, y termina con el código 2 y `no-tls`.
5. Después de `remove`, la siguiente ejecución termina con 1.

**Ninguna prueba envía un correo.**

## Revisar esta decisión

- Cuando un operador pida detalles en el correo, la respuesta sigue siendo no. El correo dice dónde mirar, y el servidor
  dice qué pasó.
- Si MailKit cambia de licencia o deja de mantenerse.
- Si las señales resultan ser ruido en servidores reales, los umbrales salen de la evidencia, no de una suposición.
