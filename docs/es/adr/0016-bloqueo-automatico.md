# ADR 0016 — Bloqueo automático: primero la lista web, después los inicios de sesión

- **Estado:** Solicitado por Pedro Hernández (2026-12-12). Cada etapa se acepta por separado.
  - Etapa 1: **aceptada y construida** (2026-12-12). Ver
    [La etapa 1, como quedó construida](#la-etapa-1-como-quedó-construida-2026-12-12).
  - Su tarea programada: **aceptada y construida** (2026-12-15). Ver
    [Enmienda 1](#enmienda-1-2026-12-15-la-tarea-programada).
  - Etapa 2: propuesta. Nada de ella está construido.
- **Decisores:** Pedro Hernández (mantenedor)
- **Afecta a, cuando se acepte una etapa:**
  - Etapa 1: el escritorio, la regla `WPShield web`, un ajuste nuevo, AGENTS.md y el ADR 0015;
  - Etapa 2: `defense.mode`, el aplicador del ADR 0006, el instalador, AGENTS.md y el ADR 0009.

## Contexto

WPShield detecta, propone y, desde el ADR 0015, bloquea cuando el operador hace clic. Los ataques no esperan un clic.
Pidió el bloqueo automático: la tarjeta **Block: no disponible** de Protección, y los ataques web de las últimas 24 horas.

Las dos cosas quedaron fuera a propósito, por un solo motivo: un bloqueo automático equivocado actúa antes de que alguien
lo vea. La pregunta es, entonces, cuánto cuesta equivocarse en cada caso.

| | Web, TCP 80 y 443 | Inicios de sesión, todos los puertos |
| --- | --- | --- |
| Evidencia | Peticiones que ningún visitante hace, como `/.env` o `/.git/config` | Contraseñas fallidas, que también causan las personas |
| Un bloqueo equivocado cuesta | Un visitante pierde los sitios | El operador puede perder el servidor |
| ¿Puede cortar Escritorio remoto? | No | Sí. Un bloqueo corta en el acto una conexión abierta (medido más abajo, aún no con una sesión real) |
| Quién escribe | Existe, y se comprueba con firewalls reales en la CI | En borrador, [PR #86](https://github.com/peopleworks/WPShield/pull/86), con la validación sin terminar |
| Permiso nuevo | Ninguno para el servicio | Operadores de configuración de red (`S-1-5-32-556`) |

Son dos decisiones con riesgos distintos, y por eso este ADR las separa en dos etapas.

## Qué se midió

El 2026-12-12, en servidores desechables de GitHub con Windows Server 2022 y 2025. El código era el aplicador del PR #86,
sin cambios. El cliente era un contenedor en el mismo equipo. Ejecución 49029432195; permisos, ejecuciones 49021896525 y
49023353751.

| Pregunta | Resultado en los dos |
| --- | --- |
| ¿Gana un bloqueo a una regla normal del firewall que permite? | Sí: 0 de 26 conexiones |
| ¿Qué le pasa a una conexión que **ya estaba abierta**? | Se corta en el acto: 0 de 11 y 0 de 12 mensajes respondidos. Se reanuda cuando el proceso muere |
| ¿Cuánto tarda en abrirse todo si se mata el proceso? | Una conexión iniciada entre 57 y 67 ms después funcionó; quedaron 0 filtros |
| ¿Cuánto cuestan 10 000 bloqueos? | De 0,8 a 1,0 s al añadirlos, unos 17 MB más, y ningún cambio medible al conectar |
| ¿Una conexión a Escritorio remoto sin inicio de sesión impide activar Block? | No, como se pretendía |
| ¿Puede hacerlo `NT SERVICE\WPShield`? | Tal como se instala, no. En Lectores del registro de eventos y Operadores de configuración de red, sí |
| ¿Qué más puede hacer un miembro de Operadores de configuración de red? | **Añadir y quitar reglas del Firewall de Windows.** No pudo escribir en System32 ni en la clave de registro de otro servicio |

**Esto no es la aceptación del ADR 0006.** Tres cosas necesitan una máquina virtual con consola, y siguen sin saberse:

- una regla del firewall con **Invalidar reglas de bloqueo** y un cliente autenticado;
- una sesión real de Escritorio remoto, dentro y fuera de la lista de permitidos;
- una protección de terceros en el mismo host.

## Decisión propuesta

### Etapa 1 - la lista web se mantiene sola

**El programa de escritorio aplica la lista de bloqueo web cada 15 minutos, con el mismo código que hoy ejecuta el botón
Aplicar ahora….** El criterio no cambia (ADR 0014, enmienda 8): una dirección entra después de dos peticiones distintas
que coincidieron con una regla de 100 puntos, y sale unos siete días después. La regla sigue siendo `WPShield web`, solo
TCP 80 y 443, así que nunca puede cortar Escritorio remoto, SQL Server ni SMB.

- **Apagado de fábrica.** El operador lo enciende en la misma confirmación que aplica la lista, y ahí mismo lo apaga. Es
  un ajuste, `proposals.web_auto`, así que cada cambio queda auditado.
- **Funciona mientras el escritorio está abierto como administrador,** o desde una tarea programada, que se describe a
  continuación.
- **Cada vez se hacen todas las comprobaciones del botón,** y no hay nadie para responder a una advertencia. Por eso, ante
  la duda no se escribe nada y queda la última lista: un dato que no se puede leer, una regla que alguien cambió a mano,
  varias reglas con ese nombre o una lista vacía.
- **Un freno.** Más de 200 direcciones nuevas de una vez no se aplican. El centro de mando lo dice y espera a una persona,
  porque una avalancha repentina también puede ser un error nuestro.
- **El interruptor sigue siendo del operador.** Una regla que él apagó se actualiza y sigue apagada.
- **Si nada cambió, no se escribe nada.** Reemplazar la regla deja los sitios sin la lista durante lo que tarda una
  lectura del firewall.

**La tarea programada.** En un servidor sin nadie conectado, este es el mecanismo de verdad. Sin ella, tras un reinicio
no se actualiza nada hasta que alguien abre el escritorio. Por eso merece su propia respuesta:

- **Qué se ejecuta:** el programa de escritorio con un argumento. Actualiza la lista una vez, sin ventana, y termina.
  Sigue siendo el único programa que puede escribir una regla.
- **Con qué cuenta:** SYSTEM, así que no se guarda ninguna contraseña. Lee `proposals.web_auto` cada vez y no hace nada si
  está apagado.
- **Quién la crea:** el operador, a mano, con el comando que muestra la ventana. La ventana solo lo muestra cuando nadie
  más que los administradores puede escribir en la carpeta del programa. Si no, cualquier usuario local podría reemplazar
  un programa que ejecuta SYSTEM.
- **Qué es, dicho claramente:** un programa elevado que escribe reglas del firewall sin que nadie mire, a partir de una
  lista que sale de logs que escriben los atacantes. El ADR 0015 rechazó "que escriba el servicio" por parecerse a esto.
  Las diferencias son que no escucha a nadie, que se ejecuta una vez y termina, y que lo único que toma de la evidencia es
  una dirección canónica, para una regla en dos puertos. Si no basta, la etapa 1 se puede aceptar sin la tarea.

**Lo que se cede, dicho claramente.** Una regla del firewall sobrevive al programa que la escribió. Si la actualización se
detiene, la última lista sigue bloqueando hasta que alguien la aplique de nuevo o apague la regla. El ADR 0006 evita eso a
propósito. Aquí es aceptable porque `WPShield web` ya funciona así, y porque una entrada equivocada solo le cuesta los
sitios web a una dirección.

**Qué revisar antes de encenderlo:** un sitio detrás de una CDN o de un proxy muestra en su log la dirección del proxy. Si
ese sitio no está en `http.proxied_sites`, un atacante detrás del proxy puede hacer que se bloquee el proxy, y con él a
sus visitantes. La confirmación tiene que mostrar los sitios y decirlo.

### Etapa 2 - inicios de sesión, con bloqueos que mueren con el proceso

**Las decisiones de `HOST-AUTH-001`, `002` y `003` se convierten en bloqueos del aplicador del ADR 0006, mientras dure la
decisión.** Esos bloqueos nunca son reglas del firewall. Detener el proceso o reiniciar el servidor lo abre todo.

**Los aplica un servicio aparte, `WPShieldGuard`.** El aplicador necesita un grupo cuyos miembros también pueden abrir
puertos y borrar los bloqueos del operador. WPShield procesa texto que escriben los atacantes y, con el gateway en la
ruta, tráfico de Internet. No debe tener ese permiso. El guardián:

- tiene su propia cuenta virtual, no abre ningún puerto y no lee ningún log escrito por la petición de un atacante;
- acepta un solo tipo de mensaje, solo de la cuenta de WPShield y por una tubería local: una dirección o red, una regla y
  una duración;
- comprueba él mismo cada petición con la lista de permitidos, las direcciones del propio host, los rangos privados, las
  sesiones de Escritorio remoto abiertas y los límites, y la rechaza cuando no puede leer alguno.

Así, un WPShield comprometido podría añadir bloqueos que caducan, dentro de un límite. No podría abrir nada.

**Encenderlo es una prueba.** La confirmación muestra la lista de permitidos, las sesiones abiertas y lo que se habría
bloqueado en las últimas 24 horas. Después, Block funciona 15 minutos. Si nadie pulsa **Conservar**, el guardián lo abre
todo y vuelve a Monitor. Un operador que se dejó fuera vuelve a entrar con solo esperar.

**Antes de poder aceptar la etapa 2:**

1. Las tres incógnitas de arriba, medidas en una máquina virtual.
2. El PR #86 fusionado. Hoy tiene conflictos con `main` en dos archivos.
3. Las decisiones `protected` y `refused` del host real, leídas por motivo. Muestran si la comprobación de las sesiones de
   Escritorio remoto funciona con la cuenta del servicio. Si no funciona, ningún inicio de sesión se puede bloquear con
   seguridad.
4. La dirección del propio operador en `defense.allow`.
5. Los objetivos `would-block` de Monitor, revisados en busca de sistemas del propio operador. Una aplicación con una
   contraseña vieja de SQL Server parece un ataque, y perdería todos los puertos.

### Lo que ninguna etapa hace

- No detiene las primeras peticiones de una dirección nueva. El log de IIS llega hasta un minuto tarde, y la lista necesita
  dos peticiones y una actualización. Rechazar una petición en cuanto llega es trabajo del gateway.
- No detiene un ataque de un intento por dirección, ni una webshell manejada con peticiones de aspecto normal.
- No es una decisión del analista. El analista lee lo que se bloqueó y lo explica. Nunca causa un bloqueo.

## Qué cambiaría en textos aceptados

| Texto | Hoy | Etapa |
| --- | --- | --- |
| ADR 0015, decisión y sección 5; AGENTS.md | Nada se bloquea sin una confirmación cada vez | 1: una confirmación enciende la actualización de la lista web, y solo eso |
| AGENTS.md, lecturas en vivo | El escritorio lee las reglas y las sesiones solo cuando alguien lo pide | 1: también en cada actualización |
| AGENTS.md: "History, never the source of a block" | Nada convierte por sí solo los registros guardados en un bloqueo | 1: la lista web sí. Sale de los hallazgos guardados de los últimos 7 días |
| ADR 0014, enmienda 8 | "No es una decisión", y está tan al día como la última vez que el operador la aplicó | 1: el programa la aplica solo |
| ADR 0011, decisión | La evidencia web se aplica con el ADR 0006, tras una enmienda al ADR 0009 | 1: con la regla `WPShield web` |
| ADR 0002 | WPShield no escribe por sí solo reglas del firewall, y la herramienta que lo haga necesita un interruptor de hombre muerto que las quite | 1: una regla en dos puertos, sin ese interruptor, porque no puede dejar fuera al operador |
| ROADMAP.md, declaración inicial | Ninguna etapa del proyecto cambia reglas del firewall automáticamente | 1: salvo esa regla |
| ADR 0009, sección 6 | `defense.mode` solo acepta `monitor`, y cambia en el siguiente inicio | 2: acepta `block` cuando el guardián está instalado y responde. La prueba tiene que terminar sin reiniciar, así que cambia en el acto |
| ADR 0006 | Conectar el motor necesita un ADR aparte | 2: este |
| AGENTS.md, instalador | `wpshield install` puede tocar exactamente un servicio | 2: exactamente dos, los dos nombrados por constantes |

**No cambia:** nada se bloquea solo hasta que el operador lo enciende. El motor de decisiones sigue tomando solo inicios
de sesión en vivo, nunca historia guardada ni evidencia web. El servicio, la CLI, el servidor MCP y el analista nunca
escriben una regla del firewall.

## Alternativas consideradas

- **Las dos etapas a la vez.** Rechazada. La etapa 1 es, en su mayor parte, código que ya funciona. Esperar a la etapa 2
  dejaría los sitios sin ella, sin ganar nada.
- **Inicios de sesión con reglas del Firewall de Windows, actualizadas como la lista web.** Rechazada. Una regla
  equivocada en todos los puertos sobrevive al programa, al reinicio y a la forma que tiene el operador de volver a entrar.
- **El aplicador dentro del servicio WPShield.** Más simple: un servicio y ninguna tubería. Rechazada mientras el grupo
  que necesita también pueda abrir puertos. Se revisará si Windows puede conceder solo el permiso de WFP; no se probó a
  cambiar la lista de acceso propia de WFP.
- **Que el servicio actualice la lista web.** Rechazada por el mismo motivo. El servicio funciona todo el tiempo y, con el
  gateway en la ruta, responde a Internet. Una tarea que se ejecuta una vez y termina no hace ninguna de las dos cosas.
- **La lista web también en el guardián.** Mejor en un sentido, porque esos bloqueos morirían con el proceso. Vale la pena
  cuando la etapa 2 sea de confianza. Hasta entonces haría esperar a la lista web.
- **Bloquear con una sola petición, o con reglas de 30 puntos.** Rechazada. Un enlace viejo bloquearía a un visitante.

## Si se acepta

- **La etapa 1** es un solo PR: la actualización, su ajuste, el freno, la línea del centro de mando, el comando de la
  tarea, las palabras del analista, pruebas de cada rechazo, y la documentación en los dos idiomas.
- **La etapa 2** son varios, en este orden: la validación, el PR #86, el guardián y su instalador, y el modo con su prueba.

## La etapa 1, como quedó construida (2026-12-12)

Pedro Hernández eligió construir primero la etapa 1. Integrarla la acepta.

**La tarea programada no forma parte de esto.** Correría como SYSTEM sin que nadie mire, así que necesita su propio sí
([la enmienda 1](#enmienda-1-2026-12-15-la-tarea-programada) se lo da).
Mientras tanto, la actualización solo corre con el escritorio abierto como administrador. Desconectar la sesión de
Escritorio remoto lo deja abierto. Cerrar la sesión o reiniciar Windows lo cierra, y entonces la última lista sigue
bloqueando hasta que alguien vuelve a abrir WPShield.

**Lo que la propuesta dejó abierto, y cómo se decidió:**

- **Nunca crea la regla.** Si `WPShield web` no está, quizá el operador la quitó a propósito. Solo la confirmación la crea.
  Lo mismo ocurre si el escritorio muere entre quitar la regla vieja y poner la nueva: los sitios quedan abiertos, y el
  centro de mando dice que no hay regla.
- **Un cambio a mano se ve, no se adivina.** La descripción de la regla termina con una huella de sus direcciones. La
  actualización solo reemplaza la regla si las direcciones coinciden con ella y los puertos, los perfiles y las condiciones
  son los que escribe WPShield. Una regla hecha por una versión anterior no tiene huella, así que al encender el automático
  se escribe una vez. El interruptor no cuenta: apagar la regla no es un cambio a mano.
- **Si en los últimos 15 minutos no se leyó el log de ningún sitio, se detiene.** Nadie puede decir entonces que una
  dirección dejó de atacar. Un hueco de hace unos días no lo detiene: lo peor que hace es volver a abrir los sitios a una
  dirección.
- **Una lista vacía no siempre es buena noticia.** Cuando no se pueden leer las sesiones abiertas de Escritorio remoto, se
  rechazan todas las direcciones y la lista queda vacía. Eso se dice como lo que es, una comprobación que nadie pudo hacer, y
  no como "no hay nada en la lista".
- **Una dirección desde la que alguien inició sesión por Escritorio remoto espera a una persona.** Puede ser el operador.
  La confirmación solo lo advierte; a solas, la actualización la deja fuera, aplica el resto y dice cuál es. La pregunta
  que hace es más pequeña que la del motor: un inicio de sesión en los días que mira la lista, no desde que arrancó
  Windows. Por eso un registro demasiado corto para la segunda suele responder la primera. Uno que no puede responderla
  detiene la actualización.
- **Un solo escritor a la vez.** Dos ventanas de WPShield, de una sesión o de varias, se turnan. Si no, las dos podrían
  quitar la regla y las dos crear otra.
- **Solo la confirmación lo enciende,** después de mostrar los sitios y qué revisar. `wpshield settings set` y la ventana de
  Ajustes rechazan `true`, y aceptan `false` en cualquier momento. Apagarlo es un clic.
- **Encendido no es lo mismo que funcionando.** El ajuste dice qué eligió el operador. Solo el escritorio abierto sabe si
  funciona, así que solo lo dice el centro de mando, y en verde únicamente tras una actualización reciente que volvió a leer
  la regla. La CLI y el analista dicen **encendido** o **apagado**, y que no pueden ver más.
- **Reintenta cada 15 minutos** y no guarda memoria entre intentos. Al cerrar, el escritorio espera hasta 30 segundos a que
  termine una escritura ya empezada.
- **Un Firewall de Windows apagado no lo detiene,** y el centro de mando dice que la regla no bloquea nada.

**El interruptor que pide el ADR 0002 no está.** Ese ADR quiere que todas las reglas de bloqueo se quiten cuando deja de
responder el programa que las mantiene. Nada hace eso con `WPShield web`. La regla cubre dos puertos, así que no puede dejar
fuera al operador, y ya hoy sobrevive al escritorio cuando la aplica una persona. Si algún día la actualización cubre otro
puerto, esto se decide de nuevo.

**Lo que cuesta:** nadie avisa fuera del servidor. Cuando la actualización necesita a una persona, lo dice el centro de
mando, y espera a que alguien mire.

**Cómo se prueba.** Con un firewall en memoria: cada motivo de arriba no escribe nada, 200 direcciones nuevas entran y 201
esperan, una regla apagada sigue apagada y, si nada cambió, no se escribe nada. Un escaneo falla si la actualización puede
llegar a algo que no sea la regla web, o si la inicia algo que no sea el propio programa. El runner de CI hace una
actualización en un Firewall de Windows real, sobre una regla hecha por el script; después la cambia a mano y comprueba que
la siguiente no la toca. Todavía no ha corrido en ningún servidor.

## Enmienda 1 (2026-12-15): la tarea programada

Pedro Hernández dio a la tarea programada su propio sí. Se construyó como la describe la propuesta, con lo que sigue.

**Qué corre.** `WPShield.Desktop.exe --refresh-web-list`. El programa decide antes de que arranque WPF: sin ventana, sin
diálogos, una actualización y un código de salida. La actualización es la misma del escritorio abierto, con las mismas
comprobaciones y los mismos turnos, así que todo motivo que detiene al escritorio abierto tampoco escribe nada aquí. La
tarea y un escritorio abierto pueden correr a la vez. Se turnan, y el segundo no encuentra nada que cambiar.

**Quién la crea.** El operador, en PowerShell abierto como administrador, con la línea que muestra la confirmación una vez
encendida la actualización. La línea registra `WPShield web refresh`, que corre como SYSTEM cada 15 minutos. El
Programador de tareas termina una corrida a los 10 minutos y nunca arranca una segunda a su lado. WPShield nunca crea,
cambia ni quita una tarea, y un escaneo falla si algún código fuente puede hacerlo. Cuando la confirmación se abre, lee la
tarea: si existe, si corre este programa como SYSTEM con ese único argumento, y su último resultado. También muestra la
línea que la quita.

**Solo sobre un programa que únicamente los administradores pueden cambiar.** El escritorio lo comprueba antes de mostrar
la línea, y otra vez al comenzar cada corrida. Lee, por SID, los permisos de cada archivo y carpeta del programa, y de
cada carpeta por encima. Estas cuentas pueden cambiarlo: SYSTEM, Administradores, TrustedInstaller y los miembros directos
de Administradores.

- **En la carpeta del programa y en cada carpeta por encima,** cualquier otro con derecho a escribir, crear, borrar o
  cambiar permisos dice que no. Por encima del programa esto importa si se quita el programa y no la tarea: nadie más que
  un administrador puede entonces poner otro programa donde la tarea lo busca.
- **En la raíz del disco** cualquier usuario puede crear una carpeta, así que ahí solo cuenta un derecho que permita
  apartar una carpeta de la ruta, salvo que la carpeta del programa cuelgue directamente de la raíz: entonces nada impediría
  que un usuario la volviera a crear, y la raíz dice que no.
- **También dicen que no:** un dueño que no sea una de esas cuentas, un enlace, una entrada que no puede leer, y más de
  5.000 elementos.

La comprobación dentro de la corrida no puede detener un programa que alguien ya reemplazó, porque ese programa no
correría este código. Lo que detiene es que este siga como si nada hubiera cambiado.

Cuando existe una tarea sobre una carpeta que otros pueden cambiar, la confirmación lo dice primero, en rojo, con la línea
que la quita. El lugar sugerido es `C:\Program Files\WPShield Desktop`. `wpshield install` no instala el escritorio.

**Qué dice una corrida.** El Programador de tareas guarda el código de salida como último resultado de la tarea, y la
confirmación lo pone en palabras.

| Código | Significado |
|---|---|
| 0 | La regla tiene la lista, o no hay nada en la lista. |
| 1 | La actualización está apagada. No se escribió nada. |
| 2 | No cambió nada o dejó direcciones fuera, por un motivo que el centro de mando mostraría como que te necesita. |
| 3 | La escritura falló. La regla anterior está de vuelta, o los sitios están abiertos. |
| 4 | No se pudo leer si está encendida, o la lista. |
| 5 | Alguien que no es administrador puede cambiar el programa, o nadie pudo saberlo. No se leyó ni escribió nada. |
| 6 | No corrió como SYSTEM ni como administrador. |
| 7 | No terminó en 5 minutos. |

**Una corrida tiene un límite de tiempo.** A los cinco minutos termina con el código 7. Una escritura que no haya empezado
para entonces ya no empieza, y la corrida espera hasta 30 segundos a una que esté en curso. El Programador de tareas la termina a los 10 minutos en cualquier caso. Una corrida cortada entre
quitar la regla vieja y añadir la nueva deja los sitios abiertos y sin regla. Nada la vuelve a crear, así que las
siguientes corridas terminan con el código 2 hasta que alguien aplique la lista.

**Lo que nadie ve.** El centro de mando muestra solo las comprobaciones del programa abierto. Mientras el escritorio está
cerrado, el único registro de las corridas de la tarea es su último resultado en el Programador de tareas. WPShield no
guarda nada de esas corridas. La CLI, el servidor MCP y el analista dicen encendido o apagado, y que no pueden ver la tarea.

El inventario del host muestra la tarea como cualquier otra: una tarea de SYSTEM que corre un programa sin firmar con un
argumento. Su nombre no prueba nada, así que la revisión diaria la sigue mostrando. El operador la reconoce por la ruta de
su programa.

**Cómo se prueba.** Se prueban en memoria los códigos, el orden de las comprobaciones, el límite de tiempo, la
comprobación de la carpeta en cada caso anterior, la línea y las palabras de la ventana. En el equipo de CI, la tarea se
crea, en un paso propio, con la línea que muestra la ventana y corre el programa como SYSTEM en la sesión 0. Sin almacén
termina con el código 4. Con un almacén en su ruta predeterminada y el interruptor apagado termina con el código 1, y con el
interruptor encendido y sin regla con el código 2, sin crear ninguna. Con una regla hecha por WPShield, una dirección que
el almacén lista y un registro leído ahora, pone la lista en la regla: SYSTEM lee el almacén, el firewall, las sesiones de
Escritorio remoto y los inicios de sesión, y escribe la regla. El mismo programa, copiado donde cualquier usuario puede
cambiarlo, termina con el código 5. Ninguna prueba
demuestra que SYSTEM y el escritorio de un administrador se turnen, ni que el disparador siga funcionando después de
reiniciar, y la tarea aún no ha corrido en ningún servidor.

## Cuándo revisar esta decisión

- Tras dos semanas de etapa 1: cuántas direcciones entraron, cuántas quitó el operador y si saltó el freno.
- Cuando una petición que puede hacer una persona coincida con una regla de 100 puntos. Esa regla está mal, y la etapa 1
  lo habrá hecho visible.
