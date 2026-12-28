# Referencia del operador

[English](../en/operator-reference.md) · [Índice de documentación](../README.md)

## Elegir una tarea del operador

| Pregunta | Primer comando | Requisitos y evidencia |
| --- | --- | --- |
| ¿Qué compilación estoy ejecutando? | `wpshield version` | Imprime la versión y el commit del que salió la compilación, por ejemplo `WPShield 0.3.0 (commit 9f82520)`. Todos los paquetes de una misma línea dicen la misma versión, así que el commit es lo que distingue una copia vieja de una nueva. PowerShell ejecuta el `wpshield.exe` del `PATH` salvo que escriba `.\wpshield.exe`; `(Get-Command wpshield.exe).Source` muestra cuál ejecuta. |
| ¿Cómo está el servidor ahora? | Abre el **Centro de mando** del escritorio | La vista inicial muestra el estado del recolector y los sensores, la actividad de inicio de sesión y web, la salud del servidor, la postura de IIS y la exposición según el firewall. Selecciona una tarjeta para ver el detalle. [Centro de mando](#centro-de-mando-del-escritorio) |
| ¿Qué regla se activó en mi sitio WordPress en IIS? | `wpshield watch --plain` | Arranca el gateway en Monitor sobre loopback y lee la [evidencia de solicitudes](evidencia-solicitudes.md). |
| ¿Qué puertos locales están en uso? | `wpshield network-monitor --listeners` | Usa `--protocol tcp --local-address 127.0.0.1` para sockets TCP en loopback IPv4. Añade `--port-hints` para nombres convencionales o `--owners` para el PID. [Inventario](diseno-sensor-red.md#inventario-de-puertos-locales) |
| ¿Puedo ver los puertos en una ventana? | `dotnet run --project src/WPShield.Desktop -c Release` | Ventana para TCP y UDP con el nombre del proceso si su hora de inicio confirma el PID. Busca dirección, puerto, PID, proceso o nombre de puerto. [Monitor de escritorio](diseno-sensor-red.md#monitor-de-escritorio) |
| ¿Quién intenta acceder al servidor? | Abre **Ataques** en el escritorio | Fallos de RDP, SMB y de red, y de inicio de sesión de SQL Server que llegan por la red, de las últimas 24 horas, con actualizaciones en vivo, totales, cronología y detalle por origen. **7 d** y **30 d** usan el almacén de evidencia. Requiere permisos de administrador y avisa si faltan. [Ataques](diseno-sensor-red.md#ataques) |
| ¿Están atacando SQL Server? | Abre **Ataques** (su **Tipo** dice `SQL`), o `wpshield attacks` | Los inicios de sesión fallidos de SQL Server que llegan por la red, del evento 18456 del registro de aplicación de cada instancia, contados junto con los de Windows y decididos por el mismo motor: una dirección suma en los dos, una cuenta pertenece a su servicio. Los nombres de login se guardan como los de cuenta; el texto del motivo, nunca. El chip **Inicios de sesión de SQL Server** de **Protección** dice si se están registrando, y `wpshield attacks` avisa en su propia línea cuando no. Los dos avisan si una instancia está configurada para no escribir los inicios fallidos, que se ve igual que una que nadie ataca: `wpshield host sql` la nombra y dice cómo [corregirlo](datos-del-host.md#escribe-sql-server-sus-inicios-fallidos). Un inicio de sesión desde el propio servidor no se lee. [ADR 0009, enmienda 3](adr/0009-decidir-que-bloquear.md) |
| ¿Qué registró IIS por sitio y dirección? | Abre **Ataques → Web** en el escritorio | Revisa la cobertura y los remedios, y filtra por periodo o sitio. Selecciona una dirección para ver reglas, observaciones y rutas depuradas. [Pestaña Web del escritorio](#pestaña-web-del-escritorio) |
| ¿Qué redes concentran más accesos fallidos o señales de ataque web? | Abre **Ataques → Redes** en el escritorio | Compara **Accesos**, **Web** y las redes observadas en **Ambos** canales. [Pestaña Redes del escritorio](#pestaña-redes-del-escritorio) |
| ¿Quién intentó acceder la semana pasada? | `wpshield attacks --range 7d` | Totales y orígenes principales desde el almacén, o historial de un origen con `--source`. Identifica agregados por hora y muestra periodos sin cobertura como «sin datos». Ejecuta con elevación y usa `--json` para scripts. [Historial](diseno-sensor-red.md#historial-de-ataques-desde-la-línea-de-comandos) |
| ¿Qué mostraron los logs web: quién sondeó mis sitios, y respondió un PHP que no debía? | `wpshield web --range 24h` | El servicio WPShield recolecta los logs W3C de IIS que puede leer. El comando muestra cobertura, remedios, totales por hora, reglas de ruta y observaciones. Usa una consola elevada con `--site`, `--source` o `--json` si los necesitas. Usa [`--site` con `--markdown`](#wpshield-web) para un informe que omite las direcciones de origen. [Evidencia web](diseno-sensor-red.md#evidencia-web-desde-los-logs-de-iis) |
| ¿Qué pools de aplicaciones se ejecutan como administrador, qué sitios web ejecutan PHP y qué raíces web tienen permisos amplios de escritura o se solapan con carpetas FTP? | `wpshield audit` (elevado) | Enumera los sitios WordPress que deben conservar PHP y advierte cuando otros sitios web lo ejecutan, incluso mediante asignaciones a nivel de sitio. Cambia la contraseña de una cuenta solo después de migrar todos los pools que la usan. Aplica los remedios a mano. [Auditoría](auditoria.md) |
| ¿Es seguro alojar aquí este sitio, antes o después de ponerlo detrás de WPShield? | `wpshield audit --site "<nombre>"` (elevado) | Las mismas comprobaciones, limitadas a ese sitio: su pool (administrador, cuenta integrada compartida, compartido con otros sitios), su carpeta, su PHP, cualquier sitio que responda a cualquier nombre de host sobre su carpeta, los solapes con FTP y los ajustes del servidor bajo los que corre. No registra nada. `wpshield setup` termina con ella. [Auditoría](auditoria.md#visto-desde-un-sitio) |
| ¿Cómo está este servidor: reinicios, postura, exposición, sesiones, qué ejecuta? | `wpshield host` (elevado) | Los datos del host que fotografía el recolector (ADR 0013): salud con los reinicios inesperados y su código de pantallazo y el nivel de parches (compilación, versión del kernel, última actualización acumulativa y los días transcurridos), sitios de IIS, la postura del audit ("grupos como administrador: N de M"), puertos en escucha con su exposición *según las reglas del Firewall de Windows* (rojo para SMB, RPC, SQL Server, MySQL, PostgreSQL, VNC y WinRM abiertos a cualquier dirección, cada uno con las reglas que lo abren), hasta dónde llegan los logs de Sistema, Seguridad y Aplicación y qué los llena, sesiones RDP con su dirección de origen y cada inicio marcado cuando su dirección falló 5 o más veces el día anterior (`sessions`), tus propias reglas de bloqueo del Firewall de Windows con sus puertos y direcciones (`blocks`), si cada instancia de SQL Server escribe sus inicios fallidos (`sql`), y las cuentas, servicios (marcados cuando están atascados en un bucle de arranque) y tareas que no son de Microsoft, con lo que cambió. Los argumentos nunca se guardan, solo marcas; los nombres completos de las cuentas solo se comparan, nunca se guardan. Cada dato muestra su antigüedad y estado; `--live` lee ahora y no escribe nada; `--all` añade las reglas detrás de todo puerto abierto (`ports`) o las tareas tranquilas de Microsoft (`inventory tasks`). Solo lectura: nada del servidor cambia. [Datos del host](datos-del-host.md) |
| ¿Qué bloquearía WPShield y por qué? | `wpshield decisions --active` | Los registros del motor de decisiones en Monitor: no se bloquea nada. `would-block`, `protected`, `refused`, `report` y `expire`, con la regla, los recuentos y el vencimiento; sin `--active`, los de un rango con su cobertura. Los umbrales y la lista de permitidas son ajustes `defense.*`. Ejecuta con elevación y usa `--json` para scripts. [Decisiones](diseno-sensor-red.md#decisiones-monitor) |
| ¿Qué debería bloquear yo, y cómo? | `wpshield proposals` (elevado) | ADR 0014. Propuestas construidas sobre las decisiones de "bloquearía" del motor: un objetivo contra el que decidió el motor queda `proposed` cuando atacó en `proposals.return_days` (2) días distintos, esté activo o no, o cuando lleva `proposals.observe_days` (7) observado y sigue activo en las últimas `proposals.still_active_hours` (48); dos direcciones propuestas de una misma /24 o /64 se convierten en una sola propuesta para la red. Nunca se propone (`refused`): nada de tu lista permitida, las direcciones de este servidor, un rango privado, una dirección con una sesión de Escritorio remoto, ni nada cuando la tabla de sesiones no se puede leer. `blocked` cuando lo cubre una regla tuya: grupo `WPShield`, un nombre que empieza por `WPShield` o un nombre que pongas en `firewall.rule_names`. `--commands powershell` o `netsh` imprime cada bloqueo con cómo deshacerlo y una fecha de revisión (`--ports 3389` lo limita); `--export cidr` o `csv` imprime la lista para el firewall de red de un proveedor. **El comando nunca cambia el firewall: tú ejecutas lo que imprime**, o bloqueas desde el escritorio con un clic derecho ([ADR 0015](adr/0015-bloquear-desde-el-escritorio.md)). |
| ¿Puedo bloquear a un atacante donde lo veo? | Clic derecho sobre él en **Ataques** y **Bloquear en el firewall…** (elevado) | ADR 0015. Tras una confirmación, WPShield crea una regla de bloqueo de entrada para esa dirección, o para su /24 o /64, en tu grupo `WPShield`, y la vuelve a leer. **Quitar mi bloqueo…** lo deshace. [Bloquear desde el escritorio](#bloquear-desde-el-escritorio) |
| ¿Puedo bloquear las direcciones que atacan mis sitios, con un interruptor? | `wpshield proposals --web` (elevado), o **Ataques → Bloqueo web** en el escritorio | ADR 0014, enmienda 8. La lista de bloqueo web: una dirección que envió al menos `proposals.web_min_requests` (2) peticiones distintas, por sitio y ruta, en las que coincidió una regla que puntúa 100 por sí sola (`.env`, `.git`, la configuración de IIS, almacenes de credenciales, copias de respaldo, PHPUnit, código en una ruta sin cookies de ASP.NET, un script dentro de `uploads` o de una carpeta de recursos), dentro de `proposals.web_days` (7). Las observaciones, las reglas que observan con 30, los sitios de `http.proxied_sites` y las direcciones protegidas nunca cuentan; la lista permitida, este servidor, los rangos privados y las direcciones de Cloudflare se rechazan. Todo va a **una regla tuya, `WPShield web`, solo TCP 80 y 443**, así que nunca puede cortar el Escritorio remoto, SMB ni SQL Server. `--commands powershell` imprime la línea que la crea o la rellena (como mucho 1.000 direcciones; nunca una lista vacía; guarda la salida en un `.ps1` y ejecútalo, porque la línea es larga) y, como comentarios, el interruptor: `Disable-NetFirewallRule -DisplayName 'WPShield web'` la apaga y conserva la lista, `Enable-NetFirewallRule -DisplayName 'WPShield web'` la vuelve a encender. La lista dice si la regla existe, si está encendida y qué direcciones ya contiene. Un bloqueo dura unos `proposals.web_days`: una dirección bloqueada ya no envía peticiones, así que sale de la lista en una aplicación posterior, y vuelve tras dos peticiones distintas. Nunca cuenta como bloqueo de una dirección que intenta inicios de sesión. El escritorio muestra la misma lista, con **Aplicar ahora…**, **Guardar script…** y el interruptor para copiar ([Bloqueo web en el escritorio](#bloqueo-web-en-el-escritorio)), y el analista sabe en qué estado está cada dirección. **Los comandos los ejecutas tú; solo Aplicar ahora… cambia la regla por ti, después de que lo confirmes, y ahí puedes dejar que WPShield [la mantenga al día solo](#mantener-al-día-la-lista-de-bloqueo-web).** |
| ¿Qué está haciendo WPShield en este servidor ahora? | Abre **Protección** en el escritorio | Si el recolector registra (según el almacén de evidencia), el servicio `WPShield` al lado (solo lectura), el modo (Monitor: no se bloquea nada), qué sensores registran y los registros del motor de decisiones vigentes, de las últimas 24 horas y de 30 días, con búsqueda. Cada recuento es `—` si nadie pudo mirar, nunca 0. [Protección](diseno-sensor-red.md#protección) |
| ¿Puedo etiquetar o permitir una dirección donde la veo? | Selecciónala en **Ataques** y elige **Etiquetar…** o **Permitir…** | Asigna la etiqueta de esa dirección exacta, o añade la dirección exacta (nunca su red) a `defense.allow` tras una confirmación que dice que el motor nunca decidirá contra ella y avisa con recuentos si parece un atacante. Requiere elevación y un motivo, y se registra como un cambio de Ajustes. [Etiquetar y Permitir](diseno-sensor-red.md#ataques) |
| ¿Cómo pongo un nombre a la dirección de mi oficina? | Abre **Ajustes** en el escritorio, o `wpshield settings set labels.addresses --value-file labels.json --reason "..."` | Las etiquetas aparecen en la CLI y en Ataques. Solo anotan direcciones. La ventana edita cada ajuste sin archivo JSON; **Mi conexión actual** añade la dirección que este servidor ve para tu sesión de Escritorio remoto. Cambiar un ajuste requiere elevación y un motivo, y se registra quién lo hizo, por qué y cuándo surte efecto. [Ventana de ajustes](diseno-sensor-red.md#ventana-de-ajustes) · [Ajustes](diseno-sensor-red.md#ajustes) |
| ¿Puedo preguntar a un asistente? | `wpshield mcp`, iniciado por Claude Desktop o Claude Code | MCP de solo lectura para totales, orígenes, historial, cronología, cobertura y decisiones registradas, la evidencia de los logs de IIS, si sus propias reglas del firewall ya bloquean cada origen, y los datos del host (salud y reinicios inesperados, sitios y postura de IIS, puertos a la escucha, sesiones RDP, cuentas, servicios y tareas) desde las instantáneas del recolector. Trabaja sin puertos. El asistente requiere elevación en el servidor y envía las respuestas a su proveedor de modelo. Los nombres de cuentas requieren autorización en los ajustes (`mcp.detailed_records`), y los nombres del propio servidor también (`mcp.host_details`). [Servidor MCP](servidor-mcp.md) |
| ¿Puede WPShield avisarme por correo cuando me necesita? | `wpshield notify setup`, `notify test` y luego `notify task` (elevado) | ADR 0017. Un aviso escueto a través de tu propio servidor de correo: una entrada por Escritorio remoto tras muchos fallos, WPShield detenido, sitios de IIS que nadie está leyendo, la tarea de la lista web que necesita atención, y los conteos del día. Solo clases y conteos, nunca una dirección, una cuenta ni un sitio. Tú creas la tarea `WPShield notify` con la línea impresa; su último resultado es el código de salida de la ejecución. [Aviso por correo](aviso-por-correo.md) |
| ¿Qué es lo más crítico de este servidor hoy? | Pulsa **Revisión diaria** en el centro de mando del escritorio o ejecuta `wpshield analyst daily` | El analista de IA mira ocho áreas de todo el servidor en las últimas 24 horas y le da un estado a cada una, lo más crítico primero. Un área que nadie pudo leer lo dice. En el escritorio no se envía nada hasta que pulsas **Enviar**. Es una opinión, no evidencia, y necesita el analista encendido. [La revisión diaria](analista.md#la-revisión-diaria) |
| ¿Puede WPShield escribirme un resumen de los ataques? | Abre **Analista** en el escritorio o ejecuta `wpshield analyst digest` después de `wpshield analyst status` | Un analista de IA opcional, apagado por defecto, con Anthropic, OpenAI, Ollama o el Relay de PeopleWorks. Ollama no requiere clave. Los demás la leen del entorno o del Administrador de credenciales de Windows de tu cuenta. El escritorio previsualiza las preguntas guiadas antes de que decidas enviarlas. La evidencia va al proveedor que elijas. Nunca bloquea ni cambia nada y cada informe es una opinión, no evidencia. Requiere elevación. [Analista de IA](analista.md) · [Configurar OpenAI](analista.md#configurar-openai) · [Configurar Ollama](analista.md#configurar-ollama) |
| ¿Cuánto tráfico usa un adaptador? | Abre **Tráfico por adaptador** | Compara bytes recibidos y enviados por segundo en una interfaz de Windows sin depender de Npcap. [Monitor de escritorio](diseno-sensor-red.md#monitor-de-escritorio) |
| ¿Cuánto tráfico pasa por ciertos puertos TCP o UDP? | Abre **Tráfico por puerto** | Escribe o selecciona puertos y elige un adaptador de captura. La gráfica muestra bytes IP por segundo y cobertura por intervalo. Requiere Npcap y elevación. [Historial de tráfico](diseno-sensor-red.md#historial-de-tráfico) |
| ¿Cómo copio un registro de una auditoría guardada? | Abre **Referencias de auditoría** | Abre un JSON de WPShield, selecciona con las flechas y copia con Ctrl+C. [Referencias de auditoría](diseno-sensor-red.md#referencia-de-auditoría-seleccionada) |
| ¿Qué tráfico entra y sale? | `wpshield network-monitor --flows --interfaces Ethernet --all-ports` | Identifica el dispositivo con `wpshield network-monitor --list-interfaces` y usa Npcap con permisos de administrador. [Flujos del servidor](diseno-sensor-red.md#vista-de-flujos-del-servidor) |
| ¿Qué registro confirma un acceso? | `wpshield network-monitor --sql-instance MSSQLSERVER --json` | Lee el registro Aplicación para SQL Server. Para RDP, añade `--rdp-port` y el puerto local a una captura que lo incluya. [Evidencia de acceso](diseno-sensor-red.md#evidencia-de-inicios-de-sesión-por-escritorio-remoto) |

Un acceso SQL puede verificarse por instancia aunque el flujo TCP asociado permanezca `unknown`.

### Conversaciones del analista

En **Analista**, elige **Nueva conversación** o una conversación guardada, revisa qué sale del
servidor y qué se enviará, y pulsa **Enviar**. El escritorio pide confirmación por conversación
y de nuevo si cambia el proveedor, el modelo, la dirección del Relay o de Ollama, o los ajustes de privacidad.
Cada turno cuenta para el presupuesto UTC. **Detener** cancela el turno activo.
[Chat del escritorio](analista.md#desde-el-escritorio)

Ejecuta `wpshield analyst conversations [--last 20]` desde una consola elevada para ver los ID.
Usa `wpshield analyst ask --continue <id de conversación> "<pregunta>"` para continuar. Con
`wpshield analyst show <id de informe>` puedes leer el informe y ver su conversación y turno.
Un seguimiento envía al proveedor el texto acotado de preguntas y respuestas previas y consume una
ejecución del presupuesto diario. [Conversaciones y divulgación](analista.md#conversaciones)

El analista recibe el orden **Respuesta corta → Hallazgos → Qué revisar → Cobertura**. El escritorio
pliega la cobertura sin quitarla. En una terminal interactiva `ask`, `daily`, `digest`, `investigate` y
`show` dan formato a la respuesta; usa `--plain` o redirige la salida estándar para conservar la salida
de texto anterior. [Formato de la respuesta](analista.md#formato-de-la-respuesta)

### Centro de mando del escritorio

El escritorio abre el **Centro de mando**. **Puertos locales** en la barra lateral abre el inventario
de sockets. El servicio WPShield recolecta continuamente los accesos fallidos, la evidencia de IIS
y los datos del host. La vista inicial lee el almacén cada 30 segundos mientras está visible y se
pausa al minimizar. Para validar en primer plano, ejecuta `wpshield evidence collect` con elevación
y con el servicio detenido. [Modo de solo recolección y permisos](despliegue.md#recolectar-sin-ruta-de-tráfico)

- **WPShield, Ataques a inicios de sesión y Web** muestran el estado de los sensores y la actividad
  registrada. Los intentos suman los inicios de SQL Server a los de Windows, y el estado de la
  tarjeta dice si los de SQL Server se registraron en esa hora (`solo inicios de Windows`, `cobertura
  de SQL Server incompleta`) y si SQL Server los escribe (`SQL Server no escribe los fallidos`,
  `ajuste de SQL Server desconocido`). La media de intentos usa las horas completas registradas de los
  últimos siete días. La tasa web abarca la última hora UTC completa y la parte transcurrida de la
  actual. `WEB-OBS-001` se pone rojo si se registra una observación, verde si se registran cero con
  cobertura completa de todos los sitios y gris si no se puede establecer el cero. **Inicios por
  Escritorio remoto tras fallos · 7 días** se pone rojo cuando un inicio vino de una dirección que falló al
  iniciar sesión en Windows 5 o más veces en las 24 horas anteriores; muestra 0 solo si se pudieron comprobar
  todos los inicios, y su ayuda nombra el más reciente con el remedio
  ([¿Entró alguien con una contraseña adivinada?](datos-del-host.md#entró-alguien-con-una-contraseña-adivinada)). **Aviso por correo**, en la
  tarjeta WPShield, dice si [el correo](aviso-por-correo.md) está saliendo; si dejó de salir, una línea encima de las
  tarjetas dice por qué.
- **Salud del servidor, Postura de IIS y Exposición** muestran las últimas instantáneas. Salud
  incluye tendencias de 24 horas, reinicios registrados con sus códigos y datos de actualizaciones.
  Postura dice primero su veredicto: rojo con el peor hallazgo cuando alguno es crítico, aunque ya ningún pool corra como
  administrador; verde solo si todas las comprobaciones del audit se hicieron en las últimas 18 horas y ninguna dejó un
  aviso; gris si ninguna lectura de las últimas 18 horas pudo verlo todo, lo que suele pedir un `wpshield audit` como
  administrador. La barra sigue la proporción de pools que dejaron de usar una
  identidad administradora. Exposición
  muestra el resultado **según las reglas del Firewall de Windows**. Las lecturas ausentes o
  ilegibles indican su estado. Si pasó la hora prevista de la próxima lectura (en Postura, la de tres lecturas), la instantánea se
  marca **CADUCADA** y muestra su antigüedad.
- **Analista de IA** abre la misma ventana que la navegación principal. Su tarjeta dice cuándo se hizo la última
  [revisión diaria](analista.md#la-revisión-diaria), y **Revisión diaria**, encima de las tarjetas, abre el
  analista con ella elegida. Revisa el proveedor, el
  presupuesto de hoy y qué sale del servidor antes de enviar una pregunta. **Analizar con IA…** en
  una fila de Ataques, Web, Redes o Protección rellena el origen sin enviar nada, y **Analizar la
  exposición con IA…** en un puerto local elige la guía de exposición. La lista de conversaciones y
  su contenido usan el mismo almacén de informes que la CLI.
  [Desde el escritorio](analista.md#desde-el-escritorio).
- Las conexiones salientes de procesos web aparecen como **Aún sin medición**.

Selecciona una tarjeta para abrir su detalle. Los datos del host y de la web proceden de evidencia
registrada. [Datos del host](datos-del-host.md)

### Pestaña Web del escritorio

Inicia el servicio WPShield en el servidor IIS y revisa su cobertura por sitio.
En el escritorio, abre **Ataques → Web** o inicia el ejecutable con `--web`. La pestaña abre
el almacén de evidencia en modo de solo lectura. El servicio actual migra un almacén de
una versión anterior al abrirlo. Actualiza primero el servicio, luego el escritorio, y después la pestaña.

Selecciona **1 h**, **6 h**, **24 h**, **7 d** o **30 d** y elige **Todos los sitios** o un sitio por
nombre. **En vivo** vuelve a leer el almacén cada 10 segundos mientras la pestaña está abierta.
**Actualizar** lo lee bajo demanda. La cobertura enumera los sitios cuyos logs no se pudieron leer
y los remedios registrados. Los huecos aparecen como **sin datos**. Los totales de peticiones y
direcciones abarcan horas completas. La gráfica muestra hallazgos de reglas y `WEB-OBS-001` por
intervalo. La tabla por dirección muestra los POST de inicio de sesión y XML-RPC como agregados
por hora. La tarjeta roja de `WEB-OBS-001` cuenta las respuestas 2xx de PHP fuera de los puntos de
entrada de WordPress, una señal de posible actividad de un web shell.

Selecciona una dirección para ver las rutas donde recibió errores, y de sus hallazgos la hora, el sitio,
el método, la ruta normalizada, el estado y los identificadores registrados. **Etiquetar…** y **Permitir…** usan el mismo editor de ajustes
elevado y auditado que **Ataques**. La evidencia web sirve para revisión y no genera decisiones
ni bloqueos.

#### Ataques por sitio

**Ataques por sitio**, arriba a la derecha de la pestaña, responde cuáles de tus sitios reciben más ataques, y cuándo.
Tiene una fila por sitio de IIS, primero el más atacado, y una celda por hora, o por día UTC en 7 d y 30 d.

![Una fila por sitio de IIS con sus señales de ataque por tipo y una celda sombreada por hora: shop.example recibió la mayoría en una noche, gallery.example ninguna, y un sitio cuyo log no se leyó aparece rayado en vez de vacío.](../assets/screenshots/web-sites-es.png)

- **Señales** son los hallazgos de reglas más los POST a `wp-login.php` y a `xmlrpc.php`, cada uno en su columna.
  **PHP 2xx** es `WEB-OBS-001`. No se suma a las señales: una sola puede importar más que mil de ellas.
- **El color** es el orden de magnitud de la celda. Pon el cursor sobre una celda para leer sus números.
- **Rayado significa que nadie leyó ese log en ese momento.** Nunca es un cero. Un borde discontinuo indica que la hora
  o el día se leyó en parte, así que su número es un mínimo.
- **Los totales incluyen las direcciones protegidas,** y la nota dice cuántas señales vinieron de ellas. En un sitio
  detrás de un proxy, la columna de direcciones queda vacía: todas las de su log son del proxy.
- **ID** es el número del sitio en IIS, el que usan el analista de IA y la carpeta de logs `W3SVC`.
- **Haz doble clic en un sitio,** o pulsa Entrar, para ver sus direcciones. Con el clic derecho tienes **Analizar este
  sitio con IA…**.

#### Rutas que fallan

**Rutas que fallan** responde qué está roto. Enumera las rutas que IIS respondió con un error, primero los errores del
servidor (5xx), de todos los sitios o del que elijas en **Sitio**.

![Las rutas que respondieron con un error, primero los del servidor: una página de pago de shop.example falla con 500.0, learn.example no arrancó y dio 500.30, y después vienen los 404 de los escáneres.](../assets/screenshots/web-routes-es.png)

- **Código** es el estado y subestado de IIS, y **Significado** es lo que Microsoft documenta sobre él: `500.30` es una
  aplicación ASP.NET Core que no arrancó, `500.19` una configuración no válida. Queda vacío cuando aquí no se conoce.
- **Al menos** es un mínimo, porque cada hora guarda solo las rutas que más fallan. El pie dice cuántos errores están en
  rutas no listadas.
- **En una ruta, `{n}` reemplaza un número e `{id}` cualquier otro identificador.** Un nombre, o un
  código solo de letras, se queda igual.
- **Un error que responde el propio HTTP.sys, como algunos 503, no está en el log de IIS y no aparece aquí.** Una lista
  vacía nunca demuestra que un sitio no falló.
- Con el clic derecho tienes **Analizar qué está fallando con IA…**.

### Bloqueo web en el escritorio

**Ataques → Bloqueo web**, o el ejecutable del escritorio con `--web-block`, muestra la lista que
imprime `wpshield proposals --web` (ADR 0014, enmiendas 8 y 9). Se lee en vivo del Firewall de
Windows, de las sesiones de Escritorio remoto del servidor y del almacén de evidencia al abrir la
pestaña y al pulsar **Actualizar**, nunca con el ciclo de **En vivo**. Los botones de periodo no se
aplican: la lista cubre siempre los últimos `proposals.web_days` (7) días en todos los sitios.

- **Tu regla** dice si `WPShield web` existe, si está encendida y cuántas direcciones tiene. Una
  regla que bloquea todas las direcciones aparece en rojo, con el comando que la apaga. Si no se
  pueden leer las reglas del firewall, la regla es desconocida, nunca inexistente.
- **Las tarjetas** cuentan las direcciones de la lista, las que tu regla aún no tiene, las que están
  en observación y las direcciones de tu regla.
- **La tabla** muestra cada dirección con su estado (en lista, observando, rechazada), sus
  peticiones distintas, las reglas que puntuaron 100, si tu regla ya la tiene y, si está rechazada,
  por qué.
- **Aplicar ahora…** pone la lista en tu regla, tras una confirmación
  ([ADR 0015, enmienda 1](adr/0015-bloquear-desde-el-escritorio.md)). Abre el escritorio como administrador para usarlo.
  Lo tienes [más abajo](#aplicar-la-lista-de-bloqueo-web).
- **Guardar script…** vuelve a leer la lista y guarda `web-block.ps1`: el mismo script que imprime
  `--commands powershell`, palabra por palabra salvo las líneas de cabecera que dicen cómo se guardó. Ejecútalo tú en un PowerShell elevado. Está
  desactivado cuando la lista está vacía, porque una lista vacía bloquearía todas las direcciones. Úsalo si varias
  reglas llevan ese nombre, o para aplicar la lista en un servidor sin escritorio.
- **Copiar: apagar** y **Copiar: encender** ponen en el portapapeles `Disable-NetFirewallRule
  -DisplayName 'WPShield web'` o `Enable-NetFirewallRule`.

Para bloquear una de estas direcciones en todos los puertos, haz clic derecho sobre ella y elige **Bloquear en el
firewall…** ([más abajo](#bloquear-desde-el-escritorio)).

![La lista de bloqueo web muestra la regla WPShield web encendida, cuatro tarjetas con las direcciones de la lista y una tabla donde se rechaza una dirección de la lista de permitidas.](../assets/screenshots/web-block-es.png)

#### Aplicar la lista de bloqueo web

**Aplicar ahora…** reemplaza `WPShield web` con la lista. La primera vez crea la regla, encendida.

![La confirmación muestra las direcciones que entran en la regla, las que salen y podrán volver a llegar a los sitios, y dice que la regla sigue encendida.](../assets/screenshots/web-apply-es.png)

- **Mira quién sale.** Una dirección bloqueada ya no envía peticiones, así que sale de la regla pasados
  `proposals.web_days`. Una que añadiste a mano también sale, si no está en la lista.
- **La regla sigue encendida o apagada**, como la dejaste. Cualquier otro cambio que le hicieras a mano se pierde.
- **Solo bloquea lo que viste.** La lista se vuelve a leer al confirmar: una dirección que ya no cumple queda fuera, y una
  nueva espera a la próxima vez.
- **Si falla, tus sitios siguen abiertos.** La ventana dice si tu regla anterior está de vuelta o si ahora no hay regla.
  Nunca deja una regla que bloquee a todo el mundo.
- **Para deshacerlo,** usa **Copiar: apagar** y ejecuta el comando: todas las direcciones vuelven a llegar a tus sitios, y
  la regla conserva su lista.

Aplícala cada uno o dos días: una dirección solo queda bloqueada después de que se aplique la lista. O deja que lo haga
WPShield.

#### Mantener al día la lista de bloqueo web

En la misma confirmación, marca **Además, mantenerla al día sola cada 15 minutos**
([ADR 0016](adr/0016-bloqueo-automatico.md), etapa 1). Está apagado hasta que lo hagas.

![La confirmación con el automático marcado pregunta primero si algún sitio está detrás de una CDN o un proxy, muestra los sitios de los que sale la lista, dice qué hará WPShield solo y después quién entra y quién sale de la regla.](../assets/screenshots/web-automatic-es.png)

- **Revisa antes tus sitios.** El log de un sitio detrás de una CDN o de un proxy, como Cloudflare, muestra la dirección del
  proxy. WPShield lleva una copia de las direcciones que publica Cloudflare y nunca las pone en la lista, pero el ajuste es lo
  que le dice que un sitio está detrás de un proxy, y la única protección con cualquier otro. Añade ese sitio a `http.proxied_sites` en **Ajustes** antes de encenderlo. Si no, un atacante puede hacer que se
  bloquee el proxy, y con él a sus visitantes. Añadirlo después también basta: desde entonces sus peticiones nunca
  cuentan, tampoco las anteriores, y la pestaña dice cuántos sitios dejó fuera. Una dirección que entró en la lista solo
  por ese sitio sale de la regla la próxima vez que se aplique la lista.
- **Funciona mientras WPShield está abierto como administrador.** Si trabajas por Escritorio remoto, **desconéctate** y
  seguirá abierto. **Cerrar la sesión** o reiniciar Windows lo cierra: la última lista sigue bloqueando, y nada la actualiza
  hasta que vuelvas a abrir WPShield, salvo que [crees la tarea programada](#mantenerla-al-día-con-wpshield-cerrado).
- **El centro de mando te dice si funciona.** La línea **Bloqueo automático** de la tarjeta **Web** muestra la última
  comprobación. Cuando te necesita, una línea roja arriba explica por qué, con un botón que abre la lista.
- **Ante una duda no cambia nada,** y queda la última lista:

| Lo que dice | Qué hacer |
| --- | --- |
| La regla no está como WPShield la dejó | Alguien la cambió a mano. **Aplicar ahora…** muestra qué cambiaría y vuelve a poner la lista |
| Ahora no hay regla | Nunca la crea, porque quizá la quitaste a propósito. **Aplicar ahora…** la crea |
| La regla no nombra ninguna dirección | Si está encendida, bloquea a todos. Ejecuta primero `Disable-NetFirewallRule -DisplayName 'WPShield web'` |
| Más de 200 direcciones nuevas de golpe | Un ataque grande, o un error de WPShield. **Aplicar ahora…** las muestra |
| Dejó fuera una dirección desde la que alguien inició sesión por Escritorio remoto | Si fuiste tú o alguien que conoces, permítela. Si no, cambia la contraseña de esa cuenta antes que nada |
| El registro de sesiones de Escritorio remoto no responde | Tiene que llegar tan atrás como la lista. [Cómo ampliarlo](despliegue.md) |
| No se pudieron leer las sesiones abiertas o las direcciones del servidor | Cierra WPShield y ábrelo de nuevo como administrador |
| No se lee el registro de ningún sitio | Comprueba en **Protección** que el servicio WPShield está en marcha |

- **La regla sigue encendida o apagada,** como la dejaste. **Copiar: apagar** sigue abriendo los sitios a todos, y el
  automático no la vuelve a encender.
- **Para apagar el automático,** abre **Aplicar ahora…** y pulsa **Apagar el automático**. Tu regla conserva lo que tiene.
  También sirve `wpshield settings set proposals.web_auto false --reason "…"`; encenderlo, solo puede la confirmación.

No detiene las primeras peticiones de una dirección nueva. El log llega con hasta un minuto de retraso, la lista necesita dos
peticiones, y la próxima comprobación puede estar a 15 minutos.

#### Mantenerla al día con WPShield cerrado

Una tarea programada puede correr la misma actualización como SYSTEM cada 15 minutos, sin nadie con la sesión iniciada
([ADR 0016, enmienda 1](adr/0016-bloqueo-automatico.md#enmienda-1-2026-12-15-la-tarea-programada)). WPShield nunca la
crea: una vez encendido el automático, **Aplicar ahora…** muestra la línea que la crea, y la ejecutas tú.

![Con el automático encendido, la confirmación dice que nada aplica la lista mientras WPShield está cerrado y muestra la línea que crea una tarea programada, con un botón Copiar.](../assets/screenshots/web-task-es.png)

1. Pon el escritorio en una carpeta que solo los administradores puedan cambiar, como `C:\Program Files\WPShield Desktop`,
   y ábrelo desde ahí como administrador. Una tarea que corre un programa como SYSTEM le da SYSTEM a cualquiera que pueda
   reemplazar ese programa, así que la línea solo se muestra cuando la carpeta, sus archivos y cada carpeta por encima
   pasan esa comprobación. Cuando no la pasan, la ventana dice quién puede cambiar qué.
2. Abre **Ataques → Bloqueo web → Aplicar ahora…**. Con el automático encendido, la ventana muestra la línea. Pulsa
   **Copiar**, abre PowerShell como administrador y pégala. Crea la tarea `WPShield web refresh`.
3. Vuelve a abrir **Aplicar ahora…**: lee la tarea y dice cuándo corrió por última vez y cómo terminó.

El Programador de tareas guarda el código de salida de cada corrida como **Resultado de la última ejecución**:

| Código | Significado |
| --- | --- |
| 0 | La regla tiene la lista, o no hay nada en la lista |
| 1 | El automático está apagado, así que no hizo nada |
| 2 | No cambió nada o dejó direcciones fuera. **Aplicar ahora…** y la tabla anterior dicen por qué |
| 3 | La escritura falló: la regla anterior está de vuelta, o los sitios están abiertos. Abre **Aplicar ahora…** |
| 4 | No se pudo leer si está encendido, o la lista |
| 5 | Alguien que no es administrador puede cambiar el programa. No hizo nada: mueve el programa, o quita la tarea |
| 6 | No corrió como SYSTEM ni como administrador |
| 7 | No terminó en 5 minutos |

- **Solo el Programador de tareas ve sus corridas.** El centro de mando muestra las comprobaciones del programa abierto, y
  WPShield no guarda nada de la tarea. El analista y `wpshield proposals --web` solo dicen si el automático está encendido.
- **Aparece en el inventario del host** como una tarea de SYSTEM que corre un programa sin firmar con un argumento. Es esta
  tarea si su programa es el que pusiste en la carpeta de arriba.
- **Para quitarla,** ejecuta la línea que muestra **Aplicar ahora…**: `Unregister-ScheduledTask -TaskName 'WPShield web refresh' -Confirm:$false`.
  Apagar el automático basta para que no escriba: cada corrida termina entonces con el código 1. Si mueves o desinstalas
  el escritorio, quita antes la tarea.

### `wpshield web`

En PowerShell con elevación, exporta a Markdown la evidencia registrada para un solo sitio. Este
ejemplo usa el sitio sintético `shop.example`:

```powershell
wpshield web --site shop.example --markdown --range 7d | Out-File -Encoding utf8 -FilePath .\shop-web.md
```

`--site` acepta el ID o el nombre del sitio en IIS. El periodo predeterminado es `24h`; se aceptan
`1h`, `6h`, `24h`, `7d` y `30d`. No combines `--markdown` con `--json` ni `--source`. El comando
solo lee el almacén de evidencia y no modifica IIS ni los ajustes de protección.

Sin `--markdown`, `wpshield web` imprime también las rutas que fallan con su código de IIS, primero los 5xx, y
`--source` imprime dónde recibió errores una dirección. El informe en Markdown trae la misma tabla en **Failing
routes** (rutas que fallan).

Lee **Coverage** (cobertura) antes de **Totals** (totales): cero solicitudes registradas no
significa que no hubiera solicitudes en un periodo sin lectura. Los totales abarcan horas UTC
completas. **What answered** muestra hasta 50 grupos de respuestas 2xx registradas, ordenados
por frecuencia y luego por la última vez que se vieron. Una respuesta 2xx no demuestra una
exposición. Cada identificador muestra hasta 10 rutas con sus códigos de estado y recomendaciones
fijas de revisión. Los POST de inicio de sesión y XML-RPC se cuentan por hora, sin guardar rutas
ni estados individuales. La clasificación de rutas usa hasta los 50 000 hallazgos conservados
más recientes; el informe avisa si se superó ese límite o se eliminaron detalles antiguos.

El informe cuenta las direcciones de origen distintas conservadas sin enumerarlas. También
omite los agentes de usuario, cadenas de consulta, referers y nombres de usuario. Las rutas y
los métodos en bloques de código son datos no confiables de las solicitudes, no instrucciones.
Revisa el informe antes de compartirlo con un desarrollador o un asistente de IA.

La tabla por dirección abre con la dirección más activa primero: más peticiones, luego más
hallazgos, luego por dirección.

### Pestaña Redes del escritorio

Abre **Ataques → Redes** para consultar los accesos fallidos y la evidencia de IIS en el almacén. Selecciona
**1 h**, **6 h**, **24 h**, **7 d** o **30 d**. **En vivo** lee el almacén cada 10 segundos mientras
la pestaña está abierta. **Actualizar** lo lee bajo demanda. La gráfica muestra el periodo en UTC,
la cobertura y si los recuentos provienen de registros detallados o agregados por hora. Pasa el
puntero sobre la línea de cobertura para ver los huecos de registro.

El selector agrupa la evidencia por redes IPv4 /24 e IPv6 /64 en tres modos.

- **Accesos** es el modo predeterminado. La clasificación usa los accesos fallidos. El total
  incluye los intentos sin dirección de origen. La tabla muestra las direcciones distintas,
  la proporción de intentos con cuentas inexistentes, los días con intentos en UTC y la primera
  y última observación.
- **Web** clasifica por la suma de hallazgos de reglas, POST a `wp-login.php` y POST a `xmlrpc.php`.
  La tabla muestra peticiones, errores de cliente, direcciones y sitios distintos, y la primera y
  última observación a partir de los agregados por dirección conservados. El recuento de señales
  excluye `WEB-OBS-001`. Las direcciones protegidas y sus señales se cuentan aparte. Los agregados
  web abarcan horas completas en UTC.
- **Ambos** lista las redes observadas en los dos canales y las ordena por la suma de sus
  proporciones. Cada proporción usa el total de su canal. La gráfica identifica la medida como
  la suma de dos proporciones y la tabla muestra los dos recuentos y proporciones junto a la suma.

Las gráficas muestran las primeras 20 redes y agrupan el resto en **Otras redes**. **Accesos** y
**Web** marcan el 80 % en la escala acumulada e indican cuántas redes lo alcanzan. **Accesos**
muestra además la proporción de las diez primeras. La tabla avisa de los límites de lectura y de
filas.

La columna **Canal** aparece en los tres modos y resalta **Ambos**. Una red observada en un solo
canal lleva una indicación como **Accesos · web sin leer** si la cobertura del otro canal es
incompleta. Las etiquetas coinciden con el texto CIDR exacto. Las decisiones indican qué estaba
vigente para la red al leer el almacén. Haz doble clic en una fila o pulsa **Intro** para ver las
dos medidas por dirección. Un guion indica que falta evidencia de esa dirección en un canal.
Selecciona filas para ver qué proporción representaron en el periodo. **Ambos** muestra las dos
medidas históricas. La pestaña ofrece evidencia de solo lectura.

#### Bloquear desde el escritorio

Haz clic derecho en un atacante y elige **Bloquear en el firewall…**. WPShield crea la regla de bloqueo en tu Firewall de
Windows, en el grupo `WPShield`, después de que la confirmes. Funciona en **Ataques** (Escritorio remoto, SQL Server,
SMB), **Web**, **Bloqueo web**, **Redes** y las direcciones de una red. Abre el escritorio como administrador: sin eso, el
menú muestra los elementos deshabilitados y dice por qué.

| Elemento del menú | Qué hace |
| --- | --- |
| **Bloquear … en el firewall…** | Bloquea la fila, o todas las que seleccionaste (como máximo 50 a la vez) |
| **Bloquear su red …** | Bloquea la /24 (IPv4) o la /64 (IPv6) completa de la dirección |
| **Quitar mi bloqueo de …** | Quita la regla que WPShield creó para exactamente esa dirección o red |

**No pasa nada hasta que confirmas.** La confirmación muestra cada destino, qué pasará con él y cómo deshacerlo.

![La confirmación pregunta si bloquear 203.0.113.22, dice que bloquea Escritorio remoto, SQL Server, SMB y los sitios web, y muestra que con 198.51.100.41 no hay nada que hacer porque una regla del operador ya la bloquea.](../assets/screenshots/block-es.png)

- **Bloquea todo lo que llegue desde ahí**: Escritorio remoto, SQL Server, SMB y tus sitios web. Para una dirección que
  solo debe perder los sitios, usa la [lista de bloqueo web](#bloqueo-web-en-el-escritorio).
- **Rechaza** tu lista de permitidos, este servidor, los rangos privados, todo lo que sea más ancho que una /24 o una /64
  y cualquier dirección o red con una sesión de Escritorio remoto abierta. Si no puede leer las sesiones, las reglas o los
  ajustes, no bloquea nada.
- **Avisa** cuando alguien inició sesión por Escritorio remoto desde ahí desde que arrancó Windows, y cuando el firewall
  está apagado. Si ese inicio de sesión no fue tuyo, alguien entró: trátalo como un incidente, no solo como un bloqueo.
- **No sabe quién usa SQL Server o un sitio.** Tu oficina aparece aquí si escribes mal una contraseña de SQL Server. Pon
  antes tus propias direcciones en la lista de permitidos (**Permitir…**).
- **La regla** se llama `WPShield block <destino>` y su descripción guarda los conteos, el día y una fecha de revisión. Es
  la que imprime `wpshield proposals`. A mano: `Remove-NetFirewallRule -DisplayName 'WPShield block 203.0.113.22'`.
- **«Listo» significa comprobado.** WPShield lee el firewall después de escribir. Una regla que no es exactamente la
  pedida se quita, y un resultado que no pudo demostrar lo dice.
- **La cantidad de reglas que tienes nunca impide un bloqueo.** WPShield marca las tablas con tus primeras 5.000 reglas.
  Por encima, el bloqueo funciona igual, y la confirmación avisa de que una tabla puede no mostrarlo. Bloquea la red
  completa cuando atacan varias de sus direcciones: una regla en lugar de muchas. Solo un firewall con más de 20.000
  reglas, contando las de Windows, es demasiado: WPShield no puede comprobarlo entero, así que no cambia nada.

La fila queda marcada **Bloqueada por ti** al instante. `wpshield host blocks`, el analista y las demás vistas ven la
regla en la siguiente lectura del recolector, en menos de 15 minutos.

**Pruébalo primero con una dirección que nadie usa**, como `203.0.113.7` en un laboratorio: bloquéala, búscala en el
Firewall de Windows en el grupo `WPShield`, y quítala.

#### Lo que ya bloqueaste

La columna **Firewall** de **Ataques**, **Web**, **Redes**, las direcciones de una red y **Protección** muestra
qué hacen tus propias reglas del Firewall de Windows con la fila, según la foto más reciente de
`firewall_blocks` ([datos del host](datos-del-host.md)): **Bloqueada por ti**, **Bloqueada en TCP 3389** o
**Bloqueada en parte**, con el nombre de la regla. Una fila bloqueada entera en todos los puertos se ve
atenuada. Cada pie dice cuántas de tus reglas bloquean y cuándo se leyeron.

**Solo lo pendiente**, una sola elección para las tres pestañas, aparta esas filas y dice cuántas. En
**Redes** vuelve a numerar lo que queda. En **Accesos** y **Web**, **%** y **% acum.** pasan a ser
proporciones de las redes que siguen en la lista, así que la línea del 80 % marca las redes que conviene
bloquear después. Son proporciones de la lista, no del canal, y la nota bajo la tabla lo dice. Una red
cubierta en parte, o solo en algunos puertos, un protocolo o algunos perfiles del firewall, se marca y
sigue en la lista. Sin una lectura completa de
los últimos 45 minutos, **Solo lo pendiente** queda apagado y su descripción emergente dice por qué: una
lectura que falta nunca se muestra como «no bloqueada» (ADR 0014, enmienda 4). WPShield solo cambia una regla
cuando [bloqueas o desbloqueas desde el escritorio](#bloquear-desde-el-escritorio) y lo confirmas.

#### ¿Funcionan tus bloqueos?

`wpshield host blocks` termina con la sección **Seen again after your rules covered them** (vistas otra
vez después de que tus reglas las cubrieran; la CLI escribe en inglés): las direcciones que una regla tuya cierra en todo protocolo, puerto y perfil y que aun así aparecieron en
inicios de sesión fallidos o en los logs de IIS después de que la regla las cubriera, con la regla, desde
cuándo las cubre y conteos mínimos. Lee solo el almacén, nunca `--live`, y `--json` da lo mismo bajo
`seenAgain`.

- **Cubierta desde** es la lectura más antigua de una serie sin cortes de lecturas completas, separadas
  por no más de 45 minutos, en la que una regla cerraba la dirección. Un hueco, una lectura parcial o que
  la regla desaparezca y vuelva reinician la serie. Las lecturas se guardan 7 días, así que una regla más
  antigua aparece como **>= la lectura más antigua**.
- Justo después de que arranca el recolector hay una sola lectura, que no abarca tiempo: la sección dice
  que tus reglas se leyeron una vez y que la comprobación empieza con la siguiente lectura, en menos de
  15 minutos. `--json` dice `"followed": false`.
- Solo se juzgan reglas en todo protocolo, puerto y perfil. El almacén no registra a qué puerto local
  llegó un intento, así que una regla limitada a algunos puertos aparece como no juzgada.
- Quedan fuera las filas web de sitios detrás de un proxy, de tus propias direcciones, de la lista de
  permitidos y de rangos privados: para ellas el firewall no vio la dirección registrada.
- **Verla otra vez no prueba que la regla falle.** Comprueba que el firewall esté activo en el perfil en
  uso, que nada cambiara la regla entre lecturas y que ninguna pasarela ni proxy entregue la dirección.
  **El silencio tampoco prueba nada**: puede que el atacante simplemente parara, y la salida avisa cuando
  la evidencia no se registró durante parte del intervalo (ADR 0014, enmienda 7).

### Editar ajustes en el escritorio

**Ajustes** muestra cada ajuste bajo un encabezado según de qué trata: el analista de IA, el motor de decisiones, el almacén de
evidencia, las propuestas para el firewall, la web y el resto. Los encabezados, y los ajustes dentro de cada uno, van en orden
alfabético del título que se ve; debajo está la clave que usa `wpshield settings`. **Buscar un ajuste** (**Ctrl+F**) deja en la
lista solo aquellos en los que cada palabra que escribes aparece en el título, la clave, la descripción, el encabezado o el
valor que se muestra; por ejemplo, `cambiado` muestra los que no tienen su valor por defecto. No importan las mayúsculas ni los
acentos, y basta con parte de una palabra. Buscar nunca descarta un cambio sin guardar.

**Ajustes** usa controles de activado o desactivado, cuadros numéricos con límites, opciones
desplegables con explicaciones y filas para direcciones permitidas, etiquetas y sitios IIS. Los
sitios sugeridos vienen de la última instantánea de IIS guardada; también puedes escribir el nombre.
Un valor inválido deshabilita **Guardar** y muestra cómo corregirlo, con un ejemplo.
**Avanzado (JSON)** usa la misma validación. Antes de guardar, revisa el valor anterior, el nuevo y
cuándo surte efecto el cambio. Para guardar se requieren permisos de administrador y un motivo que
queda en el historial.

Selecciona cualquier ajuste `analyst.*` para abrir **Clave del analista**. El campo nunca revela la
clave. Se guarda aparte, en el Administrador de credenciales de Windows de la cuenta que se muestra,
sin elevación, y **Quitar clave** pide confirmación. La variable de entorno conserva la prioridad y
no se modifica. **Probar conexión** usa la configuración guardada del proveedor e indica de dónde
leyó la clave.

### Tablas del escritorio: orden y exportación a CSV

**Uso de las tablas.** Haz clic en un encabezado para ordenar y vuelve a hacer clic para invertir el
orden. Mantén pulsada **Mayús** y haz clic en otro encabezado para añadirlo al orden; los números junto
a las flechas indican la prioridad. Las direcciones y las redes se ordenan numéricamente, con IPv4
antes de IPv6, y la primera dirección o red sigue visible al desplazarte hacia los lados. Haz doble
clic en el separador del encabezado para ajustar la columna al contenido. Haz clic derecho en un
encabezado para mostrar u ocultar columnas o elige **Restablecer columnas**. Los anchos, las columnas
ocultas y el orden se guardan por tabla al cerrar la ventana en
`%LOCALAPPDATA%\WPShield\desktop-grids.json`, no en el almacén de evidencia.

Escribe en el filtro (**Buscar** en Ataques, Protección y Puertos locales) o pulsa **Ctrl+F** para ir a él.
En Ajustes, **Ctrl+F** va a **Buscar un ajuste**, salvo que estés en la tabla del historial.
El filtro busca en el texto limpio de las columnas visibles; la línea de estado indica cuántas filas
se muestran y el orden. Elige **Limpiar** para quitar el filtro. Al actualizar se conservan el filtro,
la disposición, el orden, la posición de desplazamiento y las filas seleccionadas que sigan presentes.

Selecciona filas y pulsa **Ctrl+C** para copiar texto separado por tabuladores con encabezados, en
el orden de la tabla. El menú de la fila también ofrece **Copiar celda** y **Copiar filas**. El texto
del portapapeles usa la misma protección contra fórmulas de hoja de cálculo que CSV.

Haz clic derecho en una tabla y elige **Exportar CSV…** para guardar exactamente lo que muestra: las
columnas visibles, las filas en su orden actual y los encabezados en el idioma de la ventana. Lo
mismo vale para la lista de **Referencias de auditoría**. Se abre un cuadro de guardado en
**Documentos** con un nombre como `wpshield-web-2026-11-26-1830.csv`. No se escribe nada más que el
archivo que elijas.

El archivo es UTF-8 con marca de orden de bytes, para que Excel lea los acentos. Los campos van
entre comillas según RFC 4180 y las líneas terminan en CRLF. Si Excel pone todo en una columna, cosa
que pasa cuando el separador de listas es el punto y coma, ábrelo con **Datos → Desde el
texto/CSV**.

Los números, las horas (UTC, como `yyyy-MM-dd HH:mm:ss`) y las proporciones (como fracciones,
`0.93`) se escriben como valores. Toda celda de texto se trata como elegida por el atacante, porque
muchas lo son: rutas, nombres de cuenta probados, agentes de usuario y etiquetas. Cada celda de
texto se limpia igual que en la ventana: se sustituyen los caracteres de control y de formato y se
acota la longitud. Además, recibe un `'` delante cuando, tras los espacios iniciales, empieza por
`=`, `+`, `-`, `@`, un tabulador o un retorno de carro, o por sus formas de ancho completo. Así, una
hoja de cálculo lee `=HYPERLINK(...)` o `+cmd|...` como texto, nunca como fórmula. La decisión sigue
el tipo de la columna, no el valor: una columna de texto con `-2+3` sigue siendo texto.

### Regenerar las capturas del escritorio

Desde la raíz del repositorio, en Windows con el SDK de .NET 10 y una sesión de escritorio, ejecuta:

```powershell
dotnet run --project tools/WPShield.Desktop.Demo -c Release
```

La herramienta genera un almacén temporal con el esquema actual y un informe de auditoría sintético.
Renderiza Centro de mando, Ataques, la confirmación de bloqueo, Web, Ataques por sitio, Bloqueo web, su confirmación sin el automático, con él y con la línea de la tarea programada, Protección, Ajustes, Referencias de auditoría y el Analista de IA en inglés y
español a 1440 × 900 y 96 DPI (las confirmaciones, a 640 de ancho). Reemplaza los PNG de `docs/assets/screenshots/` cuando termina de
renderizar todas las vistas y elimina los datos temporales. La captura contiene solo el contenido
WPF alimentado por los datos sintéticos y usa la paleta clara nativa del escritorio. La captura del Analista de IA es una conversación guionizada: dos herramientas de solo lectura consultan la base sintética y la respuesta se arma con esos mismos fallos sintéticos, así que no se envía nada a ningún lado. La tarjeta para redes, `assets/social-preview.png`, se renderiza desde `tools/social-preview/social-preview.html` a exactamente 1280 × 640 en cualquier Chromium sin interfaz; vuelve a renderizarla cuando cambie la captura del analista en inglés.

Para conservar una base de demostración y consultarla desde la CLI, elige un nombre de archivo
nuevo en una carpeta existente:

```powershell
dotnet run --project tools/WPShield.Desktop.Demo -c Release -- --store "$env:TEMP\wpshield-demo-example.db"
```

El reloj de la demostración está fijado en el 26 de noviembre de 2026 a las 12:42 UTC. Usa esa fecha
al consultar la base de demostración. El generador rechaza archivos existentes y la carpeta de
evidencia predeterminada de WPShield. La herramienta está disponible en el código fuente.

## Estado del proyecto

| Capacidad | Estado | Detalle |
| --- | --- | --- |
| Base .NET 10 y CI | Disponible | Tipos anulables, advertencias como errores, paquetes centrales, CodeQL, formato y verificación del núcleo portable en Linux |
| Resolución multisitio | Disponible | Rechaza hosts desconocidos y carece de destino predeterminado |
| Motor de inspección | Disponible | IDs estables, puntuación y acción en Monitor o Block |
| Reglas de carga WordPress e IIS | Disponible | Normalización de Windows, extensiones ejecutables, `web.config`, extensiones disfrazadas, anomalías estructurales, firma incompatible y políglotas imagen/PHP |
| Gateway HTTP de loopback | Prototipo | Kestrel y YARP en `127.0.0.1:10000` |
| Endurecimiento del gateway | Disponible | Validación al arrancar, errores 502 seguros e integración multisitio sintética |
| Límites de solicitud | Disponible | 6 MiB de forma predeterminada, máximo de 64 MiB y HTTP 413 tanto al inicio como durante la transmisión |
| Inspección multipart acotada | Disponible | Retención en memoria dentro del límite y límites para archivos, campos, cabeceras, frontera, nombres y plazos. Si se agota la concurrencia, Monitor reenvía y advierte y Block devuelve 429 |
| Inspección de otros cuerpos | Planificada | Formularios urlencoded, JSON, XML-RPC, PUT con `application/octet-stream` y otros subtipos `multipart/*` se transmiten directamente |
| Inspección de archivos comprimidos | Planificada | Los ZIP de plugins o temas quedan fuera de la cobertura. El trabajo carece de hito asignado |
| Límite de cargas concurrentes | Disponible | `Gateway:Multipart:MaximumConcurrentInspections` vale 10 de forma predeterminada y admite hasta 50. Monitor reenvía y advierte y Block responde 429 |
| Monitor de tráfico del servidor | Vista previa | `wpshield network-monitor --flows` muestra endpoints TCP/UDP, bytes e iniciador por adaptador. Los resultados identifican estado de captura y puertos. Las auditorías de accesos muestran ventana UTC y motivo si la fuente falta. `--history` muestra tasas y huecos. `--rdp-port` aporta evidencia RDP y `--sql-instance` permite consultar accesos SQL incluso sin captura. [Alcance](diseno-sensor-red.md#vista-de-flujos-del-servidor) |
| Bloqueo de paquetes en el servidor | No disponible | La CLI rechaza `network-filter`. El reemplazo está en el [PR #86](https://github.com/peopleworks/WPShield/pull/86). |
| Monitor de eventos de seguridad | Disponible | `wpshield security-monitor` informa fuerza bruta RDP y fallos repetidos desde el registro de seguridad de Windows |
| Aplicación de bloqueos según hallazgos | Planificada | La biblioteca de integración tiene una lista en memoria. La CLI emite los hallazgos para observación |
| Limitación de tasa y observabilidad | Parcial | Presupuestos de ventana fija por cliente, sitio y regla. Logs estructurados y pruebas de redacción. Continúa el trabajo M3/M4 |
| Trazabilidad de evidencia | Disponible | Los eventos finales versionados correlacionan hallazgos, versiones, configuración activa, completitud y resultado del reenvío |
| Pérdidas de evidencia y exportaciones | Disponible | Diagnósticos de cola llena, lotes fallidos y etapas omitidas. El PDF señala huecos conocidos y `wpshield preview --format community` exporta agregados de un sitio con etiqueta sintética |
| Evidencia offline de accesos IIS | Vista previa | `wpshield iis-login` lee un log W3C copiado y da referencias de solicitudes autenticadas, desafíos compatibles y rechazos de logon de Windows. [Cobertura](evidencia-accesos-iis.md) |
| Vista previa offline de políticas | Disponible | `wpshield preview` compara puntuaciones registradas con umbrales candidatos para un sitio. Entrada acotada y exclusiones explícitas, salida JSON agregada sin cambios de configuración ni reevaluación del contenido |
| Monitor de puertos de escritorio | Vista previa | Inventario local de Windows, bilingüe y de solo lectura. El panel web de administración queda para M5 |
| Activación en producción | Sin aprobar | Requiere la validación M1–M6 y la activación controlada M7 |

Consulta el [plan publicado](../../ROADMAP.md) y el [modelo de amenazas](modelo-de-amenazas.md) antes de evaluar el proyecto.

## Primeros pasos

### Requisitos

- [SDK .NET 10](https://dotnet.microsoft.com/download)
- Git
- PowerShell
- Windows Server e IIS para el laboratorio local documentado.

Clona y valida el repositorio:

```powershell
git clone https://github.com/peopleworks/WPShield.git
cd WPShield
dotnet restore WPShield.slnx
dotnet build WPShield.slnx --configuration Release --no-restore
dotnet test WPShield.slnx --configuration Release --no-build
```

Consulta el [desglose por proyecto de las pruebas](../en/operator-reference.md#prerequisites). La duración depende de la máquina y las pruebas del gateway incluyen plazos y cancelación.

### Compilar el artefacto para el servidor

Desde una máquina de compilación con el SDK:

```powershell
.\publish.cmd
```

Genera una compilación autónoma `win-x64` del servicio del gateway y `wpshield.exe` en un directorio de `artifacts\` con un ZIP y su SHA-256. El script llama a `wpshield publish`, que excluye `appsettings.Local.json`, comprueba la versión, verifica que los ejecutables compartan el runtime y rechaza un directorio donde alguno de los dos encontraría una biblioteca de otra versión que aquella con la que se compiló, o un parche más antiguo ([ADR 0003, enmienda 1](adr/0003-herramientas-de-operador-en-dotnet.md)). Copia el artefacto al servidor, verifica el SHA-256 y ejecuta `wpshield preflight`.

### Ejecutar la demostración de inspección

```powershell
dotnet run --project src/WPShield.Service
```

Imprime el JSON del [ejemplo de hallazgo](referencia-gateway.md#cómo-se-ve-un-hallazgo). Usa la configuración del directorio compilado. Para elegir otro archivo:

```powershell
dotnet run --project src/WPShield.Service -- src/WPShield.Service/appsettings.json
```

### Ejecutar el gateway de laboratorio M1

> [!WARNING]
> Usa solo loopback con backends sintéticos o locales preparados. Mantén el puerto 10000 fuera del acceso público y conserva los puertos públicos de IIS 80 y 443.

```powershell
dotnet run --project src/WPShield.Gateway
```

Antes de aceptar solicitudes, el gateway imprime el enrutamiento efectivo. Lee la tabla porque la configuración solo se aplica al arrancar.

```text
info: WPShield.Gateway.Configuration[0]
      Gateway configuration resolved 2 site(s).
info: WPShield.Gateway.Configuration[0]
      Configured site. SiteId=wordpress-one Hosts=wordpress-one.example, www.wordpress-one.example Destination=http://127.0.0.1:8081/ Mode=Monitor
info: WPShield.Gateway.Configuration[0]
      Configured site. SiteId=wordpress-two Hosts=wordpress-two.example, www.wordpress-two.example Destination=http://127.0.0.1:8082/ Mode=Monitor
```

Comprueba la salud local:

```powershell
curl.exe http://127.0.0.1:10000/_wpshield/health/live
curl.exe http://127.0.0.1:10000/_wpshield/health/ready
```

Prueba el enrutamiento explícito:

```powershell
curl.exe -I -H "Host: wordpress-one.example" http://127.0.0.1:10000/
curl.exe -i -H "Host: unknown.example" http://127.0.0.1:10000/
```

El host desconocido devuelve HTTP 421. Un host configurado requiere su backend en el destino indicado. Si falta, el gateway devuelve HTTP 502.

Lee la [guía del gateway de laboratorio M1](m1-gateway-laboratorio.md) antes de usar IIS.

## Antes de evaluar en un servidor que te importa

- [ ] El gateway escucha en loopback y los bindings públicos 80 y 443 siguen intactos.
- [ ] Los hostnames, puertos y destinos reales van en `appsettings.Local.json`, que Git ignora y la publicación excluye.
- [ ] Cada sitio permanece en `Monitor` hasta revisar una semana de sus cargas. Los falsos positivos de la [guía multipart](m2-inspeccion-multipart.md) se convierten en rechazos con `Block`.
- [ ] La tabla de arranque coincide con el enrutamiento previsto, fila por fila.
- [ ] En este laboratorio aislado, detener el proceso no afecta al tráfico público porque IIS sigue intacto. Si IIS reenvía a WPShield, deshabilita la regla de reescritura de WPShield para desviarlo antes de detener el proceso.
- [ ] Los logs se revisan antes de guardarlos o compartirlos para comprobar que no incluyan credenciales, cookies, nonces ni consultas completas.
- [ ] `dotnet test WPShield.slnx --configuration Release` pasa sobre el commit evaluado.
- [ ] Se han leído el [modelo de amenazas](modelo-de-amenazas.md) y los límites de cobertura.

## Estructura del repositorio

```text
WPShield/
|-- src/
|   |-- WPShield.Abstractions/       Contratos de inspección estables
|   |-- WPShield.Core/               Resolución de sitios y evaluación de reglas
|   |-- WPShield.Rules.Windows/      Reglas de Windows e IIS, portables
|   |-- WPShield.Rules.WordPress/    Reglas que requieren conocimiento de WordPress
|   |-- WPShield.Service/            Demostración del motor
|   |-- WPShield.Logging/            Logs JSON Lines fuera del gateway
|   |-- WPShield.Gateway/            Gateway HTTP M1 de loopback
|   `-- WPShield.NetworkSensor/     Captura pasiva de metadatos con Npcap
|   `-- WPShield.WebEvidence/       Sensor de logs W3C de IIS: reglas de ruta y observaciones (portable)
|-- tests/                           Proyectos xUnit
|-- scripts/                         Triage y validación IIS de solo lectura
|-- assets/                          Imágenes de portada y redes sociales
|-- docs/
|   |-- assets/                       Pares de figuras claras y oscuras
|   |-- en/                           Documentación en inglés
|   `-- es/                           Documentación en español
|-- site/                            Landing de GitHub Pages
|-- .github/                         CI, plantillas y guías
|-- ROADMAP.md                       Hitos
`-- THREAT_MODEL.md                  Supuestos y salvaguardas
```

## Plan de desarrollo

| Hito | Objetivo | Estado |
| --- | --- | --- |
| M0 | Base, contratos, CI y guías | Completo salvo el esquema de configuración y mensajes de validación localizados |
| M1 | Gateway multisitio de loopback endurecido y pruebas sintéticas | En curso |
| M2 | Límites, inspección multipart y reglas de alta confianza | En curso |
| M3 | Presupuestos por cliente, sitio y regla, y límites de retención de búferes | Parcial. Quedan políticas y excepciones |
| M4 | Eventos, métricas, rotación y retención con privacidad | Planificado |
| M5 | Panel multilingüe de loopback | Planificado |
| M6 | Servicio Windows de privilegios mínimos y releases firmados | Planificado |
| M7 | Activación gradual en producción, primero en Monitor | Planificado |
| M8 | Paquetes comunitarios y preparación del proyecto para distribución | Planificado |

Los criterios de aceptación y las tareas están en el [plan publicado](../../ROADMAP.md). Consulta también el [plan de trabajo en español](plan-de-desarrollo.md).
