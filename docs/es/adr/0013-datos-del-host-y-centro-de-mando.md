# ADR 0013 — Datos del host y centro de mando

- **Estado:** Aceptada (2026-11-25, Pedro Hernández), con las seis decisiones que se recogen al final
- **Deciden:** Pedro Hernández (mantenedor)
- **Afecta a:** el recolector de evidencia, `WPShield.Evidence`, `wpshield` (un verbo nuevo, `host`,
  y `audit`), el servidor MCP y el analista, y el escritorio

## Contexto

La evidencia de WPShield responde "quién está atacando". El mantenedor también quiere saber "cómo
está este servidor", en una sola pantalla con relojes: un centro de mando. El servidor del incidente
sigue mostrando por qué hace falta:

- **Se reinicia solo.** En octubre de 2026, un volcado de memoria del kernel atribuyó cuatro
  reinicios al código de parada 0x133 (`DPC_WATCHDOG_VIOLATION`), dentro de un controlador de filtrado
  de red de terceros. El 2026-11-25 volvió a reiniciarse mientras corría un script de solo lectura.
  Nadie se entera hasta que alguien abre el Visor de eventos.
- **Su postura cambia despacio, a mano.** `wpshield audit` encontró 80 de 81 grupos de aplicaciones
  corriendo como el Administrator local. El plan es moverlos uno a uno, y nada muestra el avance
  ("1 de 80") ni un grupo que vuelva atrás.
- **Su exposición solo se conoce por un script suelto.** En noviembre de 2026, SMB, tres motores de
  base de datos, VNC y WinRM estaban abiertos a cualquier dirección. Eso salió de un script corrido
  una vez, en un chat.
- **La persistencia vive en el inventario.** El triaje del 2026-11-01 revisó a mano tareas
  programadas, servicios y cuentas. Una tarea o un servicio que aparezca entre dos triajes pasa
  desapercibido.

El servidor MCP y el analista (ADR 0008 y 0010) solo pueden responder sobre evidencia. Si se les
pregunta "¿está sano este servidor?", no tienen nada que leer.

El ADR 0011 fijó el patrón que este sigue: una sola fuente, leída una vez, acotada, y mostrada igual
en todas las superficies.

## Decisión

**WPShield tendrá una capa de datos del host, de solo lectura. El recolector la lee con una
cadencia fija y guarda instantáneas acotadas en el almacén de evidencia. La CLI, el centro de mando
del escritorio, el servidor MCP y el analista responden todos a partir de esas instantáneas. Nada en
esta capa cambia el host.**

### 1. Los datos

| Dato | Qué contiene | Fuente | Elevación |
| --- | --- | --- | --- |
| `host_health` | Tiempo encendido y último arranque. Reinicios inesperados de los últimos 30 días, cada uno con su código de parada cuando lo hay. CPU, memoria y espacio libre por volumen fijo, marcando el volumen que guarda los logs de IIS. Tamaño del almacén de evidencia | `GetTickCount64`; eventos 41 (Kernel-Power), 6008 (apagado inesperado) y 1001 (`BugCheck` de WER, que trae el código) del registro System; `GetSystemTimes`, `GlobalMemoryStatusEx`, `DriveInfo`; tamaño del archivo del almacén y de su WAL | No. El registro System se puede leer por defecto |
| `iis_sites` | Por sitio: ID, nombre, estado, bindings (protocolo, puerto, nombre de host, si es loopback), grupo, **tipo** de identidad del grupo (`ApplicationPoolIdentity`, un usuario concreto, `LocalSystem`, ...) y si esa identidad es administradora local. Cobertura de logs por sitio, del sensor web (ADR 0011) | El lector de la configuración de IIS que ya usan `audit`, `preflight` y el sensor web, en solo lectura; `WebEvidenceQueries.Sites()` | Sí. Sin ella, el dato queda en `needs-elevation` |
| `iis_posture` | El último resumen del audit: ID, severidad y número de elementos de cada hallazgo, más los recuentos de los relojes, como los grupos con derechos de administrador frente al total | Los propios chequeos del audit (`AuditRunner`), en solo lectura; véase la sección 3 | Sí |
| `listening_ports` | Puerto, protocolo, dirección local (cualquiera, una concreta o loopback), ejecutable del proceso y un veredicto de exposición | Las tablas de escuchas TCP y UDP (`LocalListenerInventory`, que ya nombra el proceso dueño) y la política activa del firewall | El nombre del proceso y algunas reglas necesitan elevación; lo que no se pudo leer queda `unknown` |
| `rdp_sessions` | Sesiones actuales (ID, estado, usuario, hora de inicio) e inicios y reconexiones RDP de los últimos 7 días, cada uno con su dirección de origen | `WTSEnumerateSessions` para el estado; eventos 21 y 25 de LocalSessionManager para las direcciones (como `OwnConnection`) | No para el registro de eventos. Algunos detalles de sesión la necesitan |
| `host_inventory` | Tres clases: `accounts`, `services` y `tasks` | Véase la sección 1.3 | Sí. Sin elevación, las tareas salen como `partial` |
| *salientes* (aplazado) | Conexiones de los procesos web hacia Internet | Necesita un sensor propio; véase la sección 1.4 | — |

#### 1.1 El veredicto de exposición

Para cada escucha, el veredicto sale de las **reglas de entrada habilitadas en los perfiles activos
del firewall**:

- `open-to-any`: una regla que permite el tráfico cubre el puerto, desde cualquier dirección remota;
- `restricted`: las reglas que permiten el tráfico solo cubren algunas direcciones remotas;
- `blocked`: una regla de bloqueo cubre el puerto, o ninguna regla lo permite y la acción de entrada
  por defecto es bloquear;
- `local-only`: la escucha está atada a loopback;
- `unknown`: no se pudo leer la política.

El veredicto lleva la etiqueta **"según las reglas del Firewall de Windows"** y nunca se presenta como
"alcanzable desde Internet". En el mismo camino hay otros filtros y callouts de WFP que también
deciden: un controlador de filtrado de red, un producto de seguridad del equipo, el firewall
perimetral de un proveedor. Por eso un proceso que escucha no queda demostrado como alcanzable, y una
regla que permite el tráfico no demuestra que los paquetes lleguen.

#### 1.2 Los reinicios inesperados son eventos, no solo un recuento

Cada reinicio inesperado se registra una sola vez, como un evento de evidencia de clase
`host.unexpected-restart`. Los duplicados se reconocen por el ID de registro del evento de System. El
detalle guarda la hora, el evento de origen y el código de parada con su nombre
(`0x133 DPC_WATCHDOG_VIOLATION`). El primer arranque lee los últimos 30 días, así que la historia
está ahí desde el principio. Los arranques siguientes solo leen lo nuevo. El recuento de 30 días del
reloj es una consulta sobre estos eventos, y sobrevive a que el registro System se vacíe o se
sobrescriba.

#### 1.3 El inventario, sin secretos

Solo se listan los elementos que **no son de Microsoft**. Para servicios y tareas, eso significa que
el binario no está firmado con Authenticode por Microsoft. Se omiten las tareas bajo `\Microsoft\`
cuya acción es un binario firmado por Microsoft.

- **Cuentas:** nombre, si está habilitada, si pertenece a Administradores o a Usuarios de Escritorio
  remoto, último inicio de sesión, antigüedad de la contraseña y si nunca caduca. No se lee la
  descripción. El nombre completo solo se lee en memoria, para el indicador de más abajo, y nunca se
  guarda, se registra ni se devuelve.
- **Servicios:** nombre, nombre para mostrar, estado, modo de inicio, cuenta con la que corre y ruta
  del ejecutable. La firma del ejecutable se informa como `signed by <sujeto>`, `unsigned` o
  `not checked`.
- **Tareas:** ruta y nombre, estado, principal con el que corre, última y próxima ejecución, y la ruta
  del ejecutable de la acción con su firma.

**Los argumentos nunca se guardan ni se muestran.** Los argumentos de un servicio o de una tarea
pueden llevar una contraseña o un token, y un comando codificado es la carga del atacante. En su
lugar, el dato registra **marcas**, calculadas en el equipo y descartadas después:

- `has-arguments`;
- `encoded-command` (`-enc`, `-EncodedCommand`);
- `contains-url`;
- `user-writable-path` (el ejecutable, o una ruta en los argumentos, está bajo una carpeta en la que
  pueden escribir los usuarios o `Everyone`).

El texto de los argumentos nunca llega al almacén, a una línea de log ni a una respuesta.

**La verificación de firmas está acotada.** Los resultados de `WinVerifyTrust` se guardan en caché
por ruta, tamaño y fecha de última escritura. Cada instantánea verifica como máximo 300 binarios; el
resto queda `not checked` hasta la siguiente.

**¿Prueban los atacantes los nombres completos de las cuentas?** En el servidor del incidente, los
atacantes probaron nombres que parecían los nombres completos de cuentas locales reales. Una lista
así no sale de un diccionario. Sale del propio servidor: de su pantalla de inicio de sesión, o de los
meses de intrusión. Por eso la instantánea de cuentas calcula un indicador, en el propio equipo:

1. Lee en memoria, en vivo, los nombres completos de las cuentas locales.
2. Los compara con los nombres de cuenta distintos que se probaron en los últimos 30 días de inicios
   fallidos del almacén de evidencia. La comparación ignora mayúsculas, acentos y espacios repetidos.
3. Guarda en la instantánea solo el resultado: `full_name_targeted` (true o false) y `matches`
   (cuántas cuentas locales tuvieron su nombre completo probado). Nunca un nombre.
4. Descarta los nombres completos al escribir la instantánea.

El indicador es un recuento, no un detalle del host. Las herramientas MCP y el analista lo devuelven
sin necesidad de `mcp.host_details`, y se muestra en el panel de ataques RDP/SMB. Si los nombres
completos no se pueden leer, queda `unknown`, nunca `false`.

Un cambio entre dos instantáneas del inventario se registra como un evento de clase
`host.inventory-change`: un elemento añadido, quitado, o con otro ejecutable, otra cuenta u otra
firma. Esa es la señal de "apareció una tarea". Complementa al pack `wpshield.persistence` (ADR
0012), que ve el evento cuando se registra. El inventario ve el estado, incluido lo que se creó
mientras nada vigilaba.

#### 1.4 Las conexiones salientes, aplazadas a su propio ADR

Malwarebytes vio a `php-cgi.exe` conectarse a la dirección del atacante el 2026-11-19, después de la
limpieza. Es el dato del host más valioso de todos, y **no** está en este ADR. Una instantánea de la
tabla TCP cada pocos minutos no ve una llamada que dura dos segundos. Verlas de forma fiable exige un
sensor: una sesión ETW sobre el proveedor de red del kernel, o un muestreo frecuente de la tabla TCP.
Cualquiera de los dos trae sus propios costes, permisos y límites. Tendrá su propio ADR. Mientras
tanto, el centro de mando muestra el panel como **"todavía no se mide"**, para que la ausencia nunca
se lea como "no sale nada".

### 2. Honesto con lo que no pudo leer

Cada dato lleva:

- su **hora de lectura**;
- un **estado**: `ok`, `partial`, `needs-elevation`, `unreadable` o `not-measured`;
- para cualquier estado distinto de `ok`, una **razón** y el **remedio**, como ya hacen `audit` y
  `preflight`.

Una instantánea con más de tres veces su cadencia se muestra como **desactualizada**, con su
antigüedad. Un dato que no se pudo leer nunca se presenta como vacío: cero reinicios inesperados y
"no se pudo leer el registro System" no deben parecerse.

### 3. Instantáneas, cadencia y almacenamiento

**El recolector toma las instantáneas; los lectores nunca provocan una lectura en vivo.** Consultar
en vivo sería el diseño equivocado:

- El escritorio se refresca cada 5 segundos. Enumerar tareas y verificar firmas a ese ritmo haría del
  monitor el proceso más pesado del host.
- Una tendencia necesita historia: "grupos movidos, semana a semana" y "reinicios en 30 días" no
  pueden salir de lecturas en vivo.
- Todas las superficies muestran la misma instantánea con la misma hora de lectura, así que la CLI,
  el escritorio y el analista no pueden contradecirse.
- Un modelo nunca puede hacer que WPShield sondee el host. Las herramientas MCP y el analista solo
  leen instantáneas guardadas.

**Cadencia:**

| Dato | Cadencia |
| --- | --- |
| `host_health` | cada 5 minutos. Los reinicios inesperados se leen al arrancar y cada 15 minutos |
| `iis_sites`, `listening_ports`, `rdp_sessions` | cada 15 minutos |
| `iis_posture` | al arrancar y cada 6 horas |
| `host_inventory` | al arrancar y cada 6 horas |

**De dónde sale la postura.** El recolector corre él mismo los chequeos del audit, en solo lectura y
con su cadencia. La CLI le entrega el lector del audit, igual que le entrega la lista de sitios de
IIS (ADR 0011, tal como se construyó). Así el reloj de "grupos movidos" avanza sin que el operador
tenga que acordarse de correr nada. Un `wpshield audit` manual también registra su resumen como
instantánea de postura.

**Esto escribe solo en el almacén de evidencia del propio WPShield, nunca en el servidor.** Ni la
instantánea de postura del recolector ni `wpshield audit` tocan un ajuste de IIS, un grupo, un
permiso, un servicio, una tarea o una regla del firewall. La última línea del audit lo dice tal cual:
"Nothing on this server was changed. A summary was recorded in WPShield's evidence store." Si el
almacén no se puede abrir, el audit corre igual y su última línea dice que el resumen no se registró.

**Almacenamiento: esquema 3, aditivo.** Un almacén escrito por una versión anterior conserva todas
sus filas, como exige AGENTS.md desde el esquema 2, y una prueba abre con el código nuevo un almacén
de esquema 2 escrito literalmente:

- `host_snapshots`:
  - columnas: dato, clase, hora de captura, estado, razón y una carga JSON de como máximo 256 KB;
  - se guardan: la última instantánea de cada dato, todas las instantáneas de postura durante
    400 días (cuatro al día) y las demás durante 7 días.
- `host_health_hourly`: CPU media y pico, memoria libre mínima y espacio libre mínimo por volumen,
  durante 90 días. De ahí salen las tendencias.
- Los eventos `host.unexpected-restart` y `host.inventory-change`, que siguen la retención actual de
  `events`.

**Límites:**

- como máximo 2.000 elementos por clase de inventario y 500 escuchas por instantánea;
- todo nombre y ruta se limpia y se acota a 256 caracteres;
- como máximo 500 eventos `host.inventory-change` al día por clase; a partir de ahí se cuentan sin
  guardarse, y el desborde queda registrado;
- un presupuesto de tiempo por instantánea. Un dato que lo supera se guarda como `partial`, nunca a
  medio escribir.

**Dónde corre primero: solo en `evidence collect`.** Igual que el sensor web, los datos del host
empiezan en `evidence collect`, que corre elevado. Llevarlos al servicio, bajo
`NT SERVICE\WPShield`, exige una tabla de permisos por dato con sus remedios. Eso vendrá después, en
una enmienda, cuando el recolector del servicio lea también los logs de IIS.

### 4. Nunca cambia nada

El ADR 0005 y AGENTS.md se aplican sin excepciones. Ningún dato, verbo, herramienta ni panel detiene,
arranca, borra ni reconfigura un servicio, una tarea, una cuenta, una regla del firewall, un ajuste de
IIS o un archivo. Todo lo que se vea mal viene con un remedio, que es texto impreso para que una
persona lo haga a mano. Una acción futura de cualquier tipo necesitaría su propio ADR y una
confirmación fuera del modelo (ADR 0008, sección 2).

### 5. Lo que sale del host

Los nombres de sitios, de cuentas, de servicios y de tareas, las rutas de los ejecutables y las
direcciones de origen del RDP son **detalles del host**. Una lista de ellos es un mapa del servidor
para quien la lea. Cada resultado de herramienta va al proveedor del modelo del asistente (ADR 0008,
sección 7), así que estos detalles necesitan su propio interruptor.

**Un ajuste auditado nuevo, `mcp.host_details`** (por defecto `false`, `NextStart`). Por qué no
`mcp.detailed_records`:

- Ese ajuste gobierna el **detalle de la evidencia**: intentos sueltos y los nombres de cuenta que
  probaron los atacantes. Este gobierna **el inventario del propio host**: qué corre, como quién y
  desde dónde.
- Un operador que permite el detalle de los registros para una investigación no debería exportar,
  sin darse cuenta, también el mapa del servidor.
- El ADR 0010 rechazó "una segunda definición de lo que sale del host" para el mismo contenido. Este
  es contenido distinto, así que un interruptor aparte es la forma honesta. La sección 7 del ADR 0008
  gana un párrafo que lo nombra.

**Con `mcp.host_details` en false**, las herramientas devuelven:

- recuentos, estados, veredictos y relojes ("80 de 81 grupos corren como administrador", "3 servicios
  con un binario sin firmar");
- números de puerto, protocolos y veredictos de exposición;
- el **nombre de archivo** del ejecutable de un proceso que escucha (`mysqld.exe`), sin su ruta,
  porque un veredicto de exposición no significa nada sin él;
- horas de reinicio y códigos de parada;
- el indicador `full_name_targeted` y su recuento de coincidencias, nunca los nombres.

Los nombres de sitios, cuentas, servicios y tareas, las rutas y las direcciones de origen del RDP se
sustituyen por `"withheld"`, y la respuesta dice qué ajuste los liberaría.

**Con el ajuste en true**, se devuelven. Todo valor que nombra algo se devuelve bajo `untrusted` (ADR
0008, sección 3). En un host comprometido, el atacante elige los nombres de las tareas, los nombres
para mostrar de los servicios y las rutas de los ejecutables.

La CLI y el escritorio lo muestran todo. Son superficies locales, y nada de lo que muestran sale del
host.

### 6. Superficies

**CLI:**

```text
wpshield host [health|sites|posture|ports|sessions|inventory <accounts|services|tasks>] [--live] [--json]
```

Sin argumentos imprime, en una pantalla, el resumen de todos los datos a partir de las últimas
instantáneas, cada uno con su antigüedad y su estado. `--live` lee el host directamente y no escribe
nada. Es para cuando el recolector no está corriendo, y la salida dice que es una lectura en vivo.

**Herramientas MCP.** Los esquemas estrictos del analista (ADR 0010) admiten como máximo 24
parámetros opcionales entre todas las herramientas y 16 de tipo unión, y todavía tienen que caber las
herramientas web del ADR 0011. Por eso:

- `host_health`, `iis_sites`, `iis_posture` y `listening_ports` **no tienen parámetros**;
- `rdp_sessions` tiene un único rango opcional **con nombre** (`24h` o `7d`);
- `host_inventory` tiene un enum **obligatorio**, `kind` (`accounts`, `services` o `tasks`; `all` desde el
  [ADR 0010](0010-un-analista-de-ia-opcional.md), enmienda 12). Es una herramienta en lugar de tres, y un enum obligatorio no
  gasta nada del presupuesto de opcionales;
- ninguna acepta una ruta, un nombre, un comando ni una consulta;
- no se ofrecen rangos explícitos `from`/`to`. Si alguna vez hace falta uno, la reducción del analista
  lo deja fuera, como hace hoy `ExplicitRangeTools`;
- la prueba que ya fija el presupuesto de parámetros opcionales cubre las herramientas nuevas. Hace
  fallar la compilación antes de que falle una petición en el proveedor.

Todas son de solo lectura y no destructivas, así que la guarda del analista
(`McpAnalystTools.RequireReadOnly`) las acepta sin cambios.

**El centro de mando del escritorio** es una pantalla de inicio con paneles. Cada panel muestra la
hora de lectura de su fuente y se pone gris cuando le faltan datos o están desactualizados. **El gris
nunca es verde.**

| Panel | Muestra | Fuente | Cuando no hay datos |
| --- | --- | --- | --- |
| WPShield | Recolector corriendo, cobertura de cada sensor (registro de seguridad, RDP, logs de IIS "N de M sitios leídos") y antigüedad del registro más reciente | Cobertura de la evidencia, sitios del sensor web | "El recolector no corre desde ..." en rojo; un sensor que no cubre dice por qué |
| Ataques RDP/SMB | Intentos por minuto frente a la mediana horaria de 7 días; decisiones en vigor (Monitor); la red más activa; **"los atacantes prueban los nombres completos de tus cuentas: sí (N)"** | Evidencia, `decisions`, el indicador `full_name_targeted` | Los huecos se dibujan como "sin datos", como en Ataques; el indicador muestra `unknown` si no se pudieron leer los nombres completos |
| Web | Peticiones por minuto, hallazgos de reglas, POST a login y a xmlrpc. **`WEB-OBS-001`**: rojo si es mayor que cero; verde solo si se leyeron todos los sitios durante todo el rango | Evidencia web (ADR 0011) | Con cobertura incompleta, la luz de `WEB-OBS-001` se pone gris, nunca verde |
| Salud del servidor | Tiempo encendido; **reinicios inesperados en 30 días, con sus códigos de parada**; CPU, memoria y disco, con tendencias | `host_health`, `host_health_hourly`, eventos de reinicio | Instantánea desactualizada o ilegible: gris, con antigüedad y razón |
| Postura | Primero el veredicto (enmienda 4) y después **Grupos movidos: N de M**, con barra de progreso y su historia; PHP mapeado a nivel servidor; carpetas de sitios escribibles; solapes con FTP; hora de la última instantánea de postura | `iis_posture` | "Todavía no hay instantánea de postura" en gris, con el remedio (arrancar el recolector elevado o correr `wpshield audit`) |
| Exposición | Cada escucha abierta a cualquier dirección, con su veredicto. En rojo SMB (139, 445), RPC (135), SQL Server (1433), MySQL (3306, 33060), PostgreSQL (5432), VNC (5900) y WinRM (5985, 5986) cuando están abiertos a cualquiera. Un puerto restringido a direcciones concretas no va en rojo. El remedio que se muestra es restringir la regla a las direcciones que lo necesitan, nunca ocultar el puerto | `listening_ports` | Los veredictos `unknown` se listan como desconocidos, nunca como cerrados |
| Analista | Activado o apagado; ejecuciones y tokens de entrada de hoy frente a `analyst.daily_runs` y `analyst.daily_input_tokens`; hora del último informe | Almacén del analista (ADR 0010) | Apagado se muestra como apagado, no como error |
| Salientes | — | Aplazado (sección 1.4) | Siempre "todavía no se mide: necesita un sensor propio" |

La ventana se construye **después de que este ADR se acepte y la capa de datos del host esté
fusionada**, sobre la API de lectura de esa capa. Es el mismo orden que la vista web, que esperó a su
sensor.

## Consecuencias

- **Las preguntas de los dos últimos meses tienen respuesta en una pantalla:**
  - ¿Se cayó otra vez, y con qué código?
  - ¿Cuántos grupos siguen siendo administradores?
  - ¿Qué está abierto al mundo?
  - ¿Apareció un servicio o una tarea?
- **El analista puede razonar sobre el host**, a partir de instantáneas guardadas y, por defecto, sin
  que los nombres del host salgan de él.
- **El recolector trabaja más.** Las cadencias y el presupuesto por instantánea lo mantienen acotado,
  y la primera semana lo mide.
- **El almacén crece una cantidad fija.** Las instantáneas se podan, y la salud por horas ocupa poco.
- **Un controlador de filtrado de terceros todavía puede hacer que un veredicto de exposición sea
  incorrecto.** Por eso el veredicto nombra su fuente.
- **Las conexiones salientes siguen invisibles** hasta que se escriba su ADR. El panel lo dice.

## Alternativas consideradas

- **Sysmon.** Datos excelentes, incluidas las conexiones de red por proceso. Pero instala un
  controlador de kernel y una configuración en un servidor de producción, y este host ya ha pagado
  por ese tipo de cambio. Puede volver como fuente opcional en el ADR de las conexiones salientes.
- **WMI para todo.** Una sola API, pero lenta en un host cargado, propensa a que se corrompa su
  repositorio, y es el mismo subsistema que usan los atacantes para persistir. Las API nativas de
  arriba son más rápidas y más acotadas. WMI queda como alternativa, de solo lectura, si hiciera falta.
- **Un agente de monitorización** (Zabbix, Wazuh, `windows_exporter` de Prometheus). Maduro, pero es
  otro agente con su propia escucha y su propio canal de actualizaciones en un servidor expuesto. No
  habla la evidencia de WPShield ni sus reglas de honestidad, y sus relojes estarían en una segunda
  consola. Más adelante puede llegar una exportación de las instantáneas de WPShield hacia una
  herramienta así, como un lector más.
- **Lecturas en vivo en cada petición.** Más simple, pero no hay tendencias, el escritorio se vuelve
  pesado, las superficies se contradicen, y un modelo podría hacer que se sondee el host. Rechazada
  por las razones de la sección 3.
- **Reutilizar `mcp.detailed_records`.** Rechazada en la sección 5: gobierna otro contenido.

## Decisiones al aceptarlo (2026-11-25)

Pedro Hernández aceptó este ADR con estas seis decisiones:

1. **`mcp.host_details`** es un ajuste auditado nuevo, apagado por defecto y separado de
   `mcp.detailed_records` (sección 5).
2. **Postura:** el recolector corre los chequeos del audit cada 6 horas, y un `wpshield audit` manual
   registra su resumen. Los dos escriben solo en el almacén de evidencia del propio WPShield, nunca en
   el servidor, y la última línea del audit lo dice (sección 3).
3. **La lista roja de exposición se mantiene:** SMB, RPC, SQL Server, MySQL, PostgreSQL, VNC y WinRM
   abiertos a cualquiera. Un puerto restringido a direcciones concretas no va en rojo. El remedio es
   restringir, nunca ocultar (sección 6).
4. **Cadencias y retención tal como están escritas** (sección 3).
5. **Los nombres completos de las cuentas quedan fuera** del almacén, de las herramientas MCP y del
   analista. Un indicador local, `full_name_targeted` con `matches`, registra si los atacantes los
   prueban, solo como un booleano y un recuento (sección 1.3).
6. **Los datos del host empiezan solo en `evidence collect`.** El servicio viene después, en una
   enmienda (sección 3).

## Tal como se construyó (2026-11-25)

La fase 1 (la capa de datos del host, `wpshield host` y el resumen de postura del audit) se aparta
del texto anterior en estos puntos:

- **El filtro de Microsoft es más estricto que la sección 1.3.** Un servicio o una tarea cuyo binario
  firma Microsoft sigue apareciendo si ejecuta un intérprete (`cmd.exe`, `powershell.exe`,
  `pwsh.exe`, `mshta.exe`, `wscript.exe`, `cscript.exe`, `rundll32.exe`, `regsvr32.exe`,
  `certutil.exe`, `bitsadmin.exe`, `wmic.exe`, `forfiles.exe`, `curl.exe`) o lleva una marca
  `encoded-command`, `contains-url` o `user-writable-path`: `cmd /c powershell -enc ...` también lo
  firma Microsoft. Los servicios alojados en `svchost.exe` se juzgan por su `ServiceDll`.
- **Nombres de los campos.** La instantánea de cuentas guarda el indicador como `fullNameTargeted` y
  `fullNameMatches` (todos los contenidos usan nombres en camelCase); las secciones 1.3, 5 y 6 los
  llaman `full_name_targeted` y `matches`.
- **La ventana de intentos es de 14 días con la retención por defecto, no de 30.** El indicador
  compara los nombres completos con los intentos de los últimos 30 días que aún se guardan en detalle,
  y los intentos detallados se guardan `retention.raw_days` (14 por defecto). Donde este ADR dice "los
  últimos 30 días de inicios de sesión fallidos", léase "los intentos detallados que aún se guardan,
  30 días como máximo".
- **Las listas de bloqueo casi completas no bloquean.** Una regla de bloqueo solo cuenta si sus
  direcciones remotas son `*`, `Any`, `Internet` o un rango completo literal. Una regla de bloqueo con
  una lista que cubre casi todas las direcciones se trata como si cubriera solo algunas, así que no
  vuelve `blocked` a un puerto: el veredicto se inclina a abierto, como pide la sección 1.1 ante la duda.
- **Con el dueño desconocido, una regla de bloqueo de un programa no bloquea.** Una regla que permite y está
  limitada a un programa, a un contenedor de aplicación o a un usuario se toma como aplicable a un puerto cuyo
  programa no se pudo nombrar; una que bloquea con el mismo alcance, no, así que un veredicto nunca es
  `blocked` por una regla que quizá no aplica. El programa se lee del nombre de imagen del kernel cuando el
  proceso se niega a abrirse.
- **Todavía no hay herramientas MCP, y solo `evidence collect`.** Las herramientas de los datos del
  host y el ajuste `mcp.host_details` que respetan llegan en la siguiente fase; el ajuste existe y se
  audita, pero aún no cambia nada. El recolector alojado en el servicio no toma datos del host.
- **Nivel de parches en `host_health`.** Guarda, en solo lectura, lo que Windows dice en tres lugares
  que pueden no coincidir: `CurrentBuild`, `UBR` y `DisplayVersion` de
  `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`; la ProductVersion de
  `%SystemRoot%\System32\ntoskrnl.exe` (comparada con `UBR` solo por la revisión, porque un paquete de
  habilitación sube `CurrentBuild` mientras el archivo del kernel conserva la compilación base); y, de
  `Microsoft-Windows-WindowsUpdateClient/Operational`, el evento 19 (instalación correcta) más reciente
  cuyo título contiene "Cumulative Update" (título limpio y acotado a 200 caracteres, con su fecha y
  los días transcurridos) y el número de eventos 20 (instalación fallida) de los últimos 30 días. Un
  log ilegible es `unknown`, nunca "ninguno"; "no encontrado" dice hasta cuándo llega el log. WPShield
  no tiene una fuente sin conexión de la última compilación, así que nunca califica un servidor de
  "desactualizado".
- **Las herramientas MCP ya existen (2026-11-26).** `host_health`, `iis_sites`, `iis_posture`,
  `listening_ports`, `rdp_sessions` y `host_inventory` responden desde las instantáneas mediante
  `HostFactsQueries` y respetan `mcp.host_details`, congelado al arrancar el servidor como
  `mcp.detailed_records`; aceptan exactamente los parámetros de la sección 6, así que al analista se le
  ofrecen 24 parámetros opcionales en 20 herramientas, justo los dos límites del uso estricto de
  herramientas. Como se construyó: `rdp_sessions` usa `7d` por defecto (la sección 6 nombra los dos
  rangos pero no el valor por defecto; `7d` es todo lo que guarda la instantánea); los reinicios cuentan como
  leídos solo cuando el recolector ha registrado hasta dónde leyó el log de Sistema
  (`HostFactsQueries.RestartsReadUntil`), y antes de eso el recuento es `null`, nunca 0; un remedio
  guardado, y un motivo que no es un código fijo, pueden nombrar una ruta o un sitio, así que con
  `mcp.host_details` apagado solo se devuelve el código del motivo y el remedio dice
  ``withheld (mcp.host_details); run `wpshield host` on the server to see it``, y con él encendido los dos
  vuelven como texto no confiable; el nombre de un volumen que
  es una letra de unidad se muestra, cualquier otro es una ruta y se retiene; la cuenta de un servicio o
  una tarea se clasifica (`local-system`, `local-service`, `network-service`, `virtual-account`,
  `pool-identity`, `named-account`) para que se vea el tipo mientras el nombre queda tras la compuerta;
  y el firmante de una firma siempre se devuelve, como texto no confiable. La viñeta de arriba,
  "todavía no hay herramientas MCP", valía para la fase 1.
- **Ajustes de la primera ejecución real (2026-11-26).** `wpshield host` en el servidor del incidente
  respondió casi todas las preguntas y planteó seis más, todas resueltas en solo lectura y con límites:
  - **Las reglas detrás de un puerto abierto.** Para un listener juzgado `open-to-any`, la instantánea
    guarda los nombres visibles de las reglas de entrada que permiten y admiten cualquier dirección, cinco
    como máximo, limpios y acotados a 120 caracteres; o, cuando no hace falta ninguna regla, el porqué (un
    perfil activo con el firewall apagado, o una acción de entrada por defecto que permite). Una regla
    para cualquier puerto se marca `[any port]`, y una limitada a un programa `[program rule, any port]`:
    en el servidor real una regla así para un programa de control remoto admitía cualquier dirección en su
    puerto y en un segundo puerto que el programa abría, mientras la regla de puerto que el operador había
    restringido por dirección parecía toda la historia. En el Firewall de Windows basta una regla que
    permita, así que el remedio nombra todas. `wpshield host ports` las imprime bajo cada puerto rojo, y con
    `--all` bajo todo puerto abierto a cualquiera. En MCP son detalles del servidor: `withheld` sin
    `mcp.host_details`, texto no confiable con él. El veredicto respeta ahora dos ámbitos que una regla
    leída por la interfaz COM del firewall trae: una regla de usuario (`LocalUserOwner`, las que instalan
    las apps de la tienda, cuyo programa esa interfaz no informa) y una de contenedor de aplicación
    (`LocalAppPackageId`) no admiten tráfico hacia un puerto que es del kernel (`System`), ni, la segunda,
    hacia un programa fuera de una carpeta `WindowsApps`. Un propietario que nadie pudo leer conserva todas
    las reglas: la dirección abierta.
  - **Hasta dónde llegan los logs.** `host_health` guarda, para los logs de Sistema, Seguridad y
    Aplicación, el tamaño máximo, el número de registros, la hora del registro más antiguo y el ID de evento
    y el proveedor más frecuentes entre los 5.000 registros más nuevos, con su proporción. En el servidor
    real un servicio en bucle de arranque llenó en horas el log de Sistema de 20 MB y expulsó un registro de
    pantallazo antes de que nadie lo leyera. Un log que no llega a una semana se señala, con el remedio
    manual (`wevtutil sl <log> /ms:...`). Un log ilegible (el de Seguridad, sin elevar) es desconocido, con
    un motivo fijo. El proveedor es un detalle del servidor en MCP.
  - **La alternativa del nivel de parches.** Cuando el log de Windows Update no nombra ninguna
    actualización acumulativa (lo que se instala desde un paquete o con una herramienta de gestión no
    escribe el evento 19, y eso mostró el servidor real), se lee la revisión más reciente instalada en
    `Win32_QuickFixEngineering` (su ID y su fecha, etiquetados con esa fuente); una lista ilegible es
    desconocida, nunca "ninguna". Una revisión del archivo del kernel un poco por debajo del `UBR` se
    presenta como normal, porque no toda actualización reemplaza `ntoskrnl.exe` (el servidor real: `UBR`
    5761, archivo del kernel 5756); una por encima se presenta como un hecho.
  - **Servicios atascados en un bucle de arranque.** El inventario de servicios añade `not-running`
    (configurado para arrancar automáticamente y en arranque pendiente, en pausa, o detenido tras un evento
    de fallo - 7000, 7009, 7011, 7023, 7024, 7031, 7034 - en 24 horas), `start-pending` y `flapping` (diez
    o más cambios de estado, evento 7036, en la última hora), a partir de como mucho 5.000 registros de
    Sistema de las últimas 24 horas, emparejados por nombre visible. En el servidor real cinco servicios
    seguían en arranque pendiente y escribieron 4.986 de los 5.000 registros más nuevos de Sistema.
  - **El ruido de las tareas de Microsoft.** `wpshield host inventory tasks` agrupa en una línea con su
    recuento las tareas bajo `\Microsoft\Windows\`, firmadas por Microsoft, que aparecen solo porque
    ejecutan un intérprete de scripts y no llevan más marca que `has-arguments`; `--all` las muestra.
    Se siguen leyendo y guardando con la regla más estricta de la primera viñeta: solo la vista por defecto
    las agrupa.
  - **Un nombre de programa sin carpeta se busca donde lo busca Windows.** Una acción de tarea que nombra
    `xcopy` o `sc.exe` sin carpeta se juzga para `user-writable-path` en la carpeta del sistema y luego en
    las carpetas de `PATH`, nunca en la carpeta desde la que se arrancó el recolector, que en el servidor
    real marcaba cada nombre sin carpeta. Un nombre que no se encuentra no se juzga.

## Enmienda 1: el servicio recolecta todo

El servicio de Windows y `wpshield evidence collect` elevado usan la misma fábrica en
`WPShield.Host`, con la fuente de accesos fallidos, el sensor W3C de IIS y los datos del host.
El servicio recolecta continuamente como `NT SERVICE\WPShield`. Mientras está en ejecución
es el escritor de evidencia. `Evidence:CollectorOnly` lo inicia en loopback con cero rutas de
sitios. El comando en primer plano valida los mismos lectores con el servicio detenido.

La tabla recoge lecturas **esperadas** según el código y los permisos predeterminados de Windows.
Las ACL de cada canal y archivo y las directivas del host pueden cambiar el resultado. Una
lectura denegada deja su estado, motivo y remedio. Confirma cada fila con los estados registrados
por el servicio y anota los resultados con fecha. [Permisos predeterminados de IIS](https://learn.microsoft.com/es-es/troubleshoot/developer/webapps/iis/www-administration-management/default-permissions-user-rights) · [SID conocidos de Windows](https://learn.microsoft.com/es-es/windows/win32/secauthz/well-known-sids) · [Permisos del administrador de servicios](https://learn.microsoft.com/es-es/windows/win32/services/service-security-and-access-rights) · [Permisos de sesiones de Escritorio remoto](https://learn.microsoft.com/es-es/windows/win32/termserv/terminal-services-permissions)

| Dato o sensor y acceso predeterminado del servicio | Qué habilita una concesión manual | Validación elevada |
| --- | --- | --- |
| Accesos fallidos de Seguridad 4625 — **esperado** sin acceso antes de pertenecer a Lectores del registro de eventos | La pertenencia por SID `S-1-5-32-573` permite leer Seguridad. Reinicia WPShield para cargar el grupo en el token. | Verifica eventos y acceso al canal con `evidence collect` si la directiva restringe el servicio. |
| RdpCoreTS 140 — **esperado** acceso si el canal operativo está habilitado y es legible | Lectores del registro de eventos puede ampliar el acceso según la ACL del canal. | Un canal operativo restringido puede requerir `evidence collect` elevado. |
| Sensor W3C de IIS — **esperado** acceso según los archivos de configuración y la ACL de los logs de cada sitio | La lectura de los archivos indicados **y de la carpeta que los contiene** permite descubrir los ajustes: solo con los archivos, IIS no responde (medido el 2026-12-12 en Windows Server 2022 y 2025). Una concesión separada en la carpeta W3C de un sitio permite seguir sus logs. | Los ajustes y las carpetas restringidos o redirigidos pueden requerir `evidence collect` elevado. |
| `host_health` — **esperado** acceso a tiempo de actividad, CPU, memoria, volúmenes y almacén. El alcance de los logs y los parches depende de los canales y WMI. | Lectores del registro de eventos añade el alcance de Seguridad. Leer la configuración de IIS puede identificar el volumen de sus logs. | Canales, parches por WMI y volúmenes restringidos pueden requerir `host health --live` o `evidence collect` elevado. |
| Reinicios inesperados (eventos de Sistema) — **esperado** acceso si se puede leer el canal Sistema | Lectores del registro de eventos puede habilitar la lectura si la ACL del canal lo permite. | Un canal Sistema denegado puede requerir `host health --live` o `evidence collect` elevado. |
| `iis_sites` — **esperado** acceso parcial o no disponible según los permisos de configuración y de las API de estado de IIS | Leer la configuración puede habilitar sitios, enlaces, grupos de aplicaciones y ajustes de logs. | Una instantánea completa con estados o identidades protegidas puede requerir `host sites --live` o `evidence collect` elevado. |
| `iis_posture` — **esperado** `needs-elevation` para la auditoría completa | La lectura de la configuración puede aportar evidencia parcial de postura. | La postura completa requiere `host posture --live`, `evidence collect` o `wpshield audit` elevados. |
| `listening_ports` — **esperado** acceso a las tablas. Los ejecutables propietarios, la atribución de servicios y el firewall pueden ser parciales. | Los permisos de IIS y Lectores del registro de eventos documentados no cambian los permisos de puertos ni del firewall. | Los propietarios y las reglas protegidos pueden requerir `host ports --live` o `evidence collect` elevado. |
| `rdp_sessions` — **esperado** acceso parcial si Windows limita las consultas de sesiones de otros usuarios o del canal LocalSessionManager | Lectores del registro de eventos puede habilitar el historial de accesos y reconexiones si la ACL del canal lo permite. | Enumerar todas las sesiones y consultar sus identidades puede requerir `host sessions --live` o `evidence collect` elevado. |
| `host_inventory/accounts` — **esperado** acceso parcial a cuentas locales según la directiva. La pertenencia a grupos puede quedar desconocida. | Las concesiones documentadas no cambian la enumeración de cuentas ni de grupos. | Las cuentas y los grupos restringidos pueden requerir `host inventory accounts --live` o `evidence collect` elevado. |
| `host_inventory/services` — **esperado** enumeración de servicios y acceso a los estados y entradas de registro legibles | Lectores del registro de eventos puede habilitar los eventos de Sistema que detectan bucles de arranque. | Las entradas protegidas pueden requerir `host inventory services --live` o `evidence collect` elevado. |
| `host_inventory/tasks` — **esperado** acceso únicamente a las carpetas y tareas que el servicio pueda leer | Las concesiones documentadas no cambian los permisos del Programador de tareas. | Las carpetas y definiciones protegidas pueden requerir `host inventory tasks --live` o `evidence collect` elevado. |

El instalador imprime los [permisos de lectura opcionales por SID](../despliegue.md#permisos-de-lectura-opcionales-para-iis).
El operador aplica las concesiones que elija. La evidencia web y las instantáneas del host quedan
fuera del motor de decisiones.

## Enmienda 2 - si SQL Server escribe sus inicios fallidos (2026-12-12, a petición de Pedro Hernández)

Fusionarla la acepta. Cierra el primer límite conocido de la [ADR 0009, enmienda 3](0009-decidir-que-bloquear.md): una
instancia configurada para no registrar los inicios fallidos no escribe ningún 18456, y WPShield la mostraba como una
instancia que nadie ataca.

**Un dato nuevo, `sql_login_audit`.** De cada instancia del motor de base de datos del servidor: su nombre, su auditoría de
inicios de sesión (`none`, `successful`, `failed`, `both` o `unknown`) y si su servicio está en marcha. Se lee cada 15 minutos
del registro de Windows, en sus vistas de 64 y 32 bits: `Instance Names\SQL` en `HKLM\SOFTWARE\Microsoft\Microsoft SQL Server`
y después un solo valor, `AuditLevel`, de cada instancia. No se abre ninguna conexión a SQL Server ni se lee nada más de la
instancia. Como máximo, 50 instancias. El esquema del almacén no cambia.

**Qué significa el valor.** Son dos marcas: 1 registra los inicios correctos y 2 los fallidos, así que 0 es ninguno y 3 ambos
([`AuditLevel` de SQL Server](https://learn.microsoft.com/en-us/dotnet/api/microsoft.sqlserver.management.smo.auditlevel)). En el PC donde se construyó, el valor 2 escribe el
18456 y ningún 18453 ni 18454, ni siquiera tras un inicio correcto; los otros tres valores salen de esa página y no se
midieron. **Un valor que falta, que no es un número o que está fuera de 0 a 3 es `unknown`,** nunca encendido ni apagado.

**Un solo criterio para todos los lectores** (`SqlAuditState`), para que el escritorio, la CLI y el analista no puedan
contradecirse:

| Estado | Cuándo |
| --- | --- |
| `failures-not-written` | Al menos una instancia que no consta como detenida está configurada para no escribir los fallidos. Se mantiene aunque la lectura sea vieja o parcial, con su hora |
| `failures-written` | Todas las instancias en marcha los escriben, según una lectura completa y reciente |
| `no-instance` | No hay ninguna instancia en marcha, según una lectura completa y reciente |
| `unknown` | Nunca leído, denegado, parcial o con más de tres veces su cadencia |

Solo `failures-written` y `no-instance` permiten decir que una lista vacía de inicios de SQL Server es tranquilidad. Una
instancia detenida no se juzga, porque nadie puede iniciar sesión en ella, ni tampoco un nombre que una desinstalación dejó
sin servicio.

**Junto a la cobertura, nunca dentro.** `sql-logons` dice que el registro de aplicación se leyó; esto dice que SQL Server
escribe en él. Una instantánea habla del momento en que se tomó: ningún intervalo pasado se vuelve a marcar.

**Dónde se ve.**

- **Protección:** el chip **Inicios de sesión de SQL Server** solo está en verde con una respuesta buena y reciente. Antes lo
  estaba siempre que se leía el registro, y su ayuda llamaba tranquilo a un registro vacío.
- **Ataques:** un aviso nombra las instancias que no escriben nada, con el remedio, en todos los periodos.
- **Centro de mando:** la tarjeta dice `SQL Server no escribe los fallidos` o `ajuste de SQL Server desconocido`.
- **CLI:** `wpshield host sql` (y `--live`), un aviso bajo la línea de SQL Server de `wpshield attacks` y
  `sqlServerLoginAuditing` en su JSON.
- **El log del servicio** lo dice una vez cuando cambia el número de esas instancias, en conteos.
- **El analista y MCP:** cada entrada `sql-logons` de la cobertura lleva `login_auditing`: el estado y los conteos. **El
  nombre de una instancia nunca sale,** diga lo que diga `mcp.host_details`. `address_report` también nombra esa fuente, que
  antes omitía. Una pregunta guiada, **Puntos ciegos**, pide todo esto. Ninguna herramienta nueva.

**WPShield nunca lo cambia.** El remedio es un texto para una persona: Propiedades del servidor > Seguridad, y allí la
auditoría de inicio de sesión (*Login auditing*), en SQL Server Management Studio. SQL Server no lo aplica [hasta que se reinicia](https://learn.microsoft.com/en-us/ssms/configure-login-auditing-sql-server-management-studio),
y eso desconecta a todas las aplicaciones; el remedio lo dice.

**Límites conocidos.**

- Es el ajuste **configurado**. Entre el cambio y el reinicio, SQL Server sigue haciendo lo de antes y WPShield ya lee el valor
  nuevo.
- La lectura más reciente habla por todos los periodos. Una vez corregido el ajuste, un periodo de 30 días sale como
  registrado en días en los que SQL Server no escribió nada: WPShield no los marca, así que recuerda la fecha en que lo
  corregiste.
- Una instancia arrancada con `-n` no escribe en el registro de aplicación, y un mensaje del servidor puede configurarse para
  no registrarse. Ninguna de las dos cosas se lee.
- Se **espera** que la cuenta del servicio pueda leer estas claves: en el PC donde se construyó, `BUILTIN\Users` puede.
  Confírmalo con el estado registrado, como las filas de la enmienda 1. Una clave denegada es `unknown`, y
  `wpshield host sql --live`, elevado, la lee.

## Enmienda 3 - un inicio por Escritorio remoto tras fallos (2026-12-16, a petición de Pedro Hernández)

Fusionarla la acepta. Todo inicio de sesión que WPShield registra es uno fallido, así que una contraseña adivinada se veía
como el final de un ataque: los fallos se detenían. Esto responde la pregunta que importa después, "¿entró alguno?", con
evidencia que WPShield ya guarda.

**La regla.** Un inicio o una reconexión por Escritorio remoto (LocalSessionManager 21 o 25, de la foto `rdp_sessions`)
cuya dirección falló al iniciar sesión en Windows **5 o más veces en las 24 horas anteriores** (4625 y 140, de
`auth_failures`). Quien escribe mal una contraseña falla una o dos veces. Un día y no 15 minutos: un atacante que espacia
sus intentos pasa por debajo de cualquier ventana corta, y una contraseña encontrada despacio se encuentra igual. Los
inicios de SQL Server no cuentan: entrar en SQL Server no es entrar en Windows.

**Se lee, nunca se guarda** (`LogonsAfterFailures`, en `WPShield.Evidence`). Se calcula cuando un lector pregunta, con la
foto más reciente y los fallos guardados: sin tabla, sin migración, sin evento y sin nada nuevo en el recolector. Los
inicios locales quedan fuera.

**Desconocido nunca es limpio.** Un inicio es limpio solo si los inicios fallidos se registraron durante todo el día
anterior, por todos los canales, y sus filas detalladas aún no se podaron. Una ejecución del recolector que no pudo leer
el canal de Escritorio remoto cuenta como no registrada: con NLA, ese canal guarda la dirección. Si no, es desconocido, salvo que los fallos registrados ya alcancen el
umbral, que es un mínimo y cuenta igual. "Ninguno" solo se dice con una foto actual y completa, que no esté en su límite
de 1.000 inicios y cuyos inicios se pudieron comprobar todos.

**Dónde se ve.**

- **Centro de mando:** **Inicios por Escritorio remoto tras fallos · 7 días** en la tarjeta de ataques a inicios de
  sesión. Rojo con el número, 0 solo cuando se puede decir "ninguno", y Desconocido en otro caso. Su ayuda nombra el más
  reciente.
- **CLI:** `wpshield host sessions` marca cada inicio (`AFTER 6 FAILURES`, o `failures before: not recorded`) y dice
  cuántos hubo, con el remedio; `--json` lleva `afterFailures`.
- **El analista y MCP:** `rdp_sessions` suma `after_failures` (la regla, cuántos, cuántos no se pudieron comprobar y si se
  sabe que no hay ninguno) y, en cada inicio, `failed_before` y `after_failures`. La dirección sigue oculta según
  `mcp.host_details`, y también `failed_before`, salvo en un inicio tras fallos: un conteo exacto junto a la hora de un
  inicio podría señalar la dirección en `top_sources`. El aviso del proveedor nombra los conteos que salen. La revisión diaria lo llama crítico, y la
  pregunta guiada **Salud y exposición del host** pregunta por él. Sin herramienta ni parámetro nuevos.

**El remedio es de una persona.** "¿Fue usted? Si no, cambie la contraseña de esa cuenta y revise qué cambió desde
entonces": cuentas, servicios y tareas nuevos. Nunca "bloquéela": la dirección ya entró, y bloquearla no lo deshace.

**Solo evidencia.** Nunca llega al motor de decisiones, a las propuestas ni a la lista de bloqueo web, y una prueba falla
si la nombra algún archivo que no sea uno de sus lectores.

**Límites conocidos.**

- Compara la dirección, no la cuenta: con NLA, el fallo que guarda la dirección (140) no trae el nombre de la cuenta. Así
  que un fallo desde una dirección y un inicio desde otra no se emparejan, ni se distingue una dirección compartida.
- Ve los 7 días de inicios que guarda la foto y los fallos que guarda `retention.raw_days` (14 días por defecto). Cuando
  se podan los fallos de un inicio, un inicio en rojo pasa a desconocido.
- Usa los eventos de LocalSessionManager, no un evento 4624 de tipo 10, que WPShield no guarda.

## Enmienda 4 - decide el peor hallazgo, y una foto no nombra a nadie (2026-12-23, a petición de Pedro Hernández)

**Contexto.** La tarjeta de postura tomaba su color de un solo número: la proporción de pools que ya no corren como
administrador. Con todos los pools movidos quedaba en verde, aunque la misma lectura tuviera un hallazgo crítico, como carpetas
de sitios que cualquier cuenta puede modificar. En el mismo camino había otros dos defectos. `AUDIT-006` da un hallazgo por
sitio y lleva el nombre del sitio en su ID y en su título, y la foto copiaba los dos, aunque este ADR dice que una foto guarda
ID, severidades y conteos y nunca nombres; el servidor MCP los entregaba sin mirar `mcp.host_details`. Y el historial se quedaba
con las 500 lecturas más antiguas, así que tras unos 125 días dejaba de mostrar las nuevas.

**Un solo veredicto en todas partes.** `PostureVerdict` es lo que muestran la tarjeta, `wpshield host posture` e `iis_posture`:

1. **Primero, la calidad de la lectura.** Si no hay lectura, o no está `ok`, o tiene más de tres cadencias (18 horas), o no pudo
   verlo todo, el veredicto es `unknown` con su motivo. Lo que encontró se sigue mostrando, como lo que vio entonces.
   La cuenta del servicio no es administradora, así que sus lecturas suelen quedar incompletas: responde la última completa
   durante sus 18 horas, y en todas partes se dice que una posterior no pudo verlo todo. Un `wpshield audit` de un
   administrador la renueva.
2. **Después, el peor hallazgo.** Un hallazgo crítico lo hace `critical`, diga lo que diga la barra de progreso. Un aviso, que
   incluye una cuenta o una carpeta que no se pudo comprobar, lo hace `warning`.
3. **`clear` hay que ganárselo, y significa que no hay avisos**, no que nada se pueda mejorar: PHP asignado para todo el
   servidor es información, y se sigue mostrando. Todas las comprobaciones, de `AUDIT-001` a `AUDIT-007`, tienen resultado, ninguna pasa de
   informativa y los conteos coinciden. Una comprobación sin resultado es `unknown`, nunca superada.

La tarjeta dice el veredicto con palabras antes que con su color, y conserva la barra como progreso. Junto a un conteo dice
cuántos más no se pudieron leer.

**Una foto no guarda texto del audit.** Los hallazgos se guardan como el ID de la comprobación, su severidad y un conteo, uno por
comprobación: varios `AUDIT-006` pasan a ser el número de sitios con la peor severidad. La explicación la escribe quien lee, en
su idioma. Las filas que guardó una versión anterior se limpian cada vez que se leen, porque se conservan 400 días; los nombres
siguen en el archivo hasta entonces, tras los permisos del propio almacén. `wpshield audit` sigue nombrando los sitios, en la
consola, donde una persona los necesita.

**Límites conocidos.** El veredicto cubre lo que comprueba el audit y nada más. El historial muestra las 500 lecturas más nuevas,
e `iis_posture` dice si llegó a ese límite. No dice qué cambió entre dos lecturas; eso queda para después.

## Enmienda 5 - los ajustes de Windows que deciden qué entrega un sitio (2026-12-23, a petición de Pedro Hernández)

**Contexto.** El audit medía lo que permite a un sitio comprometido llegar a los demás, y se detenía en IIS. Quedaba fuera lo que
ese mismo código encuentra cuando corre como administrador: si Windows guarda la contraseña en claro de quien inicia sesión
(WDigest), si guarda o envía formas que se descifran en minutos (hashes LM, respuestas LM y NTLMv1), si protege el proceso que
guarda las contraseñas (protección de LSA), y qué protocolos antiguos acepta todavía el servidor. El operador pidió una sola
auditoría que pasar cuando se instala un sitio, y esto es parte de la respuesta.

**Tres comprobaciones más en la misma postura.**

- `AUDIT-008`, contraseñas guardadas o enviadas en forma débil. WDigest encendido es crítico, porque los atacantes lo encienden
  tras una intrusión y cada contraseña guardada mientras está encendido ya está expuesta. Los hashes LM y las respuestas LM o
  NTLMv1 son advertencias.
- `AUDIT-009`, protocolos antiguos que acepta el servidor: el servidor SMB 1, y SSL 3.0, TLS 1.0 y TLS 1.1 del lado servidor de
  Schannel. Es una advertencia, y su remedio empieza por averiguar quién los usa todavía.
- `AUDIT-010`, la protección de LSA. Es informativa cuando está apagada: encenderla puede impedir que cargue un complemento o un
  controlador de LSA sin firmar, así que es un consejo y nunca decide el veredicto.

El veredicto necesita diez comprobaciones en lugar de siete. La postura pasa a ser IIS y los ajustes de Windows que lo rodean, y
`PostureVerdict` sigue siendo la única respuesta para ambos; la fila de la revisión diaria pasa a llamarse **Configuración de IIS y
Windows**.

**Leído del registro, juzgado por los valores por defecto documentados.** El lector abre cada clave de la vista de 64 bits solo
para leer, y un test revisa su código buscando cualquier escritura en el registro. Por defecto cualquier usuario puede leer estas
claves, así que las lecturas del propio servicio también las traen; una clave que no puede leer es desconocida. Un valor que no
está puesto se juzga por el valor por defecto de la compilación que corre, y solo donde Microsoft lo documenta: su tabla de
valores por defecto de Schannel (Protocols in TLS/SSL, marzo de 2025) cubre de Windows Server 2016 a 2025, y su página sobre la
protección de LSA dice que `RunAsPPL = 2` solo se aplica desde Windows 11 22H2 y que solo los equipos cliente con Windows 11
encienden la protección por sí mismos. Fuera de lo documentado, o cuando un valor no se puede leer, la respuesta es desconocida,
y eso es una advertencia. El registro dice lo que Windows aplica al arrancar, así que un cambio que espera un reinicio se lee como
hecho; el informe lo dice.

**Consecuencias.**

- Una lectura que guardó una versión anterior no tiene resultado para `AUDIT-008` a `AUDIT-010`, así que su veredicto es
  `unknown` hasta que un `wpshield audit` de un administrador guarde una completa. Las lecturas del servicio quedan incompletas,
  porque su cuenta no es administradora, así que no la renuevan por sí solas.
- Un Windows Server recién instalado, de 2016 a 2025, recibe una advertencia: acepta TLS 1.0 y 1.1. Es a propósito. Ningún
  navegador actual los necesita, y el remedio empieza por registrar `CRYPT_PROTOCOL` para encontrar a los clientes que sí.
- La foto conserva su forma: ID, severidades y conteos. Los valores del registro se quedan en el informe de la consola y en el
  archivo de `--output`.

**Límites conocidos.**

- Lee el registro, no el proceso LSASS en marcha ni el estado vivo de Schannel. El evento 12 de Wininit dice si LSASS corre
  protegido ahora.
- IIS puede apagar TLS 1.0 y 1.1 en un solo binding https; la comprobación lee lo que Windows permite para todos. Tampoco se lee
  qué usan las aplicaciones del propio servidor como clientes.
- `RunAsPPL = 2` cuenta desde la compilación 22621, la que nombra Microsoft; Windows Server 2025 comparte una posterior.
- SMB 1 se lee de la clave de servicio de su controlador y del valor `SMB1` del servicio servidor; `Get-SmbServerConfiguration`
  es lo que una persona comprueba a mano.

## Enmienda 6 - la auditoría vista desde un sitio, y un pool para varios sitios (2026-12-23, a petición de Pedro Hernández)

**Contexto.** El operador pidió una sola auditoría que pasar cuando se instala un sitio. La auditoría responde por todo el
servidor, y en un servidor con decenas de sitios la línea de uno nuevo se pierde entre las de los demás. Tampoco estaba en la lista
lo que un sitio nuevo hace mal más a menudo: un sitio creado dentro de un pool de aplicaciones que ya existe corre con la misma
identidad que los sitios que ya estaban allí.

**`wpshield audit --site <nombre>`.** Las mismas comprobaciones corren sobre la misma lectura y se quedan con lo que concierne a
ese sitio: el pool de su aplicación raíz, su carpeta, si PHP se ejecuta en él, cada sitio que responde a cualquier nombre de
host y contiene su carpeta (o los sitios que contiene, cuando es uno de ellos) y las carpetas FTP con las que se solapa. Los
ajustes del propio servidor se quedan, porque también se aplican al sitio: una asignación de PHP para todo el servidor y de
`AUDIT-008` a `AUDIT-010`.

- **Ninguna regla tiene una segunda copia.** `AuditRunner` recibe el sitio y estrecha lo que mira cada comprobación, así que las
  dos vistas no pueden contradecirse sobre un sitio; un test las compara sitio a sitio sobre el peor caso.
- **Lo desconocido sigue siendo desconocido.** Una aplicación raíz cuyo pool IIS no lista es una advertencia en cada
  comprobación que necesita el pool.
- **No registra nada.** Una vista desde un sitio miró una parte del servidor. Registrada como la postura, un sitio limpio haría
  que un servidor crítico se leyera como despejado, así que nunca llega al almacén, `--store` se rechaza con ella y la última
  línea del informe dice por qué. Un test la ejecuta sobre un almacén real y no encuentra ninguna lectura.
- **`wpshield setup` termina con ella**, cuando los cinco pasos se cumplen, y también en una ejecución de prueba, porque solo
  lee. Es una verificación y nunca un sexto paso: encuentre lo que encuentre, el código de salida de setup es el de los cinco
  pasos.

**`AUDIT-011`, un pool que sirve a más de un sitio.** Una advertencia, según el pool de la aplicación raíz de cada sitio. Un sitio
detenido cuenta, porque vuelve a compartir el pool cuando arranca; un sitio FTP no, porque no ejecuta código en su pool. Entra en
la postura como las demás, así que el veredicto necesita once comprobaciones, y llega al analista por `iis_posture`, la
respuesta que ya tiene.

**Consecuencias.**

- Una lectura registrada antes de esta enmienda no tiene resultado para `AUDIT-011`, así que su veredicto es `unknown` hasta
  que un `wpshield audit` de un administrador registre una completa.
- La foto conserva su forma: el conteo de `AUDIT-011` es el número de pools compartidos, nunca sus nombres.
- Al proveedor del analista no sale nada nuevo aparte de ese conteo.

**Límites conocidos.**

- Solo la aplicación raíz decide el pool de un sitio. Un sitio cuyas otras aplicaciones corren en el pool de otro sitio no se
  lee como si lo compartiera.
- La vista desde un sitio lee todo el servidor y se queda con una parte, así que tarda lo mismo que la auditoría.
- Los bindings https de un sitio, sus certificados y su WordPress siguen fuera de la auditoría; la guía los enumera.

## Cuándo revisar esta decisión

- Tras dos semanas en el servidor del incidente: la CPU y el tiempo del recolector por instantánea,
  el crecimiento del almacén, y cuántas veces se agota el presupuesto de verificación de firmas.
- Cuando se escriba el ADR del sensor de conexiones salientes: conectar aquí su panel y su
  herramienta.
- Confirmar las expectativas de acceso de la enmienda con los estados registrados por el servicio.
- Cuando exista el grupo lector dedicado del ADR 0007: reconsiderar qué datos puede leer un
  escritorio sin elevación.
