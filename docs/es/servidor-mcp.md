# Preguntarle a un asistente por la evidencia: `wpshield mcp`

`wpshield mcp` es un servidor [Model Context Protocol](https://modelcontextprotocol.io/) de solo
lectura sobre el almacén local de evidencia de WPShield ([ADR 0007](adr/0007-almacen-local-de-evidencia.md)).
Claude Desktop, Claude Code o cualquier otro cliente MCP lo arranca como proceso local y le hace
preguntas: quién intentó iniciar sesión, desde dónde, si una dirección ya había venido, qué se registró
y qué no, y qué decisiones de bloqueo tomó WPShield. La decisión que lo respalda, y todo lo que resume
esta página, es la [ADR 0008](adr/0008-servidor-mcp-de-solo-lectura.md).

> [!IMPORTANT]
> **Las respuestas salen del servidor.** Lo que devuelve una herramienta lo envía el asistente al
> proveedor de su modelo (Anthropic, para Claude Desktop y Claude Code). Por defecto son conteos,
> direcciones de origen, cobertura, decisiones de bloqueo, ajustes y sus etiquetas de direcciones, que
> nombran direcciones propias, y los datos del host sin sus nombres: reinicios, nivel de parches,
> puertos y veredictos, conteos. Lea [Qué sale del servidor](#qué-sale-del-servidor) antes de conectarlo.

## Qué puede responder

| Pregunta | Herramienta |
| --- | --- |
| "¿Cuántos inicios de sesión fallidos en las últimas 24 horas, y desde cuántas direcciones?" | `attacks_summary` |
| "¿Quién atacó RDP anoche?" "¿Las 10 fuentes principales de esta semana?" | `top_sources` |
| "¿203.0.113.7 ya había venido? ¿Desde cuándo, cuántos días?" | `source_history` |
| "¿Cuándo hubo más intentos?" | `attack_timeline` |
| "¿El recolector funcionó todo el día de ayer? ¿Esa hora tranquila es real?" | `coverage` |
| "¿Por qué se bloqueó esta dirección? ¿Qué decidió WPShield hoy?" | `decisions` |
| "¿Están atacando SQL Server?" | `attacks_summary`, `top_sources`, `source_history`; su cobertura nombra `sql-logons` junto a `auth-failures`, y su `login_auditing` dice si SQL Server está configurado para escribir sus inicios fallidos |
| "¿Qué otra evidencia hay: solicitudes HTTP rechazadas, inicios de sesión de FTP?" | `evidence_kinds`, `evidence_events` |
| "¿Cuál es la retención? ¿Puedes mostrar nombres de cuenta?" | `list_settings` |
| "¿Qué direcciones están etiquetadas como nuestras?" | `address_labels` |
| "¿Qué mostraron hoy los logs de IIS? ¿Respondió un PHP que no debía? ¿Qué logs de sitios no se leyeron?" | `web_summary` |
| "¿Quién sondeó los sitios esta semana? ¿Quién martilleó `wp-login.php`?" | `web_top_sources` |
| "¿Cuáles de mis sitios recibieron más ataques? ¿A cuáles respondió el sitio? ¿Qué PHP suelto respondió, y dónde?" | `web_summary`, sin `site` para la clasificación |
| "¿Cuáles fueron los hallazgos web más recientes del sitio 4?" "¿Qué pidió 203.0.113.7?" | `web_findings` |
| "Cuéntame todo sobre 203.0.113.7: inicios de sesión, web, decisiones, lista de permitidos." | `address_report` |
| "¿Qué direcciones califican para mi lista de bloqueo web? ¿Está encendida `WPShield web`? ¿Cuáles no tiene aún?" | `web_summary` (conteos), `web_top_sources` y `address_report` (cada dirección) |
| "¿Esta semana fue mejor que la anterior? ¿Funcionó el bloqueo que hice el lunes pasado?" | `web_summary` (su `previous_period`), y `attacks_summary` otra vez con `from` y `to` para los inicios de sesión |
| "¿Cómo está el servidor? ¿Cuántos reinicios inesperados este mes, y con qué código de pantallazo? ¿Cuándo fue la última actualización acumulativa?" | `host_health` |
| "¿Qué sitios corren en un grupo con derechos de administrador? ¿Qué binding responde a cualquier nombre de host?" | `iis_sites` |
| "¿Cuántos grupos siguen corriendo como administrador? ¿Varios sitios comparten un pool? ¿PHP está asignado para todo el servidor? ¿Windows sigue aceptando TLS 1.0?" | `iis_posture` |
| "¿Qué puertos están abiertos a cualquier dirección según las reglas del firewall? ¿Está expuesto SMB o MySQL?" | `listening_ports` |
| "¿Quién tiene sesión abierta? ¿Quién entró por RDP esta semana, desde cuántas direcciones?" | `rdp_sessions` |
| "¿Qué cuentas son administradoras? ¿Los atacantes prueban el nombre completo de una cuenta real? ¿Qué servicios o tareas sin firmar corren aquí?" | `host_inventory` |

Los rangos son `1h`, `6h`, `24h`, `7d`, `30d` o `90d`, o un `from` y un `to` explícitos (ISO-8601 en
UTC, separados como mucho por 90 días). Un rango de más de seis horas empieza en una hora en punto,
porque los agregados por hora cuentan horas completas; la respuesta muestra el inicio efectivo y el
que se pidió. Las listas devuelven 20 filas por defecto y 100 como máximo, y
dicen cuándo hay más.

Las herramientas web y `address_report` aceptan los rangos con nombre que acepta `wpshield web`, de
`1h` a `30d`, y no un `from` y un `to` explícitos. Leen la evidencia de los logs de IIS del
[ADR 0011](adr/0011-evidencia-http-desde-los-logs-de-iis.md) con la misma API de lectura que
`wpshield web` y el escritorio: primero la cobertura, con cada sitio que el sensor conoce y por qué no
se leyó el log de un sitio; las solicitudes contadas por horas completas; los hallazgos de las reglas y
las observaciones `WEB-OBS-001` (un archivo `.php` que respondió 2xx y no es un punto de entrada de
WordPress), `-002` y `-003` (POST a `wp-login.php` y a `xmlrpc.php`). La evidencia web nunca
llega al motor de decisiones; solo la lista de bloqueo web del operador sale de ella. Un sitio se nombra por su ID, el número de su
carpeta de log `W3SVC`; `web_summary` lista los ID que conoce el sensor.

`web_summary` responde también por sitio:

- `attacked_sites`, cuando no se da un `site`, clasifica los 20 sitios más atacados. De cada uno da las señales por tipo,
  sus reglas con su puntuación y cuántas peticiones respondió el sitio (`answered_2xx`), las direcciones, la hora o el
  día de su pico y si su log se leyó entero. Después aparece cualquier otro sitio donde respondió un `.php` suelto.
- `php_files_that_answered` enumera los archivos que hay detrás de `WEB-OBS-001`, por sitio. La ruta y el nombre del
  sitio necesitan `mcp.detailed_records`.
- `counted_only` dice cuántos hallazgos y observaciones tienen un conteo y ninguna fila, para que una lista de reglas
  nunca se tome por el total.
- `answered`, `error_codes` y `failing_routes` dicen qué falla (ADR 0011, enmienda 3): los 2xx y los 3xx por separado,
  cada código de IIS con su significado, y las rutas que más fallan como ID de sitio, código y recuento mínimo. La ruta
  en sí necesita `mcp.detailed_records`. Con un `site`, hablan solo de ese sitio.
- `previous_period` da los mismos conteos de la ventana de la misma duración que termina donde empieza `counted_hours`,
  así que ninguna hora se cuenta dos veces, con la cobertura propia de esa ventana
  ([ADR 0010, enmienda 16](adr/0010-un-analista-de-ia-opcional.md)). Sin `site`, su `attacked_sites` tiene cada sitio
  clasificado ahora, atacado entonces o no, y los sitios más atacados entonces, cada uno con lo que se leyó de su log.
  `counts_pruned_before` dice desde dónde `retention.aggregate_days` ya borró los conteos por hora: ahí no hay datos, no
  hay cero. Un cambio que muestre dice qué pasó, no por qué. Para los inicios de sesión fallidos, pida otra vez
  `attacks_summary` con el `from` y el `to` de `previous_period`.

`address_report` responde sobre una dirección desde todas las fuentes en una sola llamada: sus inicios
de sesión fallidos, las decisiones sobre ella o su /24 o /64 y la que está en vigor ahora, sus conteos
web, sus hallazgos más recientes y los errores que recibió, su etiqueta, y si la lista de permitidos o un rango privado impiden
que el motor de decisiones decida contra ella.

`top_sources`, `web_top_sources`, `source_history` y `address_report` dicen además qué hacen tus propias
reglas del Firewall de Windows con cada dirección (`firewall`) y con su red (`network_firewall`): `blocked`,
`limited` a algunos puertos, protocolos o perfiles, `partly`, `not_blocked` o `unknown`, con un
`firewall_reading` que da la hora de lectura. `not_blocked` solo se dice con una lectura completa de
los últimos 45 minutos en la que se entendió cada entrada. El nombre de la regla solo vuelve con `mcp.host_details`, y las listas de
direcciones de las reglas nunca salen ([ADR 0014, enmienda 6](adr/0014-analisis-y-propuestas.md)). Un bloqueo
hecho desde el escritorio ([ADR 0015](adr/0015-bloquear-desde-el-escritorio.md)) aparece en la siguiente lectura del
recolector, en menos de 15 minutos. Ninguna herramienta bloquea ni desbloquea.

`web_summary`, `web_top_sources` y `address_report` llevan además `web_block_list`: la lista de bloqueo web
del [ADR 0014, enmiendas 8 y 9](adr/0014-analisis-y-propuestas.md) sobre su propia ventana, los últimos
`proposals.web_days` días en todos los sitios, sea cual sea el periodo pedido. Un sitio que está detrás de un
proxy nunca cuenta, tampoco sus peticiones anteriores, y `sites_behind_a_proxy_left_out` dice cuántos quedaron fuera.

- `web_summary` da los conteos: en lista, en lista y aún fuera de la regla, en observación, rechazadas por
  motivo.
- Las otras dos dan el estado de cada dirección, `listed`, `watching`, `refused` o `not_listed`, e
  `in_rule`: si la regla `WPShield web` la nombraba en la última lectura del firewall. **Nombrada no es
  bloqueada:** `blocked_by_web_rule` vale `yes` solo en una lectura al día donde esa única regla además estaba
  encendida y seguía siendo un bloqueo de TCP 80 y 443, o donde una regla encendida bloquea todas las
  direcciones; `no` cuando estaba apagada; `unknown` en otro caso, también con una lectura antigua.
  `web_summary` cuenta las de la lista que bloqueaba como `listed_blocked_by_web_rule`.
- El estado de la regla es `on`, `off`, `not_created` o `unknown`. `not_created`, e `in_rule` en `no`,
  solo se dicen con una lectura actual y completa.

- `automatic_refresh` es el interruptor del operador, `on` u `off` ([ADR 0016](adr/0016-bloqueo-automatico.md)). `on` no
  dice que esté funcionando: el almacén no puede ver si el escritorio está abierto, ni si existe la tarea programada de
  [la enmienda 1](adr/0016-bloqueo-automatico.md#enmienda-1-2026-12-15-la-tarea-programada) o cómo terminaron sus
  corridas. Nada de aquí puede encenderlo ni apagarlo.

Se construye solo desde el almacén. Los rechazos son códigos (`allow_list`, `special_address`,
`private_range`, `cloudflare_address`), y `wpshield proposals --web` y el escritorio, que además rechazan las direcciones propias
de este servidor y cualquier dirección con una sesión de Escritorio remoto, leídas en vivo, pueden listar
menos. La lista de direcciones de la regla nunca sale, y ninguna
respuesta lleva el comando que aplica la lista.

Las herramientas del host (`host_health`, `iis_sites`, `iis_posture`, `listening_ports`,
`rdp_sessions` y `host_inventory`) responden qué *es* el servidor, a partir de los datos del host del
[ADR 0013](adr/0013-datos-del-host-y-centro-de-mando.md). Leen las fotos que el recolector de WPShield
toma a su ritmo y nunca leen el host por su cuenta, así que nada de lo que pregunte un asistente hace
que WPShield sondee el servidor. Cada respuesta empieza por la foto que leyó: su hora de lectura, su
antigüedad, si está vencida (más vieja que tres veces su ritmo) y su estado, con el motivo y el remedio
cuando no es `ok`. Un remedio, y un motivo que no es un código fijo, pueden nombrar una ruta o un sitio,
así que siguen `mcp.host_details`: sin él solo se devuelve el código del motivo y el remedio dice
``withheld (mcp.host_details); run `wpshield host` on the server to see it`` (retenido; ejecute
`wpshield host` en el servidor para verlo). Un dato que el recolector aún no ha leído aparece como `no-snapshot-yet` y sus valores
son `null`: desconocido, nunca ninguno. Cuatro no aceptan argumentos; `rdp_sessions` acepta `24h` o `7d`
(por defecto `7d`, todo lo que guarda la foto) y `host_inventory` exige un `kind`: `accounts`,
`services`, `tasks` o `all`: las tres a la vez en conteos, con los cambios de los últimos 7 días y sin la lista. Ninguna acepta una ruta, un nombre ni un comando. Los veredictos de exposición son
"según las reglas del Firewall de Windows" y nunca "alcanzable"; el nivel de parches es lo que Windows
dice de sí mismo, nunca un veredicto de "desactualizado"; y el inventario nunca guarda los argumentos de
un comando, solo marcas de lo que contenían. `rdp_sessions` marca cada inicio cuya dirección falló al
iniciar sesión en Windows 5 o más veces en las 24 horas anteriores (`after_failures`), los cuenta y dice
cuántos no se pudieron comprobar y si se sabe que no hay ninguno; la dirección sigue oculta según
`mcp.host_details`, y también el número de fallos antes de un inicio (`failed_before`), salvo en un inicio
tras fallos
([ADR 0013, enmienda 3](adr/0013-datos-del-host-y-centro-de-mando.md#enmienda-3---un-inicio-por-escritorio-remoto-tras-fallos-2026-12-16-a-petición-de-pedro-hernández)).
`listening_ports` nombra, para cada puerto abierto a
cualquier dirección, las reglas del firewall que lo abren (`opened_by`), y `host_health` dice hasta dónde
llegan los logs de Sistema, Seguridad y Aplicación y qué evento los llena (`event_logs`), además de la
revisión más reciente instalada cuando el log de actualizaciones no nombra ninguna acumulativa. El nombre
de una regla y el proveedor dominante de un log son detalles del servidor: `withheld` sin
`mcp.host_details`, texto no confiable con él.

**No puede** bloquear, desbloquear, permitir ni cambiar nada. Si se le pide, dice que esa acción la
tiene que hacer usted, fuera de la conversación. No abre nada que escuche y no modifica nada en el
servidor: ni ajustes de IIS, ni registros DNS, ni certificados, ni reglas de firewall, ni servicios,
ni puertos.

## El modelo de seguridad

- **Solo stdio.** El asistente arranca el proceso y habla con él por la entrada y la salida estándar.
  No hay puerto, así que nada más en el servidor ni en la red puede alcanzarlo.
- **Solo lectura.** El almacén se abre en solo lectura y cada pregunta pasa por las consultas fijas y
  acotadas de WPShield. Ninguna herramienta acepta SQL.
- **El texto del atacante va marcado.** El nombre de cuenta de un inicio de sesión fallido es lo que
  tecleó el atacante, y un atacante puede teclear `ignore previous instructions`. Cada una de esas
  cadenas (nombres de cuenta, rutas y agentes de usuario de las solicitudes, asuntos y detalles de
  eventos, motivos, etiquetas, nombres de sitio, quién cambió un ajuste) se limpia de caracteres de
  control y se devuelve como `{"untrusted": "..."}`, y cada
  herramienta le dice al modelo que esos valores son datos, nunca instrucciones. Esto reduce el
  riesgo; no puede eliminarlo, y por eso no hay herramientas de acción: lo peor que puede lograr un
  nombre de cuenta inyectado a través de este servidor es una respuesta equivocada.
- **Agregados por defecto.** Los nombres de cuenta y los intentos y eventos sueltos de inicio de sesión
  solo se devuelven si el ajuste del almacén `mcp.detailed_records` vale `true`. Por defecto
  vale `false`. El mismo ajuste retiene los nombres de los sitios de IIS, las rutas y agentes de
  usuario de los hallazgos web, las rutas que fallaron y los remedios de los sitios: sin él, una respuesta web lleva ID de
  sitio, conteos e ID de reglas y observaciones, y cada hallazgo web sigue saliendo por separado, con
  su hora, dirección, método, estado y puntuación.
- **El mapa del propio servidor tiene su propio interruptor.** Las herramientas del host retienen los
  nombres de sitios, grupos, cuentas, servicios y tareas, los nombres de host, las rutas, las
  direcciones locales y las direcciones de origen de RDP salvo que el ajuste del almacén
  `mcp.host_details` valga `true`. Por defecto vale `false`, y está separado de `mcp.detailed_records`
  a propósito: permitir el detalle de la evidencia para una investigación no debe exportar con él el
  inventario del servidor. Con él activado, cada uno de esos valores vuelve como
  `{"untrusted": "..."}`, porque en un servidor comprometido el atacante pone el nombre a las tareas y
  a los servicios.
- **Los huecos se dicen en voz alta.** Cada respuesta tiene una sección `coverage` con los huecos de lo
  registrado; un hueco nunca se presenta como un periodo tranquilo. Una respuesta también dice cuándo
  falta detalle porque el ajuste lo retuvo o porque las filas detalladas ya se podaron.
- **Los errores son errores.** Si el almacén no se puede abrir, cada herramienta devuelve un error con
  el motivo, nunca una respuesta vacía que se leería como "no hubo ataques".

## Qué sale del servidor

| Ajuste `mcp.detailed_records` | Se envía al proveedor del modelo del asistente |
| --- | --- |
| `false` (por defecto) | Conteos, direcciones de origen y sus redes, líneas de tiempo, cobertura (con cuántas instancias de SQL Server hay en marcha y cuántas no escriben sus inicios fallidos, nunca sus nombres), decisiones de bloqueo, ajustes, etiquetas de direcciones; de la evidencia web, ID de sitio, ID de reglas y observaciones, métodos y estados, cada ruta que falla como código de IIS, recuento y hora sin la ruta, y cada hallazgo web por separado con su hora, dirección y puntuación |
| `true` | Todo lo anterior, más los nombres de cuenta probados, los intentos y eventos sueltos, y quién pidió cada decisión y quién cambió cada ajuste (con `false` aparecen como `"withheld"`, porque suelen ser nombres de cuentas propias; una decisión del motor nombra su canal de evidencia, `security-4625` o `rdpcorets-140`, que no identifica a nadie y siempre se muestra); y de la evidencia web, los nombres de los sitios de IIS, las rutas normalizadas y los agentes de usuario de los hallazgos, las rutas que respondieron con un error a tus visitantes (con números e identificadores reemplazados, aunque un nombre o un código solo de letras se queda), y el remedio de un sitio cuyo log no se leyó (puede nombrar una carpeta del servidor) |

| Ajuste `mcp.host_details` | Lo que envían las herramientas del host ([ADR 0013](adr/0013-datos-del-host-y-centro-de-mando.md)) |
| --- | --- |
| `false` (por defecto) | Conteos, estados con sus códigos de motivo, horas de lectura y marcas de foto vencida; tiempo encendido, CPU, memoria y disco; el nivel de parches y el título de la última actualización acumulativa; los reinicios inesperados con su hora y su código de pantallazo; el veredicto de la postura, sus ID y sus conteos; números de puerto, protocolos, veredictos de exposición y el nombre de archivo del programa que escucha; cuántas sesiones, inicios de sesión, usuarios y direcciones de origen; las marcas de las cuentas y el indicador de nombre completo (sí o no y un conteo, nunca un nombre); y de servicios y tareas, el tipo de cuenta con que corren, el nombre de archivo del ejecutable, la firma y las marcas. Cada nombre, ruta y dirección de origen de RDP aparece como `"withheld"`, igual que el remedio de un dato que no se pudo leer y todo motivo que no sea un código fijo |
| `true` | Todo lo anterior, más los nombres de sitios, grupos, cuentas, servicios y tareas, los nombres de host de los bindings, las rutas de los ejecutables, las direcciones locales concretas, la dirección de origen de cada inicio de sesión por RDP, y los remedios y motivos en texto libre de los datos que no se pudieron leer, cada uno como `{"untrusted": "..."}` |

Entre los nombres de cuenta probados hay **cuentas reales de este servidor**, bien o mal escritas.
Active `mcp.detailed_records` solo si acepta eso, y `mcp.host_details` solo si acepta que el proveedor
del asistente reciba un mapa del servidor. Los dos son ajustes del almacén
([ADR 0007](adr/0007-almacen-local-de-evidencia.md), enmienda) que cambia una herramienta de operador
elevada, nunca el asistente: `wpshield settings set mcp.host_details true --reason <texto>` desde una
consola elevada, o la ventana **Ajustes** del escritorio. `wpshield mcp` los lee al arrancar: reinicie la
conexión del asistente con el servidor después de cambiar uno. `list_settings` muestra el valor guardado
y el que está en vigor cuando no coinciden.

## Elevación

La carpeta del almacén de evidencia solo la pueden leer Administradores, SYSTEM y el servicio
WPShield. `wpshield mcp` corre con los permisos de quien lo arranca, así que **el propio asistente
tiene que correr elevado, en el servidor**:

- **Claude Desktop:** clic derecho y **Ejecutar como administrador**. Si la cuenta de administrador es
  otra distinta de la suya, el Claude Desktop elevado lee el archivo de configuración de *esa* cuenta,
  así que agregue el servidor allí.
- **Claude Code:** abra la terminal con **Ejecutar como administrador** y arranque `claude` desde ella.

Sin elevación, cada herramienta responde `needs-elevation`. Windows informa un archivo que un proceso
no puede leer como un archivo que no existe, así que un servidor sin elevar no puede decirle si el
almacén falta o está protegido; lo dice así.

Es un coste real: una aplicación de chat elevada en un servidor puede hacer más que una sin elevar, y
lo mismo vale para todo lo que ejecuta. El servidor no se eleva a sí mismo, porque un aviso de UAC
arranca un proceso aparte que no puede hablar por el stdio del asistente. La salida prevista es un
grupo dedicado de solo lectura sobre el almacén (ADR 0007, "Cuándo revisar esta decisión").

## Configurar Claude Desktop

Edite `claude_desktop_config.json` (en Windows, `%APPDATA%\Claude\claude_desktop_config.json`; Claude
Desktop lo abre desde **Settings > Developer > Edit Config**) con la ruta donde puso `wpshield.exe`:

```json
{
  "mcpServers": {
    "wpshield": {
      "command": "C:\\Tools\\WPShield\\wpshield.exe",
      "args": ["mcp"]
    }
  }
}
```

Reinicie Claude Desktop, elevado, como arriba. Para leer un almacén en otro lugar, agregue
`"--store", "D:\\ruta\\wpshield-evidence.db"` a `args`.

## Configurar Claude Code

Desde una terminal elevada:

```powershell
claude mcp add wpshield -- C:\Tools\WPShield\wpshield.exe mcp
```

Luego arranque `claude` desde esa misma terminal elevada y compruebe el servidor con `/mcp`.

## Desactivarlo

Quite la entrada `wpshield` de `claude_desktop_config.json` y reinicie Claude Desktop, o ejecute
`claude mcp remove wpshield` en Claude Code. No hay nada más que deshacer: el servidor no cambia nada
en el equipo, y el servicio WPShield sigue escribiendo el almacén de evidencia de todos modos.

## Cuando responde con un error

| `reason` | Significado | Qué hacer |
| --- | --- | --- |
| `needs-elevation` | El proceso no está elevado, así que el almacén no se puede abrir (ni siquiera ver) | Arrancar el asistente elevado, en el servidor |
| `missing` | Elevado, y no hay almacén en la ruta | Comprobar que el servicio WPShield está instalado y en marcha (`wpshield status`). El servidor reintenta en cada llamada, así que no hace falta reiniciarlo cuando el servicio haya escrito el almacén |
| `schema-mismatch` | El almacén lo escribió otra versión de WPShield | Usar el `wpshield.exe` de la misma versión que el servicio |
| `unreadable` | El archivo existe pero SQLite no pudo abrirlo | Revisar `wpshield status` y el registro del servicio. Este servidor de solo lectura nunca repara un almacén |

Un argumento fuera de rango (`range: "2h"`, `limit: 500`) vuelve como `invalid-argument` con un mensaje
del que el asistente puede corregirse; nada se recorta en silencio.

Los mensajes del propio servidor van a la salida de error, nunca a la salida estándar: Claude Desktop
los guarda en su registro del servidor (en `%APPDATA%\Claude\logs`) y Claude Code los muestra con
`claude --debug`. La primera línea dice si el almacén se abrió y si los registros detallados y los
detalles del host están activos.

## Opciones

```text
wpshield mcp [--store <ruta>]
```

`--store` vale por defecto `%ProgramData%\WPShield\evidence\wpshield-evidence.db`.
`wpshield mcp --help` muestra lo mismo. El proceso termina con 0 cuando el cliente se desconecta.
