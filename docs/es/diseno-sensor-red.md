# WPShield.NetworkSensor — Diseño (Español)

WPShield.NetworkSensor es un **componente separado, opcional y exclusivo de Windows** que captura
metadatos de red en los puertos que el operador nombre (por ejemplo `80` y `443`) para que el
operador pueda ver qué tráfico llega al host. **No es** el gateway HTTP, **no está** en el camino
de las solicitudes y **nunca** modifica IIS.

## Monitor de escritorio

Desde la raíz del repositorio, en Windows con el SDK de .NET 10 y el entorno de ejecución de escritorio, ejecute:

```powershell
dotnet run --project src/WPShield.Desktop -c Release -- --es
```

Seleccione TCP o UDP en la barra lateral o busque por dirección, puerto exacto, PID, nombre del
proceso o nombre convencional del puerto. Las tarjetas muestran la hora de lectura, la cobertura y
los recuentos de IPv4 e IPv6. La columna de propietario muestra el proceso y su PID, por ejemplo
`sqlservr · 4120`. En cada actualización se consultan hasta 4096 PID distintos entre TCP y UDP.
El nombre aparece en la columna y en la búsqueda solo si el proceso se inició antes de la
lectura del propietario de esa fila. Si Windows reutilizó el PID y el proceso es posterior, o
si las horas coinciden, la fila conserva el PID observado e indica el motivo. La vista distingue
un proceso que no pudo leer de un PID que quedó fuera del límite de consultas. Al pasar el puntero
sobre la columna se muestra la hora de la lectura. Pulse **Actualizar** o active **Cada 5 s**. Al
cerrar la ventana termina la consulta periódica. La vista lee las tablas locales en memoria y
funciona sin Npcap, sin permisos de administrador y sin servidor HTTP.
Use `--en` para abrir la ventana en inglés.

Los nombres que vienen de Windows (adaptadores, dispositivos de captura, procesos) se muestran con
los caracteres de control y de formato bidireccional sustituidos por `�`, y se conservan las letras
acentuadas. Si una lectura falla de forma inesperada, la ventana muestra un aviso y sigue abierta.

**En un servidor sin el SDK de .NET,** genere una copia autocontenida en una máquina de desarrollo y
lleve la carpeta; no se instala nada en el servidor:

```powershell
dotnet publish src/WPShield.Desktop -c Release -r win-x64 --self-contained true -o artifacts\wpshield-desktop
```

Ejecute `WPShield.Desktop.exe` desde esa carpeta en la sesión de escritorio del servidor (Windows
Server con Experiencia de escritorio). Solo **Tráfico por puertos** necesita Npcap y permisos de
administrador.

### Ataques

Abra **Ataques** para ver quién intenta entrar en este servidor y falla. La vista lee las últimas 24
horas de inicios de sesión fallidos y luego sigue los nuevos en vivo:

- **4625 del registro de seguridad**, para cualquier tipo de inicio. Escritorio remoto con NLA y SMB
  fallan como tipo 3, Escritorio remoto sin NLA como tipo 10 y la autenticación básica de IIS como
  tipo 8.
- **RdpCoreTS 140** (`Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational`). Con NLA,
  Windows suele escribir el 4625 sin la dirección del cliente; el registro propio de Escritorio remoto
  sí la trae. Un 4625 y un 140 del mismo intento, con menos de dos segundos de diferencia, se cuentan
  una vez: se conserva el que tiene dirección y, si ambos la tienen, el 4625, porque indica la cuenta, marcado como
  Escritorio remoto.
- **SQL Server 18456** (Registros de Windows → Aplicación), de cada instancia del motor de base de
  datos del servidor: inicios de sesión fallidos de SQL Server que llegaron por la red. Nunca se
  emparejan con un registro de Windows, y su **Tipo** dice `SQL`. Una línea bajo las tarjetas
  avisa cuando no se pudo leer el registro de aplicación o no llega atrás todo el periodo
  ([ADR 0009, enmienda 3](adr/0009-decidir-que-bloquear.md)).

La columna **Tipo** dice qué se atacó:

| Tipo | Qué significa |
| --- | --- |
| `RDP` | Escritorio remoto, confirmado: su propio registro (140) coincide con el intento, o Windows dio el tipo de inicio 10 |
| `SQL` | Un inicio de sesión de SQL Server |
| `RDP o SMB` | Tipo de inicio 3 sin un registro que los distinga. Escritorio remoto con NLA y SMB fallan ambos como tipo 3. Junto a un `RDP` confirmado se lee `red` |
| `IIS básica`, `Local`, `Tipo N` | Tipos de inicio 8 y 2, y cualquier otro |

Las tarjetas muestran los intentos fallidos, las direcciones de origen distintas, la proporción de
intentos a nombres de cuenta que no existen (adivinan nombres; no es un usuario conocido
equivocándose) y la última hora. La línea de tiempo separa en cada intervalo las cuentas inexistentes
del resto, para 1 hora, 6 horas o 24 horas. Elija un origen para abrir su panel: las cuentas que
probó, sus intentos en el tiempo, otras direcciones que atacan desde la misma red /24 (IPv4) o /64
(IPv6) y sus últimos intentos. **Esc** o **✕** lo cierran. La búsqueda acepta una dirección, una red
como `203.0.113.0/24`, una cuenta o una etiqueta.

**7 d y 30 d** leen el almacén de evidencia del servicio WPShield
([ADR 0007](adr/0007-almacen-local-de-evidencia.md)) en lugar del registro de seguridad, que en un
servidor con mucho tráfico rara vez llega a una semana atrás. La línea de tiempo de 7 días tiene una
barra por hora y la de 30 días una por día; ambas empiezan en una hora o un día UTC completos, para
que los totales por hora cuadren exactamente. El almacén responde con recuentos por origen, así que
la tabla muestra `—` en las cuentas y los tipos de inicio de cada fila; el panel de un origen le pide
al almacén sus cuentas y sus últimos intentos, e indica cuándo lo vio WPShield por primera vez.
Donde el almacén solo conserva agregados por hora (por defecto, lo que tiene más de 14 días), el
panel dice que los nombres de cuenta y los intentos individuales ya no se guardan para ese periodo,
y el número de cuentas es `—`, no 0. Los intervalos que el servicio no registró se dibujan en gris,
como el tiempo no leído en los rangos cortos. 1 h, 6 h y 24 h siguen leyendo directamente el
registro de seguridad, y la actualización en vivo continúa sea cual sea el rango. La vista se abre
con el rango del ajuste `attacks.default_range`.

El almacén solo existe una vez instalado el servicio WPShield, y abrirlo requiere permisos de
administrador. Si no se puede abrir, **7 d** y **30 d** quedan deshabilitados y su información
emergente explica por qué; los rangos cortos funcionan como antes.

**Etiquetas.** El ajuste `labels.addresses` pone nombre a direcciones y redes conocidas: su oficina,
su propia conexión, una red de escaneo que ya denunció. La etiqueta aparece junto a la dirección que
coincide en la tabla, en el panel y entre las vecinas, en todos los rangos. Una dirección exacta gana
a una red, y un prefijo más largo a uno más corto. Las etiquetas se definen desde el panel de un
origen (**Etiquetar…**, más abajo), en la [ventana de ajustes](#ventana-de-ajustes) o con
[`wpshield settings`](#historial-de-ataques-desde-la-línea-de-comandos). **Una etiqueta describe
una dirección; nunca la permite ni la bloquea.**

**Decisiones.** Si el almacén se puede leer, la columna **Decisión** marca cada origen con la
[decisión](#decisiones-monitor) vigente sobre él o sobre su /24 o /64: **bloquearía** o **protegida**.
Lo hace en todos los rangos, también en los cortos. La celda queda vacía si no hay nada vigente, y
muestra `—` si no se pudo leer el almacén: nadie pudo mirar, que no es lo mismo que no haber
decisión. El pie dice cuál de los casos es: cuántas decisiones hay vigentes y cuándo se leyeron, que el
motor nunca se ejecutó, o que el servicio no está registrando, y entonces no hay nada vigente. Las
decisiones se leen con cada carga o con **Actualizar** mientras las filas se actualizan en vivo, así
que cada marca se compara con su vencimiento al dibujarla. El panel de un origen
enumera las decisiones sobre él y sobre su red de los últimos 30 días, con la regla, el vencimiento
y el motivo que escribió el motor. **Solo Monitor: no se bloquea nada.** La vista nunca dice
"bloqueada".

**Etiquetar y Permitir.** El panel de un origen permite actuar sobre la dirección donde se ve:

- **Etiquetar…** abre bajo la dirección un editor con la etiqueta (de 1 a 64 caracteres) y un motivo.
  Asigna o reemplaza la entrada de esa dirección exacta en `labels.addresses`; la etiqueta que la
  dirección muestra por una entrada de red queda como está.
- **Permitir…** añade la dirección exacta a `defense.allow`, con un motivo, tras una confirmación que
  dice lo que se cede: **el motor de decisiones nunca decidirá contra esta dirección**, y como una
  decisión sobre una red se detiene cuando cualquier dirección de ella está protegida, tampoco se
  decide sobre su /24 o /64 (`HOST-AUTH-003`). Si la dirección probó cuentas que no existen en el
  rango mostrado, o hay una decisión **bloquearía** vigente sobre ella o su red, un aviso da antes esos
  recuentos. Nunca se ofrece su red: para permitir una red, use la ventana de ajustes. Si la lista ya
  cubre la dirección, lo dice en lugar de añadirla.

Ambas escriben como la ventana de ajustes: solo con elevación, abriendo el almacén para ese único
cambio, contra el valor leído al abrir el editor, comprobado por el catálogo y registrado con su
usuario de Windows y el motivo. Un valor cambiado en otro lugar entretanto no se sobrescribe: el editor
dice quién lo cambió, lo vuelve a leer y conserva su texto, y un segundo guardado lo aplica encima. Sin
elevación, o si no se puede leer el almacén, ambas quedan deshabilitadas y el panel dice por qué. Tras
guardar se vuelven a leer las etiquetas y las decisiones vigentes. Una dirección permitida surte efecto
en la próxima evaluación; una decisión ya vigente no se retira y termina a su vencimiento.

Lo que la vista no hace:

- **Mostrar un tablero vacío como si nadie atacara.** Leer el registro de seguridad requiere permisos
  de administrador. Sin ellos las tarjetas muestran `—`, un aviso dice que la ventana no pudo mirar y
  **Abrir como administrador** la vuelve a abrir con permisos en esta vista. El resto del monitor
  sigue funcionando sin elevación.
- **Mostrar como cero el tiempo no leído.** En un servidor con mucho tráfico el registro de seguridad
  puede cubrir solo horas. Los intervalos anteriores al registro más antiguo que queda, o a donde se
  detuvo la lectura por sus límites (20 000 registros o 10 segundos por registro), se dibujan como
  **sin datos**, y el aviso indica desde cuándo hay datos. Ampliar el registro de seguridad es un
  ajuste manual del servidor.
- **Fiarse de los nombres de cuenta.** Los eligió el atacante. Se limpian de caracteres de control y
  de formato y se limitan a 64 caracteres antes de guardarlos o mostrarlos. Las etiquetas se limpian
  igual.
- **Presentar agregados como detalle.** Un periodo respondido con agregados por hora lo dice: los
  recuentos son exactos y los nombres ya no están.
- **Decidir ni bloquear nada.** Las decisiones las toma el motor del servicio, en Monitor, y la vista
  solo las lee. Lo que escribe es una etiqueta o una entrada de la lista de permitidas, desde el panel
  de un origen, con las comprobaciones de la ventana de ajustes. Los registros en vivo se aplican una
  vez por segundo y la memoria guarda como máximo 100 000 registros: descarta los más antiguos y mueve
  con ellos la línea de **sin datos**.

### Protección

Abra **Protección**, la primera de la navegación principal, para ver qué registra y decide WPShield en
este servidor, con la forma de la ventana principal de RdpGuard pero solo con lo que es cierto.
`--protection` la abre directamente, y **Abrir como administrador** la vuelve a abrir con elevación en
esta vista. Lee el almacén de evidencia en solo lectura y el administrador de servicios de Windows,
fuera del hilo de la interfaz, cada 15 segundos mientras está abierta.

La cabecera reúne tres hechos:

- **El recolector, según el almacén.** **Registrando** (verde) mientras su cobertura llega a menos de
  dos minutos de ahora, la misma definición que decide qué está vigente. **En marcha, sin registrar**
  (ámbar) cuando hay un recolector activo que no puede leer el registro de seguridad, así que extiende
  un intervalo `unavailable` y no registra nada. **Detenido: último registro** y la hora (gris). **No se
  pudo leer el almacén** (ámbar), con el remedio en un aviso: abrirla como administrador, instalar el
  servicio o usar el monitor que vino con él.
- **El servicio de Windows `WPShield`, en solo lectura.** En ejecución, detenido, no instalado o no se
  pudo leer. Desde aquí no se inicia ni se detiene. Nunca contradice al recolector: si el almacén
  muestra que se registra y el servicio está detenido o no instalado, la ventana dice que el registro
  viene de `wpshield evidence collect` en primer plano (o de un servicio que se detuvo hace menos de dos
  minutos).
- **El modo, según `defense.mode`:** **Monitor: no se bloquea nada**. **Block** aparece punteado y
  deshabilitado; no existe hasta que el aplicador de la ADR 0006 supere su validación.

**Sensores.** El punto de cada chip se gana, nunca se activa a mano. **Inicios de sesión de Windows
(Escritorio remoto, SMB, red)** está en verde si registró dentro del margen; en ámbar si está
configurado pero a ciegas o su cobertura indica un problema, con una información emergente que nombra
la causa y el remedio (para un registro de seguridad ilegible: añadir `NT SERVICE\WPShield` a Lectores
del registro de eventos y reiniciar el servicio, o ejecutar `wpshield evidence collect` con elevación
si no hay servicio); en gris si no se registra nada o no se pudo leer el almacén. **Inicios de sesión
de SQL Server** se gana igual, con su propia cobertura (origen `sql-logons`) y nunca con la del
recolector de Windows, y con
[si SQL Server escribe sus inicios fallidos](datos-del-host.md#escribe-sql-server-sus-inicios-fallidos): en verde mientras se
lee el registro y todas las instancias en marcha los escriben, o no hay ninguna; en ámbar con la causa y el remedio si no se
puede leer el registro, si una instancia está configurada para no escribirlos o si ese ajuste no se conoce; y en gris si no se registra nada o el recolector en marcha es anterior
al monitor. **Solicitudes a los sitios (gateway)** aparece punteado y deshabilitado, marcado
**planificado**: la [ADR 0007](adr/0007-almacen-local-de-evidencia.md) lo nombra como fuente futura
del almacén de evidencia, pero aún no se registra en él, así que el motor no lo ve.

**Decisiones (Monitor).** Cuatro recuentos: decisiones **bloquearía** vigentes ahora, y registros
**protegida**, **rechazada** e **informe** de las últimas 24 horas, contados con exactitud en el
almacén. **Vigentes**, **Últimas 24 h** y **30 días** enumeran los registros con destino, etiqueta,
regla, acción, motivo, desde y hasta, del más reciente al más antiguo, como máximo 500 por pestaña (el
recuento de la pestaña sigue siendo exacto, y el pie avisa si la lista es más corta). Un destino de red
muestra su propia etiqueta o la de una entrada más amplia, nunca la de una dirección suya. La búsqueda
encuentra un destino, una etiqueta o una regla. Si no se puede leer el almacén, cada recuento es `—`,
nunca 0; un periodo que el recolector no registró también es `—`; y **Vigentes** vacía dice por qué:
no hay nada vigente, el motor nunca se ejecutó o el servicio no está registrando. **Abrir Ataques** y
**Abrir Ajustes (defense.\*)** abren esas ventanas, la de ajustes en `defense.allow`.

### Ventana de ajustes

Abra **Ajustes** para leer y cambiar los [ajustes](#ajustes) del almacén de evidencia sin un archivo
JSON ni una ruta en el servidor. La lista es el catálogo que conoce esta versión de WPShield (todos
los ajustes, también los que se añadan después de escribir esta página) con su valor y si es el valor
por defecto. Al elegir uno se ve qué hace, su valor actual, quién lo cambió por última vez y cuándo,
su valor por defecto, cuándo surte efecto y su historial: cuándo, quién, el valor anterior y el
nuevo, y el motivo.

Cada ajuste declara su editor en el catálogo: activado o desactivado, número entero con límites,
opciones fijas con explicación, URL HTTPS u otro texto, o filas para direcciones permitidas,
etiquetas y sitios IIS. Los sitios sugeridos vienen de la última instantánea de IIS guardada;
siempre puedes escribir el nombre. **Avanzado (JSON)** permite editar el texto JSON con la misma
validación que usa `wpshield settings set`. Si el valor es inválido, se indica cómo corregirlo con
un ejemplo. Si es válido, se muestran el valor anterior, el nuevo y cuándo surte efecto. **Guardar** sigue
deshabilitado hasta que el valor es válido, distinto del actual y tiene un **motivo**. **Volver al valor por defecto**
quita el valor guardado y también necesita un motivo. Cada cambio queda registrado con su usuario de
Windows y el motivo, igual que lo registra la línea de comandos.

**Guardar no aplica nada.** Cada ajuste indica cuándo surte efecto: en su próximo uso (la próxima
poda, consulta o vista que lo lea) o la próxima vez que arranque el proceso que lo lee. La ventana no
reinicia nada.

**Mi conexión actual** añade una fila con la dirección que **este servidor ve** para su sesión de
Escritorio remoto: la dirección desde la que llegaría un ataque y la que tiene que nombrar una lista de
permitidos. Se lee de las conexiones establecidas al puerto de Escritorio remoto del servidor (el
puerto configurado para la escucha, no un 3389 supuesto). Si hay varias personas conectadas, el
registro de inicio o de reconexión más reciente de esta sesión en el registro
`TerminalServices-LocalSessionManager/Operational` (eventos 21 y 25) indica cuál de ellas es la suya, y
solo se usa si esa dirección está conectada ahora. Con una sola conexión y sin ese registro, se ofrece
esa conexión y la información emergente lo dice. No se ofrece nada, y la información emergente explica
por qué, en una sesión de consola, cuando no se pueden leer las conexiones, cuando hay varias personas
conectadas y nada indica cuál es usted (se enumeran para que escriba la correcta) y cuando su registro
indica una dirección que no está conectada ahora, como a través de una puerta de enlace de Escritorio
remoto, y cuando su registro indica `LOCAL`: esa sesión no llegó por la red (por ejemplo, la sesión
mejorada de una máquina virtual), así que la conexión que haya es de otra persona. La ventana lee todo
esto al abrirse y con **Actualizar**; la información emergente indica la hora.

Nunca se ofrece la dirección que su cliente de Escritorio remoto comunica sobre sí mismo. Microsoft
documenta que la comunica el cliente: detrás de NAT es la dirección privada de su propia red, que nunca
coincide con nada de lo que ve este servidor. Si difiere de la dirección ofrecida, la información
emergente la menciona solo para explicar la diferencia.

Lo que la ventana no hace:

- **Cambiar nada sin elevación.** La carpeta del almacén solo admite a administradores y al servicio.
  Sin elevación la ventana es de solo lectura y, si no puede abrir el almacén, muestra cada valor como
  desconocido, nunca como su valor por defecto. **Abrir como administrador** la vuelve a abrir con
  permisos en esta vista.
- **Crear el almacén.** Si no existen la carpeta de evidencia o el archivo del almacén, la ventana lo
  dice y menciona `wpshield install`; el servicio crea el almacén cuando se ejecuta.
- **Dejar el almacén abierto ni sobrescribir un cambio que no ha visto.** Abre el almacén para
  escribir solo durante un cambio, mientras el servicio sigue escribiendo. Si el valor se cambió en
  otro sitio después de que la ventana lo leyera (la línea de comandos, otra ventana), no se guarda y
  se indica quién lo cambió; **Actualizar** muestra ese cambio. Un guardado que falla explica por qué
  y conserva su edición.

### Tráfico por adaptador

Abra **Tráfico por adaptador** y seleccione una interfaz de Windows. Cada par de barras muestra
los bytes recibidos y enviados por segundo en todo el adaptador. Ambas direcciones comparten la
misma escala. Pase el puntero sobre un intervalo para ver su hora UTC y sus tasas. Para investigar
flujos individuales o puertos específicos, use la [vista de flujos](#vista-de-flujos-del-servidor).

La primera lectura establece el punto de partida. Cada dos segundos se consulta cuánto han aumentado
los contadores y se divide esa diferencia por el tiempo transcurrido. Una lectura fallida, un contador
que retrocede, una discontinuidad del reloj o una demora superior a cinco segundos se marcan en ámbar.
Dos lecturas iguales miden cero. **Pausar gráfica** congela la imagen mientras continúa la medición.
Al reanudar se muestran las últimas 30 observaciones. Cambiar de adaptador inicia un historial nuevo.
Cerrar la ventana de tráfico detiene la medición.

## Historial de ataques desde la línea de comandos

`wpshield attacks` y `wpshield settings` leen el almacén de evidencia que escribe el servicio
WPShield ([ADR 0007](adr/0007-almacen-local-de-evidencia.md)), en
`%ProgramData%\WPShield\evidence\wpshield-evidence.db` salvo que `--store` indique otro. Su carpeta
solo admite a los administradores y al servicio, así que ejecútelos desde una consola elevada.
Ninguno cambia nada en el servidor, salvo `settings set` y `settings reset`, que cambian el ajuste
que se les indica.

```powershell
wpshield attacks --range 24h
wpshield attacks --range 30d --top 50
wpshield attacks --source 203.0.113.45 --range 7d
wpshield attacks --range 7d --json
```

`wpshield attacks` muestra los intentos fallidos, las direcciones de origen distintas, la proporción
de intentos a cuentas inexistentes y la cuenta más probada, y después los orígenes principales
(`--top`, 20 por defecto) con su red, sus vecinas en la misma /24 o /64, su primer y último intento y
su etiqueta. `--source` muestra en cambio el historial de una dirección: cuándo la vio el almacén por
primera vez, las cuentas que probó, sus intentos por hora o por día y sus últimos intentos. Si no se
indica `--range`, se usa el ajuste `attacks.default_range`. Cada respuesta dice de qué está hecha:

- **Records:** `detailed` (detalle), u `hourly aggregates` (agregados por hora): los recuentos son
  exactos, pero los nombres de cuenta, los tipos de inicio y los intentos individuales ya no se
  guardan para ese periodo.
- **Coverage:** registrado en todo el rango, los huecos con el motivo que anotó el servicio, o nada.
  Un rango que nadie registró es `no data` (código de salida 2, `null` en JSON), nunca cero.
- **SQL Server:** si los inicios de sesión de SQL Server se registraron en todo el rango, en parte o
  en nada (`sqlServerCoverage` en JSON). Se cuentan junto con los de Windows, y un tiempo que su
  sensor no registró no tiene ninguno, que no es lo mismo que nadie lo intentara. Un aviso debajo dice
  cuándo una instancia está configurada para no escribir los fallidos, o cuándo no se sabe
  (`sqlServerLoginAuditing` en JSON). Sus últimos intentos
  dicen `SQL Server` donde un intento de Windows da su tipo de inicio.
- **Range:** desde 24 horas, un rango empieza en una hora completa (30 días, en un día UTC
  completo), así que nunca es más corto que su nombre y los totales por hora cuadran exactamente.

La salida de la herramienta está en inglés, como el resto de la CLI:

```text
Evidence store   C:\ProgramData\WPShield\evidence\wpshield-evidence.db (read-only)
Range            last 24 hours: 2026-11-23 23:00 to 2026-11-24 23:54 UTC
Records          detailed: every attempt and the account it named
Coverage         gaps - these times were not recorded and read as no data, never as zero:
                   2026-11-24 14:54 to 2026-11-24 16:34 UTC  (service-stopped: service not running)
SQL Server       logins recorded for part of the range: the rest holds none, which is not the same as none tried

Failed attempts       725  (8 without a source address)
Source addresses      5
Nonexistent accounts  64% of attempts
Most tried account    administrator

Top 5 of 5 source addresses
ADDRESS         ATTEMPTS  NONEXISTENT  ACCOUNTS  NETWORK          NEIGHBOURS  FIRST (UTC)       LAST (UTC)        LABEL
203.0.113.45         420          66%         6  203.0.113.0/24            1  2026-11-24 03:55  2026-11-24 23:54  Scanner network
203.0.113.46         160         100%         6  203.0.113.0/24            1  2026-11-24 03:58  2026-11-24 23:45  Scanner network
198.51.100.23         95           0%         1  198.51.100.0/24           0  2026-11-24 17:54  2026-11-24 23:43
2001:db8:5::17        30         100%         1  2001:db8:5::/64           0  2026-11-24 05:01  2026-11-24 23:17
192.0.2.10            12           0%         1  192.0.2.0/24              0  2026-11-24 20:57  2026-11-24 23:51  My office
```

Si el almacén no se puede abrir, el comando se detiene con el motivo en lugar de mostrar una tabla
vacía: código de salida 3 si no hay almacén (el servicio no está instalado), 1 si este proceso no
está elevado o se denegó el acceso, 2 si lo escribió otra versión de WPShield. Los nombres de cuenta
y las etiquetas se muestran con los caracteres de control y de formato sustituidos, y escapados en
`--json`.

### Ajustes

```powershell
wpshield settings list
wpshield settings get labels.addresses
wpshield settings set attacks.default_range 7d --reason "una semana por defecto"
wpshield settings set labels.addresses --value-file .\etiquetas.json --reason "nombrar la oficina"
wpshield settings reset retention.raw_days --reason "volver al valor por defecto"
wpshield settings history
```

| Ajuste | Por defecto | Surte efecto | Qué hace |
| --- | --- | --- | --- |
| `retention.raw_days` | `14` | próximo uso | Días que se guardan los inicios fallidos en detalle |
| `retention.aggregate_days` | `400` | próximo uso | Días que se guardan los agregados por hora y las decisiones |
| `retention.event_days` | `90` | próximo uso | Días que se guardan los demás eventos de evidencia |
| `retention.max_megabytes` | `2048` | próximo uso | Tamaño que puede alcanzar el almacén antes de podar el detalle |
| `attacks.default_range` | `"24h"` | próximo uso | Rango con el que se abren `wpshield attacks` y la vista Ataques |
| `labels.addresses` | `{}` | próximo uso | Nombres para direcciones y redes; nunca permiten ni bloquean |
| `mcp.detailed_records` | `false` | próximo arranque | Si un futuro servidor MCP podrá devolver intentos individuales; aún no existe |
| `defense.mode` | `"monitor"` | próximo arranque | El modo del motor de decisiones; solo se acepta `monitor` |
| `defense.allow` | `[]` | próximo uso | Direcciones y redes contra las que el motor nunca decide |
| `defense.include_private` | `false` | próximo uso | Si se puede decidir contra rangos privados |
| `defense.<regla>.*` | ver [Decisiones](#decisiones-monitor) | próximo uso | El recuento, la ventana y la duración de cada regla |
| `proposals.lookback_days` | `7` | próximo uso | Días de decisiones del motor que mira `wpshield proposals` (ADR 0014) |
| `proposals.observe_days` | `7` | próximo uso | Días que se observa un objetivo antes de proponerlo; `0` lo propone con su primera decisión |
| `proposals.still_active_hours` | `48` | próximo uso | Horas en las que un objetivo debe haber tenido una decisión para proponerse; si no, `quiet` |
| `proposals.network_rollup` | `2` | próximo uso | Direcciones propuestas de una /24 o /64 que convierten a la red en la propuesta |
| `proposals.max_commands` | `50` | próximo uso | Máximo de comandos o entradas de lista que imprime una ejecución |
| `proposals.review_days` | `90` | próximo uso | Días hasta la fecha de revisión escrita en cada regla generada |
| `proposals.return_days` | `2` | próximo uso | Días con intentos que convierten a un objetivo decidido en reincidente, propuesto esté activo o no |
| `proposals.web_days` | `7` | próximo uso | Días de peticiones web que consulta la lista de bloqueo web; una dirección sin ninguna en ese plazo sale de la lista (ADR 0014, enmienda 8) |
| `proposals.web_auto` | `false` | próximo uso | Si el escritorio abierto aplica solo la lista de bloqueo web cada 15 minutos (ADR 0016, etapa 1). Solo lo enciende la confirmación de **Aplicar ahora…**; `false` se acepta en cualquier sitio |
| `proposals.web_min_requests` | `2` | próximo uso | Peticiones distintas que ningún visitante hace, por sitio y ruta, para entrar en la lista de bloqueo web; nunca menos de 2 |
| `firewall.rule_names` | `[]` | próximo uso | Nombres de tus propias reglas de bloqueo del firewall, además del grupo `WPShield` y los nombres que empiezan por `WPShield`; cada uno coincide con una regla que se llama así o empieza así. Lo leen `wpshield proposals`, `firewall_blocks` (en un máximo de 15 minutos) y `wpshield host --live` |

`list`, `get` y `history` abren el almacén en solo lectura y, si no pueden abrirlo, fallan en lugar
de mostrar los valores por defecto. `set` y `reset` necesitan una consola elevada y un `--reason`.
Rechazan una clave que esta versión no conoce y enumeran las conocidas, validan el valor, nunca crean
el almacén y anotan el cambio en el historial de ajustes del almacén con su usuario de Windows y el
motivo. `set` reemplaza el valor completo: para añadir una etiqueta, lea `labels.addresses` con
`get`, edítelo y vuelva a guardarlo entero.

**El comando no aplica nada.** Cada ajuste surte efecto en su próximo uso (la próxima poda, consulta
o vista que lo lea) o en el próximo arranque del proceso que lo lee, y el comando dice cuál.

La [ventana de ajustes](#ventana-de-ajustes) del monitor de escritorio hace los mismos cambios, con
las mismas comprobaciones y el mismo historial, con un editor para cada ajuste en lugar de un archivo
JSON.

Los valores son JSON, y un ajuste de texto acepta también una palabra sin comillas (`7d`). Windows
PowerShell 5.1 elimina las comillas de dentro de un argumento al pasarlo a un programa, así que un
objeto como las etiquetas se da en un archivo (64 KB como máximo):

```json
{ "198.51.100.7": "Mi oficina", "203.0.113.0/24": "Red de escaneo" }
```

## Decisiones (Monitor)

El servicio WPShield ejecuta un motor de decisiones
([ADR 0009](adr/0009-decidir-que-bloquear.md), propuesta) dentro de su recolector de evidencia.
Convierte los inicios de sesión fallidos en decisiones con una regla, un motivo y un vencimiento, y
escribe cada una en la tabla `decisions` del almacén de evidencia. **Esta versión funciona solo en
Monitor. No se aplica nada en ninguna parte:** cada decisión es un registro de lo que habría hecho el
modo Block. El modo Block necesita que el aplicador de la ADR 0006 pase su validación en una
VM y otra decisión para conectarlo. Hasta entonces, `defense.mode` solo acepta `monitor`.

**Qué ve.** Solo inicios de sesión fallidos en vivo, después de emparejar el 4625 y el 140 de un
mismo intento, y solo los que llegaron después de arrancar el servicio. Los inicios de sesión
fallidos de SQL Server que llegan por la red también son evidencia en vivo
([enmienda 3](adr/0009-decidir-que-bloquear.md)): los fallos de una dirección se suman entre los dos
servicios, una cuenta pertenece a su servicio, y una decisión que pidió SQL Server tiene
`requested_by` `mssql-18456`. La lectura de puesta al día
del arranque se guarda y nunca se entrega al motor. Eso incluye sus últimos segundos, que pasan por el
búfer de emparejamiento junto con los registros en vivo; por eso se marcan por canal e identificador
de registro y no con un corte de tiempo. El motor nunca lee la tabla `decisions`. Su estado vive en
memoria y termina con el proceso: un reinicio lo olvida todo, lo que cuesta como mucho una ventana más
de intentos.

**Las reglas.** Los identificadores de regla son estables y no se traducen. Cada umbral es un ajuste:

| Regla | Se activa cuando | Decisión | Por defecto | Ajustes (límites) |
| --- | --- | --- | --- | --- |
| `HOST-AUTH-001` | Una dirección falla N veces en W | bloquearía la dirección durante D | 10 en 10 min, 60 min | `defense.failures.count` (3-100), `.window_minutes` (1-1440), `.block_minutes` (1-10080) |
| `HOST-AUTH-002` | Una dirección prueba M nombres de cuenta que **no existen** en W | bloquearía la dirección durante D | 4 en 10 min, 6 h | `defense.unknown_accounts.count` (2-50), `.window_minutes`, `.block_minutes` |
| `HOST-AUTH-003` | K direcciones distintas de una /24 o /64 fallan en W | bloquearía la red durante D | 8 en 10 min, 60 min | `defense.network.count` (2-64), `.window_minutes`, `.block_minutes` |
| `HOST-AUTH-004` | Una cuenta **existente** falla desde A direcciones distintas en W | solo informe | 10 en 10 min | `defense.shared_account.addresses` (2-100), `.window_minutes` |

"No existe" significa que Windows lo dijo (`unknown-account`), y los nombres se comparan sin
distinguir mayúsculas. "Existente" significa un motivo que Windows solo da para una cuenta real:
contraseña incorrecta, cuenta bloqueada o deshabilitada, contraseña caducada y similares. El
"usuario o contraseña incorrectos" de Escritorio remoto, ambiguo, no cuenta como ninguno de los dos.
Un registro sin dirección de origen no cuenta para nada.

**Reincidentes.** Un destino que vuelve a activar una regla en los 7 días siguientes al fin de su
decisión anterior recibe el doble de aquella duración, hasta un máximo de 7 días, y el motivo lo dice.
Esta memoria también vive solo en el proceso.

**Contra qué nunca decide.** El motor lo comprueba al tomar la decisión, y registra la decisión
detenida como `protected`, con el motivo, hasta cuando habría terminado el bloqueo:

- la lista de permitidas `defense.allow`: direcciones y redes canónicas, ninguna más amplia que /16
  (IPv4) o /48 (IPv6), sin direcciones de loopback, multidifusión ni no especificadas, y como máximo
  1000 entradas;
- toda dirección asignada al propio servidor, y las de loopback, de enlace local y no especificadas;
- los rangos privados (RFC 1918, ULA `fc00::/7`, CGNAT `100.64.0.0/10`), salvo que
  `defense.include_private` sea `true`;
- una dirección que tiene en ese momento una sesión de Escritorio remoto: una conexión TCP
  establecida al puerto de
  `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp\PortNumber`, que nunca
  se supone que sea 3389, **y** un inicio de sesión (21) o una reconexión (25) desde esa dirección en
  el registro LocalSessionManager desde que arrancó Windows. Una conexión por sí sola no es una
  sesión: el propio intento de un atacante abre una. Si ese registro no se puede leer o puede estar
  incompleto, o una sesión abierta no coincide con ninguna conexión, toda conexión cuenta como
  sesión y el motivo dice por qué. Consulta la
  [enmienda 2 del ADR 0009](adr/0009-decidir-que-bloquear.md).

Una decisión sobre una red se detiene si se detendría para cualquiera de sus direcciones. Si no se
puede leer la tabla de conexiones, el puerto o las direcciones del servidor, la decisión se registra
como `refused` (rechazada) y no se toma: "nadie pudo mirar" no es "nadie está conectado".

**Acotado.** El estado por dirección, por red y por cuenta guarda como máximo 100 000 entradas cada
uno, con 1 000 000 de elementos dentro, y desaloja lo visto hace más tiempo. Como mucho hay 10 000
decisiones vigentes; a partir de ahí una nueva se rechaza (`refused`) y el rechazo queda registrado.
Mientras una decisión está vigente, el motor ignora los intentos de su destino, como los habría
descartado un bloqueo aplicado, así que hay un registro por decisión y no uno por intento. Un destino
rechazado se vuelve a considerar pasada una ventana.

**Qué escribe.** Cada registro lleva la regla, el destino (una dirección, o una /24 o /64), el modo
`monitor`, el motivo con los recuentos que la activaron, el canal cuyo registro completó la regla y el
vencimiento. Acciones:

| Acción | Significado |
| --- | --- |
| `would-block` | Se activó una regla; el destino se bloquearía hasta el vencimiento |
| `protected` | Se activó una regla sobre un destino contra el que el motor nunca decide; el vencimiento es cuándo habría terminado ese bloqueo |
| `refused` | Se activó una regla y el motor no pudo comprobar lo que debe, o ya había 10 000 decisiones vigentes |
| `report` | Se activó `HOST-AUTH-004`. Nunca bloquea. El destino es la dirección que completó el patrón, y la cuenta no se nombra, porque el servidor MCP devuelve destinos y motivos diga lo que diga `mcp.detailed_records` |
| `expire` | Terminó un `would-block`, al vencer (se comprueba cada minuto) o al detenerse el servicio |

Las líneas de registro llevan solo recuentos e identificadores de regla, nunca una dirección ni una
cuenta. Un fallo dentro del motor se registra con su tipo y la recolección continúa: los intentos se
guardan igualmente.

**Vigente.** Una decisión está vigente si es el registro más reciente sobre su destino, no ha
vencido, la tomó el motor desde su último arranque, y el recolector sigue registrando. Una decisión
nunca sobrevive al proceso que la tomó, y un cierre inesperado no escribe ningún `expire`. La CLI, la
vista Ataques del escritorio y su ventana de [Protección](#protección) usan esta única definición
(`EvidenceQueries.ActiveDecisions`).

### `wpshield decisions`

```powershell
wpshield decisions
wpshield decisions --range 7d --target 203.0.113.45
wpshield decisions --active
wpshield decisions --active --json
```

Es de solo lectura y abre el almacén igual que `wpshield attacks`, con los mismos códigos de salida
(3 sin almacén, 1 sin elevación o acceso denegado, 2 otro esquema o nada registrado) y la misma
limpieza del texto guardado. Sin `--active`, enumera las decisiones de un rango (`--range`, 24 horas
por defecto; como mucho 200, de la más reciente a la más antigua), con el recuento por acción y la
cobertura del recolector, porque el motor solo decide mientras el recolector funciona. Un rango que
nadie registró es `no data`, nunca "ninguna decisión". `--target` acepta una dirección, y entonces
muestra sus decisiones y las de su /24 o /64, o una red escrita exactamente como la nombra una
decisión. `--active` muestra lo vigente ahora y, cuando nada puede estarlo, dice por qué: el motor
nunca se ejecutó, o el servicio no está registrando. La salida está en inglés, como el resto de la CLI:

```text
Evidence store   C:\ProgramData\WPShield\evidence\wpshield-evidence.db (read-only)
At               2026-11-24 12:00 UTC
Mode             monitor - nothing is blocked; these are what Block mode would be enforcing now
Engine           started 2026-11-24 09:00 UTC; only decisions made since then can be in force
Collector        recording (coverage reaches 2026-11-24 12:00 UTC)

In force now     2  (would-block 1, protected 1)

TARGET          ACTION       RULE           SINCE (UTC)       UNTIL (UTC)       REASON
203.0.113.0/24  would-block  HOST-AUTH-003  2026-11-24 11:30  2026-11-24 12:30  8 different addresses of this network failed in 3 minutes (threshold 8 in 10 minutes)
198.51.100.7    protected    HOST-AUTH-001  2026-11-24 11:20  2026-11-24 12:20  10 failed logons in 2 minutes (threshold 10 in 10 minutes); protected: on the allow-list (198.51.100.7)
```

La herramienta MCP `decisions` lee la misma tabla y la presenta como un registro de auditoría, no
como el estado actual.

**Al principio los umbrales estarán mal.** Para eso existe Monitor. Tras una semana en un servidor
real, compare los registros `would-block` y `protected` con lo que esperaba, ajuste los `defense.*`
con `wpshield settings set`, y el cambio se aplica en la siguiente evaluación. Hueco conocido: una
botnet que envía un intento por dirección no activa ninguna regla por dirección, y `HOST-AUTH-003`
solo la detecta si sus direcciones comparten una /24 o /64.

## Evidencia web desde los logs de IIS

[ADR 0011](adr/0011-evidencia-http-desde-los-logs-de-iis.md). Además del log de seguridad,
El servicio WPShield lee el log W3C de IIS de cada sitio a medida que se escribe y aplica dos
cosas a cada petición registrada:

- **Las reglas de ruta,** el mismo catálogo que ejecuta el gateway (`WP-PATH-001`, `IIS-PATH-001`, la
  familia de exposición...).
- **Tres observaciones,** que ven el código de estado que ninguna regla de ruta ve:

| ID | Qué | Qué se guarda |
| --- | --- | --- |
| `WEB-OBS-001` | Una respuesta 2xx a un archivo `.php` que no es un punto de entrada de WordPress (`index.php`, `wp-login.php`, `xmlrpc.php`, `wp-cron.php`, `wp-comments-post.php`, `wp-trackback.php`, `wp-signup.php`, `wp-activate.php`, `wp-mail.php`, `wp-links-opml.php`, `wp-admin/*.php`). Nunca nada bajo `wp-content` o `wp-includes`. | Una fila de hallazgo por petición, con su método |
| `WEB-OBS-002` | Un POST a `wp-login.php` | Recuento por dirección y hora |
| `WEB-OBS-003` | Un POST a `xmlrpc.php` | Recuento por dirección y hora |

**Solo evidencia.** Una observación no tiene puntuación y nunca es una regla. La lista de bloqueo web del operador sale de
las reglas que puntúan 100, nunca de una observación. Nada de los logs web
llega al motor de decisiones; las reglas web del motor saldrán de una semana de esta evidencia, en una
enmienda del ADR 0009.

**Lo que nunca se lee:** la consulta de la URI, el referer y el nombre de usuario. Sus columnas se
saltan por posición antes de que exista una cadena para ellas. La ruta se guarda normalizada, nunca
como se registró; el agente de usuario, limpio y acotado a 256 caracteres.

**Lo que se guarda:**

- cada petición se cuenta por sitio y hora: peticiones, 4xx, 5xx y bytes recibidos;
- una dirección se guarda por hora solo si una regla o una observación la marcó, o si envió más de 50
  errores de cliente;
- cada respuesta se cuenta por estado y subestado de IIS, y por sitio y hora se guardan las rutas que más
  fallaron, con los números e identificadores reemplazados: `/orders/{n}/lines`
  ([ADR 0011, enmienda 3](adr/0011-evidencia-http-desde-los-logs-de-iis.md)). Las rutas duran lo mismo que los
  hallazgos;
- los hallazgos se conservan como los intentos de inicio de sesión detallados (`retention.raw_days`), y
  los recuentos por hora como los demás agregados.

**Al arrancar** lee los últimos 15 minutos de cada log, como historial. Después sigue cada archivo, lee
cada 10 segundos más o menos y detecta un sitio nuevo en 15 minutos como mucho. HTTP.sys vacía su
búfer aproximadamente una vez por minuto, así que la evidencia llega con hasta un minuto de retraso.

**Cobertura, por sitio.** El recolector escribe una línea por cada sitio que no puede leer, con el
motivo y el remedio, y el almacén guarda el estado de cada sitio. Por ejemplo:

```text
The IIS log of site 7 is not read (access-denied). Grant the NT SERVICE\WPShield SID read access to the site log folder "C:\IISLogs\W3SVC7". The deployment guide lists the optional grant.
```

| Motivo | Qué significa |
| --- | --- |
| `access-denied` | La carpeta de logs rechaza a esta cuenta. El remedio es el permiso manual de arriba. |
| `no-log-folder`, `no-log-file` | IIS todavía no ha registrado ninguna petición del sitio. |
| `missing-field: <campo>` | A los campos W3C del sitio les falta uno que el sensor necesita (`date`, `time`, `c-ip`, `cs-method`, `cs-uri-stem`, `sc-status`). |
| `logging-disabled`, `log-format-not-w3c` | Se cambia a mano en el Administrador de IIS, Registro. |
| `no-http-binding` | Un sitio solo FTP: se ignora, y nunca cuenta como no leído. |
| `central-logging-mode` | IIS escribe un único archivo para todos los sitios, que esta versión no lee. |
| `iis-configuration-unreadable` | El servicio no puede leer la configuración de IIS o su carpeta, o IIS no respondió en 30 segundos. Aplique los [permisos de lectura](despliegue.md#permisos-de-lectura-opcionales-para-iis). En primer plano, ejecute con elevación. Se lee y nunca se escribe. |

Cada pocos minutos el recolector registra los recuentos, nunca una ruta, una dirección ni un
agente:

```text
Web evidence recorded (evidence only - nothing is decided from it). Requests=18234 Findings=12 Observations=40 LoginPosts=310 XmlrpcPosts=95 Malformed=0 LongLinesSkipped=0
```

**Protección.** Un hallazgo de este servidor, de la lista de permitidas, de loopback, link-local o de
un rango privado se registra con ese motivo y nunca se lista en contra de la dirección. Lo mismo vale
para un sitio nombrado en `http.proxied_sites`, cuya dirección de cliente es la de un proxy:

```powershell
Set-Content proxied.json '["shop.example"]'   # Windows PowerShell 5.1 quita las comillas de un argumento
wpshield settings set http.proxied_sites --value-file proxied.json --reason "detras de ARR"
```

### `wpshield web`

```powershell
wpshield web                         # últimas 24 horas, todos los sitios
wpshield web --range 7d --site 4     # un sitio, por ID o por nombre
wpshield web --source 203.0.113.7    # una dirección
wpshield web --json                  # rutas y agentes envueltos como no confiables
```

La respuesta empieza por qué sitios se leyeron, cuáles no, y por qué. Si una carpeta de log rechaza al
servicio, imprime las líneas que dan lectura solo en esa carpeta; WPShield nunca las ejecuta. Si no se
puede leer la configuración de IIS o el sensor no está registrando, dice que el número se desconoce.
Un sitio nombrado en `http.unwatched_sites` sigue en la lista y no pide nada. Después vienen los totales de las
horas completas que se solapan con el rango, las reglas y observaciones con sus recuentos, las
direcciones guardadas y los hallazgos más recientes. Las rutas se marcan como texto no confiable y se
limpian para la consola. La salida 2 significa que el sensor no registró nada en el rango: sin datos,
nunca cero.

## Inventario de puertos locales

Este comando permite ver qué direcciones y puertos tienen un socket TCP en escucha o un socket UDP
asociado antes de elegir los puertos de una captura. Consulta una vez las tablas locales de Windows
y funciona sin Npcap.

```powershell
wpshield network-monitor --listeners
wpshield network-monitor --listeners --ports 443,1433,3389 --json
wpshield network-monitor --listeners --protocol tcp --local-address 127.0.0.1 --ports 443 --owners
```

Si se omite `--ports`, la consulta abarca todos los puertos locales. El filtro admite entre 1 y 64
números. Cada protocolo tiene su propia hora UTC, estado de lectura y lista de direcciones y puertos
sin duplicados. El campo `Binding` indica `loopback`, `wildcard` (todas las direcciones locales de
esa familia) o `specific` (una dirección concreta). IPv6 conserva el identificador de ámbito si lo hay.
La salida contiene direcciones locales y está destinada al operador.

Use `--protocol tcp` o `--protocol udp` para leer una sola tabla. Con `--local-address` puede buscar
la dirección IPv4 o IPv6 exacta a la que se vinculó el socket, incluido el ámbito IPv6 numérico,
por ejemplo `fe80::1%2`. Para ver los comodines, consulte `0.0.0.0` o `::` de forma explícita.
Una búsqueda de `127.0.0.1` muestra solo los sockets vinculados a esa dirección. Los filtros se
combinan antes del límite de filas y de la consulta de PID. Cada tabla ordena las filas por puerto,
familia, dirección numérica e identificador de ámbito. El JSON conserva los filtros solicitados en
`Protocol` y `LocalAddress` incluso cuando la búsqueda queda vacía.

Una tabla `read` puede estar vacía. Una tabla `limited` conserva hasta 4.096 extremos coincidentes
y lleva el motivo `row-limit`. Una tabla `unavailable` lleva el motivo `access-denied` o `query-failed`.
El código de salida es 0 si se leyeron todas las tablas seleccionadas, 2 si el resultado es parcial
y 1 si falló la lectura de todas las tablas seleccionadas o los argumentos son inválidos.

Para comprobar un cambio, repita la consulta con el mismo filtro y compare protocolo, dirección y
puerto en las tablas con estado `read` en ambas lecturas. TCP y UDP se consultan sucesivamente. Un
socket puede aparecer o desaparecer entre lecturas. La accesibilidad desde Internet, el servicio
propietario, el sitio y el resultado de autenticación requieren evidencia independiente.

### Nombres de puertos sin conexión

```powershell
wpshield network-monitor --listeners --ports 443,1433,3389 --port-hints --json
```

Añada `--port-hints` para consultar los nombres convencionales del protocolo y el puerto local
en un catálogo incluido en la CLI. Por ejemplo, TCP 1433 devuelve `ms-sql-s` y TCP 3389 devuelve
`ms-wbt-server`. En JSON, `PortHintCatalog` identifica la versión del catálogo de WPShield.
La lista `PortHints` de cada extremo contiene las coincidencias y sus alias. Una lista vacía
(`unknown` en consola) indica que esa combinación no figura en el catálogo incluido.

La versión `wpshield-iana-v1` cubre 20 números de puerto seleccionados para web, bases de datos,
acceso remoto, correo, FTP, SIP y VPN. La consulta se resuelve localmente, sin DNS ni peticiones
al registro externo. Un proceso puede usar cualquier puerto disponible. Para investigar qué proceso
lo usa, combine la opción con `--owners` y contraste el PID observado y su hora. [Registro de servicios y puertos de IANA](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml)

### PID del proceso observado

```powershell
wpshield network-monitor --listeners --ports 443,1433,3389 --owners --json
```

Por cada protocolo y familia IP con extremos en el inventario, la CLI consulta una segunda
tabla local de Windows. Busca la dirección local completa (incluido el ámbito IPv6) y el
puerto. Cada extremo incorpora un objeto `Owner` con `ObservedAtUtc`, `ProcessId` y `Reason`.
Un PID único y distinto de cero identifica el proceso que Windows observó en esa segunda
lectura. El socket puede cambiar de propietario entre consultas y Windows puede reutilizar
el PID cuando un proceso termina. Para atribuir una observación histórica a un proceso actual,
un servicio, un sitio IIS o un inicio de sesión hace falta evidencia adicional.
[Tabla TCP de Windows](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable) · [Tabla UDP de Windows](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedudptable)

`ProcessId` es nulo si el extremo desapareció (`not-observed`), las filas discrepan
(`ambiguous`) o Windows devolvió el PID cero (`pid-unavailable`). Si falla la tabla de
propietarios, los extremos afectados indican `access-denied`, `query-failed`, `invalid-table`
o `table-limit`. Cada tabla usa un búfer de hasta 1 MiB y un máximo de tres intentos. Si falla
su consulta, el resultado es parcial (código 2) y conserva los puertos observados. Una lectura
correcta puede contener extremos cuyo propietario sigue siendo desconocido. Al omitir
`--owners` se omiten las lecturas adicionales y el campo `Owner`.

## Vista de flujos del servidor

Para identificar la interfaz de captura, consulte primero el inventario local.

```powershell
wpshield network-monitor --list-interfaces
wpshield network-monitor --list-interfaces --json
```

Copie el identificador de Npcap de la primera columna en `--interfaces` al iniciar la captura
de flujos. El identificador sigue sirviendo si cambia el nombre del adaptador en Windows.
También se admite un nombre o una descripción que identifique un único adaptador. El inventario
indica si Npcap encuentra direcciones IPv4 o IPv6 locales. Un adaptador sin ellas no permite
determinar el sentido del tráfico. La consulta lee los metadatos sin abrir el adaptador.
Los permisos de captura y la compatibilidad del enlace se comprueban al iniciar la captura.
Una consulta correcta sin dispositivos devuelve `[]` en JSON. Un error de consulta devuelve
el código 1 y escribe en la salida de error. Si el identificador elegido desaparece,
vuelva a consultar la lista y seleccione expresamente la interfaz que quiera observar.

Ejecute la CLI localmente como administrador y con Npcap instalado. Indique el nombre de un
adaptador de Windows y los puertos reales de sus servicios. Los ejemplos usan puertos habituales.

```powershell
wpshield network-monitor --flows --interfaces "Ethernet" --ports 443,1433,3389
wpshield network-monitor --flows --interfaces "Ethernet" --all-ports --json
```

Cada dos segundos la consola muestra hasta 40 flujos recientes, con los extremos local y remoto,
protocolo, última actividad en UTC y bytes IP recibidos y enviados (incluidas las cabeceras IP y
de transporte y las retransmisiones). Ambos sentidos comparten una fila. El SYN inicial observado
identifica al iniciador TCP como `local` o `remote`. En UDP y en conexiones TCP observadas desde
mitad de sesión aparece `unknown`. El filtro de puertos se aplica a ambos extremos. Identificar
el servicio, el sitio o el resultado de un inicio de sesión requiere evidencia adicional. Ctrl+C
detiene la captura e imprime el último resumen.

El JSON incluye todos los flujos retenidos. La tabla conserva hasta 4.096 flujos y caduca tras 60 segundos de inactividad por flujo. La salida
indica cuántos están activos, cuántos paquetes se omitieron al interpretar la trama o el sentido,
cuántos se descartaron por capacidad y qué contador de descartes comunicó el controlador (null en
JSON si está indisponible). Un cero no demuestra cobertura completa. [Contadores de Npcap](https://npcap.com/guide/wpcap/pcap_stats.html)

La captura solicita un máximo de 160 bytes por trama y conserva únicamente metadatos del flujo.
Esta versión cubre TCP/UDP sobre IPv4 e IPv6 básico. Quedan fuera las tramas VLAN, los fragmentos
IP y las cabeceras de extensión IPv6. Si ambos extremos son locales o ninguno lo es, no se puede
asignar un extremo remoto. Los filtros pueden excluir tramas antes de que lleguen a los contadores.
El sentido se determina con las direcciones del adaptador al arrancar. La salida local contiene IP.

### Estado de las fuentes

Cada lectura de tráfico identifica el adaptador (`Interface`), la hora UTC de la lectura
(`Timestamp`) y los puertos TCP/UDP elegidos (`CapturePorts`, una lista vacía para todos los
puertos). Durante la captura, `CaptureStatus` vale `running`. La última lectura indica
`stopped` si el operador la detiene o `interrupted` si el controlador la interrumpe, incluso
con cero flujos y sin activar el historial. Si la captura falla antes de arrancar, el comando
devuelve un error. En modo JSON los diagnósticos se escriben en la salida de error.

Para RDP y SQL, `WindowStart` y `WindowEnd` delimitan en UTC el período consultado. RDP indica
el canal Security y el puerto TCP local elegido. SQL indica el canal Application y el proveedor
de la instancia. Cada consulta tiene su propio `AuditStatus`. Una consulta completada sin
eventos devuelve `read` y deja el resultado del acceso como desconocido. Para `unavailable`,
`UnavailableReason` puede ser `access-denied` o `query-failed`. Para una consulta legible o
limitada el motivo es nulo. Los archivos JSON anteriores pueden omitir estos campos. Las
horas describen la ventana consultada. La cobertura depende de la auditoría habilitada en el servidor.

### Referencia de auditoría seleccionada

En el monitor de escritorio, abra **Referencias de auditoría → Abrir informe** y elija un archivo
con un solo objeto JSON de WPShield. Seleccione una fila con las flechas. La vista previa muestra
el JSON exacto que **Copiar** o **Ctrl+C** coloca en el portapapeles. En RDP y SQL se copian el
canal, el proveedor, la hora UTC y el ID del evento. En IIS se copian el SHA-256 y la longitud del
prefijo del archivo W3C, la línea física y, si corresponde, la línea del desafío de autenticación.

La cobertura procede del informe guardado. En informes anteriores puede figurar como desconocida.
Una lista vacía describe el contenido de ese informe. El escritorio admite hasta 8 MiB y 1.024
referencias por informe, con un plazo de lectura de cinco segundos. Un ID duplicado en una misma
fuente, una referencia inválida o un límite excedido vacían la lista y deshabilitan la copia.

Guarde una sola lectura en JSON. Seleccione el **número de registro** del evento de Windows que
quiera verificar. La fuente identifica el canal aunque haya registros con el mismo número en
RDP y SQL.

```powershell
wpshield network-monitor --sql-instance MSSQLSERVER --json | Set-Content -Encoding UTF8 .\sql.json
wpshield audit-reference --snapshot .\sql.json --source sql --record-id 431
wpshield audit-reference --snapshot .\lectura-flujos.json --source rdp --record-id 125
```

Sustituya los números del ejemplo por los del informe. Si el monitor produjo un archivo JSON
Lines, guarde en UTF-8 la línea JSON original de la lectura que le interesa. El selector admite
un objeto de hasta 8 MiB y lee sus campos sin consultar el servidor. Devuelve únicamente canal,
proveedor, hora UTC y número de registro. La atribución de SQL a un flujo sigue siendo
desconocida. Verifique la referencia en el registro de eventos original del mismo servidor.

El código 0 imprime una referencia JSON. El código 3 significa que esa fuente no contiene el
número solicitado en la lectura, que puede tener cobertura parcial. Un informe inválido, una
sección ausente, coincidencias duplicadas o un error de lectura devuelven 1. Los diagnósticos se
escriben en la salida de error y la salida estándar queda vacía si falla la selección.
[Referencias de archivo y línea en IIS](evidencia-accesos-iis.md#referencia-de-una-línea)

### Historial de tráfico

```powershell
wpshield network-monitor --flows --interfaces "Ethernet" --ports 443,1433,3389 --history --json
```

El historial opcional muestra los bytes IP observados por segundo en cada sentido para el adaptador
y los puertos elegidos. Cuenta después de decodificar el paquete y determinar su sentido, antes de
admitir, caducar o reutilizar un flujo. Si la tabla se llena, los bytes de un flujo nuevo siguen
contando aunque su fila quede fuera. Cada lectura cierra un intervalo. Un reloj monótono mide su
duración y las marcas UTC indican sus límites. El primer intervalo y el último pueden ser breves.
La consola muestra cinco intervalos y el JSON conserva hasta 30 en `History`, o en
`Traffic.History` cuando se solicita auditoría. Las lecturas sucesivas repiten intervalos. Para
compararlos, cuenta cada intervalo una sola vez.

| Cobertura | Interpretación |
| --- | --- |
| `observed` | El contador del controlador estaba disponible en ambos extremos y no se detectaron huecos. Las tasas describen el tráfico seleccionado que el lector pudo decodificar. |
| `unknown` | Faltó el contador del controlador en algún extremo. Las tasas miden los bytes observados. Un cero no demuestra que la red estaba inactiva. |
| `gap` | Hubo paquetes omitidos, aumento o reinicio del contador de descartes, interrupción de captura, más de cinco segundos entre muestras o discrepancia entre los relojes. Las tasas son nulas. Se conservan los bytes y las razones en `GapReasons`. |

Abra **Tráfico por puertos** y escriba entre 1 y 64 números separados por comas en **Puertos TCP/UDP**,
por ejemplo `443,1433,3389`. También puede elegir una entrada en **Lista de puertos** y pulsar
**Añadir puerto**. Repita para combinar puertos o borre un número del campo para quitarlo. La lista
incluye los puertos convencionales de HTTP, HTTPS, SQL Server y RDP y los de la última lectura del
inventario local. Estos últimos llevan la etiqueta **Observado en este equipo**.
Puede preparar la selección en una sesión normal. Para capturar, abra WPShield como administrador
en un equipo Windows con Npcap, indique los puertos en esa sesión, elija un adaptador y pulse
**Iniciar captura**. Un paquete TCP o UDP coincide si alguno
de sus extremos usa un puerto seleccionado. Cada fila representa los bytes IP recibidos y enviados
por segundo en una escala común, con el intervalo más reciente primero. Pase el puntero sobre una
fila para ver las fechas UTC, los bytes observados y los códigos de los huecos de captura. Cuando
hay un hueco, ambas tasas muestran un guion. Si la cobertura es desconocida, se muestran las tasas medidas.

**Pausar gráfica** congela los intervalos visibles mientras continúa la captura. Desmárquelo para
ver los últimos 30 intervalos. **Detener** muestra la lectura final y libera el adaptador. Cerrar
esta ventana también detiene su captura. Los datos permanecen en memoria. Queda pendiente validar
la captura en vivo en Windows Server con Npcap. Para ver los contadores de toda la interfaz sin
Npcap, abra [Tráfico por adaptador](#tráfico-por-adaptador).

La ventana dice bajo su título que mide cuánto tráfico hay, no quién ataca; eso lo responde la
vista **Ataques**. Cuando no puede leer la lista de adaptadores, la línea de estado
nombra la causa en lugar de un genérico "compruebe Npcap": Npcap no está instalado (no se encontró
`wpcap.dll`; solo esta ventana y `wpshield network-monitor` lo necesitan, e instalar un
controlador de captura de paquetes es decisión del operador, tras revisar las condiciones de
licencia de Npcap para servidores), no se pudo cargar el Npcap instalado (versión incompatible o
antigua, o de otra arquitectura), Npcap negó el acceso, u otro fallo, del que solo se muestra el
nombre del tipo de excepción. `network-monitor --list-interfaces` informa las mismas causas.

### Evidencia de inicios de sesión por Escritorio Remoto

Indique el puerto TCP local configurado para Escritorio Remoto en el servidor observado. La cuenta
que ejecuta el comando necesita acceso de lectura al registro Seguridad de Windows. La directiva
de auditoría de inicio de sesión del servidor determina si Windows registra los éxitos y los fallos.

```powershell
wpshield network-monitor --flows --interfaces "Ethernet" --ports 443,1433,3389 --rdp-port 3389
```

En cada lectura, WPShield consulta hasta 256 eventos de tipo 10 (RemoteInteractive) del último
minuto, empezando por el más reciente. Deben coincidir la IP y el puerto de origen del cliente.
El evento debe ocurrir entre el primer y el último paquete observado, con un único flujo candidato
en el adaptador y puerto TCP local seleccionados y un SYN entrante observado. Windows registra
los éxitos en el evento 4624 y los fallos en el 4625. Cada coincidencia incluye la hora UTC y el
número de registro para buscarla en el Visor de eventos. [Evento 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624) · [Evento 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)

- `success`, `failure` y `mixed` indican qué resultados constan en los eventos coincidentes de esa
  lectura. Aparece `unknown` si falta el puerto de origen, la captura comienza a mitad de conexión,
  hay varios candidatos o falta evidencia. Los fallos registrados con otros tipos de inicio de
  sesión quedan fuera de esta vista.
- `AuditStatus` indica `read` al terminar la consulta, `limited` al alcanzar el límite de eventos o
  de tiempo de lectura y `unavailable` si falla la consulta o faltan permisos. El tráfico sigue visible.
- Con `--json`, cada línea contiene `Traffic` y `RdpAudit`. El mismo evento puede aparecer en varias
  lecturas. Su número de registro permite contarlo una sola vez dentro del mismo registro Seguridad.
  La salida incluye las direcciones de los extremos y omite los nombres de cuenta y los mensajes
  del evento. El registro de Windows omite el extremo de destino, de modo que la coincidencia es
  única solo entre los flujos capturados. La actividad dentro de la sesión y la atribución a un
  sitio IIS requieren otras fuentes.

Para validarlo en un Windows Server de pruebas con Npcap, inicie el monitor antes de un acceso
autorizado por Escritorio Remoto. Abra **Visor de eventos → Registros de Windows → Seguridad**
y compare el número de registro, la hora UTC, la IP y el puerto de origen con el flujo mostrado.
Anote si la lectura del registro terminó y si hubo descartes en la captura. Si Windows omite
el puerto de origen, el resultado esperado es `unknown`. Esa prueba verifica el caso de evidencia
incompleta y deja pendiente la comprobación de una coincidencia positiva.

### Evidencia de inicios de sesión de SQL Server

Esta es una lectura bajo demanda de una instancia, y sigue sin nombres. El servicio WPShield también
registra de forma continua los inicios de sesión fallidos de SQL Server, de todas las instancias, en
el almacén de evidencia, con los nombres de login (vea [Ataques](#ataques) y la
[ADR 0009, enmienda 3](adr/0009-decidir-que-bloquear.md)).

La consulta lee el último minuto de **Registros de Windows → Aplicación** para una instancia local
del motor de SQL Server. La consulta independiente solo requiere permiso de lectura del registro
Aplicación. Funciona sin Npcap ni credenciales de SQL. Use `MSSQLSERVER` para la instancia
predeterminada. Para otra instancia, copie el sufijo del origen `MSSQL$<nombre>` que muestra el
Visor de eventos y respete las mayúsculas y minúsculas.

```powershell
wpshield network-monitor --sql-instance MSSQLSERVER --json
wpshield network-monitor --flows --interfaces "Ethernet" --ports 1433,3389 --rdp-port 3389 --sql-instance Example
```

Los eventos 18453, 18454 y 18455 acreditan un inicio de sesión exitoso. El 18456 acredita un
fallo. Su disponibilidad depende de la auditoría y el registro configurados en el servidor. El
lector selecciona el proveedor de la instancia y solo lee metadatos. Cada fila muestra el ID
del evento, el número de registro de Aplicación, la hora UTC y el resultado. El resultado
corresponde a la instancia. `FlowAttribution` queda como `unknown` incluso si solo un flujo TCP
usó su puerto habitual. La salida omite usuarios, mensajes del evento y sentencias SQL.
[Eventos de SQL Server](https://learn.microsoft.com/en-us/sql/relational-databases/errors-events/database-engine-events-and-errors-18000-to-18999) · [Proveedores del registro Aplicación](https://learn.microsoft.com/en-us/sql/relational-databases/performance/view-the-windows-application-log-windows-10)

La ventana admite hasta 256 registros coincidentes, del más reciente al más antiguo, con un
presupuesto de lectura de 500 ms. `ObservedOutcome` resume los registros obtenidos como
`success`, `failure`, `mixed` o `unknown`. Si la consulta termina sin coincidencias, el
resultado es desconocido, también si el proveedor está ausente. La consulta independiente
devuelve 0 para `read`, 2 para `limited` y 1 para `unavailable` o argumentos inválidos.
Con `--flows --json`, los datos aparecen bajo `SqlAudit`, junto a `Traffic` y el `RdpAudit`
opcional. Un mismo registro puede aparecer en ventanas consecutivas. Para validar en un servidor
de pruebas con auditoría existente, compare canal, proveedor, número de registro y hora UTC con
un inicio de sesión conocido en el Visor de eventos. El comando conserva la configuración de auditoría.

## Por qué debe ser separado

| Preocupación | WPShield.Gateway (M1/M2) | WPShield.NetworkSensor (propuesto) |
|---|---|---|
| Posición | Proxy inverso inline, solo loopback | Captura pasiva, proceso separado |
| Privilegios | Usuario normal, listener en loopback | Administrador, controlador Npcap |
| ¿Modifica IIS? | No | No |
| ¿Ve cuerpos de solicitud? | Solo muestras acotadas de multipart | Nunca |
| ¿Ve cadenas de consulta? | Nunca las registra | Nunca las registra |
| Exposición predeterminada | Loopback `127.0.0.1:10000` | Ninguna hasta que el operador lo habilite |

Mezclar un controlador de captura de paquetes dentro del gateway HTTP rompería la invariante de
loopback-only, requeriría privilegios de kernel dentro del camino de solicitud y tentaría a
inspeccionar cuerpos completos — todo prohibido por AGENTS.md y THREAT_MODEL.md.

## Responsabilidades del modo de metadatos HTTP

1. **Capturar solo metadatos.** IP origen/destino, puerto origen/destino, método HTTP, ruta de
   solicitud (cadena de consulta eliminada), código de estado de respuesta, tamaño del cuerpo,
   marca de tiempo y nombre de interfaz de red.
2. **Filtrar solo por puertos nombrados por el operador.** Un filtro BPF restringe la captura a
   los puertos listados en la configuración (predeterminado: ninguno — el sensor no captura nada
   hasta que se configure).
3. **Nunca capturar cuerpos completos, credenciales, cookies, encabezados de autorización,
   nonces, tokens ni cadenas de consulta completas.** Esto es estructural, no un umbral que se
   pueda bajar después.
4. **Emitir eventos en el sobre de log del gateway** (`timestamp`, `level`, `category`,
   `message`, `state`) para que un reporte forense y un log del gateway se correlacionen con los
   mismos nombres de campo.
5. **Falla cerrado.** Si falta Npcap, no hay elevación o la configuración es inválida, el sensor
   se niega a iniciar y escribe un mensaje de bloqueo claro.

## Lo que NO hace

- No vincula puertos 80/443 ni cambia los enlaces de IIS.
- No modifica reglas de URL Rewrite, ARR, grupos de aplicaciones ni ninguna configuración de IIS.
- No instala Npcap silenciosamente; el operador lo instala explícitamente.
- No ejecuta en modo promiscuo a menos que el operador lo elija explícitamente.
- No inspecciona, bufferiza ni almacena cuerpos de solicitud/respuesta.
- No bloquea tráfico. Solo observa e informa.
- No reemplaza los logs de IIS, Microsoft Defender ni un WAF.

## Configuración (`appsettings.NetworkSensor.json` o variables `WPSHIELD_NETWORKSENSOR_*`)

```json
{
  "NetworkSensor": {
    "Enabled": false,
    "Interfaces": [ "Ethernet", "vEthernet (WSL)" ],
    "Ports": [ 80, 443 ],
    "PromiscuousMode": false,
    "MaxEventsPerSecond": 1000,
    "OutputPath": "C:\\WPShield\\Logs\\network.ndjson",
    "Rotation": {
      "MaxFileSizeBytes": 104857600,
      "RetentionDays": 30
    }
  }
}
```

- `Enabled` predeterminado `false`. El sensor no captura nada hasta que se habilite explícitamente.
- `Interfaces`, cuando está presente, limita la captura a esos nombres de adaptador. Cuando está
  vacío, se usan todos los adaptadores que coincidan con el filtro de puertos.
- `Ports` es obligatorio cuando está habilitado. Lista vacía = no captura nada.
- `PromiscuousMode` predeterminado `false`. `true` es una elección explícita del operador,
  registrada como evento de nivel blocker.
- `MaxEventsPerSecond` limita la tasa de emisión para que el sensor no se convierta en un
  amplificador de ruido.
- `OutputPath` es un archivo que el sensor escribe; es la única escritura que hace el componente.

## Modelo de evento (JSON Lines, sobre del gateway)

Cada línea emitida es un objeto JSON:

```json
{
  "timestamp": "2026-10-20T14:32:07.1234567Z",
  "level": "Information",
  "category": "WPShield.NetworkSensor",
  "message": "Solicitud HTTP observada",
  "state": "observed",
  "requestId": "ns-1a2b3c4d-...",
  "interface": "Ethernet",
  "srcIp": "192.0.2.10",
  "dstIp": "192.0.2.1",
  "srcPort": 51422,
  "dstPort": 443,
  "method": "POST",
  "path": "/wp-admin/admin-ajax.php",
  "statusCode": 200,
  "bodySizeBytes": 12450,
  "tls": true
}
```

Solo campos seguros para la privacidad. `path` es la ruta de solicitud **sin** la cadena de
consulta. Nunca aparecen `Authorization`, `Cookie`, `Set-Cookie`, contenido del cuerpo ni cadena
de consulta completa.

## Contratos (C#)

Estos contratos viven en `WPShield.NetworkSensor` y hacen referencia solo a
`WPShield.Abstractions` para tipos compartidos cuando proceda.

```csharp
namespace WPShield.NetworkSensor;

public sealed class NetworkSensorConfiguration
{
    public bool Enabled { get; init; }
    public IReadOnlyList<string> Interfaces { get; init; } = [];
    public IReadOnlyList<int> Ports { get; init; } = [];
    public bool PromiscuousMode { get; init; }
    public int MaxEventsPerSecond { get; init; } = 1000;
    public string OutputPath { get; init; } = string.Empty;
    public RotationConfiguration Rotation { get; init; } = new();
}

public sealed class RotationConfiguration
{
    public long MaxFileSizeBytes { get; init; } = 100_000_000;
    public int RetentionDays { get; init; } = 30;
}

public sealed record NetworkEvent
{
    public required DateTimeOffset Timestamp { get; init; }
    public required string Level { get; init; }
    public required string Category { get; init; }
    public required string Message { get; init; }
    public required string State { get; init; }
    public required string RequestId { get; init; }
    public required string InterfaceName { get; init; }
    public required string SourceIp { get; init; }
    public required string DestinationIp { get; init; }
    public required int SourcePort { get; init; }
    public required int DestinationPort { get; init; }
    public required string HttpMethod { get; init; }
    public required string Path { get; init; } // cadena de consulta eliminada
    public required int StatusCode { get; init; }
    public required long BodySizeBytes { get; init; }
    public required bool Tls { get; init; }
}

public interface INetworkSensor : IAsyncDisposable
{
    Task StartAsync(CancellationToken cancellationToken);
    Task StopAsync(CancellationToken cancellationToken);
    bool IsRunning { get; }
}

public interface INetworkEventSink
{
    Task WriteAsync(NetworkEvent @event, CancellationToken cancellationToken);
}
```

## Flujo de captura

```
El operador habilita NetworkSensor
        │
        ▼
Validar configuración (puertos no vacíos, Npcap presente, elevación)
        │
        ▼
Construir filtro BPF: "tcp port 80 or tcp port 443"
        │
        ▼
Abrir captura en vivo en interfaces seleccionadas (sin modo promiscuo por defecto)
        │
        ▼
Para cada paquete:
  ├─ Analizar Ethernet/IP/TCP
  ├─ Si el puerto destino no está en la lista configurada → omitir
  ├─ Intento de análisis HTTP ligero (método, ruta, estado, tamaño)
  ├─ Eliminar cadena de consulta de la ruta
  ├─ Emitir NetworkEvent al receptor (JSON Lines)
  └─ Aplicar cubeta de tokens MaxEventsPerSecond
        │
        ▼
Rotar archivo de salida al alcanzar el límite de tamaño; purgar archivos más antiguos que RetentionDays
```

## Requisitos de seguridad

- **Npcap es una dependencia externa.** El sensor la referencia pero nunca la descarga ni la instala.
- **Se requiere elevación.** El proceso debe ejecutarse como Administrador. Falta de elevación es un bloqueador de inicio, no un modo degradado.
- **Sin cambios de cuenta de servicio privilegiados.** El sensor no crea servicios de Windows, no cambia ACLs ni modifica IIS.
- **Los eventos son escrituras de solo añadido.** La rotación reemplaza archivos pero nunca edita contenido existente.
- **Sin captura predeterminada.** `Enabled: false` y `Ports` vacío significa que no se observa ningún paquete.

## Integración con los hitos (milestones)

| Hito | Relación |
|---|---|
| M4 Observabilidad | Los eventos de NetworkSensor alimentan la misma corriente de eventos estructurados; los patrones de rotación/retención se alinean. |
| M5 Dashboard | Vista de solo loopback en el dashboard de eventos de NetworkSensor; autenticación de Windows antes de cualquier uso remoto. |
| M7 Activación controlada | Si WPShield se coloca eventualmente frente a IIS vía ARR (M7), el gateway ya ve tráfico HTTP; NetworkSensor es visibilidad complementaria en capa de red, no redundante. |

## Fuera del alcance de este diseño

- Inyección o bloqueo de paquetes.
- Descifrado de cargas TLS (solo metadatos del handshake: `tls: true`).
- Firmas de prevención de intrusiones.
- Integración con interna de WordPress (base de datos, `wp_options`, etc.).

## Pasos siguientes

1. Agregar `src/WPShield.NetworkSensor/` con destino `net10.0-windows`.
2. Agregar SharpPcap + PacketDotNet a `Directory.Packages.props`.
3. Implementar enlace y validación de configuración.
4. Implementar construcción de filtro BPF y bucle de captura en vivo.
5. Implementar receptor de eventos JSON Lines con rotación.
6. Agregar pruebas unitarias para validación de configuración, eliminación de cadena de consulta y serialización de eventos.
7. Agregar prueba de integración con un servidor HTTP sintético local y captura en loopback (requiere Npcap en la pierna de CI).
8. Escribir `docs/en/network-sensor-design.md` como espejo de este documento.
