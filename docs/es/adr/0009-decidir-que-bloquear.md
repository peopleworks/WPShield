# ADR 0009 — Decidir qué bloquear

- **Estado:** Aceptada el 2026-11-25, con las enmiendas de abajo
- **Deciden:** Pedro Hernández (mantenedor)
- **Afecta a:** `WPShield.Evidence`, el recolector de evidencia, el catálogo de ajustes, `wpshield`, la
  vista Ataques y la ventana Protección del escritorio, y la herramienta MCP `decisions`

## Contexto

El ADR 0006 decidió *que* WPShield bloquea en todo el servidor y *cómo* el kernel descarta el tráfico.
El ADR 0007 le dio a WPShield un almacén con una tabla `decisions` que todavía nadie llena. Lo que
ninguno decide es **qué dirección merece un bloqueo, durante cuánto tiempo y qué direcciones nunca lo
merecen**. Es lo primero que ve un usuario: la ventana principal de RdpGuard es un recuento de
direcciones bloqueadas, y un panel de Protección de WPShield sería igual. También es lo que más puede
perjudicar al operador: los administradores legítimos del servidor del incidente se conectan desde
direcciones dinámicas detrás de operadoras móviles, y una regla que bloquee una de ellas deja fuera a
la persona que tendría que arreglarlo.

La evidencia disponible son los inicios de sesión fallidos de Windows (4625 del registro de seguridad
y RdpCoreTS 140), emparejados para que un intento cuente una vez. Su dirección de origen la confirmó un
establecimiento TCP, así que es evidencia que el remitente no puede falsificar (ADR 0006, sección 5).
El incidente mostró cuatro patrones: direcciones sueltas con miles de intentos, una red /24 enviando
desde dos docenas de direcciones, nombres inexistentes probados en masa, y una botnet que enviaba una
sola petición por dirección.

## Decisión

**Un motor de decisión convierte los inicios de sesión fallidos en vivo en decisiones con una regla,
un motivo y una expiración. Empieza en Monitor: cada decisión se registra como "bloquearía" y no se
aplica nada.** El modo Block solo se puede elegir cuando exista el mecanismo del ADR 0006 y haya
superado su validación.

### 1. Solo evidencia en vivo

El motor ve los registros que llegan después de arrancar el proceso, ya emparejados. Nunca se le
entrega historia leída al arrancar, y nunca reconstruye su estado desde la tabla `decisions` (ADR 0007,
sección 5). Un reinicio lo olvida todo, lo que cuesta como mucho una ventana más de intentos antes de
volver a decidir; es el precio de que un bloqueo nunca sobreviva al proceso que lo hizo.

### 2. Reglas

Identificadores estables, sin traducir. Los umbrales de cada regla son ajustes (sección 6).

| Regla | Se activa cuando | Decisión | Por defecto |
| --- | --- | --- | --- |
| `HOST-AUTH-001` | Una dirección falla N veces en W minutos | bloquearía la dirección durante D | 10 en 10 min, 60 min |
| `HOST-AUTH-002` | Una dirección prueba M nombres de cuenta que **no existen** en W | bloquearía la dirección durante D | 4 en 10 min, 6 h |
| `HOST-AUTH-003` | K direcciones distintas de una /24 (IPv4) o /64 (IPv6) fallan en W | bloquearía la red durante D | 8 en 10 min, 60 min |
| `HOST-AUTH-004` | Una cuenta **existente** falla desde A direcciones distintas en W | solo informa, no bloquea | 10 en 10 min |

`HOST-AUTH-002` es más rápida que la `001` a propósito: un compañero que se equivoca de contraseña
nombra una cuenta real; adivinar nombres es lo que hacen los atacantes. `HOST-AUTH-004` informa en vez
de bloquear porque el ataque que detecta está repartido entre direcciones que la 001 y la 003 atienden
a medida que se acumulan, y bloquear cada dirección que tocó una cuenta bloquearía redes compartidas
enteras.

Los valores por defecto de RdpGuard son 3 fallos en 24 horas y un bloqueo de 24 horas. WPShield empieza
menos agresivo con las contraseñas equivocadas y más agresivo con los nombres adivinados, y la primera
semana en Monitor en un servidor real es la que los ajusta.

### 3. Reincidentes

Una dirección que vuelve a activar una regla en los 7 días siguientes a una decisión anterior recibe
el doble de la duración anterior, hasta 7 días. La memoria de las decisiones anteriores vive en el
proceso (sección 1).

### 4. Direcciones contra las que el motor nunca decide

Se comprueban al tomar la decisión y otra vez al aplicarla:

- la **lista de permitidos** (`defense.allow`: direcciones y redes canónicas, ninguna más amplia que
  /16 o /48);
- toda dirección **asignada al propio servidor**, loopback, link-local y la dirección no especificada:
  los sitios de un servidor compartido llaman a la dirección pública del propio servidor;
- los **rangos privados** (RFC 1918, ULA, CGNAT 100.64/10), salvo que `defense.include_private` sea true;
- una dirección que **tiene una sesión de Escritorio remoto** en ese momento (la protección contra
  quedarse fuera del ADR 0006; la enmienda 2 dice qué cuenta como sesión). Si no se puede leer la
  tabla de conexiones, la decisión se rechaza, no se toma: "nadie pudo mirar" no es "no hay nadie
  conectado".

Una decisión que la lista detuvo se registra como `protected`, con el motivo, para que el operador vea
qué le habría pasado a una dirección en la que confía.

### 5. Acotado

El estado por dirección, por red y por cuenta guarda como máximo 100 000 entradas cada uno y descarta
la vista hace más tiempo. Como máximo hay 10 000 decisiones activas; por encima, las nuevas se rechazan
y el rechazo se registra. La expiración también se registra (`expire`), para que el historial diga
cuándo terminó un bloqueo.

### 6. Ajustes

Entradas nuevas del catálogo, validadas y auditadas como todo ajuste (enmienda del ADR 0007):
`defense.mode` (solo se acepta `monitor` mientras no exista el mecanismo de bloqueo; `NextStart`),
`defense.allow`, `defense.include_private` y, para cada regla, su número, su ventana y su duración.
Cambiar un umbral se aplica en la siguiente evaluación (`NextUse`) y lo dice.

### 7. Visible

Cada decisión va a la tabla `decisions` del almacén con su regla, su objetivo, su motivo (los recuentos
que la activaron), el canal de evidencia que la pidió, el modo y la expiración. La CLI gana una vista
de decisiones activas y recientes, la vista Ataques del escritorio muestra "bloquearía" por dirección,
la herramienta MCP `decisions` ya lee la tabla, y la ventana Protección las cuenta.

## Consecuencias

- **Los umbrales estarán mal al principio.** Monitor existe para que eso se mida y no se sufra.
- **Las direcciones compartidas** (NAT de operadora, una oficina detrás de una dirección) son el
  principal riesgo de falsos positivos. La lista de permitidos, la exclusión de rangos privados, el
  enfoque de la regla de adivinanzas en nombres inexistentes y la protección de sesiones RDP son las
  cuatro respuestas; los registros `protected` muestran dónde actuaron.
- **La botnet de una petición por dirección no se detiene** con ninguna regla por dirección. La
  comparativa debe mostrarla como hueco conocido.

## Alternativas consideradas

- **Los valores por defecto de RdpGuard.** Demasiado agresivos para administradores detrás de NAT de
  operadora, y tratan igual una contraseña equivocada que un nombre adivinado.
- **Fuentes de reputación o listas de bloqueo compartidas.** Otro grado de evidencia (la observación de
  otro); una decisión posterior.
- **Guardar las decisiones y restaurarlas al arrancar.** Rechazado por el ADR 0006 y el ADR 0007:
  convierte cada error pasado en uno permanente.

## Cuándo revisar esta decisión

- Tras una semana de Monitor en el servidor del incidente: comparar los registros `would block` y
  `protected` con lo que el operador esperaba, y ajustar los valores por defecto en una enmienda
  fechada.
- Cuando el mecanismo del ADR 0006 supere su validación: permitir `defense.mode = block`, en su propio
  cambio.

## Enmienda - como se construyó (2026-11-25)

El motor se entregó en Monitor con estas diferencias respecto al texto anterior. Cada una cierra un
hueco que el texto dejaba abierto; ninguna amplía contra qué puede decidir el motor.

- **Una reincidencia se mide desde el final de la decisión anterior**, no desde su inicio. Medida
  desde el inicio, una dirección liberada tras una decisión de 7 días que reincidiera enseguida volvería
  a 60 minutos.
- **Mientras una decisión está vigente, los fallos del objetivo se ignoran**, igual que un bloqueo
  aplicado los habría descartado. Un registro por decisión, no uno por intento.
- **Un objetivo protegido no se reconsidera durante la duración de la regla, y uno rechazado durante
  una ventana.** Un dato que sigue sin poder leerse produce un registro `refused` por ventana.
- **Si no se pueden leer las direcciones del propio servidor, la decisión también se rechaza**, igual
  que con la tabla de Escritorio remoto.
- **`HOST-AUTH-004` no nombra ninguna cuenta.** Su objetivo es la dirección que completó el patrón. La
  herramienta MCP `decisions` devuelve objetivos y motivos sea cual sea `mcp.detailed_records`, así
  que un nombre de cuenta en un motivo saldría del servidor por una puerta que de otro modo está cerrada.
- **Un segundo límite:** 1 000 000 elementos dentro de cada mapa, además de las 100 000 entradas,
  porque contar entradas no acota la memoria. Los ajustes de recuento llegan como mucho a 100, 50, 64 y
  100.
- **Una parada limpia termina todas las decisiones y lo registra** (`expire`), porque es cuando
  terminaría un bloqueo aplicado. "Vigente" significa tomada desde el arranque del motor en este
  proceso, sin expirar, y solo mientras el recolector está registrando.
- **Caso límite conocido:** cuando la lectura inicial contiene un 4625 y su 140 emparejado llega en
  vivo, el motor ve ese único intento.

Los ajustes, el vocabulario de acciones y `wpshield decisions` están documentados en
[el diseño del sensor de red](../diseno-sensor-red.md).

## Enmienda 2 - una conexión no es una sesión (2026-11-30, aceptada por Pedro Hernández)

**Esta enmienda amplía contra qué puede decidir el motor.** La sección 4 protege una dirección que
tiene una sesión de Escritorio remoto. Tal como se construyó, contaba como sesión cualquier conexión
establecida al puerto de Escritorio remoto, y el propio intento de un atacante es una de ellas.

**Lo que midió el servidor real.** En 7 días de Monitor con cobertura parcial se llegó a 34
decisiones, y esta comprobación detuvo 10 (el 29 %). Esas 10 eran sobre tres direcciones sueltas, y
nueve eran de `HOST-AUTH-002`, nombres que no existen. El operador dice que ninguna de las tres es
suya. Windows no había registrado ningún inicio de sesión de Escritorio remoto desde ellas, ni desde
su /24 o /64, en un registro que cubre los 7 días y llega a antes del último arranque de Windows. La
cobertura era parcial, así que 10 es un mínimo. No se sabe por qué estaban conectadas en ese momento:
por un intento aún abierto o por una conexión mantenida a propósito.

**Decisión.** Una dirección tiene una sesión de Escritorio remoto cuando se cumplen las dos cosas:

- tiene **ahora** una conexión establecida al puerto de Escritorio remoto;
- Windows registró **desde que arrancó** un inicio de sesión (evento 21) o una reconexión (25) desde
  esa dirección, en `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational`.

Una red queda protegida cuando una de sus direcciones cumple las dos. El resto de la sección 4 no
cambia, y si no se pueden leer las conexiones, la decisión se sigue rechazando.

**Ante la duda, nunca se protege menos que antes.** Toda conexión cuenta como sesión, igual que antes,
cuando:

- el registro no se puede leer, está desactivado, contiene un evento que no encaja con su plantilla, o
  hacen falta más de 2000 eventos o 2 segundos para leerlo;
- es posible que el registro no llegue hasta el arranque de Windows;
- una sesión abierta no coincide con ninguna conexión, como puede pasar detrás de una puerta de enlace
  de Escritorio remoto, o no se puede leer su dirección. Una sesión de consola (`LOCAL`) no necesita
  conexión.

La decisión se registra como `protected` con un motivo propio, para que nunca se confunda con una
sesión comprobada: `connected to Remote Desktop; its logons could not be checked (access-denied)` o
`connected to Remote Desktop; an open session matches no connection`.

**Cómo se lee.**

- Es una lectura en vivo, después de leer las conexiones, como mucho una vez por evaluación y solo
  cuando el objetivo tiene una conexión. Nunca usa la captura `rdp_sessions` del ADR 0013: los datos
  del host no llegan al motor.
- Una sesión está abierta cuando, entre sus inicios, cierres (23), desconexiones (24) y reconexiones
  desde el arranque de Windows, lo más reciente es un inicio o una reconexión. El nombre de usuario
  nunca se lee.
- También cuenta un inicio de hasta un día antes del arranque calculado. El arranque es la hora actual
  menos el tiempo que Windows lleva encendido, así que si el reloj se corrige después de un inicio,
  ese inicio podría quedar antes del arranque.

**Quién lo lee.** WPShield es una herramienta para administradores, y sus requisitos los cumple un
administrador. Eso no convierte al servicio en administrador: también ejecuta el gateway, que procesa
tráfico de Internet, así que sigue siendo `NT SERVICE\WPShield`. El requisito es el que ya tiene el
registro de Seguridad: un administrador agrega el servicio a Lectores del registro de eventos. En el
PC con Windows 11 donde se construyó, los permisos del registro permiten leerlo a ese grupo y a
cualquier servicio. Todavía no se ha comprobado con el servicio en el servidor real. Si no puede
leerlo, el motivo dice `access-denied` y la comprobación funciona como antes.

**Lo que cuesta.**

- Quien falle muchas veces **antes** de iniciar sesión ya no queda protegido por estar conectado. La
  solución es la lista de permitidos: agrega tu dirección antes de que se aplique ningún bloqueo y
  actualízala cuando cambie.
- **La regla anterior puede volver sin que nada falle.** El registro tiene un tamaño fijo (1 MB en el
  PC donde se construyó) y sobrescribe sus eventos más antiguos. Cuando ya no llega hasta el arranque
  de Windows, el motivo dice `log-too-short`, y si hay más de 2000 de los eventos que se leen,
  `log-limit`. Otros eventos también lo llenan. No se comprobó si los intentos fallidos escriben en
  él, por ejemplo en un servidor sin autenticación a nivel de red (NLA): si lo hacen, un atacante
  podría hacer que vuelva la regla anterior. Un administrador puede ampliar el registro a mano, lo
  que solo ayuda con `log-too-short`. WPShield nunca lo cambia.
- Si el registro estaba desactivado cuando alguien inició sesión y se activó después, falta ese inicio
  y nada lo indica.
- Una dirección compartida por un operador que inició sesión y un atacante sigue protegida mientras
  cualquiera de los dos esté conectado.
- En el único servidor medido, la dirección registrada coincidió con la conexión, en una sesión
  directa. En otros, la protección es el tercer caso de arriba, y solo funciona mientras esa sesión
  está abierta.

**Lo que no cambia aquí.** El aplicador del ADR 0006 no está en `main`. Su propia protección contra
quedarse fuera sigue contando cualquier conexión, y necesita su propia enmienda y su propio cambio.

**Revisar** cuando el servidor real lleve una semana con esto: comparar los registros `would-block` y
`protected` con los números de arriba, por motivo.

## Enmienda 3 - inicios de sesión de SQL Server (2026-12-09, aceptada por Pedro Hernández)

**Esta enmienda amplía aquello contra lo que el motor puede decidir.** Los inicios de sesión fallidos
de SQL Server son evidencia en vivo, como los de Windows, y los nombres de login de SQL Server se
guardan como se guardan los nombres de cuenta. Pedro Hernández decidió ambas cosas el 2026-12-09.

**Qué se lee.** El evento 18456 del registro de aplicación, escrito por una instancia del motor de
base de datos: el proveedor es `MSSQLSERVER` o `MSSQL$<instancia>`, y se comprueba en el código
porque el lenguaje de consulta del registro de eventos no admite prefijos. De cada registro, el
recolector guarda el login, un código de motivo y la dirección del cliente.

| Motivo de SQL Server | Código | Dice que el login existe |
| --- | --- | --- |
| Password did not match that for the login provided. | `bad-password` | sí |
| Could not find a login matching the name provided. | `unknown-account` | no |
| An error occurred while evaluating the password. | `disabled` | sí: un login deshabilitado y una contraseña incorrecta |
| An attempt to login using SQL authentication failed. Server is configured for Windows (or Integrated) authentication only. | `sql-auth-off` | no se sabe |
| cualquier otro | `other` | no se sabe |

- **El texto del motivo nunca se guarda.** SQL Server escribe en él la base de datos que pidió el
  cliente, que es texto elegido por el cliente. Solo una frase exacta en inglés se convierte en código.
- **Solo los que llegan por la red.** No se leen `<local machine>`, una canalización con nombre ni una
  dirección de bucle local. En el PC donde se construyó, cada 18456 venía de una aplicación local con
  una cadena de conexión vieja. Guardados, habrían encabezado la vista Ataques, convertido un login
  real del servidor en su "cuenta más probada" y no le habrían dado al motor nada sobre lo que actuar.

**Cómo los cuentan las reglas.**

- Los fallos de una dirección se suman entre servicios: diez contraseñas incorrectas de SQL Server y
  diez inicios fallidos de Escritorio remoto son veinte fallos para `HOST-AUTH-001` y `HOST-AUTH-003`,
  con los mismos umbrales.
- Una cuenta pertenece a su servicio: el login `sa` de SQL Server y una cuenta `sa` de Windows son dos
  cuentas para `HOST-AUTH-002` y `HOST-AUTH-004`.
- Un inicio de sesión de SQL Server nunca se empareja con un registro de Windows. La autenticación de
  SQL no escribe un 4625 junto a su 18456.
- `sql-auth-off` es un fallo para `HOST-AUTH-001` y nunca prueba que un nombre exista o no.
- Una decisión que pidió SQL Server lo dice: su `requested_by` es `mssql-18456`.

**Cobertura propia.** El sensor de SQL Server registra sus intervalos con el origen `sql-logons`,
aparte del `auth-failures` del recolector de inicios de sesión de Windows, así que ninguno responde
por el otro. Un registro que no puede leer es su propio hueco, con su motivo: los inicios de sesión de
Windows se siguen registrando y el sensor lo vuelve a intentar cada minuto. El primer arranque
recupera hasta donde llega la retención de registros detallados, como mucho 20.000 registros; los
siguientes retoman donde terminó su cobertura. La recuperación se guarda y nunca se decide sobre ella,
igual que la de Windows.

**Medido.**

- En el PC donde se construyó (SQL Server 17.0, en inglés): un login inexistente y un `sa`
  deshabilitado, probados por la red, escribieron el segundo y el tercer motivo de la tabla, cada uno
  con `[CLIENT: <dirección>]`.

**Límites conocidos.**

- Una instancia cuya auditoría de inicios de sesión no registra los fallidos no escribe ningún 18456,
  y el sensor no puede distinguir eso de una instancia tranquila. El dato del host `sql_login_audit` lee
  ese ajuste y todo el que lee estos registros lo dice ([ADR 0013, enmienda 2](0013-datos-del-host-y-centro-de-mando.md)).
- Una instancia traducida escribe los motivos en su idioma: cada intento es `other`, que cuenta para
  `HOST-AUTH-001` y `HOST-AUTH-003` y nunca para `HOST-AUTH-002` ni `HOST-AUTH-004`.
- Los intentos mientras un login está bloqueado (18486) y los logins caducados o que deben cambiar la
  contraseña (18487, 18488) son otros eventos y todavía no se leen.
- Los agregados por hora suman los dos servicios. Pasada la retención de registros detallados, ya no
  se sabe de qué servicio vino un intento; los conteos siguen siendo exactos.

**Revisar** cuando el servidor lleve una semana con esto: comparar las decisiones que pidió
`mssql-18456` con lo que el operador esperaba.
