# Despliegue

Cómo WPShield llega a un servidor Windows y se pone delante de un sitio en producción, y cómo
quitarlo. Tres scripts y cuatro pasos manuales en IIS.

> **WPShield es una vista previa de investigación y no está aprobado para tráfico de producción.**
> Los pasos de enrutamiento suponen un sitio de laboratorio en modo `Monitor` y una marcha atrás ensayada.

Para recopilar evidencia, instala el servicio y usa el [modo de solo recolección](#recolectar-sin-ruta-de-tráfico).
El gateway permanece en loopback durante M1 y M2. Configurar el tráfico de IIS es un paso manual de laboratorio.

## La forma del asunto

| Paso | Quién lo hace | Por qué |
| --- | --- | --- |
| `wpshield publish` | máquina de compilación | Compilación autocontenida `win-x64`, archivada con checksum. |
| `Invoke-WPShieldTriage.ps1` | servidor | ¿Este servidor ya está comprometido? Un gateway delante de un webshell existente protege la entrada, no lo que ya está dentro. |
| `wpshield preflight` | servidor | ¿Puede funcionar aquí la ruta de tráfico? Despeje todo bloqueante. |
| `wpshield install` | servidor | Directorios, ACLs, servicio, identidad de mínimo privilegio. |
| **IIS: los ajustes de ARR** | **a mano** | Son de servidor entero. Vea la advertencia. |
| `wpshield setup --site <nombre>` | servidor | Pone un sitio detrás de WPShield: ensayado, verificado y revertido si falla. |
| **IIS: verificar y observar** | **a mano** | Modo Monitor, leyendo el registro, antes de bloquear nada. |
| `wpshield uninstall` | servidor | Revierte la instalación. **No** es una marcha atrás por sí solo. |

Nada de aquí toca IIS por sí solo. `wpshield setup` y `wpshield enable` cambian un sitio, el que usted nombra, y lo devuelven a
como estaba si deja de responder ([ADR 0005](adr/0005-poner-wpshield-en-la-ruta.md)). Los ajustes del servidor, los
certificados, el DNS y las reglas de cortafuegos siguen siendo suyos, porque en un servidor compartido afectan a aplicaciones
que no tienen nada que ver con WPShield. `Test-WPShieldScripts.ps1` rompe la compilación si aparece un cmdlet que escriba en
IIS dentro de cualquier script.

## 1. Compilar

```powershell
wpshield publish
```

Produce `artifacts\wpshield-<versión>-win-x64-RESEARCH-PREVIEW-NOT-FOR-PRODUCTION\`, lo mismo como
`.zip`, y un `.sha256` al lado. Verifique el checksum después de copiar — un archivo que llega dañado
no es una hipótesis.

**Autocontenida, a propósito.** Una compilación dependiente del framework es más pequeña y funciona
donde esté instalado el runtime correspondiente. Esta publica autocontenida de todos modos, porque el
servidor para el que WPShield está escrito es compartido: una máquina con decenas de aplicaciones
ajenas, donde el parche que otra persona aplique al runtime compartido no debería poder detener el
gateway de seguridad.

**Sin recorte.** El recorte reduciría bastante el tamaño y también eliminaría en silencio tipos que el
enlace de configuración y la inyección de dependencias resuelven por reflexión. Un gateway que no
arranca a las 3 de la mañana porque un recortador quitó un enlazador es peor que un directorio grande.

La publicación se niega a producir un artefacto que contenga `appsettings.Local.json`, y borra la
salida si lo encuentra. Ese archivo lleva nombres de host y topología reales y nunca debe entrar en un
paquete de despliegue.

También rechaza un directorio donde el gateway o `wpshield.exe` encontrarían una biblioteca de otra
versión que aquella con la que se compilaron, o un parche más antiguo
([ADR 0003, enmienda 1](adr/0003-herramientas-de-operador-en-dotnet.md)). Los dos comparten una copia
de cada archivo, y una dependencia que pasa a uno solo de ellos a otra versión lo deja con una copia
que no puede cargar, o deja al otro con una con la que nunca se probó, mientras todas las pruebas
pasan. El rechazo nombra los archivos. Se responde moviendo la dependencia para los dos programas o
reteniéndola, nunca instalando el directorio.

## 2. Triage primero

Si hay alguna duda sobre el servidor, corra [la herramienta de triage](herramienta-de-triage.md) antes
que nada. Poner un gateway delante de un sitio ya comprometido protege la vía de entrada — no hace
nada con los shells que ya están en disco, y no expulsa a un intruso que se movió fuera de la raíz web.

## 3. Verificación previa

```powershell
wpshield preflight --output preflight.jsonl
```

Solo lectura. Despeje todo bloqueante antes de continuar, y repita hasta que no quede ninguno. Vea
[verificación previa](verificacion-previa.md) para qué significa cada comprobación. Termina imprimiendo
el `appsettings.Local.json` a usar, rellenado con los sitios que encontró.

## 4. Instalar

Primero en seco. `--dry-run` imprime los pasos sin aplicar cambios y funciona sin elevación.

```powershell
wpshield install --path C:\staging\wpshield --dry-run
```

Después, elevado:

```powershell
wpshield install --path C:\staging\wpshield --config C:\staging\appsettings.Local.json
```

`--path .` y una ruta que termina en `\` son válidas. El paquete debe estar en una carpeta propia, fuera de la instalación.

Lo que hace:

- **Se niega a correr si `--install-path` o `--log-path` está dentro de un directorio que IIS sirve**, antes
  de haber creado, copiado o registrado nada. `--allow-web-root-paths` lo permite con advertencia.
- Crea `C:\Program Files\WPShield`, `C:\ProgramData\WPShield\logs` y
  `C:\ProgramData\WPShield\evidence`, el directorio del almacén de evidencia (vea
  [el recolector de evidencia](#el-recolector-de-evidencia-y-event-log-readers) más abajo).
- Copia la compilación, y la configuración del operador si le pasa una.
- **Escribe la ruta de registros en `Logging:File:Directory` del `appsettings.json` instalado.** Crear
  y endurecer un directorio del cual nunca se le habló al gateway no endurece nada; sólo reporta que
  sí.
- Registra un servicio llamado `WPShield`, y jamás ningún otro.
- Le da la **cuenta virtual `NT SERVICE\WPShield`** — sin contraseña que guardar en ningún sitio, sin
  cuenta que administrar, y con una identidad por servicio que sí se puede nombrar en una ACL.
- Reemplaza los permisos de los tres directorios por tres entradas: SYSTEM y el grupo local de
  administradores con control total, y la cuenta del servicio con **lectura y ejecución** en los
  binarios y **modificación** en los registros y en el almacén de evidencia. La herencia se desactiva
  y las entradas heredadas se descartan en vez de copiarse, porque copiarlas conserva exactamente el
  acceso amplio que esto quita.
- Configura el servicio para reiniciarse tras una caída: 5s, 15s, 60s.

**Sobre un servicio que ya existe**, además:

- **Le cambia la cuenta, sea como sea el servicio.** Un servicio con permiso para interactuar con el escritorio solo puede
  correr como LocalSystem, y Windows rechaza la cuenta nueva con el error 87. La instalación quita ese permiso en el
  mismo paso.
- **Hace que arranque con Windows,** si estaba deshabilitado o en manual, y dice cómo estaba.
- **Conserva su configuración.** Si `--config` trae un `appsettings.Local.json` distinto, el que había queda al lado como
  `appsettings.Local.json.<hora UTC>.bak`.

`wpshield status` muestra la cuenta, cuándo arranca el servicio y dónde está instalado.

Los principales se conceden por SID conocido, no por nombre. `BUILTIN\Administrators` es
`BUILTIN\Administradores` en un Windows en español, y un script que concede por nombre allí no concede
nada, en silencio.

El instalador arranca el servicio solo con `--start` y una configuración local instalada. Esa
configuración puede seleccionar el modo de solo recolección o nombrar los sitios de laboratorio.

### Por qué importan los permisos del directorio de registros

`C:\ProgramData` concede lectura a `BUILTIN\Users` por omisión. Un registro de WPShield lleva rutas de
peticiones, aciertos de reglas y direcciones de cliente, así que en un servidor con aplicaciones de
otras personas ese valor por omisión lo haría legible por toda cuenta de la máquina. `PRE-016` reporta
esa condición; la instalación no puede ser lo que la crea.

### Por qué el instalador escribe la ruta además de endurecerla

Durante una versión, esos dos pasos no coincidían. El instalador creaba `C:\ProgramData\WPShield\logs`,
quitaba la herencia, le daba **modificación** a la cuenta de servicio e imprimía `Logs to:
C:\ProgramData\WPShield\logs`. Nunca se lo dijo al gateway. El gateway leía `Logging:File:Directory`,
que se publicaba como el relativo `logs`, lo resolvía contra su raíz de contenido e intentaba escribir
junto a sus propios binarios — el directorio que este mismo instalador deja deliberadamente en
**lectura y ejecución** para esa cuenta. Toda escritura fallaba. El fallo se anunciaba por la salida de
error estándar, para la cual un servicio de Windows no tiene consola.

Una instalación hecha según el manual producía cero evidencia y no decía nada al respecto. Al operador
se le había dicho, en pantalla, que el registro estaba en un directorio endurecido.

Cambiaron dos cosas. El instalador escribe la ruta que endureció en la configuración que el gateway
lee, y el gateway **se niega a arrancar** cuando no puede escribir ahí. `Test-WPShieldScripts.ps1`
ahora comprueba que el valor por omisión de `-LogPath` y el `Logging:File:Directory` publicado nombren
el mismo directorio, y ejercita la edición contra una copia real del archivo publicado.

### El recolector de evidencia y Event Log Readers

El servicio registra continuamente los **inicios de sesión fallidos de Windows** y **de SQL
Server**, la **evidencia W3C de IIS** y los **datos del host**
en el almacén local de evidencia de la [ADR 0007](adr/0007-almacen-local-de-evidencia.md),
`C:\ProgramData\WPShield\evidence\wpshield-evidence.db`. Corre dentro del proceso del gateway,
porque hay un solo servicio de WPShield. Al arrancar se pone al día desde los registros de Windows a
partir del último evento de Seguridad que guardó (como mucho la retención detallada, 14 días por
omisión) — así, los días de 4625 que un registro de Seguridad denegado no pudo darle se leen en cuanto
se concede el acceso —, luego los sigue en vivo, escribe cada dos segundos, poda cada hora y registra la **cobertura**: qué
periodos leyó, cuáles no pudo leer y por qué. Un periodo tranquilo y uno sin registrar nunca se ven
iguales.

El historial guardado nunca restaura un bloqueo. El motor de decisiones de accesos en vivo permanece
en Monitor. Los lectores de IIS y de datos del host solo registran evidencia.

Los inicios fallidos de SQL Server (evento 18456, de cada instancia del motor de base de datos del
host) salen del **registro de aplicación**, que la cuenta del servicio lee sin pertenecer a ningún
grupo, y solo los que llegan por la red: uno desde el propio host no se lee. Tienen su propia
cobertura (`sql-logons`), así que un registro de aplicación ilegible es un hueco solo de SQL Server,
que se reintenta cada minuto y nunca detiene la recolección de inicios de Windows. Una instancia solo
escribe el 18456 mientras su auditoría de inicios de sesión registra los fallidos, que es lo
predeterminado en SQL Server; WPShield nunca cambia ese ajuste, y `wpshield host sql` dice si
[cada instancia los escribe](datos-del-host.md#escribe-sql-server-sus-inicios-fallidos).
[ADR 0009, enmienda 3](adr/0009-decidir-que-bloquear.md)

Para leer el evento 4625 de Seguridad, añade la cuenta del servicio a **Lectores del registro de
eventos** desde PowerShell elevado. El SID funciona en cualquier idioma de Windows. **No ejecutes el
servicio como administrador:** también ejecuta el gateway.

```powershell
Add-LocalGroupMember -SID S-1-5-32-573 -Member 'NT SERVICE\WPShield'
Restart-Service WPShield
```

El reinicio importa: un servicio lee sus pertenencias a grupos cuando arranca. Hasta entonces el
recolector registra cada periodo como `unavailable` con el motivo `access-denied`, y lo dice en el
registro con el comando de arriba. `wpshield preflight` reporta la pertenencia como `PRE-020`, un
bloqueante una vez que el servicio existe.

En el PC con Windows 11 comprobado, este grupo también puede leer el **registro de sesiones de
Escritorio remoto**, que el motor de decisiones usa para distinguir una sesión real de la conexión
de un atacante. Cuando no puede usar ese registro, toda conexión cuenta como sesión y
`wpshield decisions` dice por qué:

- `access-denied`: el servicio no puede leer el registro.
- `log-too-short`: el registro no llega hasta el arranque de Windows, normalmente porque es demasiado
  pequeño. Un administrador puede ampliarlo, aquí a 16 MB. Los eventos ya sobrescritos no se
  recuperan, así que ayuda a partir del siguiente reinicio de Windows. WPShield nunca lo cambia:

```powershell
wevtutil sl Microsoft-Windows-TerminalServices-LocalSessionManager/Operational /ms:16777216
```

La [actualización automática de la lista de bloqueo web](referencia-operador.md#mantener-al-día-la-lista-de-bloqueo-web) lee
el mismo registro. Solo necesita que llegue tantos días atrás como la lista (`proposals.web_days`, 7), así que un registro más
grande la ayuda en una semana, sin reiniciar.

El recolector nunca crea su directorio: uno creado por él heredaría los permisos de
`C:\ProgramData`, que dejan leer a todo usuario local. Si el directorio falta, registra una
advertencia que nombra `wpshield install` y se queda inactivo hasta que el servicio se reinicie. Un
fallo del almacén o de una suscripción a un registro se registra y se reintenta con espera creciente;
nunca detiene el gateway.

Define `Evidence:Enabled` como `false` para desactivar la recolección. `Evidence:Path` cambia la
ubicación de la base de datos. [Configuración del operador](configuracion-operador.md#almacén-de-evidencia)

#### Permisos de lectura opcionales para IIS

Sin ellos el servicio no puede saber qué sitios existen ni leer sus logs W3C, y `wpshield web` queda vacío.
`wpshield install` imprime este bloque y nunca lo ejecuta. Da al servicio acceso de lectura, por SID, a la configuración
de IIS y a la carpeta de logs de cada sitio. Revíselo y péguelo completo en un PowerShell elevado. Funciona en Windows
PowerShell 5.1 y en PowerShell 7.

```powershell
$wpSid = ([System.Security.Principal.NTAccount]'NT SERVICE\WPShield').Translate([System.Security.Principal.SecurityIdentifier]).Value
$wpConfig = "$env:windir\System32\inetsrv\config"
icacls $wpConfig /grant "*${wpSid}:(RX)"
icacls "$wpConfig\applicationHost.config" /grant "*${wpSid}:(R)"
icacls "$wpConfig\redirection.config" /grant "*${wpSid}:(R)"
$wpSites = ([xml](Get-Content "$wpConfig\applicationHost.config" -Raw)).configuration.'system.applicationHost'.sites
$wpDefault = if ($wpSites.siteDefaults.logFile.directory) { $wpSites.siteDefaults.logFile.directory } else { '%SystemDrive%\inetpub\logs\LogFiles' }
$wpFolders = foreach ($site in $wpSites.site) { $root = if ($site.logFile.directory) { $site.logFile.directory } else { $wpDefault }; Join-Path ([Environment]::ExpandEnvironmentVariables($root)) "W3SVC$($site.id)" }
$wpFolders | Where-Object { Test-Path $_ } | ForEach-Object { icacls $_ /grant "*${wpSid}:(OI)(CI)RX" }
```

Después, `Restart-Service WPShield`, para ver el resultado enseguida y no dentro de 15 minutos.

- **El primer `icacls`, sobre la carpeta, hace falta.** IIS vigila su carpeta de configuración mientras lee los archivos
  que contiene. Solo con los dos archivos no rechaza al servicio: nunca le responde. Medido en Windows Server 2022 y 2025.
- **`applicationHost.config` describe todos los sitios del servidor.** Microsoft lo reserva a los administradores. Una
  contraseña que contenga está cifrada, pero los nombres, las rutas y los enlaces no.
- **Para menos sitios,** omita las últimas cuatro líneas y conceda `(OI)(CI)RX` en cada carpeta `W3SVC<id>` que elija.
- **Un sitio agregado después** también necesita el permiso en su carpeta. El centro de mando lo avisa por sí solo, con las
  líneas de ese sitio para copiar; `wpshield web` imprime las mismas líneas. También sirve ejecutar el bloque entero otra vez.
- **Un sitio que deja sin leer a propósito:** añada su nombre a `http.unwatched_sites` en **Ajustes**. Deja de pedir
  atención y sigue en la lista como no leído.
- **Una configuración compartida** está en otra carpeta, y el servicio también necesita leerla.


El servicio registra los logs sin cobertura y los datos que no pudo leer con su motivo. Comprueba
el efecto de cada concesión en los estados registrados. Los datos que requieren más acceso, como una
auditoría completa de postura de IIS, pueden leerse durante la validación elevada. [Acceso esperado por dato y sensor](adr/0013-datos-del-host-y-centro-de-mando.md#enmienda-1-el-servicio-recolecta-todo)

### Recolectar sin ruta de tráfico

En una nueva instalación dedicada a recolectar evidencia, añade esto al `appsettings.Local.json`
instalado. Si una instalación de laboratorio ya reenvía a WPShield, desactiva las reglas de
reescritura de WPShield en IIS y verifica que los sitios respondan directamente antes de cambiar de modo.

```json
{
  "Evidence": {
    "Enabled": true,
    "CollectorOnly": true
  }
}
```

Inicia el servicio o reinícialo para cargar el ajuste. Conserva el listener en loopback y
`/_wpshield/health/ready` indica `sites: 0`. El modo de solo recolección desactiva todas las rutas
de tráfico, incluidas las de los sitios de ejemplo. Usa `wpshield attacks`, `wpshield web` y
`wpshield host` desde una consola elevada para consultar la evidencia y la cobertura registradas.
Omite los pasos manuales de enlaces y reescritura cuando solo necesites recolectar.

### Validar la recolección en primer plano

Usa el mismo recolector desde una consola elevada para validar las lecturas o diagnosticar fallos.
Mantén detenido el servicio durante esa validación. Si IIS ya reenvía tráfico a WPShield, desactiva
sus reglas de reescritura y verifica el servicio directo antes de detener WPShield.

```powershell
wpshield evidence collect
wpshield evidence collect --store D:\evidence\wpshield-evidence.db
```

Se detiene con Ctrl+C, después de escribir lo que tenía en memoria. Se niega a correr mientras el
servicio `WPShield` está en marcha, porque el servicio es quien escribe la evidencia, y se niega cuando
el directorio del almacén no existe. Un `--store` en otro sitio debe estar en un directorio restringido
de la misma forma; nunca se crea.

## 5. Confirmar que escucha antes de cambiar el enrutamiento de IIS

```powershell
Start-Service WPShield
Invoke-WebRequest http://127.0.0.1:10000/_wpshield/health/ready -UseBasicParsing
```

Si el endpoint de salud no responde, diagnostica el servicio antes de cambiar el enrutamiento.

## 6. Poner un sitio detrás de WPShield

```powershell
wpshield preflight --site "<nombre>"
wpshield setup --site "<nombre>" --destination-port 8081 --dry-run
wpshield setup --site "<nombre>" --destination-port 8081
```

`setup` trabaja sobre el único sitio que usted nombra. Escribe el sitio en la configuración de WPShield, reinicia el servicio
WPShield para que la lea y le pide el sitio al gateway en marcha por un puerto privado, **mientras todos los visitantes
siguen entrando directo a IIS**. Solo si eso funciona añade la regla de reescritura. Después pide cada dirección pública del
sitio, comprueba que la respuesta pasó por WPShield y que una cabecera falsificada no lo esquiva, y lo revierte todo si una
falla.

Cuando los cinco pasos se cumplen, también en una ejecución de prueba, `setup` imprime la auditoría del sitio: el mismo informe
que `wpshield audit --site "<nombre>"` ([Auditoría](auditoria.md#visto-desde-un-sitio)), sobre el pool, la carpeta y el PHP del
sitio y los ajustes del servidor bajo los que corre. Solo lee, no registra nada, y encuentre lo que encuentre, el resultado de
`setup` es el de los cinco pasos. Cada remedio que trae es un cambio que usted hace a mano.

Tres ajustes de ARR son de todo el servidor, así que los cambia usted: el proxy activado, **Preserve client Host header**
activado y **Reverse rewrite host in response headers** desactivado.
`preflight` dice cuál falta, y `setup` se detiene. Lo mismo con la traducción en `wp-config.php`, que es código del sitio.

Lo que hace, paso a paso, por si prefiere hacerlo a mano:

**a. Añada un enlace privado de loopback** a cada sitio, en el puerto de destino de su configuración —
`127.0.0.1:8081`, `127.0.0.1:8082`. Es a donde WPShield reenvía.

**b. Active `preserveHostHeader`, y que nadie toque las redirecciones.**

```powershell
Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' `
  -Filter 'system.webServer/proxy' -Name 'preserveHostHeader' -Value $true
Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' `
  -Filter 'system.webServer/proxy' -Name 'reverseRewriteHostInResponseHeaders' -Value $false
```

Sin la segunda línea, ARR pone la dirección del propio visitante en lugar de aquella a la que el sitio lo manda. De http a
https, o de `www` al nombre sin él, el navegador da vueltas hasta rendirse. `PRE-022` lo avisa.

> **Esto es de servidor entero.** `system.webServer/proxy` vive en `applicationHost.config` y **no
> tiene anulación por sitio**, así que esto cambia la cabecera `Host` que *todo* proxy de ARR de la
> máquina envía aguas abajo, no solo los que usa WPShield. El segundo ajuste impide que ARR edite sus redirecciones. `PRE-017` lista los otros proxies por
> nombre. Pruebe cada uno inmediatamente después del cambio, no al día siguiente. Revertir son las
> mismas dos líneas con los valores contrarios.

**c. Permita la variable que la regla establece.** En el Administrador de IIS: el sitio, URL Rewrite, View Server Variables,
añada `HTTP_X_FORWARDED_PROTO`. IIS guarda esa lista en `applicationHost.config`, en la ubicación del propio sitio. Escrita en
el `web.config` del sitio da un HTTP 500 en todas las páginas, porque ahí la sección viene bloqueada.

**d. Añada la regla de reescritura** a cada sitio, con el puerto privado de ese sitio en la primera condición:

```xml
<rule name="WPShield" stopProcessing="true">
  <match url=".*" />
  <conditions>
    <add input="{LOCAL_ADDR}:{SERVER_PORT}" pattern="^127\.0\.0\.1:8081$" negate="true" />
    <add input="{CACHE_URL}" pattern="^(https?)?" />
  </conditions>
  <serverVariables>
    <set name="HTTP_X_FORWARDED_PROTO" value="{C:1}" />
  </serverVariables>
  <action type="Rewrite" url="http://127.0.0.1:10000/{R:0}" />
</rule>
```

**Póngala primero.** Una regla con `stopProcessing="true"` y coincidencia `.*` se traga toda petición
antes de que se evalúe cualquier regla posterior, y **la regla de enlaces permanentes de WordPress
tiene exactamente esa forma**. Ponga la de WPShield por debajo y no se ejecuta nunca — y el fallo es
silencioso: el sitio funciona perfectamente y no se inspecciona nada. `PRE-018` reporta qué sitios
tienen una.

La primera condición es la guarda de bucle: lo que llega a la dirección privada del sitio es lo que envió WPShield, así que va
al sitio. **Nunca lo decida por una cabecera.** IIS evalúa esta regla antes de que WPShield vea la petición, así que un
visitante podría escribir la cabecera y saltarse la inspección; la regla que este documento mostraba antes hacía justo eso. Si
creó una a partir de ella, `PRE-021` la nombra y `wpshield enable --site "<nombre>"` la reemplaza. El gateway además rechaza,
con un 508, toda petición que llegue con su propia cabecera: una guarda con el puerto equivocado cuesta un error, nunca un
bucle sin fin.

La segunda condición toma el esquema que usó el visitante y debe quedar la última, porque `{C:1}` es lo que coincidió en la
última condición.

### Conviene saberlo antes del primer sitio

- **El sitio ve 127.0.0.1 como la dirección de todos.** La del visitante va en `X-Forwarded-For`, que escribe el propio WPShield
  y un visitante no puede falsificar. A un plugin de seguridad o de estadísticas hay que decirle que la lea, o **puede bloquear
  127.0.0.1, y con ella a todos los visitantes**. Hágalo antes de `setup`: busque en sus ajustes cómo obtiene la IP o "detrás de
  un proxy".
- **Una restricción de IP en IIS necesita también 127.0.0.1,** o se cierra para las direcciones que permite. `PRE-023` imprime la
  línea, y `setup` se niega hasta que esté
  ([por qué](verificacion-previa.md#pre-023-pre-024-y-pre-025--lo-que-iis-decide-por-la-dirección-del-visitante)).
- **Una subida mayor que `Gateway:MaximumRequestBytes` (6 MiB) recibe un 413, también en modo Monitor.** Pruebe la subida más
  grande del sitio.
- **El sitio debe conocer sus nombres.** WPShield responde 421 a un nombre que no está en su configuración; `setup` añade
  todos los nombres que el sitio tiene en IIS.
- **Añadir un sitio reinicia WPShield, y una actualización lo detiene mientras copia.** Entretanto, los sitios que ya están
  detrás responden un error: elija un momento tranquilo, o ejecute antes `wpshield disable` en cada uno.
- **Una barra codificada llega como barra.** IIS decodifica la ruta antes de reenviarla, así que `/a%2Fb` llega al sitio como
  `/a/b`.
- **Una carpeta pedida sin su barra sigue en https.** IIS responde a `/wp-admin` con una redirección a `/wp-admin/` que escribe
  con el esquema de la conexión por la que se la pidieron, y detrás de WPShield esa es la privada, `http://`. El gateway le
  devuelve el https del visitante a esa redirección, la misma dirección con la barra añadida, y a ninguna otra: una redirección
  que escribe el sitio sale como la escribió, también a `http://`. Una regla de reescritura o un programa que construye sus
  propias direcciones con `{HTTPS}`, `{CACHE_URL}` o la conexión ve `http` detrás de WPShield, y tiene que tomar el esquema de
  `X-Forwarded-Proto`, como hace `wp-config.php`.
- **Cada petición aparece dos veces en el registro de IIS del sitio,** la segunda desde 127.0.0.1. Esa dirección nunca entra
  en la lista de bloqueo web, pero los conteos de `wpshield web` de ese sitio incluyen ambas.

## 7. Obsérvelo en modo Monitor

`Monitor` es el valor por omisión y debería quedarse así todo el tiempo que haga falta para creerle al
registro. WPShield reenvía todo y anota qué habría rechazado. Lea `C:\ProgramData\WPShield\logs`, busque
cualquier cosa que se habría bloqueado y no debería, y solo entonces considere `Block` — un sitio a la
vez.

## Marcha atrás

**Esta es la parte que hay que leer antes de necesitarla.**

Una vez que la regla de reescritura está activa, **detener el servicio no esquiva WPShield: tumba el
sitio.** IIS sigue reenviando cada petición a un puerto de loopback sin nada detrás, y todo visitante
recibe un error.

**El bypass es la regla de reescritura.** Desactívela y el tráfico vuelve a ir directo al sitio, esté
como esté el servicio. Ese es el control al que hay que recurrir, y el que hay que ensayar.

| Situación | Haga esto |
| --- | --- |
| WPShield bloquea algo que no debería | Ponga el sitio en `Monitor` y reinicie el servicio. |
| El gateway se porta mal y necesita el sitio ya | **Desactive la regla de reescritura.** |
| Algo más se rompió tras los ajustes de ARR | Desactive primero las reglas de WPShield, devuélvalos a su valor e investigue. |
| Quitar WPShield definitivamente | Desactive las reglas, confirme que los sitios sirven, y entonces `wpshield uninstall`. |

## Desinstalar

```powershell
.\scripts\wpshield uninstall -WhatIf
.\scripts\wpshield uninstall --remove-files
```

**Se niega a ejecutarse** mientras vea una regla de reescritura de WPShield habilitada, y se niega
igualmente cuando no puede leer la configuración de IIS en absoluto — porque «nadie pudo mirar» no es
«no hay nada», y en una desinstalación esa diferencia decide si el sitio se queda en pie. `-Force`
anula, para cuando ya confirmó que la regla está desactivada o el sitio ya está caído.

Los registros **se conservan** por omisión. Son la memoria de lo que el gateway vio, y una
desinstalación durante un incidente es el peor momento para borrar evidencia. Pase `--remove-logs` cuando
lo diga en serio.

El **almacén de evidencia se conserva siempre**, y la desinstalación lo dice: no hay opción para
quitarlo. Es la memoria de lo que pasó, por la misma razón que los registros. Borre
`C:\ProgramData\WPShield\evidence` a mano si lo quiere así. La pertenencia de la cuenta del servicio
a Event Log Readers tampoco cambia; quítela usted si la añadió.

La cuenta virtual desaparece con el servicio; no queda ninguna cuenta atrás. Los enlaces y las reglas
que añadió a mano en IIS siguen ahí — quítelos usted si el gateway no va a volver.

## Qué queda abierto

`ROADMAP.md` M6 lleva el resto: releases firmadas y notas de versión bilingües. La instalación no está
firmada, y por eso se entrega con un checksum en su lugar.

## Véase también

- [Verificación previa](verificacion-previa.md) — despeje todo bloqueante antes de instalar.
- [Herramienta de triage](herramienta-de-triage.md) — ¿este servidor ya está comprometido?
- [ADR 0001 — ruta de tráfico en producción](adr/0001-ruta-de-trafico-en-produccion.md) — por qué la ruta es así.
- [Configuración del operador](configuracion-operador.md)
