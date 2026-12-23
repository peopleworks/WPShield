# Verificación previa

`wpshield preflight` comprueba si un servidor Windows con IIS está listo para poner
WPShield delante de sus sitios en producción, e informa de cada bloqueante. **No cambia nada**: ni un
ajuste de IIS, ni un enlace, ni una regla de reescritura, ni un servicio, ni una ACL, ni una regla de
cortafuegos.

Ejecútela antes de instalar nada. Vuelva a ejecutarla después de arreglar lo que nombre.

```powershell
wpshield preflight
wpshield preflight --site example-one,example-two --output preflight.jsonl
```

> **Corre desde donde sea.** `wpshield.exe` es un ejecutable normal, así que `cmd.exe`, PowerShell y
> una tarea programada lo invocan igual. La versión en PowerShell necesitaba una nota aquí explicando
> cómo llamar al intérprete, que es una de las razones menores por las que se mudó — vea la
> [ADR 0003](adr/0003-herramientas-de-operador-en-dotnet.md).

Ejecútela elevada. Sin elevación, la configuración de IIS, los puertos a la escucha y los permisos de
los directorios son parcialmente ilegibles, y la respuesta sale mal **en la dirección optimista** —
que es la peor dirección para una verificación de preparación. Reporta su propia falta de elevación como
bloqueante justamente por eso.

## Por qué existe

La ruta de tráfico de la [ADR 0001](adr/0001-ruta-de-trafico-en-produccion.md) es: IIS conserva los
puertos 80 y 443, URL Rewrite y ARR envían cada petición a WPShield en un puerto de loopback, y
WPShield la reenvía a un enlace privado de loopback del mismo sitio.

Esa ruta tiene varias formas de fallar, y comparten una propiedad desagradable: **fallan en el sitio
en producción, en el momento de activar la regla de reescritura, con un error que no dice qué está
mal.**

- **El interruptor de proxy de ARR a nivel de servidor viene apagado.** Con él apagado, una regla que
  apunta a `http://127.0.0.1:10000` no hace proxy: devuelve **404 en cada petición**, y nada en el
  registro explica por qué.
- **ARR no preserva la cabecera `Host` del cliente por omisión.** WPShield resuelve el sitio a partir
  de esa cabecera y cierra con **HTTP 421** cuando no coincide con ningún sitio configurado. Con esto
  apagado, el sitio entero responde 421 en cuanto la regla entra en vigor.
- **La regla manda todo a WPShield, y WPShield lo manda de vuelta a IIS.** Si la petición de vuelta
  vuelve a coincidir con la regla, entra en bucle.
- **Puede que otra cosa ya tenga el puerto.** En un servidor con decenas de aplicaciones, eso no es
  hipotético.

Cada una de esas es un arreglo de cinco minutos y unos veinte minutos muy malos si se descubre en
producción.

## Qué comprueba

| ID | Qué responde |
| --- | --- |
| `PRE-001` | ¿Está elevada la sesión? Bloqueante si no, porque todo lo de abajo respondería optimistamente. |
| `PRE-002` | Versiones de Windows y de .NET. |
| `PRE-003` | ¿Hay runtime de ASP.NET Core 10, o hace falta la compilación autocontenida? |
| `PRE-004` | ¿Está IIS instalado, corre `W3SVC`, se lee su configuración? |
| `PRE-005` | ¿Está instalado URL Rewrite? Sin él no hay forma de entrar. |
| `PRE-006` | ¿Está instalado ARR? URL Rewrite reescribe una URL pero no puede reenviar la petición a otro proceso. |
| `PRE-007` | **¿Está habilitado el proxy de ARR a nivel de servidor?** La trampa del 404 silencioso. |
| `PRE-008` | **¿Preserva ARR la cabecera `Host` del cliente?** La trampa del 421 en todo el sitio. |
| `PRE-009` | ¿Está libre el puerto de loopback del gateway, o lo tiene el propio WPShield? |
| `PRE-010` | ¿Están libres los puertos privados candidatos, o ya son un enlace de IIS? |
| `PRE-011` | ¿Quién tiene los puertos 80 y 443? WPShield nunca ocupa un puerto público. |
| `PRE-012` | Inventario de sitios: enlaces, ruta física, estado, si parece WordPress. |
| `PRE-013` | Reglas de reescritura existentes, contra las que hay que ordenar la de WPShield. |
| `PRE-014` | ¿Ya existe un servicio WPShield? Entonces esto es una actualización, no una instalación. |
| `PRE-015` | El directorio de instalación y sus permisos. |
| `PRE-016` | El directorio de registros: **¿pueden leerlo cuentas sin privilegios?** |
| `PRE-017` | **Qué otras aplicaciones ya pasan por ARR** — el radio de impacto de los arreglos de `PRE-008` y `PRE-022`. |
| `PRE-018` | Reglas atrapa-todo antes de las cuales debe ir la de WPShield. |
| `PRE-019` | **¿Alguna parte de WPShield quedaría dentro de un directorio que IIS sirve?** |
| `PRE-020` | **¿Puede la cuenta del servicio leer el registro de Seguridad?** Pertenencia a Event Log Readers, para el recolector de evidencia. |
| `PRE-021` | **Una regla de WPShield que cualquier visitante puede esquivar**, porque se fía de una cabecera. `wpshield enable` la reemplaza. |
| `PRE-022` | **¿Reescribe ARR las redirecciones?** Una de http a https, o de `www` al nombre sin él, daría vueltas sin fin. |
| `PRE-023` | **¿Dejaría fuera una restricción de IP a las direcciones que permite?** Vea [más abajo](#pre-023-pre-024-y-pre-025--lo-que-iis-decide-por-la-dirección-del-visitante). |
| `PRE-024` | **¿Contaría un límite por dirección a todos los visitantes como uno solo?** |
| `PRE-025` | Reglas de reescritura que deciden por la dirección del visitante, que será 127.0.0.1 para todos. |

`PRE-016` es bloqueante y no advertencia. `C:\ProgramData` es el sitio convencional para un directorio
de registros y su ACL por omisión concede lectura a `BUILTIN\Users` — así que un registro de WPShield
con rutas de peticiones, aciertos de reglas y direcciones de cliente sería legible por toda cuenta de
un servidor que ejecuta aplicaciones de otras personas.

Cada estado es `Pass`, `Warn`, `Blocker` o `Info`, y **todo bloqueante lleva un remedio**. Una
verificación que informa de un problema sin decir qué hacer con él ha movido el problema, no lo ha
resuelto.

## `PRE-017` — el arreglo de `PRE-008` es de servidor entero

`preserveHostHeader` vive en `applicationHost.config`, bajo `system.webServer/proxy`, que es una
**sección de nivel de servidor sin anulación por sitio**. Así que el remedio de `PRE-008` cambia la
cabecera `Host` que *todo* proxy de ARR de la máquina envía aguas abajo, no solo los que usará
WPShield.

En un servidor con una aplicación eso es un intercambio razonable. En uno con sesenta, algunas de
ellas proxies inversos hacia otros procesos, es un cambio que hay que hacer a conciencia y verificar
de inmediato. `PRE-017` encuentra esos otros proxies buscando reglas cuya acción sea un `Rewrite` a
una URL absoluta `http://` o `https://`, en todos los sitios, en las aplicaciones de cada uno y en las reglas de todo el servidor,
donde ARR escribe las granjas, también cuando pregunta por un solo sitio con `--site`, y los nombra **antes** de accionar el interruptor, no después
de que algo deje de funcionar.

La mayoría de las aplicaciones tras un proxy inverso quieren el `Host` original y mejoran al
recibirlo. Algunas están configuradas asumiendo que no lo reciben. En cualquier caso no es un cambio
que afecte solo a WPShield, y el operador debe saber qué aplicaciones volver a probar.

## `PRE-023`, `PRE-024` y `PRE-025` — lo que IIS decide por la dirección del visitante

En un sitio detrás de WPShield, IIS ve cada petición dos veces: la del visitante en la dirección pública, y después la de WPShield
en la privada, donde llega desde 127.0.0.1. **Restricciones de dirección IP y dominio** se comprueban las dos veces.

- **`PRE-023`:** una carpeta abierta solo a algunas direcciones, por ejemplo `wp-admin`, quedaría cerrada también para ellas. El
  remedio es permitir ahí también 127.0.0.1 y conservar el resto de la lista; la comprobación imprime la línea para pegar. No
  deja entrar a nadie más, porque a un visitante se le sigue rechazando en la dirección pública.
- **`PRE-024`:** una restricción dinámica, que limita cuánto puede pedir una dirección, contaría a todos los visitantes como uno
  y rechazaría a los normales. Desactívela en ese sitio.
- **`PRE-025`:** una regla de reescritura que lee `{REMOTE_ADDR}` vería 127.0.0.1 para todos. Pase esa decisión a las
  restricciones, que también se comprueban en la dirección pública.

Las dos primeras son bloqueantes cuando nombra el sitio con `--site`, y advertencias cuando mira todo el servidor, porque ese
sitio quizá nunca vaya detrás de WPShield. `setup` y `enable` las rechazan. La comprobación lee el sitio, `wp-admin` y toda carpeta
para la que IIS o el `web.config` del sitio tengan ajustes; no busca un `web.config` en una carpeta más profunda.

## `PRE-018` — el orden frente a una regla atrapa-todo

Un `Rewrite` atrapa-todo consume la petición antes que cualquier regla posterior, así que la regla de
WPShield tiene que ir encima. `PRE-018` reporta todas las que encuentra, con el patrón, el destino de
la reescritura y si tiene `stopProcessing`.

**`stopProcessing` decide cuál de dos fallos le toca, no si le toca uno:**

| | Qué le pasa a una regla de WPShield puesta después |
|---|---|
| `stopProcessing="true"` | **Nunca se evalúa.** No se inspecciona nada, y el sitio funciona perfecto. |
| Sin `stopProcessing` | Sí corre — pero contra la URL **ya reescrita**. Toda petición llega al gateway como el destino de la reescritura, así que las reglas de ruta ven una sola ruta para siempre. |

El segundo es el peor, porque el log se llena de entradas creíbles que describen tráfico que nunca
ocurrió así.

> [!WARNING]
> **Esta comprobación exigía `stopProcessing` y un atrapa-todo en regex, y un comentario en el código
> afirmaba que la regla de enlaces permanentes de WordPress "tiene exactamente esa forma". No la
> tiene.** WordPress escribe `patternSyntax="Wildcard"` con `match url="*"` y sin ningún atributo
> `stopProcessing`. En un servidor con tres sitios WordPress, `PRE-018` no reportó nada — la única
> regla para la cual existe era la que no podía ver. Ahora el comodín es un patrón atrapa-todo y
> `stopProcessing` se reporta en vez de exigirse. Había una segunda causa: IIS entrega la acción de una regla como un número, y
> esta comprobación y `PRE-017` la comparaban con la palabra `Rewrite`, así que en un IIS real ninguna nombró nunca una regla.
> Ahora las dos se prueban en uno, en cada pull request.

Los **Redirect** atrapa-todo se excluyen a propósito. Un redirect manda al cliente afuera y la
petición siguiente se inspecciona normal, así que poner la regla de WPShield después de uno no cuesta
nada — y marcar cada `Force HTTPS` en un servidor de sesenta sitios enterraría el hallazgo que
importa.

## `PRE-019` — WPShield no es una aplicación de IIS

WPShield es un proceso aparte que escucha en un puerto de loopback al que IIS le reenvía. Nada de él
va debajo de una raíz web, y `PRE-019` no deja que eso pase en silencio. Compara la ruta de
instalación, la ruta de registros y —si ya hay un servicio WPShield registrado— el directorio desde
el cual ese servicio realmente corre, contra `%SystemDrive%\inetpub` y la ruta física de **todos** los
sitios de IIS, incluidos los que `-SiteName` filtró. También **busca el ejecutable directamente**, en
cada directorio servido y sus hijos inmediatos: la primera versión comparaba sólo esas tres rutas
configuradas, y en el servidor para el cual se escribió pasó mientras una copia descomprimida del
gateway estaba en `C:\inetpub\wwwroot\WPShield` escribiendo su log ahí. Un sitio por el que nadie preguntó sirve su
directorio con la misma eficacia.

Instalado bajo un directorio servido, tres cosas salen mal a la vez:

- **`appsettings.Local.json` se puede descargar por HTTP.** `.json` está en el mapa MIME
  predeterminado de IIS, y ese archivo nombra todos los hosts que este gateway protege y el puerto
  privado detrás de cada uno.
- **La bitácora de evidencia queda en el árbol que IIS reparte.** Hoy `.jsonl` no está en el mapa
  MIME, así que no se sirve. Eso es una tabla de extensiones, no una frontera de seguridad, y está a
  una entrada de `mimeMap` de cambiar.
- **Un webshell en cualquier sitio vecino lo lee todo** sin necesidad de una sola petición HTTP, y
  aprende exactamente qué puede y qué no puede ver el escudo.

Esta comprobación existe porque pasó. WPShield se descomprimió en `C:\inetpub\wwwroot\WPShield` en el
servidor para el cual se construyó este proyecto, y escribió su log ahí durante un día antes de que
alguien leyera la primera línea. `wpshield install` ahora rechaza esa disposición de plano;
`--allow-web-root-paths` lo permite con advertencia.

## `PRE-020` — la cuenta del servicio y Event Log Readers

El servicio registra los inicios de sesión fallidos de Windows en el almacén de evidencia (ADR 0007),
leyendo el registro de Seguridad como `NT SERVICE\WPShield`. Para eso la cuenta tiene que estar en el
grupo integrado **Event Log Readers** («Lectores del registro de eventos» en un Windows en español),
`S-1-5-32-573`. La pertenencia a un grupo es un ajuste del servidor, así que la verificación previa la
reporta e imprime el comando; nunca añade la cuenta:

```powershell
Add-LocalGroupMember -SID S-1-5-32-573 -Member 'NT SERVICE\WPShield'
Restart-Service WPShield
```

Por SID, porque el nombre del grupo está traducido. El reinicio, porque un servicio lee sus
pertenencias a grupos cuando arranca. Los inicios fallidos de SQL Server salen del registro de
aplicación, que la cuenta lee sin el grupo, así que `PRE-020` no los afecta.

| Situación | Estado |
| --- | --- |
| El servicio aún no está instalado | `Info`, con el comando para después de instalar. La cuenta no se resuelve hasta que el servicio existe, así que un bloqueante aquí detendría `wpshield setup` en algo que nadie puede resolver todavía. |
| Instalado, y es miembro | `Pass` |
| Instalado, y no es miembro | `Blocker`. El almacén registraría cada periodo como no disponible. |
| No se pudo leer la pertenencia | `Blocker`. «Nadie pudo mirar» no es «no es miembro». |

Una vez que el servicio existe esto es bloqueante, así que `wpshield setup` se detiene en el paso 1
hasta que se añada la cuenta.

## La ausencia de hallazgos no es un hallazgo

Cuando IIS no se puede leer, el script emite `PRE-012` como bloqueante diciéndolo, en vez de imprimir
una lista de sitios vacía. En una verificación de preparación, *"no hay sitios"* y *"nadie pudo
mirar"* nunca deben verse igual: la primera invita a seguir y la segunda no.

## Qué imprime al final

Dos cosas que de otro modo se escriben a mano, que es de donde salen las erratas que causan un 421.

**El `appsettings.Local.json` a usar**, rellenado con los sitios que encontró — nombres de host,
puertos privados de destino, y `Mode: Monitor`, porque WPShield debería observar un sitio real antes
de rechazar nada en él. El archivo se **imprime, nunca se escribe**: pertenece a ese servidor, está en
`.gitignore`, y un script de solo lectura debe seguir siendo de solo lectura.

`TrustedProxies` queda en `127.0.0.1`, que es la dirección del par que presenta ARR. Si un sitio usa
HTTPS, el script dice por qué eso importa: sin ello se descarta `X-Forwarded-Proto`, WordPress ve HTTP
plano detrás de un sitio HTTPS y empieza a emitir URLs `http://`. Eso es un bucle de redirección, no
una degradación sutil.

**La regla de reescritura**, con su guarda de bucle incluida:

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

La primera condición es la guarda de bucle: lo que llega a la dirección privada del sitio viene de WPShield. Mira la conexión y
nunca una cabecera, porque IIS evalúa la regla antes de que WPShield vea la petición y un visitante puede escribir cualquier
cabecera. `PRE-021` nombra una regla creada con las instrucciones anteriores, que sí miraba una. `wpshield setup --site
<nombre>` hace todo esto para un sitio. [Despliegue](despliegue.md#6-poner-un-sitio-detrás-de-wpshield)

## El informe

Con `-OutputPath`, los hallazgos se escriben como JSON Lines en el **mismo sobre que usan el registro
del gateway y la herramienta de triage** — `timestamp`, `level`, `category`, `message`, `state` — de
modo que los tres se leen con un solo analizador. `Blocker` corresponde a `Error`, `Warn` a `Warning`,
el resto a `Information`.

Como en el informe de triage, toda cadena se escapa al ASCII imprimible, para que nada recuperado del
servidor pueda llevar un carácter de control o una secuencia de escape hasta quien lo lea.

## Qué no hace

- **No instala nada ni arregla nada.** A propósito. En un servidor que ejecuta aplicaciones de otras
  personas, cambiar un ajuste de IIS no debería ser un efecto secundario de hacer una pregunta.
- **No demuestra que la ruta funcione.** Demuestra que se cumplen las precondiciones. Confirmar que la
  regla no puede entrar en bucle, que `Host` sobrevive al salto de ARR y que `X-Forwarded-Proto` llega
  a WordPress requiere enviar tráfico — eso es `scripts/Test-WPShieldIisLab.ps1` y la lista de
  verificación de M1.3.
- **No juzga la seguridad del sitio.** Eso es
  [`Invoke-WPShieldTriage.ps1`](herramienta-de-triage.md), y en un servidor sobre el que tenga alguna
  duda, es el primero que hay que correr: poner un gateway delante de un sitio ya comprometido protege
  la vía de entrada, no los shells que ya están dentro.

## Véase también

- [ADR 0001 — ruta de tráfico en producción](adr/0001-ruta-de-trafico-en-produccion.md)
- [Herramienta de triage](herramienta-de-triage.md)
- [Configuración del operador](configuracion-operador.md)
