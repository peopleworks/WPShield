# Auditoría

`wpshield audit` lee cómo está montado un servidor IIS e informa de la configuración que permite que un
sitio comprometido se apodere del resto, y de los ajustes de Windows que deciden qué entrega. **No
cambia nada**: ni un pool, ni un permiso, ni una asignación de controlador, ni un binding, ni un valor
del registro, ni un servicio, ni una regla de firewall.

```powershell
wpshield audit
wpshield audit --output auditoria.jsonl
wpshield audit --site "<nombre>"
```

Ejecútelo elevado. Sin elevación, las identidades de los pools, las asignaciones de controladores y los
permisos de las carpetas son en parte ilegibles, y la respuesta sale **optimista**. Por eso informa de
su propia falta de elevación como `AUDIT-001`, un hallazgo crítico, y marca la ejecución completa como
incompleta en lugar de imprimir un informe limpio.

## Por qué existe

Un web shell en un sitio es un incidente. Varias configuraciones de un servidor IIS compartido
pueden comprometer todo el servidor, y ningún escaneo de los propios sitios informa de
ninguna de ellas:

1. **Pools de aplicación que corren como administrador.** Un comando enviado al shell se ejecuta como
   administrador del servidor, no como una identidad web restringida.
2. **Carpetas de sitio escribibles por todas las cuentas.** Toda identidad de pool es miembro de
   `Users` e `IIS_IUSRS` mientras corre, así que un shell en un sitio puede escribir en todos los demás.
3. **PHP asignado a sitios que no lo necesitan.** Una asignación de PHP heredada del servidor o
   configurada a nivel de sitio puede permitir que IIS ejecute archivos PHP en un sitio que no usa PHP.
4. **Un sitio que responde a cualquier nombre de host y sirve la carpeta que contiene a todos los
   demás**: el `Default Web Site` de serie en `*:80` sobre `C:\inetpub\wwwroot`, que se quedó ahí cuando
   se añadieron los sitios reales debajo. Detener un sitio comprometido no saca sus archivos de
   internet: siguen accesibles por la dirección del servidor a través del sitio atrapa-todo.
5. **Una raíz web que se solapa con una carpeta FTP.** Una cuenta FTP podría escribir archivos que IIS sirva
   o ejecute con la identidad del pool de aplicaciones del sitio web.
6. **Ajustes de Windows que entregan las contraseñas.** El código que corre como administrador lee lo
   que Windows guarda en memoria. Con WDigest encendido, eso incluye la contraseña en claro de quien
   inicia sesión, y los atacantes lo encienden tras una intrusión; los hashes LM y las respuestas LM o
   NTLMv1 se descifran en minutos; y sin la protección de LSA nada impide que ese código lea el proceso
   que guarda las contraseñas. Los protocolos antiguos que el servidor aún acepta (SMB 1, SSL 3.0,
   TLS 1.0, TLS 1.1) completan la lista.
7. **Varios sitios en un mismo pool de aplicaciones.** Corren con una sola identidad, en los mismos
   procesos de trabajo, así que un shell en uno de ellos lee y cambia los archivos de los demás, y
   ningún permiso de carpeta puede separarlos.

Ninguna de estas es un problema de WordPress, y ninguna se ve desde fuera. Juntas son la diferencia
entre un sitio comprometido y un servidor comprometido.

## Qué comprueba

| ID | Severidad | Qué significa |
| --- | --- | --- |
| `AUDIT-001` | Crítico cuando no pudo mirar | Se ejecuta elevado y la configuración de IIS es legible. Si falla cualquiera de las dos, la ejecución se marca incompleta y sale con `1`: "nadie pudo mirar" nunca debe leerse como "no hay nada". |
| `AUDIT-002` | Crítico | Pools que se ejecutan como `LocalSystem` o con una cuenta que pertenece directamente al grupo local de Administradores, identificado por SID. El informe enumera los sitios que sirve cada pool. Revisa a mano las cuentas que no se pudieron resolver. **Cambia la contraseña al final.** Los pools que aún usan la cuenta fallarán en su próximo inicio y sus sitios devolverán HTTP 503. Cada migración a `ApplicationPoolIdentity` elimina una copia almacenada de la contraseña. |
| `AUDIT-003` | Advertencia | Pools que comparten `NetworkService` o `LocalService`. Corren con una sola identidad, así que ningún permiso de carpeta puede impedir que uno de esos sitios toque los archivos de otro. |
| `AUDIT-004` | Advertencia | Comprueba los controladores efectivos en la raíz de cada sitio HTTP/HTTPS, exista o no una asignación de PHP en el servidor. Enumera los sitios WordPress que deben conservar PHP, los demás sitios que lo ejecutan y aquellos cuya configuración de controladores no pudo leerse. Enumera los sitios sin enlaces HTTP/HTTPS en una línea aparte y los excluye del recuento de PHP. Advierte cuando un sitio sin WordPress ejecuta PHP o si no se pudo leer la configuración. En los demás casos, una asignación a nivel de servidor es informativa y una asignación solo a nivel de sitio pasa la comprobación. |
| `AUDIT-005` | Crítico | Carpetas de sitio en las que `Everyone`, `Users`, `Authenticated Users` o `IIS_IUSRS` pueden escribir, comprobado por SID. Cuentan las entradas que solo se heredan, porque dan escritura sobre todo lo que hay debajo de la carpeta, que es donde cae un archivo dejado por un atacante. Una carpeta cuyos permisos no se pueden leer es una advertencia, nunca un aprobado. |
| `AUDIT-006.<sitio>` | Crítico si está iniciado | Un sitio con un binding HTTP o HTTPS sin nombre de host, cuya carpeta contiene las carpetas de otros sitios. Detenido es una advertencia: hoy no se llega a nada a través de él, y en cuanto arranque se llega a todo. |
| `AUDIT-007` | Advertencia | La raíz configurada de un sitio HTTP/HTTPS y una raíz o un directorio virtual FTP comparten ruta o una carpeta contiene a la otra. Esto incluye un solo sitio con bindings FTP y HTTP/HTTPS. Separa las carpetas o comprueba a mano que el aislamiento de usuarios FTP impide a todas las cuentas FTP acceder a la carpeta que sirve IIS. También advierte si faltan rutas necesarias para la comprobación. Pasa si las carpetas no se solapan y es informativo si IIS no tiene enlaces FTP. |
| `AUDIT-008` | Crítico con WDigest encendido; si no, advertencia | Cómo guarda y envía Windows las contraseñas. `UseLogonCredential` de WDigest distinto de `0` guarda contraseñas en claro en memoria: es crítico, y el remedio pide cambiar cada contraseña guardada mientras estuvo encendido. `NoLMHash = 0` (se guardan hashes LM) y `LmCompatibilityLevel` menor que `3` (se envían respuestas LM o NTLMv1) son advertencias. |
| `AUDIT-009` | Advertencia | Protocolos antiguos que el servidor acepta: el servidor SMB 1 (su controlador instalado y encendido), y SSL 3.0, TLS 1.0 y TLS 1.1 del lado servidor de Schannel, que es lo que ofrece cada binding https salvo que los apague él mismo. El remedio empieza por averiguar quién los usa todavía (la variable de servidor `CRYPT_PROTOCOL` en el log de IIS, la auditoría propia de SMB 1) y después apagarlos a mano. |
| `AUDIT-010` | Informativo si está apagada | Si la protección de LSA (`RunAsPPL`) está configurada para arrancar con Windows. Encenderla puede impedir que cargue un complemento o controlador de LSA sin firmar, así que es informativo y nunca decide el veredicto; el remedio empieza por el modo de auditoría que documenta Microsoft. |
| `AUDIT-011` | Advertencia | Pools de aplicaciones que sirven a más de un sitio con un binding HTTP o HTTPS, según el pool de la aplicación raíz de cada sitio. Un sitio detenido cuenta, porque vuelve a compartir el pool cuando arranca; un sitio FTP no, porque no ejecuta código en su pool. El remedio da a cada sitio un pool propio, un sitio cada vez. |

De `AUDIT-008` a `AUDIT-010` leen el registro; véase [los ajustes de Windows](#los-ajustes-de-windows).
Un ajuste que no se pudo leer es una advertencia, nunca un aprobado.

## Los ajustes de Windows

El registro dice lo que Windows aplica **cuando arranca**. Un valor cambiado desde el último reinicio
aún no está en vigor, así que la auditoría informa de la configuración y lo dice; para la protección de
LSA, el evento 12 de Wininit en el registro System dice si corre protegida ahora.

Un valor que no está puesto se juzga por el valor por defecto de la compilación de Windows que corre, y
solo donde ese valor está documentado:

- WDigest no guarda contraseñas en claro por defecto desde Windows 8.1 y Windows Server 2012 R2. Sin
  valor, `NoLMHash` vale `1` y `LmCompatibilityLevel` vale `3`.
- La tabla de valores por defecto de Schannel de Microsoft (Protocols in TLS/SSL, marzo de 2025) cubre
  de Windows Server 2016 a 2025: del lado servidor, TLS 1.0 y 1.1 están encendidos y SSL 3.0 apagado
  salvo que el registro diga otra cosa. En una compilación fuera de la tabla, un protocolo que nadie
  configuró es desconocido, y una advertencia. También lo es uno apagado por defecto cuando solo uno de
  sus dos valores dice encendido.
- `RunAsPPL = 1` enciende la protección de LSA desde el siguiente arranque; `2`, que no guarda variable
  en el firmware, solo se aplica desde Windows 11 22H2 (compilación 22621), así que en Windows Server
  2022 no protege nada. Sin valor, en un servidor está apagada.

Lee lo que el servidor acepta, no quién puede llegar a él: una regla de firewall que cierra un puerto no
apaga un protocolo.

## Visto desde un sitio

```powershell
wpshield audit --site "<nombre>"
```

`--site` hace las mismas comprobaciones sobre la misma lectura y se queda con lo que concierne al sitio
que usted nombra, tal como lo llama IIS: el pool de su aplicación raíz (`AUDIT-002`, `AUDIT-003`,
`AUDIT-011`), su carpeta (`AUDIT-005`), si PHP se ejecuta en él (`AUDIT-004`), cada sitio que responde a
cualquier nombre de host y contiene su carpeta (o los sitios que contiene, cuando es uno de ellos,
`AUDIT-006`) y las carpetas FTP con las que se solapa (`AUDIT-007`). Los ajustes del propio servidor se
quedan, porque también se aplican al sitio: una asignación de PHP para todo el servidor y los ajustes de
Windows de `AUDIT-008` a `AUDIT-010`.

- **Un solo juego de reglas.** No hay una segunda copia de ninguna comprobación, así que la vista desde
  un sitio y la auditoría del servidor no pueden contradecirse sobre él; un test las compara sitio a
  sitio.
- **Lo desconocido sigue siendo desconocido.** Una aplicación raíz cuyo pool IIS no lista es una
  advertencia en cada comprobación que necesita el pool, nunca un aprobado.
- **No registra nada.** Un sitio no es la postura del servidor: registrado, un sitio limpio haría que un
  servidor crítico se leyera como despejado. `--store` se rechaza junto con `--site`, y la última línea
  del informe dice que el resumen no se registró y por qué. `--output` nombra el sitio en cada línea, como
  `SeenFrom`: el `site` propio de un hallazgo puede ser otro, como el sitio atrapa-todo que está sobre él.
- **Los mismos códigos de salida.** Un nombre que IIS no tiene es un error de argumentos, `1`.

`wpshield setup --site` termina con este informe cuando sus cinco pasos se cumplen, también en una
ejecución de prueba, porque solo lee. Es una verificación y nunca un sexto paso: encuentre lo que
encuentre, el resultado de setup es el de los cinco pasos.

## Nunca repara

Cada remedio que imprime es un cambio que se hace **a mano**, un pool o un sitio cada vez, con una
persona mirando el sitio mientras ocurre. Los tests lo comprueban. Los ajustes de Windows afectan a
todo el servidor y casi todos piden un reinicio, así que sus remedios empiezan por averiguar quién
depende todavía del comportamiento antiguo; un test comprueba que el código de la auditoría no escribe
ningún valor del registro.

La razón es la misma que la de la [ADR 0005](adr/0005-poner-wpshield-en-la-ruta.md) y la verificación
previa: en un servidor con aplicaciones de otras personas, cambiar la identidad de un pool o reemplazar
los permisos de una carpeta puede tumbar un sitio, y una herramienta de postura que "arreglara" el
servidor como efecto secundario de una consulta haría exactamente eso.

Su única escritura es en el propio WPShield. Tras cada corrida completa registra un resumen (ID de
hallazgo, severidades y recuentos, nunca nombres de sitios, pools ni cuentas) como una foto de postura en
el almacén de evidencias de WPShield ([ADR 0013](adr/0013-datos-del-host-y-centro-de-mando.md)), para que
`wpshield host posture` muestre cómo avanza "grupos como administrador: N de M". No es un cambio en el
servidor, y la última línea del informe dice si el resumen se registró. Una corrida que no pudo mirar
(sin elevación, IIS ilegible) nunca se registra, para que no reemplace una lectura real, y tampoco una
vista desde un sitio. `--store` indica el almacén.

## Nunca lee una contraseña

Un pool que corre con una cuenta con nombre guarda la contraseña de esa cuenta en la configuración de
IIS, y cualquier administrador puede recuperarla en texto claro. La auditoría lee el nombre de la
cuenta y nunca la contraseña: sus datos no tienen un campo para ella, el lector nunca toca ese
atributo, y un test revisa su código fuente buscando cualquier lectura, por propiedad o por nombre de
atributo.

## Códigos de salida

| Código | Significado |
| --- | --- |
| `0` | Ningún hallazgo crítico. |
| `1` | No pudo mirar (sin elevación, IIS ilegible) o un argumento era incorrecto. |
| `2` | Al menos un hallazgo crítico. |

## El informe

`--output` escribe JSON Lines con el mismo sobre que usan el log del gateway, la verificación previa y
la herramienta de triage (`timestamp`, `level`, `category`, `message`, `state`), con `category` igual a
`WPShield.Audit`. Todos los elementos de todas las listas van en él; la salida de terminal corta cada
lista a los 25 elementos y dice cuántos quedan.

El informe lleva nombres reales de sitios, rutas de carpetas y nombres de cuentas. Lo cubre la regla
`*.jsonl` del `.gitignore` del repositorio; manténgalo fuera de cualquier sitio público.

## Hasta dónde se ha probado

Las comprobaciones se prueban con instantáneas sintéticas de IIS. Una ejecución con elevación en un
servidor IIS real sirvió de base para los cambios del informe sobre contraseñas, PHP y FTP. La
comprobación de FTP compara las rutas configuradas. El operador comprueba el acceso efectivo y el
aislamiento de los usuarios FTP. Las comprobaciones de Windows se prueban con valores sintéticos del
registro; el lector en sí corre contra el registro del equipo que ejecuta los tests, que solo lee. Su
lectura de los valores por defecto de Schannel se contrastó en un servidor Windows Server 2022 real con
handshakes TLS que ofrecían una sola versión cada vez. La vista desde un sitio se ejecutó en solo
lectura en ese mismo servidor, para los sitios que están detrás de WPShield.

## Qué no comprueba todavía

Dicho ahora en lugar de descubierto después:

- **Firmas.** Si todos los módulos globales de IIS, y binarios como `sethc.exe` y `utilman.exe`, están
  firmados válidamente por Microsoft. La mayoría de los binarios de Windows están firmados por
  catálogo, y .NET no tiene una API para verificarlo, así que necesita su propia pieza de interop
  hecha con cuidado.
- **El resto del host más allá de IIS.** De `AUDIT-008` a `AUDIT-010` leen los ajustes de
  contraseñas, protocolos y LSA; las suscripciones de eventos WMI, los registros de eventos borrados, el
  tamaño del registro de seguridad, las reglas de firewall abiertas a cualquier dirección y el historial
  de Microsoft Defender siguen fuera de la auditoría. La
  [herramienta de triage](herramienta-de-triage.md) cubre parte de esto hoy.
- **TLS por binding y del lado cliente.** IIS puede apagar TLS 1.0 y 1.1 en un solo binding https;
  `AUDIT-009` lee lo que Windows permite para todos. Tampoco se lee qué usan las aplicaciones del
  propio servidor cuando se conectan a otros.
- **Certificados.** Si el certificado de cada binding https está presente, es válido y no ha caducado,
  y nombra los nombres de host a los que responde el binding.
- **El propio WordPress del sitio.** La auditoría lee IIS y Windows, no los archivos del sitio: quién
  puede leer `wp-config.php`, si PHP se ejecuta en la carpeta de subidas, y los ajustes que guarda el
  propio WordPress.
- **Lo que corre ahora frente a lo que arranca.** La auditoría lee el registro, no el proceso LSASS en
  marcha ni el estado vivo de Schannel, así que un cambio que espera un reinicio se lee como ya hecho.
- **Los puertos a la escucha y los inicios de sesión por Escritorio Remoto.** Ambos tienen ya su
  propia herramienta, fuera de la auditoría, y la auditoría no lee ninguna de las dos:
  - `wpshield network-monitor --listeners --owners` lista los sockets TCP en escucha y los sockets
    UDP asociados, cada uno con el identificador de proceso que Windows informó para él, y el
    monitor de escritorio muestra el mismo inventario
    ([inventario de puertos locales](diseno-sensor-red.md#inventario-de-puertos-locales),
    [monitor de escritorio](diseno-sensor-red.md#monitor-de-escritorio)). Ninguno compara un puerto
    con el firewall, así que un puerto a la escucha con una regla abierta a cualquier dirección
    sigue sin aparecer en ninguna parte.
  - `wpshield network-monitor --flows --rdp-port <puerto>` asocia cada flujo entrante de Escritorio
    Remoto observado con el resultado del inicio de sesión en Windows y su número de registro de
    Seguridad
    ([evidencia de inicios de sesión por Escritorio Remoto](diseno-sensor-red.md#evidencia-de-inicios-de-sesión-por-escritorio-remoto)).
    Lee el último minuto del registro Seguridad mientras captura, así que muestra los inicios de
    sesión que ve ocurrir; ninguna de las dos herramientas guarda un historial por dirección de
    origen.
- **El comportamiento en los logs de IIS.** Un script que responde a peticiones POST con un tamaño de
  respuesta distinto cada vez es la firma de un web shell en uso, y la forma más fiable de encontrar
  uno que ninguna firma de antivirus ha detectado.
- **La pertenencia anidada a grupos.** Una cuenta que es administradora solo a través de un grupo de
  dominio anidado dentro del grupo local de Administradores se lee como no miembro.
- **Las entradas de denegación se tratan de forma gruesa.** Una denegación para un grupo amplio lo
  quita de la lista de escritores sin comparar las dos máscaras. El error va hacia informar de menos,
  nunca hacia inventar un escritor.

Estas son las comprobaciones que añadirá el panel de postura del host de la consola prevista, con las
mismas condiciones de solo lectura.

## Véase también

- [Verificación previa](verificacion-previa.md): si este servidor está listo para WPShield. La
  auditoría hace otra pregunta: si este servidor es seguro para alojar sitios.
- [Herramienta de triage](herramienta-de-triage.md): qué hay ya en un servidor que puede estar
  comprometido.
