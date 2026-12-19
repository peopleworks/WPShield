# WPShield · Prioridades de protección y detección de amenazas

**Evaluación técnica, diciembre de 2026** · revisión `4810700` · [English](../en/security-priorities.md) · [Analista de IA](evaluacion-analista-ia.md) · [Correo entrante](cobertura-correo-entrante.md)

Escrita a partir del repositorio: su documentación, su código y sus pruebas. **No evaluó ningún servidor en vivo**, ni
permisos efectivos, registros, respaldos o reglas reales del firewall, y no puede decir si algún servidor fue comprometido. Los
casos y umbrales de abajo son propuestas de laboratorio. La [hoja de ruta](../../ROADMAP.md) conserva sus propios criterios
de aprobación.

## Dirección recomendada

**Invertir primero en saber si alguien entró y qué cambió después.** WPShield ya distingue muchos intentos fallidos y
reconoce peticiones que ningún visitante envía. El siguiente paso es unir un inicio de sesión confirmado, un cambio en el
servidor y la evidencia de cada sitio, para que una investigación se sostenga aunque cambien las direcciones de origen o
muchos visitantes compartan una.

Antes de automatizar más, hay que demostrar que un cambio de proxy o un registro incompleto no pueden llevar a un bloqueo
equivocado. El bloqueo automático de inicios de sesión del servidor espera las pruebas del [ADR 0016](adr/0016-bloqueo-automatico.md).

| Orden | Riesgo | Responsable | Resultado exigido |
| --- | --- | --- | --- |
| P0 · Primera semana | Perder el servidor o sus respaldos | Operación | Un acceso de administración que no dependa de Escritorio remoto y una restauración probada aparte. Un registro privado de exposición y dependencias por sitio |
| P0 · Próxima versión | Bloquear a los visitantes de muchos sitios por una atribución equivocada | Evidencia y escritorio | Las dos pruebas de la sección 2, y ninguna escritura automática con una duda importante |
| P1 · Primer mes | No ver un inicio de sesión seguido de persistencia | Sensores y respuesta | Una cronología local de inicios de sesión, cambios de inventario y auditoría perdida, con referencias comprobables |
| P1 · Segundo mes | No ver un cambio de WordPress detrás del tráfico normal | IIS y dueños de los sitios | Comparaciones de integridad y de administradores, probadas en un sitio de laboratorio |
| P2 · Tercer mes | Una alerta tardía, o un sitio que le quita capacidad de inspección a otro | Operación y gateway | Una notificación externa mínima probada, una prueba de carga aislada y un simulacro de recuperación |

## 1. Protección actual y primeras comprobaciones

El proyecto es una **versión preliminar de investigación**. La restricción sobre tráfico de producción se aplica al gateway
HTTP, que en M1 y M2 escucha solo en loopback; los enlaces públicos siguen en IIS. En modo solo recolector, el servicio observa
sin atender peticiones. Los bloqueos hechos desde el escritorio son reglas reales del Firewall de Windows y funcionan por su
cuenta. [Primera semana](primera-semana.md) · [Modelo de amenazas](modelo-de-amenazas.md)

| Capa | Lo que establece | Lo que sigue incierto |
| --- | --- | --- |
| IIS y WordPress | El [evaluador W3C](../../src/WPShield.WebEvidence/WebRequestEvaluator.cs) comparte las reglas de ruta con el gateway. `WEB-OBS-001` marca un PHP que respondió fuera de los puntos de entrada esperados; `WEB-OBS-002` y `WEB-OBS-003` cuentan los POST al inicio de sesión y a XML-RPC | Un 2xx no prueba que se ejecutara algo malicioso. Un POST no confirma un inicio de sesión. Los contadores no reconstruyen una sesión |
| Windows y SQL Server | El [recolector](../../src/WPShield.SecurityMonitor/EvidenceCollector.cs) separa cada fuente de fallos. El [motor](../../tests/WPShield.Evidence.Tests/DecisionEngineTests.cs) reconoce la repetición, las redes y muchas direcciones contra una cuenta. Solo los fallos en vivo alimentan `would-block` | La cobertura por canal, y si SQL Server [escribe sus inicios fallidos](../../src/WPShield.Evidence/HostFacts/SqlLoginAudit.cs). El silencio de una instancia que no escribe nada no prueba nada |
| Servidor | Los [datos del host](datos-del-host.md) cubren sesiones de Escritorio remoto, inventario, postura de IIS, puertos y reglas, y los cambios de inventario generan eventos | El inventario se lee cada seis horas y puede perder un cambio breve. Un puerto que las reglas admiten no está probado accesible desde Internet |
| Gateway de laboratorio | `Monitor`, el predeterminado, registra y reenvía. `Block` se elige por sitio. Los límites de tamaño y tiempo de lectura siempre aplican | La inspección del cuerpo cubre las primeras muestras de los archivos multipart. Fuera quedan el contenido de los ZIP, JSON, XML-RPC y los PUT binarios |
| Escritorio | Los bloqueos confirmados son reales. El escritorio abierto como administrador puede actualizar `WPShield web` cada 15 minutos cuando el operador lo enciende, y también una tarea programada que crea el operador, como SYSTEM, con el escritorio cerrado | La regla web cubre TCP 80 y 443 de todo el servidor. Sin la tarea, cerrar el escritorio deja en vigor la última regla. Solo el Programador de tareas ve cómo terminaron las corridas de la tarea. Una decisión simulada, una regla puesta y una conexión de verdad rechazada son tres hechos distintos |

### Comprobaciones del operador

1. **Recuperación.** Comprueba un acceso de administración que no dependa de Escritorio remoto y un respaldo cifrado fuera del
   servidor. Restaura aparte los archivos, la base de datos y la configuración de un sitio. Mide cuánto tarda y qué tan
   antiguos son los datos restaurados, y acuerda los límites con el dueño.
2. **Exposición e identidad.** Revisa qué redes necesitan Escritorio remoto, SMB y SQL Server. Prefiere el acceso de
   administración restringido y la autenticación multifactor, también para los administradores de WordPress. Conoce las
   dependencias, el dueño y la forma de recuperar cada sitio antes de un cambio manual.
3. **Aislamiento de IIS.** Lee la [auditoría](auditoria.md) y las [identidades de los grupos de aplicaciones](https://learn.microsoft.com/es-es/iis/manage/configuring-security/application-pool-identities).
   En un laboratorio, comprueba que el grupo A no puede cambiar el código del sitio B, escribe solo donde debe y no puede
   ejecutar scripts desde carpetas de datos. Prueba también las subidas y actualizaciones legítimas.
4. **Mantenimiento.** Asigna un dueño a Windows, PHP, WordPress, los plugins y los temas. Revisa versiones, componentes
   inactivos y la última actualización. Prueba las actualizaciones primero en una copia. Mantén una protección de equipo
   independiente.

En una instalación ya validada, elevada y que recolecta, estos comandos de solo lectura ayudan a la revisión. Comprueba la
antigüedad y los huecos de cada respuesta, y guarda la salida en privado.

```powershell
.\wpshield.exe host
.\wpshield.exe host ports
.\wpshield.exe host blocks
.\wpshield.exe attacks --range 24h
.\wpshield.exe web --range 24h
.\wpshield.exe decisions --range 7d
```

### Medir los bloqueos en uso

Durante 14 días, compara lo que hizo cada origen bloqueado antes y después de su bloqueo. Usa la hora en que se aplicó cuando
se conozca; si solo existe la primera foto que muestra la regla, marca esa hora como un límite. Separa direcciones sueltas,
/24, /64 y entradas de la lista web.

| Observación | Lectura y acción |
| --- | --- |
| La regla está y no se ve nada más | Coherente con que el bloqueo funciona. Revisa antes la cobertura, y recuerda que el origen puede haber dejado de intentarlo |
| Un origen cubierto vuelve a aparecer | Compara el evento y su hora, puerto, protocolo y perfil. Un intento de Escritorio remoto queda fuera de los puertos de la lista web. Lee [cómo se leen los bloqueos](adr/0014-analisis-y-propuestas.md) antes de ampliar un rango |
| Un cliente legítimo pierde el acceso | Mira primero NAT, un proxy y el alcance de red. Encuentra la regla, deshaz la parte más pequeña y comprueba el cliente y los demás controles |

Cuenta **reglas comprobadas / reglas revisadas**, **orígenes que reaparecen dentro del alcance de la regla / orígenes
bloqueados con cobertura suficiente** y **tiempo para corregir un bloqueo equivocado**. Informa aparte la evidencia
insuficiente, y prueba la prevención con clientes de prueba en un laboratorio, nunca levantando un bloqueo real.

## 2. Que la lista web no bloquee la dirección equivocada

La [lista](../../src/WPShield.Evidence/Proposals/WebBlockList.cs) pide, por defecto, dos pares distintos de sitio y ruta en
siete días, cada uno rechazado por una regla por sí sola. El [escritorio](../../src/WPShield.Desktop/FirewallBlocker.WebRule.cs)
vuelve a comprobar antes de escribir, se detiene en 200 direcciones nuevas por ciclo y relee la regla. Conserva esas
protecciones y las exclusiones de la lista de permitidos, este servidor y las sesiones abiertas de Escritorio remoto.

### A. Un sitio pasa a estar detrás de un proxy

**Confirmado en el código.** El sensor marca cada hallazgo como detrás de proxy al escribirlo, según `http.proxied_sites` en
ese momento, y la lista cuenta solo los hallazgos sin esa marca. Nada vuelve a marcar las filas antiguas. Un sitio que se
añade tarde al ajuste sigue haciendo contar sus hallazgos anteriores durante toda la ventana de la lista, y la dirección del
proxy podría entrar en ella: cada visitante que llega por ese proxy perdería todos los sitios.

**Corregido** ([ADR 0014, enmienda 10](adr/0014-analisis-y-propuestas.md)). La lista deja fuera todo sitio que está detrás de
un proxy ahora, por la marca del sensor o por el ajuste leído al construir la lista, también sus peticiones anteriores, y la
evidencia de los demás sitios sigue contando. La confirmación que enciende la actualización automática muestra ese sitio como
que nunca cuenta, y la pestaña, la línea de comandos y el analista dicen cuántos sitios quedaron fuera. Un sitio que sale del
ajuste mantiene fuera sus peticiones marcadas, la dirección segura.

### B. Un sitio deja de reportar mientras otro sigue

**Así es hoy, a propósito.** Una actualización sigue adelante cuando se leyó el log de algún sitio en los últimos 15 minutos.
Un hueco antiguo no la detiene: lo peor que hace es dejar que una dirección caduque y reabrirle los sitios. Un sitio cuyo log
se detuvo tampoco puede añadir una dirección nueva.

**Propuesta.** Mostrar la última lectura de cada sitio que aporta a la lista. Dejar la regla como está cuando un cambio depende
de una fuente que ahora no se puede leer, de un recorrido truncado o de una atribución dudosa, y decir qué hay que revisar.
Probar un sitio A al día, un sitio B que se atrasa y se recupera, un recorrido truncado y una lista vacía con el
[firewall en memoria](../../tests/WPShield.Desktop.Tests/FakeFirewall.cs).

## 3. Detecciones que vale la pena añadir

Prioriza las señales que cambian lo que hace el operador. Las ventanas de abajo son primeras hipótesis, para calibrar por
servicio y sitio en `Monitor`. **Ninguna de estas correlaciones alimentaría el motor de decisiones ni la lista web.**

| Caso | Evidencia mínima y primer criterio | Comprobaciones y falsos positivos |
| --- | --- | --- |
| Un inicio de sesión de Escritorio remoto después de fallos | **Hecho en parte** ([ADR 0013, enmienda 3](adr/0013-datos-del-host-y-centro-de-mando.md#enmienda-3---un-inicio-por-escritorio-remoto-tras-fallos-2026-12-16-a-petición-de-pedro-hernández)): cinco inicios de Windows fallidos desde la misma dirección en las 24 horas anteriores a un inicio o una reconexión de LocalSessionManager. Sigue pendiente: la cuenta, y un [evento 4624 de tipo 10](https://learn.microsoft.com/es-es/windows/security/threat-protection/auditing/event-4624), que WPShield no guarda | Confírmalo con el dueño por otro canal. Una contraseña mal escrita o una red compartida también lo explican. El tipo 3 solo no identifica Escritorio remoto |
| Un inicio de sesión de SQL Server después de actividad rara | Empezar por el [lector de auditoría por instancia](../../src/WPShield.SecurityMonitor/SqlLoginAuditReader.cs) y correlacionar solo dentro de una instancia | La fuente de fallos mezcla instancias. Nunca emparejar por nombre una identidad de Windows con una de SQL Server |
| Un cambio inesperado en WordPress | Comparar un manifiesto aprobado con hashes locales del núcleo, los plugins, los temas y la configuración. Escalar un cambio y un `WEB-OBS-001` en el mismo sitio y archivo en 30 minutos | Una actualización legítima lo explica. Sin una correspondencia fiable entre ruta y archivo, mantener los hechos separados |
| Persistencia en WordPress | Comparar administradores nuevos, cambios de rol, plugins activados y cambios en opciones críticas, con un resumen autorizado por sitio | Confirmar con los cambios aprobados. Un componente dentro de un sitio comprometido puede informar de forma incompleta. Las credenciales de la base de datos quedan fuera de WPShield |
| Persistencia en Windows | Después de un inicio de sesión inesperado, buscar un miembro nuevo de Administradores, un servicio cambiado o una tarea cambiada | Correlacionar por sesión cuando se pueda; una coincidencia solo por hora se etiqueta como tal |
| Visibilidad perdida | Alertar cuando se [borra el registro de seguridad (evento 1102)](https://learn.microsoft.com/es-es/windows/security/threat-protection/auditing/event-1102), cuando SQL Server deja de escribir sus fallos, o tras dos lecturas fallidas de una fuente esperada | Distinguir mantenimiento, permisos y retención de una manipulación. Mostrar el último éxito, el periodo perdido y el remedio |

**Sensores, por etapas.** Un lector de integridad contra una referencia limpia guardada fuera del servidor, de solo lectura,
acotado y decidido por su propio ADR, que nunca suponga limpia la primera lectura. Telemetría de procesos de
[Sysmon](https://learn.microsoft.com/es-es/sysinternals/downloads/sysmon) donde ya esté, sin argumentos ni XML completo. Una
alerta de salud externa que note cuando el propio recolector se detiene, enviando solo resúmenes hechos para eso.

## 4. Condiciones para ampliar la protección

1. **Capacidad por sitio.** El [límite de multipart](../../src/WPShield.Gateway/ConcurrentInspectionLimiter.cs) lo comparten
   todos los sitios. Reservar una parte por sitio bajo el techo global, sin cola y sin disco, y probar que una avalancha en el
   sitio A le deja su parte al sitio B.
2. **Políticas HTTP.** Medir por separado el inicio de sesión, XML-RPC, REST, AJAX y las subidas con el
   [limitador de tasa](../../src/WPShield.Gateway/RequestRateLimiter.cs), incluidos clientes detrás de NAT. Toda inspección
   de archivos comprimidos en memoria acota profundidad, entradas, expansión y tiempo, y dice lo que no pudo leer.
3. **Datos y analista.** Conservar el escritor único, los eventos acotados y las consultas parametrizadas del
   [ADR 0007](adr/0007-almacen-local-de-evidencia.md). Cada señal nueva llega al [analista](analista.md) en la misma entrega,
   de solo lectura y con su aviso actualizado.
4. **Distribución.** Terminar M6: versiones firmadas, un inventario de componentes y una procedencia verificable.
5. **Marcha atrás.** Nada de esto autoriza un cambio automático en IIS, DNS, certificados, el firewall, un servicio de Windows
   o un puerto público más allá de las excepciones confirmadas que ya existen. Si IIS reenvía al gateway, el desvío es la regla
   de reescritura del sitio, nunca detener el servicio.

## 5. Criterios de aceptación de un piloto

| Medida | Cómo | Condición para seguir |
| --- | --- | --- |
| Cobertura útil | Minutos con datos válidos / minutos esperados, por fuente y sitio | Cada caída inyectada aparece como hueco. Ningún periodo desconocido se lee como tranquilo |
| Calidad de la detección | Casos detectados / sembrados; alertas confirmadas / revisadas; retraso hasta la alerta y hasta la revisión | Cada caso probado con un positivo, actividad legítima y una fuente ausente. Ninguna atribución inventada |
| Impacto colateral | Altas, bajas, revisiones y usuarios legítimos afectados, por regla | Ningún cliente legítimo de control bloqueado y ninguna escritura con una protección fallida. Un caso detiene la ampliación |
| Recuperación y privacidad | Caída, restauración, marcha atrás y pérdida de canal simuladas; marcadores sintéticos buscados en cada salida | Acceso de administración conservado, recuperación dentro de los límites acordados, ningún marcador filtrado |

Revisa el piloto con los dueños tras dos semanas de datos útiles. La activación pública sigue dependiendo de M1.3 y M7.

**Validación de la revisión evaluada.** Restauración y compilación Release sin advertencias, formato limpio, 4.062 pruebas
superadas y las tres que escriben en un firewall real omitidas en local. Las detecciones y pruebas propuestas aquí todavía no
están construidas.
