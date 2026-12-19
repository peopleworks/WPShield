# ADR 0014 — Análisis y propuestas: WPShield propone, el operador bloquea

- **Estado:** Aceptado (2026-11-29, Pedro Hernández), con las ocho decisiones registradas al final
- **Decisores:** Pedro Hernández (mantenedor)
- **Afecta a:**
  - `WPShield.Evidence`: una API de lectura de propuestas;
  - `wpshield`: un verbo nuevo, `proposals`, y una vista `host blocks`;
  - la pestaña Redes del escritorio;
  - el catálogo de ajustes.

  **No afecta** al motor de decisiones del ADR 0009, al aplicador del ADR 0006 ni a las herramientas
  MCP.

## Contexto

En el primer servidor real, bloquear 10 direcciones a mano quitó cerca del 95 % de los intentos de
Escritorio remoto.

- **Cómo las encontró el operador:** exportó tablas y las ordenó en una hoja de cálculo.
- **Cómo las bloqueó:** con reglas de `netsh` escritas por él mismo.
- **Lo que no tiene:** registro de qué bloqueó, cuándo ni por qué, ni de si cada bloqueo sigue
  importando.

Lo que pide ahora:
- el análisis dentro de la herramienta;
- el comando de bloqueo escrito por ella;
- los bloqueos reunidos en un grupo, y leídos de vuelta como lista;
- estadísticas de lo que cambió cada bloqueo;
- una regla de candidatos propia: una dirección que prueba cuentas que no existen cuatro veces es
  candidata, se observa siete días y luego se bloquea;
- una lista para pegar en el firewall de red del proveedor, que corta el tráfico antes de que llegue
  al servidor.

Lo que ya existe:

- **Análisis.** La pestaña Redes (#166) ordena las redes atacantes y dibuja su Pareto. "N redes hacen
  el 80 % de los intentos" ya tiene respuesta.
- **Decisiones.** El motor del ADR 0009 convierte inicios de sesión fallidos en vivo en decisiones: una
  regla, un objetivo, un motivo y un vencimiento. Se registran como "bloquearía" en Monitor. Viven en el
  proceso y nunca se restauran del historial: un bloqueo que nadie decidió no debe sobrevivir al proceso
  que lo hizo.
- **Firewall.** Todo cambio en el firewall es manual (AGENTS.md, ADR 0005). WPShield lee las reglas
  del firewall, en solo lectura, para el veredicto de exposición (ADR 0013).

Falta el paso que el operador ya da a mano, cada día y sin registro: de lo que la evidencia mostró
durante días a un bloqueo que hace él mismo. Este ADR le da a ese paso un método, un registro y una
medición. No cambia ninguna de las dos garantías anteriores.

## Decisión

**WPShield propone; el operador bloquea.**
- Una propuesta se calcula a partir de las decisiones que el motor ya registró, a lo largo de días.
- Nunca se escribe en `decisions`, nunca llega al motor, y WPShield nunca ejecuta nada.
- WPShield imprime el comando y cómo deshacerlo, y el operador lo ejecuta.
- Después, WPShield lee de vuelta las reglas del operador, en solo lectura, e informa qué cambiaron.

### 1. Una propuesta no es una decisión

"El historial nunca es la fuente de un bloqueo" (AGENTS.md) y el rechazo del ADR 0009 a los bloqueos
persistidos protegen el camino *automático*. Allí nadie decide, así que nada puede sobrevivir al
proceso. Aquí una persona decide cada bloqueo al ejecutar un comando, y la parte de WPShield termina en
el texto.

La regla que resulta es tan permanente como cualquiera que escriba un administrador. Para que no
convierta un error pasado en uno permanente, cada regla generada lleva una fecha de revisión. La
relectura marca las reglas cuya fecha ya pasó (sección 6). Quitar una regla es decisión del operador.

Cuando exista el aplicador del ADR 0006:
- sus bloqueos seguirán siendo del motor y durarán lo que dure el proceso;
- nunca creará, cambiará ni quitará una regla que la sección 5 considera del operador;
- las propuestas nunca lo alimentarán.

### 2. Candidatos y propuestas, a partir de las decisiones del propio motor

No hay un segundo vocabulario de umbrales. Una propuesta se construye sobre las decisiones de
"bloquearía" que el motor ya registra (`HOST-AUTH-001`, `-002` y `-003`). Llegan con los umbrales del
motor, su lista de protegidos y su ajuste en Monitor. La regla del operador es `HOST-AUTH-002` (cuatro
nombres de cuenta inexistentes en 10 minutos) más la persistencia a lo largo de días. La persistencia
es lo que añade este ADR.

Cada objetivo es una dirección, o una red /24 (IPv4) o /64 (IPv6), y está en un solo estado:

| Estado | Cuándo | Valor por defecto (sin medir) |
| --- | --- | --- |
| `candidate` | Al menos una decisión de "bloquearía" sobre él dentro del período mirado | período: 7 días |
| `proposed` | Su primera decisión tiene al menos `observe_days` de antigüedad, y tuvo una decisión en las últimas `still_active_hours` | 7 días, 48 horas |
| `quiet` | Fue candidato y no tuvo decisiones en las últimas `still_active_hours` | — |
| `blocked` | Lo cubre una regla del operador (sección 5) | — |
| `refused` | La sección 3 prohíbe proponerlo; se muestra el motivo | — |

- **Agrupación por red.** Se propone la red en lugar de sus direcciones en dos casos: cuando
  `network_rollup` de sus direcciones están propuestas (2 por defecto), o cuando `HOST-AUTH-003` decidió
  contra la red misma. Eso significa menos reglas, y coincide con cómo los atacantes alquilan rangos.
- **`observe_days = 0`** propone con la primera decisión, para el operador que prefiere rapidez a
  certeza.
- **Ningún valor por defecto está medido.** Los ajustan las semanas de decisiones de Monitor que ya
  guarda el servidor real, en una enmienda fechada.
- **Cobertura.** Un objetivo cuya ventana de observación tiene un hueco de cobertura lo dice. "Quieto"
  durante un período que nadie registró no es quieto.

### 3. Nunca contra el operador

**En el Firewall de Windows, una regla que bloquea gana a una que permite.** Así, una /24 propuesta que
contenga la dirección del operador vencería a su propia regla que permite el Escritorio remoto. Por eso
un objetivo queda `refused`, y nunca se imprime un comando para él, cuando es o contiene:

- una dirección o red de `defense.allow`, o una dirección del propio servidor;
- una dirección privada, de loopback, de enlace local o no especificada (ADR 0009, sección 4);
- una dirección que tiene ahora una sesión de Escritorio remoto (enmienda 2). Si las conexiones no se
  pueden leer, se rechazan todos los objetivos: "nadie pudo mirar" no es "nadie está conectado";
- la dirección de la conexión actual del operador, cuando la superficie puede saberla. El escritorio
  puede, igual que en su ventana de Ajustes.

Dos límites más:
- **Nunca se propone nada más ancho que una /24 o una /64.**
- **Una etiqueta describe una dirección y nunca la permite ni la bloquea** (AGENTS.md). Un objetivo
  etiquetado se muestra con su etiqueta, pero no se trata distinto. El operador protege sus propias
  direcciones con la lista permitida, que ya escribe la acción **Permitir…** del escritorio.

### 4. El comando, construido solo con valores interpretados

Una regla por objetivo. La forma por defecto es PowerShell:

```powershell
New-NetFirewallRule -DisplayName "WPShield block 203.0.113.0/24" -Group "WPShield" -Direction Inbound -Action Block `
  -RemoteAddress 203.0.113.0/24 -Profile Any `
  -Description "WPShield proposal: 1284 attempts 2026-11-20..2026-11-29 (HOST-AUTH-002); review by 2027-02-27"
# Para deshacerlo:
Remove-NetFirewallRule -DisplayName "WPShield block 203.0.113.0/24"
```

`netsh` no puede asignar un grupo. Su forma es la misma regla con el mismo nombre, y el prefijo del
nombre es lo que la hace del operador (sección 5).

- **A un comando solo llegan valores generados.** La dirección se interpreta y se vuelve a escribir en
  forma canónica. Números y fechas se escriben sin depender del idioma. Ningún nombre de cuenta, ruta,
  agente de usuario ni otro texto guardado llega a un comando: texto elegido por un atacante dentro de
  un comando es una inyección en una consola elevada.
- **Alcance.** Por defecto la regla bloquea todo el tráfico entrante del objetivo, porque los inicios de
  sesión fallidos llegan por más de un servicio; el Escritorio remoto con autenticación a nivel de red
  registra un inicio de sesión de red. `--ports` limita la regla a los puertos que nombre el operador.
- **Cruce con la evidencia web (ADR 0011).** Si el objetivo también envió peticiones web normales en el
  período mirado, la propuesta lo dice antes del comando: *"esta red también visitó tus sitios: N
  peticiones en M sitios; un bloqueo de todos los puertos también las bloquea."*
- **Límite.** Como máximo `max_commands` por ejecución (50 por defecto), ordenados por proporción de
  intentos.
- **WPShield nunca los ejecuta.** El código de propuestas no inicia procesos ni llama a ninguna API que
  escriba en el firewall. Una prueba revisa el ensamblado por ambas cosas, como la prueba del límite de
  escritura en IIS.

### 5. Leer de vuelta las reglas del operador

- **Qué reglas son del operador.** Una regla es del operador cuando su grupo es `WPShield` o su nombre
  empieza por `WPShield`, sin distinguir mayúsculas. Eso incluye reglas escritas antes de este ADR,
  como una regla de `netsh` llamada `WPShield_RDP_Block`.
- **Cómo se leen.** Con la misma lectura del firewall, en solo lectura, que usa `listening_ports`
  (ADR 0013), cada 15 minutos. Forman un dato nuevo, `firewall_blocks`, con:
  - nombre, grupo, si está habilitada, dirección y acción;
  - las direcciones remotas, interpretadas; lo que no se puede interpretar dice `unknown`;
  - los puertos;
  - la fecha de revisión, cuando la descripción la lleva en la forma generada.
- **Nombres y descripciones son texto que el operador puede editar.** Se limpian y se acotan, y nunca
  se confía en ellos. Una fecha de revisión que no se puede interpretar es una regla sin fecha de
  revisión.
- **Windows no guarda la fecha de creación de una regla.** WPShield anota cuándo la vieron por primera
  vez sus fotos.
- **Una regla del operador que permite tráfico, está deshabilitada o es de salida** se lista como lo
  que es, nunca como un bloqueo.

### 6. El impacto, con honestidad

- **Antes: medido.** Para cada regla del operador, los intentos que hicieron sus direcciones en los 7
  días anteriores a que WPShield la viera por primera vez, y su proporción del total de entonces.
- **Después: no visible en la evidencia de inicios de sesión.** Un bloqueo del firewall corta el tráfico
  antes de que Windows registre un inicio de sesión, así que la evidencia no puede ver lo que siguen
  intentando las direcciones bloqueadas. Dice "no visible", nunca 0.
- **En conjunto.** Intentos por día en el período, con una marca donde apareció cada regla. Es la
  tendencia que el operador vio a ojo.
- **Fase posterior.** Si el operador activa en el Firewall de Windows el registro de paquetes
  descartados, WPShield lee ese registro, en solo lectura, y cuenta los descartes por regla del
  operador. Es el único "después" honesto, y requiere un paso manual cuyo comando imprime WPShield.
- **Revisión.** Se marca *revisar* una regla cuya fecha de revisión ya pasó. También una regla cuyas
  direcciones no hicieron ningún intento en los 30 días anteriores a que se viera.

### 7. Una lista para el firewall de red del proveedor

- **Contenido.** Un CIDR canónico por línea, ordenado por proporción, como máximo `max_commands`. Al
  lado, un CSV con proporción, intentos, primera y última vez vistos. Se aplican los rechazos de la
  sección 3.
- **Sin API del proveedor ni credenciales.** Se aplican los límites de reglas del propio proveedor. La
  lista va ordenada para que, al llegar al límite, lo que quede fuera sea lo que menos importaba.

### 8. Superficies

- **`wpshield proposals`** lee el almacén:
  - `[--range 7d] [--json]`;
  - `[--commands powershell|netsh] [--ports <lista>]` imprime cada comando con cómo deshacerlo, bajo
    un encabezado que dice *"ejecútalos tú, elevado; WPShield nunca los ejecuta"*;
  - `[--export cidr|csv]` imprime la lista para el proveedor.
- **`wpshield host blocks`** muestra el dato `firewall_blocks` con su impacto.
- **Escritorio.**
  - La pestaña Redes muestra el estado de cada fila.
  - **Copiar comando** pone el comando en el portapapeles; no se ejecuta nada.
  - La lista **Bloqueadas por ti** muestra el gráfico de impacto.
- **MCP y el analista.** Ninguna herramienta nueva, porque el presupuesto de esquema estricto del
  analista está lleno. Cuando una enmienda posterior libere espacio, el analista podrá explicar
  propuestas en prosa. Nunca crea una propuesta, una regla ni un comando. Una regla de detección que
  sugiera una IA es texto en un informe, revisado por una persona y publicado mediante un pull request,
  como cualquier otra regla.

### 9. Ajustes

Entradas nuevas del catálogo, auditadas, todas `NextUse`:

| Ajuste | Valor por defecto |
| --- | --- |
| `proposals.lookback_days` | 7 |
| `proposals.observe_days` | 7 |
| `proposals.still_active_hours` | 48 |
| `proposals.network_rollup` | 2 |
| `proposals.max_commands` | 50 |
| `proposals.review_days` | 90 |

## Consecuencias

- **El operador tiene un registro que puede leer:** qué bloqueó, cuándo, por qué y si sigue importando.
- **Las reglas hechas a mano son permanentes hasta que se quitan.** La respuesta son las fechas de
  revisión y la marca *revisar*. Quitarlas sigue siendo decisión de una persona.
- **Después de un bloqueo, sus intentos son invisibles para la evidencia de inicios de sesión** hasta
  que se lea el registro de descartes. WPShield lo dice en vez de dibujar un cero.
- **Un bloqueo de todos los puertos a una /24 puede bloquear visitantes legítimos de esa red.** El cruce
  con la evidencia web muestra cuándo es probable, y `--ports` limita la regla.
- **El firewall crece.** Ese crecimiento está acotado en cada ejecución, y la agrupación por red lo
  limita.

## Alternativas consideradas

- **Que WPShield escriba las reglas.** Rechazada. AGENTS.md y el ADR 0005 mantienen el firewall manual.
  Una herramienta elevada que escribe reglas de firewall es una palanca que un atacante quiere, y una
  regla equivocada deja fuera al operador. Un ADR posterior puede revisarlo, con una confirmación fuera
  del modelo (ADR 0008, sección 2). **El [ADR 0015](0015-bloquear-desde-el-escritorio.md) lo hace**, de una regla en una
  y desde el escritorio.
- **Umbrales contados directamente sobre los inicios de sesión fallidos.** Rechazada: sería un segundo
  vocabulario junto al del motor, ajustado por separado y en desacuerdo en los bordes.
- **Una lista de países permitidos para el Escritorio remoto.** Aplazada.
  - Necesita datos de dirección a país, que traerá un ADR posterior del mapa, sin conexión.
  - Es tosca: los ataques automáticos también salen de rangos en la nube dentro de los países
    permitidos.
  - Para el Escritorio remoto, el acceso bajo pedido es la respuesta más fuerte, y tendrá su propio ADR.
- **La API del firewall del proveedor.** Aplazada. Necesita credenciales guardadas en el servidor.
- **Listas de bloqueo compartidas o fuentes de reputación.** Rechazadas, como las rechazó el ADR 0009:
  son la observación de otro, no la evidencia de este servidor.

## Decisiones al aceptarlo (2026-11-29)

Pedro Hernández aceptó las ocho decisiones tal como se recomendaron:

1. Las propuestas se construyen sobre las decisiones del motor, con los estados y los valores por
   defecto sin medir de la sección 2.
2. Los rechazos de la sección 3, incluida la conexión actual del operador y nada más ancho que /24 o
   /64.
3. El alcance por defecto es todo el tráfico entrante; `--ports` lo limita; el cruce con la evidencia
   web avisa.
4. Una regla es del operador por el grupo `WPShield` o por el prefijo `WPShield` en el nombre; se lee
   de vuelta como el dato `firewall_blocks` cada 15 minutos.
5. Una fecha de revisión a 90 días en cada regla generada, y la marca *revisar*.
6. Impacto: el "antes" se mide y el "después" dice "no visible"; leer el registro de descartes del
   firewall es una fase posterior.
7. La lista para el proveedor son CIDR simples, como máximo 50, sin API del proveedor.
8. Ninguna herramienta MCP nueva por ahora.

## Tal como se construyó (2026-11-29)

Primero se publica `wpshield proposals`, con los seis ajustes. Estas son las diferencias con el texto anterior:

- **La lectura de vuelta como dato llega después.** El dato `firewall_blocks`, `wpshield host blocks` y la vista del
  impacto (sección 6) llegan en el cambio siguiente. Hasta entonces, `blocked` sale de una lectura del firewall, en
  solo lectura, en el momento en que se ejecuta el verbo.
- **El cruce con la evidencia web (sección 4) es más acotado de lo escrito, y llega con la lectura de vuelta.** La
  evidencia web guarda una fila por dirección solo para las direcciones contra las que cuenta: hallazgos, observaciones o
  muchos errores de cliente (ADR 0011). Los visitantes normales de una red se cuentan por sitio y por hora, nunca por
  dirección. El aviso dirá qué guardó la evidencia web sobre el objetivo y que los visitantes normales no se cuentan, en
  vez de dar a entender una medición que no puede hacer.
- **La conexión actual del operador (sección 3)** se comprueba donde la superficie puede saberla: el escritorio, cuando
  muestre propuestas. La CLI se apoya en la comprobación de Escritorio remoto, que protege al operador conectado por
  Escritorio remoto y rechaza todos los objetivos cuando la tabla de sesiones no se puede leer.
- **Una red contra la que decidió el motor, aún solo observada,** se propone en cuanto `network_rollup` de sus
  direcciones están propuestas. Sus direcciones aparecen como sus miembros.
- **Una máscara en las direcciones remotas de una regla solo se lee si tiene puntos** (`203.0.113.0/255.255.255.0`).
  `IPAddress.TryParse("24")` lee `24` como la dirección `0.0.0.24`, así que una longitud de prefijo nunca debe leerse
  como máscara.

## Enmienda 1 - reincidentes, medidos con los intentos (2026-11-29, aceptada por Pedro Hernández)

**Lo que midió la primera ejecución real.** En el primer servidor real, cada objetivo tuvo decisiones en un solo día: los
atacantes llegaban en ráfagas de un día y se iban. Con `observe_days` en 7, nunca se propuso nada. Ampliar el período a
30 días tampoco cambió nada, por dos motivos:
- el motor es más joven que la evidencia: empezó a registrar decisiones el 2026-11-25;
- solo decide mientras corre el recolector, y el almacén mostraba decenas de huecos de cobertura.

Los intentos guardados llegan más atrás. Tres direcciones de una misma /24 tenían intentos de antes de que existiera el
motor, así que habían vuelto, y una vista construida solo con decisiones no podía verlo.

**Decisión.** La persistencia se mide con los intentos; la decisión sigue siendo la puerta de entrada.

- **La decisión sigue siendo la puerta.** Solo se considera un objetivo si el motor decidió contra él dentro del período
  mirado. Así se conservan los umbrales del motor y su lista de protegidos.
- **Un camino nuevo a `proposed`.** Un objetivo con intentos en al menos `proposals.return_days` días UTC distintos dentro
  del período es un **reincidente**, y se propone esté activo ahora o no. Los días salen de los agregados por hora, que
  llegan tan atrás como el almacén. Un reincidente que hoy está quieto es justo para lo que sirve una regla permanente. Su
  motivo dice *came back: attempts on N days*.
- **El camino de observación de la sección 2 se mantiene:** primera decisión con al menos `observe_days` de antigüedad, y
  una decisión en las últimas `still_active_hours`.
- **La agrupación por red, los rechazos y `blocked` no cambian.** Una red agrupada a partir de reincidentes cuenta los
  días distintos de todas sus direcciones.
- **Ajuste nuevo:** `proposals.return_days`, 2 por defecto, de 2 a 30, `NextUse`.
- **Cada superficie muestra las dos medidas:** días con intentos y días con decisiones.

## Enmienda 2 - la misma comprobación de sesión que el motor (2026-11-30, aceptada por Pedro Hernández)

La sección 3 rechaza una dirección que tiene ahora una sesión de Escritorio remoto. Qué cuenta como sesión se decide una
sola vez, en la [enmienda 2 del ADR 0009](0009-decidir-que-bloquear.md): una conexión ahora y un inicio de sesión o una
reconexión registrados desde que arrancó Windows. Esto cambia las propuestas de dos maneras:

- **Se pueden proponer más objetivos.** Las propuestas solo cuentan decisiones `would-block`. Si el intento de un
  atacante seguía abierto al saltar una regla, la decisión quedaba como `protected` y nunca contaba. Ahora es un
  `would-block`. Los registros ya guardados no cambian.
- **Una conexión por sí sola ya no rechaza un objetivo.** Cuando se ejecuta `wpshield proposals`, un objetivo conectado
  pero sin ningún inicio registrado se puede proponer. Si no se pueden comprobar los inicios, o una sesión abierta no
  coincide con ninguna conexión, se sigue rechazando todo objetivo conectado, y el motivo dice por qué. Si no se pueden
  leer las conexiones, se siguen rechazando todos los objetivos.

La dirección del operador debe seguir en la lista de permitidos, que se comprueba primero.

## Enmienda 3 - la relectura como dato (2026-12-08, aceptada por Pedro Hernández)

El operador pidió ver, dondequiera que aparezca una dirección, que una red que bloqueó está bloqueada. Bloquea en el
Firewall de Windows y concentra sus bloqueos en dos reglas, `WPShield_RDP_BLOCK` y `WPShield_WEB_BLOCK`, que la sección 5
ya cuenta como suyas. El primer paso es el dato que decidió la sección 5 y que la sección «Tal como se construyó» dejó
para después.

**Lo que se construye ahora.**

- **`firewall_blocks`**, leído cada 15 minutos desde la misma lectura de solo consulta del firewall que `listening_ports`,
  como un trabajo propio. Guarda las reglas de entrada del operador, cada una con su nombre, grupo, estado, acción,
  protocolo, puertos y perfiles, sus direcciones remotas tal como están escritas y la fecha de revisión cuando la
  descripción la trae en la forma generada.
- **Lo desconocido nunca es «no bloqueado».** Una entrada que WPShield no puede comprobar, como `LocalSubnet`, se guarda y
  se cuenta. Un firewall ilegible no guarda reglas, solo un motivo. Por encima de 200 reglas, 8.000 entradas o 160.000
  caracteres de entradas, la foto queda `partial` y las reglas afectadas se marcan como truncadas: lo que dejan fuera es
  desconocido. *(Subido a 5.000 reglas y 20.000 entradas por la enmienda 2 del ADR 0015.)*
- **`wpshield host blocks`** lista las reglas, con `--all` para todas las entradas y `--live` para una lectura que no
  escribe nada. Una regla limitada a algunos puertos lo dice: una dirección que cubre aún puede llegar a los demás.
- **Sigue sin pasar por MCP (sección 8):** el analista no tiene herramienta para esto, y las reglas y sus direcciones no
  salen del servidor.

**Diferencias con la sección 5.**

- **Solo reglas de entrada.** La lectura del firewall de `listening_ports` lee las reglas de entrada, así que una regla de
  salida del operador no aparece, en lugar de aparecer como lo que es.
- **Todavía sin fecha de primera vez.** Llega con la vista de impacto (sección 6), que la necesita. Hasta entonces, una
  foto es la evidencia más antigua de una regla, y las fotos que no son la más reciente se guardan 7 días. Una regla
  creada antes de que exista la vista de impacto queda fechada por la primera foto que vea esa vista, no por cuándo se
  creó.
- **`wpshield proposals` sigue leyendo el firewall en vivo** para marcar `blocked`, con la misma prueba de qué reglas son
  del operador.

**Lo siguiente, cada uno en su propio cambio.**

1. **Nombres de regla que elige el operador**, además del grupo y el prefijo `WPShield`, que siempre cuentan. Es un ajuste
   que usan las propuestas y este dato, para que la CLI y el escritorio no puedan discrepar.
2. **Marcas dondequiera que aparezca una dirección:** Ataques, Web, Redes y Protección. Una marca nombra la regla y cuándo
   se leyeron las reglas. Una lectura que falta, caducada, ilegible o truncada se muestra como tal, nunca como «no
   bloqueada».
3. **La vista de impacto** de la sección 6.

## Enmienda 4 - las marcas, y lo que queda por hacer (2026-12-08, aceptada por Pedro Hernández)

El segundo paso de la enmienda 3. El operador trabaja sus bloqueos con el 80/20 de la pestaña Redes: bloquea las pocas
redes que concentran la mayoría de los intentos y vuelve a mirar. Una vez bloqueadas, siguen arriba en la lista y tapan
lo que viene después.

**Lo que se construye ahora.**

- **Un índice, `OperatorBlockIndex`,** construido con la foto más reciente de `firewall_blocks`. Todas las vistas le
  preguntan a él, así que dos vistas no pueden discrepar. Responde si una regla del operador cubre una dirección o una red
  **entera** o **en parte**, nombra la regla y dice cuándo la regla se limita a algunos puertos. Una regla en todos los
  puertos gana a una limitada a puertos, y una cobertura entera a una parcial.
- **Una columna «Firewall»** en Ataques, Web, Redes, las direcciones de una red y Protección: *Bloqueada por ti*,
  *Bloqueada en TCP 3389* o *Bloqueada en parte*, con el nombre de la regla, que se muestra como texto no confiable. Una
  fila bloqueada entera en todos los puertos se ve atenuada.
- **«Solo lo pendiente»**, una sola elección para las pestañas Ataques, Web y Redes, aparta las filas bloqueadas enteras en
  todos los puertos y dice cuántas apartó. En Redes vuelve a numerar lo que queda. En Accesos y Web, su proporción y su
  proporción acumulada pasan a ser proporciones de las redes que siguen en la lista. La lista es lo más alto del canal y
  el total del canal incluye intentos sin dirección, así que son proporciones de la lista, nunca del canal, y la nota bajo
  la tabla lo dice. La línea del 80 % marca entonces las redes que conviene bloquear después.
- **Cada pie de vista dice la lectura:** cuántas reglas bloquean, cuántas entradas, cuántas no pudo comprobar WPShield y
  cuándo se leyeron.

**Lo desconocido sigue sin ser «no bloqueado».** Solo se apartan filas con una lectura completa y actual. Una lectura de
más de tres ciclos del recolector (45 minutos), una `partial`, un firewall ilegible o la falta de foto dejan «Solo lo
pendiente» apagado, y su descripción emergente dice por qué. Una lectura antigua o parcial sigue marcando lo que sabía, y
una ventana abierta vuelve a juzgar su lectura en cada repintado. Una red cubierta solo en parte, o solo en algunos
puertos, en un protocolo o en algunos perfiles del firewall, se marca y nunca se aparta: una parte de ella aún puede llegar
al host. La foto no dice qué perfil está activo, así que una regla en algunos perfiles nunca se toma como cobertura.

**Sin cambios.** Es evidencia. Nada de esto llega al motor de decisiones, a su lista de protegidas ni a
`AddressProtection`, y nada cambia el firewall. El escritorio lee el almacén en solo lectura, como antes. El analista
sigue sin herramienta para esto.

## Enmienda 5 - nombres de regla que elige el operador (2026-12-08, aceptada por Pedro Hernández)

El primer punto que la enmienda 3 dejó para un cambio propio. El grupo `WPShield` y un nombre que empieza por `WPShield`
siguen contando siempre. Un operador cuyas reglas antiguas tienen otros nombres los pone en **`firewall.rule_names`**:
hasta 20 entradas de 1 a 64 caracteres imprimibles, cada una coincide con una regla que se llama así o cuyo nombre empieza
así, sin distinguir mayúsculas.

- **Un ajuste, todos los lectores.** `wpshield proposals` marca `blocked` con él, la lectura de `firewall_blocks` del
  recolector lo toma de los ajustes del almacén en cada lectura (en el hilo del bucle, el único que toca SQLite), y
  `wpshield host --live` lo lee del almacén cuando puede y sigue sin él cuando no. La CLI y el escritorio no pueden
  discrepar sobre de quién es una regla.
- **Un nombre dice de quién es una regla, nunca qué hace.** Una regla que coincide se sigue leyendo por lo que es: una regla
  que permite nunca es un bloqueo, una regla desactivada nunca cuenta y sus direcciones se comprueban como las de cualquier
  otra.
- Es un ajuste del catálogo con la auditoría de siempre: `NextUse`, validado, anotado en `settings_history` y editable como
  lista en la ventana **Configuración** del escritorio.

## Enmienda 6 - el analista sabe qué bloqueó el operador (2026-12-08, aceptada por Pedro Hernández)

La enmienda 3 dejó `firewall_blocks` fuera de MCP (sección 8). Esta enmienda deja pasar una respuesta, y nada más: para
cada dirección que ya devuelve una herramienta del analista, si las propias reglas del operador la bloquean. Lee
`OperatorBlockIndex`, como el escritorio (enmienda 4).

- `top_sources`, `web_top_sources`, `source_history` y `address_report` llevan un estado `firewall` para la dirección y
  un estado `network_firewall` para su /24 o /64: `blocked`, `limited` (con los puertos, el protocolo o los perfiles), `partly`, `not_blocked` o `unknown`.
  Cada respuesta lleva un `firewall_reading` con su estado, hora de lectura y conteos.
- **Las reglas y sus listas de direcciones siguen sin salir del servidor.** Ninguna herramienta lista las reglas, y la
  respuesta sobre un objetivo nunca incluye las demás entradas de la regla que lo cubre.
- El nombre de la regla solo sale con `mcp.host_details`, como texto no confiable (ADR 0013, sección 5).
- `not_blocked` solo se dice con una lectura completa y actual en la que se entendió cada entrada; si no, el estado es
  `unknown`.

La enmienda 7 del ADR 0010 recoge el lado del analista: lo que dice ahora la divulgación.

## Enmienda 7 - ¿funcionan tus bloqueos? (2026-12-08, solicitada por Pedro Hernández)

El operador bloqueó redes a mano y preguntó si las reglas funcionan. El almacén puede responder parte de eso, y solo esa
parte: una dirección que una regla cierra hoy y que la evidencia volvió a ver después de que la regla la cubriera.

- **Cubierta desde** sale de las lecturas guardadas de `firewall_blocks`: la lectura más antigua de una serie sin cortes
  de lecturas completas, separadas por no más de tres ciclos, en la que una regla cerraba la dirección en todo
  protocolo, puerto y perfil. Un hueco, una lectura parcial o truncada, o que la regla desaparezca y vuelva, cortan la
  serie. Una serie que llega a la lectura más antigua guardada dice **al menos desde**.
- Un intento cuenta solo entre la hora de cobertura y la lectura más reciente. Las filas por hora que cruzan la hora de
  cobertura cuentan una vez, así que cada conteo es un mínimo. La lectura tiene un límite y toma primero las horas más
  recientes; cuando se corta, una respuesta vacía dice que no prueba nada.
- **Se juzgan:** solo reglas en todo protocolo, puerto y perfil. `auth_failures.port` es el puerto remoto, así que el
  almacén no puede decir si un intento llegó a un puerto que cierra una regla limitada; esas reglas aparecen como no
  juzgadas.
- Quedan fuera las filas web con un motivo de protección (sitio detrás de un proxy, dirección propia, lista de
  permitidos, rango privado): el firewall no vio la dirección registrada.
- La redacción es **vista otra vez**, nunca «falló», y la salida nombra los motivos habituales: el firewall apagado en el
  perfil activo, la regla cambiada entre lecturas, una pasarela o un proxy que entrega la dirección. **El silencio nunca
  se ofrece como prueba**, y se avisa de un hueco en la evidencia del intervalo.
- **Dónde:** `wpshield host blocks` y su `--json`, solo desde el almacén. Ninguna herramienta MCP, ninguna respuesta del
  analista, aún ninguna vista del escritorio, ninguna tabla nueva y ninguna migración. Nada llega al motor de
  decisiones, y WPShield sigue sin cambiar nunca el firewall.

## Enmienda 8 - la lista de bloqueo web, una regla con interruptor (2026-12-10, aceptada por Pedro Hernández)

El operador pidió bloquear ya a los atacantes web, con un interruptor fácil de encender y apagar. El bloqueo automático
espera al aplicador de la ADR 0006 y a sus ensayos, y esos ensayos existen porque el aplicador añade filtros WFP propios
de WPShield. Una regla del Firewall de Windows es lo que el operador ya hace a mano en el mismo servidor, así que la
lista web usa una. Él eligió la forma manual: WPShield sigue sin ejecutar nunca un comando. Desde
el [ADR 0015, enmienda 1](0015-bloquear-desde-el-escritorio.md), el escritorio también puede aplicar la lista tras una confirmación.

**Quién entra en la lista.** Una dirección que envió, dentro de `proposals.web_days` (7), al menos
`proposals.web_min_requests` (2, nunca menos) peticiones distintas, contadas por sitio y ruta normalizada, en las que
coincidió una regla que puntúa 100 por sí sola. Son las reglas que rechazan una petición sin ayuda en el modo Block del
gateway, las lo bastante estrechas para que la puntuación no pueda equivocarse (AGENTS.md): una petición de `.env` o
`.git`, la configuración de IIS, almacenes de credenciales, copias de respaldo, el ejecutor de PHPUnit, un script dentro
de `uploads` o de una carpeta de recursos. La puntuación se lee de cada coincidencia guardada, así que una regla que
entre al catálogo con 100 cuenta sin una segunda lista.

- **Nunca cuentan:** las reglas que observan con 30, las observaciones `WEB-OBS-*` (ADR 0011, enmienda 1: una
  observación no decide nada, lo que también deja fuera de esta lista la fuerza bruta contra `wp-login.php` y
  `xmlrpc.php` hasta medirla), los hallazgos de un sitio en `http.proxied_sites` y los de una dirección protegida.
- **Peticiones distintas, no peticiones.** Un rastreador que sigue dos veces un enlace viejo envía una petición
  distinta; un escáner que pide `/.env` a cada sitio envía una por sitio. Una dirección bloqueada en los puertos web
  queda bloqueada para todos los sitios del servidor, así que una sola petición nunca basta.
- **Rechazadas** como en la sección 3: la lista de permitidos, las direcciones del propio servidor, los rangos privados,
  una dirección con una sesión de Escritorio remoto, y todo cuando no se puede leer la tabla de sesiones. En los puertos
  web la comprobación de sesiones no evita ningún bloqueo propio; se queda porque un rechazo que dependa de qué regla se
  pide es una cosa más que puede salir mal.
- **Solo direcciones, nunca una red.** En los puertos web una /24 bloquea visitantes; la agrupación de la sección 2 no
  se aplica.
- **No es una decisión.** Se construye desde el historial, como toda propuesta; nada llega al motor de decisiones
  (ADR 0011). *(Desde el
  [ADR 0016](0016-bloqueo-automatico.md), etapa 1, el operador puede dejar que el escritorio abierto aplique la lista solo.
  Sigue sin ser una decisión del motor.)*

**Una regla.** `WPShield web`, grupo `WPShield`, de entrada, bloqueo, solo TCP 80 y 443, todos los perfiles, como mucho
1.000 direcciones, primero las de más peticiones distintas. El firewall no documenta un límite; las herramientas que
guardan listas de bloqueo en reglas las parten en mil. La lectura de `firewall_blocks` guarda 8.000 entradas y 160.000
caracteres entre todas las reglas; una regla web llena ocupa 1.000 entradas y, si todas
son IPv6, unos 75.000 caracteres, porque Windows devuelve cada una como un rango. Limitada a los puertos web, nunca puede cortar el Escritorio remoto, SMB ni SQL Server, y la
preocupación de bloqueo propio de la sección 3 no aparece.

**Los comandos, solo PowerShell.** `wpshield proposals --web --commands powershell` imprime:

- **Aplicar:** una línea que crea la regla, encendida, la primera vez, y después rellena sus direcciones y le devuelve
  la forma TCP 80 y 443, sin tocar nunca si está encendida. **Un bloqueo dura unos `proposals.web_days`:** una dirección
  bloqueada ya no envía peticiones, así que sale de la lista ese tiempo después de bloquearse, en la siguiente
  aplicación; si vuelve, dos peticiones distintas la ponen otra vez. La línea es larga, así que la salida dice que se
  guarde en un archivo y se ejecute el archivo; una prueba analiza una línea de 1.000 direcciones con Windows
  PowerShell 5.1 y busca cada parámetro que nombra. `netsh` no puede preguntar si una regla existe ni rellenarla sin borrarla, y
  borrarla perdería el interruptor.
- **El interruptor:** `Disable-NetFirewallRule -DisplayName 'WPShield web'` y `Enable-NetFirewallRule`, y la
  eliminación, impresos como comentarios para que pegar toda la salida nunca lo mueva.
- **Nunca una lista vacía.** Una regla de bloqueo sin dirección remota bloquea todas las direcciones; en los puertos web
  eso tumba todos los sitios. Sin nada en la lista no se imprime la línea de aplicar, y el código rechaza una lista vacía
  o cualquier cosa que no sea una dirección única canónica.

**Lectura de vuelta.** `wpshield proposals --web` dice si la regla existe, si está encendida, cuántas direcciones tiene,
si se cambió su forma y qué direcciones de la lista ya contiene. Una regla encendida sin dirección remota, con `*` o con
`Any` bloquea todas las direcciones; eso se dice primero, con el comando que la apaga, y nunca se lee como que contiene
la lista. Su nombre la hace del operador (sección 5), así que las
marcas del escritorio la muestran limitada a TCP 80 y 443, y la enmienda 7 la lista como no juzgada. **Nunca es el
bloqueo de una dirección que intenta inicios de sesión:** una propuesta de inicios de sesión cubierta solo por
`WPShield web` sigue propuesta, porque el Escritorio remoto sigue abierto para ella.

**Lo que no hace.** Corta los escáneres que vuelven. No puede parar la primera visita de una dirección nueva: el log de
IIS llega con hasta un minuto de retraso, y la lista es tan reciente como la última vez que se aplicó: la
aplica el operador o, si lo enciende, WPShield cada 15 minutos (ADR 0016). No ve
una webshell manejada con peticiones que parecen normales (ADR 0011, enmienda 1). Parar una petición al llegar es
trabajo del gateway.

**Dónde:** `wpshield proposals --web`, con `--json` y `--commands powershell`. Ninguna herramienta MCP, como decidió la
sección 8; aún ninguna vista del escritorio; ninguna tabla nueva y ninguna migración.

## Enmienda 9 - la lista de bloqueo web en el escritorio y en el analista (2026-12-10, solicitada por Pedro Hernández)

El operador pidió la vista web en el escritorio, y que el analista se mantenga al día con todo lo que WPShield añade.
Esta enmienda reemplaza el "aún ninguna vista del escritorio" de la enmienda 8 y deja pasar la lista a tres respuestas
del analista. No se añade ninguna herramienta MCP, así que la sección 8 sigue en pie; tampoco hay tabla nueva ni
migración.

**El escritorio.** La ventana de Ataques gana una pestaña **Bloqueo web**. Como la CLI, ejecuta `WebBlockQueries` a
través de `ProposalsCommand.ReadWeb`, así que las dos no pueden discrepar.

- **Un lector en vivo nuevo, bajo demanda.** Es la primera lectura en vivo que hace el escritorio del Firewall de
  Windows y de las sesiones de Escritorio remoto del servidor, las mismas que hace `wpshield proposals --web`. Ocurre al
  abrir la pestaña y al pulsar **Actualizar**, nunca con el ciclo de **En vivo**. Una prueba falla si la pestaña Web lee
  alguna vez el firewall. No escribe nada en el almacén ni en el firewall. Las pruebas y las capturas pasan un firewall
  y una protección sintéticos; solo la ventana real conecta los de verdad.
- **Mismos estados, mismos rechazos.** El estado de la regla, el aviso en rojo cuando bloquea todas las direcciones, y
  desconocido cuando no se pueden leer las reglas. La tabla tiene los estados y los motivos de rechazo de la CLI, los
  motivos en el idioma del operador.
- **Guardar script…** guarda el script que imprime la CLI, palabra por palabra salvo las líneas de cabecera que dicen cómo se guardó, en ASCII y con
  marca de orden de bytes. Vuelve a leer la lista al guardar, así que una dirección que abrió una sesión desde que se
  leyó la pestaña queda rechazada antes de escribir nada. Cuando la lista está vacía está desactivado: una sola
  función, `WebBlockSet.Commands()`, decide por la CLI y por el escritorio.
- **Aplicar ahora…** llegó después y es el único botón de aquí que cambia el firewall, tras una confirmación
  ([ADR 0015, enmienda 1](0015-bloquear-desde-el-escritorio.md)). Su código está fuera del archivo de esta pestaña.
- **Copiar: apagar / encender** pone el interruptor en el portapapeles. Nada se ejecuta: el código de la pestaña entra
  con las fuentes de propuestas en el escaneo que prohíbe iniciar un proceso, y el archivo lo escribe `ScriptFile`, que
  no hace otra cosa.

**El analista.** El presupuesto de esquemas estrictos está lleno, así que la lista viaja en respuestas que el analista ya
tiene:

- `web_summary` lleva la lista en conteos: en lista, en lista y aún fuera de la regla, en observación, rechazadas por
  motivo.
- `web_top_sources` lleva el estado de cada dirección y si la regla la tiene.
- `address_report` lleva la entrada completa de una dirección.

**Solo desde el almacén.** El analista nunca provoca una lectura en vivo, así que:

- **Los rechazos** salen de lo que sabe el almacén (la lista de permitidas, las direcciones especiales, los rangos
  privados), como códigos. El recolector ya marca las direcciones propias del servidor que conocía al escribir la
  petición, y esas nunca cuentan.
- **La regla** sale de la instantánea `firewall_blocks`. "No creada" solo se dice con una lectura actual y completa;
  `in_rule: no`, solo cuando todas las entradas de la regla se guardaron y se entendieron; todo lo demás es
  desconocido.
- **La nota lo dice:** la CLI y el escritorio rechazan además las direcciones propias de este servidor y cualquier
  dirección con una sesión de Escritorio remoto, leídas en vivo, y pueden listar menos.
- **Lo que nunca sale:** la lista de direcciones de la regla. Tampoco ningún comando: el analista nombra
  `wpshield proposals --web` y nunca escribe el comando del firewall. La divulgación y el ADR 0010, enmienda 8, dicen
  qué sale. Una pregunta guiada, **Lista de bloqueo web**, se la pide al analista.

## Enmienda 10 - un sitio detrás de un proxy ahora nunca cuenta (2026-12-15, de la evaluación de diciembre)

El log de un sitio detrás de una CDN o de un proxy muestra la dirección del proxy, y por eso existe
`http.proxied_sites`. El sensor marca cada petición con lo que decía el ajuste al escribirla, y la lista leía solo esa
marca. Un sitio añadido tarde conservaba sus peticiones anteriores durante toda la ventana de la lista,
`proposals.web_days`, y un atacante que las hubiera enviado a través del proxy podía hacer que el proxy entrara en la
lista: cada visitante que pasara por él perdería todos los sitios, y con la actualización automática del ADR 0016 nadie
estaría mirando.

- **La lista pregunta lo que es cierto ahora.** `WebEvidenceQueries.ProxiedNow` responde con todo sitio que el sensor
  marca como detrás de un proxy y todo sitio nombrado en `http.proxied_sites`, leído al construir la lista, por nombre
  como lo compara IIS. `WebBlockQueries` deja fuera esos sitios, y la confirmación que enciende la actualización
  automática los muestra como que nunca cuentan, así que las dos no pueden discrepar. Un sitio que sale del ajuste
  mantiene fuera sus peticiones marcadas, la dirección segura. Una dirección que entró en la lista solo por ese sitio
  sale de la regla la próxima vez que se aplique la lista.
- **Lo dice.** La pestaña, `wpshield proposals --web` y `web_block_list` (`sites_behind_a_proxy_left_out`) dicen
  cuántos sitios quedaron fuera. Sin tabla, sin migración y sin ajuste nuevo: las filas guardadas conservan su marca.

## Enmienda 11 - Cloudflare nunca entra en la lista, y el código en una ruta cuenta (2026-12-19, pedida por Pedro Hernández)

Dos cosas que la lista hacía mal. Podía contener una dirección de la red de Cloudflare, y esas direcciones las comparten todos
los visitantes de un sitio que está detrás de Cloudflare. Y nunca incluía una dirección que solo enviara el ataque a
CVE-2026-142748: esas peticiones solo coincidían con `IIS-PATH-001`, que puntúa 60, y la lista pide una regla de 100.

- **Una dirección que Cloudflare publica como suya se rechaza.** `WebBlockQueries` consulta `CloudflareRanges` por sí misma,
  después de la comprobación de quien llama, así que la CLI, el escritorio, su actualización, la tarea programada y el analista
  no pueden discrepar. Se muestra el motivo, y el analista recibe el código `cloudflare_address`. Una dirección que ya está en
  la regla sale la próxima vez que se aplique la lista.
- **Los rangos son una copia dentro del programa,** tomada de las listas que publica Cloudflare el 2026-12-19. WPShield no
  descarga nada. Un rango añadido después se desconoce hasta que una versión lo traiga. `http.proxied_sites` sigue siendo la
  respuesta para cualquier otro proxy.
- **Esto no permite decir que un sitio está «detrás de Cloudflare».** Un atacante puede salir por la red de Cloudflare hacia
  cualquier sitio, y el almacén guarda las direcciones de las peticiones sospechosas, no las de todos los visitantes, así que no
  puede saberlo.
- **Lo que cuesta:** quien escanea desde la red de Cloudflare nunca entra en la lista, tampoco por un sitio que no usa
  Cloudflare. Bloquear a los visitantes de uno que sí lo usa es peor. Las reglas del gateway siguen rechazando cada una de esas
  peticiones en modo Block.
- **`IIS-PATH-003`, puntaje 100:** código fuente en la ruta de una petición sin cookies de ASP.NET, la forma del ataque a
  CVE-2026-142748. `IIS-PATH-001` conserva su 60, porque una ruta rara por sí sola puede venir de un cliente descuidado. El
  gateway también ejecuta la regla nueva. No corrige nada: solo las actualizaciones de Microsoft cierran la falla.
- **No es retroactiva.** Un hallazgo guardado conserva las reglas con las que se escribió, así que una dirección entra por la
  regla nueva solo cuando vuelve a enviar.
- **El bloqueo a mano no cambia** (ADR 0015): la dirección la nombra el operador, y nada avisa todavía de que es de Cloudflare.

## Revisar esta decisión

- Tras el primer mes de propuestas en el servidor real: comparar lo propuesto con lo que el operador
  bloqueó, y ajustar los valores por defecto en una enmienda fechada.
- Cuando se construya la lectura del registro de descartes del firewall, que es el "después" honesto.
- Cuando el aplicador del ADR 0006 pase su validación.
- Cuando la pestaña Redes muestre las redes que atacan tanto por inicios de sesión como por la web. Al
  aceptarlo, el operador pidió ver ambas cosas en una sola vista. Una red vista en las dos es una señal más
  fuerte que cada una por separado. La enmienda 8 le da a la web su propia lista y su propia regla; pesar las
  dos juntas sigue requiriendo una enmienda, y la web sigue sin llegar nunca al motor (ADR 0011).
