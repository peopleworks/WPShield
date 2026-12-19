# ADR 0015 — Bloquear desde el escritorio: el operador hace clic, WPShield escribe una regla

- **Estado:** Aceptado (2026-12-12). Solicitado por Pedro Hernández. Enmienda 1 (2026-12-12): aplicar la lista de bloqueo web.
  Enmienda 2 (2026-12-12): la cantidad de reglas nunca rechaza un bloqueo. Enmienda 3 (2026-12-12): una confirmación puede
  encender la actualización de la lista web.
- **Decisores:** Pedro Hernández (mantenedor)
- **Afecta a:**
  - las tablas de ataques del escritorio, que ganan **Bloquear en el firewall…** y **Quitar mi bloqueo…**;
  - AGENTS.md, cuya regla de que los cambios del firewall son manuales gana esta única excepción.

  **No afecta** al servicio WPShield, a la CLI, al servidor MCP, al analista, al motor de decisiones (ADR 0009) ni al
  aplicador (ADR 0006). Ninguno de ellos puede cambiar el firewall.

## Contexto

El ADR 0014 le dio al operador propuestas, comandos y una relectura, y le dejó el firewall a él. Cada bloqueo sigue
siendo la misma rutina: ver la dirección en una tabla, copiarla, abrir una consola y pegar un comando. Pidió que el
último paso fuera un clic derecho, con el bloqueo en el grupo `WPShield`, como los que hace él mismo.

El ADR 0014 rechazó "que WPShield escriba las reglas" por dos motivos, y dejó la puerta abierta a "una confirmación fuera
del modelo":

- una herramienta elevada que escribe reglas de firewall es una palanca que un atacante quiere;
- una regla equivocada deja fuera al operador.

El primero pesa menos de lo que parecía en este caso. Escribir una regla exige elevación, y un proceso que ya está
elevado puede escribir cualquier regla sin WPShield. Lo que sí sería una palanca nueva es un camino *remoto* hasta el
código que escribe: el servicio, el servidor MCP o el modelo. Este ADR mantiene a los tres lejos de él. El segundo
motivo es real, y da forma a todo lo que sigue.

## Decisión

**El operador elige un destino en el escritorio, lo confirma, y WPShield escribe una regla de bloqueo, la vuelve a leer y
la quita si no es exactamente la pedida.** Nada más en WPShield escribe en el firewall, y nada se bloquea sin esa
confirmación. *(La enmienda 3 hace una sola excepción: la lista web, cuando el operador enciende su actualización.)*

### 1. Lo que puede hacer el operador

En el menú del clic derecho de **Ataques**, **Web**, **Bloqueo web**, **Redes** y las direcciones de una red:

- **Bloquear … en el firewall…**: la fila, o todas las filas seleccionadas.
- **Bloquear su red …**: la /24 o /64 de la dirección.
- **Quitar mi bloqueo de …**: el camino de vuelta.

El detalle de un origen tiene la misma acción como botón. Cada una abre una confirmación que muestra los destinos, qué
pasará con cada uno y cómo deshacerlo. El botón de confirmar nunca es el predeterminado, así que **Enter** no bloquea
nada. Una confirmación abarca como máximo 50 destinos.

Sin permisos de administrador, los elementos se ven deshabilitados y dicen por qué.

### 2. La regla

La que `wpshield proposals` ya escribe (ADR 0014, sección 4):

- una regla por destino, llamada `WPShield block <destino>`, en el grupo `WPShield`;
- de entrada, de bloqueo, en todo protocolo, puerto y perfil;
- una descripción con los conteos que mostraba la tabla, el día y una fecha de revisión. Nunca un nombre de cuenta, una
  ruta ni una etiqueta.

**Una regla se crea o se quita; nunca se edita.** Una sola regla compartida para todas las direcciones parecería más
ordenada, pero hay que rellenarla, y un relleno que sale mal puede dejar una regla de bloqueo sin dirección. Esa regla
bloquea a todo el mundo. Con una regla por destino ese estado no existe, y deshacerla es quitarla.

**Bloquea todo lo que llegue desde ahí, también los sitios web.** La confirmación lo dice. `WPShield web` (ADR 0014,
enmienda 8) sigue siendo la regla para una dirección que solo debe perder los sitios.

### 3. Nunca contra el operador

Las comprobaciones son las del motor y las de las propuestas (ADR 0009, sección 4; ADR 0014, sección 3), leídas en vivo:

- **Se rechaza:** la lista de permitidos, las direcciones privadas y especiales, las propias de este servidor y todo
  destino que tenga abierta una sesión de Escritorio remoto. Nada más ancho que una /24 o una /64.
- **Un dato que nadie pudo leer, rechaza.** Si no se pueden leer las sesiones, las reglas o los ajustes, no se bloquea
  nada.
- **Se hacen dos veces:** al abrir la confirmación y otra vez al confirmar, porque entre medias se puede abrir una
  sesión.
- **Se avisa, no se rechaza:** un destino desde el que alguien inició sesión por Escritorio remoto desde que arrancó
  Windows. Puede ser la casa del operador o el atacante que logró entrar, y solo el operador lo sabe. Si ese registro no
  se puede leer, la confirmación dice que no se sabe.
- **Se dice:** un firewall apagado en el perfil activo, donde una regla no bloquea nada.

**Lo que no sabe:** quién está conectado a SQL Server o a un sitio. Un operador que escribió mal una contraseña de SQL
Server desde su oficina aparece en la tabla como cualquier otro. Lo que protege esa dirección es la lista de permitidos.

### 4. Escribir, releer, revertir

1. La regla se construye como un objeto fuera de la política. Ahí se le pone la dirección y se vuelve a leer. Una
   dirección vacía, `*` o distinta la detiene antes de que nada entre en vigor.
2. La regla se añade.
3. Se vuelven a leer todas las reglas. Solo se dice **Listo** cuando hay exactamente una regla con ese nombre y es
   exactamente la pedida.
4. Cualquier otra cosa se quita, y esa retirada también se comprueba. Lo que no se puede demostrar se informa como
   desconocido, con el comando para revisarlo a mano. Nunca se da por hecho.

Windows quita una regla por su nombre, sea cual sea su dirección de tráfico. Por eso un nombre ya ocupado se rechaza, y
un nombre que comparten dos reglas se deja para el operador. Nunca se quita una regla suya que tenga además otras
direcciones.

El índice de bloqueos lee como máximo 200 reglas del operador (ADR 0014, enmienda 3). Un bloqueo por encima de esa cifra
no se podría mostrar, así que se rechaza, con el consejo de bloquear redes completas. *(La enmienda 2 termina con esto: el
bloqueo se hace, y el índice lee 5.000.)*

### 5. Quién puede llegar al código que escribe

- El código que escribe es una clase interna del escritorio, y la llama una sola clase. Nada hace referencia al
  escritorio.
- Una prueba recorre todos los archivos de código y falla si el objeto de regla del firewall, o la clase que escribe, se
  nombra en cualquier otro sitio. Otra mantiene el código de propuestas sin ninguna forma de ejecutar un comando
  (ADR 0014, sección 4).
- **El analista y el servidor MCP siguen siendo de solo lectura.** El analista puede decir qué bloquear y nombrar el
  menú. Nunca escribe el comando, y la confirmación queda fuera del modelo.
- El motor de decisiones sigue en Monitor. Una decisión nunca se convierte en regla.

### 6. Dónde queda registrado

En la propia regla: su nombre, su descripción y su grupo. Windows, además, anota cada cambio de reglas en su propio
registro del firewall. El recolector lee la regla en menos de 15 minutos, igual que las que el operador hace a mano. El
escritorio marca las filas al instante con la lectura que hizo tras escribir, y conserva la más reciente de las dos.

No hay ningún escritor nuevo en el almacén de evidencia, ni tabla nueva ni migración.

## Consecuencias

- Un bloqueo cuesta un clic derecho y una confirmación, y es la misma regla de antes.
- AGENTS.md cambia: las reglas del firewall siguen siendo manuales, salvo esta acción.
- El escritorio, con elevación, ahora puede cambiar el servidor. Antes solo podía cambiar los ajustes de WPShield.
- Las pruebas usan un firewall en memoria. Una sola escribe en un Firewall de Windows real, con una dirección de
  documentación, y solo donde `WPSHIELD_FIREWALL_WRITE_TEST=1` marca el equipo como desechable: la máquina de CI.
  Ejecutar las pruebas no escribe en el equipo de ningún desarrollador ni en ningún servidor.

## Alternativas consideradas

- **Una sola regla con todas las direcciones.** Rechazada por ahora: ver la sección 2. Escala más (una regla admite miles
  de direcciones), así que conviene revisarlo si 200 reglas dejan de bastar.
- **Ejecutar `New-NetFirewallRule`.** Rechazada. Pone una consola entre la confirmación y la regla, y de todos modos hay
  que volver a leer el resultado.
- **Que escriba el servicio, a petición del escritorio.** Rechazada. El servicio necesitaría permisos de administrador, y
  un canal local hacia él sería la palanca que este ADR evita.
- **Bloquear cuando el analista lo recomiende.** Rechazada. La evidencia contiene texto escrito por el atacante.
- **Botones para aplicar y encender o apagar `WPShield web`.** Aplazada: esa regla contiene una lista, así que necesita su
  propia respuesta a la regla vacía. La enmienda 1 la da para aplicar. El interruptor se sigue copiando.

## Enmienda 1 - aplicar la lista de bloqueo web (2026-12-12, a petición de Pedro Hernández)

Fusionarla la acepta. Responde a la alternativa que este ADR aplazó: un botón que aplique `WPShield web`, la única regla que
contiene una lista. Mantenerla al día obligaba a guardar un script y ejecutarlo cada uno o dos días, y una lista que nadie
aplica no bloquea a nadie.

**Lo que hace el operador.** **Ataques → Bloqueo web → Aplicar ahora…** abre una confirmación, en los mismos términos de la
sección 1. Muestra quién entra en la regla, **quién sale y podrá volver a llegar a los sitios**, y si la regla sigue
encendida o apagada.

**El peligro, medido.** Windows acepta una lista de direcciones vacía, o una coma suelta, sin dar error, y la guarda como
`*`: todo el mundo. En una regla web encendida, eso deja fuera de servicio todos los sitios. Por eso:

- **La regla se reemplaza; nunca se rellena.** La sección 2 sigue en pie: una regla se crea o se quita, nunca se edita.
- **El orden es lo que la hace segura:**
  1. La regla nueva se construye fuera de la directiva, con entre 1 y 1.000 direcciones individuales canónicas, y se
     relee ahí. Debe tener exactamente esas direcciones, y solo en TCP 80 y 443. Si no, la regla anterior ni se tocó.
  2. Se quita la regla anterior y se comprueba que ya no está.
  3. Se añade la nueva y se relee. Solo se dice **Listo** cuando hay una única regla con ese nombre y es exactamente la
     pedida.
- **Todo fallo deja los sitios abiertos, o la regla anterior de vuelta.** Una regla nueva que no quedó como se escribió se
  quita. La anterior se repone si era una lista de direcciones individuales, y nunca si bloqueaba a todo el mundo. Lo que
  no se puede comprobar se informa como desconocido, con el comando que apaga la regla.

**Solo lo que se mostró.** La lista, sus rechazos y la regla se vuelven a leer al confirmar. Una dirección que dejó de
cumplir queda fuera, y una que entró en la lista después espera a la próxima vez. Si mientras tanto la regla ganó
direcciones, no se escribe nada: perderían su bloqueo sin que nadie lo viera.

**Se rechaza, con el motivo:** una lista vacía; una lista, un firewall o unos ajustes que no se pueden leer; varias reglas
con ese nombre, porque Windows las quita por nombre; una regla con ese nombre que no es un bloqueo de entrada; una regla
que algo más creó, quitó o amplió mientras la confirmación estaba abierta; que no quede sitio dentro de las 200 reglas.

**Se avisa:** si alguien inició sesión por Escritorio remoto desde una dirección que se va a bloquear; si el firewall está
apagado; si el sensor tiene huecos, porque una dirección puede salir solo porque nadie estaba mirando.

**Lo que cuesta:**

- Entre los pasos 2 y 3 la lista no bloquea a nadie, durante lo que tarda una lectura del firewall. Si el escritorio se
  cierra ahí, la regla ya no está y los sitios quedan abiertos. Aplicar la lista otra vez la crea.
- La regla se escribe entera, así que se pierde cualquier otro cambio que el operador le hiciera a mano. La confirmación lo
  dice.

**Lo que no cambia.** El interruptor se sigue copiando, no se pulsa. El script se queda, para un servidor sin escritorio y
para cuando hay varias reglas con ese nombre. La sección 5 sigue en pie: un archivo escribe, una clase lo llama, y el
analista solo nombra el botón.

**Cómo se prueba.** Con un firewall en memoria y cada uno de los fallos de arriba. La máquina de CI lo hace en un Firewall
de Windows real: crea la regla con el script, la apaga, aplica una lista, la enciende, aplica 1.000 direcciones y vuelve a
ejecutar el script. Ningún servidor lo ha ejecutado todavía.

## Enmienda 2 - la cantidad de reglas nunca rechaza un bloqueo (2026-12-12, a petición de Pedro Hernández)

El operador de un servidor bajo ataque necesita más de 200 reglas, y con 200 el escritorio rechazaba al siguiente
atacante. Las 200 nunca fueron un límite de Windows. Eran las reglas que WPShield podía guardar en una lectura, para marcar
las tablas. Un límite de lo que WPShield puede mostrar se había convertido en un límite de lo que el operador podía
bloquear, y eso está al revés.

**La norma desde ahora: lo que WPShield puede guardar nunca rechaza un bloqueo.** Las comprobaciones de la sección 4 le
preguntan al propio firewall, sobre todas las reglas que tiene.

- **Bloquear en el firewall… y Aplicar ahora… ya no cuentan reglas.** Todos los demás rechazos se quedan.
- **Se marcan 5.000 reglas**, con 20.000 entradas. Por encima, el bloqueo se hace, se comprueba y se deshace igual, y la
  confirmación avisa de que una tabla puede no mostrarlo. La lectura queda `partial`, así que nada dice «no bloqueada»
  sobre lo que quedó fuera.
- **Queda un tope, y no es la cuenta del operador.** WPShield lee como máximo 20.000 reglas del firewall, contando las de
  Windows, de entrada y de salida. Por encima no puede demostrar que un nombre esté libre ni que una regla se quitó, así que
  el escritorio no cambia nada y dice que no pudo leer el firewall. Las reglas viejas se quitan entonces a mano.
- **Una lista propia del operador no pierde direcciones en silencio.** El almacén guardaba las primeras 2.000 entradas de
  una regla y daba la lectura por completa. Ahora las guarda todas, hasta el límite, y por encima lo dice.

**Medido** en Windows Server 2022 y 2025 desechables, con una dirección por regla:

| Reglas | Una lectura del firewall | Una regla más | Una lectura guardada |
|---|---|---|---|
| 200 | 35 ms | 4 ms | 48 KB |
| 1.000 | 55 ms | 5 ms | 246 KB |
| 5.000 | 230 ms | 9 ms | 1,2 MB |

**Lo que le cuesta al almacén.** Hay una lectura cada 15 minutos, así que una semana de copias completas serían unos
800 MB:

- **Una lectura que no cambió nada se guarda una sola vez.** Cuando la siguiente es igual, la anterior pasa a ser una marca
  corta que dice «lo mismo que la siguiente». El historial sigue diciendo desde cuándo estaba una regla.
- **Las lecturas que sí cambiaron tienen un límite conjunto de 64 MB**, quitando primero las más viejas, dentro de los siete
  días. La más nueva siempre se conserva. Perder una vieja solo acorta el tiempo que WPShield puede decir que una regla
  lleva puesta.
- No hay migración. Una versión anterior lee la marca como una lectura sin reglas, lo que acorta ese mismo tiempo y no
  afirma nada.

**Sigue valiendo la pena** bloquear la /24 o la /64 cuando atacan varias de sus direcciones. Es una regla en lugar de
muchas, y detiene a las vecinas que todavía no han atacado.

**No medido:** la velocidad de un servidor con mucho tráfico y miles de reglas de firewall. Una sola regla con muchas
direcciones (sección 2) queda como salida si algún día importa.

**Cómo se prueba.** En memoria, por encima del límite. La máquina de CI bloquea y desbloquea una dirección en un Firewall
de Windows real que tiene otras 300 reglas del operador.

## Enmienda 3 - una confirmación puede encender la actualización de la lista web (2026-12-12, con el ADR 0016)

El [ADR 0016](0016-bloqueo-automatico.md), etapa 1, lo decide y explica por qué. Lo que cambia aquí:

- **La confirmación de la enmienda 1 gana una opción:** además, mantener la lista al día sola cada 15 minutos. Está apagada
  hasta que el operador la elige, después de ver los sitios de los que sale la lista y qué revisar antes.
- **Repite la enmienda 1 y nada más.** Escribe la misma clase, corren las mismas comprobaciones y la misma relectura lo
  demuestra. Solo puede reemplazar `WPShield web`. Bloquear una dirección, una /24 o una /64 sigue pidiendo una confirmación
  cada vez.
- **A solas, una advertencia se convierte en un rechazo.** La enmienda 1 le muestra a una persona lo que es raro. Si nadie
  mira, no se escribe nada y queda la última lista.
- **La sección 5 se mantiene, con alguien más que llama.** La actualización recibe una sola función, la que actualiza la
  regla web, y solo el propio programa la inicia. La prueba que vigila el código que escribe comprueba las dos cosas.

## Revisar esta decisión

- Cuando el operador lleve un mes bloqueando desde el escritorio: cuántas reglas, cuántas quitadas y cómo se ven en el
  Firewall de Windows.
- Cuando el aplicador del ADR 0006 pase su validación. El bloqueo automático es una decisión distinta de esta.
