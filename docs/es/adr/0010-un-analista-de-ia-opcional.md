# ADR 0010 — Un analista de IA opcional

- **Estado:** Aceptada el 2026-11-25; fase 1 en curso
- **Deciden:** Pedro Hernández (mantenedor)
- **Afecta a:** un ensamblado nuevo, `WPShield.Analyst`; `wpshield`, el escritorio, el catálogo de
  ajustes, `NOTICE.md` y la documentación del operador

## Contexto

WPShield ya registra lo que ataca al servidor (ADR 0007), responde preguntas sobre ello por MCP
(ADR 0008) y decidirá qué merece un bloqueo (ADR 0009). Lo que no puede hacer es leer una semana de esa
evidencia y contarle al operador, en su idioma, qué cambió, qué origen importa, qué se les escapó a los
umbrales y qué arreglar a mano. El servidor MCP le permite hacerlo a un asistente, pero solo cuando una
persona abre Claude Desktop en el servidor y pregunta.

El mantenedor quiere que WPShield lleve su propio analista: un modelo que el operador activa con su
propia clave de Anthropic, OpenAI o PeopleWorks Relay, y que estudia los ataques, los explica y
recomienda. Los mismos tres proveedores ya funcionan en otro producto de PeopleWorks, y lo aprendido
allí vale aquí: el carril estilo OpenAI del Relay descarta las herramientas en silencio, un token del
Relay emitido para otro proyecto también responde `200`, y las herramientas propias de un proveedor
pueden hacer que una respuesta parezca investigada cuando no lo fue.

Tres hechos condicionan todas las decisiones que siguen:

1. **El atacante escribe parte de la entrada.** Los nombres de cuenta, y más adelante las rutas de las
   peticiones, los elige quien envía. Un modelo que los lee y puede actuar es un modelo que dirige el
   atacante.
2. **El operador paga.** Si el volumen de ataques pudiera iniciar una llamada al modelo, el atacante
   controlaría la factura.
3. **La evidencia sale del servidor.** Todo lo que el modelo lee llega a su proveedor.

## Decisión

**WPShield gana un analista opcional que lee el almacén de evidencia con las mismas herramientas de
solo lectura que el servidor MCP y escribe informes y recomendaciones para el operador. Viene apagado,
nunca actúa, solo corre cuando el operador lo pide o en una tarea programada que el operador crea, y
cada ejecución tiene límites de turnos, tokens y coste.**

### 1. Apagado por defecto

Nada sale del servidor hasta que se cumplen las tres condiciones: el ajuste `analyst.enabled` está en
`true`, hay un proveedor elegido y su clave está presente (sección 4). Al activarlo se imprime, para el
proveedor elegido, exactamente qué saldrá (sección 7); el escritorio muestra el mismo texto antes de la
primera ejecución. Ningún documento, página ni interfaz dice que el analista protege el servidor. Lee y
recomienda.

### 2. Solo aconseja

Lo que escribe el analista nunca se convierte en una decisión de bloqueo, un ajuste, una entrada de la
lista de permitidos, una etiqueta ni una entrada del motor del ADR 0009. El ADR 0008, sección 2, ya
exige un ADR propio, con una confirmación humana fuera del modelo, para cualquier herramienta que
actúe; aquí se aplica igual.

Una recomendación que **afloja** la protección se marca como tal. Eso incluye añadir a
`defense.allow`, subir un umbral, apagar un sensor o cambiar el modo. Es justo la recomendación que
pediría un nombre de cuenta inyectado, así que nunca se ofrece como un cambio de un clic, ni siquiera
cuando exista un ADR de acciones.

### 3. Una sola superficie de herramientas

Las herramientas del analista son las funciones del servidor MCP, llamadas dentro del proceso:
`attacks_summary`, `top_sources`, `source_history`, `attack_timeline`, `coverage`, `decisions`,
`evidence_kinds`, `evidence_events`, `list_settings` y `address_labels`. Reutilizarlas mantiene
definido en un solo sitio:

- el envoltorio `{"untrusted": ...}` del texto del atacante;
- la barrera `mcp.detailed_records`, que el analista respeta tal cual (un segundo ajuste sería una
  segunda definición de qué sale del servidor);
- los límites y los campos de "lo que esta respuesta no sabe".

El analista no tiene herramientas de consola, archivos, web, ejecución de código ni herramientas de
servidor del proveedor. Su proceso corre elevado, así que cualquiera de ellas pondría una capacidad
elevada al alcance del texto inyectado.

### 4. Claves

Una clave nunca se guarda en el catálogo de ajustes: `list_settings` le devuelve al modelo todos los
ajustes, y `settings_history` la conservaría para siempre. Tampoco se guarda en `appsettings*.json`,
nunca se pasa como argumento de la línea de comandos (el historial de la consola y la auditoría de
creación de procesos los registran), nunca se escribe en un registro y nunca se escribe en un informe.

La clave se lee de una variable de entorno de la cuenta que ejecuta el analista: `ANTHROPIC_API_KEY`,
`OPENAI_API_KEY` o `RELAY_API_KEY`, los mismos nombres que usa el otro producto de PeopleWorks. Se usa
el ámbito de **usuario**, no el de máquina: las variables de máquina las puede leer cualquier proceso
de un servidor compartido. La documentación del operador fija la variable desde
`Read-Host -AsSecureString`, para que la clave nunca aparezca en un comando escrito que PowerShell
guardaría en su historial.

El catálogo solo guarda lo que es seguro mostrarle a un modelo: `analyst.enabled`, `analyst.provider`,
`analyst.model`, `analyst.effort`, `analyst.language`, `analyst.relay_url` y los presupuestos.

### 5. Dónde corre

El analista vive en un ensamblado nuevo, `WPShield.Analyst`. Lo referencian la CLI y el escritorio;
`WPShield.Gateway` nunca, así que el servicio nunca abre una conexión con un proveedor de modelos.
Tampoco es uno de los proyectos portables, porque lleva SDK de proveedores que los paquetes de reglas
no tienen por qué ver.

El analista corre cuando:

- el operador escribe `wpshield analyst ...`;
- el operador pulsa **Preguntar** en el escritorio;
- una tarea programada que el operador crea a mano ejecuta `wpshield analyst digest`. Crear esa tarea
  sigue siendo manual, como cualquier otro ajuste del servidor.

### 6. Papeles

Hay un solo bucle y un solo juego de herramientas; cada papel es un prompt distinto.

| Papel | Orden | Qué escribe |
| --- | --- | --- |
| Resumen | `wpshield analyst digest [--since 24h]` | Qué pasó, qué cambió frente al periodo anterior, qué orígenes y redes importan, y qué huecos de cobertura dejan el cuadro incompleto |
| Investigar | `wpshield analyst investigate <dirección o red>` | Un origen a fondo: historia, patrón, vecinos, decisiones y qué hacer a mano |
| Preguntar | `wpshield analyst ask "<pregunta>"`, **Preguntar** en el escritorio | La respuesta a la pregunta del operador |
| Ajustar | `wpshield analyst tune` | Tras una semana de Monitor: las decisiones `would-block` y `protected` frente a los umbrales, con enmiendas propuestas a los valores por defecto del ADR 0009, como texto para el mantenedor |

`wpshield analyst test` comprueba el proveedor sin gastar tokens del modelo cuando el proveedor lo
permite. Con el Relay llama a `/v1/auth/whoami` y nombra el proyecto al que pertenece el token.

### 7. Proveedores, y qué sale del servidor

Cada proveedor recibe el prompt de sistema, la pregunta del operador y cada resultado de herramienta
que pida el modelo. Por defecto, el ADR 0008, sección 7, define ese contenido:

- recuentos, direcciones de origen y sus redes, cobertura, decisiones y ajustes;
- las **etiquetas**, que nombran las direcciones del propio operador;
- con `mcp.detailed_records` activado, los nombres de cuenta probados, que incluyen cuentas reales del
  servidor.

| Proveedor | Protocolo | Adónde van los datos | Notas |
| --- | --- | --- | --- |
| Anthropic | API de mensajes, SDK oficial `Anthropic` para .NET | Anthropic, según los términos de la API del operador | Modelo por defecto `claude-opus-5-5`; pensamiento adaptativo; esfuerzo fijado explícitamente, `medium` por defecto. Herramientas `strict` con `tool_choice: auto`, porque los modelos actuales rechazan forzar la herramienta |
| PeopleWorks Relay | El mismo SDK apuntado a `analyst.relay_url`, carril `/v1/messages` y solo en passthrough | El servidor del Relay, donde una terminal de Claude Code responde con **sus propias herramientas locales** | Su carril estilo OpenAI descarta las herramientas en silencio y se rechaza. Lo que el texto inyectado pueda hacerle hacer a esa terminal lo decide la configuración del Relay, no WPShield, y el aviso lo dice. Aquí su coste cuenta como cero, porque WPShield no lo paga |
| OpenAI | Responses API, [SDK oficial `OpenAI` 2.15.0 para .NET](https://github.com/openai/openai-dotnet/releases/tag/OpenAI_2.15.0) | OpenAI, según los términos de la API del operador | Fase 2 implementada. El operador elige el modelo |
| Simulado | ninguno | ningún sitio | Pruebas y demostraciones |

Cada SDK entra por la gestión central de paquetes y tiene su fila en `NOTICE.md`. `analyst.relay_url`
debe ser `https`. Los ejemplos usan `https://relay.example`.

### 8. Acotado, y nunca lo inicia un evento

- **Por ejecución:** como mucho 12 llamadas a herramientas, un tope de salida, 5 minutos de límite y
  un token de cancelación.
- **Por día:** `analyst.daily_runs` (10 por defecto) y `analyst.daily_input_tokens` (2 000 000 por
  defecto).
- **Cuando se alcanza un límite, la ejecución se rechaza** con un mensaje que dice cuál. No corre un
  análisis más pequeño que parezca completo.

Ningún evento, detección, decisión ni volumen de ataques inicia nunca una ejecución.

### 9. Un informe es opinión, y se guarda aparte de la evidencia

Los informes van a su propio archivo SQLite, `wpshield-analyst.db`, en el directorio de evidencia que la
instalación ya restringe. Nunca van al almacén de evidencia: el almacén guarda lo que se observó; este
archivo guarda lo que un modelo pensó sobre ello. Mantenerlos separados también deja intacta la regla
de un solo escritor del almacén de evidencia.

Cada informe registra:

- el proveedor, el modelo, el papel, los tokens de entrada y salida y el motivo de parada;
- cada llamada a herramienta, con su nombre y sus argumentos;
- el texto, limpio de caracteres de control y de formato y limitado a 64 KB.

La retención es de 90 días y como mucho 1000 informes.

El escritorio muestra un informe como texto plano bajo una etiqueta que dice "Análisis de IA: opinión,
no evidencia", y nunca convierte el texto en enlaces ni en órdenes ejecutables. Una orden dentro de un
informe es texto que el operador lee antes de ejecutarla.

Un rechazo (`stop_reason: refusal`, que un modelo puede devolver al analizar ataques) se registra y se
muestra como rechazo, con su categoría. Nunca se muestra como un informe vacío. El respaldo del lado
del servidor de Anthropic queda activado, y el informe nombra el modelo que respondió de verdad.

### 10. Fases

1. Anthropic y el Relay, que comparten protocolo:
   - los papeles `test`, `digest`, `investigate` y `ask` en la CLI;
   - los presupuestos y el almacén de informes;
   - la vista de informes y el cuadro **Preguntar** del escritorio.
2. OpenAI, implementado con la API Responses.
3. El papel `tune`, y la comprobación de afirmaciones: toda dirección y todo recuento de un informe
   que no aparezca en ningún resultado de herramienta se marca como no verificado.

**Implementación de la fase 2.** WPShield envía las peticiones a la dirección fija de Responses
con `store: false`. Dentro de una ejecución, cada continuación vuelve a incluir las entradas,
las llamadas a funciones, sus resultados y el razonamiento cifrado devuelto por el modelo. Si la
continuación requiere un elemento de razonamiento cuyo contenido cifrado falta, la ejecución
falla. Los elementos de razonamiento se mantienen en memoria durante la ejecución.
[Guía de razonamiento de OpenAI](https://developers.openai.com/api/docs/guides/reasoning#preserve-reasoning-without-stored-responses)

`low`, `medium` y `high` se envían tal cual. `xhigh` y `max` se traducen a `high` porque los
niveles admitidos varían según el modelo y su consulta no los anuncia. El estado indica el valor
enviado cuando difiere del configurado. El límite de salida incluye tokens de razonamiento.
[Referencia de la API Responses](https://developers.openai.com/api/reference/resources/responses/methods/create)

Las funciones usan `tool_choice: auto`. Un esquema es estricto si todos sus campos son
obligatorios y se prohíben campos adicionales. Los demás usan `strict: false` para conservar los
valores por defecto de los argumentos omitidos. Cada herramienta valida su entrada localmente.
[Llamadas a funciones de OpenAI](https://developers.openai.com/api/docs/guides/function-calling#strict-mode)

## Consecuencias

- **La evidencia sale del servidor** hacia el proveedor elegido, como dice la sección 7. Elegir el
  Relay la lleva al servidor del Relay en vez de a la API de Anthropic.
- **Las recomendaciones a veces estarán mal**, y algunas se escribirán bajo la influencia del texto del
  atacante. Que solo aconseje, la marca de "afloja" y el almacén de opinión separado limitan lo que
  puede hacer una recomendación equivocada.
- **Cuesta dinero**, y el operador lo acota con los ajustes de presupuesto. El Relay pasa el coste a una
  suscripción.
- **Una ejecución puede rechazarse** por un presupuesto, una clave que falta, un ajuste apagado o el
  propio modelo. Cada rechazo dice cuál.
- **El Relay es una dependencia.** Si su servicio cae, la ejecución falla y lo dice. Para los resúmenes
  programados conviene apuntar a la API de Anthropic.

## Alternativas consideradas

- **Solo el servidor MCP.** Esa vía ya funciona, pero necesita que una persona abra un asistente en el
  servidor y pregunte. No puede escribir un resumen cada mañana, y no está dentro de la herramienta que
  el operador ya tiene abierta.
- **Un framework de agentes (Semantic Kernel, Microsoft Agent Framework).** El bucle son unas pocas
  docenas de líneas y debe poder auditarse llamada a llamada. El otro producto de PeopleWorks descartó
  un framework por la misma razón.
- **Anthropic Managed Agents.** Ataría el analista a un proveedor cuando la decisión pide tres. También
  obligaría a subir la evidencia o a exponer sus herramientas fuera del servidor.
- **Un analista que actúa.** Lo descarta el ADR 0008, sección 2, y el primer hecho del contexto.
- **Un modelo local**, mediante un endpoint compatible con OpenAI en el propio servidor. Nada saldría
  del servidor, lo que es una ventaja real. Queda para una enmienda posterior, cuando la fase 1 muestre
  qué calidad necesitan los papeles.

## Enmienda 1 - la clave en el Administrador de credenciales de Windows (2026-11-30, aceptada por Pedro Hernández)

El operador pidió poner la clave donde pone los demás ajustes del analista, oculta mientras la escribe. El motivo de
la sección 4 sigue en pie: una clave en el catálogo de ajustes le llega al modelo por `list_settings` y queda para
siempre en `settings_history`. Por eso la clave tiene su propio almacén y no es un ajuste.

- **Dónde vive.** En el **Administrador de credenciales de Windows** de la cuenta que ejecuta el analista. Es una
  credencial genérica llamada `WPShield/analyst/<proveedor>`, que Windows cifra en reposo para ese usuario. Es más
  seguro que la variable de entorno de usuario de hoy, que `HKCU\Environment` guarda en texto plano.
- **Dónde se escribe.**
  - La ventana de Ajustes del escritorio tiene una sección **Analista**. La clave se escribe en un cuadro de
    contraseña que oculta cada carácter y no tiene botón para mostrarla. La sección tiene **Guardar clave**,
    **Quitar clave** y **Probar conexión**. Al guardar, el cuadro se vacía y la ventana solo muestra "guardada el
    <fecha>", nunca la clave ni una parte de ella.
  - La CLI tiene lo mismo: `wpshield analyst key set <proveedor>`, que lee la clave de un aviso que no la muestra, y
    `wpshield analyst key remove <proveedor>`.
- **Qué clave se usa.** Primero la variable de entorno de la sección 4, para que sigan funcionando las instalaciones
  actuales y los resúmenes programados. Después, el Administrador de credenciales. `wpshield analyst status` y el
  escritorio dicen de dónde salió la clave ("entorno" o "Administrador de credenciales de Windows") y avisan cuando
  existen las dos, nunca qué contiene ninguna.
- **Nunca:** en el almacén de evidencia, en un ajuste ni en su historial, en `appsettings*.json`, en una línea de
  comandos, en el portapapeles, en un log, en un informe ni en el resultado de una herramienta. El limpiador la quita
  de los mensajes del proveedor, venga de donde venga.
- **Alcance.** Una cuenta de Windows. Los procesos de esa cuenta pueden leer la credencial, igual que la variable de
  entorno. Se quita con el botón Quitar, con `key remove` o desde el propio Administrador de credenciales de Windows.
  No hay credencial para toda la máquina.
- **Un proveedor nuevo** añade un nombre a la lista de proveedores del catálogo y nada a este mecanismo.
- **Cómo se construyó (2026-11-30): una variable que no puede ser una clave cuenta como no definida.** En el servidor
  del operador, `RELAY_API_KEY` tenía un valor demasiado corto para ser una clave, probablemente de un pegado fallido,
  y el analista se negó a ejecutarse sin probar la clave guardada.
  - Un valor que no cumple las reglas de una clave guardada (por su largo, o por un espacio o carácter de control
    dentro) nunca se envía. En su lugar se usa la clave guardada, y la ejecución se rechaza solo si no hay ninguna.
  - El orden anterior no cambia para ningún valor que pueda ser una clave.
  - Nunca ocurre en silencio: `status`, Ajustes y la ventana del analista nombran la variable ignorada, el motivo y
    cómo quitarla, nunca su valor. WPShield nunca cambia el entorno.

## Enmienda 2 - conversaciones (2026-11-30, aceptada por Pedro Hernández)

El operador pidió un chat de verdad: seguir una respuesta con "¿y esa red atacó también la web?" sin repetir la
pregunta. **Ask**, de la sección 6, ahora puede continuar una conversación.

- **Una conversación es una secuencia de turnos, y cada turno es una ejecución.** Usa el mismo ciclo, las mismas 20
  herramientas de solo lectura y los mismos límites: 12 llamadas a herramientas, el tope de salida y 5 minutos. Cada
  turno cuenta contra `analyst.daily_runs` y el presupuesto diario de tokens. No se añade nada a las herramientas.
- **Qué lleva una pregunta de seguimiento.**
  - Las preguntas anteriores del operador y las respuestas anteriores del analista, como texto, acotadas a los 6
    turnos más recientes y 24.000 caracteres. Salen primero las más antiguas, y el mensaje dice cuándo se dejaron
    algunas fuera.
  - **Los resultados de herramientas anteriores nunca se reenvían.** Contienen texto elegido por atacantes y detalle
    de registros; el modelo vuelve a llamar a las herramientas cuando las necesita.
  - Las respuestas anteriores van marcadas como opiniones anteriores del propio analista, que pueden citar datos no
    confiables. El prompt de sistema no cambia, y su regla sobre el texto `untrusted` se aplica a ellas.
- **Cada turno lo inicia una persona.** Cada turno es pulsar **Enviar** o escribir un comando. No hay seguimientos
  automáticos ni otro ciclo aparte del ciclo de herramientas que ya existe. Un análisis guiado inicia una
  conversación o añade un turno.
- **Aviso y consentimiento una vez por conversación**, al principio, y otra vez cuando cambien los ajustes en los que
  se apoya.
- **Almacenamiento.** El almacén de informes pasa al esquema 2, de forma aditiva: cada informe gana un identificador
  de conversación y un número de turno. Un almacén escrito con el esquema 1 conserva todos sus informes, y cada uno se
  lee como una conversación de un turno. La retención sigue siendo de 90 días y 1.000 informes, contados por turno.
- **Presentación.**
  - El escritorio muestra cada llamada a herramienta en el momento y la respuesta cuando llega. Mostrar el texto de la
    respuesta a medida que llega se permite donde el proveedor lo transmite así, solo para mostrarlo; el texto que se
    guarda es el final.
  - Las respuestas siguen siendo texto simple bajo la etiqueta "Análisis de IA: opinión, no evidencia", sin enlaces ni
    nada ejecutable. Se pueden presentar listas y párrafos.
- **La CLI:**
  - `wpshield analyst ask --continue <id de conversación> "<pregunta>"`;
  - `wpshield analyst conversations [--last 20]`.

**Implementación.** La CLI y el servicio compartido del analista ofrecen conversaciones. La vista
previa de un seguimiento usa el mensaje inicial exacto, incluida su fecha y hora. El límite de
24.000 caracteres abarca la pregunta nueva y el formato del mensaje. Tras la purga, la conversación
muestra la primera pregunta conservada, los números de los turnos restantes y un aviso sobre los
turnos eliminados. El chat de escritorio se implementa por separado sobre la misma API del servicio.

## Enmienda 3 - una respuesta con formato (2026-11-30, aceptada por Pedro Hernández)

La primera respuesta real en el servidor fue correcta y difícil de leer: los títulos salieron como caracteres `#`, las
cifras que se comparan quedaron dentro de frases y la cobertura ocupó la mitad de la página. El operador pidió una
respuesta que se lea como un análisis con formato.

**Qué reemplaza y qué no.** Reemplaza dos frases, y solo en la presentación:
- "el escritorio muestra un informe como texto plano", de la sección 9;
- "las respuestas siguen siendo texto plano ... se pueden maquetar listas y párrafos", de la enmienda 2.

Todo lo demás sigue en pie:
- la etiqueta "Análisis de IA: opinión, no evidencia";
- ningún texto se convierte nunca en un enlace ni en un comando ejecutable;
- un comando en un informe es texto para que el operador lo lea.

- **Un formato cerrado, que interpreta WPShield.**
  - **Lo que el modelo puede escribir:**
    - títulos (`#`, `##`, `###`);
    - párrafos;
    - listas con viñetas y numeradas, de un nivel;
    - **negrita** y *cursiva*;
    - `código en línea`;
    - tablas simples con `|`.
  - **Nada más se interpreta.** Un enlace, una imagen, HTML, una nota al pie o un bloque de código cercado se muestran
    como el texto que son, y una URL es texto.
  - **Ninguna biblioteca de Markdown lo dibuja.** El intérprete propio de WPShield convierte el texto en un conjunto
    pequeño de bloques, así que lo que se puede lograr que haga un dibujante queda acotado por ese conjunto.
- **Un intérprete, varios dibujantes.**
  - `WPShield.Analyst` es dueño del intérprete. Convierte el texto en títulos, párrafos, listas y tablas, y cada uno
    lleva su línea de origen.
  - El escritorio, la consola y más adelante un PDF dibujan esos bloques y nada más.
  - Todo tramo de texto se limpia de caracteres de control y de formato.
  - En la consola se escapa, o se escribe como texto plano, para que el texto del modelo nunca se convierta en marcado
    de consola, en un color ni en un enlace.
- **Nada se pierde ni se mueve.**
  - Lo que el intérprete no reconoce se dibuja como un párrafo, con su texto intacto.
  - Una tabla es una fila de encabezado, una fila separadora y filas con la misma cantidad de celdas que el
    encabezado. Una fila con otra cantidad hace que toda la tabla se dibuje como texto. Eso es lo que provocaría un `|`
    dentro de un nombre elegido por un atacante, y nunca debe poner una cifra bajo la columna equivocada.
  - Las tablas tienen un tope de 8 columnas, 40 filas y 200 caracteres por celda. Por encima de eso se dibujan como
    texto.
- **El marcador de "puede aflojar la protección" sobrevive al formato.**
  - El marcador de la sección 7 se aplica a cada línea de origen sin el marcado en línea, así que `defense.**allow**`
    sigue coincidiendo.
  - Una línea marcada conserva su resaltado, se dibuje como párrafo, como elemento de lista o como fila de tabla. Una
    fila marcada se resalta entera.
- **El texto guardado no cambia.**
  - El almacén de informes guarda el texto del modelo exactamente como hoy, y el formato es solo presentación.
  - La salida simple (`--plain`, o una consola redirigida) imprime el texto como hoy, byte por byte.
- **La respuesta tiene una forma.** La regla 8 de las instrucciones del sistema pasa a ser un orden fijo, en el idioma
  configurado:
  1. una **respuesta corta** de una a tres frases, que dice cuándo la cobertura fue parcial;
  2. los **hallazgos**, con una tabla donde se comparan cifras;
  3. **qué revisar**, como una lista numerada de pasos manuales;
  4. la **cobertura**, al final.

  La regla 3 no cambia: se sigue nombrando todo hueco que deja el panorama incompleto. La cobertura pasa al final, y
  el escritorio la muestra plegada, pero nunca se recorta. Las instrucciones del resumen y de la investigación
  conservan su contenido y siguen este orden.
- **Aceptación.** Ninguna prueba puede mostrar que un modelo sigue una forma. Una ejecución en el servidor del
  operador, con `analyst.language` en su idioma, es parte de aceptar la implementación.
## Enmienda 4 - Ollama, un proveedor local (2026-11-30, aceptada por Pedro Hernández)

WPShield es un proyecto de la comunidad, y tiene que ser posible probar el analista sin pagarle a un proveedor. La
sección 7 suma un cuarto proveedor: **Ollama**, un modelo que corre localmente. El orden recomendado no cambia:
**primero Anthropic, después OpenAI, después los demás.** La lista de proveedores del catálogo y la documentación los
presentan en ese orden, con Anthropic marcado como recomendado. El Relay de PeopleWorks va al final, como despliegue
propio del operador.

- **Protocolo.**
  - La API de chat nativa de Ollama (`POST /api/chat`), con herramientas y sin transmisión progresiva, sobre
    `HttpClient`. Ninguna dependencia nueva.
  - Se elige la API nativa y no el punto compatible con OpenAI porque acepta el tamaño de contexto
    (`options.num_ctx`).
  - Las mismas 20 herramientas de solo lectura, el mismo envoltorio `untrusted` y las mismas instrucciones del sistema.
- **Dirección.**
  - `analyst.ollama_url`, por defecto `http://127.0.0.1:11434`.
  - **`http` se acepta solo para una dirección local (loopback).** Cualquier otro servidor tiene que ser `https`: la
    evidencia que lee el analista nunca cruza una red en texto plano, como ya exige `analyst.relay_url`.
  - La dirección no lleva usuario, contraseña, consulta ni fragmento. Esta enmienda no tiene clave.
- **Qué sale del servidor.**
  - Con una dirección local, **nada sale de este servidor**, y el aviso lo dice así.
  - Con cualquier otra dirección, la evidencia va a ese servidor, que WPShield no controla, y el aviso lo nombra.
- **Modelo.**
  - No hay modelo por defecto, igual que con OpenAI; el operador nombra uno. Para Ollama se rechaza un modelo
    `claude-`.
  - **Probar conexión comprueba** que Ollama responde, que el modelo nombrado está descargado y que el modelo declara
    la capacidad de usar herramientas. Un modelo que no puede usarlas se rechaza con un mensaje que lo dice, porque el
    analista no funciona sin sus herramientas.
- **Contexto.**
  - `analyst.ollama_context` fija `num_ctx`. Tiene un valor por defecto y límites, y como todo valor nuevo queda sin
    medir hasta que una ejecución real lo mida.
  - **Ollama recorta en silencio la entrada que no cabe**, y el recorte podría cortar las instrucciones del sistema,
    que llevan la regla de `untrusted`. Por eso, antes de cada petición, WPShield estima la entrada con un margen
    conservador. Cuando la estimación no cabe junto a la reserva de salida, la ejecución se detiene con un límite que
    nombra el contexto, en vez de enviar algo que Ollama recortaría.
  - Se registran los conteos de tokens de cada respuesta, para poder comparar la estimación con lo que informa Ollama.
- **Tiempo.**
  - Un modelo local es lento, así que una ejecución con Ollama tiene su propio límite de tiempo:
    `analyst.ollama_timeout_minutes`, por defecto 15, con un tope de 60.
  - Todos los demás límites de la sección 8 siguen igual: 12 llamadas a herramientas, el tope de salida, la
    cancelación y `analyst.daily_runs`.
- **Costo.**
  - El operador no paga por token, así que la ejecución cuenta como costo cero, igual que con el Relay.
  - No aplica el presupuesto diario de tokens de entrada, que existe para los proveedores que paga el operador.
- **Calidad, dicho claramente.** La documentación y el texto de la opción del proveedor dicen que un modelo local
  suele seguir las reglas y usar las herramientas peor que los proveedores recomendados, así que sus respuestas
  merecen más revisión.
  - Un modelo pequeño también es más fácil de dirigir con texto inyectado.
  - El analista solo lee y solo aconseja, así que lo peor posible es un informe engañoso.
  - El marcador de "aflojar la protección" de la sección 7 se le aplica exactamente igual que a cualquier otro
    proveedor.
- **Razonamiento.** `analyst.effort` se traduce a la opción `think` de Ollama donde el modelo la admite, y si no, se
  ignora. `wpshield analyst status` dice cuál de los dos casos aplica.

**Tal como se implementó.** El control estima la entrada como el tamaño en UTF-8 de la solicitud
de chat serializada dividido entre tres, redondeado hacia arriba, más 32 tokens por mensaje
y 256 para la plantilla de chat. Se aplica antes de cada llamada, incluido el reintento sin
`think`. WPShield también envía `truncate: false` y `shift: false` para las versiones de Ollama
que admiten esos controles. La reserva que se envía como `options.num_predict` es el menor valor entre 16.000 tokens
y la mitad del contexto configurado. Así queda espacio para la entrada en contextos pequeños.
La estimación y el contexto por defecto aún no se han medido con un modelo real.

El esquema 3 del almacén de informes añade las mediciones por llamada de chat. El almacén
sigue leyendo y migrando los esquemas 1 y 2. `wpshield analyst status` lee localmente el último
informe medido del modelo seleccionado y muestra su modo de razonamiento y los dos recuentos
de entrada. `test` consulta las capacidades actuales sin llamar al chat. En el primer turno,
`/api/show` recibe solo el nombre del modelo. WPShield usa los niveles o el valor booleano
que anuncia el modelo y reintenta una vez sin `think` si la opción se rechaza expresamente.
[API de Ollama](https://github.com/ollama/ollama/blob/main/docs/api.md) · [Razonamiento](https://docs.ollama.com/capabilities/thinking) · [Campos de la API de chat nativa](https://github.com/ollama/ollama/blob/main/api/types.go)

El aviso de loopback presupone un modelo local en el servidor configurado. WPShield se conecta
directamente sin seguir redirecciones y rechaza los modelos que Ollama identifica como modelos
de nube antes de enviar evidencia. El modo local de Ollama desactiva estas funciones en el
servidor. [Modo local de Ollama](https://docs.ollama.com/faq#how-do-i-disable-ollamas-cloud-features)

El aviso existente del chat del escritorio puede mostrar el mensaje genérico de selección de
proveedor cuando se rechaza una ejecución de Ollama. La CLI y el panel de Ajustes del
escritorio dan mensajes específicos de Ollama.

## Enmienda 5 - un límite configurable de llamadas a herramientas (2026-11-30, solicitada por Pedro Hernández)

El primer resumen en el servidor del operador se detuvo sin dar una respuesta: el límite era de 12 llamadas a
herramientas y el modelo pidió 13. El operador pidió dejar 12 por defecto y que cada instalación pueda cambiarlo.

- **El ajuste.** `analyst.max_tool_calls` es el número de llamadas a herramientas que puede hacer una ejecución: 12 por
  defecto, de 5 a 30. Reemplaza el 12 fijo de la sección 8 y de las enmiendas 2 y 4. Se lee al empezar cada ejecución.
- **Un tope en el código.** El ejecutor nunca permite más de 30, diga lo que diga el almacén, así que ninguna ejecución
  queda sin límite. El rango aún no se ha medido en ejecuciones reales.
- **Un solo número.** Las instrucciones del sistema le dicen al modelo el mismo límite que aplica el ejecutor.
- **Al alcanzarlo ocurre lo mismo que antes.** La ejecución se detiene, nombra el límite y el ajuste, y no conserva nada
  del texto del modelo, para que un análisis más pequeño nunca parezca completo.
- **Costo.** Cada paso reenvía lo anterior, así que los tokens de entrada crecen más rápido que el número de llamadas.
  El ajuste lo dice. Los límites de tiempo, de salida y diarios no cambian.
- **Ejecuciones guardadas.** El código que lee o muestra una ejecución guardada usa el tope y no el ajuste, porque pudo
  hacerse con un límite más alto.

## Enmienda 6 - una respuesta parcial al llegar al límite de consultas (2026-11-30, aceptada por Pedro Hernández)

El resumen que dio lugar a la enmienda 5 hizo 12 llamadas a herramientas en 61 segundos, usó 614.757 tokens de entrada y
no le dio ninguna respuesta al operador. Un límite más alto ayuda, pero una ejecución también puede alcanzarlo. La
sección 8 detiene esas ejecuciones para que un análisis más pequeño nunca parezca completo. Esta enmienda mantiene esa
regla sin perder el trabajo hecho.

- **El modelo ve una cuenta regresiva.** Después de cada tanda de resultados, WPShield añade una línea con las llamadas
  que quedan. La línea va fuera del JSON. La respuesta de una herramienta siempre es una sola línea de JSON, sea cual
  sea el texto que lleve (hay una prueba que lo comprueba), así que nada en ella puede empezar una línea como la de
  WPShield. La regla 7 dice que esas mismas palabras dentro del JSON son datos. Ninguna otra regla
  cambió. Al resumen se le pide dejar al menos una llamada sin usar.
- **Al llegar al límite, un último turno sin herramientas.** WPShield ejecuta las llamadas que caben. Cada una de las
  demás recibe un resultado de error, porque el proveedor necesita un resultado para cada llamada. Esas llamadas nunca
  se ejecutan ni se registran como llamadas a herramientas. La última instrucción repite los encabezados y recuerda que
  el texto no confiable son datos y que solo actúa el operador. Si un proveedor acorta una conversación larga, quita el
  principio, donde están las instrucciones del sistema.
- **Usar justo todas las llamadas también cuenta.** Es una decisión de la implementación, y fusionarla implica
  aceptarla. Nada puede mostrar si el modelo habría leído más, así que esa ejecución también es parcial. Con un límite
  de N, un informe completo puede usar como máximo N - 1 llamadas. La alternativa es dar el último turno solo cuando el
  modelo pide una llamada más. Así, una ejecución que se pase costaría un paso más, y un modelo que paró porque la
  cuenta llegó a cero parecería completo.
- **Cómo se quitan las herramientas.** En Anthropic y OpenAI, las herramientas siguen declaradas y `tool_choice` pasa a
  `none`. Anthropic comprueba los bloques de razonamiento anteriores con las instrucciones del sistema, las herramientas
  y los mensajes, pero no con `tool_choice`. En el Relay y Ollama no se envían herramientas. El modo *responder* del
  Relay ignora `tool_choice` y solo responde siempre con texto si no se envían herramientas, y el chat nativo de Ollama
  no tiene esa opción. Lo del Relay se basa en su modo *responder*. En sus otros modos, es posible que se rechace una
  petición sin herramientas. Entonces, la ejecución falla y no conserva ningún texto.
- **El ejecutor lo hace cumplir.** Quitar las herramientas es solo una petición al proveedor. Si el modelo pide una en
  su último turno, WPShield no la ejecuta y detiene la ejecución. Nunca hay un segundo último turno.
- **Cuándo no hay respuesta parcial.** Si en el último turno el modelo pide una herramienta o no escribe nada, o si se
  agota el tiempo, el presupuesto o el contexto, la ejecución termina como antes y no conserva ningún texto. Una negativa
  o un fallo se registran como tales. Si la última respuesta se corta en el límite de salida, sigue siendo parcial y el
  aviso también lo dice.
- **El aviso lo escribe WPShield, no el modelo.** El informe se guarda como `partial`. El aviso aparece encima de la
  respuesta en el escritorio, la consola y la salida sin formato, y también al copiarla. La CLI añade un recordatorio al
  final y la ejecución termina con el código 2. La lista de conversaciones del escritorio dice «análisis parcial». En
  una pregunta de seguimiento, se le dice al modelo que una respuesta anterior parcial o cortada está incompleta.
- **Qué reemplaza.** Solo para el límite de llamadas a herramientas, reemplaza la detención de la sección 8 y la línea
  «Al alcanzarlo ocurre lo mismo que antes» de la enmienda 5. Los demás límites funcionan como antes.
- **El esquema no cambia.** Una versión anterior muestra un informe parcial como fallido, nunca como completo. Pero si
  continúa esa conversación, le envía al modelo la respuesta parcial sin decir que está incompleta. Use la misma
  versión de la CLI y del escritorio.
- **Costo.** El último turno es un paso más y reenvía toda la ejecución. En Anthropic, cambiar `tool_choice` también
  pierde la caché de los mensajes, así que este paso cuesta más que uno con caché.
- **Aún no demostrado.** Las pruebas usan proveedores con respuestas preparadas y simuladas. Comprueban lo que envía
  WPShield, no que cada proveedor real lo acepte. Una respuesta parcial es probable, pero no está garantizada.

## Enmienda 7 - el analista sabe qué bloqueó el operador (2026-12-08, aceptada por Pedro Hernández)

El operador le preguntó al analista qué redes bloquear después. Sin sus propias reglas del firewall, el analista seguía
nombrando redes que ya había bloqueado. `top_sources`, `web_top_sources`, `source_history` y `address_report` dicen ahora,
para cada dirección y su red, qué hacen con ella las propias reglas del firewall del operador,
con el mismo índice que lee el escritorio (ADR 0014, enmienda 6). No se añade ninguna herramienta ni ningún parámetro, así
que el presupuesto del esquema estricto no cambia.

- **Lo que sale:** para cada objetivo que las herramientas ya devuelven, su estado (`blocked`, `limited`, `partly`,
  `not_blocked` o `unknown`), los puertos o perfiles que cubre una regla limitada, y un `firewall_reading` con la hora de
  lectura y los conteos. Las listas de direcciones de las reglas nunca salen.
- **El nombre de la regla** es texto del operador sobre este servidor, así que solo sale con `mcp.host_details`, como texto
  no confiable, y si no se lee `withheld`.
- **Lo desconocido nunca es «no bloqueado».** `not_blocked` solo se dice con una lectura completa de los últimos 45
  minutos.
- **Las instrucciones dicen lo que significa:** un objetivo marcado `blocked` nunca se vuelve a recomendar, `unknown`
  nunca se lee como «nada lo bloquea», y una marca de una lectura que no es actual y completa se presenta como tal. El
  párrafo queda fuera de las reglas numeradas, que no cambian.
- **La divulgación lo dice:** la lista de lo que sale nombra el estado del firewall y, con `mcp.host_details`, los nombres
  de las reglas. El operador confirma esa lista antes del primer envío de una conversación, como antes.

## Enmienda 8 - el analista conoce la lista de bloqueo web (2026-12-10, solicitada por Pedro Hernández)

El operador pidió que el analista se mantenga al día con todo lo que WPShield añade. La lista de bloqueo web del ADR 0014,
enmienda 8, viaja en tres respuestas que el analista ya tiene (ADR 0014, enmienda 9). No se añade ninguna herramienta ni
ningún parámetro, así que el presupuesto del esquema estricto no cambia.

- **Lo que sale:**
  - `web_summary`: los conteos de la lista;
  - `web_top_sources`: el estado de cada dirección devuelta;
  - `address_report`: la entrada de la dirección, con sus peticiones distintas, sus sitios y las reglas que puntuaron 100;
  - el estado de la regla, de la instantánea `firewall_blocks`;
  - los rechazos como códigos (`allow_list`, `special_address`, `private_range`), nunca como texto libre.

  La lista de direcciones de la regla nunca sale, y su nombre es una constante de WPShield.
- **Solo desde el almacén.** El analista no provoca ninguna lectura en vivo, así que la nota dice que la CLI y el
  escritorio rechazan además las direcciones propias de este servidor y cualquier dirección con una sesión de Escritorio
  remoto, y pueden listar menos. `in_rule` y la
  ausencia de la regla son `unknown` salvo con una lectura actual y completa.
- **Las instrucciones dicen lo que significa.** Un párrafo nuevo, fuera de las reglas numeradas, que no cambian, dice
  que:
  - cuando el operador deba revisar o aplicar la lista, el analista nombra `wpshield proposals --web` o la pestaña
    **Bloqueo web** del escritorio;
  - nunca escribe él mismo el comando del firewall;
  - una dirección con `in_rule` en yes nunca se vuelve a recomendar para un bloqueo web.
- **Una pregunta guiada,** **Lista de bloqueo web**, pregunta qué direcciones califican, cuántas no tiene aún la regla,
  si está encendida y qué revisar antes de aplicarla.
- **La divulgación lo dice:** la lista de lo que sale nombra ahora si una dirección está en la lista de bloqueo web.

## Enmienda 9 - el analista nombra el bloqueo del escritorio (2026-12-12, con el ADR 0015)

El operador ya puede bloquear desde el escritorio con un clic derecho y una confirmación (ADR 0015). El analista tiene que
saber que existe, y nada más cambia para él.

- **El analista sigue siendo de solo lectura.** No gana ninguna herramienta ni ningún parámetro. No puede bloquear, y la
  confirmación queda fuera del modelo.
- **Las instrucciones dicen qué recomendar.** Un párrafo nuevo, fuera de las reglas numeradas, que no cambian, dice que:
  - cuando valga la pena un bloqueo, el analista nombra el menú o `wpshield proposals`, y nunca escribe el comando;
  - bloquea todos los puertos, también los sitios web;
  - un bloqueo o un desbloqueo aparece en `firewall` solo tras la siguiente lectura del recolector, hasta 15 minutos
    después.
- **La nota de `firewall`** dice lo mismo, para cualquier cliente del servidor MCP.
- **Una pregunta guiada,** **Qué bloquear ahora**, pregunta qué orígenes siguen atacando sin que los bloqueen las reglas
  del operador, en qué orden y cuáles revisar antes.
- **No sale nada nuevo.** Los nombres de las reglas siguen necesitando `mcp.host_details`, y sus direcciones nunca salen.

## Enmienda 10 - el analista responde por sitio (2026-12-12, a petición de Pedro Hernández)

A la pregunta de qué sitio recibe los ataques más peligrosos, el analista solo podía decir que no lo sabía. Ninguna
respuesta sumaba los hallazgos por sitio, los veinte más recientes pueden ser todos de un mismo escáner, y al analista no
se le ofrecía el `site` de las herramientas web.

- **Ninguna herramienta nueva.** `web_summary` gana tres partes:
  - `attacked_sites`: los sitios ordenados por señales, con las reglas de cada uno, su puntuación y cuántas peticiones
    respondió;
  - `php_files_that_answered`: los archivos que hay detrás de `WEB-OBS-001`, por sitio;
  - `counted_only`: lo que tiene un conteo y ninguna fila propia.
- **`site` sin coste.** El proveedor limita los parámetros opcionales, 24 entre todas las herramientas, y su propia guía
  dice que un parámetro con un valor por defecto razonable se haga obligatorio. Por eso el `site` de las herramientas web
  es obligatorio para el analista, y 0 significa todos los sitios. Un cliente MCP lo sigue viendo como opcional.
- **El volumen no es el peligro.** Un párrafo nuevo, fuera de las reglas numeradas, que no cambian, pide los dos órdenes:
  los sitios con más señales y los que más merecen una revisión, que son los que respondieron. Una respuesta no prueba que
  un sitio esté comprometido, y el analista dice qué comprobar.
- **Una pregunta guiada,** **Sitios más atacados**, lo pregunta. En el escritorio, **Ataques por sitio** tiene **Analizar
  este sitio con IA…**.
- **No sale nada nuevo.** Los conteos, los ID de sitio, los ID de reglas y las direcciones ya salían. Los nombres de sitio
  y las rutas siguen necesitando `mcp.detailed_records`; sin ellos el analista da el ID, y el escritorio muestra el nombre
  al lado.

## Enmienda 11 - el analista nombra el botón que aplica la lista web (2026-12-12, con el ADR 0015, enmienda 1)

El escritorio ya puede aplicar la lista de bloqueo web tras una confirmación. Las instrucciones y la nota de
`web_block_list` nombran ese botón, **Aplicar ahora…**, y el script para un servidor sin escritorio. El analista no gana
ninguna herramienta ni parámetro, sigue sin escribir ningún comando y sin aplicar nada, y no sale nada nuevo.

## Enmienda 12 - la revisión diaria (2026-12-12, solicitada por Pedro Hernández)

**Por qué.** Un operador al que atacan todo el día pidió una página para leer cada mañana: qué es lo más crítico de todo el
servidor. El resumen responde otra pregunta, quién atacó y qué cambió. Nunca dice que un archivo PHP suelto respondió, que
apareció una tarea o que un puerto está abierto.

**Qué.** Un papel nuevo, `daily`: **Revisión diaria** en el escritorio, la primera de las preguntas guiadas y encima de las
tarjetas del centro de mando, y `wpshield analyst daily`. No pide datos y siempre mira 24 horas.

- **La misma tabla cada día.** Ocho áreas fijas, cada una con un estado: crítico, atención, bien o sin datos. Se pueden
  comparar dos días, y un área no puede desaparecer porque el modelo no tuvo nada que decir.
- **El «bien» se gana.** Exige una lectura vigente y completa. Todo lo caducado, parcial o no leído es sin datos, como en
  todos los lectores desde el ADR 0007. Un nombre retenido por los ajustes de privacidad no lo es: deciden los conteos y los
  cambios.
- **El volumen nunca es crítico por sí solo.** Si lo fuera, lo sería cada día, y el operador dejaría de leer. Deciden qué
  obtuvo respuesta, qué entró y qué está abierto. Una debilidad que ya estaba conserva su estado, en una línea.
- **Planea nueve lecturas y dos más como máximo**, por debajo del límite de 12 que viene por defecto, porque una ejecución que
  usa justo su límite se marca como parcial (enmienda 6). Para hacer sitio, `host_inventory` acepta un cuarto valor, `all`:
  los tres inventarios en conteos con sus cambios y sin lista. El analista no gana ninguna herramienta ni parámetro opcional.
- **La sigue iniciando una persona.** El botón abre el analista con la pregunta elegida, y el operador pulsa Enviar. Una
  ejecución programada sigue siendo una tarea que el operador crea a mano (sección 8). WPShield no la crea.
- **El centro de mando muestra cuándo se hizo la última**, leído del almacén de informes. Una ejecución que falló o se canceló
  no cuenta, una que quedó cortada cuenta como parcial, y un almacén que nadie pudo leer es *Desconocido*, nunca *Ninguna todavía*. La tarjeta sigue gris: una opinión
  nunca es una luz verde.

**Qué no hace.** Los estados son la opinión de un modelo, no un veredicto de WPShield: nada los vuelve a leer, colorea una
tarjeta con ellos ni actúa por ellos. El formato se pide, no se impone. No sale nada nuevo del servidor: responden las mismas
herramientas, con los mismos dos ajustes de privacidad. La ejecución puede gastar más tokens de entrada que un resumen,
porque lee más.

**Lo que no se construyó.** Enviar la revisión por correo o a un chat: pondría una descripción de los puntos débiles del
servidor en un sitio que WPShield no protege. Eso necesita su propia decisión. El [ADR 0017](0017-un-aviso-escueto-por-correo.md)
es esa decisión, y deja la revisión en el servidor: un correo lleva solo clases y conteos, nunca la revisión, una dirección
ni una debilidad.

## Enmienda 13 - el analista sabe si la lista web se aplica sola (2026-12-12, con el ADR 0016, etapa 1)

`web_block_list` gana `automatic_refresh`, **on** u **off**: el interruptor del operador. El analista lee el almacén, y el
almacén no puede ver si el escritorio está abierto. Por eso las instrucciones prohíben decir que la actualización está
funcionando. Cuando está encendida y hay direcciones de la lista fuera de la regla, el analista dice que puede haberse
detenido o estar esperando a una persona, y envía al operador al centro de mando. Nunca puede encenderla ni apagarla. Sin
herramientas ni parámetros nuevos. Sale una palabra más.

## Enmienda 14 - el analista nunca afirma más de lo que leyó (2026-12-15, de la evaluación de diciembre)

La [evaluación de diciembre](../evaluacion-analista-ia.md) encontró tres sitios donde WPShield le decía al operador, o al
modelo, más de lo que decía la evidencia. Los tres se corrigen juntos:

- **Nombrada no es bloqueada.** `in_rule` dice si `WPShield web` nombra una dirección, también con la regla apagada, pero la
  nota y las instrucciones leían `in_rule: yes` como "ya bloqueada". `web_block_list` gana `blocked_by_web_rule` por
  dirección y `listed_blocked_by_web_rule` en el resumen: `yes` solo en una lectura al día, con esa única regla encendida y siendo
  todavía un bloqueo de TCP 80 y 443, o con una regla encendida sobre todas las direcciones; `no` cuando estaba apagada;
  `unknown` en otro caso, también con una lectura antigua. Las instrucciones nombran ahora ese campo,
  y dicen que una regla apagada no bloquea nada.
- **El aviso nombra lo que lleva un hallazgo web.** Con `mcp.detailed_records` en false, el aviso decía que no salían
  registros sueltos. Los hallazgos web sí salen, uno por uno, con su hora, el número del sitio en IIS, la dirección, el
  método, el estado, la puntuación y las reglas, si se leyeron en vivo o detrás de un proxy y si la dirección nunca cuenta
  en contra, pero sin nombres de sitio, rutas ni agentes de usuario. El aviso, la
  descripción del ajuste y las dos guías lo dicen ahora, y una prueba ata los campos nombrados a los que lleva una respuesta.
- **Una respuesta cortada está incompleta.** Una respuesta anterior cuyo texto se cortó al guardarse llegaba completa a una
  pregunta de seguimiento. Ahora lleva el mismo aviso que una ejecución que llegó a un límite.

Sin herramientas ni parámetros nuevos. Salen dos palabras más: `blocked_by_web_rule` y `listed_blocked_by_web_rule`.

## Enmienda 15 - una revisión diaria se comprueba con las lecturas que hizo (2026-12-15, de la evaluación de diciembre)

La revisión diaria planea nueve lecturas, pero el modelo elige sus llamadas, y el bucle aceptaba cualquier último turno
como una respuesta completa. La [evaluación de diciembre](../evaluacion-analista-ia.md) vio BIEN sin ninguna lectura,
BIEN después de que una lectura fallara y una respuesta vacía, todas guardadas como completas.

- **WPShield lo comprueba, con lo que guardó el almacén.** `DailyEvidence` compara las llamadas guardadas de una revisión
  diaria con `AnalystPrompts.DailyPlan`. Una lectura cuenta cuando la herramienta planeada respondió al menos una vez sin
  error, preguntada por el mismo periodo y el mismo sitio; un argumento omitido lee el valor por defecto de la propia
  herramienta, que una prueba ata a su descripción, un límite puede ser de cualquier tamaño, y un `from` y un `to`
  explícitos son otra lectura. Cada lectura nombra las filas de la tabla de las que responde.
- **La respuesta se queda, bajo el aviso de WPShield.** Una revisión a la que le faltó una lectura conserva su texto y su
  estado, para que un hallazgo grave siga visible junto a la limitación. Encima, en el escritorio, en la línea de
  comandos y en una copia, WPShield dice qué lecturas no respondieron y qué áreas no se
  comprobaron, diga lo que diga la tabla. Nunca con palabras del modelo: el aviso sale solo de las llamadas guardadas.
- **No está completa.** El pie del turno, la lista de conversaciones y la lista de informes dicen que faltan lecturas,
  **Última revisión diaria** del centro de mando dice parcial, `wpshield analyst daily` termina con 2, y un seguimiento
  marca esa respuesta como incompleta.
- **Una respuesta vacía es un fallo, en cualquier función.** Un último turno normal sin texto se guarda como fallido,
  nunca como un análisis completo.

**Lo que no puede ver.** Los resultados de las herramientas no se guardan, así que una lectura que respondió con un
resultado antiguo o parcial cuenta como leída. Las instrucciones siguen pidiendo al modelo que diga SIN DATOS ahí. Sin
tabla, sin migración, sin herramienta nueva y sin que salga nada más.

## Enmienda 16 - el analista compara dos periodos (2026-12-28, a petición de Pedro Hernández)

Cuando se le preguntó cuánto había mejorado todo en los últimos días, para saber si una medida había funcionado, el
analista no podía comparar lo comparable. Las herramientas de inicios de sesión aceptan `from` y `to`, pero las web solo
un periodo con nombre, así que puso los últimos 7 días al lado de las últimas 24 horas. Nada en las instrucciones decía
que un hueco en cualquiera de los dos periodos deja el cambio en desconocido.

- **Ninguna herramienta nueva y ningún parámetro nuevo.** El presupuesto está lleno. `web_summary` gana
  `previous_period`: los mismos conteos de la ventana de la misma duración que termina donde empiezan sus
  `counted_hours`, con la cobertura propia de esa ventana.
  - **Ninguna hora se cuenta dos veces.** Las peticiones se cuentan por hora, así que la ventana termina en la hora en que
    empiezan los conteos del periodo y empieza en una hora en punto. El periodo incluye además la hora en curso, así que
    puede contar hasta una hora más que la ventana anterior. Una diferencia pequeña no es un cambio, y ese margen
    favorece "peor" antes que una mejora falsa.
  - **Los sitios en los dos periodos.** Sin `site`, `previous_period.attacked_sites` tiene cada sitio que
    `attacked_sites` clasifica ahora, atacado entonces o no, y los sitios más atacados entonces, cada uno con lo que se
    leyó de su log. Un sitio que se calmó no se queda fuera, y uno cuyo log no se leía entonces no se compara con cero.
  - **Lo podado no son datos.** Donde `retention.aggregate_days` ya borró los conteos por hora, `counts_pruned_before`
    lo dice, y ningún intervalo de cobertura responde por esas horas. El mapa de ataques hace lo mismo con un periodo que
    terminó antes: cuenta la retención hacia atrás desde ahora, no desde el final del periodo.
- **Una regla para todos los papeles.** El operador lo pregunta con sus palabras tan a menudo como con una pregunta
  guiada, así que un párrafo nuevo, fuera de las reglas numeradas, que no cambian, pide la ventana justo anterior. Para
  los inicios de sesión fallidos dice que se llame otra vez a `attacks_summary` con el `from` y el `to` de
  `previous_period`. Un número solo se compara donde los dos periodos se registraron, en una tabla, y una medida solo se
  nombra como causa donde la evidencia lo muestra.
- **Una pregunta guiada,** **¿Hemos mejorado?**, lo pregunta sobre un periodo. Una semana después de un cambio, `7d`
  compara la semana desde entonces con la semana anterior.
- **La revisión diaria recibe el día anterior.** Su lectura de `web_summary` ya lo trae, así que sus instrucciones ya no
  dicen que la web no se puede comparar con días anteriores. Sus lecturas siguen siendo las mismas nueve.
- **No sale nada nuevo.** Los conteos, la cobertura y los ID de sitio ya salían, ahora también de una ventana anterior.
  Los nombres de sitio siguen necesitando `mcp.detailed_records`.

**Lo que no puede ver.** Un cambio dice qué pasó, no por qué. Menos ataques en una semana pueden ser un bloqueo que
funcionó o un escáner que se fue a otra parte. El analista dice cuál de los dos muestra la evidencia y, si no muestra
ninguno, dice que los conteos solos no lo pueden decir.

## Cuándo revisar esta decisión

- Tras dos semanas de la fase 1 en el servidor del incidente: comparar los resúmenes con lo que el
  operador encontró a mano, y el gasto con los presupuestos.
- Cuando exista un ADR de acciones: decidir si alguna recomendación puede convertirse en una acción
  propuesta. Una que afloje la protección nunca puede (sección 2).
