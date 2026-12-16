# Correo entrante en un servidor Windows: qué cubre WPShield y qué no

**Evaluación técnica, diciembre de 2026** · revisión `4810700` · [English](../en/inbound-mail-coverage.md) · [Prioridades](prioridades-de-seguridad.md) · [Analista de IA](evaluacion-analista-ia.md)

Escrita a partir del repositorio y de fuentes públicas, para un servidor de correo que corre en el mismo servidor Windows que
los sitios web. **No se leyó ningún buzón, mensaje, configuración de correo, registro ni servidor en vivo**, y no se midió
ninguna tasa de eficacia. Todo lo que se propone aquí necesita una decisión de arquitectura y pruebas antes de llegar a la
[hoja de ruta](../../ROADMAP.md).

## Decisión

**Filtrar antes de la entrega, y usar WPShield para mostrar qué pasó con cada amenaza.** Detectar una factura fraudulenta, un
enlace engañoso o un adjunto peligroso exige un punto de decisión que lea el mensaje mientras todavía controla la entrega. Eso
es trabajo de un filtro de correo. WPShield puede reunir los veredictos del filtro, avisar cuando la inspección falló y unir
campañas, **sin guardar nunca un mensaje**.

**Mantén el propio servidor de correo en una versión con soporte.** Un filtro delante reduce la exposición; no puede parchear
el servicio de detrás. Prueba primero una actualización en una copia aislada, con un respaldo que restaure juntos los datos,
la configuración y los mensajes, y una ventana de cambio con un responsable.

| Orden | Decisión | Resultado |
| --- | --- | --- |
| P0 · Primera semana | Comprobar qué inspecciona hoy cada mensaje, qué motores funcionan y cada camino de entrega | Saber dónde termina la visibilidad |
| P0 · Primer piloto | Probar un gateway de filtrado en una instancia aparte, delante del servidor de correo, conservando los filtros actuales | Detección y cuarentena reversible probadas sin desviar correo real |
| P1 · Después | Proponer un sensor de correo de WPShield de solo lectura, apagado por defecto | Amenazas entregadas, inspecciones incompletas y salud del sensor, en el centro de mando |
| P2 · Tras el piloto | Unir campañas, accesos a cuentas y cambios de reenvío; ampliar el analista con conteos | Investigar con evidencia, sin darle a la IA mensajes ni autoridad alguna |

Empieza con un buzón de laboratorio, un dominio de prueba y tres preguntas diarias: qué amenazas se detuvieron, cuáles llegaron
a un buzón y qué mensajes pasaron sin una inspección completa. Cada cifra necesita su periodo, su fuente y su cobertura.

## 1. Lo que WPShield cubre hoy

| Superficie | Evidencia de hoy | Lo que permite decir |
| --- | --- | --- |
| Red y Windows | El [catálogo de puertos](../../src/WPShield.Host/Listeners/PortHintCatalog.cs) y el inventario de puertos a la escucha | Puede sugerir SMTP, IMAP, POP3 o envío por el puerto. No el servicio, una autenticación, un contenido ni una entrega |
| Acceso al correo | Ninguna. La [comparación de servicios](evaluacion-proteccion-servidor.md) deja para más adelante pruebas de IMAP, POP3 y SMTP | Un destinatario rechazado no es una contraseña fallida |
| Adjuntos y enlaces | El gateway lee rutas HTTP y subidas multipart | Las reglas de WordPress no leen MIME de correo, ni protegen a quien abre un documento en otro equipo |
| Firewall | Los bloqueos confirmados son reales; `WPShield web` cubre solo TCP 80 y 443 de entrada | **Nunca pongas en la lista web la dirección de un remitente, de un relay o de un enlace.** Bloquear infraestructura de correo compartida detiene el correo legítimo |
| Investigación | El recolector, los intervalos de cobertura y los eventos locales admiten una fuente nueva | Detectar tras la entrega acorta la respuesta. Probar la prevención exige un resultado de la capa de correo |

## 2. Arquitectura

| Opción | Beneficio | Costo y límite | Cuándo |
| --- | --- | --- | --- |
| Los filtros del propio servidor de correo | El menor cambio | Comprobar qué ejecuta de verdad la versión instalada, sus excepciones y qué hace cuando un motor falla | Primera evaluación, o un servidor sin espacio para otra instancia |
| Un gateway de filtrado propio delante | Contenido, reglas y cuarentena separados del servidor de correo | Otro sistema que parchear, dimensionar, vigilar y recuperar | Preferido cuando cabe una instancia aparte y importa el control local |
| Un servicio de filtrado gestionado | Quizá análisis aislado de adjuntos, reputación y comprobación al hacer clic | Un tercero procesa el correo: residencia, retención, disponibilidad, veredictos exportables y costo | Cuando importa delegar la operación y es aceptable el procesamiento externo |
| Un lector de los buzones ya entregados | Ve lo que el filtro dejó pasar | Necesita acceso al contenido y llega tarde para impedir la entrega | Solo para una investigación autorizada y acotada |

```text
Correo externo -> filtro SMTP aislado -> servidor de correo -> buzón -> cliente protegido
                        |                       |
               veredicto del filtro     resultado de la entrega
                         \                     /
                     una proyección local mínima
                                 |
                     WPShield en Monitor -> resumen local
                                 |
                      IA opcional, solo con agregados
```

Registra rechazo, aplazamiento, aceptación en cola, cuarentena, entrega, liberación y desconocido como resultados distintos:
la aceptación en un salto no confirma la entrega en un buzón, y una liberación posterior cambia el resultado final.

**Todos los caminos de entrada.** Comprueba la recepción principal y la secundaria, los reenvíos, los alias, las listas, las
direcciones comodín, el correo local, el envío autenticado, las aplicaciones de IIS y los formularios de WordPress. Un mensaje
inyectado en local o por una aplicación puede saltarse un gateway de delante. Asegúrate de que el servidor de correo rechaza
entregas fuera del camino previsto y de que ningún relay puede enviar a terceros sin autorización.

## 3. Lo que debe detectar un filtro

Son políticas propuestas para una capa de correo validada. Durante el piloto, WPShield solo observa.

| Amenaza | Señales que necesita el filtro | Acción tras validar | Lo que la confunde |
| --- | --- | --- | --- |
| Suplantación exacta del dominio | Identidad visible, SPF, DKIM y alineación DMARC de un evaluador de confianza | Aplicar la política verificada; distinguir un fallo pasajero de uno definitivo | Reenvíos, listas y remitentes legítimos mal configurados |
| Suplantación de un directivo o proveedor | Un nombre visible conocido, un dominio parecido, un `Reply-To` cambiado | Un aviso y una revisión cuando coinciden señales independientes | Marcas, filiales y plataformas de facturación legítimas |
| Cambio de cuenta bancaria o factura fraudulenta | Una petición de pago rara, urgencia, un contacto cambiado, aun con DMARC válido | Detener el pago y confirmar por un canal conocido; dos aprobaciones para los cambios sensibles | Una cuenta auténtica comprometida envía correo técnicamente válido y sin enlaces |
| Enlace para robar credenciales | Texto frente a destino, dominios parecidos, redirecciones, reputación | Cuarentena con un veredicto fiable; si no, aviso y un punto de entrada conocido | Enlaces de seguimiento; un destino puede cambiar tras la entrega |
| Código QR o documento enlazado | Extracción acotada de enlaces y QR de los formatos admitidos | Tratar el destino como un enlace. Nunca pedir a un usuario que lo escanee para comprobarlo | Un teléfono puede quedar fuera de todo control del escritorio |
| Ejecutable, acceso directo o documento activo | Tipo real, nombre normalizado, MIME, estructuras activas, veredicto del antivirus | Retener lo que prohíbe la política y el malware confirmado | La extensión sola dice poco |
| Archivo comprimido cifrado, anidado o enorme | Cifrado, profundidad, entradas, tamaño expandido, tiempo de análisis, estado del motor | Clasificarlo como no inspeccionado; usar un intercambio seguro o una revisión aislada | Los archivos cifrados legítimos necesitan un proceso de excepción |
| Falso aviso de administración o seguridad | El origen validado y un evento real que coincida | Revisar el panel por otro camino; nunca actuar solo por el mensaje | Las alertas reales pueden llegar tarde; su ausencia en WPShield no prueba nada |

- **Autenticación del remitente.** SPF autoriza un origen para una identidad SMTP, DKIM verifica la firma de un dominio, y
  DMARC exige que el dominio visible se alinee con uno que pasó. Un aprobado no autentica ni a una persona ni una intención.
  Acepta resultados solo de tu propio evaluador o de una cadena de confianza definida.
  [RFC 8601](https://www.rfc-editor.org/rfc/rfc8601.html) · [Reenvíos y listas](https://www.rfc-editor.org/rfc/rfc7960.html)
- **Enlaces.** WPShield nunca visita un enlace, descarga una imagen remota ni sigue una redirección. El análisis que necesita
  navegar va en un entorno especializado y aislado de las redes internas.
- **Adjuntos.** Comprueba la antigüedad de las firmas del motor antivirus, su disponibilidad y sus errores, y mantén aislada su
  interfaz de análisis. Un análisis omitido o fallido nunca debe leerse como limpio.
- **Compromiso del correo empresarial.** Una factura inesperada con datos cambiados exige llamar a un contacto conocido, aunque
  pasen todas las comprobaciones técnicas, nunca a un número, QR o enlace que traiga el mensaje.

## 4. Un sensor de correo de WPShield, tal como se propone

**El contenido queda fuera.** El filtro inspecciona el correo y guarda su cuarentena en su propio lugar restringido.
WPShield recibe solo resultados estructurados: ninguna credencial de buzón, ningún derecho de administración del correo,
ninguna lectura de la base de datos ni de las carpetas del servidor de correo. Un fallo de WPShield o de la IA no debe ni
detener la entrega ni apagar un filtro.

1. **Primera fuente.** En un laboratorio, tomar un registro de decisión del filtro y uno de entrega: qué campos escribe cada
   versión, su reloj y el identificador local que los une. Si un producto da solo conteos, informar conteos y marcar como
   desconocidos los resultados sueltos.
2. **Correlación.** Contar por mensaje y destinatario final, con una referencia local opaca derivada de un ID interno de
   confianza. El `Message-ID` del remitente no basta. Nunca unir por hora ni por asunto.
3. **Almacenamiento.** El escritor único y el [almacén de eventos](../../src/WPShield.Evidence/EvidenceEvents.cs):
   `mail.verdict`, `mail.delivery` y `mail.health`, con un conjunto cerrado de códigos, sin direcciones de correo y con todos
   los límites del [ADR 0007](adr/0007-almacen-local-de-evidencia.md).
4. **Cobertura propia.** Recepción, antivirus, análisis de enlaces, entrega y autenticación, cada uno con su estado y su última
   lectura. Un sensor web sano nunca responde por el correo.
5. **Privacidad y analista.** Nunca se guardan ni se envían: direcciones de correo, nombres, asuntos, cuerpos, encabezados,
   enlaces, imágenes, nombres o bytes de adjuntos, rutas, contraseñas ni tokens. El analista recibe solo conteos y cobertura, y
   el aviso lo dice.

> En las últimas 24 horas hubo 100 entregas a buzones. El filtro completó todas las comprobaciones exigidas en 96. Tres
> adjuntos cifrados y un error del antivirus dejaron cuatro entregas sin revisión completa. Otras dos quedaron en cuarentena,
> y se desconoce el resultado de un mensaje en cola.

La cobertura de inspección es 96/100: los dos retenidos y el pendiente no entran en el denominador. Mide la inspección, no la
detección. Sin un total de entregas independiente, di "cobertura desconocida".

**Lo siguiente, los inicios de sesión fallidos del correo.** Los fallos de autenticación de SMTP, IMAP y POP3, separados por
protocolo y con su propia cobertura, son la fuente natural que sigue: son la misma clase de evidencia que los fallos de
Escritorio remoto y de SQL Server que WPShield ya lee. Mientras una enmienda al [ADR 0009](adr/0009-decidir-que-bloquear.md)
no diga otra cosa, serían observaciones y nunca alimentarían el motor de decisiones.

## 5. Respuesta

| Situación | Primera acción |
| --- | --- |
| Llegó un correo sospechoso | No abras adjuntos ni sigas enlaces. Informa la referencia por un canal de confianza; el responsable lo revisa en la consola de correo y busca a los demás destinatarios |
| Se escribieron credenciales | Desde un equipo de confianza, cámbialas y revisa sesiones, tokens, reenvíos y reglas. Investiga los accesos y envíos posteriores |
| Se abrió un archivo | Aísla el equipo con su responsable de seguridad y conserva la evidencia. El servidor de correo no puede decir qué pasó en el equipo de quien lo abrió |
| Ya se hizo un pago | Llama al banco enseguida por un canal conocido y activa el proceso interno de fraude |
| El antivirus no está disponible | Busca el periodo y los mensajes afectados. Avisa por un canal independiente antes de que se llene la cola o el disco. Nunca conviertas un error en "limpio" |

## 6. Pruebas del piloto y condiciones para seguir

Solo direcciones de prueba, dominios `.example`, mensajes inofensivos y veredictos simulados. Nunca distribuyas malware ni
contactes a un destinatario real.

| Caso | Entrada | Resultado exigido |
| --- | --- | --- |
| 01 | Una factura legítima y un PDF benigno | Entregado, comprobaciones completas, sin alerta grave |
| 02 | Un remitente imitado con un resultado de autenticación no confiable | Solo cuenta el veredicto de la frontera de confianza |
| 03 | Una lista o un reenvío legítimos con la autenticación alterada | El contexto explicado, sin bloquear por una sola discordancia |
| 04 | Un cambio de cuenta bancaria con autenticación válida | Revisión humana independiente, aun sin enlaces |
| 05 | Texto y dominio de enlace distintos, con un control legítimo de seguimiento | El motivo registrado, sin navegar ni guardar la URL |
| 06 | Un QR inofensivo en un PDF o una imagen | Un resultado, o una limitación explícita |
| 07 | Un adjunto anidado con un marcador sintético y un veredicto de prueba | La parte interna rastreada, o la inspección declarada incompleta |
| 08 | Un archivo cifrado o demasiado grande | El motivo dicho, nunca un veredicto limpio |
| 09 | Un motor que no responde, o firmas vencidas | Una alerta independiente, un estado degradado y una recuperación visible |
| 10 | Un destinatario retenido y otro entregado, luego una liberación | Los dos distinguidos y el resultado actualizado sin duplicados |
| 11 | Un registro repetido, un reinicio, una rotación o una correspondencia que falta | Ningún conteo doble ni entrega inventada |
| 12 | El mensaje de una aplicación local y un camino de entrada secundario | El control real o el hueco registrado por camino |
| 13 | Marcadores privados y texto que intenta dirigir a la IA | Ningún marcador en la base de datos, los registros, los informes, las respuestas MCP ni el proveedor |
| 14 | WPShield caído y luego el recolector recuperándose | El correo no se ve afectado; el hueco registrado y recuperado sin duplicados |

Observa al menos 14 días representativos antes de ir más allá, y revisa cada falso positivo del negocio. Se exige: ningún
mensaje de control perdido, ningún marcador filtrado y ningún error del motor presentado como limpio. Una prueba fallida
detiene la ampliación; una muestra pequeña y tranquila no prueba una protección completa.

**Marcha atrás y límites.** WPShield nunca cambia por sí solo el servidor de correo, IIS, DNS, certificados, el firewall, un
servicio de Windows ni un puerto público. Quitar el sensor deja el correo intacto. Un gateway de filtrado necesita su propio
plan manual para volver al camino anterior y conciliar colas y cuarentena sin perder un mensaje.
