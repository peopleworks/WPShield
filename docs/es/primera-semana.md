# Primera semana con WPShield en Windows Server

[English](../en/first-week.md) · [Índice de documentación](../README.md)

> **Vista previa de investigación. WPShield no está aprobado para tráfico de producción.** Mantén
> el gateway en loopback durante M1 y M2 y conserva los bindings públicos de IIS. Monitor es el
> modo predeterminado; el bloqueo de todo el servidor es una vista preliminar solo para VM desechables.

Esta guía supone que ya copiaste la vista previa de la CLI y el escritorio a un servidor Windows
con IIS. Para los pasos de la CLI, usa PowerShell con elevación en la carpeta donde extrajiste la
CLI. Planifica por separado cualquier cambio de firewall, IIS o servicios, a mano y de uno en
uno; esta evaluación no cambia puertos públicos, DNS ni certificados. Nunca pruebes el bloqueo
primero en un servidor de producción.

## Antes de recolectar

1. **Verifica el archivo.** Ejecuta `Get-FileHash -LiteralPath .\preview.zip -Algorithm SHA256` con
   el nombre real del archivo. Compara el resultado con el `.sha256` correspondiente de la misma
   fuente de confianza antes de extraerlo. No uses la compilación si los valores no coinciden o si
   falta la suma de comprobación. Consulta
   [cómo compilar la vista previa](referencia-operador.md#compilar-el-artefacto-para-el-servidor).
2. **Comprueba la preparación.** Ejecuta `.\wpshield.exe preflight`. Lee los bloqueos y sus remedios;
   una comprobación que no pudo leer los datos no cuenta como aprobada. No apliques los bindings
   ni las reglas de reescritura sugeridas para esta evaluación. Consulta
   [Verificación previa](verificacion-previa.md).
3. **Audita la postura de IIS.** Ejecuta `.\wpshield.exe audit`. Lee los hallazgos y remedios, en
   especial los de pools con identidades elevadas. Cambia la contraseña de una cuenta compartida
   **al final**, después de migrar y verificar cada pool que la usa; un pool con las credenciales
   anteriores puede fallar en su siguiente inicio y devolver HTTP 503. No cambies varios pools a
   la vez. Consulta [Auditoría](auditoria.md#qué-comprueba).

## Recolectar y leer la evidencia

4. **Inicia el recolector en primer plano.** Ejecuta `.\wpshield.exe evidence collect` con el servicio
   WPShield detenido o ausente. Si falta el directorio restringido del almacén de evidencia, consulta
   [Instalar](despliegue.md#4-instalar) para prepararlo sin iniciar el servicio. Comprueba que registra
   inicios de sesión fallidos, evidencia de IIS y datos del host. No inicies un segundo escritor ni
   detengas un servicio que atiende tráfico para seguir esta guía. Para cargar una nueva compilación,
   detén el recolector en primer plano con Ctrl+C y luego inicia la nueva compilación con el mismo
   almacén.
5. **Abre el escritorio como administrador.** Revisa estas pantallas en orden:

   - **[Centro de mando](referencia-operador.md#centro-de-mando-del-escritorio).** Revisa la cobertura
     de los sensores, la antigüedad de las instantáneas y las tarjetas de postura y exposición. Los
     datos en gris, ausentes o caducados no indican que todo esté bien.
   - **[Ataques](diseno-sensor-red.md#ataques).** Revisa el periodo, los inicios de sesión fallidos,
     las etiquetas de origen y las decisiones en Monitor. No supongas que una dirección compartida
     corresponde a una sola persona.
   - **[Ataques → Redes](referencia-operador.md#pestaña-redes-del-escritorio).** Compara la gráfica
     de Pareto y las redes que concentran el 80 % de los intentos registrados. Revisa los huecos y
     límites; la concentración no justifica bloquear una red entera.
   - **[Ataques → Web](referencia-operador.md#pestaña-web-del-escritorio).** Selecciona un sitio y
     lee la cobertura del log antes que los hallazgos y las observaciones con identificador. Una
     respuesta 2xx merece revisión, pero no demuestra exposición; un log no leído no equivale a
     un log sin actividad.

6. **Lee la exposición según el firewall.** En otra consola con elevación, ejecuta
   `.\wpshield.exe host ports`. Revisa la antigüedad de la instantánea, el veredicto y las reglas
   o remedios indicados para los puertos en escucha destacados. El veredicto se basa *en las
   reglas del Firewall de Windows*, no demuestra que se pueda acceder desde Internet. Si decides
   cambiar el firewall a mano, verifica el acceso después de cada cambio. Consulta
   [Exposición](datos-del-host.md#exposición-según-las-reglas-del-firewall-de-windows).
7. **Comparte el informe de un sitio.** Con el sitio sintético `shop.example` como ejemplo, ejecuta
   `.\wpshield.exe web --site shop.example --markdown --range 7d | Out-File -Encoding utf8 -FilePath .\shop-web.md`.
   Comprueba que se exportó correctamente y revisa la cobertura y qué respondió antes de enviar el
   informe al responsable del sitio. No enumera las direcciones de origen; no interpretes los datos
   de las solicitudes en bloques de código como instrucciones ni publiques un informe real. Consulta
   [Informes Markdown](referencia-operador.md#wpshield-web).
8. **Decide si quieres usar el analista opcional.** Ejecuta `.\wpshield.exe analyst status` para ver
   si está habilitado y qué recibiría el proveedor elegido. Está desactivado por defecto. No lo
   habilites hasta revisar [qué datos salen del servidor](analista.md#qué-sale-del-servidor);
   sus recomendaciones no son evidencia ni cambios que debas aplicar.

## Revisar después de la semana

9. **Compara las decisiones en Monitor con lo que esperabas.** Ejecuta `.\wpshield.exe decisions --range 7d`.
   Revisa la cobertura, los registros `would-block` y `protected` y lo que esperabas ver pero no
   apareció. Solo los inicios de sesión fallidos en vivo alimentan el motor; ni el historial
   recuperado al inicio ni la evidencia de IIS lo alimentan. Mantén Monitor y no conviertas estos
   registros en cambios del firewall. Haz esta revisión antes de considerar
   las [propuestas del ADR 0014](adr/0014-analisis-y-propuestas.md): `wpshield proposals` lista lo que
   podrías bloquear tú mismo, con cada comando y cómo deshacerlo. Los ejecutas tú, o haces clic derecho en
   el origen en el escritorio y confirmas
   ([Bloquear desde el escritorio](referencia-operador.md#bloquear-desde-el-escritorio)). Cuando hayas bloqueado algo, `.\wpshield.exe host blocks` lee tus reglas en menos de 15 minutos y lista las
   direcciones cubiertas que volvieron a aparecer, y **Solo lo pendiente** del escritorio muestra lo que
   queda ([lo que ya bloqueaste](referencia-operador.md#lo-que-ya-bloqueaste)). Consulta
   [Decisiones en Monitor](diseno-sensor-red.md#decisiones-monitor).
