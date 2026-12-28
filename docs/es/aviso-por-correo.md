# Un aviso escueto por correo

`wpshield notify` le envía un correo cuando WPShield lo necesita, a través de su propio servidor de correo. Un correo dice
**qué clase de cosa pasó y cuántas veces**, en UTC, y nada más. Nunca lleva una dirección, una cuenta, un sitio ni otro
detalle. Abra WPShield en el servidor para ver qué pasó. La decisión y sus razones están en el
[ADR 0017](adr/0017-un-aviso-escueto-por-correo.md).

> [!IMPORTANT]
> El correo lo envía el servidor. Un servidor apagado o aislado no envía nada, y ese silencio parece un día tranquilo. Los
> conteos del día llegan todos los días, así que **un día sin ellos es un día para revisar.**

## Qué recibe

| Correo | Cuándo |
| --- | --- |
| Una entrada por Escritorio remoto tras 5 intentos fallidos o más | Una nueva, contada y con su hora |
| WPShield dejó de registrar inicios de sesión, o vuelve a hacerlo | 30 minutos sin registro; y otra vez cuando registra |
| No se pudo leer el almacén de evidencia | Cuando no se puede abrir |
| Hay sitios de IIS sin leer | Cuando son más que en la última ejecución, una vez cuando no queda ninguno, y una vez cuando ya no se puede saber. Solo el número: abra el centro de mando o ejecute `wpshield web` para ver cuáles y por qué |
| La tarea `WPShield web refresh` necesita atención | Deshabilitada, un último resultado distinto de 0 o 1, una hora sin ejecutarse, cambiada, un programa que otros pueden cambiar, o desaparecida después de haberse visto |
| Los conteos del día | Una vez al día después de la hora que elija: inicios de sesión fallidos, direcciones, peticiones web de ataque, entradas por Escritorio remoto tras fallos, y si WPShield registra |

Un conteo dice «como mínimo» cuando el almacén cubre solo parte del día o, en las peticiones web, cuando algún sitio quedó sin leer; y «sin registro» cuando no se registró nada.
Nunca se escribe como cero cuando nadie contó.

El límite es de 4 correos por hora y 24 al día como mucho. Una señal que el límite retiene la envía una ejecución
posterior; nunca se pierde.

## Configurarlo

Todo lo siguiente se ejecuta en un PowerShell abierto como administrador, desde la carpeta que creó `wpshield install`.

1. **Guarde los ajustes.** Use un buzón que solo pueda enviar, porque cualquier administrador de este servidor puede leer
   su contraseña.

   ```powershell
   .\wpshield.exe notify setup --host mail.example --port 587 --user alerts@mail.example `
       --from alerts@mail.example --to usted@mail.example --label "Servidor A" --language es
   ```

   - La contraseña se pide sin mostrarla. Con `--password-stdin` se lee de la primera línea de la entrada. Nunca es un
     argumento.
   - `--port 465` habla TLS desde el inicio. Cualquier otro puerto tiene que ofrecer STARTTLS, y un servidor que no lo
     ofrece se rechaza antes de enviar la contraseña.
   - `--to` admite hasta 5 direcciones, separadas por comas.
   - `--daily-at 7` es la hora local después de la cual salen los conteos del día.

2. **Envíe un correo de prueba.** Si no llega, revise la carpeta de correo no deseado.

   ```powershell
   .\wpshield.exe notify test
   ```

3. **Imprima la línea que crea la tarea** y ejecute usted esa línea:

   ```powershell
   .\wpshield.exe notify task
   ```

   - La tarea es `WPShield notify`. Ejecuta `wpshield.exe notify run` como SYSTEM cada 15 minutos.
   - La línea solo se imprime cuando nadie más que los administradores puede cambiar la carpeta del programa.
   - WPShield nunca crea la tarea por sí mismo.

4. **Compruebe que se ejecutó.** En el Programador de tareas, el **Resultado de la última ejecución** de la tarea debe ser
   `0x0`. `wpshield notify status` muestra la tarea, los ajustes sin la contraseña y la última ejecución.

**Si más adelante deja de salir, lo dice el servidor.** La línea **Aviso por correo** del centro de mando del escritorio dice
**Funciona**, o explica con palabras por qué no sale ningún correo: una contraseña rechazada, una tarea que no se ejecuta. El
buzón no puede decirle eso.

Para dejarlo, ejecute `wpshield notify remove --yes` y elimine la tarea con la línea que imprime.

## Códigos de salida

El Programador de tareas los muestra como el último resultado de la tarea.

| Código | Significado | Qué hacer |
| --- | --- | --- |
| 0 | Enviado, nada nuevo, o retenido por el límite | Nada |
| 1 | No está configurado | Ejecute `notify setup` |
| 2 | El servidor de correo no aceptó el correo | `notify status` dice por qué. La siguiente ejecución lo intenta de nuevo |
| 3 | Algo imprevisto detuvo la ejecución | Ejecute `wpshield notify run` a mano en un PowerShell elevado y lea lo que imprime |
| 4 | No se pudieron leer los ajustes | Ejecute `notify setup` de nuevo |
| 5 | Alguien que no es administrador puede cambiar el programa, o leer la carpeta de los ajustes | `notify task` o `notify status` dicen quién y qué |
| 6 | No está elevado | La tarea tiene que ejecutarse como SYSTEM, como la crea la línea impresa |

Por qué no se envió un correo, como lo muestra `notify status`:

| Motivo | Significado |
| --- | --- |
| `no-tls` | El servidor no ofrece TLS en ese puerto. Use 587 con STARTTLS, o 465 con `--security tls` |
| `certificate` | Se rechazó el certificado: vencido, de otro nombre, o no se pudo comprobar su revocación |
| `auth` | El servidor rechazó la cuenta o la contraseña |
| `refused` | El servidor rechazó el remitente o un destinatario |
| `timeout`, `connect` | Sin respuesta, o sin conexión: el nombre, el puerto o un cortafuegos |

## Qué sale del servidor

| Sale | Hacia dónde |
| --- | --- |
| Las clases y los conteos de arriba, horas en UTC, y su etiqueta | Su servidor de correo, y luego el buzón de cada destinatario |
| El nombre de la cuenta y la contraseña | Su servidor de correo, solo por TLS, para iniciar sesión |
| La dirección desde la que se conecta este servidor | Su servidor de correo, como con cualquier correo |

No sale nada más:

- **No en el correo:** una dirección, una cuenta, el nombre del equipo, un sitio, una ruta, una regla ni un hallazgo, ni
  un enlace.
- **No en los encabezados:** el cliente saluda al servidor con `[127.0.0.1]`, el identificador del mensaje toma el dominio
  del remitente, y la fecha va en UTC.
- **Nunca se lee:** WPShield no lee respuestas ni mensajes. Nada que llegue por correo es nunca una orden.

Los ajustes y la contraseña se quedan en `%ProgramData%\WPShield\notify`:

- cifrados para esta máquina;
- en una carpeta que solo SYSTEM y Administradores pueden abrir.

La contraseña nunca es un ajuste, nunca está en el almacén de evidencia y nunca se muestra.
