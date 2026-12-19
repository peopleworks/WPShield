# Inspección de la ruta de la solicitud

WPShield inspecciona la línea de solicitud de cada petición, antes de que nada lea un cuerpo.

Hasta M2 solo inspeccionaba cuerpos `multipart/form-data`. Eso cubre el instante en que un webshell
llega y nada más — y un shell que ya está en disco no se sube, se **pide**, con un `GET` común que no
lleva ningún cuerpo que una regla de carga pueda mirar. Las dos mitades del problema necesitan dos
familias de reglas: una rechaza la escritura, esta rechaza la lectura.

## De dónde salió esto

No de un modelo de amenazas. De un sitio WordPress comprometido sobre IIS, cuyos registros del
servidor guardaron el tráfico de explotación completo. Se recuperaron seis webshells. Cada petición
que alcanzó uno fue un `GET` o `POST` ordinario a un archivo `.php` existente. **Ninguna llevaba
cuerpo**, así que ninguna era visible para regla alguna de las que WPShield tenía.

Las ubicaciones dicen qué deben cubrir las reglas:

| Dónde estaba el shell | Lo detecta |
| --- | --- |
| Junto al JavaScript de un editor de código incrustado, bajo `static/` | `WP-PATH-002` |
| Junto a las hojas de estilo de una piel de slider, bajo `static/` | `WP-PATH-002` |
| Una segunda copia junto al JavaScript del mismo editor | `WP-PATH-002` |
| En la biblioteca de medios, de un incidente cuatro años anterior | `WP-PATH-001` |
| Un segundo en la biblioteca de medios, de la misma época | `WP-PATH-001` |
| **En el propio directorio PHP del plugin, junto a sus archivos reales** | **Nada. Ver abajo.** |

Cinco de seis alcanzan el umbral de bloqueo por defecto solo con la línea de solicitud. El sexto no,
y eso quedó escrito en la suite de pruebas como un hueco afirmado en lugar de como una impresión.

## Las reglas

### `WP-PATH-001` — ejecutable pedido desde el árbol de cargas

Puntaje **100**, que bloquea por sí solo.

Dispara cuando una petición ejecutaría un script desde `wp-content/uploads`, `wp-content/upgrade` o
`wp-content/updraft`. Esos directorios son datos: WordPress escribe medios y archivos comprimidos ahí
y los devuelve como bytes. Nada del núcleo, y ningún plugin correcto, enruta ejecución a través de
ellos.

Los plugins sí *colocan* PHP bajo `uploads` — All-In-One WP Security guarda ahí su configuración de
cortafuegos — pero esos archivos se alcanzan con `include` desde PHP, nunca por HTTP. Rechazar la
petición HTTP no le quita nada a nadie, y eso es lo que justifica un puntaje que bloquea solo.

### `WP-PATH-002` — ejecutable pedido desde un directorio solo de recursos

Puntaje **100**, que bloquea por sí solo.

Dispara cuando una petición ejecutaría un script debajo de alguno de:

```
dist  build  _next  out  node_modules  bower_components  static  fonts  webfonts  img  images
```

Cada nombre denota un directorio que existe para contener bytes que el navegador descarga tal cual. Un
script dentro de uno es un intruso o un accidente de empaquetado, y en ambas lecturas ningún llamante
necesita que la petición tenga éxito.

**Lo que falta a propósito importa más que lo que está.** `assets`, `css`, `js`, `media` y `vendor`
son los nombres que casi todo el mundo agregaría después, y los cinco están excluidos. Los plugins
antiguos sí sirven hojas de estilo y scripts generados desde PHP — `css/style.php` y `js/script.php`
son un patrón real, aunque pasado de moda — y `vendor` es un árbol de Composer que algunos plugins
exponen. Agregarlos habría puesto un puntaje de bloqueo sobre tráfico que hoy funciona, y una
herramienta de seguridad que rompe un sitio que funciona se apaga, llevándose consigo las reglas que
sí estaban bien.

El puntaje descansa en esa estrechez. En el momento en que se agregue un nombre para el cual "un
script aquí no puede tener un llamante HTTP legítimo" no sea cierto, el puntaje está mal y la adición
es el defecto.

### `IIS-PATH-001` — forma insegura de ruta

Puntaje **60**, que observa y no bloquea por sí solo.

Reporta lo que la normalización tuvo que deshacer: un segmento `..`, una barra invertida actuando como
separador, un sufijo de flujo de datos alternativo de NTFS, puntos o espacios finales, caracteres de
control incrustados, una ruta fuera de los límites, o un segundo decodificado por porcentaje que
produjo una ruta distinta. Cada una de estas hace que la ruta que llega al disco difiera de la ruta
que se inspeccionó, que es toda la técnica.

60 coincide con `FILE-NAME-001` deliberadamente. Por sí sola, una forma rara de ruta merece registro y
no rechazo: clientes descuidados y capas de caché viejas producen rutas que necesitan aseo. Su trabajo
real es la línea de log — un operador que ve `traversal` o `doubleEncoded` está mirando
reconocimiento, haya alcanzado algo ese intento o no.

### `IIS-PATH-003` — código en una ruta sin cookies de ASP.NET

Puntaje **100**, que bloquea por sí solo. Añadida en diciembre de 2026, cuando se publicó el ataque a CVE-2026-142748.

ASP.NET puede guardar la sesión en la ruta, en un segmento como `(S(...))`. El ataque usa uno para llegar al compilador de
ASP.NET en .NET Framework, con código fuente en el resto de la ruta. La regla pide tres cosas juntas: un segmento sin cookies,
una comilla doble (recta o tipográfica) y un salto de línea, otro carácter de control o palabras de código de Visual Basic. Cada una por separado tiene un
origen inocente —un sitio ASP.NET antiguo, un enlace copiado con sus comillas, una página sobre programación— y las pruebas
comprueban que ninguna la activa.

No sustituye a las actualizaciones: una petición con otra forma puede llegar a la misma falla.

## La familia de exposición

Las reglas anteriores responden a «¿alguien está usando un shell, o enviando código en la ruta?». Estas nueve responden a otra
pregunta: **¿alguien le está pidiendo a este sitio un archivo que delata al servidor?** Un escaneo
envía las mismas peticiones a todos los sitios de un servidor —WordPress, .NET y Blazor por igual— y,
antes de esta familia, ninguna encontraba una regla.

Se eligieron con una semana de logs reales de IIS de un servidor Windows compartido, no con un modelo
de amenazas, y esa elección decidió su forma. Una regla construida con la lista de rutas de un
catálogo de escáneres —`/.env`, `/.env.production`, `/backend/.env`— dejaba pasar cerca del **84 %** de
las sondas de `.env` de esos logs, porque los escáneres recorren todos los nombres de carpeta que se
les ocurren. Por eso cada regla de aquí coincide con un **segmento, en cualquier posición**: un `.env`
en cualquier sitio, una carpeta `.git` en cualquier sitio.

| Regla | Coincide con | Puntaje | Peticiones en la semana |
| --- | --- | --- | --- |
| `EXPOSE-PATH-001` | Un segmento dotenv: `.env`, o `.env` seguido de `.` `-` `_` o un dígito | **100** | ~94.000 |
| `EXPOSE-PATH-002` | Una carpeta `.git`, `.svn`, `.hg` o `.bzr` | **100** | ~4.900 |
| `EXPOSE-PATH-003` | Un almacén de credenciales o el estado de una herramienta de despliegue: `.aws`, `.config`, `.docker`, `.kube`, `.ssh`, `.vscode`, `.terraform`, `.git-credentials`, `.npmrc`, la familia `id_rsa`… | **100** | ~7.500 |
| `EXPOSE-PATH-004` | Una copia de respaldo de un archivo con nombre, en el último segmento: `~`, `.old`, `.orig`, `.save`, `.swp`, y `.bak`/`.backup` tras otra extensión | **100** | ~8.500 |
| `EXPOSE-PATH-005` | Un archivo o volcado de base de datos: `.sql`, `.sqlite`, `.db`, `.mdb`, `.dump`, y un `.bak`/`.backup` solo | 30 | ~2.100 |
| `IIS-PATH-002` | `web.config` o `launchSettings.json`, en cualquier segmento | **100** | ~130 |
| `NET-PATH-001` | `appsettings.json` o `appsettings.<entorno>.json` | 30 | ~1.200 |
| `PHP-PATH-001` | `vendor/phpunit`, o `eval-stdin.php`, en cualquier lugar | **100** | ~50 |
| `PHP-PATH-002` | Una página `phpinfo` o de prueba: `phpinfo.php`, `info.php`, `test.php`… | 30 | ~14.000 |

Junto con `WP-PATH-001`, `WP-PATH-002` e `IIS-PATH-001`, cerca de **110.000** peticiones de esa semana alcanzan el umbral
de bloqueo por omisión, y ninguna era una página legítima que un bloqueo hubiera roto. Todas las que
un sitio respondió con un 2xx eran páginas atrapa-todo que responden a cualquier ruta, respuestas
vacías a un cliente que ya se había desconectado, o scripts que las reglas de ruta existen para
rechazar.

### Los puntajes, y por qué tres solo observan

Un puntaje de 100 afirma que la forma no tiene un llamador HTTP legítimo, la misma afirmación que
hacen `WP-PATH-001` y `WP-PATH-002`. Tres formas no pueden hacerla, así que observan con 30 y nunca
bloquean solas:

- **`NET-PATH-001`.** Una aplicación Blazor WebAssembly carga `appsettings.json` en el navegador, en
  cada página, por diseño. Bloquearlo rompe todas esas aplicaciones. Observarlo le dice al operador que
  el archivo es público —intencionado en un sitio Blazor, una fuga en uno del lado del servidor— y ese
  juicio necesita a una persona.
- **`EXPOSE-PATH-005`.** Un archivo de base de datos puede publicarse a propósito: el esquema de
  ejemplo de un tutorial, un conjunto de datos para descargar.
- **`PHP-PATH-002`.** Instalaciones reales de WordPress conservan un `test.php` que alguien todavía usa.

`.bak` se reparte entre dos reglas por la misma razón. `wp-config.php.bak` es la copia de un archivo
fuente y no tiene llamador, así que bloquea. `database.bak` solo es el formato nativo de respaldo de
SQL Server, que un sitio puede publicar, así que observa.

### Lo que queda en silencio a propósito

Los casos silenciosos se comprueban con el mismo cuidado que los que disparan, porque cada regla es una
forma y no un prefijo precisamente para mantenerlos en silencio:

- `.well-known/acme-challenge/`: la renovación de certificados. Una regla con forma de «cualquier
  carpeta con punto» la rompería en todos los sitios.
- `.gitignore`, `.github`, `.gitlab-ci.yml`, `.envrc`: vecinos de los nombres que coinciden, no la cosa.
- `sitemap.xml.gz`, `.zip`, `.tar.gz`, `.7z`: un archivo comprimido solo es una descarga normal.
- `foto.bak.jpg`: un sufijo de respaldo dentro de un nombre no es un respaldo.
- `/_framework/blazor.boot.json`, `/_blazor/negotiate`, `/swagger/`, `/Error`, `/health`: tráfico
  normal de .NET y Blazor, comprobado con puntaje cero en toda la familia.

**`/admin` no es una regla, a propósito.** Se sondea desde cientos de direcciones, y es una ruta real
en muchísimos sitios reales. Una regla que la puntuara estaría puntuando una página, no una sonda. Lo
mismo vale para `/login`, `/dashboard` y `/signin`; las pruebas comprueban que las cuatro puntúan
cero, así que añadir una es una decisión y no un accidente.

## Normalización

Las reglas nunca comparan contra el destino crudo de la petición. Comparan contra
`InspectionContext.NormalizedPath`, que reduce una ruta a lo que un servidor web de Windows
realmente resolvería.

| Entrada | Se normaliza a |
| --- | --- |
| `/WP-Content/Uploads/Shell.PHP` | `/wp-content/uploads/shell.php` |
| `/wp-content\uploads\shell.php` | `/wp-content/uploads/shell.php` |
| `/wp-content/uploads/shell.php.` | `/wp-content/uploads/shell.php` |
| `/wp-content/uploads/shell.php::$DATA` | `/wp-content/uploads/shell.php` |
| `/wp-content/uploads/anidado/../shell.php` | `/wp-content/uploads/shell.php` |
| `/wp-content//uploads//shell.php` | `/wp-content/uploads/shell.php` |

### Cada segmento, y cada posición de extensión

`/wp-content/uploads/shell.php/logo.jpg` ejecuta `shell.php`. Con `cgi.fix_pathinfo` habilitado — lo
predeterminado en muchas instalaciones de PHP-FastCGI sobre Windows — PHP retrocede hasta el último
componente que existe en disco y le entrega el resto al script como `PATH_INFO`. Una regla que mirara
el último segmento vería una imagen.

`/wp-content/uploads/shell.php.jpg` es el mismo razonamiento un nivel más abajo, y el mismo
razonamiento que las reglas de carga ya aplican a los nombres de archivo: revisar cada segmento de
extensión, no solo el final.

### Dos vistas

El host entrega una ruta que ya decodificó una vez. Algunas cadenas de reescritura de IIS decodifican
otra vez, así que `%252e%252e%252f` llega aquí con el aspecto inerte de `%2e%2e%2f` y se convierte en
traspaso de directorio un decodificado después — en un punto donde nada está inspeccionando.

Por eso se construye una segunda vista cuando, y solo cuando, un decodificado más cambia la ruta. Las
reglas evalúan ambas y toman el primer resultado, primero la vista literal.

Es la misma forma que las dos vistas de nombre de archivo, y por la misma razón: modelar solo la
normalización que hace el inspector, en lugar de la que hace el backend, es como `web.con{f}ig` sacó
cero contra una regla documentada como sin falsos positivos.

**Lo que no se modela**, dicho y no descubierto después: ningún tercer decodificado, y ninguna
expansión de nombres cortos 8.3, que necesita el sistema de archivos y no puede responderse desde una
ruta sola.

## Costo

Una normalización más doce evaluaciones de regla por petición, todo trabajo de cadenas acotado a 64
segmentos de 255 caracteres, y cada regla una búsqueda en un conjunto por segmento. La segunda vista se construye solo cuando la ruta contiene un signo de
porcentaje y solo cuando decodificar la cambia, así que el tráfico ordinario paga una pasada.

Nada de esto bufferea, parsea un cuerpo ni toma una muestra. Un rechazo se responde desde la línea de
solicitud, lo que significa que una petición de webshell bloqueada cuesta estrictamente menos que una
reenviada.

## Orden en la tubería

```
resolver sitio → límite de tamaño → reglas de ruta → inspección multipart → reenvío
```

La inspección de ruta corre antes de que se toque el cuerpo. Una petición rechazada aquí nunca llega
al paso de buffering, y un sitio en modo `Disabled` se salta ambos.

## Lo que esto no cubre

- **Un shell en un directorio que legítimamente contiene PHP.** El sexto shell del incidente estaba en
  el propio directorio PHP de su plugin, con un nombre a un carácter de uno real. Nada en la ruta lo
  distingue. Detectarlo requiere saber qué archivos trae realmente una versión de un plugin, o
  comportamiento a lo largo del tiempo — y una heurística ajustada para atrapar ese nombre sería
  ajustar la regla a la muestra.
- **Cadenas de consulta.** Solo se inspecciona la ruta. `Path` y nunca `Path + QueryString`, para que
  "nunca registrar una cadena de consulta completa" se cumpla en el origen.
- **Cuerpos de solicitud.** Sin cambios respecto a M2: solo se inspecciona `multipart/form-data`.
- **Contenido de las respuestas.** El tráfico de explotación del incidente era distinguible por sus
  *respuestas* — 200 con un cuerpo de 24 bytes para un sondeo, 500 para la carga útil. WPShield no
  mira las respuestas en absoluto.
