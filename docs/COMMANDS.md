# AirBotz — comandos, uso e guía de interpretación

Referencia operativa para la rama \`rebuild/minimal-pf-ssh\`. Está escrita para FreeBSD y debe mantenerse sincronizada con la CLI real del código.

> **Importante:** los ejemplos con direcciones IP y MAC son ficticios. Sustituye interfaces, rutas y direcciones por las de tu entorno. Ejecuta las operaciones de administración desde una consola con privilegios adecuados. No habilites bloqueo automático ni cambies la confianza de la red sin verificar antes los datos.

## 1. Convenciones

En los ejemplos se usa la ruta instalada:

- Binario: \`/usr/local/sbin/airbotz\`
- Configuración: \`/usr/local/etc/airbotz/airbotz.conf\`
- Socket de control predeterminado: \`/var/run/airbotz.sock\`
- Estado persistente predeterminado: \`/var/db/airbotz\`

Si has compilado en el repositorio, puedes sustituir \`airbotz\` por \`./airbotz\`.

Los comandos de consulta (por ejemplo, \`status\`, \`audit\`, \`ip list\` y los inventarios) no solicitan cambios de política. Los comandos \`add\`, \`remove\`, \`confirm\`, \`reset\`, \`label\` y las operaciones de baseline sí modifican estado o configuración persistente.

## 2. Compilar, probar e instalar

Desde la raíz del repositorio:

\`\`\`sh
cd ~/Projects/airbotz
make clean
make
make test
\`\`\`

- \`make clean\`: elimina binarios y objetos generados.
- \`make\`: compila el daemon \`airbotz\` y la utilidad \`airbotz-integrity-sign\`.
- \`make test\`: ejecuta la suite de pruebas configurada en el Makefile.
- \`make test-integrity-sign\`: ejecuta específicamente la prueba de firma Ed25519.
- \`make test-ssh-log-audit\`: ejecuta la auditoría offline del parser de logs SSH.
- \`make fuzz-ssh\`, \`make bench-ssh-detection\` y \`make eval-ssh-detection\`: objetivos de desarrollo, si están disponibles en la revisión compilada.

Algunas pruebas de integración necesitan root. Si se ejecutan sin privilegios pueden mostrar \`SKIP\`; eso no equivale a una prueba superada. Ejecuta por separado los tests privilegiados indicados por el propio proyecto.

Instalación, una vez que compilación y pruebas hayan terminado correctamente:

\`\`\`sh
sudo make install
\`\`\`

La instalación copia los binarios, la configuración de ejemplo y el script rc.d. No significa que debas activar todas las funciones ni el bloqueo automático.

## 3. Servicio y configuración

AirBotz es un daemon. En FreeBSD, el servicio se administra con \`service\`:

\`\`\`sh
sudo service airbotz start
sudo service airbotz status
sudo service airbotz restart
sudo service airbotz stop
\`\`\`

Interpretación:

- \`start\`: solicita el arranque del daemon.
- \`status\`: consulta el estado del servicio rc.d. Para el estado interno detallado usa también \`airbotz status\`.
- \`restart\`: detiene y vuelve a iniciar el daemon; puede interrumpir temporalmente la supervisión.
- \`stop\`: detiene el daemon.

Para revisar la configuración instalada:

\`\`\`sh
sudo less /usr/local/etc/airbotz/airbotz.conf
\`\`\`

Para validar un archivo alternativo, usa la opción global \`-c\`:

\`\`\`sh
sudo airbotz -c /ruta/airbotz.conf status
sudo airbotz -c /ruta/airbotz.conf audit
sudo airbotz -c /ruta/airbotz.conf integrity verify
\`\`\`

La configuración debe ser válida y coherente con el servicio. Entre las opciones operativas están \`enable_pf\`, \`automatic_blocking\`, \`network_capture_enabled\`, \`network_scan_detection_enabled\`, \`network_interfaces\` y \`arp_gateway_monitor_enabled\`. La captura BPF requiere interfaces configuradas y privilegios adecuados. La detección de patrones de red depende de que la captura esté activa y vea el tráfico relevante.

**Seguridad:** no pongas \`automatic_blocking=true\` sin revisar antes PF, tablas, umbrales, exclusiones y un procedimiento de recuperación. El bloqueo automático SSH debe permanecer desactivado hasta que se haya validado expresamente.

## 4. Estado general

### \`airbotz status\`

\`\`\`sh
airbotz status
\`\`\`

Consulta el daemon a través del socket local. Devuelve el estado STATUS y métricas de los subsistemas disponibles.

Interpretación:

- Si no puede conectar: comprueba primero \`sudo service airbotz status\`, que el daemon esté iniciado, la ruta del socket y sus permisos.
- Un proceso activo no significa que todas las funciones opcionales estén habilitadas.
- Revisa los indicadores de salud, errores, capacidad, eventos descartados y estado de captura cuando aparezcan.
- Si una función de red está deshabilitada en configuración, la ausencia de eventos de esa función no demuestra que la red esté limpia.

Ejemplo de comprobación operativa:

\`\`\`sh
sudo service airbotz status
airbotz status
\`\`\`

## 5. Auditoría de seguridad del host

La auditoría es de lectura. Produce resultados estructurados con identificador de control, categoría, estado, severidad, evidencia y recomendación.

### Ejecutar auditoría completa

\`\`\`sh
sudo airbotz audit
\`\`\`

### Filtrar por categoría

\`\`\`sh
sudo airbotz audit --category system
\`\`\`

Sustituye \`system\` por una categoría admitida por la versión instalada. Si el programa responde \`unsupported audit category\`, el nombre no existe en ese catálogo.

### Ejecutar un control concreto

\`\`\`sh
sudo airbotz audit --check SYS-INTEGRITY-001
\`\`\`

El identificador debe existir en el catálogo de controles de la versión instalada. Ejemplo: \`SYS-INTEGRITY-001\` verifica el baseline local de integridad.

### Consultar/cancelar un trabajo

\`\`\`sh
sudo airbotz audit
sudo airbotz audit cancel
\`\`\`

La CLI espera el resultado del trabajo y consulta su estado mientras está en ejecución. La espera del cliente tiene un límite de 20 segundos; si se supera, puede devolver error aunque el worker haya seguido procesando. Consulta de nuevo el estado o los logs antes de concluir que el daemon ha fallado.

### Interpretación de resultados

Cada hallazgo puede contener campos como:

- \`check\`: identificador estable del control.
- \`category\`: área auditada.
- \`status\`: resultado del control.
- \`severity\`: importancia asignada al hallazgo.
- \`summary\`: resumen legible.
- \`evidence\`: datos observados que justifican el resultado.
- \`recommendation\`: acción sugerida.
- \`required_privilege\` / \`execution_context\`: privilegios y contexto de ejecución.
- \`duration_ms\`: duración del control.

Estados habituales:

| Estado | Interpretación |
|---|---|
| \`PASS\` | El control se ejecutó y no encontró la condición que busca. |
| \`WARN\` | Se observó una condición que requiere revisión; no implica por sí sola compromiso. |
| \`FAIL\` | El control detectó una condición negativa según su criterio. |
| \`ERROR\` | El control no pudo ejecutarse correctamente o encontró un error de ejecución. |
| \`SKIP\` | El control no se ejecutó, no era aplicable o faltaban condiciones necesarias. |
| \`INFO\` | Información contextual; no es necesariamente un hallazgo. |

No confundas \`SKIP\` con \`PASS\`, ni un \`WARN\` con prueba concluyente de intrusión. Lee siempre \`evidence\` y \`recommendation\`.

### Códigos de salida de auditoría

| Código | Significado |
|---:|---|
| \`0\` | Auditoría completada sin WARN/FAIL/ERROR en los resultados analizados. |
| \`2\` | Uso incorrecto, categoría no admitida o selección sin controles. |
| \`10\` | Auditoría completada con al menos un WARN/degraded. |
| \`11\` | Auditoría completada con al menos un FAIL/error de control. |
| \`12\` | Error de ejecución, resultado ERROR, pérdida de comunicación o timeout del cliente. |

El código de salida complementa el informe; no sustituye la lectura de cada control.

## 6. Baseline de integridad del sistema

El baseline calcula hashes SHA-256 y metadatos de los objetos incluidos en el perfil fijo de AirBotz. Las operaciones requieren UID real y efectivo 0 (root). El directorio de estado debe ser propiedad de root y no permitir acceso a grupo/otros.

Ruta predeterminada del manifiesto:

\`\`\`text
/var/db/airbotz/system-baseline.db
\`\`\`

La ruta efectiva depende de \`storage_dir\` en la configuración.

### Inicializar por primera vez

\`\`\`sh
sudo airbotz integrity init
\`\`\`

Crea el baseline inicial. Es una operación de escritura y no debe repetirse para intentar ocultar cambios posteriores. La inicialización no es una limpieza ni una reparación del sistema: registra el estado que existe en ese momento.

Salida orientativa:

\`\`\`text
integrity=init entries=... regular_files=... directories=... symlinks=... bytes_hashed=...
\`\`\`

- \`entries\`: objetos incluidos en el escaneo.
- \`regular_files\`: archivos regulares.
- \`directories\`: directorios.
- \`symlinks\`: enlaces simbólicos.
- \`other\`: otros tipos de objeto.
- \`bytes_hashed\`: bytes procesados para los hashes.
- \`missing_optional_roots\`: raíces opcionales que no estaban presentes.

### Verificar sin modificar el baseline

\`\`\`sh
sudo airbotz integrity verify
\`\`\`

Esta operación compara el estado actual con el manifiesto existente. No actualiza el baseline.

Salida orientativa:

\`\`\`text
integrity=verified entries=... unchanged=... added=... removed=... modified=...
\`\`\`

Interpretación:

- \`unchanged\`: entradas que coinciden con el baseline.
- \`added\`: objetos que aparecen ahora y no estaban registrados.
- \`removed\`: objetos registrados que ya no están.
- \`modified\`: objetos cuyo contenido o metadatos relevantes difieren.
- \`change=added|removed|modified path=...\`: ruta concreta de un cambio.
- \`changes_truncated\`: indica que se omitieron rutas del listado por el límite de salida; los contadores siguen indicando el total.

Códigos de salida de integridad:

- \`0\`: verificación limpia o inicialización/actualización completada.
- \`10\`: verificación completada con entradas añadidas, eliminadas o modificadas.
- \`1\`: error operativo, permisos incorrectos, manifiesto ausente/corrupto o fallo al registrar la operación.
- \`2\`: sintaxis incorrecta.

Un resultado con cambios no identifica automáticamente malware. Puede corresponder a una actualización legítima, una instalación, un cambio administrativo o una alteración no autorizada. Investiga cada ruta y su contexto antes de decidir.

### Actualizar deliberadamente el baseline

\`\`\`sh
sudo airbotz integrity update --confirm
\`\`\`

Esta operación reemplaza el estado de referencia. Úsala solo después de investigar y aprobar los cambios (por ejemplo, tras una actualización del sistema). No la ejecutes como respuesta automática a un aviso.

Flujo recomendado:

1. Ejecuta \`integrity verify\`.
2. Guarda la salida y revisa todas las rutas modificadas.
3. Confirma que los cambios son esperados y que el host está en un estado confiable.
4. Si corresponde, actualiza explícitamente con \`integrity update --confirm\`.
5. Ejecuta de nuevo \`integrity verify\` y conserva los resultados.

**Límite de confianza:** el baseline local no es una instantánea atómica ni protege frente a un atacante privilegiado que pueda modificar tanto el sistema como el manifiesto. Para reforzar la confianza, exporta el manifiesto y firma sus bytes en un equipo offline, manteniendo allí la clave privada.

## 7. Gestión de direcciones IP mediante PF

Estas órdenes administran las direcciones que AirBotz mantiene en sus tablas PF. Requieren daemon activo y privilegios adecuados. No son un sustituto de revisar las reglas PF y el acceso de administración.

### Listar direcciones gestionadas

\`\`\`sh
airbotz ip list
\`\`\`

Muestra las entradas administradas por AirBotz. Distingue las entradas temporales de las permanentes y revisa los tiempos/estado que presente la salida.

### Añadir una dirección permanente

\`\`\`sh
sudo airbotz ip add 198.51.100.25 permanent
\`\`\`

La dirección se añade a la lista permanente administrada por AirBotz y se conserva en su estado persistente. Usa solo direcciones que hayas verificado.

### Añadir una dirección temporal

\`\`\`sh
sudo airbotz ip add 198.51.100.25 temporary 900
\`\`\`

El último argumento es la duración en segundos (en el ejemplo, 900 segundos = 15 minutos). La expiración se gestiona según la política temporal del daemon.

### Eliminar una dirección

\`\`\`sh
sudo airbotz ip remove 198.51.100.25 temporary
sudo airbotz ip remove 198.51.100.25 permanent
\`\`\`

El tipo debe coincidir con la clase de entrada que quieres retirar. No asumas que una entrada que no aparece en la lista de AirBotz es propiedad de AirBotz; no limpies manualmente tablas PF compartidas sin revisar sus reglas y otros consumidores.

## 8. Inventario ARP / IPv4

Los comandos ARP consultan el inventario de dispositivos observados por AirBotz. Su utilidad depende de la visibilidad de tráfico en la interfaz monitorizada.

### Listar dispositivos

\`\`\`sh
airbotz arp devices list
airbotz arp devices list 20
\`\`\`

El segundo ejemplo comienza en el desplazamiento (offset) 20. El offset admitido por la CLI es 0–512.

### Filtrar inventario

\`\`\`sh
airbotz arp devices list-filtered
airbotz arp devices list-filtered 0 em0 - recent
airbotz arp devices list-filtered 0 - 02:00:5e:10:00:01 oldest
\`\`\`

Orden de argumentos:

\`\`\`text
list-filtered [offset] [interface|-] [mac|-] [recent|oldest]
\`\`\`

- \`offset\`: posición inicial de la página.
- \`interface\`: limita a una interfaz; \`-\` significa sin filtro.
- \`mac\`: limita a una MAC; \`-\` significa sin filtro.
- \`recent\` / \`oldest\`: orden temporal.

### Consultar un dispositivo

\`\`\`sh
airbotz arp devices show 192.0.2.20
airbotz arp devices risk 192.0.2.20
\`\`\`

- \`show\`: muestra el registro del dispositivo observado.
- \`risk\`: muestra el resumen/indicadores de riesgo que AirBotz ha asociado a esa dirección.

Una puntuación o etiqueta de riesgo es una señal de priorización, no una confirmación de ataque. Correlaciona IP, MAC, interfaz, hora y evidencia.

### Etiquetas locales

\`\`\`sh
airbotz arp devices labels
sudo airbotz arp devices label set em0 192.0.2.20 02:00:5e:10:00:01 impresora
sudo airbotz arp devices label remove em0 192.0.2.20 02:00:5e:10:00:01
\`\`\`

Las etiquetas ayudan a reconocer equipos conocidos. No convierten por sí solas una MAC/IP en una identidad autenticada. Verifica los datos antes de asignar etiquetas.

### Direcciones IPv4/MAC de confianza

\`\`\`sh
airbotz arp trusted list
sudo airbotz arp trusted add 192.0.2.1 02:00:5e:10:00:01
sudo airbotz arp trusted remove 192.0.2.1
\`\`\`

Añadir una asignación declara que esperas esa relación IP/MAC. Una discrepancia posterior puede ser una señal de suplantación, cambio legítimo de hardware o error de inventario. Verifica por un canal independiente antes de confiar o retirar una entrada.

### Confirmar o restablecer la identidad del gateway

\`\`\`sh
sudo airbotz arp gateway confirm 192.0.2.1 02:00:5e:10:00:01
sudo airbotz arp gateway reset 192.0.2.1 02:00:5e:10:00:01
\`\`\`

- \`confirm\`: confirma la pareja IPv4/MAC indicada como referencia del gateway.
- \`reset\`: restablece la referencia usando los valores que proporcionas.

No uses estos comandos para aceptar una alerta sin verificar primero la IP/MAC real del router por una fuente fiable. Un baseline de gateway incorrecto puede normalizar un equipo impostor.

## 9. Inventario IPv6 y routers de confianza

### Listar y filtrar dispositivos IPv6

\`\`\`sh
airbotz ipv6 devices list
airbotz ipv6 devices list 20
airbotz ipv6 devices list-filtered
airbotz ipv6 devices list-filtered 0 em0 - recent
\`\`\`

La forma filtrada usa el mismo orden de argumentos que el inventario ARP:

\`\`\`text
list-filtered [offset] [interface|-] [mac|-] [recent|oldest]
\`\`\`

### Consultar un dispositivo IPv6

\`\`\`sh
airbotz ipv6 devices show 2001:db8::20
airbotz ipv6 devices risk 2001:db8::20
\`\`\`

Las direcciones del ejemplo pertenecen al rango documental IPv6. Sustitúyelas por una dirección real observada en tu red.

### Routers IPv6 de confianza

\`\`\`sh
airbotz ipv6 routers trusted list
sudo airbotz ipv6 routers trusted add fe80::1 02:00:5e:10:00:02
sudo airbotz ipv6 routers trusted remove fe80::1
\`\`\`

El comando \`add\` registra una dirección IPv6 link-local y su MAC como router de confianza. La dirección link-local puede repetirse en interfaces distintas; confirma que estás configurando la interfaz y el router correctos mediante la configuración y evidencia del inventario.

Las alertas de Neighbor Discovery, Router Advertisement o SEND son observaciones de seguridad. No equivalen a prevención completa de ataques IPv6 ni modifican automáticamente rutas o cachés de vecinos.

## 10. Utilidad de firma Ed25519 de manifiestos

\`airbotz-integrity-sign\` es una herramienta independiente del daemon. Firma y verifica los bytes exactos de un manifiesto exportado. No activa la verificación automática dentro de \`SYS-INTEGRITY-001\`.

### Generar un par de claves

En un equipo de confianza, preferiblemente offline:

\`\`\`sh
./airbotz-integrity-sign keygen airbotz-integrity-private.pem airbotz-integrity-public.pem
\`\`\`

- La clave privada se crea con permisos \`0600\`.
- La clave pública se crea con permisos \`0644\`.
- Los ficheros de salida deben no existir previamente; la herramienta no los sobrescribe.
- Mantén la clave privada offline. No la copies al servidor monitorizado ni al repositorio.

### Firmar un manifiesto exportado

\`\`\`sh
./airbotz-integrity-sign sign system-baseline.db airbotz-integrity-private.pem system-baseline.db.sig
\`\`\`

El tercer argumento es el fichero de firma detached que se crea. Transfiere el manifiesto y la firma por un canal confiable.

### Verificar la firma

\`\`\`sh
./airbotz-integrity-sign verify system-baseline.db airbotz-integrity-public.pem system-baseline.db.sig
\`\`\`

Resultado válido esperado:

\`\`\`text
signature=valid algorithm=Ed25519
\`\`\`

Si el manifiesto, la firma o la clave no corresponden, la verificación debe fallar. Un resultado válido demuestra que esos bytes fueron firmados por la clave privada correspondiente; **no** demuestra que el contenido estuviera limpio cuando se firmó ni evita volver a usar un manifiesto antiguo correctamente firmado.

## 11. Interpretar alertas de red sin sobrerreaccionar

AirBotz puede clasificar patrones de tráfico compatibles con sondeos TCP/UDP, escaneos verticales/horizontales/distribuidos y ciertos patrones ARP/IPv6 cuando la captura y la detección correspondientes están habilitadas.

Interpretación prudente:

1. Identifica la interfaz y confirma que la captura estaba activa.
2. Comprueba hora, origen, destino, puertos/protocolo y repetición del patrón.
3. Contrasta con inventarios autorizados, monitorización, backups, descubrimiento de red y pruebas de vulnerabilidades planificadas.
4. Revisa si hubo pérdida de paquetes/captura; una captura incompleta puede distorsionar el resultado.
5. Conserva evidencia antes de cambiar reglas o bloquear direcciones.

Una clasificación compatible con un escaneo no identifica de forma fiable Nmap ni a una herramienta concreta. Los hallazgos de escaneo y ARP/IPv6 son actualmente observacionales/alert-only; no provocan bloqueo automático de escáneres.

## 12. Diagnóstico rápido

| Síntoma | Qué revisar |
|---|---|
| \`daemon unavailable\` o socket inaccesible | Servicio rc.d, proceso, \`socket_path\`, permisos del socket y configuración cargada. |
| \`Cannot read AirBotz configuration\` | Sintaxis, permisos y ruta del fichero indicado con \`-c\`. |
| Auditoría devuelve \`SKIP\` | Privilegios, aplicabilidad del control y precondiciones; SKIP no es PASS. |
| Auditoría devuelve \`WARN\` | Evidencia y recomendación del control; confirma si el cambio era esperado. |
| \`integrity verify\` devuelve código 10 | Investiga las rutas añadidas, eliminadas o modificadas; no actualices el baseline todavía. |
| Baseline no disponible o directorio inseguro | Propietario root, permisos restrictivos, \`storage_dir\` y existencia del manifiesto. |
| No aparecen observaciones de red | Captura habilitada, interfaces correctas, visibilidad L2/L3, filtros y contadores de pérdida. |
| Alertas ARP/IPv6 inesperadas | Verifica IP, MAC, interfaz, router legítimo, cambios de hardware y topología. |

## 13. Reglas operativas recomendadas

- Empieza por \`status\` y una auditoría de solo lectura.
- Guarda la salida de auditoría y de \`integrity verify\` antes de cambiar nada.
- No uses \`integrity update --confirm\` para hacer desaparecer un hallazgo sin investigarlo.
- No añadas un gateway, router o dispositivo a la lista de confianza basándote únicamente en la alerta que estás intentando resolver.
- Mantén la clave privada Ed25519 fuera del host monitorizado.
- No actives el bloqueo automático hasta validar umbrales, exclusiones, tablas PF y recuperación.
- Una alerta es evidencia para investigar, no prueba automática de compromiso.
