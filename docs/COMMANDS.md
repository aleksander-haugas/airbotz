# AirBotz — manual de comandos

> **Guía operativa:** empieza por las consultas de solo lectura. Las operaciones que cambian listas de confianza, direcciones PF, baseline, catálogos o estado del servicio están señaladas expresamente. No ejecutes una operación de cambio sin revisar primero su alcance.

## 0. Cómo utilizar esta guía

### Flujo recomendado para una primera revisión

1. Confirma que estás en el host FreeBSD correcto y que el binario corresponde a la revisión que has compilado.
2. Lee la configuración activa antes de iniciar el daemon:
   ```sh
   sudo sed -n '1,240p' /usr/local/etc/airbotz/airbotz.conf
   ```
3. Consulta el estado sin modificarlo:
   ```sh
   sudo service airbotz status
   sudo airbotz status
   ```
4. Ejecuta primero una auditoría general:
   ```sh
   sudo airbotz audit
   ```
5. Revisa las áreas por separado si necesitas más detalle:
   ```sh
   sudo airbotz audit --category system
   sudo airbotz audit --category accounts
   sudo airbotz audit --category ssh
   sudo airbotz audit --category network
   sudo airbotz audit --category vulnerability
   ```
6. Lee la evidencia y la recomendación de cada control antes de cambiar nada. Una advertencia no autoriza por sí misma una corrección automática.

### Clasificación de operaciones

| Grupo | Ejemplos | Efecto esperado |
|---|---|---|
| Consulta | `status`, `ip list`, `arp ... list/show/risk`, `ipv6 ... list/show/risk`, `trusted list` | Lee estado o inventario; no debería modificar la política del host. |
| Auditoría | `audit`, `audit --category`, `audit --check` | Ejecuta comprobaciones y guarda informes; los controles de host son de solo lectura. |
| Captura/inventario local | `vulnerability inventory`, `vulnerability correlate`, `integrity verify` | Lee datos locales y genera informes; no instala ni actualiza paquetes. |
| Descarga explícita | `audit refresh-vulnerabilities`, `audit refresh-kev`, `vulnerability refresh-epss` | Contacta fuentes externas y actualiza catálogos locales validados. |
| Cambio de confianza | `arp trusted add/remove`, `ipv6 routers trusted add/remove`, `arp gateway confirm/reset`, etiquetas | Modifica datos persistentes de inventario o confianza de AirBotz. No cambia la configuración de red del sistema. |
| Cambio de PF | `ip add/remove` | Modifica tablas PF gestionadas por AirBotz. Puede afectar al tráfico si las reglas PF del host utilizan esas tablas. |
| Cambio de baseline | `integrity init`, `integrity update --confirm` | Crea o sustituye la referencia de integridad. Solo después de revisar los cambios. |
| Ciclo de vida | `service airbotz start/stop/restart` | Inicia, detiene o reinicia el daemon. No es una operación de consulta. |

### Convenciones de sintaxis

- Los comandos `sudo airbotz ...` requieren privilegios root cuando así se indica en su sección.
- `<valor>` es un marcador: sustitúyelo por un valor real; no escribas los signos `<>`.
- `-` en los filtros significa «sin filtro» para ese campo.
- `offset` es un desplazamiento de paginación, no un número de página.
- Las direcciones `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` y `2001:db8::/32` son rangos reservados para documentación. No representan hosts reales.
- La opción global `-c <config>` va antes del subcomando.
- No hay subcomandos CLI `help` ni `version` implementados en esta revisión.


**Alcance:** este documento describe la CLI que implementan `src/main.c`, el protocolo de control de `src/core.c`, el archivo `config/airbotz.conf` y los objetivos del `Makefile` en la rama `rebuild/minimal-pf-ssh`.

No es una lista de comandos genéricos de FreeBSD ni una promesa de funciones futuras. Si un comando no aparece aquí, no debe darse por soportado por esta versión.

## 1. Antes de empezar

AirBotz está orientado a FreeBSD. En los ejemplos:

- `sudo airbotz` significa ejecutar el cliente con privilegios root.
- `<...>` representa un argumento que debes sustituir.
- Las direcciones IP y MAC de ejemplo pertenecen a rangos/documentación ficticios.
- Los comandos de control (`status`, `audit`, `ip`, `arp` e `ipv6`) usan el socket IPC y requieren que el daemon esté activo. `vulnerability inventory`, las tres actualizaciones explícitas de catálogos, `vulnerability correlate` e `integrity` se ejecutan localmente desde la CLI y no necesitan que el daemon esté activo; las operaciones que lo requieren exigen UID real y efectivo 0.

Rutas predeterminadas del código:

| Elemento | Valor |
|---|---|
| Configuración activa | `/usr/local/etc/airbotz/airbotz.conf` |
| Configuración de ejemplo instalada | `/usr/local/etc/airbotz/airbotz.conf.sample` |
| Socket IPC | `/var/run/airbotz.sock` |
| Log | `/var/log/airbotz.log` |
| Directorio persistente | `/var/db/airbotz` |
| Log SSH | `/var/log/auth.log` |
| PID del servicio | `/var/run/airbotz.pid` |

### Atención: configuración de ejemplo y bloqueo

El archivo versionado `config/airbotz.conf` contiene explícitamente:

```ini
enable_pf=true
automatic_blocking=true
network_capture_enabled=false
network_scan_detection_enabled=false
```

Por tanto, **no copies el sample y lo actives sin revisarlo**. Esa configuración de ejemplo habilita PF y el bloqueo automático SSH, aunque la captura de red y la detección de escaneos estén deshabilitadas. En cambio, si se omiten las opciones booleanas, el parser inicializa PF, bloqueo automático, captura y monitor de gateway como desactivados. Comprueba el archivo activo antes de arrancar el servicio.

La instalación del Makefile coloca el archivo como `airbotz.conf.sample`; no crea ni sobrescribe el archivo activo `airbotz.conf`.

### ¿Qué comandos necesitan que AirBotz esté ejecutándose?

| Comando | ¿Necesita daemon? | Privilegios / efecto |
|---|---|---|
| `status`, `audit`, `audit --category`, `audit --check`, `audit cancel` | Sí | IPC local; auditoría de host de solo lectura y persistencia del informe. |
| `ip list`, `arp`, `ipv6` | Sí | IPC; las variantes `list/show/risk` consultan. `add/remove/set/reset/confirm` modifican datos gestionados por AirBotz. |
| `vulnerability inventory` | No | Root; captura una instantánea local de `pkg query`. |
| `audit refresh-vulnerabilities` / `audit refresh-kev` | No | Root; actualizan explícitamente catálogos externos/locales. |
| `vulnerability refresh-epss` | No | Root; descarga y valida el catálogo EPSS. |
| `vulnerability correlate` | No | Root; correlación local de inventario y VuXML/KEV/EPSS disponibles. |
| `integrity init/verify/update` | No | Root; lee o cambia el baseline local. |
| `airbotz` sin subcomando | No hay cliente IPC | Inicia el proceso daemon en primer plano; normalmente lo gestiona rc.d. |

Las operaciones locales siguen leyendo la configuración indicada por `-c`. Si la configuración no puede cargarse, el comando puede rechazar la operación; no asumas que omitir el daemon equivale a omitir la validación de configuración.

## 2. Compilar, probar e instalar

Desde el repositorio:

```sh
cd ~/Projects/airbotz
make
make test
```

- La compilación incremental conserva los objetos y ejecutables existentes. No necesitas limpiar el árbol para una compilación normal; evita `make clean` si no existe una razón concreta, porque elimina también binarios de pruebas.
- `make`: compila `airbotz` y `airbotz-integrity-sign`.
- `make test`: compila y ejecuta las pruebas incluidas en el objetivo `test`, además de los objetivos `test-integrity-sign`, `test-rcd` y `test-install`. Incluye los tests de actividad GUI y, por ello, requiere Qt 6 Core aunque no construye el dashboard.

Objetivos adicionales definidos en el Makefile:

```sh
make test-ssh-log-audit
make fuzz-ssh
make bench-ssh-detection
make eval-ssh-detection
make test-pf-live
```

- `test-ssh-log-audit`: auditoría offline del parser de logs SSH.
- `fuzz-ssh`: requiere un compilador Clang con libFuzzer; ejecuta el corpus de fuzzing durante un máximo configurado de 60 segundos.
- `bench-ssh-detection`: benchmark de detección SSH.
- `eval-ssh-detection`: evaluación de escenarios sintéticos etiquetados; no es una prueba de calidad de producción.
- `test-pf-live`: compila la prueba PF en vivo e indica ejecutarla manualmente como root; no forma parte del objetivo `test`.

El catálogo completo, la separación entre pruebas ordinarias y optativas y sus limitaciones están en [TESTING.md](TESTING.md). Algunas pruebas de integración pueden necesitar root y mostrar `SKIP` si se ejecutan sin privilegios. **SKIP no significa PASS.** Consulta el resultado de cada prueba y ejecuta aparte las pruebas privilegiadas pertinentes.

Instalar después de compilar y probar:

```sh
sudo make install
```

El objetivo instala los dos ejecutables, el sample de configuración y el script rc.d. No habilita el servicio en `/etc/rc.conf` ni crea el archivo de configuración activo.

## 3. Preparar y administrar el servicio

Después de revisar el sample, crea el archivo activo solo si aún no existe:

```sh
sudo cp /usr/local/etc/airbotz/airbotz.conf.sample \
  /usr/local/etc/airbotz/airbotz.conf
sudo vi /usr/local/etc/airbotz/airbotz.conf
```

Antes de arrancar, revisa especialmente `enable_pf` y `automatic_blocking`. No asumas que el sample es una configuración conservadora: sus valores actuales son `true`.

El script rc.d define `airbotz_enable=NO` como valor predeterminado. Para habilitar el arranque automático, configura conscientemente `airbotz_enable="YES"` en `/etc/rc.conf`.

Comandos FreeBSD:

```sh
sudo service airbotz start
sudo service airbotz status
sudo service airbotz restart
sudo service airbotz stop
```

- `start`: valida las rutas del ejecutable, configuración y PID; después lanza el daemon.
- `status`: consulta el estado gestionado por rc.subr.
- `restart`: reinicia el proceso.
- `stop`: solicita detener el proceso asociado al PID file.

Para comprobar el estado interno y las métricas del daemon usa también `sudo airbotz status`.

## 4. Sintaxis de la CLI

El código implementa estas formas:

```text
airbotz [-c <config>]
airbotz [-c <config>] status
airbotz [-c <config>] audit
airbotz [-c <config>] audit --category <name>
airbotz [-c <config>] audit --check <check-id>
airbotz [-c <config>] audit refresh-vulnerabilities
airbotz [-c <config>] audit refresh-kev
airbotz [-c <config>] vulnerability inventory
airbotz [-c <config>] vulnerability refresh-epss
airbotz [-c <config>] integrity init
airbotz [-c <config>] integrity verify
airbotz [-c <config>] vulnerability correlate
airbotz [-c <config>] audit cancel
airbotz [-c <config>] ip list
airbotz [-c <config>] ip add <address> permanent
airbotz [-c <config>] ip add <address> temporary <seconds>
airbotz [-c <config>] ip remove <address> permanent|temporary
airbotz [-c <config>] arp devices list [offset]
airbotz [-c <config>] arp devices list-filtered [offset] [interface|-] [mac|-] [recent|oldest]
airbotz [-c <config>] arp devices show <ipv4>
airbotz [-c <config>] arp devices show-mac <mac> [offset]
airbotz [-c <config>] arp devices risk <ipv4>
airbotz [-c <config>] arp devices labels
airbotz [-c <config>] arp devices label set <interface> <ipv4> <mac> <label>
airbotz [-c <config>] arp devices label remove <interface> <ipv4> <mac>
airbotz [-c <config>] arp trusted list
airbotz [-c <config>] arp trusted add <ipv4> <mac>
airbotz [-c <config>] arp trusted remove <ipv4>
airbotz [-c <config>] arp gateway confirm <ipv4> <mac>
airbotz [-c <config>] arp gateway reset <ipv4> <mac>
airbotz [-c <config>] ipv6 devices list [offset]
airbotz [-c <config>] ipv6 devices list-filtered [offset] [interface|-] [mac|-] [recent|oldest]
airbotz [-c <config>] ipv6 devices show <ipv6>
airbotz [-c <config>] ipv6 devices risk <ipv6>
airbotz [-c <config>] ipv6 routers trusted list
airbotz [-c <config>] ipv6 routers trusted add <link-local-ipv6> <mac>
airbotz [-c <config>] ipv6 routers trusted remove <link-local-ipv6>
```

La opción `-c` debe ir antes del comando. `integrity` y las operaciones `vulnerability` locales se ejecutan directamente y no necesitan el daemon. `status`, `audit`, `ip`, `arp` e `ipv6` utilizan IPC y requieren el socket y el daemon:

```sh
sudo airbotz -c /ruta/airbotz.conf status
sudo airbotz -c /ruta/airbotz.conf audit
sudo airbotz -c /ruta/airbotz.conf integrity verify
```

No se implementa una orden `help` ni una orden `version` en la CLI mostrada. Una sintaxis no reconocida imprime el uso y termina con código 2.

## 5. Estado del daemon

```sh
sudo airbotz status
```

Envía una petición de solo consulta al socket IPC y devuelve una respuesta de estado con información del daemon, PF, gestión de direcciones, SSH y captura de red.

El inventario `arp devices list` agrupa el histórico por MAC. `arp devices show-mac <mac>` muestra cada asociación IP/interfaz con primera y última observación, número de observaciones y contexto de red. `network_ssid_hex` es el SSID codificado en hexadecimal; `network_ipv4` y `network_prefix` identifican la subred local observada. `network_source=observed` indica que la asociación se obtuvo durante captura pasiva; `legacy_assumed` identifica registros antiguos atribuidos una sola vez al contexto de red configurado actual (se prefiere WLAN cuando está disponible) por confirmación del operador; `unknown` significa que no pudo determinarse.

La atribución histórica `legacy_assumed` no es una prueba retrospectiva de que cada dispositivo transmitiera en esa red; refleja la confirmación operativa del administrador. Las observaciones futuras actualizan la atribución a `observed`. No se envían solicitudes ARP, ICMP ni sondas de red.

En la sección de red, cuando está presente, presta atención a:

- Estado global de captura: `disabled`, `unavailable`, `degraded` o `active`.
- Estado por interfaz: interfaz, estado de enlace, descriptor de captura, paquetes, errores, reaperturas y antigüedad del último paquete.
- Contadores BPF: recibidos, descartados y porcentaje de drops cuando el kernel proporciona estadísticas válidas.
- Contadores de paquetes ARP, IPv4, IPv6, Neighbor Discovery, TCP y UDP.
- Paquetes malformados, truncados y errores de lectura.

Interpretación:

- `disabled`: la captura no está habilitada por configuración.
- `unavailable`: está configurada, pero no hay descriptor de captura activo.
- `degraded`: hay interfaces configuradas que no están todas activas.
- `active`: todas las interfaces configuradas tienen captura activa en ese momento.

Una captura `active` no garantiza visibilidad de todo el tráfico de la red. En redes con switches, AirBotz solo observa el tráfico que llega a la interfaz monitorizada. Un contador de drops distinto de cero indica pérdida de paquetes en BPF; la detección puede quedar incompleta.

Si el cliente responde que el daemon no está disponible, revisa `service airbotz status`, la configuración cargada, el socket y sus permisos.

## 6. Inventario local de paquetes (Vulnerability Intelligence)

```sh
sudo airbotz vulnerability inventory
```

Genera una instantánea independiente del inventario de paquetes instalados. Ejecuta exclusivamente:

```text
pkg query -a '%n|%v|%o'
```

La consulta lee la base local de paquetes: no contacta repositorios, no refresca VuXML, no descarga KEV/EPSS y no instala, actualiza ni modifica paquetes. Requiere UID real y efectivo 0.

El resultado se valida y publica atómicamente en:

```text
<storage_dir>/package-inventory.db
```

Incluye nombre, versión y origen de cada paquete, además de versión de formato, fecha de captura y número de registros. El fichero se crea con permisos root-only. Si la consulta falla, excede 60 segundos/8 MiB o produce registros inválidos/incompletos, AirBotz conserva la instantánea anterior y devuelve error; no publica un inventario parcial.

Esta orden no ejecuta auditorías ni necesita que el daemon esté activo. Es la base local para correlacionar después paquetes con VuXML/CVE y, en capas separadas, KEV y EPSS. Las actualizaciones de esos catálogos siguen siendo acciones explícitas independientes.

### Actualización explícita del catálogo EPSS

```sh
sudo airbotz vulnerability refresh-epss
```

Esta operación es independiente y requiere UID real y efectivo 0. Descarga
el archivo bulk oficial EPSS comprimido, lo descomprime con la utilidad base
`/usr/bin/gzip` y valida el catálogo CSV completo (fecha, estructura, CVE,
puntuación y percentil de cada fila). El catálogo se publica como
`/var/db/airbotz/epss.csv` mediante reemplazo atómico. Si la descarga,
descompresión o validación falla, conserva el catálogo anterior.

La descarga tiene límites de tamaño y tiempo; no instala ni actualiza paquetes.
Ninguna auditoría ni `vulnerability correlate` realiza esta conexión de red
automáticamente. La correlación solo lee el CSV local y muestra EPSS como
`score`, `percentile` y `date`; la ausencia de un CVE en el catálogo se
distingue de un catálogo no disponible.

### Correlación local de paquetes con VuXML/CVE

```sh
sudo airbotz vulnerability correlate
```

Esta operación requiere root y utiliza únicamente la instantánea local
`<storage_dir>/package-inventory.db` y la base VuXML local
`/var/db/pkg/vuln.xml`. No realiza conexiones de red ni modifica paquetes,
catálogos o configuración. Para cada origen exacto de paquete evalúa todos
los límites de versión de VuXML mediante `pkg version -t`, usando la
semántica nativa de versiones de FreeBSD.

La salida distingue:

- `AFFECTED`: paquete instalado cuyo origen (o nombre de paquete en
  avisos VuXML antiguos) coincide y cuya versión satisface todos los límites
  del aviso. Cada línea muestra CVE, ID VuXML, paquete, versión, origen,
  rango exacto declarado, tema y un extracto descriptivo del aviso VuXML. El rango se conserva en formato
  `operador:versión;operador:versión`; `unbounded` indica que el aviso no
  declaró una restricción de versión. Las revisiones de versión FreeBSD,
  incluidas las comas, se preservan literalmente y se comparan con
  `pkg version -t`. También muestra `kev=listed|not_listed|unknown` si existe
  un catálogo CISA KEV local válido en `/var/db/airbotz/cisa-kev.json`. No
  descarga ni refresca ese catálogo: `unknown` significa que falta o no se
  pudo validar, nunca equivale a `not_listed`. `kev_match_records` cuenta las
  relaciones CVE/paquete marcadas en KEV dentro de la salida almacenada.
- Cada línea también muestra `epss`, `epss_percentile` y `epss_date` cuando
  existe un registro válido en `/var/db/airbotz/epss.csv`. `not_scored`
  significa que el catálogo local válido no contiene ese CVE; `unknown`
  indica que el catálogo no está disponible o no pudo validarse. Antes de usarlo, AirBotz valida el formato CSV oficial de FIRST EPSS, sus
  metadatos de modelo/fecha, la cabecera y todos los registros CVE, score y
  percentile. Un archivo parcial, malformado o con puntuaciones fuera de rango
  no se considera disponible.
  EPSS es una estimación de probabilidad de explotación durante los próximos
  30 días, no una probabilidad de compromiso del equipo. Esta correlación solo
  lee el archivo local y nunca lo descarga ni actualiza.
  `epss_match_records` cuenta relaciones CVE/paquete con puntuación EPSS
  disponible.
- `priority` clasifica cada relación de la salida con reglas
  transparentes: `known_exploited` si KEV confirma el CVE; en otro caso,
  `elevated` para EPSS >= 0.10, `moderate` para EPSS >= 0.01,
  `lower` para EPSS < 0.01, `not_scored` cuando un catálogo EPSS
  válido no contiene el CVE, y `unknown` cuando los datos no permiten
  clasificarlo. KEV tiene precedencia sobre EPSS. Los umbrales EPSS son bandas
  operativas orientativas de AirBotz, no categorías oficiales de FIRST ni
  sustituyen la severidad de VuXML. Los contadores `priority_*` del
  resumen cuentan relaciones CVE/paquete/aviso, no CVE únicos ni paquetes
  únicos. Una puntuación baja no elimina el hecho de que VuXML marque la
  versión instalada como afectada.
- El resumen también informa `unique_cves`, `unique_packages` y
  `unique_package_cves`: cantidades deduplicadas, separadas de `matches`,
  que conserva la procedencia por aviso/rango. Después de las líneas
  `AFFECTED`, `PACKAGE_SUMMARY` emite una línea por paquete/versión con
  CVE únicos afectados, CVE KEV, CVE con EPSS y la puntuación EPSS máxima.
  También identifica `top_cve`, `top_priority`, `top_kev`, `top_epss`,
  `top_vuxml` y `top_range`: el CVE de mayor prioridad según KEV y las
  bandas EPSS operativas, junto con un aviso VuXML y rango concretos que lo
  documentan. Si el mismo CVE aparece en varios avisos/rangos, el resumen
  conserva una de esas procedencias; las líneas `AFFECTED` siguen siendo la
  referencia completa y no se fusionan rangos. Estos agregados no significan
  que el paquete esté explotado ni que el equipo esté comprometido.
  Cuando la correlación termina sin datos incompletos o truncados, publica
  atómicamente el informe local en
  `<storage_dir>/vulnerability-report.db`, con marca temporal `generated_at`.
  La dashboard lo consulta mediante `VULN_PAGE` en el socket IPC restringido;
  el daemon solo lee archivos locales validados. Abrir la GUI no ejecuta la
  correlación, `pkg`, ni conexiones de red. Regenera el informe explícitamente
  con esta orden para actualizar los datos mostrados.
- `out_of_range`: coincidencia de origen cuya versión queda fuera del rango.
- `unknown`: no se pudo evaluar un rango o comparación; nunca se interpreta
  como afectado ni como limpio.
- `input_incomplete` / `output_truncated`: indican que no puede garantizarse
  que la correlación esté completa.

Códigos de salida: `0` correlación completa sin paquetes afectados;
`10` uno o más avisos afectan a paquetes instalados; `12` falta información,
hay errores de comparación o la correlación es incompleta. Si se actualizan
paquetes, vuelve a generar el inventario antes de correlacionar. La operación
no reemplaza `pkg audit`: presenta la relación explícita paquete/origen/
versión/VuXML/CVE para su revisión.

## 7. Auditoría del host

### Auditoría completa

```sh
sudo airbotz audit
```

La auditoría completa del host excluye deliberadamente la inteligencia de vulnerabilidades para mantener su ejecución ligera. Los controles de paquetes/CVE se ejecutan por separado:

```sh
sudo airbotz audit --category vulnerability
```

### Filtrar por categoría

Las categorías registradas en esta rama son exactamente:

- `system`
- `vulnerability` (inteligencia de vulnerabilidades: paquetes, CVE y KEV)
- `accounts`
- `ssh`
- `network`

Ejemplos:

```sh
sudo airbotz audit --category system
sudo airbotz audit --category vulnerability
sudo airbotz audit --category accounts
sudo airbotz audit --category ssh
```

### Ejecutar un control concreto

```sh
sudo airbotz audit --check SYS-INTEGRITY-001
sudo airbotz audit --check AUTH-SSH-001
sudo airbotz audit --check SYS-SERVICES-001
sudo airbotz audit --check SYS-AUDIT-001
sudo airbotz audit --check SYS-AUDIT-002
sudo airbotz audit --category vulnerability
sudo airbotz audit --check SYS-PKG-002
sudo airbotz audit --check SYS-PKG-003
sudo airbotz audit refresh-vulnerabilities
sudo airbotz audit refresh-kev
sudo airbotz audit --check NET-PF-001
```

El identificador debe estar registrado en el catálogo compilado. Algunos controles actuales:

| ID | Categoría | Qué inventaría o comprueba |
|---|---|---|
| `SYS-PLATFORM-001` | system | SO, release y arquitectura |
| `AUTH-ACCOUNTS-001..011` | accounts | UID duplicados, UID 0, grupos privilegiados, shells, metadatos de cuentas y políticas de login |
| `AUTH-SSH-001..006` | ssh | Política efectiva de OpenSSH, permisos, authorized_keys, algoritmos, restricciones de acceso e integración PAM |
| `SYS-KERNEL-001..013` | system | Securelevel, sysctls, mitigaciones, entropía, límites, forwarding, políticas TCP/ICMP y módulos cargados |
| `SYS-BOOT-001..004` | system | Metadatos de configuración de arranque/sysctl y políticas de login root en terminales |
| `SYS-STORAGE-001..005` | system | Montajes, flags, separación de rutas, capacidad y swap |
| `SYS-FILES-001..012` | system | Metadatos de directorios/archivos críticos, SUID/SGID, flags, ACL, symlinks, hardlinks, claves SSH, IPC, instalación y log de AirBotz |
| `SYS-PKG-001` | system | Integridad de checksums de paquetes instalados |
| `SYS-PKG-002` | vulnerability | Avisos y CVE conocidos para paquetes instalados según la base local de FreeBSD |
| `SYS-PKG-003` | vulnerability | Coincidencia de CVE de paquetes instalados con el catálogo CISA KEV de vulnerabilidades explotadas conocidas |
| `SYS-INTEGRITY-001` | system | Verificación del baseline local |
| `SYS-SERVICES-001` | system | Inventario agregado de scripts rc instalados/habilitados y sockets en escucha (FreeBSD; no infiere estado general de ejecución) |
| `SYS-AUDIT-001` | system | Configuración BSM, condición del kernel y metadatos convencionales |
| `SYS-AUDIT-002` | system | Proceso `auditd` y metadatos agregados de trails convencionales; no lee su contenido ni inspecciona rutas personalizadas |
| `NET-PF-001` | network | Estado runtime de PF, inventario de reglas/tablas, contadores y patrones que requieren revisión; solo lectura, no evalúa toda la semántica de orden de reglas ni demuestra eficacia del filtrado |

Los rangos anteriores son familias de identificadores, no comandos de rango: para ejecutar un control hay que indicar un ID exacto existente.

### Vulnerabilidades de paquetes

**Catálogo CISA Known Exploited Vulnerabilities (KEV)**

`SYS-PKG-003` compara la muestra de CVE de `SYS-PKG-002` con los valores `cveID` del JSON local. Si la muestra de CVE de paquetes está truncada o el catálogo tiene más de 30 días, el resultado no se presenta como una comprobación completa. Una coincidencia KEV no demuestra compromiso del equipo ni accesibilidad del componente.

La descarga del catálogo CISA es una operación explícita e independiente de la auditoría:

```sh
sudo airbotz audit refresh-kev
```

El comando obtiene el JSON oficial desde CISA y lo publica atómicamente como
`/var/db/airbotz/cisa-kev.json`, después de validar el directorio, el ejecutable
`fetch`, el tamaño y la estructura básica del documento. No ejecuta exploits ni
actualiza paquetes. La auditoría normal no realiza conexiones para refrescar KEV.
El control `SYS-PKG-003` utiliza este catálogo local para comparar los CVE
detectados en los paquetes instalados. La descarga no ejecuta exploits ni
demuestra que el host esté comprometido.

Cuando hay coincidencias, el control conserva una muestra limitada de hasta 24
avisos con los campos que publica CISA: fecha de incorporación (dateAdded),
fecha límite (dueDate), proveedor (vendorProject), producto, nombre de la
vulnerabilidad, acción requerida y descripción. También intenta relacionar cada
CVE con los paquetes de la salida local de pkg audit. La GUI presenta estos
datos en el detalle del control. kev_details_truncated=1 indica que no se
conservaron todos los avisos coincidentes; package_association_incomplete=1
indica que la salida de pkg audit no permite garantizar todas las asociaciones
paquete/CVE. Una asociación no resuelta se muestra como desconocida, nunca se
infiere por similitud de nombres.

`SYS-PKG-002` ejecuta `pkg audit` contra la base local ya descargada. La auditoría normal no inicia conexiones de red para actualizar esa base. Informa el número de paquetes afectados, el total de referencias CVE (incluidas repeticiones) y el número de identificadores CVE únicos. Retiene una muestra de hasta 512 identificadores CVE únicos y hasta 32 nombres de paquetes dentro de límites fijos; `cve_samples_truncated=1` indica que la muestra excedió su capacidad, `package_samples_truncated=1` que se superó el límite de paquetes y `output_truncated=1` que la salida original superó los 256 KiB. La asociación paquete/CVE dispone de un búfer independiente ampliado para evitar que la lista global de CVE consuma casi todo el espacio de evidencia. La lista se muestra en el detalle de Auditoría y no debe considerarse completa si cualquiera de esas marcas está activa. Además, `package_advisories` conserva registros con el formato `paquete@CVE1,CVE2@URL_VuXML|...` para mantener la asociación original entre el encabezado vulnerable, sus CVE y la referencia VuXML. `package_advisories_truncated=1` indica que no se pudo conservar toda esa relación. La GUI agrupa los avisos en una fila por paquete; al seleccionarlo, muestra los CVE y las referencias VuXML asociadas y permite abrir cada aviso cuando `pkg audit` proporcionó una URL. La ausencia de URL se muestra como dato no disponible; no se construye ni se adivina.

La actualización es una acción explícita y separada:

```sh
sudo airbotz audit refresh-vulnerabilities
sudo airbotz audit --check SYS-PKG-002
```

El primer comando ejecuta `pkg audit -F` mediante el binario validado de FreeBSD. Requiere root y conectividad hacia las fuentes configuradas. No instala ni actualiza paquetes; solo actualiza la base de avisos y muestra el resultado del gestor de paquetes. El segundo comando vuelve a evaluar los paquetes instalados usando esa base local.

`SYS-PKG-001` sigue siendo independiente: verifica checksums y archivos esperados, no vulnerabilidades conocidas.

### Cancelar una auditoría

```sh
sudo airbotz audit cancel
```

Solicita cancelar el trabajo de auditoría activo. Si no hay un trabajo activo, la respuesta indicará esa situación. No equivale a detener el daemon.

### Cómo interpretar cada registro

Los resultados incluyen campos como:

- `schema`: versión del esquema del registro.
- `check`: identificador del control.
- `category`: categoría.
- `status`: resultado.
- `severity`: severidad.
- `summary`: resumen de la comprobación.
- `evidence`: evidencia recogida.
- `recommendation`: recomendación.
- `source`: fuente consultada.
- `required_privilege`: privilegio requerido.
- `execution_context`: contexto de ejecución.
- `duration_ms`: duración.

Estados definidos por el motor:

| Estado | Interpretación |
|---|---|
| `PASS` | El control se ejecutó y su criterio se cumplió. |
| `WARN` | El control detectó una condición que requiere revisión. |
| `FAIL` | El criterio del control no se cumplió. |
| `ERROR` | Error al ejecutar o evaluar el control. |
| `SKIP` | No se ejecutó o no era aplicable. |
| `INFO` | Inventario o información contextual, no necesariamente un hallazgo. |

Severidades definidas: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`.

No interpretes `SKIP` como `PASS`. Un `WARN` o `FAIL` tampoco demuestra por sí solo que exista un atacante: examina la evidencia y el contexto del equipo.

### Códigos de salida de auditoría

La CLI interpreta el informe recibido así:

| Código | Significado |
|---:|---|
| `0` | No se encontraron estados WARN/FAIL/ERROR en el informe procesado. |
| `2` | Sintaxis incorrecta, categoría no soportada o selección sin controles. |
| `10` | Existe al menos un `WARN` o `warning/degraded`. |
| `11` | Existe al menos un `FAIL` o estado `error` en minúsculas. |
| `12` | Respuesta no válida, estado `ERROR`, error de comunicación o espera agotada. |

El cliente espera el resultado consultando el estado del worker. Su límite de espera es 120 segundos; si se supera, imprime un error de espera. Eso no demuestra que el worker haya terminado: consulta de nuevo el estado del trabajo/daemon y revisa el log.

## 8. Baseline de integridad

La CLI implementa tres operaciones locales:

```sh
sudo airbotz integrity init
sudo airbotz integrity verify
sudo airbotz integrity update --confirm
```

Requisitos: UID real y efectivo root, configuración legible, directorio `storage_dir` existente, propiedad de root y sin permisos de grupo/otros. El archivo utilizado se llama `system-baseline.db`; con el directorio predeterminado queda en:

```text
/var/db/airbotz/system-baseline.db
```

El perfil de esta versión contiene estas raíces:

```text
/etc
/boot
/boot/efi
/bin
/sbin
/lib
/libexec
/usr/bin
/usr/sbin
/usr/lib
/usr/libexec
/usr/local/bin
/usr/local/sbin
/usr/local/etc
/usr/local/lib
/usr/local/libexec
```

No es un escaneo de todo el sistema de archivos. Por ejemplo, no incluye de forma general `/home`, `/root`, `/var` ni todo `/usr/local`.

### Inicializar: `integrity init`

```sh
sudo airbotz integrity init
```

Crea el baseline inicial. La inicialización no sobrescribe un baseline ya existente. Debe realizarse solo después de comprobar que el sistema está en un estado conocido y confiable.

Salida de forma:

```text
integrity=init entries=... regular_files=... directories=... symlinks=... other=... bytes_hashed=... missing_optional_roots=...
```

### Verificar: `integrity verify`

```sh
sudo airbotz integrity verify
```

Compara el estado actual con el baseline y no lo modifica.

Salida de forma:

```text
integrity=verified entries=... unchanged=... added=... removed=... modified=... missing_optional_roots=... bytes_hashed=...
```

- `unchanged`: entradas sin diferencias.
- `added`: entradas actuales ausentes del baseline.
- `removed`: entradas del baseline que ya no están.
- `modified`: entradas con diferencias de contenido o metadatos cubiertos por el manifiesto.
- `change=added|removed|modified path=...`: ruta de una diferencia.
- `changes_truncated`: quedan cambios sin mostrar en la salida; revisa el contador total.

Código de salida de `verify`:

- `0`: sin diferencias.
- `10`: se detectaron altas, bajas o modificaciones.
- `1`: error operativo, de permisos, lectura, manifiesto o registro de auditoría.
- `2`: uso incorrecto.

Un cambio no equivale automáticamente a malware. Puede deberse a una actualización legítima, instalación de software, cambio administrativo o alteración no autorizada. Identifica la causa antes de actuar.

### Actualizar: `integrity update --confirm`

```sh
sudo airbotz integrity update --confirm
```

Reemplaza deliberadamente el baseline por el estado actual. La CLI exige el argumento literal `--confirm` y registra la solicitud de forma durable antes de modificar el baseline. Si no puede registrar el evento, rechaza la operación.

**No uses update para borrar una alerta.** Primero verifica y revisa las rutas cambiadas; actualiza solo después de aprobar los cambios y confirmar que el host es confiable. Después de actualizar, vuelve a ejecutar `verify`.

El baseline local no es una instantánea atómica ni protege frente a un atacante privilegiado que pueda alterar el sistema y el propio manifiesto. La firma Ed25519 puede exigirse en `SYS-INTEGRITY-001` mediante `integrity_signature_required=true` e `integrity_public_key=/ruta/absoluta/clave-publica.pem`. El daemon verifica `system-baseline.db.sig` antes de comparar el baseline. La firma debe generarse fuera del daemon y copiarse al directorio `storage_dir` con propietario root y modo `0600`. Si está habilitada y falta/no valida, el control devuelve `ERROR`. La protección anti-rollback sigue pendiente.

## 9. Direcciones gestionadas por AirBotz / PF

Estos comandos requieren el daemon activo. Administran las listas persistentes/temporales de direcciones de AirBotz; no son comandos generales de administración PF.

### Listar

```sh
sudo airbotz ip list
```

Consulta las direcciones gestionadas. Compara el inventario con el estado PF que muestra `sudo airbotz status`; el daemon puede informar entradas ausentes o no gestionadas.

### Añadir una dirección permanente

```sh
sudo airbotz ip add 198.51.100.25 permanent
```

Registra la dirección como permanente en AirBotz y solicita su gestión mediante PF cuando PF está habilitado.

### Añadir una dirección temporal

```sh
sudo airbotz ip add 198.51.100.25 temporary 900
```

El argumento final expresa la duración en segundos; aquí son 900 segundos (15 minutos). El parser de la CLI pasa ese valor al daemon; el daemon valida la solicitud y gestiona la expiración.

### Eliminar

```sh
sudo airbotz ip remove 198.51.100.25 permanent
sudo airbotz ip remove 198.51.100.25 temporary
```

Indica el tipo correcto. No elimines manualmente entradas de tablas PF compartidas sin revisar si pertenecen a AirBotz u otro servicio.

## 10. Inventario ARP / IPv4

Los comandos siguientes consultan o modifican el inventario y los anclajes de confianza locales de AirBotz.

### Listar y paginar

```sh
sudo airbotz arp devices list
sudo airbotz arp devices list 20
```

El offset admitido por la CLI es de 0 a 512.

### Filtrar

```sh
sudo airbotz arp devices list-filtered
sudo airbotz arp devices list-filtered 0 em0 - recent
sudo airbotz arp devices list-filtered 0 - 02:00:5e:10:00:01 oldest
```

Sintaxis exacta:

```text
list-filtered [offset] [interface|-] [mac|-] [recent|oldest]
```

El offset es opcional; también puede omitirse y comenzar directamente por el nombre de interfaz. Usa `-` para no aplicar un filtro. El orden admitido es `recent` o `oldest`. La MAC debe tener 17 caracteres.

### Mostrar un dispositivo y consultar su riesgo

```sh
sudo airbotz arp devices show 192.0.2.20
sudo airbotz arp devices risk 192.0.2.20
```

- `show`: muestra el registro del IPv4 consultado.
- `risk`: muestra los indicadores y el resumen de riesgo almacenados para ese IPv4.

El riesgo es una señal de priorización basada en observaciones; no es una identidad verificada ni prueba concluyente de ataque.

### Etiquetas

```sh
sudo airbotz arp devices labels
sudo airbotz arp devices label set em0 192.0.2.20 02:00:5e:10:00:01 impresora
sudo airbotz arp devices label remove em0 192.0.2.20 02:00:5e:10:00:01
```

La etiqueta se asocia a la interfaz, IPv4 y MAC indicadas. Úsala como anotación administrativa; no como mecanismo de autenticación.

### Asignaciones IPv4/MAC de confianza

```sh
sudo airbotz arp trusted list
sudo airbotz arp trusted add 192.0.2.1 02:00:5e:10:00:01
sudo airbotz arp trusted remove 192.0.2.1
```

- `list`: consulta las asignaciones de confianza.
- `add`: añade la pareja IPv4/MAC.
- `remove`: elimina la asignación para el IPv4.

Una discrepancia puede indicar spoofing, pero también cambios legítimos de hardware o configuración. Verifica la pareja por un canal independiente antes de añadirla como confiable.

### Gateway IPv4

```sh
sudo airbotz arp gateway confirm 192.0.2.1 02:00:5e:10:00:01
sudo airbotz arp gateway reset 192.0.2.1 02:00:5e:10:00:01
```

Ambas órdenes envían al daemon la dirección IPv4 y la MAC indicadas: `confirm` confirma la identidad observada y `reset` restablece el estado de referencia con los valores proporcionados. No las uses para aceptar una alerta sin verificar previamente el gateway real.

## 11. Inventario IPv6 y routers de confianza

### Listar y paginar

```sh
sudo airbotz ipv6 devices list
sudo airbotz ipv6 devices list 20
```

El offset admitido es de 0 a 512.

### Filtrar

```sh
sudo airbotz ipv6 devices list-filtered
sudo airbotz ipv6 devices list-filtered 0 em0 - recent
```

Sintaxis:

```text
list-filtered [offset] [interface|-] [mac|-] [recent|oldest]
```

Tiene las mismas reglas de offset, interfaz, MAC y orden que el inventario ARP.

### Mostrar y consultar riesgo

```sh
sudo airbotz ipv6 devices show 2001:db8::20
sudo airbotz ipv6 devices risk 2001:db8::20
```

Las direcciones `2001:db8::/32` son de documentación; reemplázalas por una dirección observada en tu red.

### Routers IPv6 de confianza

```sh
sudo airbotz ipv6 routers trusted list
sudo airbotz ipv6 routers trusted add fe80::1 02:00:5e:10:00:02
sudo airbotz ipv6 routers trusted remove fe80::1
```

- `list`: muestra los routers de confianza configurados/gestionados.
- `add`: añade la dirección link-local IPv6 y la MAC.
- `remove`: elimina el router por su dirección IPv6 link-local.

Las direcciones link-local pueden repetirse en interfaces distintas. Confirma la interfaz y el dispositivo correcto antes de modificar la confianza.

## 12. Utilidad Ed25519 para manifiestos exportados

El ejecutable `airbotz-integrity-sign` es independiente del daemon. Su sintaxis implementada es:

```text
airbotz-integrity-sign keygen <private.pem> <public.pem>
airbotz-integrity-sign sign <manifest.db> <private.pem> <signature.bin>
airbotz-integrity-sign verify <manifest.db> <public.pem> <signature.bin>
```

### Crear claves

En un equipo de confianza, preferiblemente offline:

```sh
airbotz-integrity-sign keygen airbotz-private.pem airbotz-public.pem
```

La clave privada se crea con modo `0600`, la pública con modo `0644`. Los ficheros de salida no deben existir: la herramienta no los sobrescribe. Mantén la clave privada fuera del servidor monitorizado y fuera de Git.

### Firmar una copia exportada

Copia el manifiesto desde el directorio protegido por un procedimiento administrativo confiable y firma esa copia en el equipo offline:

```sh
airbotz-integrity-sign sign system-baseline.db airbotz-private.pem system-baseline.db.sig
```

Salida de éxito:

```text
signature=created algorithm=Ed25519
```

### Verificar

```sh
airbotz-integrity-sign verify system-baseline.db airbotz-public.pem system-baseline.db.sig
```

Salida válida:

```text
signature=valid algorithm=Ed25519
```

Una firma incorrecta o un manifiesto alterado produce `signature=INVALID algorithm=Ed25519` y código distinto de cero. Códigos: `0` éxito, `1` error/firma inválida y `2` uso incorrecto.

La utilidad rechaza entradas que sean symlinks, requiere ficheros regulares, limita el tamaño de las entradas a 128 MiB y exige que la clave privada no tenga permisos de grupo/otros. Los ficheros de salida se crean en exclusiva.

**Límite importante:** una firma válida demuestra que esos bytes fueron firmados por la clave privada correspondiente. No demuestra que el baseline estuviera limpio al firmarlo y no impide restaurar un manifiesto antiguo correctamente firmado. Cuando `integrity_signature_required=true`, `SYS-INTEGRITY-001` verifica `system-baseline.db.sig` antes de comparar el manifiesto. La protección anti-rollback aún no está implementada; un manifiesto antiguo firmado puede seguir siendo aceptado.

## 13. Opciones de configuración reconocidas

La fuente de verdad es `config/airbotz.conf` junto con el parser `src/config.c`. Las claves principales reconocidas incluyen:

- Rutas y servicio: `ssh_log`, `log_file`, `storage_dir`, `socket_path`, `poll_interval`.
- PF y bloqueo SSH: `enable_pf`, `automatic_blocking`, `pf_temp_table`, `pf_perm_table`, `ssh_block_threshold`, `ssh_block_window_seconds`, `ssh_block_temp_seconds`, `ssh_block_temp_level2_seconds`, `ssh_block_temp_level3_seconds`, `ssh_block_promotion_window_seconds`, `ssh_block_permanent_after`, `ssh_block_exempt_addresses`.
- Correlación SSH: `ssh_detection_window_seconds`, `ssh_bruteforce_window_seconds`, `ssh_spray_window_seconds`, `ssh_distributed_bruteforce_window_seconds`, `ssh_distributed_spray_window_seconds`, `ssh_invalid_account_window_seconds`, `ssh_success_after_failures_window_seconds`, y sus opciones `*_threshold`, `*_account_threshold`, `*_source_threshold`, `*_per_account_max` y `*_per_source_max` definidas en el sample.
- Captura y red: `network_capture_enabled`, `network_interfaces`, `network_capture_buffer_bytes`, `network_scan_detection_enabled`, `network_scan_window_seconds`, `network_scan_unique_ports_threshold`, `network_scan_unique_hosts_threshold`, `network_scan_unique_sources_threshold`, `network_slow_scan_window_seconds`, `network_slow_scan_unique_ports_threshold`, `network_device_active_seconds`, `network_risk_decay_half_life_seconds`.
- Integridad: `integrity_signature_required`, `integrity_public_key`.
- ARP/IPv6: `arp_gateway_monitor_enabled`, `arp_trusted_mappings`, `ipv6_trusted_routers`, `ipv6_send_trusted_keys`, `ipv6_send_trust_store`.

El parser rechaza claves desconocidas, claves repetidas, valores inválidos y configuraciones incoherentes. No inventes nombres de opciones: consulta el sample de la misma revisión antes de editar. Los valores permitidos y límites numéricos se validan en `src/config.c`.

## 14. Patrones que puede observar el sniffer

AirBotz utiliza captura pasiva mediante BPF: escucha el tráfico que atraviesa las interfaces configuradas y analiza las tramas recibidas. **No genera paquetes para explorar la red, no ejecuta Nmap ni realiza barridos activos.** Por tanto, solo puede observar actividad visible desde esas interfaces; el tráfico conmutado entre otros equipos puede no llegar a la interfaz monitorizada.

La captura requiere `network_capture_enabled=true` y una lista válida en `network_interfaces`. La correlación de patrones de exploración requiere además `network_scan_detection_enabled=true`.

### Patrones TCP

1. **SYN vertical (varios puertos de un mismo equipo):** un origen envía conexiones TCP con SYN a distintos puertos de un mismo destino dentro de la ventana configurada. Ejemplo: una secuencia de SYN desde `192.0.2.10` hacia `192.0.2.20` en los puertos 22, 80, 443, 445 y 3389. AirBotz lo clasifica como compatible con un barrido vertical; no afirma qué herramienta lo produjo.
2. **SYN horizontal IPv6 (un puerto en varios equipos):** un mismo origen envía SYN al mismo puerto de múltiples destinos IPv6. Ejemplo: varios destinos de una subred reciben SYN al puerto 22.
3. **SYN distribuido IPv6 (varios orígenes hacia un destino):** diferentes direcciones IPv6 de origen envían SYN al mismo destino y puerto dentro de la ventana. Puede ser compatible con una exploración distribuida; también puede tener explicaciones legítimas.
4. **Conexiones TCP completadas a varios puertos:** AirBotz correlaciona SYN, SYN/ACK y ACK para reconocer conexiones que completan el three-way handshake hacia varios puertos del mismo destino. Es una señal compatible con un escaneo TCP connect, no una identificación de herramienta.

### Descubrimiento de equipos

5. **Descubrimiento mediante ICMP Echo:** un origen envía solicitudes ping a varios destinos IPv4 dentro de la ventana configurada.
6. **Descubrimiento mediante SYN:** un origen prueba el mismo patrón SYN contra varios destinos IPv4.
7. **Descubrimiento mediante UDP:** un origen envía datagramas UDP a varios destinos IPv4. La respuesta ICMP de error que cita el paquete UDP original puede ayudar a interpretar el resultado; no se inspecciona el contenido de la aplicación.
8. **Barrido ARP (ARP who-has):** una misma MAC consulta por múltiples direcciones IPv4 de destino en la red local. Es compatible con descubrimiento de vecinos/equipos mediante ARP.

### Respuestas y señales relacionadas con servicios

9. **Respuestas TCP a sondas observadas:** SYN/ACK y RST correlacionados con el flujo inverso permiten registrar indicios de puerto abierto o cerrado. La interpretación se basa en la tupla de red y las banderas TCP; AirBotz no inspecciona el payload para identificar el servicio.
10. **Errores ICMP/ICMPv6 asociados a sondas UDP o TCP:** cuando el mensaje de error incluye la cabecera original suficiente, AirBotz correlaciona el destino y puerto consultados y registra la respuesta observada.

### Anomalías ARP e IPv6

11. **Cambio o conflicto de identidad ARP:** anuncios o respuestas que asocian una IP observada con una MAC distinta de la referencia conocida; incluye discrepancias de la IP/MAC del gateway cuando existe una referencia guardada.
12. **Respuestas ARP no solicitadas y cambios repetidos de MAC:** se registran como señales que pueden ser compatibles con suplantación o cambios de vecino. No constituyen por sí solas prueba de envenenamiento ARP.
13. **Conflictos de Neighbor Discovery y DAD en IPv6:** observaciones de varios equipos que reclaman una misma dirección IPv6, o respuestas/probes incompatibles durante la detección de direcciones duplicadas.
14. **Router Advertisements IPv6 inesperados:** anuncios de router y prefijos, incluidos indicadores de router no confiable o discrepancias entre la MAC Ethernet de origen y la dirección de capa de enlace anunciada.
15. **Mensajes ICMPv6 Redirect y cambios de vecinos:** AirBotz analiza los mensajes Neighbor Discovery relevantes y registra observaciones de destino, objetivo y direcciones de enlace para detectar incoherencias.
16. **SEND (Secure Neighbor Discovery):** analiza opciones CGA, RSA Signature, Timestamp, Nonce, Trust Anchor y Certificate; puede verificar firmas y correlacionar nonces/timestamps cuando dispone de las claves y confianza necesarias. También procesa el descubrimiento de cadenas de certificados SEND (CPS/CPA). La presencia de opciones SEND no significa automáticamente que el vecino esté autenticado: el estado de firma y confianza debe ser válido.

### Límites de interpretación

- Son **patrones compatibles**, no una atribución a Nmap, Masscan, ZMap u otra herramienta.
- Un umbral alcanzado genera una observación/alerta; no demuestra intención maliciosa. Inventarios, monitorización, servicios legítimos y cambios de red pueden producir patrones parecidos.
- Las detecciones dependen de la visibilidad de la interfaz, la ventana y los umbrales configurados, y de que BPF no pierda paquetes. Consulta en `status` los contadores de paquetes, truncados, errores y drops.
- Los hallazgos de escaneo y de seguridad ARP/IPv6 son de observación: **no bloquean automáticamente al origen**.
- La captura no equivale a un IDS/IPS de inspección profunda: no analiza de forma general el payload de aplicaciones ni sustituye a herramientas como Suricata o Zeek.

Ante una alerta:

1. Comprueba interfaz, hora, origen, destino y protocolo.
2. Revisa contadores de captura, drops y paquetes malformados en `status`.
3. Contrasta el dispositivo con inventario y cambios de red autorizados.
4. Verifica las parejas IP/MAC y los routers por una fuente independiente.
5. Conserva logs y evidencia antes de modificar PF o listas de confianza.

## 15. Diagnóstico breve

| Síntoma | Interpretación / siguiente comprobación |
|---|---|
| No conecta con el daemon | Comprueba servicio, configuración activa, socket IPC y permisos. |
| Error al cargar configuración | Revisa sintaxis, claves duplicadas/desconocidas, permisos y propietario del archivo. |
| `audit` devuelve `SKIP` | Ese control no se ejecutó o no era aplicable; no lo cuentes como PASS. |
| `audit` devuelve `WARN` o `FAIL` | Lee `evidence`, `expected` y `recommendation`; confirma si el cambio era esperado. |
| `integrity verify` devuelve 10 | Investiga las rutas modificadas/añadidas/eliminadas antes de actualizar el baseline. |
| Captura `unavailable` o `degraded` | Revisa interfaces configuradas, estado de enlace, permisos BPF y disponibilidad del dispositivo. |
| Drops BPF aumentan | Se están perdiendo paquetes; las observaciones pueden estar incompletas. |
| Gateway/ARP/IPv6 inesperado | Verifica topología, interfaz, dirección, MAC y cambios administrativos. |

## 16. Referencias de implementación

Para mantener este manual sincronizado con el código, las fuentes autoritativas de esta rama son:

- `src/main.c`: sintaxis y validación de argumentos de la CLI.
- `src/core.c`: comandos IPC, estado del daemon e inventarios.
- `src/config.c` y `config/airbotz.conf`: claves, valores y validación de configuración.
- `src/audit_engine.c` y `include/audit_engine.h`: catálogo y estados de auditoría.
- `src/integrity_profile.c` y `include/integrity_baseline.h`: perfil y operaciones del baseline.
- `tools/airbotz-integrity-sign.c`: sintaxis y comportamiento de firma Ed25519.
- `Makefile`: objetivos de compilación, pruebas e instalación.


### Clasificación del inventario por MAC

La consulta agrupada `arp devices list [offset]` añade campos calculados sin modificar la identidad persistida:

- `classification=REAPPEARED`: se volvió a observar tras al menos cinco minutos sin observaciones (prioridad más alta).
- `classification=RECURRENT`: diez o más observaciones o más de una IP histórica, salvo que haya reapariciones registradas.
- `classification=NEW`: primera observación dentro de las últimas 24 horas y todavía sin patrón recurrente.
- `classification=KNOWN`: dispositivo histórico con pocas observaciones y sin reapariciones registradas.

La prioridad aplicada es `REAPPEARED > RECURRENT > NEW > KNOWN`.
- `ip_count`: número de direcciones IPv4 distintas asociadas a la MAC; `ip_changed=yes` indica más de una IP histórica.
- `network_count`: número de identidades de red distintas observadas para la MAC; `network_changed=yes` indica más de una red.
- `reappearances`: contador de reapariciones detectadas pasivamente.

La clasificación es orientativa. Una MAC aleatoria/privada puede cambiar y representar otro dispositivo; la MAC por sí sola no prueba identidad física. Las observaciones en otra red se conservan como registros separados por contexto, sin atribuirles actividad que no se haya observado.
