# Diseño del motor de auditoría local de AirBotz

Estado: diseño de referencia; la integración inicial del catálogo y la ejecución asíncrona ya están conectadas en el daemon. La cobertura de checks sigue siendo parcial y requiere validación operativa en FreeBSD.

## 1. Inventario de la arquitectura existente

Revisión de la rama rebuild/minimal-pf-ssh:

| Capa | Implementación actual | Consecuencia para auditoría |
|---|---|---|
| Ejecutable | src/main.c; un binario airbotz funciona como daemon sin subcomando y como cliente con subcomandos | No crear ejecutable ni proceso permanente adicional |
| CLI | Parser en run_client(); audit ya se reconoce | airbotz audit actualmente envía AUDIT; no equivale a un motor completo |
| IPC | Unix-domain socket en src/ipc.c, framing acotado, plazos monotónicos y credenciales de peer FreeBSD | Reutilizar el socket y handler existentes |
| Daemon/core | src/core.c; inicialización, bucle principal, subsistemas y handler IPC | Las comprobaciones costosas no deben ejecutarse dentro del bucle de eventos |
| Configuración | src/config.c e include/config.h; carga estricta de un único archivo | Consumir la configuración efectiva, sin defaults paralelos |
| Logging | src/logger.c | Registrar fallos resumidos; no copiar logs privados al informe |
| Estado | src/storage.c y src/address_manager.c | Solo lectura: nunca usar rutas de mutación ni reparar estado |
| Red | PF, BPF, ARP/gateway y SSH integrados en el core | Reutilizar APIs/contadores existentes; no duplicar detectores |
| Instalación | Makefile instala un único binario bajo PREFIX/sbin, sample y rc.d | No crear segundo servicio, socket, árbol ni ruta |

### Estado real del comando actual

El CLI ya acepta airbotz audit y envía el mensaje IPC AUDIT. Esto es una interfaz/consulta existente, no evidencia de que estén implementadas las fases de auditoría de todo_audit.md. El comando no debe anunciar cobertura que el handler no ejecute. Antes de ampliar la salida se debe separar el estado operativo actual del futuro catálogo de checks.

## 2. Arquitectura objetivo

1. CLI: valida opciones y convierte la petición en una solicitud IPC pequeña y explícita.
2. IPC/daemon: autentica al peer con el mecanismo existente, valida el comando y aplica límites de tamaño y tiempo.
3. Coordinador de auditoría: crea un contexto de ejecución acotado, selecciona checks del catálogo compilado y controla errores/continuación.
4. Checks: funciones C independientes, solo lectura, con fuentes y privilegios declarados. No reciben comandos arbitrarios ni shell fragments desde configuración o IPC.
5. Resultado: cada check produce un registro estructurado en memoria; el formateador genera texto o JSON desde el mismo modelo.
6. CLI: presenta la respuesta sin modificar el host. La exportación a archivo queda fuera de la primera implementación.

El coordinador no bloquea el bucle principal. La implementación actual encola la petición desde el handler IPC y, una vez cerrada la conexión del cliente, lanza un único proceso worker mediante fork(). El worker hereda una instantánea copy-on-write del estado del daemon; así puede consultar configuración, contadores de captura y estado PF sin leer memoria que el bucle principal esté modificando. El resultado se transmite por una tubería acotada al proceso padre. El daemon drena esa tubería durante su ciclo normal y responde a `AUDIT STATUS`; el CLI consulta hasta recibir el informe final. El worker tiene un límite de 15 segundos y se admite una sola auditoría activa. Se elige aislamiento por proceso en lugar de pthreads porque el handler heredado consulta numerosas estructuras globales; fork evita introducir carreras de datos y no requiere convertir todos los subsistemas a acceso sincronizado.

## 3. Contrato normalizado de resultados (versión 1)

Campos obligatorios por resultado:

- schema_version: entero, inicialmente 1.
- check_id: ID estable, ASCII mayúsculas/números/guion, no reutilizable para otro propósito.
- category y title.
- status: PASS, WARN, FAIL, INFO, SKIP o ERROR.
- severity: CRITICAL, HIGH, MEDIUM, LOW o INFO.
- summary: texto breve, sin secretos.
- evidence: lista acotada de pares clave/valor tipados y redactados; nunca líneas completas de configuración/log.
- expected y recommendation.
- privilege: none, user o root.
- source: identificador de fuente (por ejemplo sysctl, ruta o API), no contenido sensible.
- platform: sistema, release y arquitectura detectados.
- timestamp: instante de observación en formato UTC.
- duration_ms: duración medida monotónicamente.

Metadatos de ejecución, separados de los resultados:

- versión de esquema, versión/commit de AirBotz cuando sea verificable;
- inicio y fin de auditoría;
- perfil/categorías solicitados;
- checks ejecutados, omitidos y fallidos;
- motivo de omisión y estado de privilegios;
- truncamiento o límites alcanzados.

### Semántica

- PASS: se observó evidencia suficiente para satisfacer el criterio exacto del check.
- WARN: se observó una desviación que requiere contexto; no afirma vulnerabilidad.
- FAIL: se observó incumplimiento del criterio explícito.
- INFO: dato informativo sin juicio de seguridad.
- SKIP: no aplicable/no disponible o privilegio insuficiente, con motivo obligatorio.
- ERROR: el check aplicable no pudo completarse; nunca se degrada a PASS.

Severidad expresa impacto potencial, no certeza ni estado. Un check puede devolver WARN/INFO con severidad baja. No se asignará CRITICAL/HIGH sin evidencia fuerte y criterio documentado. La ausencia de una fuente no prueba que el control esté ausente.

## 4. Límites y aislamiento

Valores iniciales de diseño para la primera versión; deberán validarse contra el límite de respuesta IPC existente antes de codificarse:

- máximo 128 checks por ejecución;
- máximo 64 resultados por check (si se supera, resumir y marcar truncamiento);
- máximo 256 bytes para cada clave y 1024 bytes para cada valor de evidencia;
- máximo 64 KiB para el documento completo de resultados;
- presupuesto de memoria de 8 MiB para el coordinador, buffers y resultados de auditoría (límite de diseño que deberá hacerse cumplir explícitamente, no un RLIMIT global del daemon);
- máximo 15 segundos de tiempo total por trabajo de auditoría (implementado en el supervisor del worker);
- máximo una auditoría activa por daemon (implementado);
- cada check debe tener deadline y no puede esperar indefinidamente a un comando o descriptor;
- no ejecutar comandos mediante shell; usar APIs del sistema o argv fijo, salida y entorno acotados;
- no aceptar rutas, nombres de binario, sysctl arbitrarios ni comandos del cliente como instrucciones ejecutables.

El timeout de 15 segundos, la ejecución única y el buffer de informe acotado al tamaño de respuesta IPC están implementados. El presupuesto total de memoria de 8 MiB, el truncamiento explícito de resultados y los deadlines individuales por check siguen pendientes de implementación/validación.

## 5. Privilegios y solo lectura

Cada check declara de antemano none, user o root. Si falta privilegio, devuelve SKIP con motivo; no intenta elevar privilegios. El auditor no cambia UID/GID, no ejecuta sudo/doas y no solicita credenciales.

Prohibido en la primera versión: escribir configuración/estado, tocar PF, instalar/actualizar paquetes, iniciar/detener servicios, cambiar sysctl, alterar permisos, crear baseline automáticamente o reparar hallazgos.

## 6. Modelo de amenazas del auditor

| Amenaza | Control requerido |
|---|---|
| Symlink o sustitución de ruta | Reutilizar path_open_file()/APIs descriptor-relative; validar tipo, propietario y permisos; no confiar en un stat previo separado del open |
| TOCTOU | Operar sobre descriptores ya validados; evitar resolver de nuevo rutas después de validarlas |
| PATH/entorno contaminado | No usar shell; argv absoluto para herramientas inevitables; entorno mínimo fijo |
| Salida inesperada/truncada | Límites por bytes y registros; validar sintaxis; marcar truncamiento como ERROR/WARN, nunca PASS |
| Comando bloqueado | Deadline monotónico, terminación y recolección del hijo |
| Recurso agotado | Un trabajo activo, cuotas de memoria/salida, límite de checks y timeout total |
| Entrada IPC maliciosa | Parser estricto, allowlist de categorías/IDs, límites y credenciales existentes |
| Filtración de secretos | Allowlist de campos de evidencia, redacción por diseño, no leer claves privadas, hashes ni logs completos |
| Check defectuoso | Aislamiento por check: ERROR individual y continuar cuando sea seguro |
| Estado cambiante durante auditoría | Timestamp por check; documentar que el informe es una observación no atómica del host |

## 7. No objetivos explícitos

No se construirá un segundo daemon, segundo socket, servicio auxiliar, motor de shell, remediador automático ni escáner de red activo. Tampoco se inferirá seguridad a partir de ausencia de datos. El auditor no reemplaza todo_pf.md ni los subsistemas de detección existentes.

## 8. Pendiente antes de implementar

- Validar en FreeBSD el transporte asíncrono por tubería y la consulta de estado IPC, incluyendo la respuesta del daemon durante una auditoría.
- Definir catálogo/registro estático de checks y códigos de salida CLI.
- Definir detección de plataforma y versión con fuentes nativas y comportamiento SKIP en versiones no soportadas.
- Convertir estos límites de diseño en constantes verificadas y pruebas de límites.
- Implementar primero un conjunto pequeño de checks de inventario no mutantes; no declarar completada una fase por el mero hecho de existir el contrato.


## 9. Detección de plataforma y fallos parciales

La plataforma se identificará mediante interfaces nativas del sistema (uname y sysctl de solo lectura), no por texto proporcionado por el cliente. Se registrarán nombre del sistema, release, arquitectura y versión de kernel cuando estén disponibles. FreeBSD 15.1 es la primera plataforma objetivo. Una release/arquitectura no evaluada no heredará automáticamente criterios de 15.1: los checks dependientes de versión devolverán SKIP con el motivo «plataforma no validada». La identificación de plataforma puede seguir apareciendo en los metadatos aunque algunos checks se omitan.

Cada check se ejecutará con su propio resultado y deadline. Un fallo de un check producirá ERROR para ese check y el coordinador continuará con los checks independientes cuando el estado del proceso siga siendo seguro. Si se alcanza el deadline global, se detendrá el trabajo, se conservarán los resultados ya completados y los checks no iniciados/en curso se representarán como SKIP/ERROR con motivo explícito; nunca como PASS. Una cancelación o señal de terminación no debe impedir la limpieza de descriptores y procesos hijos. No se instalarán manejadores de señal globales nuevos desde el módulo de auditoría: la cancelación se integrará con el mecanismo de parada existente del daemon.

Los resultados parciales deben incluir un indicador global de completitud y la causa (completo, timeout, cancelado, límite de salida o error interno). El formateador no puede convertir un informe parcial en un resumen verde.


## 10. Primera integración de código

La primera iteración del catálogo está implementada en include/audit_engine.h y src/audit_engine.c. El catálogo estático contiene SYS-PLATFORM-001, una comprobación sin privilegios que obtiene sistema, release y arquitectura mediante uname. Cada ejecución devuelve schema_version, ID/categoría/título, estado/severidad, evidencia mínima, fuente, privilegio, timestamp UTC y duración monotónica. El handler AUDIT valida y encola la petición; después de cerrar la conexión IPC, src/core.c lanza un worker efímero con fork(), que ejecuta el informe y devuelve el resultado por tubería. No se añade daemon, socket ni binario.

Esta iteración es deliberadamente parcial: las comprobaciones heredadas de PF, captura, SSH log y almacenamiento siguen en el handler antiguo y conservan su formato legacy. La selección inicial por categoría/check ya está conectada para el catálogo modular (solo categoría system y SYS-PLATFORM-001 en esta iteración). Todavía no existen perfiles ni salida JSON. Los códigos de salida diferenciados están conectados en el CLI. La auditoría se ejecuta en un worker de proceso asíncrono con límite global y una ejecución simultánea; `airbotz audit cancel` solicita la terminación inmediata del worker activo. Por ello, el contrato v1 está iniciado, no completado, y la Fase 1 permanece abierta hasta cerrar esos puntos y migrar los checks restantes.


## 11. Selección inicial de alcance

El CLI acepta `airbotz audit`, `airbotz audit --category system` y
`airbotz audit --check SYS-PLATFORM-001`. La selección se valida en el daemon
contra el catálogo compilado; no se aceptan nombres arbitrarios ni comandos.
La ejecución sin filtros conserva el informe completo heredado más el catálogo.
Una ejecución filtrada devuelve únicamente los checks del catálogo que coinciden,
sin mezclar resultados legacy de otras categorías. En esta iteración solo existe
la categoría `system`; una categoría sin checks devuelve error explícito.


## 12. Control de privilegios y omisiones

Cada descriptor declara el privilegio mínimo requerido. El motor comprueba
el EUID efectivo antes de ejecutar un check que requiere root. Si no está
disponible, no ejecuta la función: devuelve `SKIP`, con resumen, evidencia,
fuente `privilege_guard` y recomendación explícita. Los resultados incluyen
`required_privilege` y `execution_context` por separado para no confundir
el requisito del check con la identidad efectiva del daemon. Los checks con
privilegio `none` o `user` no se elevan ni cambian de identidad.


## 13. Códigos de salida del CLI

`airbotz audit` y sus variantes filtradas comparten códigos estables:
0 = ejecución sin hallazgos (incluye INFO/SKIP), 2 = uso o selección
inválida, 10 = advertencias, 11 = hallazgos FAIL/error de comprobación,
12 = error de ejecución o daemon inaccesible. Si coexisten resultados,
el código de mayor prioridad es 12, después 11 y después 10.
Los comandos distintos de audit conservan su comportamiento previo.


## 14. Prueba determinista del supervisor del worker

El objetivo `tests/test_core_lifecycle` compila el core con `AIRBOTZ_AUDIT_WORKER_TESTING`, que añade una demora fija únicamente en el proceso hijo de prueba y wrappers no disponibles en producción. La prueba comprueba que una segunda solicitud se rechaza mientras el primer PID sigue activo, que el estado informa RUNNING, que el informe final se recibe y que la cancelación mata y recolecta el proceso. La demora no existe en el binario normal. La validación en FreeBSD sigue pendiente.


## 15. Inventario local de cuentas: UID duplicados

El catálogo incorpora `AUTH-ACCOUNTS-001` en la categoría `accounts`. Usa la API de la base local de cuentas (`setpwent/getpwent/endpwent`) y no ejecuta comandos ni lee directamente hashes. Ordena los UID obtenidos para detectar grupos duplicados, sin incluir nombres de cuenta ni UID concretos en la evidencia. La salida informa únicamente el total de cuentas, grupos con UID repetido y cuentas implicadas. El inventario tiene un límite fijo de 4096 entradas; si se supera, devuelve ERROR y no presenta un resultado parcial como PASS. La comprobación no requiere root y no modifica el sistema. La validación operativa en FreeBSD queda pendiente.


## 16. Cuentas con UID 0 inesperadas

El catálogo incorpora `AUTH-ACCOUNTS-002` en la categoría `accounts`.
Enumera la base local mediante `getpwent()` y cuenta las entradas con UID 0,
separando la cuenta llamada `root` de cualquier otra identidad. La evidencia
solo contiene totales agregados; nunca expone nombres de usuario. Se espera
exactamente una entrada `root` con UID 0 y ninguna otra cuenta con ese UID.
Las identidades adicionales o una entrada root ausente/duplicada producen
WARN de severidad HIGH para revisión manual. El inventario respeta el límite
de 4096 entradas y devuelve ERROR si lo supera o no obtiene cuentas. La
comprobación es de solo lectura y no requiere root. La validación operativa
en FreeBSD queda pendiente.


## 17. Inventario de grupos privilegiados

El catálogo incorpora `AUTH-ACCOUNTS-003` en la categoría `accounts`.
Consulta los grupos `wheel` y `operator` mediante `getgrnam()` y cuenta
por separado los miembros explícitos de cada grupo y las cuentas cuyo GID
primario coincide con el GID del grupo. No expone nombres de usuario ni
modifica membresías. El resultado es INFO: la pertenencia a estos grupos
requiere revisión contextual y no se considera automáticamente una
vulnerabilidad. Si ambos grupos no están disponibles o la enumeración de
cuentas falla, devuelve ERROR; se aplica el límite de 4096 cuentas. La
comprobación no requiere root. La validación operativa en FreeBSD queda
pendiente.


## 18. Inventario de shells de cuentas

El catálogo incorpora `AUTH-ACCOUNTS-004` en la categoría `accounts`.
Compara el shell configurado de cada entrada de la base de cuentas con la
lista del sistema obtenida mediante `getusershell()` (normalmente
`/etc/shells`). La evidencia informa únicamente cantidades de cuentas con
shell incluido y con shell distinto o vacío; no muestra nombres ni rutas
individuales. El resultado es INFO: un shell incluido en la lista no implica
por sí solo que la cuenta permita acceso remoto, y un shell fuera de ella no
es automáticamente un fallo. Se aplica el límite de 4096 cuentas. La
comprobación no requiere root y no modifica el sistema. La validación
operativa en FreeBSD queda pendiente.

## 19. Metadatos de la cuenta root

El catálogo incorpora `AUTH-ACCOUNTS-005` en la categoría `accounts`.
Consulta únicamente la entrada `root` mediante `getpwnam()` y registra
indicadores booleanos para UID 0, directorio home absoluto configurado y shell
incluido en la lista del sistema. No muestra el directorio ni el shell, y no
lee el campo de contraseña. El resultado es INFO: los valores se revisan en
el contexto del rol del host y no se consideran por sí solos una vulnerabilidad.
Si no se puede resolver la cuenta root, devuelve ERROR. La comprobación no
requiere root y es de solo lectura.
## 20. Metadatos de caducidad de cuentas

El catálogo incorpora `AUTH-ACCOUNTS-006` en la categoría `accounts`.
Enumera la base mediante `getpwent()` y consulta exclusivamente los campos
de metadatos `pw_change` y `pw_expire`; nunca accede a `pw_passwd`, hashes ni
nombres. La evidencia contiene recuentos agregados de cuentas con metadatos
de cambio de contraseña, con expiración configurada y cuya fecha de expiración
ya pasó según el reloj local. Las cuentas expiradas generan WARN/LOW para
revisión contextual, no una conclusión automática de acceso posible o
imposible. Se aplica el límite de 4096 entradas; errores de reloj, inventario
vacío o exceso de entradas producen ERROR. Es de solo lectura y no requiere root.
## 21. Inventario de clases de login asignadas

El catálogo incorpora `AUTH-ACCOUNTS-007` en la categoría `accounts`.
Enumera la base local mediante `getpwent()` y clasifica las entradas según
tengan una clase de login explícita (`pw_class`) o utilicen la clase por
defecto. La evidencia contiene solo recuentos agregados; no expone nombres
de cuentas ni valores de clases. El resultado es INFO: una clase explícita
o por defecto no implica por sí sola una configuración insegura. Se aplica
el límite de 4096 entradas; inventario vacío o exceso de entradas producen
ERROR. Es de solo lectura y no requiere root.

## 19. AUTH-ACCOUNTS-008 — política de clases y límites de login

La comprobación usa las interfaces nativas de FreeBSD `login_getpwclass()` y `login_getcapnum()` de `libutil`. Consulta la clase efectiva de cada entrada passwd, incluyendo la resolución de `tc=` y la selección de `root`/`default` que realiza la biblioteca. No analiza manualmente la sintaxis de `login.conf` ni interpreta una configuración incompleta como válida.

Se inventarían únicamente contadores agregados: entradas consultadas, registros resueltos, errores de consulta, asignaciones efectivas a `default`/ `root`, cuentas con al menos un límite explícito y número de campos de límite configurados entre `maxproc`, `openfiles`, `login-retries` y `sessionlimit`. No se emiten nombres de cuenta/clase ni valores concretos de límites.

La consulta distingue capacidad ausente de error mediante valores centinela de la API. Cualquier error de capacidad o resolución produce WARN/LOW y queda contabilizado; ausencia de un límite no se interpreta automáticamente como vulnerabilidad porque el límite puede heredarse del proceso o de otra política. La comprobación es solo lectura y no llama a `setusercontext()`, no cambia límites del proceso y no requiere root. En plataformas distintas de FreeBSD devuelve SKIP.

La compilación enlaza `libutil` para el binario, el test del motor y los tests que integran `audit_engine.c`. Validación operativa pendiente en FreeBSD 15.1.


## 22. AUTH-ACCOUNTS-009 — estado de bloqueo y campo de contraseña

En FreeBSD, la comprobación inspecciona el campo `pw_passwd` devuelto por
`getpwent()` únicamente para clasificar estados documentados: prefijo
`*LOCKED*` (cuenta bloqueada), valor exacto `*` (autenticación mediante
contraseña deshabilitada), campo vacío, campo no vacío distinto de esos
marcadores y campo no disponible. Nunca copia, imprime, compara parcialmente,
almacena ni transmite el contenido de un hash o contraseña; solo incrementa
contadores agregados. Un campo vacío genera WARN/HIGH; un campo no disponible
genera WARN/LOW. Los estados bloqueado y contraseña deshabilitada se informan
como inventario, no como fallo automático.

El check requiere root: sin privilegios suficientes, la API puede ocultar el
campo real y devolver un marcador de sustitución, por lo que se emite SKIP
mediante el guard general. En plataformas distintas de FreeBSD devuelve
SKIP. Es de solo lectura y aplica el límite de 4096 cuentas.


## 23. AUTH-ACCOUNTS-010 — límites temporales de sesión

La comprobación usa `login_getpwclass()` y `login_getcaptime()` de
`libutil` para resolver las capacidades efectivas `daytime`, `idletime`,
`monthtime`, `sessiontime` y `weektime`. La API convierte las unidades
de tiempo de `login.conf` a segundos y resuelve las clases heredadas. Se
registran únicamente cuentas consultadas/resueltas, errores y cantidades
agregadas de cuentas/capacidades con límites configurados; no se muestran
valores ni nombres de clases o cuentas.

Una capacidad ausente no se interpreta como fallo: el límite puede no formar
parte de la política del host. Los errores de consulta producen WARN/LOW;
inventario vacío o ninguna clase resoluble produce ERROR. Es de solo lectura,
no requiere root y devuelve SKIP fuera de FreeBSD.


## 24. AUTH-SSH-001 — política efectiva de autenticación OpenSSH

La comprobación consulta la configuración efectiva del servidor mediante
`/usr/sbin/sshd -T -f /etc/ssh/sshd_config`, sin iniciar ni recargar el
servicio. Antes de ejecutar, abre el archivo sin seguir symlinks y valida que
sea regular, propiedad de root y no modificable por grupo/otros. La invocación
usa `execve()` con ruta y argumentos fijos, entorno mínimo, salida estándar
acotada a 64 KiB y timeout de cinco segundos; no usa shell ni acepta
parámetros del IPC. El descriptor requiere root para leer la configuración
completa. Si OpenSSH o el archivo
predeterminado no existen, el check devuelve SKIP; errores de sintaxis,
ejecución o salida incompleta producen ERROR.

Se extraen únicamente los valores de `permitrootlogin`,
`passwordauthentication`, `pubkeyauthentication`, `allowtcpforwarding`,
`allowagentforwarding`, `x11forwarding` y `maxauthtries`. La evidencia
resume los controles como habilitados/deshabilitados y el límite de intentos;
no copia la salida completa ni expone secretos. Cualquier acceso root permitido, la autenticación por contraseña habilitada o
la autenticación por clave pública deshabilitada generan WARN para revisión
contextual; `PermitRootLogin yes` eleva la severidad a HIGH. La consulta
representa los valores globales que devuelve `sshd -T` sin contexto
`-C`; las reglas `Match` que dependan de usuario, dirección o host pueden
producir políticas distintas y requieren comprobaciones contextuales
posteriores. Esta primera versión inspecciona el archivo predeterminado y no
resuelve todavía una instancia lanzada con `sshd -f` personalizado o flags
alternativos en `rc.conf`. Es una observación de solo lectura y no cambia
`sshd_config`.


## 25. AUTH-SSH-002 — permisos y propietarios de configuración OpenSSH

La comprobación requiere root y revisa el archivo principal
`/etc/ssh/sshd_config` y los archivos alcanzados por sus directivas
`Include`. Cada archivo se abre con `path_open_file()`, que fija y valida
los directorios padres, rechaza componentes symlink y abre el componente
final con `O_NOFOLLOW`. Después se comprueba mediante `fstat()` que el
objeto abierto sea regular, pertenezca a UID 0 y no tenga bits de escritura
para grupo u otros. La lectura y expansión de Includes tiene límites de
128 archivos, profundidad 8, 4096 bytes por línea y 1 MiB total. Los ciclos
se evitan con un inventario de rutas ya visitadas.

La evidencia solo informa cantidades de archivos, patrones Include, rutas
inseguras, errores y bytes examinados; nunca expone nombres o contenidos de
configuración. Un archivo/ruta insegura genera WARN/HIGH. Errores de lectura,
límites o análisis incompleto generan ERROR. Un resultado completo sin
desviaciones genera PASS. La comprobación no cambia permisos ni configuración.
La primera versión interpreta patrones Include sencillos separados por
espacios; patrones con comillas o escapes se consideran inventario incompleto
en vez de declarar PASS. Las rutas relativas se resuelven desde el directorio
del archivo que contiene cada directiva `Include`. No inspecciona todavía directorios/archivos `authorized_keys`,
que tendrán su propio check.


## 26. AUTH-SSH-003 — permisos y opciones de authorized_keys

La comprobación requiere root e inventaría las cuentas locales mediante
`getpwent()`. Revisa los directorios home y `.ssh`, además de los archivos
`authorized_keys` y `authorized_keys2`, usando descriptores, `O_NOFOLLOW`
y `fstat()`. La ruta home se canonicaliza y después se recorre desde `/`
con descriptores `openat()` y `O_NOFOLLOW` en cada componente. Los directorios
deben pertenecer a root o a la cuenta correspondiente y no ser modificables
por grupo/otros; los archivos deben ser regulares, pertenecer a root o al
usuario y no ser modificables por grupo/otros. No se siguen symlinks durante
el recorrido fijado de directorios ni al abrir los archivos.

Solo examina los archivos públicos de claves autorizadas; nunca abre ni lee
claves privadas. Cada archivo se limita a 8 KiB y cada línea a 4096 bytes.
La evidencia es agregada y no muestra nombres, rutas, líneas ni material de
clave. Las opciones se tokenizan por comas respetando valores entre comillas y escapes; solo los nombres exactos `command` y `environment` se contabilizan para revisión contextual. Los textos que simplemente contienen esas cadenas dentro de `from=` u otra opción no generan falsos positivos. Las comillas mal cerradas o campos de opciones excesivos producen ERROR de inventario incompleto. Las rutas inseguras o permisos
incorrectos generan WARN/HIGH; esas opciones generan WARN/MEDIUM; errores o
límites producen ERROR. No modifica permisos ni configuración.

Limitación: esta versión inspecciona únicamente los nombres estándar bajo
`.ssh`; no interpreta `AuthorizedKeysFile` personalizado ni ubicaciones
externas configuradas en `sshd_config`. Las opciones detectadas son señales
para revisión, no una afirmación automática de explotación.


## 27. AUTH-SSH-004 — algoritmos criptográficos efectivos de OpenSSH

Consulta la salida efectiva de `sshd -T` y evalúa las listas `Ciphers`, `MACs` y `KexAlgorithms`. La comprobación identifica mediante coincidencia exacta cifrados CBC/Arcfour y otros cifrados heredados, MAC basados en MD5/SHA-1 o UMAC-64, y KEX basados en SHA-1. No registra ni muestra las listas completas: la evidencia contiene únicamente el número de algoritmos heredados por familia.

El resultado es `WARN` cuando encuentra alguno y `PASS` cuando no encuentra coincidencias de la lista auditada. La severidad es MEDIUM para cifrados/KEX heredados y LOW para MAC heredados. La recomendación exige revisar compatibilidad de clientes antes de retirar algoritmos. La lista es una baseline explícita, no una afirmación de que cubre todas las debilidades criptográficas posibles.

Fuente: `/usr/sbin/sshd -T -f /etc/ssh/sshd_config`, con las mismas restricciones de entorno, permisos, tamaño y timeout que `AUTH-SSH-001`. No modifica configuración ni reinicia el servicio. No evalúa configuraciones contextuales `Match` por conexión ni parámetros personalizados del daemon.


## 28. AUTH-SSH-005 — restricciones de acceso por usuario y grupo

Consulta mediante `sshd -T` las directivas efectivas `AllowUsers`, `AllowGroups`, `DenyUsers` y `DenyGroups`. La evidencia contiene solo el número de entradas de cada lista; no expone nombres de cuentas, grupos ni patrones. Las listas ausentes se interpretan como no configuradas.

El resultado es INFO cuando existe al menos una lista y WARN/LOW cuando no hay restricciones explícitas por usuario/grupo, recomendando revisar si el rol del host requiere una lista de permitidos. No interpreta patrones, no calcula la intersección entre directivas ni demuestra que una cuenta concreta pueda autenticarse. Las reglas `Match` dependientes de conexión y los parámetros personalizados del daemon quedan fuera del alcance de esta consulta global.


## 24. Auditoría de integración PAM de OpenSSH

El catálogo incorpora `AUTH-SSH-006` en la categoría `ssh`. Consulta
`UsePAM` efectivo mediante la salida acotada de `sshd -T`. Si PAM está
deshabilitado, informa `INFO` y no exige que exista un archivo de servicio
PAM. Si está habilitado, abre `/etc/pam.d/sshd` mediante
`path_open_file()`, que fija y valida los directorios padres y no sigue
symlinks en el componente final; comprueba con `fstat()` que sea un archivo
regular, propiedad de root y no modificable por grupo u otros. Un archivo
ausente o vacío genera `WARN`; rutas no confiables o permisos inseguros
generan `WARN` de severidad alta; fallos de lectura/metadatos generan
`ERROR`. Solo se emiten indicadores booleanos, sin contenido PAM.

El control no interpreta directivas `include`, no evalúa la semántica ni el
orden de módulos y no declara que una pila PAM sea correcta para todos los
roles. Esas comprobaciones requieren políticas específicas del host y se
mantienen fuera de este control inicial. La auditoría es de solo lectura.


## 29. AUTH-ACCOUNTS-011 — metadatos de políticas sudo/doas

La comprobación requiere root y revisa los archivos convencionales
`/usr/local/etc/sudoers`, `/etc/sudoers`,
`/usr/local/etc/doas.conf` y `/etc/doas.conf`. Los abre mediante
`path_open_file()`, que valida y fija los directorios padres y no sigue
symlinks en el componente final. Mediante `fstat()` verifica que cada
archivo existente sea regular, pertenezca a root y no permita escritura a
grupo u otros. Un archivo vacío se marca para revisión. La evidencia solo
contiene cantidades agregadas de candidatos, archivos encontrados,
archivos por mecanismo, rutas/archivos no confiables, archivos vacíos y
errores de metadatos.

La comprobación devuelve WARN/HIGH ante rutas no confiables o metadatos
inseguros, WARN/MEDIUM ante archivos vacíos, ERROR ante errores de
metadatos y PASS cuando los archivos convencionales encontrados cumplen
los criterios. Si no encuentra ninguno, devuelve INFO; no presupone que
sudo o doas deban estar instalados.

**Limitación importante:** esta primera versión no interpreta reglas,
alias, includes/directorios `sudoers.d`, `NOPASSWD`, `persist`,
`permit` ni el alcance real de los comandos autorizados. No valida la
sintaxis con `visudo`/ `doas -C` y no demuestra que las políticas
efectivas coincidan con los archivos convencionales. Por tanto, PASS
significa únicamente que los archivos convencionales encontrados tienen
metadatos confiables; no certifica que las reglas sean seguras. No lee ni
muestra el contenido de las políticas y no modifica configuración.


## 30. SYS-FILES-004 — inventario SUID/SGID

El control requiere root y recorre únicamente los árboles de ejecutables del sistema /usr/bin, /usr/sbin, /usr/libexec, /usr/local/bin y /usr/local/sbin. Los tres primeros son raíces requeridas; las dos rutas de /usr/local son opcionales. Usa FTS_PHYSICAL para no seguir enlaces simbólicos, FTS_XDEV para no cruzar límites de sistemas de archivos y un máximo de 50.000 entradas por ejecución. Cada directorio recorrido debe ser propiedad de root y no permitir escritura a grupo u otros; los directorios que no cumplen se omiten y generan WARN. Solo considera archivos regulares y consulta sus metadatos; nunca abre contenidos. La evidencia contiene cantidades agregadas de raíces, entradas, archivos SUID, SGID y archivos con ambos bits, sin nombres ni rutas. Un recorrido truncado, una raíz requerida ausente o una raíz insegura produce WARN; errores de enumeración producen ERROR. La presencia de bits SUID/SGID es inventario contextual, no una vulnerabilidad automática: los binarios legítimos pueden necesitarlos. No modifica permisos ni archivos.
