# AirBotz — hoja de ruta de auditoría y hardening extremo

Documento maestro de diseño y desarrollo de `airbotz audit`. Define qué se auditará en el sistema FreeBSD, cómo se implementará, qué evidencia se recogerá y cuándo podrá considerarse terminada cada fase.

**Estado:** planificación. Ninguna comprobación de este documento debe considerarse implementada hasta que exista código conectado al daemon/CLI, resultados verificables y documentación actualizada.

## 1. Objetivo y principios de seguridad

Construir una auditoría local, profunda y reproducible para identificar configuraciones inseguras, exposición innecesaria, desviaciones de hardening, problemas de integridad y riesgos operativos en FreeBSD y en la propia instalación de AirBotz.

Principios obligatorios:

- Solo lectura por defecto. Auditar nunca equivale a reparar, cambiar configuración, reiniciar servicios, modificar PF, instalar paquetes o alterar permisos.
- Sin segundo daemon ni proceso permanente. El comando será atendido por el CLI y el daemon AirBotz existentes; las comprobaciones locales que requieran privilegios se ejecutarán de forma acotada y explícita.
- Privilegios mínimos. Cada comprobación indicará si requiere root, un grupo concreto o puede ejecutarse como usuario normal.
- No confiar ciegamente en la salida de comandos, archivos de configuración, enlaces simbólicos, rutas ni datos del sistema.
- No leer ni mostrar contraseñas, claves privadas, tokens, secretos, contenido privado de logs ni volcados de memoria.
- No enviar telemetría ni realizar conexiones externas. La auditoría local no necesita Internet.
- Distinguir `PASS`, `WARN`, `FAIL`, `INFO`, `SKIP` y `ERROR`. Una comprobación no ejecutada nunca se presentará como aprobada.
- Cada hallazgo tendrá identificador estable, severidad, evidencia mínima, explicación, impacto, recomendación y referencia de la comprobación.
- Los resultados deben ser reproducibles, versionados por sistema/versión de AirBotz y comparables entre ejecuciones.
- Las recomendaciones no asumirán que una configuración es segura para todos los equipos. Se tendrán en cuenta el rol del host, interfaces, servicios y excepciones explícitas.
- No prometer “seguridad absoluta”: el resultado será una evaluación técnica de controles observables, con límites declarados.

## 2. Alcance y exclusiones

### Dentro del alcance

- FreeBSD 15.1 como primera plataforma objetivo, con detección de versión y comprobaciones condicionadas por versión.
- Configuración efectiva del kernel, arranque, red, servicios, cuentas, autenticación, permisos, almacenamiento, registro, paquetes y controles de seguridad.
- Integridad y permisos de los archivos y directorios críticos de AirBotz.
- Configuración efectiva de AirBotz, coherencia entre configuración y comportamiento, estado del servicio, IPC, PF/SSH y captura BPF.
- Detección de servicios y sockets expuestos, reglas de firewall y discrepancias entre intención y estado activo.
- Comprobaciones de actualización y vulnerabilidades usando la información local disponible; la consulta remota de avisos será una función opcional y separada, nunca requisito de la auditoría local.
- Revisión de configuración de jails, MAC framework, ZFS, cifrado y auditoría nativa cuando esas funciones estén presentes.

### Fuera del alcance inicial

- Pentesting activo, explotación, fuerza bruta, fuzzing del host en producción o escaneo intrusivo.
- Cambios automáticos de configuración o remediación.
- Afirmar que un servicio es vulnerable únicamente porque un puerto está abierto o un paquete está instalado.
- Verificar criptográficamente el firmware, hardware o cadena de suministro si no existe una fuente verificable.
- Leer el contenido de archivos personales o secretos para “buscar” información sensible.
- Sustituir herramientas nativas de administración, actualización, firewall o respuesta a incidentes.

## 2.1. Cobertura comparada con Rootkit Hunter (rkhunter)

AirBotz toma rkhunter como referencia de familias de detección, no como una equivalencia ni como una promesa de detección de rootkits. Cada familia debe tener evidencia propia y límites explícitos:

| Familia de rkhunter | Cobertura AirBotz | Estado y límite |
|---|---|---|
| Cambios de hashes/propiedades de binarios | SYS-PKG-001; SYS-FILES-003/004 | Parcial. pkg verifica checksums de archivos de paquetes instalados frente a su base local; no cubre FreeBSD base, archivos no empaquetados ni una base local comprometida. SYS-FILES-004 inventaría SUID/SGID, no compara una baseline histórica. |
| Permisos y propietarios anómalos | SYS-FILES-001 a 012; AUTH-SSH-002/003/006 | Parcial y por rutas/categorías definidas; no es un barrido universal de todos los archivos. |
| Rootkits, backdoors y malware conocidos | Ninguna; fuera del alcance actual | Omitido deliberadamente mientras AirBotz no disponga de un motor de detección y una fuente de firmas verificable. No se simula cobertura ni se presenta esta familia como implementada. Podrá reconsiderarse cuando exista ese motor. |
| Archivos/directorios ocultos | Ninguna comprobación equivalente todavía | Pendiente. Debe limitarse a raíces confiables, no seguir symlinks y distinguir objetos legítimos de hallazgos. |
| Strings sospechosas en módulos del kernel | SYS-KERNEL-013 | Solo inventario agregado de módulos KLD cargados; no inspecciona nombres, memoria ni contenido de módulos. No equivale a la detección de strings de rkhunter. |
| Procesos ocultos o inconsistencias de procesos | Ninguna comprobación equivalente todavía | Pendiente. Necesita comparar fuentes independientes del kernel y evitar afirmar ocultación por diferencias normales de carrera. |
| Puertos/listeners e interfaces | Fases 4 y 5 | Planificado; los checks actuales de sysctl no sustituyen un inventario de sockets por interfaz. |
| Configuración de arranque y SSH | SYS-BOOT-001 a 004; AUTH-SSH-001 a 006 | Parcial. Hay metadatos y políticas efectivas, pero no una baseline de integridad del contenido de todos los scripts de arranque. |
| Root login, cuentas y privilegios | AUTH-ACCOUNTS-001 a 011; SYS-BOOT-002/003 | Parcial y con evidencia agregada; sesiones activas y reglas semánticas sudo/doas siguen pendientes. |

Regla de aceptación: no se marcará una familia de rkhunter como cubierta por una comprobación de metadatos o inventario si no ejecuta realmente la misma clase de verificación. La integridad de paquetes no demuestra que el host esté libre de rootkits; una base local de checksums también puede estar desactualizada o comprometida.

## 2.2. Baseline local de integridad (referencia estilo propupd)

- Objetivo: manifiesto local aprobado para detectar archivos añadidos, eliminados o modificados. La captura y actualización son explícitas y separadas de la verificación; nunca se actualiza automáticamente al detectar diferencias.
- Formato binario versionado con SHA-256 del payload, validación de rutas relativas, límites de tamaño/entradas, propietario root, archivo regular, modo restrictivo y rechazo de symlinks/hardlinks inesperados. Escritura transaccional mediante temporal, fsync y publicación atómica.
- Escáner descriptor-relative: recorre raíces fijadas sin seguir symlinks, mantiene descriptores de raíces abiertas, comprueba metadatos antes/después, detecta cambios durante lectura y no cruza límites de filesystem. Límite de 100.000 entradas y 16 GiB de contenido por ejecución.
- Perfil inicial FreeBSD: 16 raíces obligatorias (/etc, /boot, /boot/efi, /bin, /sbin, /lib, /libexec, /usr/bin, /usr/sbin, /usr/lib, /usr/libexec, /usr/local/bin, /usr/local/sbin, /usr/local/etc, /usr/local/lib y /usr/local/libexec). Se excluyen expresamente raíces volátiles y datos variables como /root, /home, /var, /tmp, /dev, /proc y el árbol completo /usr/local. /boot/efi se trata como raíz independiente por ser otro filesystem. El perfil no se presume portable a otros hosts sin validación.
- El manifiesto conserva versión de política, cantidad de raíces y fingerprint del conjunto de raíces. Una deriva de política produce ESTALE y exige una decisión explícita; no se interpreta silenciosamente como cambios ordinarios.
- Ciclo CLI implementado: `airbotz integrity init`, `verify` y `update --confirm`. Requiere UID real y efectivo 0 y directorio de estado root-only. `init` no sobrescribe una referencia existente; `update` exige una referencia previa válida; `verify` no modifica el manifiesto. Las diferencias devuelven código 10 y muestran hasta 100 rutas afectadas.
- Validación real en FreeBSD 15.1: pruebas unitarias de DB, baseline, scanner, comparación y perfil superadas anteriormente; build completo sin warnings. La baseline del host se creó con 75.591 entradas (67.016 archivos regulares, 4.913 directorios, 3.662 symlinks; 9.443.429.021 bytes hasheados). La primera verificación real devolvió 75.591 sin cambios, cero altas/bajas/modificaciones y exit code 0.
- Registro de operaciones: el CLI registra solicitudes y resultados en el log configurado. Se ha añadido `logger_log_sync()` para exigir fflush + fsync en eventos de mutación; las operaciones init/update deben registrar durablemente la solicitud antes de tocar la baseline. Este endurecimiento está publicado, pendiente de pruebas locales en FreeBSD.
- Limitaciones: una baseline local no protege frente a un atacante con root que pueda modificar tanto el sistema como el manifiesto. La primera referencia debe crearse desde un estado conocido como limpio; para una garantía mayor se estudiará exportar o firmar la referencia fuera del host. El perfil actual no cubre todo el filesystem, archivos no gestionados fuera de las raíces ni detección de rootkits por firmas.
- Pendiente: probar el nuevo contrato de logging durable; añadir el control de integridad al catálogo `airbotz audit` (SKIP si no existe baseline válida, WARN ante diferencias, ERROR ante fallo de verificación); decidir si las operaciones CLI deben pasar por IPC/daemon; valorar hash/digest de manifiesto y auditoría de identidad del administrador. Nunca actualizar automáticamente desde una auditoría.


## 3. Modelo de resultados y severidad

Cada comprobación emitirá un resultado estructurado con, como mínimo:

- `check_id`: identificador estable, por ejemplo `AUTH-SSH-001`.
- `category` y `title`.
- `status`: PASS, WARN, FAIL, INFO, SKIP o ERROR.
- `severity`: CRITICAL, HIGH, MEDIUM, LOW o INFO, independiente del estado.
- `summary`: descripción breve y comprensible.
- `evidence`: valores observados estrictamente necesarios, con secretos redactados.
- `expected`: condición de seguridad evaluada.
- `recommendation`: acción manual recomendada y su posible impacto.
- `privilege`: none, user o root.
- `source`: archivo, sysctl, socket o interfaz consultada, sin revelar contenido sensible.
- `platform`: versión y arquitectura donde aplica.
- `timestamp`: momento de ejecución.

Reglas:

- CRITICAL/HIGH requieren evidencia sólida y criterios explícitos; no se asignarán por heurística débil.
- WARN significa riesgo o configuración que requiere revisión contextual; no equivale automáticamente a vulnerabilidad.
- SKIP identifica una comprobación no aplicable o no disponible, con motivo.
- ERROR indica que la comprobación debía ejecutarse pero falló; nunca se convierte en PASS.
- Los resultados no deben incluir secretos, hashes de contraseñas, claves privadas, valores de tokens ni líneas completas de configuración que puedan contener credenciales.

## 4. Fases de desarrollo

### Fase 0 — Especificación, inventario y modelo de confianza

- [x] Inventariar arquitectura actual de CLI, IPC, daemon, configuración, logging y ciclo de vida. Inventario: docs/AUDIT_ENGINE_DESIGN.md.
- [x] Definir el protocolo interno de auditoría y el esquema de resultados (versión 1, estados, severidades, evidencia y metadatos). Especificación: docs/AUDIT_ENGINE_DESIGN.md.
- [x] Definir IDs estables, severidades, estados y reglas de redacción de evidencia. Especificación: docs/AUDIT_ENGINE_DESIGN.md.
- [x] Definir límites de tiempo, memoria, número de comprobaciones y tamaño máximo de salida. Presupuestos iniciales y límites pendientes de validación de implementación: docs/AUDIT_ENGINE_DESIGN.md.
- [x] Establecer qué comprobaciones requieren root y cuáles deben funcionar sin privilegios: cada check declara none/user/root; sin privilegios suficientes se informa SKIP y nunca se eleva automáticamente. docs/AUDIT_ENGINE_DESIGN.md.
- [x] Definir detección de FreeBSD/arquitectura/versión y compatibilidad por versión: FreeBSD 15.1 es la primera plataforma objetivo; las versiones no validadas no heredan criterios y producen SKIP donde corresponda. docs/AUDIT_ENGINE_DESIGN.md.
- [x] Definir cómo se manejan errores, señales, cancelación y resultados parciales, conservando resultados completados y evitando convertir incompletos en PASS. docs/AUDIT_ENGINE_DESIGN.md.
- [x] Documentar amenazas al propio auditor: archivos manipulados, symlinks, TOCTOU, entorno contaminado, PATH, salidas inesperadas y permisos insuficientes. Controles definidos en docs/AUDIT_ENGINE_DESIGN.md.

**Aceptación:** diseño documentado, sin ejecución de comandos arbitrarios construidos desde datos externos y sin ampliar privilegios de forma implícita.

### Fase 1 — Comando, integración y motor de auditoría

- [x] Incorporar `airbotz audit` al parser CLI. Ya implementado en src/main.c; el cliente envía AUDIT por el IPC existente.
- [x] Integrar la petición mediante el IPC existente y el daemon único. Ya está conectado al handler AUDIT de src/core.c; usa un worker efímero aislado, sin crear otro daemon ni socket.
- [x] Añadir ejecución inicial de comprobaciones por módulos, con catálogo explícito. Catálogo versionado y primer check SYS-PLATFORM-001 en include/audit_engine.h y src/audit_engine.c; integrado en src/core.c. El catálogo se ampliará por fases.
- [x] Añadir modo de auditoría completa y selección de categorías/checks. Implementado en CLI, IPC y catálogo: `airbotz audit` conserva el informe completo; `airbotz audit --category ssh` y `airbotz audit --check AUTH-SSH-003` validados en FreeBSD 15.1 mediante daemon/CLI. El catálogo incluye `system`, `accounts` y `ssh`.
- [ ] Añadir control de privilegios y explicación de comprobaciones omitidas. Implementado el guard: checks que requieren root se marcan SKIP cuando el daemon no tiene EUID 0, con motivo, evidencia y recomendación; cada resultado expone privilegio requerido y contexto efectivo. Pendiente validar en FreeBSD.
- [ ] Definir códigos de salida estables para PASS, hallazgos, errores de ejecución y uso incorrecto. Implementado en CLI: 0=sin hallazgos, 2=uso/selección inválida, 10=advertencia, 11=hallazgo, 12=error de ejecución/daemon. Pendiente validación FreeBSD.
- [x] Garantizar que una auditoría no bloquea el bucle principal ni degrada SSH/PF/captura. Validado en FreeBSD 15.1: el worker aislado se inicia fuera del handler IPC, el daemon sigue atendiendo `status` durante la carga de clientes y la prueba determinista confirma el estado RUNNING y la finalización del trabajo.
- [x] Evitar ejecuciones simultáneas ilimitadas; establecer límites y cancelación segura. Validado en FreeBSD 15.1 mediante prueba determinista: se rechaza una segunda solicitud con un worker activo, se completa el trabajo y se cancela/recolecta un worker. Se mantienen el máximo de un worker, el buffer limitado al tamaño IPC y el timeout global de 15 segundos.
- [x] No introducir otro servicio, socket permanente, daemon o ruta de instalación. El catálogo se integra en el binario, daemon e IPC existentes; Makefile no añade artefactos de servicio.

**Aceptación:** el comando funciona a través de la arquitectura actual, devuelve resultados estructurados y no altera el estado del host.

### Fase 2 — Identidad, cuentas y autenticación

**Implementado y validado en FreeBSD 15.1:**
- `AUTH-ACCOUNTS-001`: inventario agregado de UID duplicados, sin revelar nombres; excluye del aviso de duplicidad inesperada únicamente el par exacto `root`/`toor` con UID 0 en FreeBSD, manteniendo detectables otras cuentas o duplicados adicionales. Validado en FreeBSD 15.1: test unitario, compilación completa e integración daemon/CLI; el host reconoce el alias esperado sin duplicados inesperados.
- `AUTH-ACCOUNTS-002`: detección de cuentas UID 0 inesperadas; reconoce el alias tradicional `root`/`toor` de FreeBSD y comprueba metadatos agregados de `toor` (shell vacía y home coincidente con root), sin asumir que una shell vacía garantiza por sí sola el bloqueo de acceso. Validado en FreeBSD 15.1: test unitario, compilación completa e integración daemon/CLI; el host devuelve exactamente el par esperado.
- `AUTH-ACCOUNTS-003`: inventario agregado de membresías explícitas y GID primario en `wheel` y `operator`, sin revelar nombres.
- `AUTH-ACCOUNTS-004`: inventario agregado de cuentas cuyo shell figura en la lista del sistema (`getusershell`), sin revelar nombres ni rutas.
- `AUTH-ACCOUNTS-005`: metadatos de la cuenta root (UID, home configurado y shell listado), sin revelar rutas ni credenciales.
- `AUTH-ACCOUNTS-006`: inventario agregado de metadatos `pw_change`/`pw_expire` y cuentas cuya expiración ya pasó, sin leer hashes ni mostrar nombres (implementado; compilación y prueba unitaria validadas en FreeBSD 15.1).
- `AUTH-ACCOUNTS-007`: inventario agregado de clases de login explícitas y clase por defecto, sin exponer nombres de usuarios ni valores de clase (validado en FreeBSD 15.1: test unitario y compilación completa).
- `AUTH-ACCOUNTS-008`: resolución de clases efectivas y conteo agregado de límites `maxproc`, `openfiles`, `login-retries` y `sessionlimit`, sin exponer valores ni nombres (validado en FreeBSD 15.1: test unitario y compilación completa).
- `AUTH-ACCOUNTS-009`: inventario agregado de cuentas bloqueadas, autenticación por contraseña deshabilitada, campos vacíos y campos con contraseña configurada; no expone hashes ni nombres (validado en FreeBSD 15.1: pruebas como usuario normal y root, más compilación completa).
- `AUTH-ACCOUNTS-010`: inventario agregado de límites temporales efectivos de sesión (`daytime`, `idletime`, `monthtime`, `sessiontime`, `weektime`) mediante `login_getcaptime`; no expone valores ni nombres (validado en FreeBSD 15.1: pruebas normal/root y compilación completa).
- `AUTH-ACCOUNTS-011`: inventario de metadatos de los archivos convencionales de política sudo/doas, con apertura resistente a symlinks y verificación de tipo, propietario y escritura por grupo/otros. Validado en FreeBSD 15.1 mediante pruebas unitarias, compilación completa e integración daemon/CLI. En el host se encontró un archivo sudoers con metadatos confiables; no se encontraron archivos convencionales adicionales. No interpreta todavía reglas ni includes.

- `AUTH-SSH-001`: consulta de configuración efectiva OpenSSH mediante `sshd -T`; inventaría acceso root, autenticación por contraseña/clave pública, forwarding y límite de intentos. No muestra líneas completas ni modifica configuración. Validado con pruebas unitarias normal/root, compilación y ejecución integrada mediante daemon/CLI en FreeBSD 15.1.

Auditar:

- [ ] Cuentas locales, UID duplicados, cuentas privilegiadas y cuentas de servicio.
- [ ] Existencia y configuración de root; acceso remoto y métodos de autenticación.
- [ ] Usuarios con shell interactiva, cuentas bloqueadas y cuentas sin uso detectable.
- [ ] Grupos privilegiados y pertenencia a wheel, operator y grupos locales relevantes.
- [ ] Configuración de `login.conf`, clases de login, límites y políticas de sesión. `AUTH-ACCOUNTS-007`, `AUTH-ACCOUNTS-008` y `AUTH-ACCOUNTS-010` cubren clases, límites y políticas temporales de sesión.
- [ ] Configuración de contraseñas mediante metadatos seguros, sin leer ni mostrar hashes.
- [ ] Políticas de bloqueo, expiración y calidad solo cuando el sistema realmente las aplique.
- [ ] Configuración de SSH: root login, password authentication, public-key authentication, forwarding, agentes, X11, usuarios/grupos permitidos, algoritmos y límites de intentos.
  - `AUTH-SSH-001` validado en FreeBSD 15.1: pruebas del catálogo como usuario normal y root, compilación completa y ejecución integrada mediante daemon/CLI.
- [x] Permisos y propietarios de `sshd_config` e includes.
  - `AUTH-SSH-002` implementado y validado en FreeBSD 15.1 mediante pruebas como usuario normal/root, compilación completa y ejecución integrada mediante daemon/CLI: valida `sshd_config` y patrones `Include` con `path_open_file()` (directorios padres fijados, sin symlinks), propiedad root, tipo regular y ausencia de escritura por grupo/otros.
- [x] Permisos de `authorized_keys` y opciones peligrosas; no leer ni imprimir claves privadas.
  - `AUTH-SSH-003` implementado y validado en FreeBSD 15.1 mediante pruebas como usuario normal/root, compilación completa y ejecución integrada mediante daemon/CLI. Omite explícitamente cuentas con shell `nologin` o `false` (cuenta de servicio) y contabiliza esas exclusiones; conserva las verificaciones estrictas de rutas, `.ssh` y archivos para las demás cuentas. Resultado integrado: PASS, sin rutas inseguras ni errores de lectura. No cubre aún `AuthorizedKeysFile` personalizado.
  - `AUTH-SSH-004` implementado y validado en FreeBSD 15.1 mediante pruebas unitarias, compilación completa e integración daemon/CLI. Consulta `Ciphers`, `MACs` y `KexAlgorithms` efectivos mediante `sshd -T`; cuenta algoritmos débiles por coincidencia exacta sin exponer las listas completas.
  - `AUTH-SSH-005` implementado y validado en FreeBSD 15.1 mediante pruebas unitarias, compilación completa e integración daemon/CLI. Inventaría cantidades efectivas de `AllowUsers`, `AllowGroups`, `DenyUsers` y `DenyGroups`, sin exponer nombres ni patrones.
  - `AUTH-SSH-006` implementado y validado en FreeBSD 15.1: pruebas unitarias normal/root, compilación completa e integración daemon/CLI. El host devuelve PASS; `UsePAM` está activo y el archivo de servicio es regular, root-owned, no modificable por grupo/otros y no vacío. No interpreta la semántica ni el orden de módulos PAM.
- [ ] PAM y mecanismos de autenticación configurados, evitando asumir módulos no instalados.
  - `AUTH-SSH-006` implementado y validado en FreeBSD 15.1 mediante pruebas unitarias normal/root, compilación completa e integración daemon/CLI. El host devolvió PASS con `UsePAM` activo y metadatos confiables de `/etc/pam.d/sshd`. No interpreta la semántica ni el orden de módulos.
- [ ] Uso y configuración de sudo/doas si existen; reglas demasiado amplias, NOPASSWD y permisos de edición. `AUTH-ACCOUNTS-011` cubre únicamente metadatos de los archivos convencionales; interpretación de reglas, includes y validación semántica siguen pendientes.
- [ ] Sesiones activas y procesos de login, con información limitada y sin volcar datos personales innecesarios.

**Aceptación:** detectar privilegios excesivos y configuraciones de autenticación débiles con evidencia precisa y sin revelar credenciales.

### Fase 3 — Sistema base, kernel y arranque

Auditar:

- [ ] Versión, arquitectura, nivel de parche y estado de soporte conocido.
- [ ] `kern.securelevel` y sysctls de seguridad relevantes, indicando cuándo el valor puede cambiar en runtime.
- [ ] Parámetros de red y kernel relacionados con forwarding, redirects, source routing, respuestas ICMP y exposición.
- [ ] Configuración de loader y boot: `loader.conf`, `loader.conf.local`, `rc.conf` y mecanismos equivalentes.
- [ ] Protección de consola, acceso single-user y controles de arranque cuando sean observables.
- [ ] Módulos del kernel cargados y módulos configurados para carga automática.
- [ ] Módulos y mecanismos de seguridad disponibles: MAC framework y políticas activas.
- [ ] Core dumps, ktrace, debugging, interfaces de diagnóstico y exposición de información del kernel.
- [ ] Parámetros de ASLR/seguridad de ejecución cuando la plataforma y versión los soporten.
- [ ] Configuración de swap y volcados; cifrado cuando corresponda.
- [ ] Diferenciar configuración persistente de estado runtime y señalar discrepancias.

**Aceptación:** cada sysctl o control se evalúa según FreeBSD y su versión; no se copian recomendaciones Linux ni valores universales sin contexto.

### Fase 4 — Servicios, procesos y superficie de exposición

Auditar:

- [ ] Servicios habilitados en `rc.conf` y servicios realmente activos.
- [ ] Diferencias entre servicio configurado, proceso existente y socket en escucha.
- [ ] Sockets TCP/UDP IPv4/IPv6, dirección de bind y exposición por interfaz.
- [ ] Servicios accesibles desde redes no loopback y reglas PF que afectan su exposición.
- [ ] Servicios de administración, descubrimiento, transferencia, impresión, RPC y compartición de archivos.
- [ ] Procesos privilegiados y procesos ejecutados desde rutas o ubicaciones inesperadas.
- [ ] Binarios con SUID/SGID y archivos con capacidades/permisos especiales disponibles en FreeBSD.
- [ ] Tareas programadas: cron, periodic y mecanismos equivalentes.
- [ ] Servicios duplicados, deshabilitados que siguen activos y procesos huérfanos cuando puedan identificarse con fiabilidad.
- [ ] Jails: estado, configuración, límites, red, mounts y separación respecto del host.
- [ ] No matar procesos ni detener servicios como parte de la auditoría.

**Aceptación:** el informe diferencia claramente exposición real, servicio configurado y servicio simplemente instalado.

### Fase 5 — Red, PF y protocolos

Complementa `todo_pf.md`; no reemplaza sus detectores ni sus políticas.

Auditar:

- [ ] Interfaces activas, direcciones, rutas, gateways y configuración IPv4/IPv6.
- [ ] Servicios escuchando por interfaz y exposición involuntaria en redes públicas.
- [ ] Estado efectivo de PF, reglas cargadas, política por defecto, anchors y tablas relevantes.
- [ ] Coherencia entre reglas PF activas y configuración declarada, sin modificar reglas.
- [ ] Reglas demasiado permisivas, exposición administrativa y excepciones amplias.
- [ ] Estado de forwarding, redirects, source routing y parámetros de red relevantes.
- [ ] Configuración de DNS y resolución, con atención a servidores inesperados y dominios de búsqueda.
- [ ] Configuración de NTP y sincronización horaria.
- [ ] Servicios IPv6, Router Advertisements y forwarding según el rol del equipo.
- [ ] Captura BPF: interfaces, estado, permisos, drops y visibilidad, sin activar monitor mode.
- [ ] ARP/ND: hallazgos observacionales, inventario y routers de confianza, sin convertir alertas aisladas en bloqueos.
- [ ] VPN, túneles, bridges, VLAN y interfaces virtuales cuando existan.
- [ ] Wi-Fi: configuración observable del host; no afirmar que se inspecciona el aire ni que se descifra tráfico.
- [ ] Firewall del host y controles externos: declarar explícitamente qué no puede verificarse desde el equipo.

**Aceptación:** no confundir una alerta pasiva con una intrusión ni afirmar que el firewall protege tráfico que no se ha podido observar.

### Fase 6 — Archivos, permisos e integridad

Auditar:

- [ ] Propietario, grupo y permisos de directorios críticos: `/etc`, `/boot`, `/root`, `/usr`, `/var`, `/tmp` y rutas de servicio.
- [ ] Archivos de configuración sensibles y permisos de lectura/escritura.
- [ ] Directorios temporales, sticky bit, permisos globales y rutas escribibles por usuarios no privilegiados.
- [ ] Archivos SUID/SGID inesperados o fuera de inventario.
- [ ] Symlinks en rutas sensibles y posibles escapes de directorio. `SYS-FILES-007` implementado; pendiente de pruebas y validación en FreeBSD 15.1.
- [x] Flags de archivos y atributos de protección disponibles en FreeBSD. `SYS-FILES-005` implementado y validado en FreeBSD 15.1.
- [ ] Integridad de archivos instalados mediante metadatos de paquetes cuando estén disponibles.
- [ ] Archivos críticos modificados fuera de los mecanismos esperados de actualización.
- [ ] Permisos, propietario, directorios padre, socket IPC y binario de AirBotz. `SYS-FILES-011` implementado; pendiente de pruebas y validación en FreeBSD 15.1.
- [ ] Integridad de configuración activa, sample, script rc.d y archivos de datos de AirBotz.
- [ ] No calcular ni guardar hashes de archivos privados indiscriminadamente; limitar la comprobación a rutas y objetivos definidos.

**Aceptación:** las comprobaciones son resistentes a symlinks y carreras de rutas; no escriben ni corrigen permisos.

### Fase 7 — Almacenamiento, cifrado y sistemas de archivos

Auditar:

- [ ] Dispositivos, particiones, GEOM y sistemas de archivos montados.
- [ ] Opciones de montaje y permisos de escritura en rutas sensibles.
- [ ] Separación de `/tmp`, `/var`, `/home` y otras particiones cuando exista.
- [ ] ZFS: pools, datasets, propiedades relevantes, snapshots y estado de salud disponible.
- [ ] Cifrado de discos/datasets y estado observable de GELI u otros mecanismos compatibles.
- [ ] Swap y dumps: cifrado o exposición potencial.
- [ ] Montajes remotos, NFS y comparticiones; opciones y exposición.
- [ ] Dispositivos extraíbles y montajes automáticos si están configurados.
- [ ] Espacio, inodos/cuotas y riesgos de disponibilidad por agotamiento.
- [ ] Backups y snapshots: presencia y configuración observable, sin afirmar que son recuperables sin una restauración verificada.

**Aceptación:** informar del estado de cifrado y protección de datos sin leer contenido personal ni realizar operaciones sobre volúmenes.

### Fase 8 — Paquetes, actualizaciones y vulnerabilidades

Auditar:

- [ ] Inventario de paquetes instalados y origen declarado.
- [ ] Estado de `pkg audit` cuando la base de vulnerabilidades local esté disponible.
- [ ] Actualizaciones pendientes de FreeBSD base y paquetes, diferenciando ambos sistemas.
- [ ] Versión de kernel y userland, y discrepancias tras actualizaciones que requieran reinicio.
- [ ] Paquetes huérfanos, duplicados o instalados desde repositorios inesperados cuando sea verificable.
- [ ] Integridad de archivos administrados por paquetes. SYS-PKG-001 implementado: ejecuta pkg check -s -a sin reparar ni recalcular metadatos; pendiente de pruebas, compilación e integración FreeBSD 15.1.
- [ ] Puertos compilados localmente y límites de la información disponible.
- [ ] Antigüedad de bases de vulnerabilidades; nunca presentar una base desactualizada como evaluación actual.
- [ ] Opción futura de consulta de avisos oficiales, separada del modo offline y con fuentes/fecha claramente indicadas.

**Aceptación:** distinguir vulnerabilidad conocida, paquete desactualizado, actualización disponible y mera presencia del software. No instalar ni actualizar nada.

### Fase 9 — Logging, auditoría nativa y detección de manipulación

Auditar:

- [ ] Estado y configuración de syslog y destinos de registro.
- [ ] Rotación, retención, permisos y propietario de logs.
- [ ] Configuración de OpenBSM/`auditd` cuando esté disponible.
- [ ] Cobertura de eventos de autenticación, privilegios y cambios administrativos según la política configurada.
- [ ] Sincronización horaria y su impacto en la correlación temporal.
- [ ] Espacio y disponibilidad de los destinos de logs.
- [ ] Configuración de periodic y reportes del sistema.
- [ ] Evidencia de servicios de logging detenidos o configuración que no se aplica.
- [ ] No leer ni mostrar logs privados completos; utilizar metadatos y comprobaciones específicas con salida redactada.
- [ ] No afirmar que existe registro de un evento solo porque el servicio de auditoría está habilitado.

**Aceptación:** comprobar la cadena de configuración y estado observable sin recopilar ni exponer contenido sensible.

### Fase 10 — Controles avanzados de hardening

Auditar cuando el sistema los soporte y estén configurados:

- [ ] MAC framework: políticas cargadas, modo enforcement/disabled y configuración de módulos.
- [ ] Jails y aislamiento de servicios.
- [ ] Capsicum y reducción de privilegios solo cuando existan evidencias verificables por aplicación.
- [ ] Securelevel, flags inmutables y controles de protección del sistema.
- [ ] Mitigaciones de ejecución, memoria y kernel disponibles en esa versión.
- [ ] Separación de roles, privilegios y superficies administrativas.
- [ ] Configuración de compilación/paquetes endurecidos cuando pueda conocerse de forma fiable.
- [ ] Protección de claves SSH, certificados y material criptográfico mediante metadatos de permisos; nunca leer secretos.
- [ ] Configuración de TLS de servicios locales cuando sea posible inspeccionar solo parámetros públicos.
- [ ] Protección contra agotamiento de recursos y límites de procesos/descriptores.
- [ ] Controles de recuperación, backups y continuidad operativa.

**Aceptación:** cada control se marca como presente, ausente, no soportado o no verificable; nunca se infiere que una mitigación está activa sin evidencia.

### Fase 11 — Auditoría específica de AirBotz

Auditar la propia aplicación:

- [ ] Única instalación esperada en `/usr/local` y ausencia de instalaciones/servicios duplicados conocidos.
- [ ] Servicio rc.d, usuario efectivo, argumentos y binario ejecutado.
- [ ] Propietario y permisos de binario, configuración, directorios de datos, logs y socket IPC.
- [ ] Configuración efectiva frente a valores sample y valores realmente consumidos por el código.
- [ ] Opciones habilitadas que no estén conectadas a comportamiento real.
- [ ] Estado de PF y reglas relacionadas con SSH, diferenciando estado esperado y estado activo.
- [ ] Estado de captura BPF, interfaces, errores, drops y contadores disponibles.
- [ ] Estado de inventarios IPv4/IPv6, ARP/ND y retención de datos.
- [ ] Coherencia de permisos y rutas; no seguir symlinks fuera de las ubicaciones autorizadas.
- [ ] Estado del IPC: socket, permisos, validación de peticiones y límites de respuesta.
- [ ] Seguridad del parser de configuración y del protocolo IPC.
- [ ] Estado de logging y errores operativos relevantes, sin exponer logs ni secretos.
- [ ] Versión/commit de AirBotz cuando esté disponible de forma confiable.
- [ ] Comprobaciones de consistencia entre documentación, configuración y funciones realmente implementadas.

**Aceptación:** detectar una instalación incoherente o una opción decorativa que no tenga efecto, sin modificar el servicio ni su configuración.

### Fase 12 — Informe, perfiles y comparación

- [ ] Informe legible en terminal con resumen por severidad y categoría.
- [ ] Salida JSON versionada para automatización y análisis posterior.
- [ ] Resumen de comprobaciones PASS/WARN/FAIL/INFO/SKIP/ERROR.
- [ ] Identificación de checks omitidos por privilegios, plataforma o falta de soporte.
- [ ] Perfiles de auditoría: básico, completo y hardening estricto, con alcance documentado.
- [ ] Comparación con una ejecución anterior usando baseline explícito y protegido.
- [ ] Detección de cambios de configuración sin almacenar secretos.
- [ ] Exportación opcional a un archivo elegido por el usuario, con permisos restrictivos y sin sobrescribir silenciosamente.
- [ ] Códigos de salida documentados para uso en scripts.
- [ ] Informe que separe riesgo técnico, desviación de política y recomendación contextual.
- [ ] No calcular una puntuación global engañosa que oculte un hallazgo crítico.

**Aceptación:** los resultados son legibles, procesables, comparables y no contienen secretos.

### Fase 13 — Validación, seguridad del auditor y documentación

- [ ] Revisar cada check contra documentación oficial de FreeBSD para la versión objetivo.
- [ ] Comprobar ejecución como usuario normal y como root; validar que las comprobaciones privilegiadas se omiten correctamente sin root.
- [ ] Probar errores de permisos, archivos ausentes, configuraciones inválidas, salidas truncadas y comandos no disponibles.
- [ ] Probar rutas con symlinks, nombres inesperados, archivos reemplazados y límites de tamaño.
- [ ] Verificar que la auditoría no escribe en configuración, reglas PF, archivos de sistema ni estado de servicios.
- [ ] Verificar que una comprobación fallida no oculta ni invalida el resto del informe.
- [ ] Medir tiempo, memoria y carga; establecer límites para que el auditor no degrade el daemon.
- [ ] Revisar redacción de secretos en texto, JSON y logs.
- [ ] Documentar cada check: objetivo, fuente, condición, severidad, privilegio, limitaciones y recomendación.
- [ ] Actualizar ayuda CLI y documentación de instalación/uso.
- [ ] Marcar una fase como completada solo después de implementar, compilar y validar los checks correspondientes en FreeBSD.

**Aceptación final:** `airbotz audit` funciona de forma segura, solo lectura, con privilegios mínimos, resultados reproducibles y límites claramente documentados.

## 5. Comportamiento esperado del comando

Interfaz prevista, sujeta a la implementación real:

- `airbotz audit`: auditoría completa con salida resumida.
- `airbotz audit --category network`: ejecutar una categoría.
- `airbotz audit --category ssh`: ejecutar comprobaciones de autenticación/SSH.
- `airbotz audit --format json`: emitir resultados JSON.
- `airbotz audit --help`: mostrar uso y categorías.

Los nombres de opciones anteriores son propuesta de interfaz, no comandos disponibles actualmente. No se implementarán opciones que no estén documentadas y conectadas.

No se añadirá `--fix` en la primera versión. Cualquier futuro mecanismo de remediación deberá ser un proyecto separado, con cambios explícitos, vista previa, confirmación y recuperación.

## 6. Perfiles de auditoría

- **Básico:** estado general, versión, cuentas/SSH, servicios expuestos, PF, actualizaciones e instalación AirBotz.
- **Completo:** todas las categorías aplicables de las fases 2 a 11.
- **Hardening estricto:** evalúa controles más restrictivos, pero contextualiza el rol del host y no marca como fallo automático una función legítima que el administrador haya documentado.

Los perfiles no cambian el sistema. Las exclusiones deberán quedar visibles en el informe y justificadas.

## 7. Fuentes de referencia y mantenimiento

Las reglas se basarán prioritariamente en documentación oficial de FreeBSD, manuales de cada subsistema y avisos oficiales de seguridad. Las recomendaciones deberán indicar versión y fecha de referencia cuando dependan de ellas.

La hoja de ruta se actualizará junto con el código. No se marcarán checks como completados por existir una función parecida, una clave de configuración o una prueba aislada. El resultado debe estar conectado al comando real y producir evidencia verificable.

## 8. Relación con la hoja de ruta PF

La auditoría se inicia como fase de desarrollo después de cerrar todos los puntos pendientes de `todo_pf.md`. Mientras tanto, este documento sirve para fijar alcance y evitar que la futura implementación se convierta en una colección de checks superficiales.

La auditoría podrá comprobar el estado de PF, SSH, BPF, ARP y ND, pero no sustituirá los analizadores de red ni cambiará sus políticas. El bloqueo automático de escaneos/ARP/ND seguirá desactivado por defecto salvo decisión explícita y documentada independiente.


### Prueba determinista del worker (3 de diciembre de 2026)

- Añadida a `tests/test_core_lifecycle.c` una prueba aislada del ciclo de vida real del supervisor: inicio, rechazo de segundo trabajo mientras el primero sigue activo, estado RUNNING, recolección del resultado y cancelación/recolección.
- El retardo de 400 ms existe exclusivamente al compilar el test con `AIRBOTZ_AUDIT_WORKER_TESTING`; no se compila en el binario de producción ni cambia el tiempo de auditoría real.
- La prueba se incorpora al objetivo existente `make test`. Pendiente de ejecución en FreeBSD.


### Validación del worker en FreeBSD 15.1 (3 de diciembre de 2026)

La prueba `make tests/test_core_lifecycle && ./tests/test_core_lifecycle` terminó correctamente. Verifica inicio, exclusión de segundo trabajo, estado RUNNING, entrega del informe, cancelación y recolección del proceso. La prueba se ejecuta con `AIRBOTZ_AUDIT_WORKER_TESTING`; la demora artificial no está presente en el binario de producción. La prueba de ocho clientes IPC y `status` concurrente también terminó sin errores; esa prueba no se usa como evidencia de solapamiento, que queda cubierto por el test determinista.


### Primera comprobación de identidad/cuentas (3 de diciembre de 2026)

- Implementado `AUTH-ACCOUNTS-001`: inventario local mediante la API de cuentas, detección de UID duplicados, evidencia agregada sin nombres ni hashes y límite de 4096 entradas.
- Añadida selección de categoría `accounts` y prueba del catálogo que acepta tanto PASS como WARN según el estado real de la base local.
- Pendiente compilar y ejecutar `tests/test_audit_engine` en FreeBSD 15.1 y validar `sudo airbotz audit --category accounts` contra el daemon instalado.


### Fase 3 — primer control del kernel

- `SYS-KERNEL-001` implementado y validado en FreeBSD 15.1: consulta de solo lectura del sysctl efectivo `kern.securelevel` mediante `sysctlbyname()`. La evidencia contiene el valor y dos indicadores agregados; INFO porque no existe un nivel universal adecuado para todos los roles. No cambia el nivel.
- `SYS-KERNEL-002` implementado y validado en FreeBSD 15.1: compara `kern_securelevel_enable` y `kern_securelevel` de la configuración de arranque consultada mediante `/usr/sbin/sysrc` con el valor runtime de `kern.securelevel`. Ejecuta sysrc en un proceso hijo acotado por timeout, sin evaluar `rc.conf` dentro de AirBotz ni modificar el sistema. Advierte únicamente cuando el arranque declara habilitado un nivel superior al efectivo; valores ausentes/incompletos se informan como INFO y errores de consulta como ERROR. La prueba integrada en el host confirmó `boot_enable=0`, `boot_securelevel=-1`, `runtime_securelevel=-1` y configuración completa. Se corrigió el parser para separar cada línea antes de interpretar el valor.
- `SYS-KERNEL-003` implementado y validado en FreeBSD 15.1: inventario de solo lectura de seis controles `security.bsd` relacionados con visibilidad de procesos y depuración no privilegiada. En el host de validación: `available=6`, `unavailable=0`; `see_other_uids=0`, `see_other_gids=0`, `see_jail_proc=0`, `unprivileged_proc_debug=0`, `unprivileged_read_msgbuf=0`, `allow_ptrace=1`. Registra valores efectivos, distingue sysctls no disponibles y no impone valores universales ni modifica el kernel.
- `SYS-KERNEL-004` implementado y validado en FreeBSD 15.1: inventario de diez sysctls ELF para ASLR general, ASLR de PIE, aleatorización de stack, NX stack y permiso de mappings W+X para ABI de 32 y 64 bits. En el host: `available=10`, `unavailable=0`; ABI 32-bit: ASLR/PIE/stack=0, NX=1, `allow_wx=1`; ABI 64-bit: ASLR/PIE/stack=1, NX=1, `allow_wx=1`. Nota semántica: `allow_wx=1` permite mappings simultáneamente escribibles y ejecutables; no significa que la política W^X esté aplicada. El control es de solo lectura y no impone valores universales.
- `SYS-KERNEL-008` implementado y validado en FreeBSD 15.1: inventario de solo lectura de `kern.maxproc`, `kern.maxprocperuid`, `kern.maxfiles` y `kern.maxfilesperproc`. Resultado real: `max_processes=37428`, `max_processes_per_uid=33685`, `max_open_files=1025517`, `max_open_files_per_process=922959`; los cuatro sysctls disponibles. Pruebas unitarias, compilación, instalación, reinicio e integración CLI/daemon completadas.
- `SYS-KERNEL-007` implementado y validado en FreeBSD 15.1: inventario de solo lectura de `kern.coredump`, `kern.sugid_coredump`, `kern.compress_user_cores` y `kern.compress_user_cores_level`. El host confirmó `available=4`, `unavailable=0`, `coredump_enabled=1`, `sugid_coredump_enabled=0`, `user_core_compression=0` y `user_core_compression_level=6`. Pruebas unitarias, compilación completa, instalación, reinicio e integración CLI/daemon completados. No lee archivos core ni memoria de procesos y no modifica políticas. La interpretación distingue el nivel de compresión configurado de la compresión efectivamente deshabilitada.
- `SYS-KERNEL-006` implementado y validado en FreeBSD 15.1: inventario de solo lectura de cuatro sysctls relacionados con la inicialización del generador aleatorio del kernel y diagnósticos de entropía: `kern.random.block_seeded_status`, `kern.random.initial_seeding.read_random_bypassed_before_seeding`, `kern.random.initial_seeding.arc4random_bypassed_before_seeding` y `kern.random.nist_healthtest_enabled`. El host confirmó `available=4`, `unavailable=0` y los cuatro valores a `0`. Test unitario, compilación completa, instalación, reinicio e integración CLI/daemon completados. Los indicadores describen estado/diagnóstico, no una medición directa de la cantidad o calidad de entropía; el control no lee bytes aleatorios ni modifica el generador.
- `SYS-KERNEL-005` implementado y validado en FreeBSD 15.1: inventario de solo lectura de nueve sysctls de mitigaciones runtime y compatibilidad ELF: `security.bsd.conservative_signals`, `vm.pmap.pti`, `machdep.mitigations.flush_rsb_ctxsw`, `hw.mds_disable`, `hw.spec_store_bypass_disable`, `hw.ibrs_disable`, `machdep.mitigations.rngds.enable`, `kern.elf32.aslr.honor_sbrk` y `kern.elf64.aslr.honor_sbrk`. El host confirmó `available=9`, `unavailable=0`; `conservative_signals=1`, `pmap_pti=0`, `flush_rsb_ctxsw=1`, `mds_disable=0`, `spec_store_bypass_disable=0`, `ibrs_disable=1`, `rngds_enable=1`, `elf32_honor_sbrk=0` y `elf64_honor_sbrk=0`. Test unitario, compilación completa, instalación, reinicio e integración CLI/daemon completados. La interpretación queda contextualizada por CPU y compatibilidad; no se infiere soporte ni se cambia ninguna política.


## Comprobaciones SYS-KERNEL — validación incremental

- `SYS-KERNEL-007` validado en FreeBSD 15.1: inventario de core dumps, volcados de procesos setuid/setgid y compresión. Resultado real: `available=4`, `unavailable=0`, `coredump_enabled=1`, `sugid_coredump_enabled=0`, `user_core_compression=0`, `user_core_compression_level=6`. Pruebas unitarias, compilación, instalación y ejecución daemon/CLI completadas.
- `SYS-KERNEL-008` validado en FreeBSD 15.1: límites de procesos y descriptores. Resultado real: `max_processes=37428`, `max_processes_per_uid=33685`, `max_open_files=1025517`, `max_open_files_per_process=922959`; los cuatro sysctls disponibles. Pruebas unitarias, compilación, instalación, reinicio e integración daemon/CLI completadas.
- `SYS-KERNEL-009` implementado y validado en FreeBSD 15.1: inventario de solo lectura de `net.inet.ip.forwarding`, `net.inet6.ip6.forwarding`, `net.inet.ip.redirect` y `net.inet6.ip6.redirect`. Resultado real: `available=4`, `unavailable=0`, `ipv4_forwarding=1`, `ipv6_forwarding=0`, `ipv4_send_redirects=0`, `ipv6_send_redirects=1`. Pruebas unitarias, compilación completa, instalación, reinicio e integración CLI/daemon completados. Los valores se interpretan según el papel de router/host y el diseño de red; no se modifican sysctls.

- `SYS-KERNEL-010` implementado y validado en FreeBSD 15.1: inventario de solo lectura de `net.inet.tcp.syncookies`, `net.inet.tcp.syncookies_only`, `net.inet.tcp.blackhole` y `net.inet.udp.blackhole`. Resultado real: `available=4`, `unavailable=0`, `tcp_syncookies=1`, `tcp_syncookies_only=0`, `tcp_blackhole=2`, `udp_blackhole=1`. Pruebas unitarias, compilación completa, instalación, reinicio e integración CLI/daemon completados. Los valores se interpretan según la exposición y compatibilidad; no se modifica la política de red.
- `SYS-KERNEL-011` implementado y validado en FreeBSD 15.1: inventario de solo lectura de `net.inet.icmp.bmcastecho`, `net.inet.icmp.drop_redirect`, `net.inet.icmp.log_redirect`, `net.inet.icmp.maskrepl`, `net.inet.icmp.icmplim` y `net.inet.icmp.icmplim_jitter`. Valida booleanos y límites no negativos, registra sysctls no disponibles y no cambia la configuración ni el comportamiento ICMP.

- `SYS-KERNEL-011` validado en FreeBSD 15.1: inventario de solo lectura de seis sysctls ICMP. Resultado real: `available=6`, `unavailable=0`, `broadcast_multicast_echo=0`, `drop_redirect=1`, `log_redirect=0`, `mask_reply=0`, `icmp_reply_limit=200` y `icmp_reply_limit_jitter=16`. Prueba unitaria, compilación completa, instalación, reinicio e integración CLI/daemon completados. No se modificó la política ICMP.
- `SYS-KERNEL-012` validado en FreeBSD 15.1: consulta de solo lectura de `security.bsd.suser_enabled`. Resultado real: `suser_enabled=1` y `uid_zero_has_kernel_superuser_privilege=1`. Pruebas unitarias, compilación completa, instalación, reinicio e integración CLI/daemon completados. No se modificó la semántica de privilegios.
- `SYS-BOOT-002` validado en FreeBSD 15.1: inventaría de forma agregada las terminales de red y dial-up declaradas en `/etc/ttys`, distinguiendo las habilitadas y aquellas que permiten login de UID 0 mediante `TTY_SECURE`. Resultado real: `remote_terminals=0`, `enabled_remote_terminals=0`, `root_login_enabled_remote_terminals=0`, `metadata_errors=0`; estado `INFO` (`no_network_or_dialup_terminals_configured`). Pruebas unitarias, compilación completa, instalación, reinicio e integración daemon/CLI completados. No muestra nombres de terminales ni comandos getty y no modifica configuración.
- `SYS-BOOT-001` validado en FreeBSD 15.1: verifica metadatos de `/boot/loader.conf`, `/boot/loader.conf.local`, `/etc/rc.conf` y `/etc/rc.conf.local`. Resultado real: `files_checked=3`, `missing_candidates=1`, `unsafe_paths_or_files=0`, `metadata_errors=0`; estado `PASS`. Pruebas unitarias, compilación completa, instalación, reinicio e integración CLI/daemon completados. No lee contenido ni modifica archivos.


### SYS-BOOT-003 — inventario de acceso root en consola

- Implementado como comprobación de solo lectura de las entradas `console` y `ttyv0` en `/etc/ttys`, diferenciando entradas habilitadas y el indicador `TTY_SECURE` que permite login de UID 0.
- La evidencia es agregada; no muestra nombres de terminales ni comandos getty. El resultado es INFO para revisión contextual: habilitar login root en consola puede ser legítimo en equipos con acceso físico controlado o necesario para recuperación, por lo que no se aplica un criterio universal.
- Validado en FreeBSD 15.1: `console_entries=2`, `enabled_console_entries=1`, `root_login_enabled_console_entries=1`, `metadata_errors=0`; estado `INFO`. Pruebas unitarias, compilación completa, instalación, reinicio e integración CLI/daemon completados.


### SYS-KERNEL-013 — inventario de módulos KLD cargados

- Validado en FreeBSD 15.1 mediante las API nativas `kldnext(2)` y `kldstat(2)`. Resultado real: `loaded_kld_files=64`, `loaded_dynamic_kld_files=63`, `kld_module_references=321`; estado `INFO`.
- Pruebas unitarias, compilación completa, instalación, reinicio e integración CLI/daemon completados. El inventario es agregado: no expone nombres, rutas, direcciones ni tamaños; no carga ni descarga módulos y no requiere privilegios adicionales. El recorrido tiene un límite defensivo de 4096 entradas.


### SYS-BOOT-004 — metadatos de configuración persistente del kernel

- Implementado como comprobación de solo lectura de `/etc/sysctl.conf` y `/etc/sysctl.conf.local`, sin leer su contenido. Verifica que los archivos existentes sean regulares, propiedad de root y no modificables por grupo u otros; distingue ausencias, rutas inseguras y errores de metadatos.
- Usa `path_open_file` para validar la ruta y evitar seguir symlinks finales. Requiere privilegio root; en plataformas distintas de FreeBSD se marca SKIP.
- Validado en FreeBSD 15.1: `files_checked=1`, `missing_candidates=1`, `unsafe_paths_or_files=0`, `metadata_errors=0`; estado `PASS`. Pruebas unitarias, compilación completa, instalación, reinicio e integración CLI/daemon completados.


### SYS-STORAGE-001 — inventario de sistemas de archivos montados

- Validado en FreeBSD 15.1: `mounts_total=31`, `mounts_read_only=0`, `network_filesystems=0`, `zfs_mounts=19`, `ufs_mounts=0`, `devfs_mounts=7`, `tmpfs_mounts=1`; estado `INFO`.
- Pruebas unitarias, compilación completa, instalación, reinicio e integración daemon/CLI completados. La evidencia es agregada: no muestra puntos de montaje, dispositivos ni rutas.

### SYS-STORAGE-002 — inventario de flags de seguridad de montajes

- Implementado como inventario de solo lectura de los flags `MNT_RDONLY`, `MNT_NOEXEC`, `MNT_NOSUID` y, cuando la plataforma lo define, `MNT_NOSYMFOLLOW`.
- La salida contiene únicamente contadores agregados; no expone nombres de montajes ni dispositivos. Devuelve INFO y no impone una política universal: los flags apropiados dependen de la función de cada sistema de archivos.
- Validado en FreeBSD 15.1: `mounts_total=31`, `mounts_read_only=0`, `mounts_noexec=3`, `mounts_nosuid=6`, `mounts_nosymfollow=0`; estado `INFO`. Prueba del catálogo, compilación completa, instalación, reinicio e integración daemon/CLI completados. La evidencia es agregada y la recomendación es revisar los flags según la función de cada sistema de archivos; no se modificaron montajes.

### SYS-STORAGE-003 — separación de rutas sensibles

- Implementado como inventario de solo lectura que compara la identidad de filesystem de `/tmp`, `/var` y `/home` con la raíz `/` mediante `getmntinfo(MNT_NOWAIT)`. La evidencia solo indica si cada ruta está montada y si usa una identidad distinta; no revela rutas de otros montajes ni dispositivos.
- Devuelve INFO porque separar estas rutas depende de capacidad, recuperación y función del host; la ausencia de particiones dedicadas no se considera fallo universal.
- Validado en FreeBSD 15.1: `root_mount_found=1`, `tmp_mounted=1`, `tmp_separate=1`, `var_mounted=0`, `var_separate=0`, `home_mounted=1`, `home_separate=1`; estado `INFO`. Prueba del catálogo, compilación completa, instalación, reinicio e integración daemon/CLI completados.


### SYS-STORAGE-004 — presión de capacidad de bloques e inodos

- Implementado como inventario de solo lectura mediante `getmntinfo(MNT_NOWAIT)`. Cuenta sistemas de archivos con menos del 5% de bloques disponibles o inodos libres, sin revelar puntos de montaje ni identificadores.
- El umbral del 5% es una heurística operativa de aviso, no una política universal; las métricas no disponibles se contabilizan por separado. Devuelve WARN si detecta presión bajo ese umbral e INFO en caso contrario.
- Validado en FreeBSD 15.1: `mounts_total=31`, `block_metrics_checked=31`, `block_metrics_unavailable=0`, `mounts_below_5pct_available_blocks=0`, `inode_metrics_checked=21`, `inode_metrics_unavailable=10`, `mounts_below_5pct_free_inodes=0`; estado `INFO`. Prueba del catálogo, compilación completa, instalación, reinicio e integración daemon/CLI completados. Las 10 métricas de inodos no disponibles quedan diferenciadas y no se interpretan como capacidad ilimitada.


### SYS-STORAGE-005 — capacidad y uso efectivo de swap

- Implementado como inventario agregado mediante `kvm_getswapinfo(3)` de libkvm. Informa páginas totales/en uso/disponibles, tamaño de página y porcentaje utilizado mediante el agregado global de libkvm; nunca expone nombres ni rutas de dispositivos.
- Requiere root para consultar las estadísticas live del kernel. Es estrictamente de solo lectura y no activa, desactiva ni reconfigura swap.
- El resultado es INFO: el porcentaje de swap utilizado debe interpretarse junto con presión de memoria, actividad de paginación y tendencia temporal; no se aplica un umbral universal.
- Validado en FreeBSD 15.1: `swap_total_pages=4194272`, `swap_used_pages=0`, `swap_available_pages=4194272`, `page_size_bytes=4096`, `swap_used_percent=0`; estado `INFO`. Prueba unitaria, compilación completa, instalación, reinicio e integración daemon/CLI completados. El host dispone de 16 GiB de swap y no tenía páginas en uso durante la captura. No se modificó la configuración.


### SYS-FILES-001 — metadatos de directorios críticos

- Implementado como comprobación de solo lectura de los directorios fijos `/etc`, `/boot`, `/root`, `/usr`, `/var` y `/tmp`. Comprueba tipo de objeto, propietario root y escritura por grupo/otros; `/tmp` se trata de forma específica: debe conservar el sticky bit, por lo que su escritura global legítima no se considera por sí sola insegura.
- Usa `path_open_file()` para validar los directorios padres y no seguir symlinks finales. No enumera contenidos ni revela rutas en la evidencia. Requiere root; en plataformas distintas de FreeBSD se marca SKIP.
- Validado en FreeBSD 15.1: `directories_checked=6`, `missing_directories=0`, `unsafe_directories=0`, `metadata_errors=0`; estado `PASS`. Prueba unitaria, compilación completa, instalación, reinicio e integración CLI/daemon completados. El criterio no impone modos exactos universales ni inspecciona contenidos.


### SYS-FILES-002 — metadatos de bases de identidad y autenticación

- Implementado como comprobación de solo lectura de `/etc/master.passwd`, `/etc/passwd`, `/etc/group`, `/etc/login.conf` y, si existe, `/etc/ssh/sshd_config`. Verifica archivos regulares, propiedad root y ausencia de escritura por grupo/otros; para `master.passwd` exige además que grupo/otros no tengan ningún permiso.
- Los cuatro archivos de identidad/política base se consideran requeridos; la configuración de sshd es opcional. No lee contenidos, hashes ni entradas de cuentas. Usa `path_open_file()`, requiere root y devuelve SKIP fuera de FreeBSD.
- Validado en FreeBSD 15.1: `files_checked=5`, `missing_required_files=0`, `missing_optional_files=0`, `unsafe_files=0`, `metadata_errors=0`; estado `PASS`. Prueba unitaria, compilación completa, instalación, reinicio e integración CLI/daemon completados. No lee contenidos, hashes ni entradas de cuentas; no modifica archivos.


### SYS-FILES-003 — metadatos de instalación de AirBotz

- Implementado como comprobación de solo lectura del binario `/usr/local/sbin/airbotz`, script `/usr/local/etc/rc.d/airbotz` y configuraciones activa/de ejemplo de `/usr/local/etc/airbotz/`. Los dos primeros son obligatorios; las configuraciones son opcionales.
- Verifica tipo regular, propiedad root, ausencia de escritura por grupo/otros y bits ejecutables en el binario y script de servicio. No lee contenidos ni calcula hashes; usa `path_open_file()` y requiere root.
- Añadido al catálogo como `SYS-FILES-003` (43 comprobaciones). Validado en FreeBSD 15.1: pruebas unitarias del catálogo, compilación completa, instalación, reinicio e integración CLI/daemon completados. Resultado real: `files_checked=4`, `missing_required_files=0`, `missing_optional_files=0`, `unsafe_files=0`, `metadata_errors=0`; estado `PASS`. Se verificaron los metadatos de los cuatro archivos candidatos, sin leer contenidos ni calcular hashes; no se modificaron permisos ni configuraciones.


### SYS-FILES-004 — inventario de archivos SUID/SGID

- Implementado como inventario agregado de archivos regulares con bits SUID/SGID en `/usr/bin`, `/usr/sbin`, `/usr/libexec`, `/usr/local/bin` y `/usr/local/sbin`. Los tres primeros directorios son requeridos; los dos directorios locales son opcionales.
- Recorre físicamente sin seguir enlaces simbólicos, no cruza límites de filesystem (`FTS_XDEV`), verifica que cada directorio recorrido sea de root y no permita escritura a grupo/otros (omite los directorios que no cumplen) y limita el recorrido a 50.000 entradas. No lee contenidos ni muestra rutas o nombres; informa cantidades SUID, SGID y archivos que tienen ambos bits. Un recorrido truncado o una raíz requerida ausente genera WARN; errores de enumeración generan ERROR.
- Requiere root y devuelve SKIP fuera de FreeBSD. Validado en FreeBSD 15.1: prueba unitaria del catálogo, compilación completa, instalación, reinicio e integración CLI/daemon completados. Resultado real: `roots_checked=5`, `missing_required_roots=0`, `missing_optional_roots=0`, `entries_scanned=3776`, `suid_files=26`, `sgid_files=12`, `both_files=5`, `unsafe_directories=0`, `metadata_errors=0`, `truncated=0`; estado `INFO`. El inventario es agregado y no revela nombres ni rutas; la presencia de bits SUID/SGID requiere revisión contextual y no se clasifica automáticamente como vulnerabilidad.

### SYS-FILES-005 — inventario de flags de protección en archivos sensibles

- Implementado como inventario de solo lectura de los flags BSD de inmutabilidad, append-only, no-unlink y nodump en una lista fija de archivos sensibles del sistema y de AirBotz.
- Usa `path_open_file()` y `fstat()`: no sigue symlinks finales, valida los directorios padre, comprueba que los objetivos sean archivos regulares y no lee contenidos. Las ausencias se contabilizan por separado; rutas inseguras generan WARN y errores de metadatos generan ERROR.
- La presencia o ausencia de flags se informa como INFO y requiere interpretación contextual; no se modifican flags ni se presume que todos los archivos deban ser inmutables.
- Requiere root y devuelve SKIP fuera de FreeBSD. Validado en FreeBSD 15.1: prueba unitaria del catálogo, compilación completa, instalación, reinicio e integración CLI/daemon completados. Resultado real: `files_checked=9`, `missing_files=0`, `unsafe_files=0`, `immutable_files=0`, `append_only_files=0`, `no_unlink_files=0`, `nodump_files=0`, `security_flagged_files=0`, `metadata_errors=0`; estado `INFO`. Los nueve archivos examinados no tenían flags de protección activos; se informa como inventario contextual, sin asumir que todos deban ser inmutables ni modificar flags.


### SYS-FILES-006 — inventario de ACL de archivos sensibles

- Implementado como inventario de solo lectura de ACL POSIX.1e y NFSv4 en la misma lista fija de archivos sensibles del sistema y de AirBotz.
- Abre cada objetivo mediante `path_open_file()`, valida el descriptor con `fstat()` y consulta ACL con `acl_get_fd_np()`; clasifica ACL trivial/no trivial con `acl_is_trivial_np()`. No muestra entradas ACL, identidades, permisos individuales, rutas ni contenidos. Distingue ACL no soportadas por el filesystem de errores reales.
- La presencia de ACL extendidas se informa como INFO para revisión contextual; no se presupone que una ACL extendida sea insegura ni se modifica ninguna ACL. Requiere root y devuelve SKIP fuera de FreeBSD.
- Validado en FreeBSD 15.1: prueba unitaria del catálogo, compilación completa, instalación, reinicio e integración CLI/daemon completados. Resultado real: `files_checked=9`, `missing_files=0`, `unsafe_files=0`, `acl_supported_files=9`, `acl_unavailable_files=0`, `extended_acl_files=0`, `metadata_errors=0`; estado `INFO`. Los nueve archivos tienen ACL consultables y no se detectaron ACL extendidas; el inventario no revela entradas ni modifica ACL.


### SYS-FILES-007 — inventario de enlaces simbólicos en rutas sensibles

- Implementado como inspección de metadatos de los componentes finales de la lista fija de archivos sensibles del sistema y de AirBotz. Distingue archivos regulares, enlaces simbólicos, objetos de tipo inesperado, ausencias, rutas padre inseguras y errores.
- Usa `path_lstat()`, que abre y conserva los descriptores de los directorios padre validados y consulta el componente final mediante `fstatat(..., AT_SYMLINK_NOFOLLOW)`. No sigue enlaces, no lee destinos ni contenidos y no muestra nombres o rutas. Un enlace final o un directorio padre inseguro genera WARN; errores de metadatos generan ERROR.
- Requiere root y devuelve SKIP fuera de FreeBSD. Incluye prueba unitaria de `path_lstat()` con un enlace simbólico temporal. Validado en FreeBSD 15.1: pruebas unitarias del catálogo, compilación completa, instalación, reinicio e integración CLI/daemon completados. Resultado real: `regular_files=9`, `missing_files=0`, `symlink_files=0`, `unsafe_paths=0`, `unexpected_types=0`, `metadata_errors=0`; estado `INFO`. Los nueve componentes finales examinados eran archivos regulares; no se siguieron enlaces ni se leyeron contenidos o destinos, y no se modificó el host.

### SYS-FILES-010 — metadatos del socket IPC y bloqueo de instancia de AirBotz

- Implementado como inspección de solo lectura del socket Unix IPC configurado efectivamente por el daemon y del archivo persistente de bloqueo `.lock` asociado. No asume que la ruta sea la predeterminada: recibe `socket_path` desde la configuración activa.
- Usa `path_lstat()` para validar directorios padre y consultar el componente final sin seguir symlinks. Exige socket Unix y archivo de bloqueo regular, ambos propiedad de root y sin permisos para grupo/otros; el lock debe tener un único enlace duro. No conecta al socket, lee datos, elimina archivos ni altera permisos.
- Requiere root y devuelve SKIP fuera de FreeBSD. La ausencia de cualquiera de los dos objetos genera WARN porque durante una auditoría servida por el daemon deberían estar presentes; los errores de metadatos generan ERROR. Validado en FreeBSD 15.1: pruebas unitarias del catálogo, compilación completa, instalación, reinicio e integración CLI/daemon completados. Resultado real: `socket_checked=1`, `lock_checked=1`, `missing_files=0`, `unsafe_files=0`, `metadata_errors=0`; estado `INFO`. El socket y el lock configurados existen y sus metadatos cumplen los criterios; no se conectó al socket, no se leyeron datos ni se modificó ningún archivo.

### SYS-FILES-009 — metadatos de claves públicas y privadas del host SSH

- Implementado como inventario de metadatos de los seis nombres convencionales de claves host RSA, ECDSA y Ed25519 bajo `/etc/ssh`. Verifica tipo regular y propietario root; exige que las claves privadas no concedan permisos a grupo/otros y que las claves públicas no sean modificables por grupo/otros.
- Usa `path_open_file()` y `fstat()`, sin seguir symlinks finales, leer material criptográfico, calcular fingerprints ni revelar rutas. Los nombres son candidatos convencionales: las ausencias se contabilizan, no se interpretan como fallo porque el host puede usar rutas o algoritmos personalizados.
- Requiere root y devuelve SKIP fuera de FreeBSD. Incluye prueba unitaria de catálogo y evidencia/source. Validado en FreeBSD 15.1: pruebas unitarias, compilación completa, instalación, reinicio e integración CLI/daemon completados. Resultado real: `private_keys_checked=3`, `public_keys_checked=3`, `missing_candidates=0`, `unsafe_files=0`, `metadata_errors=0`; estado `INFO`. Los seis archivos convencionales examinados tenían metadatos aceptables; no se leyó material criptográfico ni se calcularon fingerprints.

### SYS-FILES-008 — inventario de enlaces duros en archivos sensibles

- Implementado como inventario de solo lectura de `st_nlink` para la misma lista fija de nueve archivos sensibles del sistema y de AirBotz. Abre cada archivo mediante `path_open_file()`, valida el descriptor con `fstat()` y exige tipo regular; no lee contenidos, enumera directorios ni revela rutas.
- Cuenta archivos con más de un enlace duro y el total agregado de enlaces adicionales. Los recuentos múltiples generan WARN para revisión contextual, no se consideran automáticamente vulnerabilidad; ausencias y rutas inseguras se contabilizan aparte, y los errores de metadatos generan ERROR.
- Requiere root y devuelve SKIP fuera de FreeBSD. Incluye prueba unitaria de catálogo, comprobación de evidencia/source y prueba temporal de `st_nlink == 2` mediante un hard link.
- Validado en FreeBSD 15.1: pruebas unitarias, compilación completa, instalación, reinicio e integración CLI/daemon completados. Resultado real: `files_checked=9`, `missing_files=0`, `unsafe_files=0`, `multiply_linked_files=0`, `extra_hard_links=0`, `metadata_errors=0`; estado `INFO`. Los nueve archivos examinados no tenían enlaces duros adicionales; el control solo consulta metadatos y no lee contenidos, enumera directorios ni modifica el host.


### SYS-FILES-011 — metadatos de directorios de instalación de AirBotz

- Implementado como inventario de metadatos de cinco directorios fijos: `/usr/local`, `/usr/local/sbin`, `/usr/local/etc`, `/usr/local/etc/airbotz` y `/usr/local/etc/rc.d`. Comprueba tipo directorio, propietario root y ausencia de escritura por grupo/otros.
- Usa `path_open_file()` con `O_DIRECTORY` y `fstat()`; valida la cadena de directorios sin seguir symlinks inseguros. No enumera contenidos, lee archivos ni modifica permisos.
- Requiere root y devuelve SKIP fuera de FreeBSD. Ausencias o rutas inseguras generan WARN; errores de metadatos generan ERROR. Validado en FreeBSD 15.1: pruebas unitarias del catálogo, compilación completa, instalación, reinicio e integración CLI/daemon completados. Resultado real: `directories_checked=5`, `missing_directories=0`, `unsafe_directories=0`, `metadata_errors=0`; estado `INFO`, `recommendation=none`. Los cinco directorios examinados existen y cumplen los criterios de tipo, propietario y permisos; no se enumeraron contenidos, no se leyeron archivos ni se modificaron permisos.


### SYS-FILES-012 — metadatos del archivo de log configurado de AirBotz

- Implementado como inspección de solo lectura del archivo de log indicado por la configuración efectiva del daemon (`cfg.log_file`); no presupone la ruta predeterminada. El core entrega la ruta al motor de auditoría mediante un setter dedicado.
- Usa `path_open_file()` y `fstat()` con apertura no bloqueante. Comprueba que el objeto sea un archivo regular, propiedad de root y sin permisos para grupo/otros. No lee ni muestra contenido del log, no sigue symlinks inseguros y no modifica el archivo.
- Requiere root y devuelve SKIP fuera de FreeBSD. Archivo ausente o metadatos inseguros generan WARN; errores de metadatos generan ERROR. Validado en FreeBSD 15.1: pruebas unitarias del catálogo, compilación completa, instalación, reinicio e integración CLI/daemon completados. Resultado real: `log_checked=1`, `missing_logs=0`, `unsafe_logs=0`, `metadata_errors=0`; estado `INFO`, `recommendation=none`. El archivo de log configurado existe y cumple los criterios de tipo, propietario y permisos; no se leyó ni modificó su contenido.


### SYS-PKG-001 — integridad de checksums de paquetes instalados

- Implementado como comprobación de solo lectura mediante el gestor nativo de paquetes: pkg check -s -a. Compara los archivos administrados por paquetes con los checksums guardados en la base local de pkg; no actualiza la base, no repara archivos y no consulta repositorios ni Internet.
- Valida el ejecutable /usr/local/sbin/pkg con path_open_file() y fstat() y lo ejecuta mediante fexecve() sobre el descriptor ya abierto, con entorno mínimo, timeout de 8 segundos y umbral de 64 KiB para marcar salida extensa. La salida se descarta después de contar líneas/bytes; no se conservan ni muestran rutas de archivos.
- Una discrepancia comunicada por pkg genera WARN; errores de ejecución generan ERROR; si pkg no está instalado o la plataforma no es FreeBSD, devuelve SKIP. La evidencia es agregada y no incluye nombres de paquetes ni rutas.
- Pruebas unitarias del catálogo y compilación completa superadas en FreeBSD 15.1. La primera validación integrada expiró a los 8 segundos (`package_integrity_check_timed_out`). El check tiene un deadline local de 8 s, mientras que el worker global de auditoría está limitado a 15 s; hay que rediseñar los presupuestos coordinadamente antes de volver a validar. No equivale a verificar el sistema base de FreeBSD, archivos no gestionados por paquetes ni una cadena de confianza comprometida.


## 2.2. Base local de integridad (integrity baseline)

- Objetivo: mantener un manifiesto local aprobado para detectar archivos añadidos, eliminados o modificados entre auditorías. La captura y actualización de la referencia serán operaciones explícitas y separadas de la verificación; nunca se actualizará automáticamente al detectar diferencias.
- El manifiesto usa formato binario versionado, SHA-256 del payload, límites de tamaño y número de entradas, validación de rutas relativas y almacenamiento atómico bajo un directorio previamente abierto y confiable. Los archivos de manifiesto se crean con modo 0600 y no se siguen enlaces simbólicos.
- src/integrity_scan.c implementa el primer escáner de una raíz absoluta: recorrido físico con FTS_PHYSICAL, sin cruzar sistemas de archivos (FTS_XDEV), hash SHA-256 en streaming de archivos regulares, hash del destino textual de enlaces simbólicos y metadatos de directorios/otros objetos. Verifica identidad de inode antes/después de leer archivos para detectar sustituciones o modificaciones durante el escaneo.
- Límites actuales del escáner: 100.000 entradas por manifiesto y 16 GiB de contenido leído por ejecución. Un error de recorrido, acceso, carrera, lectura o límite aborta la operación completa; no entrega resultados parciales como escaneo exitoso. No modifica archivos del sistema.
- Estado: almacenamiento y escáner tienen pruebas unitarias y están conectados al build. La prueba local del almacenamiento y el build completo pasaron en FreeBSD 15.1; el nuevo escáner aún debe probarse allí. El escáner todavía no está conectado a comandos CLI/daemon ni a una política de raíces/exclusiones; por tanto, no debe inicializarse una baseline del sistema hasta completar esas etapas.
- Implementado `integrity_scan_roots()` en `src/integrity_profile.c`: combina hasta 32 raíces físicas independientes en un único espacio de nombres mediante prefijos relativos explícitos, agrega estadísticas, aplica el límite global de 100.000 entradas y rechaza prefijos duplicados o solapados. Cada raíz debe existir y ser un directorio real (no symlink); sus metadatos se guardan como entrada de directorio bajo el prefijo, y se comprueba que inode, propietario, grupo, modo, tamaño y tiempos de modificación/cambio no varíen durante el recorrido. Los descendientes conservan su prefijo y el límite global incluye las entradas raíz. El llamador debe suministrar una política de raíces aprobadas. Prueba `tests/test_integrity_profile.c` valida namespaces, metadatos raíz, symlink raíz y rechazo de prefijos solapados; conectada a `make test` y al binario. Pendiente validar esta ampliación en FreeBSD 15.1. Este componente aún no define por sí solo las raíces predeterminadas ni exclusiones de montaje/rol.
- Añadido `integrity_profile_resolve()`: resuelve una lista cerrada de candidatos aprobados sin seguir enlaces simbólicos. Solo permite omitir una raíz opcional cuando `lstat()` devuelve ENOENT; una raíz obligatoria ausente, un enlace simbólico, un objeto que no sea directorio, un error de permisos o cualquier otro error aborta el perfil. Rechaza prefijos duplicados/solapados antes del escaneo y devuelve contadores de raíces seleccionadas y opcionales ausentes. Pruebas unitarias cubren ausencia opcional, ausencia obligatoria y symlink. Aún no se ha fijado la lista predeterminada de candidatos ni se ha probado esta nueva resolución en FreeBSD.
- Política inicial añadida mediante `integrity_profile_default_candidates()`: 16 raíces obligatorias para el layout validado del host FreeBSD 15.1: `/etc`, `/boot`, `/boot/efi`, `/bin`, `/sbin`, `/lib`, `/libexec`, `/usr/bin`, `/usr/sbin`, `/usr/lib`, `/usr/libexec`, `/usr/local/bin`, `/usr/local/sbin`, `/usr/local/etc`, `/usr/local/lib` y `/usr/local/libexec`. `/boot/efi` usa el prefijo independiente `boot-efi` porque es un filesystem separado y el escáner no cruza montajes. Se excluyen expresamente `/root`, `/home`, `/var`, `/tmp`, `/dev`, `/proc` y `/usr/local` como raíz global; también quedan fuera los demás montajes no incluidos en la lista. Todas las raíces son obligatorias: si falta alguna, el perfil falla cerrado en vez de omitirla silenciosamente. La política no se considera portable a otros hosts sin validar sus directorios y montajes.
- Próximas etapas: (1) probar el perfil predeterminado en FreeBSD 15.1; (2) reforzar la apertura anclada de raíces y eliminar carreras entre resolución y recorrido; (3) persistir la política de raíces en el manifiesto para que cambios de perfil no se interpreten como simples altas/bajas; (4) añadir comandos explícitos integrity init, verify y update con confirmación y auditoría de quién actualiza; (5) integrar hallazgos agregados en airbotz audit.


### Comparación de manifiestos de integridad

- Implementado `src/integrity_compare.c`: compara dos manifiestos completos por ruta relativa y clasifica cada entrada como UNCHANGED, ADDED, REMOVED o MODIFIED. MODIFIED incluye diferencias de tipo, propietario, grupo, modo, tamaño o SHA-256.
- Ordena arrays de punteros, no duplica las estructuras completas; rechaza rutas inválidas y duplicados para evitar resultados ambiguos. La salida se ordena por ruta y ofrece contadores agregados.
- Incluye `tests/test_integrity_compare.c` para los cuatro estados y comparación contra una baseline vacía. Conectado a `make test` y al binario.
- Estado: código publicado, pendiente de compilación y ejecución de pruebas en FreeBSD 15.1. Aún no se integra con CLI ni carga/guarda automáticamente una baseline. La verificación no modifica el manifiesto.


### SYS-INTEGRITY-001 — verificación de baseline local

- Integrado al catálogo de auditoría como comprobación de solo lectura. Recibe el directorio de estado desde la configuración efectiva del daemon, lo abre mediante `path_open_file()` y exige directorio root-owned sin permisos de grupo/otros. Reutiliza el perfil fijo validado y `integrity_baseline_verify_at()`; nunca crea ni actualiza el manifiesto.
- Sin manifiesto devuelve SKIP con instrucción de inicialización; coincidencia completa devuelve PASS; altas, bajas o modificaciones devuelven WARN con contadores agregados; incompatibilidad de política, manifiesto inválido o error de escaneo devuelven ERROR. No expone rutas modificadas.
- El worker de auditoría mantiene 15 s para categorías acotadas y permite hasta 300 s para auditorías de sistema o auditoría completa, porque la verificación actual analiza aproximadamente 9,4 GB. El operador puede consultar el estado del worker mientras se ejecuta y cancelarlo. El timeout ampliado evita confundir una verificación extensa con un fallo del manifiesto; sigue siendo un límite operativo que deberá ajustarse según mediciones.
- Pendiente: pruebas unitarias/build en FreeBSD 15.1 e integración real con `sudo airbotz audit --check SYS-INTEGRITY-001`. No declarar validado hasta recibir esos resultados.
