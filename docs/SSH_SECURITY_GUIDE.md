# AirBotz — guía unificada de auditoría, detección y seguridad SSH

**Estado del documento:** referencia técnica y operativa consolidada para la rama `rebuild/minimal-pf-ssh`.

**Alcance:** describe la auditoría de configuración OpenSSH, el análisis de registros de autenticación, las correlaciones de comportamiento y el mecanismo separado de bloqueo PF que existen en el código. Distingue claramente las funciones implementadas, sus límites y las tareas que todavía requieren validación o desarrollo.

**Importante:** AirBotz no aplica hardening automático de `sshd_config`, no reinicia ni recarga SSH y no convierte una detección en una acción de bloqueo salvo que el operador configure expresamente el subsistema separado de PF. La guía no autoriza cambios en el servidor.

---

## 1. Modelo de seguridad: tres subsistemas diferentes

No deben confundirse estas funciones:

| Subsistema | Qué observa | Qué produce | ¿Modifica SSH? |
|---|---|---|---|
| Auditoría de configuración (`AUTH-SSH-001..006`) | Configuración efectiva, permisos, claves autorizadas, algoritmos, restricciones y PAM | Resultados `PASS/WARN/FAIL/INFO/SKIP/ERROR`, evidencia y recomendaciones | No |
| Monitor y detección de logs | Registros de `sshd` y PAM en el log configurado | Eventos normalizados, contadores y seis indicadores de comportamiento | No |
| Respuesta PF opcional | Eventos explícitos `Failed password` con IP de origen validada | Añade direcciones a tablas PF temporales/permanentes | No modifica `sshd_config`, pero puede bloquear acceso de red |

El objetivo operativo correcto es:

1. Descubrir el servicio SSH y obtener evidencia.
2. Auditar la configuración efectiva y los archivos relacionados.
3. Revisar cada hallazgo y decidir un hardening apropiado para el host.
4. Aplicar cambios manualmente, con una vía de recuperación disponible.
5. Validar sintaxis, configuración efectiva y conectividad.
6. Considerar la respuesta PF como una decisión separada, con sus propias salvaguardas y aprobación.

Un control de auditoría correcto no significa que el servicio esté completamente endurecido. Una detección de intentos fallidos no demuestra por sí sola un ataque. Un bloqueo PF no corrige una configuración insegura de SSH.

## 2. Alcance y límites de la implementación

La rama contiene:

- Seis controles de auditoría SSH específicos de FreeBSD.
- Lectura de la política efectiva de OpenSSH mediante `sshd -T`.
- Revisión de permisos de configuración e inclusión de archivos.
- Revisión de `authorized_keys`, sus directorios y opciones de riesgo sin imprimir material de clave.
- Revisión de listas criptográficas efectivas.
- Revisión de restricciones de usuario/grupo e integración PAM.
- Parser de registros syslog/sshd acotado y con clasificación explícita de eventos desconocidos.
- Lector de logs con líneas parciales, registros sobredimensionados, rotación por rename y recuperación ante copytruncate.
- Seis correlaciones de comportamiento acotadas y de solo observación.
- Un camino independiente y opcional de bloqueo SSH mediante tablas PF.

No debe interpretarse como implementado:

- Un asistente que edite automáticamente `sshd_config`.
- Una remediación automática de permisos, claves o PAM.
- Una garantía de que todos los mensajes de cualquier versión de OpenSSH estén clasificados.
- Una atribución de cada evento a una conexión TCP inequívoca.
- Un detector de compromiso o una prueba de que una IP es maliciosa.
- Una aprobación de producción para el bloqueo automático PF.
- Una evaluación completa de todos los contextos `Match` por usuario, origen y destino.

El código de auditoría invoca `/usr/sbin/sshd -T -f /etc/ssh/sshd_config`. No proporciona un contexto de conexión `-C`; por tanto, el resultado no debe presentarse como una matriz exhaustiva de política para cada combinación de usuario, dirección de origen, dirección local y puerto. Cuando haya bloques `Match`, verifica los contextos relevantes por separado con las herramientas OpenSSH y los datos de conexión apropiados.

## 3. Preparación y seguridad antes de revisar SSH

### 3.1 Confirmar host y servicio

Comandos de consulta en FreeBSD:

```sh
freebsd-version -kru
uname -a
sudo service sshd status
sudo sockstat -4 -6 -l | grep sshd
```

Estos comandos son consultas. No habilitan, detienen ni reinician SSH.

### 3.2 Confirmar los archivos relevantes

```sh
sudo ls -ld /etc/ssh
sudo ls -l /etc/ssh/sshd_config
sudo find /etc/ssh -type f -maxdepth 3 -print
sudo ls -l /etc/pam.d/sshd
```

El conjunto real puede incluir archivos incorporados mediante `Include`. Revisa las rutas declaradas en la configuración; no asumas que el archivo principal contiene toda la política.

### 3.3 Preservar el acceso administrativo

Antes de cualquier cambio:

- Mantén abierta una sesión SSH administrativa que ya funcione.
- Asegura una consola local, consola remota de hipervisor o mecanismo de recuperación independiente.
- Confirma que puedes autenticarte con la clave o método alternativo previsto desde una segunda sesión.
- Comprueba qué IP de origen ve realmente el servidor, especialmente si hay NAT, VPN, bastion o jump host.
- No elimines el último método de acceso probado.
- No cambies simultáneamente autenticación, usuarios permitidos, puerto, firewall y forwarding.

**No desactives la autenticación por contraseña solo porque una política recomendada lo sugiera.** Primero instala y prueba una clave válida para cada cuenta administrativa necesaria, conserva una segunda sesión funcional y confirma el procedimiento de recuperación.

## 4. Ejecutar la auditoría SSH de AirBotz

### 4.1 Auditoría completa de SSH

```sh
sudo airbotz audit --category ssh
```

### 4.2 Ejecutar un control individual

```sh
sudo airbotz audit --check AUTH-SSH-001
sudo airbotz audit --check AUTH-SSH-002
sudo airbotz audit --check AUTH-SSH-003
sudo airbotz audit --check AUTH-SSH-004
sudo airbotz audit --check AUTH-SSH-005
sudo airbotz audit --check AUTH-SSH-006
```

Los controles requieren privilegios root. Los comandos de auditoría necesitan el daemon y el socket IPC disponibles. Las comprobaciones no editan archivos SSH ni llaman a `service sshd restart`.

### 4.3 Qué significa cada estado

| Estado | Interpretación operativa |
|---|---|
| `PASS` | El control pudo ejecutarse y no encontró la condición que su política considera problemática. No equivale a una certificación global de seguridad. |
| `WARN` | Hay una condición que requiere revisión. Puede ser una decisión de política, no una vulnerabilidad universal. |
| `FAIL` | El control detectó una condición que incumple su criterio. Lee evidencia y alcance antes de corregir. |
| `INFO` | Hallazgo informativo; no debe elevarse automáticamente a riesgo. |
| `SKIP` | El control no se ejecutó o no era aplicable. No es un resultado satisfactorio. |
| `ERROR` | No se pudo obtener o validar la evidencia. No interpretes el control como limpio. |

La severidad (`CRITICAL/HIGH/MEDIUM/LOW/INFO`) es un campo separado del estado. Revisa siempre:

- `source`: de dónde procede la evidencia.
- `evidence`: qué valor o condición se observó.
- `expected`: el criterio aplicado por AirBotz.
- `recommendation`: qué debería revisar el administrador.

Las reglas de política de AirBotz pueden ser más estrictas que los valores predeterminados de OpenSSH. Un `WARN` por una opción habilitada no prueba por sí mismo que exista una vulnerabilidad explotable.

## 5. Catálogo de controles SSH

### AUTH-SSH-001 — Política efectiva de autenticación OpenSSH

**Fuente principal:** `sshd -T`, ejecutado por AirBotz contra `/etc/ssh/sshd_config`.

Evalúa valores efectivos de autenticación, acceso root, límites de conexión, logging y diversas capacidades de forwarding. Entre las directivas revisadas se encuentran:

- `PermitRootLogin`
- `PasswordAuthentication`
- `PubkeyAuthentication`
- `PermitEmptyPasswords`
- `AllowTcpForwarding`
- `AllowAgentForwarding`
- `X11Forwarding`
- `GatewayPorts`
- `PermitUserEnvironment`
- `PermitUserRC`
- `PermitTunnel`
- `StrictModes`
- `AllowStreamLocalForwarding`
- `MaxAuthTries`
- `LoginGraceTime`
- `MaxStartups`
- `HostbasedAuthentication`
- `GSSAPIAuthentication`
- `KbdInteractiveAuthentication`
- `AuthenticationMethods`
- `MaxSessions`
- `LogLevel`
- `AcceptEnv`
- `ExposeAuthInfo`
- `PermitOpen`
- `PermitListen`
- `DisableForwarding`
- `ClientAliveInterval`
- `ClientAliveCountMax`

La evaluación contiene criterios operativos propios de AirBotz. Por ejemplo, la severidad de `PermitRootLogin`, la autenticación por contraseña, los límites de intentos y las opciones de forwarding dependen de la política de casa y de cómo se administra el host. No copies valores recomendados sin comprobar compatibilidad y acceso de recuperación.

**Precedencia importante:** cuando `DisableForwarding yes` deshabilita las modalidades de forwarding, no tiene sentido informar cada subopción subordinada como si siguiera permitiendo forwarding. La auditoría contempla esa precedencia para evitar advertencias redundantes.

### AUTH-SSH-002 — Permisos de los archivos de configuración

Revisa el archivo principal y los archivos de configuración incorporados según el inventario de rutas del control. Comprueba que los objetos sean del tipo esperado, pertenezcan a root y no permitan escritura no autorizada de grupo/otros; también evalúa problemas de rutas y objetos inseguros.

Un archivo de configuración modificable por un usuario no privilegiado puede permitir cambiar la política de SSH sin modificar el archivo principal. Un `PASS` de este control no demuestra que la política configurada sea la adecuada: eso corresponde a AUTH-SSH-001.

### AUTH-SSH-003 — Permisos de `authorized_keys` y opciones de riesgo

Inspecciona las cuentas y los archivos `authorized_keys`/`authorized_keys2` incluidos en el alcance del control. Revisa:

- Directorio home y permisos relevantes.
- Directorio `.ssh`.
- Tipo, propietario y permisos del archivo de claves autorizadas.
- Opciones de clave con implicaciones de seguridad que el parser reconoce.

AirBotz no debe mostrar el material de las claves públicas en la evidencia del control. La ausencia de un archivo no significa automáticamente que una cuenta esté mal configurada: puede no utilizar autenticación por clave o no ser una cuenta interactiva. Revisa la aplicabilidad antes de cambiar permisos.

### AUTH-SSH-004 — Política de algoritmos criptográficos

Consulta las listas efectivas de cifrados, MAC y KEX. La política auditada identifica familias heredadas, entre ellas:

- Cifrados CBC y algoritmos RC4/Arcfour.
- MAC débiles basados en MD5/SHA-1 y variantes UMAC de 64 bits.
- Intercambios de claves Diffie-Hellman heredados basados en SHA-1.

Un resultado de revisión debe compararse con la versión real de OpenSSH, las capacidades de los clientes y los requisitos de interoperabilidad. No elimines algoritmos sin probar todos los clientes administrativos y automatizaciones que dependan del servidor.

### AUTH-SSH-005 — Restricciones de usuario y grupo

Lee las listas efectivas:

- `AllowUsers`
- `AllowGroups`
- `DenyUsers`
- `DenyGroups`

El control informa si existen restricciones explícitas y señala cuando no se ha configurado ninguna lista. La presencia de una lista no demuestra que sus miembros sean correctos ni que el acceso esté limitado a las personas adecuadas. Contrasta los nombres y grupos con el inventario administrativo y el procedimiento de altas/bajas.

Antes de añadir restricciones, confirma las cuentas de emergencia, los usuarios de automatización y las rutas de acceso desde bastion/jump hosts.

### AUTH-SSH-006 — Integración PAM y archivo de servicio SSH

Consulta `UsePAM` en la configuración efectiva y revisa `/etc/pam.d/sshd`. El control verifica que el archivo sea regular, tenga propietario root y no permita escritura de grupo/otros; también identifica ausencia, contenido vacío y problemas de ruta o integridad.

No reemplaces el archivo PAM por una plantilla genérica. La pila PAM de FreeBSD puede contener requisitos locales de autenticación, account, session y password. Un cambio incorrecto puede bloquear todas las autenticaciones SSH o alterar políticas de cuentas.

## 6. Interpretar la política efectiva y validar cambios manuales

### 6.1 Ver la configuración efectiva

Consulta directa de OpenSSH:

```sh
sudo /usr/sbin/sshd -T -f /etc/ssh/sshd_config
```

Filtrar opciones relevantes:

```sh
sudo /usr/sbin/sshd -T -f /etc/ssh/sshd_config | egrep '^(permitrootlogin|passwordauthentication|pubkeyauthentication|permitemptypasswords|allowtcpforwarding|allowagentforwarding|x11forwarding|disableforwarding|allowusers|allowgroups|denyusers|denygroups|usepam|loglevel|maxauthtries|logingracetime|maxstartups|clientaliveinterval|clientalivecountmax) '
```

Esta consulta imprime la política efectiva global que devuelve OpenSSH para esa invocación. No sustituye una revisión de contextos `Match` específicos.

### 6.2 Validar sintaxis sin recargar el servicio

Después de una edición manual, valida la sintaxis:

```sh
sudo /usr/sbin/sshd -t -f /etc/ssh/sshd_config
```

Un retorno sin error indica que el parser acepta la configuración. No demuestra que la política sea segura, que los usuarios puedan autenticarse o que las reglas PF permitan la conexión.

### 6.3 Secuencia segura de hardening

1. Guarda una copia preservando metadatos:
   ```sh
   sudo cp -p /etc/ssh/sshd_config /etc/ssh/sshd_config.pre-airbotz
   ```
2. Revisa los archivos `Include` y las directivas `Match`.
3. Cambia una familia de opciones cada vez.
4. Ejecuta `sshd -t`.
5. Ejecuta `sshd -T` y comprueba los valores esperados.
6. Abre una segunda conexión y prueba la autenticación administrativa real.
7. Conserva la sesión anterior hasta confirmar el nuevo acceso.
8. Solo entonces planifica una recarga controlada si es necesaria y está autorizada.

No uses `service sshd restart` como método de prueba. Un reinicio o recarga puede cortar sesiones nuevas o dejarte sin acceso si la configuración, PAM, claves, firewall o permisos son incorrectos. AirBotz no realiza ese paso.

## 7. Monitor de registros SSH

### 7.1 Fuente y límites

La ruta predeterminada documentada es:

```text
/var/log/auth.log
```

La ruta se puede cambiar mediante `ssh_log` en la configuración de AirBotz. El lector está diseñado para registros locales de syslog que contienen mensajes de los procesos OpenSSH.

En el arranque, el lector posiciona el archivo al final (EOF). **No reproduce el historial anterior al inicio del daemon.** Procesa registros completos delimitados por newline y conserva un último registro parcial hasta que se complete. Los registros que exceden el límite del lector se descartan hasta el siguiente newline y se contabilizan.

Se contemplan:

- Rotación por reemplazo/rename del archivo.
- Recuperación ante copytruncate y truncado/regrowth.
- Ausencia temporal y reaparición de la ruta.
- Errores de lectura.
- Registros parciales y registros sobredimensionados.

La existencia de contadores de salud no demuestra que syslog haya generado todos los eventos ni que no existan pérdidas antes de que AirBotz lea el archivo.

### 7.2 Contadores de estado

La respuesta `sudo airbotz status` puede exponer métricas del lector, entre ellas:

- Registros vistos, parseados y clasificados.
- Eventos desconocidos y registros malformados.
- Registros sobredimensionados y errores de lectura.
- Rotaciones y transiciones de fuente ausente/recuperada.
- Hora de última lectura y último registro.

Distingue los contadores de registro físico de los intentos representados por resúmenes de syslog. Una fuente no disponible o una tasa elevada de registros desconocidos reduce la confianza en la visibilidad.

### 7.3 Parser y clasificación

El parser es acotado, length-aware y valida el envelope syslog/sshd y los campos que extrae. Una línea válida de sshd cuyo cuerpo no está reconocido permanece como `UNKNOWN`; no se adivina la categoría mediante una coincidencia de palabras genérica.

Familias explícitamente reconocidas:

| Familia | Ejemplos de eventos normalizados | Interpretación |
|---|---|---|
| Autenticación fallida | `FAILED_PASSWORD`, `FAILED_NONE`, `FAILED_PUBLICKEY`, `FAILED_KEYBOARD_INTERACTIVE`, `FAILED_GSSAPI`, `FAILED_HOSTBASED` | Método fallido específico. |
| Autenticación aceptada | `ACCEPTED_PASSWORD`, `ACCEPTED_PUBLICKEY`, `ACCEPTED_KEYBOARD_INTERACTIVE`, `ACCEPTED_HOSTBASED`, `ACCEPTED_GSSAPI` | Método aceptado; no prueba que la cuenta sea legítima. |
| Progreso de autenticación | `PARTIAL_AUTH`, `POSTPONED_AUTH` | Estado intermedio, no un fallo independiente. |
| Usuario inválido | `INVALID_USER` | Diagnóstico de cuenta; no se suma automáticamente como otro intento. |
| PAM | `PAM_AUTH_FAILURE`, `PAM_CHECK_PASS`, `PAM_FAILURE_SUMMARY`, `PAM_MAX_RETRIES`, `PAM_ACCOUNT_DENIED`, `PAM_SESSION_ERROR` | Diagnóstico PAM; no sumar como intentos independientes sin evidencia. |
| Sesión/desconexión | `SESSION_OPENED`, `SESSION_CLOSED`, `RECEIVED_DISCONNECT`, `SERVER_DISCONNECT`, `CONNECTION_CLOSED` | Ciclo de vida y dirección del cierre. |
| Transporte/protocolo | `TRANSPORT_ERROR`, `BAD_PROTOCOL_VERSION`, `BAD_PACKET_LENGTH`, `CORRUPTED_MAC` | Fallos de transporte/protocolo; no son autenticaciones fallidas. |
| Límites del servidor | `MAXSTARTUPS_THROTTLING`, `MAXSTARTUPS_RECOVERED`, `MAXSTARTUPS_DROP`, eventos `PERSOURCE_PENALTY_*` | Estado de límites de conexión. |
| Otros diagnósticos | `SERVER_LISTENING`, `REVERSE_DNS_WARNING`, `IDENTIFICATION_MISSING`, `SSHD_ERROR`, `SSHD_FATAL` | Estado o diagnóstico del servidor. |

La lista anterior describe las familias reconocidas explícitamente por esta versión, no la gramática completa de todas las versiones OpenSSH. Mantén muestras locales de mensajes desconocidos y añade fixtures sintéticos/sanitizados antes de ampliar el parser.

### 7.4 Resúmenes de repetición de syslog

Un mensaje como `message repeated N times: [ ... ]` representa **N copias adicionales** del evento incluido. El evento original puede haberse emitido como un registro anterior separado.

- Registro ordinario: peso 1.
- Resumen con N repeticiones: peso N, no N+1.
- El resumen se procesa como una observación acotada.
- No se fabrican timestamps individuales para las copias suprimidas.
- Un resumen malformado, cero o desbordado no recibe un peso supuesto.

Por tanto, el número de registros físicos y el número de intentos representados no siempre coinciden.

## 8. Correlaciones de comportamiento SSH

### 8.1 Principios

Las reglas de comportamiento son indicadores, no veredictos de compromiso. Usan tiempo monotónico de observación del daemon para expirar ventanas; no dependen de reconstruir año/zona horaria a partir del timestamp RFC3164.

Para las reglas de fuerza bruta y spraying se utilizan eventos `FAILED_PASSWORD` con dirección IP válida y nombre de usuario parseado. Los eventos PAM, desconexiones, errores de transporte y mensajes `INVALID_USER` por sí solos no se suman como intentos de contraseña adicionales.

La regla de éxito después de fallos admite los tipos de autenticación fallida/aceptada que el detector reconoce, pero exige una identidad de conexión exacta y validada.

### 8.2 Reglas implementadas y parámetros del sample actual

| Regla | Ventana sample | Condición de disparo sample |
|---|---:|---|
| Fuerza bruta origen/cuenta | 300 s | 8 fallos de contraseña desde una IP contra el mismo usuario. |
| Password spraying desde un origen | 600 s | 8 fallos, al menos 5 usuarios distintos y máximo 2 intentos por usuario desde esa IP. |
| Fuerza bruta distribuida contra una cuenta | 900 s | 8 fallos para un usuario desde al menos 5 IP distintas y máximo 2 intentos por IP. |
| Password spraying distribuido | 1800 s | 8 fallos, al menos 5 usuarios y 5 IP; máximo 2 por usuario y 4 por IP. |
| Enumeración de cuentas inválidas | 600 s | 8 fallos asociados a usuarios inválidos, al menos 5 nombres distintos y máximo 2 por nombre. |
| Éxito después de fallos | 300 s | 3 fallos previos antes de un evento aceptado con la misma tupla de conexión. |

Estos valores son los del archivo sample versionado en esta rama. El parser de configuración valida los parámetros y el motor usa la configuración cargada. No son umbrales universales ni recomendaciones automáticas para cualquier entorno.

### 8.3 Claves de correlación y limitaciones

- Fuerza bruta origen/cuenta: IP de origen + usuario.
- Password spraying: IP de origen + conjunto de usuarios distintos.
- Fuerza bruta distribuida: usuario + conjunto de IP de origen.
- Password spraying distribuido: cardinalidad de usuarios e IP de origen con límites por dimensión.
- Enumeración inválida: IP de origen + nombres inválidos distintos.
- Éxito después de fallos: IP de origen + puerto de origen + usuario + tipo de proceso sshd + PID.

La regla de éxito posterior exige la coincidencia exacta de la tupla, incluidos PID y rol de proceso (`sshd`, `sshd-session` o `sshd-auth`). Si falta uno de esos campos, no se inventa ni se correlaciona por IP solamente. NAT, proxies, puertos reutilizados, workers concurrentes y registros incompletos pueden afectar la interpretación.

### 8.4 Capacidad y visibilidad parcial

El detector mantiene un anillo acotado de 4096 observaciones y estructuras auxiliares de tamaño limitado. Cuando se produce presión de capacidad/evicción, la visibilidad se marca como degradada durante el intervalo correspondiente. Esto evita que el motor afirme que dispone de todo el historial necesario.

La ausencia de degradación conocida no demuestra visibilidad completa: puede haber pérdidas en syslog, en el lector, en el parser o antes de que el evento llegue al archivo.

## 9. Bloqueo SSH opcional mediante PF

### 9.1 Separación respecto a la detección

El bloqueo no es parte inseparable de la auditoría ni de las seis reglas de detección. Es una ruta independiente y de alto impacto.

La implementación de bloqueo consume eventos explícitos `FAILED_PASSWORD` con IP de origen validada. No convierte cualquier error PAM, error de transporte o usuario inválido en una orden de bloqueo.

### 9.2 Configuración y salvaguardas

El sample versionado actualmente contiene:

```ini
enable_pf=true
automatic_blocking=true
ssh_block_threshold=8
ssh_block_window_seconds=300
ssh_block_temp_seconds=600
ssh_block_temp_level2_seconds=3600
ssh_block_temp_level3_seconds=86400
ssh_block_promotion_window_seconds=604800
ssh_block_permanent_after=4
```

**Advertencia crítica:** el sample activa PF y bloqueo automático. No lo copies y actives sin revisar cada opción y las tablas PF declaradas. Los defaults internos cuando se omiten las opciones son distintos y mantienen PF/bloqueo desactivados.

El mecanismo de exclusión `ssh_block_exempt_addresses` admite direcciones IPv4/IPv6 exactas (no CIDR) y está limitado por la implementación. Comprueba la IP de origen que realmente ve sshd; una IP NAT o bastion compartida puede representar varios usuarios. La lista de exclusión no sustituye un inventario de identidades confiables.

La lógica de escalado conserva estado de recurrencia en almacenamiento privado y puede promover bloqueos temporales a niveles superiores o permanentes conforme a los parámetros. Un cambio de política puede cortar la administración remota.

### 9.3 Parámetros y escalado del bloqueo

Los parámetros del sample que controlan la escalada son:

| Clave | Sample | Significado |
|---|---:|---|
| `ssh_block_threshold` | 8 | Eventos de fallo por origen que disparan una escalada. |
| `ssh_block_window_seconds` | 300 | Ventana de conteo inicial. |
| `ssh_block_temp_seconds` | 600 | Duración de la primera entrada temporal (10 minutos). |
| `ssh_block_temp_level2_seconds` | 3600 | Duración del segundo nivel (1 hora). |
| `ssh_block_temp_level3_seconds` | 86400 | Duración del tercer nivel temporal (24 horas). |
| `ssh_block_promotion_window_seconds` | 604800 | Ventana de recurrencia (7 días). |
| `ssh_block_permanent_after` | 4 | Cruces de umbral dentro de la ventana antes de promover a permanente. |

La lista `ssh_block_exempt_addresses` admite hasta 16 direcciones IPv4/IPv6 exactas, separadas por comas; no admite CIDR ni nombres DNS. La exención se aplica a la dirección que el servidor SSH observa, no necesariamente a la IP privada del usuario detrás de NAT.

Si se cambia esta configuración, los nuevos valores entran en vigor al volver a cargar la configuración del daemon AirBotz. Eso es distinto de modificar o reiniciar `sshd`. La recarga/reinicio de AirBotz también es una acción operativa y requiere planificación y autorización.

### 9.4 Requisitos antes de considerar activarlo

No habilites el bloqueo automático hasta que se hayan revisado y aprobado expresamente:

- Ownership y declaración de las tablas PF utilizadas por AirBotz.
- Reglas PF reales que consumen esas tablas.
- Exenciones de loopback, administración, VPN, bastion y recuperación.
- Riesgo de NAT compartido y cambios de IP.
- Persistencia, expiración, promoción y rollback.
- Procedimiento de emergencia para recuperar el acceso.
- Registro auditable de cada decisión y prueba de que no se eliminan entradas de otros administradores.

La documentación de producción mantiene el bloqueo PF separado del piloto de monitorización. Un test sintético o un `PASS` del motor de auditoría no autoriza activar el bloqueo.

### 9.5 Recuperación ante un bloqueo administrativo

Utiliza primero consola local o acceso out-of-band. No dependas de la conexión SSH que puede estar bloqueada.

Si el daemon AirBotz responde, identifica la lista que contiene la dirección exacta:

```sh
sudo airbotz ip list
sudo airbotz status
```

Elimina únicamente la dirección afectada de la lista correspondiente. Los dos comandos siguientes son alternativas; ejecuta solo el que coincida con la lista donde aparece:

```sh
sudo airbotz ip remove <exact-address> temporary
sudo airbotz ip remove <exact-address> permanent
sudo airbotz status
```

Si el daemon o el socket no responden, utiliza consola y detén AirBotz antes de cualquier intervención manual:

```sh
sudo service airbotz stop
```

Conserva una copia root-only del `storage_dir` completo antes de continuar. No edites ni borres archivos de estado a ciegas y no vacíes tablas PF completas. Inspecciona la tabla exacta y sigue el procedimiento de recuperación del [contrato operativo PF](PF_OPERATOR_CONTRACT.md). Mantén `automatic_blocking=false` hasta revisar las exenciones y demostrar que existe una ruta de recuperación funcional.

## 10. Procedimiento recomendado de hardening manual

AirBotz actualmente detecta y recomienda; el administrador decide y aplica. Utiliza este orden:

### Fase A — Identidad y acceso

- Identifica las cuentas administrativas que necesitan SSH.
- Revisa UID, grupos privilegiados, shell, estado y propiedad de cada cuenta.
- Comprueba las claves autorizadas y su propietario.
- Asegura que existe un método de recuperación independiente.
- Comprueba el origen de conexión que sshd observa realmente.

### Fase B — Autenticación

- Revisa `PermitRootLogin` según el modelo administrativo.
- Comprueba `PermitEmptyPasswords`.
- Comprueba `PasswordAuthentication`, `PubkeyAuthentication`, `KbdInteractiveAuthentication` y `AuthenticationMethods`.
- Verifica PAM y los requisitos de segundo factor si existen.
- No elimines el último método probado antes de validar el alternativo.

### Fase C — Exposición y forwarding

- Revisa `AllowTcpForwarding`, `AllowAgentForwarding`, `X11Forwarding`, `AllowStreamLocalForwarding`, `PermitTunnel`, `GatewayPorts`, `PermitOpen`, `PermitListen` y `DisableForwarding`.
- Determina si el host necesita forwarding para bastion, túneles, administración o automatización.
- No deshabilites capacidades necesarias sin mapear dependencias.

### Fase D — Resistencia y logging

- Revisa `MaxAuthTries`, `LoginGraceTime`, `MaxStartups`, `MaxSessions`, `ClientAliveInterval` y `ClientAliveCountMax`.
- Revisa `LogLevel` y el flujo de logs hacia syslog.
- Evita límites tan estrictos que bloqueen automatizaciones o usuarios legítimos.

### Fase E — Criptografía

- Revisa las listas efectivas de cifrados, MAC y KEX.
- Retira algoritmos heredados solo después de comprobar clientes y automatizaciones.
- No pegues una lista genérica de Internet sin comparar la versión OpenSSH instalada.

### Fase F — Archivos y PAM

- Asegura propietario root y ausencia de escritura no autorizada en configuración e includes.
- Revisa permisos de homes, `.ssh` y `authorized_keys`.
- Revisa las opciones de cada clave autorizada.
- Inspecciona `/etc/pam.d/sshd` y conserva la política PAM propia del host.

### Fase G — Validación

- Ejecuta los seis controles SSH de AirBotz.
- Ejecuta `sshd -t`.
- Inspecciona `sshd -T` y contextos `Match` relevantes.
- Prueba una segunda sesión administrativa.
- Conserva abierta la sesión original hasta completar la validación.
- Documenta cada cambio y su plan de reversión.

## 11. Auditoría offline del parser de logs

La utilidad opcional `tests/audit_ssh_log` permite medir la clasificación de una instantánea local sin conectar el archivo a producción.

Compilar y ejecutar su regresión sintética:

```sh
cd ~/Projects/airbotz
make tests/audit_ssh_log
make test-ssh-log-audit
```

Auditar una copia estable del log:

```sh
sudo ./tests/audit_ssh_log /ruta/local/auth.log.snapshot
```

El informe es agregado y no imprime líneas, usuarios, IP, hostname, PID ni campos extraídos. Comprueba `file_changed_during_scan`; si es `yes`, descarta el resultado y repite sobre una copia estable.

Distingue:

- Registros completados, parseados, clasificados, desconocidos y malformados.
- Registros sobredimensionados, líneas vacías y bytes parciales finales.
- Tipos de evento.
- Proceso/severidad de registros desconocidos.
- Huellas estructurales agregadas de mensajes desconocidos.
- Peso de eventos y resúmenes de repetición.

El helper analiza el archivo desde el principio. No es directamente comparable con STATUS del daemon, que comienza en EOF y solo cuenta lo leído desde ese momento. No compartas ni subas logs reales; utiliza únicamente agregados saneados.

## 12. Pruebas y evaluación SSH

Objetivos del Makefile relevantes:

```sh
make tests/test_ssh
make tests/test_ssh_detection
make tests/test_ssh_rotation
make tests/test_ssh_blocking
make test-ssh-log-audit
make fuzz-ssh
make bench-ssh-detection
make eval-ssh-detection
```

- `tests/test_ssh`: parser SSH.
- `tests/test_ssh_detection`: correlaciones y límites del detector.
- `tests/test_ssh_rotation`: lector y recuperación de rotación.
- `tests/test_ssh_blocking`: lógica de almacenamiento y bloqueo en entorno de prueba.
- `test-ssh-log-audit`: auditoría offline del parser con fixture sintético.
- `fuzz-ssh`: fuzzing acotado con Clang/libFuzzer.
- `bench-ssh-detection`: benchmark sintético; no es una garantía de capacidad.
- `eval-ssh-detection`: escenarios sintéticos etiquetados y matriz de confusión; no es una certificación de precisión en producción.

Ejecutar el conjunto de pruebas general desde el árbol de trabajo:

```sh
make
make test
```

No uses `make clean` como paso rutinario: elimina objetos y binarios de pruebas. Los resultados `SKIP` no cuentan como `PASS`; registra qué pruebas privilegiadas no se ejecutaron.

## 13. Diagnóstico

| Síntoma | Comprobación inicial |
|---|---|
| `AUTH-SSH-001` devuelve `ERROR` | Comprueba disponibilidad de `/usr/sbin/sshd`, sintaxis, permisos y rutas Include. |
| `AUTH-SSH-002` avisa de rutas inseguras | Revisa propietario, permisos, tipo de archivo y directorios padre de cada configuración. |
| `AUTH-SSH-003` avisa de authorized_keys | Revisa home, `.ssh`, archivo, propietario, permisos y opciones de clave. |
| `AUTH-SSH-004` advierte de algoritmos | Inspecciona listas efectivas y compatibilidad de clientes antes de cambiar. |
| `AUTH-SSH-005` informa que no hay restricciones | Decide si la política de usuarios/grupos debe limitar el acceso; comprueba automatizaciones. |
| `AUTH-SSH-006` avisa de PAM | Inspecciona `UsePAM`, `/etc/pam.d/sshd`, propietario, permisos y contenido. |
| No aparecen eventos recientes | Comprueba `ssh_log`, permisos, actividad de syslog y estado del lector. Recuerda que el daemon comienza en EOF. |
| Muchos eventos desconocidos | Identifica localmente la familia de mensaje y versión OpenSSH; no compartas registros crudos. |
| No hay hallazgos pese a intentos conocidos | Comprueba que el método genera `Failed password`, que hay IP/usuario parseables, que el intervalo está dentro de la ventana y que el anillo no está degradado. |
| Se bloqueó una IP administrativa | Utiliza la consola o ruta de recuperación aprobada y el procedimiento PF documentado; no borres tablas completas ni entradas ajenas. |

## 14. Criterios de preparación para producción

El objetivo razonable inicial es monitorización SSH, no bloqueo automático. Antes de declarar listo un despliegue:

- Confirmar FreeBSD/OpenSSH exactos y registrar el commit.
- Revisar la configuración y permisos reales del host.
- Medir mensajes desconocidos/malformados con muestras locales representativas.
- Probar rotación, copytruncate, archivo ausente/reaparecido y registros parciales.
- Validar escenarios benignos y maliciosos etiquetados.
- Medir falsos positivos, falsos negativos, retraso, CPU, memoria y pérdida de eventos.
- Probar reinicio del daemon AirBotz y recuperación de lector en entorno controlado.
- Documentar retención, privacidad y acceso a los informes.
- Mantener PF response desactivado hasta superar una aprobación separada.

La detección de comportamiento no debe publicitarse como precisión de producción sin un corpus etiquetado representativo y métricas reproducibles. Los benchmarks sintéticos son evidencia de rendimiento en ese escenario, no una garantía de rendimiento general.


## 15. Lista formal de aceptación

The following gates are intentionally separate. An unchecked item is open; it must not be described as passed merely because a focused unit test or a build succeeded.

### G1 — Corrección del parser y del lector

- [ ] Complete the grammar and negative-case audit for the supported FreeBSD/OpenSSH release matrix.
- [ ] Add sanitized fixtures for message variants actually observed on each supported target.
- [ ] Measure unknown, malformed and oversized records against local reference logs without exporting raw logs.
- [ ] Verify partial lines, rotation, copytruncate, missing/reappearing source, read errors and recovery.
- [ ] Run and record a bounded fuzz campaign on the exact release commit.
- [ ] Record message coverage and known parser blind spots.

### G2 — Calidad de detección

- [ ] Build labelled benign and attack scenarios using synthetic or sanitized data.
- [ ] Verify exact counts, threshold crossings, expiry, eviction and duplicate suppression for every rule.
- [ ] Measure false positives, false negatives, precision and recall.
- [ ] Tune thresholds and document operator-managed source context for the target environment.
- [ ] Confirm success-after-failure is correlation evidence, not proof of compromise.
- [ ] Confirm missing fields and ambiguous connection identities are never fabricated.

### G3 — Daemon, configuración y límites de privilegios

- [ ] Review config parsing, duplicate/unknown keys, numeric ranges, path validation and invalid combinations.
- [ ] Verify ownership and permissions for config, log, storage, PID and socket paths.
- [ ] Verify signal handling, shutdown, resource cleanup and single-instance behavior.
- [ ] Verify IPC peer credentials, framing limits, deadlines and error paths.
- [ ] Confirm startup restore and runtime operation do not alter unrelated PF rules/tables.
- [ ] Confirm the daemon remains disabled until the operator explicitly enables it and does not change sshd settings.

### G4 — Piloto integral de solo monitorización

- [ ] Use an isolated test configuration and test log source; do not mutate production PF state.
- [ ] Validate STATUS counters and source-health transitions against known synthetic input.
- [ ] Run representative benign traffic and controlled authentication-failure scenarios.
- [ ] Measure CPU, resident memory, I/O, processing delay, event loss and saturation behavior.
- [ ] Exercise AirBotz daemon restart and host reboot recovery in a disposable environment.
- [ ] Operate in monitor-only mode for an agreed observation period and review findings.
- [ ] Define alert handling and evidence-retention policy.

### G5 — Publicación y reversión

- [ ] Freeze the exact commit and record FreeBSD release, architecture and compiler.
- [ ] Run the production build and full test suite on that commit; record privileged tests that were skipped.
- [ ] Run and record fuzz/load tests required by the release policy.
- [ ] Review the final diff, sample configuration, rc.d script, install/uninstall behavior and permissions.
- [ ] Publish installation, upgrade, disable, rollback and troubleshooting instructions.
- [ ] Obtain explicit operator approval before production deployment.

**PF response is a separate release gate.** It additionally requires a proven PF table ownership model, safe behavior with concurrent writers, protected management/recovery paths, dry-run preview, expiry, audit records, operator override and tested emergency disable. Monitor-only acceptance does not approve automatic blocking.

## 16. Referencias de implementación

| Área | Código/documentación |
|---|---|
| Catálogo y ejecución de controles | `src/audit_engine.c`, `include/audit_engine.h` |
| Parser y contrato de eventos | `src/ssh/ssh_parser.c`, `include/ssh_parser.h` |
| Lector de auth log | `src/ssh/ssh.c`, `include/ssh.h` |
| Correlación de comportamiento | `src/ssh/ssh_detection.c`, `include/ssh_detection.h` |
| Respuesta PF | `src/ssh/ssh_blocking.c`, `include/ssh_blocking.h` |
| Configuración y límites | `src/config.c`, `config/airbotz.conf` |
| CLI y helper offline | `src/main.c`, `tests/audit_ssh_log.c` |
| Pruebas | `tests/test_ssh*.c`, `tests/test_ssh_log_audit.sh` |

### Documentación externa de referencia

- [FreeBSD Handbook — Security](https://docs.freebsd.org/en/books/handbook/security/): contexto oficial de seguridad de FreeBSD y OpenSSH.
- [FreeBSD manual — sshd(8)](https://man.freebsd.org/cgi/man.cgi?query=sshd&sektion=8): opciones y comportamiento del servidor OpenSSH en FreeBSD.
- [Guía complementaria de hardening SSH para FreeBSD](https://www.freebsdsoftware.org/blog/secure-ssh-freebsd.html): referencia secundaria; valida siempre cada opción con el manual y la versión instalada.

Estas referencias no sustituyen la comprobación del comportamiento real de la versión OpenSSH instalada ni los límites descritos en este documento.

---

**Regla de mantenimiento:** cualquier cambio en controles `AUTH-SSH-001..006`, parser, lector, correlaciones, umbrales, bloqueo o pruebas debe actualizar este documento. No mantengas políticas SSH paralelas en documentos independientes.
