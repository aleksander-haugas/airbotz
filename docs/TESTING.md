# AirBotz — Catálogo completo de pruebas y validación

**Fecha de revisión:** 2026-12-14  
**Rama revisada:** `rebuild/minimal-pf-ssh`  
**Commit de referencia:** `02165907ebe92f3955d0bbb230029650a417a3ab`  
**Plataforma de validación declarada por el proyecto:** FreeBSD 15.1-RELEASE-p8 amd64

Este documento es el índice canónico de las pruebas, harnesses, evaluaciones, benchmarks y herramientas de validación que existen en el repositorio. Se ha contrastado con el `Makefile` y el árbol `tests/` del commit indicado.

El inventario describe qué se compila o ejecuta según las reglas del repositorio. **No afirma que todas las pruebas se hayan ejecutado en esta revisión**, ni que sus resultados actuales sean PASS. Para conocer qué se ejecutó realmente, registra el commit exacto, la plataforma y la salida completa del operador.

## 1. Resumen de ejecución

| Comando | Alcance |
|---|---|
| `make` | Construye el daemon `airbotz` y la utilidad `airbotz-integrity-sign`. No ejecuta pruebas. |
| `make test` | Ejecuta el conjunto ordinario definido por el target `test`: pruebas unitarias, integración, scripts de instalación/rc.d/notificaciones, lanzadores y lógica de actividad de GUI. |
| `make gui` | Compila el dashboard Qt 6. No forma parte de `make`. |
| `make test-pf-live` | Compila una prueba PF contra el sistema real; la ejecución se hace manualmente y requiere revisar primero sus efectos. |
| `make test-ssh-log-audit` | Compila y ejecuta la auditoría offline del parser de logs SSH. |
| `make test-integrity-audit-signature` | Compila y ejecuta el test de integración de firma de manifiestos con el motor de auditoría. |
| `make fuzz-ssh` | Ejecuta libFuzzer sobre el parser SSH con un corpus copiado a un directorio temporal. |
| `make bench-ssh-detection` | Ejecuta el benchmark del detector SSH. No es un test PASS/FAIL. |
| `make eval-ssh-detection` | Ejecuta escenarios sintéticos etiquetados y genera métricas/confusion matrix; no es una puerta PASS/FAIL. |

### Dependencias de Qt

El ejecutable del dashboard es opcional: `make` y la instalación normal no lo construyen ni lo instalan. Sin embargo, **el target actual `make test` sí incluye `test-jail-activity` y `test-service-activity`**, que compilan con Qt 6 Core. Por tanto, el conjunto ordinario requiere `pkg-config`, Qt6Core y un compilador C++ compatible. No requiere Qt6Widgets ni Qt6Network salvo que se construya el dashboard con `make gui`.

## 2. Qué ejecuta exactamente `make test`

El target `test` depende de:

- Construcción de `airbotz` y `airbotz-integrity-sign`.
- Filtros de inventario CLI y fallback de configuración CLI.
- Pruebas de red, PF, SSH, almacenamiento, gestor de direcciones, IPC, configuración y logger.
- Ciclo de vida del core y STATUS.
- Motor de auditoría y motor de vulnerabilidades/VuXML.
- Base de datos, baseline, scanner, comparación y perfil de integridad.
- Firma Ed25519.
- Scripts de rc.d, instalación, frontend de notificaciones, publicador/integración de notificaciones.
- Pruebas de actividad de jail y servicios en GUI.
- Lanzadores de interfaces.
- IPC de solo lectura.

Después de compilar las dependencias, el target ejecuta explícitamente los binarios unitarios de SSH, red, PF, almacenamiento, direcciones, IPC, configuración, logger, ciclo de vida, STATUS, auditoría, vulnerabilidades e integridad. Los targets auxiliares ejecutan sus propios scripts durante la fase de dependencias.

### Lista de pruebas del conjunto ordinario

| Área | Fuente / ejecutable | Cobertura principal |
|---|---|---|
| CLI | `tests/test_cli_inventory_filters.sh` | Validación de argumentos y filtros de inventario ARP/IPv6. |
| CLI | `tests/test_cli_config_fallback.sh` | Fallback de configuración y rechazo de una ruta de auditoría no permitida. |
| SSH | `tests/test_ssh.c` → `tests/test_ssh` | Parser de eventos SSH y clasificación de registros. |
| SSH | `tests/test_ssh_detection.c` → `tests/test_ssh_detection` | Correlación de patrones, ventanas, límites y estado del detector. |
| SSH | `tests/test_ssh_rotation.c` → `tests/test_ssh_rotation` | Lector de logs, rotación y recuperación ante cambios del archivo. |
| SSH/PF | `tests/test_ssh_blocking.c` → `tests/test_ssh_blocking` | Lógica de bloqueo y persistencia bajo macros de prueba; no valida una política PF de producción. |
| Red | `tests/test_net_packet.c` → `tests/test_net_packet` | Parsing de paquetes y validación de límites/protocolos. |
| Red | `tests/test_network_context.c` → `tests/test_network_context` | Estado y correlación de contexto de red. |
| Red | `tests/test_network_ipv6_udp_scan.c` → `tests/test_network_ipv6_udp_scan` | Observaciones de patrones de exploración UDP/IPv6. |
| PF | `tests/test_pf_rules.c` → `tests/test_pf_rules` | Parser y análisis estructural de reglas PF. |
| PF | `tests/test_pf.c` → `tests/test_pf` | Operaciones PF aisladas mediante `AIRBOTZ_PF_TESTING`; no sustituye la prueba live. |
| Persistencia | `tests/test_storage.c` → `tests/test_storage` | Persistencia, reemplazo, recuperación y rutas de fallo del almacenamiento. |
| Direcciones | `tests/test_address_manager.c` → `tests/test_address_manager` | Gestión de direcciones y coordinación con almacenamiento/PF de prueba. |
| IPC | `tests/test_ipc.c` → `tests/test_ipc` | Protocolo y controles del IPC administrativo bajo macro de prueba. |
| IPC | `tests/test_readonly_ipc.c` → `tests/test_readonly_ipc` | Protocolo y allow-list del IPC de solo lectura. |
| Configuración | `tests/test_config.c` → `tests/test_config` | Parsing y validación de configuración. |
| Logging | `tests/test_logger.c` → `tests/test_logger` | Comportamiento del logger y manejo de rutas. |
| Core | `tests/test_core_lifecycle.c` → `tests/test_core_lifecycle` | Ciclo de vida, worker de auditoría y ruta de notificaciones bajo macros de prueba. |
| Core/STATUS | `tests/test_status.c` → `tests/test_status` | Integración y contrato de la respuesta STATUS. |
| Auditoría | `tests/test_audit_engine.c` → `tests/test_audit_engine` | Catálogo, metadatos de plataforma, cuentas, SSH, kernel, almacenamiento, archivos, servicios, BSM y PF. |
| Vulnerabilidades | `tests/test_vulnerability_inventory.c` → `tests/test_vulnerability_inventory` | Inventario local de paquetes y contrato de datos. |
| Vulnerabilidades | `tests/test_vulnerability_vuxml.c` → `tests/test_vulnerability_vuxml` | Parsing/correlación de VuXML y datos de vulnerabilidad. |
| Integridad | `tests/test_integrity_db.c` → `tests/test_integrity_db` | Base de datos y registros de integridad. |
| Integridad | `tests/test_integrity_baseline.c` → `tests/test_integrity_baseline` | Creación y verificación de baseline. |
| Integridad | `tests/test_integrity_scan.c` → `tests/test_integrity_scan` | Escaneo y límites de inventario de archivos. |
| Integridad | `tests/test_integrity_compare.c` → `tests/test_integrity_compare` | Comparación de snapshots y detección de drift. |
| Integridad | `tests/test_integrity_profile.c` → `tests/test_integrity_profile` | Perfiles, selección de rutas y comportamiento del scanner. |
| Firma | `tests/test_integrity_signature_verify.c` → `tests/test_integrity_signature_verify` | Verificación criptográfica de firmas Ed25519. Se invoca desde `test-integrity-sign`. |
| Firma | `tests/test_integrity_signature.sh` | Flujo de generación/verificación de firma detached con la utilidad CLI. |
| rc.d | `tests/test_rcd.sh` | Integración con `rc.subr`/daemon(8) de FreeBSD; puede hacer SKIP fuera de FreeBSD. |
| Instalación | `tests/test_install.sh` | Layout, archivos y permisos en un `DESTDIR` desechable. |
| Notificaciones | `tests/test_notify_frontend.sh` | Frontend/script de notificaciones. |
| Notificaciones | `tests/test_notify_publisher.c` → `tests/test_notify_publisher` | Publicación y validación de registros de notificación. |
| Notificaciones | `tests/test_notify_integration.c` + `tests/test_notify_integration.sh` | Integración del publicador con el flujo de notificaciones. |
| Lanzadores | `tests/test_interface_launchers.sh` | Lanzadores independientes de CLI/GUI/notificaciones. |
| GUI | `tests/test_jail_activity.cpp` → `tests/test_jail_activity` | Lógica de transición/actividad de jails. |
| GUI | `tests/test_service_activity.cpp` → `tests/test_service_activity` | Lógica de transición/actividad de servicios. |

## 3. Pruebas y herramientas optativas (fuera de `make test`)

| Comando | Fuente | Propósito y límites |
|---|---|---|
| `make test-pf-live` | `tests/test_pf_live.c` → `tests/test_pf_live` | Compila la prueba contra PF real. Su ejecución puede añadir y retirar una dirección de documentación en las tablas AirBotz configuradas. No ejecutarla sin revisar configuración, tablas y efectos exactos. |
| `make test-ssh-log-audit` | `tests/audit_ssh_log.c`, `tests/test_ssh_log_audit.sh` | Auditoría offline del parser con entrada de prueba. No conecta el log de producción al daemon. |
| `make test-integrity-audit-signature` | `tests/test_integrity_audit_signature.c`, `tests/test_integrity_audit_signature.sh` | Integra firma/verificación de manifiestos con el resultado del motor de auditoría. No forma parte de `make test`. |
| `make fuzz-ssh` | `tests/fuzz_ssh_parser.c`, `tests/fuzz_ssh_corpus/*` | Compila con Clang/libFuzzer, copia seeds a un directorio temporal y ejecuta hasta 60 segundos. Requiere soporte `-fsanitize=fuzzer,address,undefined`. |
| `make bench-ssh-detection` | `tests/bench_ssh_detection.c` | Mide rendimiento del detector; resultado de rendimiento, no prueba funcional PASS/FAIL. |
| `make eval-ssh-detection` | `tests/eval_ssh_detection.c` | Evalúa escenarios sintéticos etiquetados y genera métricas/confusion matrix; no es una puerta PASS/FAIL ni sustituye corpus real representativo. |

### Corpus de fuzz SSH

`tests/fuzz_ssh_corpus/` contiene seeds versionados para distintos registros/eventos SSH, incluidos autenticaciones aceptadas/rechazadas, desconexiones, usuarios inválidos, fallos PAM, IPv6 y avisos de reverse DNS. El target `fuzz-ssh` copia los seeds a un directorio temporal para evitar que libFuzzer modifique el corpus versionado. No borrar ni reemplazar estos fixtures como parte de una limpieza rutinaria.

## 4. Archivos de test que no son targets autónomos

- `tests/test_integrity_audit_signature.c` y su script se ejecutan a través de `make test-integrity-audit-signature`.
- `tests/test_integrity_signature_verify.c` se compila como dependencia de `make test-integrity-sign`.
- `tests/test_notify_integration.c` se compila y se ejecuta mediante `make test-notify-integration`.
- `tests/test_jail_activity.cpp` y `tests/test_service_activity.cpp` validan lógica de presentación/actividad; no prueban el dashboard Qt completo ni su IPC en runtime.
- `tests/audit_ssh_log.c` es una herramienta de auditoría offline, no un test unitario convencional.
- `tests/bench_ssh_detection.c` y `tests/eval_ssh_detection.c` son herramientas de medición/evaluación, no criterios automáticos de aprobación.
- `tests/fuzz_ssh_corpus/` son datos de entrada; no ejecutables.

## 5. Requisitos, privilegios y clasificación de resultados

- Ejecutar en la plataforma objetivo declarada: FreeBSD 15.1-RELEASE-p8 amd64. Los resultados en otra plataforma no demuestran compatibilidad con FreeBSD.
- Usar `make test` desde la raíz del repositorio. No usar `make clean` ni borrar ejecutables/corpus/fixtures como preparación automática.
- Algunos tests de integración o de IPC necesitan root o capacidades de sistema. Según el entorno pueden informar `SKIP`, o no poder completar una ruta privilegiada. Registrar el nombre exacto del test y el motivo.
- `SKIP` no es `PASS`. Un test que no pudo ejecutarse no aporta evidencia de que el comportamiento esté correcto.
- `make test` no ejecuta el test PF live, el fuzzing, el benchmark, la evaluación etiquetada, la auditoría SSH offline ni la integración de firma con auditoría.
- Un test PF aislado con macros de prueba no prueba que las reglas cargadas del host bloqueen el tráfico previsto.
- Las pruebas Qt de actividad no validan toda la interfaz, su presentación, accesibilidad ni el funcionamiento del socket en un escritorio real.
- Los tests sintéticos SSH no establecen por sí solos tasas de falsos positivos/negativos ni calidad de detección en producción.
- Los tests unitarios del motor de auditoría no demuestran que todos los comandos del host estén disponibles o que cada check pueda recoger evidencia en toda configuración.
- Un build correcto no demuestra funcionamiento del servicio instalado, recuperación operacional, compatibilidad con todas las versiones FreeBSD ni preparación para producción.

## 6. Procedimiento recomendado de validación

1. Registrar `git rev-parse HEAD`, rama, `uname -a`, versión de compilador y disponibilidad de dependencias.
2. Compilar y ejecutar `make test`; conservar la salida completa y el código de retorno.
3. Revisar cada `SKIP`, warning y error por separado. No resumir SKIP como PASS.
4. Ejecutar los targets optativos pertinentes en entorno controlado: especialmente fuzzing, evaluación SSH y pruebas de firma de auditoría.
5. Ejecutar `make gui` solo cuando se esté validando el dashboard completo; no confundirlo con las pruebas Qt de actividad incluidas en `make test`.
6. Ejecutar `make test-pf-live` solo tras revisar el código y confirmar los nombres de las tablas PF configuradas y el efecto exacto sobre el sistema.
7. Registrar resultados con el commit exacto. Si el código cambia, los resultados anteriores no validan el nuevo commit.
8. Para una aceptación de producción, añadir pruebas de carga, pérdida de eventos, memoria/CPU/I/O, recuperación, compatibilidad y corpus etiquetados representativos.

## 7. Historial de validación conocido

El estado del proyecto mantiene un registro de resultados compartidos por el operador en [PROJECT_STATUS.md](PROJECT_STATUS.md). Entre los resultados comunicados en sesiones anteriores figuran builds de daemon/GUI, tests dedicados de actividad, pruebas del motor de auditoría y una ejecución completa de `make test` en un estado anterior. Algunos tests privilegiados fueron reportados como SKIP al ejecutarse sin root.

Esos resultados son **históricos y ligados al código de aquel momento**. Este documento no afirma que se hayan vuelto a ejecutar en el commit de referencia. Antes de declarar una validación actual, debe recibirse y registrar la salida de la ejecución actual.

## 8. Mantenimiento del catálogo

Cuando se añada, retire o cambie una prueba:

- Actualizar este documento en el mismo cambio que modifica el `Makefile` o los archivos de test.
- Indicar si el test forma parte de `make test` o es optativo.
- Documentar dependencias externas, privilegios, efectos sobre el sistema y comportamiento SKIP.
- Mantener fixtures, corpora, scripts, harnesses y benchmarks versionados.
- No declarar cobertura de una funcionalidad solo porque exista un archivo de test con nombre relacionado: comprobar qué código compila, qué rutas ejecuta y qué asserts valida.
