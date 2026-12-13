# AirBotz — guía unificada de seguridad, integración y operación de PF

Este es el documento normativo único de PF para AirBotz. Reúne el contrato de integración, la gestión de direcciones, el análisis de divergencias, la recuperación, la auditoría de reglas y el alcance del parser independiente. AirBotz administra el contenido de dos tablas; **no crea, habilita ni reescribe el ruleset del host**. Las secciones de parser describen análisis estructural offline/observacional, no una evaluación completa de la política efectiva.

## 1. Propiedad y nombres de tablas

- La tabla temporal se configura mediante `pf_temp_table` (muestra: `airbotz_temp`).
- La tabla permanente se configura mediante `pf_perm_table` (muestra: `airbotz_perm`).
- Los nombres deben coincidir exactamente entre la configuración activa de AirBotz y el ruleset PF.
- Las tablas deben declararse como persistentes para que existan aunque estén vacías:

```pf
table <airbotz_temp> persist
table <airbotz_perm> persist
```

- No reutilizar estas tablas para listas ajenas a AirBotz. AirBotz no puede demostrar propiedad exclusiva si otro administrador o proceso también las modifica.
- AirBotz no elimina entradas desconocidas ni garantiza sincronización atómica frente a escritores PF externos.

## 2. Familia IPv4/IPv6 y dirección bloqueada

PF admite direcciones IPv4 e IPv6 en tablas. AirBotz valida y administra ambas familias; el ruleset debe contemplar las dos en la dirección y el punto de filtrado deseados.

Ejemplo de bloqueo de tráfico entrante cuyo origen figure en cualquiera de las tablas:

```pf
block in quick from <airbotz_temp> to any
block in quick from <airbotz_perm> to any
```

Este ejemplo bloquea **orígenes entrantes**. No bloquea automáticamente conexiones salientes hacia esas direcciones ni demuestra que todas las interfaces, familias o rutas del host estén cubiertas. Si la política del operador requiere otro sentido, protocolo, interfaz o familia, debe definir reglas adicionales explícitas y revisarlas por separado.

## 3. Orden y alcance de las reglas

- Las reglas deben estar en el ruleset o anchor que realmente procesa el tráfico relevante.
- En PF, las reglas se evalúan en orden; una regla marcada `quick` termina la evaluación para el paquete cuando coincide. Las reglas anteriores con `quick`, anchors y reglas de traducción pueden cambiar el resultado efectivo.
- Colocar las reglas de AirBotz antes de reglas `quick pass` que pudieran aceptar el mismo tráfico. No asumir que añadir una regla al final del archivo principal prevalece sobre anchors o reglas cargadas posteriormente.
- Revisar por separado tráfico entrante y saliente, IPv4 e IPv6, interfaces y tráfico local. No ampliar el alcance sin una decisión explícita.
- Mantener la política de filtrado existente; no sustituir un ruleset funcional por este ejemplo parcial.

## 4. Verificar que la tabla y la regla tienen efecto

Ejecutar como root. Sustituir los nombres si la configuración activa utiliza otros:

```sh
sudo pfctl -s info
sudo pfctl -s Tables
sudo pfctl -t airbotz_temp -T show
sudo pfctl -t airbotz_perm -T show
sudo pfctl -vvsr
sudo pfctl -a '*' -vvsr
```

Comprobar que:
1. PF informa `Status: Enabled`.
2. Ambas tablas existen y contienen las direcciones esperadas.
3. Las reglas cargadas hacen referencia a los nombres exactos de las tablas.
4. La dirección, familia, interfaz y sentido de las reglas coinciden con la política que se pretende aplicar.
5. Los contadores de las reglas cambian al observar tráfico de prueba controlado que debería coincidir.

Para comprobar si una dirección está presente en una tabla, sin modificarla:

```sh
sudo pfctl -t airbotz_temp -T test 192.0.2.10
sudo pfctl -t airbotz_perm -T test 2001:db8::10
```

Las direcciones anteriores son ejemplos TEST-NET/documentación; reemplazarlas por direcciones de laboratorio autorizadas. `-T test` comprueba pertenencia a la tabla, no que un paquete real vaya a ser bloqueado.

La confirmación de bloqueo efectivo requiere correlacionar una prueba controlada con la regla aplicable y sus contadores (y, si el ruleset registra esos paquetes, con la evidencia de pflog). No probar contra la conexión administrativa remota ni arriesgar el acceso de recuperación.

## 5. Límites y recuperación

- `airbotz status` informa del estado de PF y de los recuentos de entradas de las tablas; no valida el ruleset completo ni demuestra que las reglas referencien las tablas.
- Que una dirección aparezca en `pfctl -T show` no prueba que el tráfico esté bloqueado.
- Que PF esté habilitado tampoco prueba que las tablas estén conectadas a reglas efectivas.
- No borrar diferencias ni entradas desconocidas para intentar corregir drift automáticamente.
- Antes de cualquier cambio de ruleset, conservar una copia local de la configuración PF y disponer de acceso de consola o un mecanismo de recuperación independiente.
- Si una regla causa pérdida de conectividad, restaurar el ruleset anterior mediante el procedimiento administrativo del host; no depender de una sesión SSH que la propia regla pueda cortar.

Este contrato documenta la integración del operador. No habilita PF, no activa `automatic_blocking`, no modifica reglas y no autoriza a AirBotz a gestionar el ruleset completo.

## 6. Precedencia de listas temporales y permanentes

La lista permanente tiene precedencia sobre la temporal para una misma dirección:

- Una dirección presente en ambas listas se considera **permanente**; su expiración temporal no limita ni elimina el bloqueo permanente.
- El solapamiento puede existir tras una promoción interrumpida o si falla la limpieza temporal después de confirmar la entrada permanente. No se descarta silenciosamente ninguna de las dos persistencias.
- Al restaurar, AirBotz conserva ambas entradas si ya existen. La expiración elimina únicamente la entrada temporal; nunca elimina la permanente.
- Una nueva operación de alta temporal para una dirección ya permanente no crea ni renueva una entrada temporal.
- STATUS muestra los recuentos almacenados y overlap=N para indicar cuántas direcciones están duplicadas entre ambas listas.
- LIST representa una dirección solapada una sola vez como `permanent IP overlap=temporary expires=...`; las temporales sin solapamiento siguen apareciendo como `temporary IP expires=...`.

La presencia temporal residual es información de una operación incompleta, no una segunda política efectiva. Para resolverla administrativamente, retirar la entrada temporal mediante la operación normal de AirBotz; no editar los archivos de persistencia ni las tablas PF a mano mientras el daemon está activo.

## 7. Informe de divergencias PF

`STATUS` compara en modo de solo lectura las listas persistidas en AirBotz con el contenido de las tablas PF configuradas:

- `pf_temp_drift=missing:N,unmanaged:N`: `missing` cuenta direcciones temporales administradas que no aparecen en la tabla PF temporal; `unmanaged` cuenta entradas PF temporales que no aparecen en la lista temporal administrada.
- `pf_perm_drift=missing:N,unmanaged:N`: la misma comparación para la lista y tabla permanentes.
- `unavailable` significa que no se pudo obtener una instantánea completa de esa tabla; no debe interpretarse como cero divergencias.
- Las direcciones que aparecen en ambas listas persistidas se contabilizan conforme a cada tabla por separado; `overlap=N` identifica el solapamiento persistido entre temporal y permanente.

El informe no presupone que una entrada PF no administrada sea maliciosa ni que una entrada persistida ausente pueda recrearse sin consecuencias. AirBotz no elimina, añade ni modifica entradas durante esta comparación. Investigar y reconciliar cualquier diferencia de forma explícita antes de aplicar cambios; conservar entradas desconocidas hasta que el operador confirme su procedencia y política.

## 8. Recuperación ante divergencias PF/almacenamiento

Este procedimiento es conservador: primero conserva evidencia, después identifica qué estado es autoritativo y solo entonces permite una reconciliación deliberada. No vaciar tablas PF ni editar archivos de persistencia mientras AirBotz está activo.

### 8.1 Capturar el estado antes de intervenir

1. Registrar la salida completa de sudo airbotz status, especialmente permanent, temporary, overlap, pf_temp_entries, pf_perm_entries, pf_temp_drift y pf_perm_drift.
2. Consultar las tablas configuradas, usando los nombres reales de pf_temp_table y pf_perm_table:
   ```sh
   sudo pfctl -t airbotz_temp -T show
   sudo pfctl -t airbotz_perm -T show
   ```
3. Detener el único servicio antes de copiar o restaurar almacenamiento:
   ```sh
   sudo service airbotz stop
   ```
4. Copiar el directorio indicado por storage_dir en la configuración activa a un destino de respaldo nuevo, preservando permisos y fechas. El valor de ejemplo es /var/db/airbotz; no asumirlo si la configuración activa indica otro:
   ```sh
   sudo install -d -m 0700 /var/db/airbotz-recovery
   sudo cp -pR /var/db/airbotz/. /var/db/airbotz-recovery/
   ```
   No reutilizar un respaldo anterior ni sobrescribirlo. Mantener el respaldo fuera del directorio activo.

### 8.2 Interpretar los errores de persistencia

- Resultado -3 del gestor (commit visible, durabilidad incierta): el reemplazo del archivo ya se hizo visible; el fallo fue al confirmar la durabilidad de la entrada del directorio. No repetir inmediatamente la operación ni revertir PF suponiendo que el archivo antiguo sigue activo. Conservar el estado, revisar STATUS y las tablas, y permitir que el siguiente arranque restaure desde el contenido persistido visible.
- Resultado -2 del gestor (compensación PF fallida): una operación de PF falló y también falló la operación compensatoria. El archivo administrado puede seguir reflejando el estado anterior mientras PF conserva un cambio parcial. Tratarlo como divergencia real; no asumir que PF o almacenamiento se revirtieron juntos.
- Snapshot unavailable: no equivale a una tabla vacía. Resolver primero el fallo de consulta PF; no realizar reconciliaciones basadas en un recuento no disponible.

### 8.3 Reconciliar sin destruir entradas ajenas

1. Confirmar que el ruleset referencia las tablas correctas y que no existe otro proceso/administrador escribiendo en ellas.
2. Comparar las direcciones concretas del respaldo y de las dos salidas PF. Los contadores missing y unmanaged solo cuantifican diferencias; no identifican por sí solos quién añadió una entrada ni por qué.
3. Si el almacenamiento está íntegro y corresponde a la política deseada, arrancar el servicio:
   ```sh
   sudo service airbotz start
   sudo airbotz status
   ```
   La restauración vuelve a aplicar las direcciones persistidas y temporales aún vigentes. No elimina entradas PF que no estén en el almacenamiento.
4. Si quedan entradas unmanaged, no vaciar la tabla. Identificar cada dirección y su propietario antes de decidir una eliminación administrativa explícita. Si quedan direcciones missing, comprobar la causa del fallo PF antes de permitir que AirBotz las vuelva a aplicar.
5. Si los archivos están corruptos o no se puede determinar qué reemplazo quedó visible, mantener el servicio detenido y restaurar únicamente desde un respaldo conocido y validado, conservando primero una copia íntegra del estado afectado. No reconstruir archivos manualmente ni inventar expiraciones.

No usar pfctl -t ... -T flush, no borrar archivos para “sincronizar” y no modificar el ruleset global como método de recuperación. Si la procedencia de una entrada o el estado durable no puede establecerse, conservarla y escalar la decisión al operador responsable de PF.


## 9. Cambios del reloj del sistema

AirBotz usa marcas de tiempo de pared persistidas para las expiraciones temporales y para la ventana de promoción SSH; las ventanas cortas de correlación en ejecución usan reloj monotónico.

Consecuencias de un ajuste del reloj:

- Un salto hacia delante puede hacer que una sanción temporal alcance su expiración antes de lo esperado y que el historial de recurrencia SSH supere su ventana y se descarte.
- Un salto hacia atrás puede prolongar una sanción temporal. El historial de recurrencia cuyo timestamp queda en el futuro no se considera vencido; por tanto, puede conservarse más tiempo y afectar una promoción posterior.
- Las ventanas de correlación basadas en reloj monotónico no retroceden con un ajuste de hora, pero su estado de ejecución no equivale a una garantía de continuidad tras reiniciar el daemon.

Recomendaciones operativas:

1. Mantener el reloj del host sincronizado mediante el servicio de tiempo del sistema y comprobar su estado antes de habilitar el bloqueo automático.
2. Preferir correcciones graduales (slew) frente a cambios manuales bruscos mientras AirBotz está activo.
3. Si es inevitable un salto de hora, registrar la hora anterior/nueva y el ajuste, consultar STATUS y revisar las expiraciones temporales y la recurrencia antes de interpretar una promoción o expiración como comportamiento anómalo.
4. No editar timestamps en los archivos de almacenamiento para compensar el cambio del reloj. Si el salto produjo un efecto operativo no deseado, usar el procedimiento de recuperación de la sección 8 y una decisión administrativa explícita.

AirBotz no implementa una política propia para detectar, corregir o compensar saltos del reloj del sistema.


## 10. Análisis de consistencia de tablas

The standalone PF verbose-rule parser can consume two separate read-only snapshots:

- Expanded filter rules from `pfctl -vvsr`.
- Declared table names from `pfctl -s Tables`.

It compares table names referenced by parsed filter rules with the declared-name list and reports three distinct sets: referenced-but-not-declared names, declared-but-unreferenced names, and the complete declared/reference counts. This avoids treating a table with zero members as a missing table. A verbose rule token such as `<airbotz_temp:0>` records a zero-count reference indication; the authoritative existence check is the separate table-name snapshot.

This analysis is currently a standalone library/test capability. It does not execute pfctl, load or modify rules, modify table contents, or contribute to daemon STATUS. An unreferenced table is not automatically an error: tables may be reserved for another ruleset path or an anchor, and the active expanded ruleset may not expose all source-file intent. Review findings in context before changing PF.


Cada regla admite como máximo un valor para cada contador (`Evaluations`, `Packets`, `Bytes`, `States` y `State Creations`), tanto dentro de una misma línea como entre líneas de metadatos. Los duplicados se rechazan para evitar sobrescrituras ambiguas o sumas repetidas. El parser también rechaza el informe si la suma agregada de contadores de paquetes excede `uint64_t`; así evita presentar un total reducido por desbordamiento.

## 11. Clasificaciones estructurales de riesgo de reglas PF

The standalone parser also computes bounded, aggregate indicators from expanded filter rules:

- Broad outbound pass: an outbound pass rule whose parsed source and destination are both unrestricted (`any` or `all`). This is a review signal, not proof of unsafe policy; host egress requirements determine whether it is appropriate.
- Inbound any-source service: an inbound pass rule with a port constraint and unrestricted source. The parser separately counts a literal port 2222 token when the expanded rule exposes it. It does not infer reachability, listening state or whether another earlier/quick rule prevents the pass.
- IPv4 inbound table block: an inbound block rule whose source is a PF table and whose family qualifier is `inet`. An empty `:0` reference is counted separately. This can reveal that a dynamic source-blocking table is IPv4-qualified, but it does not by itself prove a dual-stack policy gap; inspect other rules and the complete ruleset.
- IPv6 inbound table block: the equivalent explicit `inet6` pattern.

These are structural classifications, not severity scores or attack detections. They preserve explicit positive and negated source/destination table selectors, and do not treat `! any` as a wildcard, but do not model full PF precedence, arbitrary negation expressions, macros, anchors, NAT, routing, interface expansion or every PF grammar form. The `all` protocol selector does not erase separately parsed address constraints. In particular, a reported inbound-any-source rule may be shadowed by earlier `quick` logic, and an IPv4 table block may be complemented by a separate IPv6 rule. Treat every count as a prompt for operator review, never as an instruction to tighten the live firewall automatically.

The parser remains standalone and offline: it does not run `pfctl`, change the ruleset or contribute to daemon STATUS. It accepts the exact FreeBSD `No ALTQ support in kernel` preamble and counts it separately; other unknown non-rule text remains a parse error. Table selectors must be syntactically complete, and their displayed entry counts are parsed with overflow checks; zero counts including leading-zero forms (for example `:000`) are classified as empty.


El campo `Last Active Time` se conserva por regla como texto local `YYYY-MM-DD HH:MM:SS`, validado sintáctica y calendáricamente. No se convierte a UTC ni se usa para inferir antigüedad sin conocer la zona horaria del host. Un valor duplicado o inválido hace que se rechace el informe. Las líneas de metadatos deben cerrar con un único `]`, sin corchetes anidados ni texto residual.


## 12. Auditoría observacional del ruleset

The audit engine includes `NET-PF-001`, which reads the loaded filter rules (`pfctl -vvsr`), declared tables (`pfctl -s Tables`) and runtime PF state (`pfctl -s info`). It does not load or modify the ruleset, enable PF, or mutate any table.

The check reports aggregate rule/counter totals and bounded review indicators, including broad outbound pass rules, inbound services available from any source, inbound SSH pass rules from any source, empty table references, missing table declarations and unreferenced declared tables. A WARN is a prompt for operator review, not a verdict that the rule is exploitable. In particular, a broad outbound pass may be an intentional host policy, and an empty dynamic block table may be expected.

The parser does not yet model the complete PF grammar or evaluate the effective result of ordered rules, macros, anchors and `quick` precedence. It does not prove packet-level enforcement. Preserve the active ruleset and use the normal host recovery process for any policy changes; this audit is observational only.


## 13. Parser independiente de reglas PF

### 12.1 Propósito y límites

El parser standalone consume una instantánea expandida de reglas obtenida externamente mediante `pfctl -vvsr`. Es una biblioteca de análisis: **no ejecuta pfctl**, no carga ni valida reglas contra el kernel, no modifica tablas, no cambia el firewall y no está conectado al STATUS del daemon.

Conserva registros acotados de reglas filter `pass`/`block`, número de regla, dirección, calificador de familia, indicadores `quick`/`keep state`, selectores wildcard de origen/destino, indicadores de puertos/tablas y contadores disponibles de evaluaciones, paquetes, bytes, estados y creaciones de estado. Los registros no filter (por ejemplo, `scrub`) se contabilizan aparte.

El parser también admite un análisis separado de:
- Reglas filter expandidas (`pfctl -vvsr`).
- Nombres de tablas declaradas (`pfctl -s Tables`).

La comparación distingue:
- Tablas referenciadas por reglas pero no declaradas.
- Tablas declaradas pero no referenciadas.
- Recuentos totales de declaraciones y referencias.

Una tabla declarada puede estar vacía y seguir existiendo. Una referencia con sufijo `:0` indica una referencia observada con cero entradas; no equivale a una tabla inexistente. La consulta de nombres declarados es la evidencia autoritativa de existencia para este análisis.

### 12.2 Indicadores estructurales

El parser calcula indicadores agregados y acotados, entre ellos:

- **Broad outbound pass:** regla `pass out` con origen y destino sin restricciones (`any` o `all`). Puede ser una política egress intencionada; no demuestra exposición por sí sola.
- **Inbound any-source service:** regla `pass in` con restricción de puerto y origen sin restricción. No demuestra que exista un proceso escuchando ni que la regla sea alcanzable tras aplicar precedencia.
- **Inbound SSH any-source:** indicador específico cuando la regla expandida muestra acceso SSH desde cualquier origen.
- **IPv4 inbound table block:** regla `block in` con origen de tabla y calificador `inet`; las referencias vacías se cuentan por separado.
- **IPv6 inbound table block:** patrón equivalente con `inet6`.
- **Table references:** nombres de tablas y recuentos de entradas que aparecen en las reglas expandidas.

El parser conserva selectores positivos y negados explícitos de tablas de origen/destino; no interpreta `! any` como wildcard. El selector de protocolo `all` no elimina restricciones de dirección que también aparezcan en la regla. Puede contar un token literal de puerto 2222 si está presente en la regla expandida, pero no infiere el servicio real asociado a ese puerto.

Estos indicadores son señales para revisión, no puntuaciones de severidad, vulnerabilidades, detecciones de ataque ni instrucciones para cambiar reglas automáticamente.

### 12.3 Qué no puede demostrar

PF puede expandir macros y listas, sintetizar tablas automáticas y mostrar reglas optimizadas con nombres generados. Una instantánea compilada no permite reconstruir de forma fiable:
- Macros y archivos fuente originales ni la procedencia de cada regla.
- La jerarquía completa de anchors ni todas las relaciones entre reglas.
- La política completa de NAT, routing, interfaces y traducción.
- El resultado efectivo de todas las reglas ordenadas, expresiones negadas o precedencia `quick`.
- La alcanzabilidad real de un servicio o la efectividad del filtrado para un paquete concreto.

Un calificador de familia ausente se clasifica como no especificado; no prueba alcance dual-stack. Una regla inbound-any-source puede quedar afectada por reglas `quick` anteriores. Un bloqueo IPv4 puede estar acompañado por otra regla IPv6. Un anchor o una regla cargada desde otra ruta puede alterar la interpretación.

Por tanto, nunca conviertas un contador aislado en un juicio automático de seguridad. Correlaciona la salida con el ruleset activo completo, la topología, los sockets, la política del host y pruebas controladas autorizadas.

### 12.4 Validación de entrada y contadores

El parser aplica límites de tamaño y capacidad, y rechaza líneas truncadas, NUL incrustado, cabeceras de regla malformadas, contadores inválidos y agotamiento de capacidad. Para cada regla admite como máximo un valor por contador (`Evaluations`, `Packets`, `Bytes`, `States` y `State Creations`), tanto dentro de una línea como entre líneas de metadatos. Los duplicados se rechazan. También rechaza agregados de paquetes que excedan `uint64_t`, evitando presentar totales desbordados.

El campo `Last Active Time` se conserva como texto local `YYYY-MM-DD HH:MM:SS`, validado sintáctica y calendáricamente. No se convierte a UTC ni se usa para inferir antigüedad sin conocer la zona horaria del host. Los valores duplicados o inválidos hacen que se rechace el informe. Las líneas de metadatos deben cerrar con un único corchete y no pueden contener corchetes anidados ni texto residual.

El parser acepta el preámbulo exacto `No ALTQ support in kernel` y lo contabiliza por separado. Otro texto desconocido que no sea una regla se trata como error de análisis. Los selectores de tabla deben estar completos sintácticamente y sus recuentos se validan frente a desbordamientos; las formas de cero con ceros iniciales (por ejemplo, `:000`) se clasifican como vacías.\n\nEl campo `Last Active Time` se conserva por regla como texto local `YYYY-MM-DD HH:MM:SS`, validado sintáctica y calendáricamente. No se convierte a UTC ni se usa para inferir antigüedad sin conocer la zona horaria del host. Un valor duplicado o inválido hace que se rechace el informe. Las líneas de metadatos deben cerrar con un único `]`, sin corchetes anidados ni texto residual.

### 12.5 Pruebas del parser

Desde la raíz del repositorio:

```sh
make tests/test_pf_rules
./tests/test_pf_rules
```

Estas pruebas ejercitan el parser standalone. No consultan el PF activo, no modifican tablas y no demuestran que las reglas cargadas en el host apliquen la política esperada.

La auditoría `NET-PF-001` del motor de auditoría es otra comprobación observacional: recoge reglas filter expandidas, tablas declaradas y estado runtime de PF para informar recuentos e indicadores acotados. Tampoco carga reglas ni prueba enforcement a nivel de paquete. No confundas la existencia de un test unitario, el resultado del parser standalone o un `PASS` de auditoría con una validación integral del firewall.

## 14. Procedimiento de revisión antes de cambiar PF

Antes de cualquier modificación administrativa:

1. Identificar la configuración PF realmente cargada y los anchors activos; no asumir que el archivo principal representa todo el ruleset.
2. Guardar una copia root-only del ruleset y de los archivos fuente relevantes.
3. Registrar `pfctl -s info`, `pfctl -s Tables`, las dos tablas AirBotz y las reglas expandidas/contadores.
4. Revisar la procedencia de cada entrada unmanaged y cada diferencia missing; no eliminarlas por inferencia.
5. Confirmar por separado IPv4, IPv6, dirección, interfaz, protocolo, puertos y ruta de administración.
6. Disponer de consola u otro canal de recuperación independiente.
7. Validar la sintaxis y el efecto previsto en un entorno de prueba antes de cargar cambios en producción.
8. Obtener aprobación explícita del operador responsable del firewall.

AirBotz no aplica hardening de PF, no reescribe el ruleset ni habilita el firewall automáticamente. La gestión de direcciones desde CLI tampoco sustituye la revisión de las reglas que deben darles efecto.
