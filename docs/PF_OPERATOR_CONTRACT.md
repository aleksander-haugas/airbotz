# AirBotz — contrato de integración con PF

Este documento define lo que debe configurar y verificar el operador para que las direcciones administradas por AirBotz tengan efecto en PF. AirBotz administra el contenido de dos tablas; **no crea, habilita ni reescribe el ruleset del host**.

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
