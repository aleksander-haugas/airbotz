# AirBotz — hoja de ruta de PF y monitorización de red

Documento operativo único. Describe lo que existe en el código de esta rama, sus límites y el trabajo pendiente. No considera una función terminada por tener una clave de configuración o una estructura declarada: debe estar conectada al daemon y producir el comportamiento descrito.

## 1. Arquitectura y alcance

- Un solo daemon AirBotz, un único servicio rc.d y una única instalación en `/usr/local`.
- El servicio instalado ejecuta `/usr/local/sbin/airbotz`; el binario del repositorio se utiliza como cliente CLI/IPC para comandos como `status`.
- PF y SSH continúan siendo los subsistemas de bloqueo. Los detectores de red y ARP de este documento son pasivos y no modifican PF.
- Captura pasiva mediante BPF nativo de FreeBSD, integrada en el bucle del daemon existente.
- No se añade un segundo daemon, un proceso auxiliar permanente ni otra ruta de instalación.
- El tráfico capturado se trata como entrada no confiable. No se guardan cargas útiles completas.

## 2. Configuración efectiva

Las opciones siguientes se leen desde el archivo activo de configuración; los valores del archivo `.sample` son únicamente valores de ejemplo.

| Clave | Función |
|---|---|
| `network_capture_enabled` | Activa/desactiva la captura BPF pasiva. |
| `network_interfaces` | Lista de interfaces que se abren para captura, por ejemplo `wlan0`. |
| `network_capture_buffer_bytes` | Tamaño del buffer de captura. |
| `network_scan_detection_enabled` | Activa los detectores de escaneo y descubrimiento, incluido el barrido ARP. |
| `network_scan_window_seconds` | Ventana temporal compartida por los detectores rápidos de escaneo/descubrimiento. |
| `network_scan_unique_ports_threshold` | Umbral de puertos distintos para escaneo vertical rápido. |
| `network_slow_scan_window_seconds` | Ventana de inactividad para conservar campañas lentas verticales/horizontales/distribuidas; debe superar la ventana rápida y admite hasta 604800 s (7 días). |
| `network_slow_scan_unique_ports_threshold` | Umbral de puertos distintos para alertar de un escaneo vertical lento. |
| `network_scan_unique_hosts_threshold` | Umbral de hosts/objetivos distintos para barridos horizontales y ARP. |
| `network_scan_unique_sources_threshold` | Umbral de fuentes distintas para correlación distribuida. |
| `arp_gateway_monitor_enabled` | Activa la consulta periódica de la ruta IPv4 por defecto y su vecino ARP. |
| `network_device_active_seconds` | Clasifica las identidades de inventario IPv4/IPv6 como `active` o `historical` según el tiempo desde `last_seen` (60–2592000 s; valor predeterminado 86400). |

No se debe añadir una opción de configuración hasta que el código la consuma. No se debe reemplazar una opción activa por un valor codificado en el código.

## 3. Captura y decodificación

### Implementado

- [x] Captura BPF nativa de FreeBSD; no requiere añadir libpcap.
- [x] Integración con el bucle del daemon y cierre de descriptores durante el apagado.
- [x] Selección de interfaces desde `network_interfaces`.
- [x] Lecturas acotadas, validación de registros BPF y contadores de errores, truncamientos y drops.
- [x] Ethernet (DLT_EN10MB) y etiquetas VLAN 802.1Q/QinQ.
- [x] Decodificación segura de ARP Ethernet/IPv4 (solicitudes y respuestas).
- [x] Decodificación de cabeceras IPv4, TCP, UDP e ICMP necesarias para los detectores actuales.
- [x] Extracción acotada de la tupla IPv4/TCP/UDP citada dentro de ICMP Destination Unreachable.
- [x] Captura y detección separadas por interfaz; fallos de captura no deben detener SSH/PF/IPC.
- [x] Estado y contadores de captura expuestos mediante STATUS.

### Limitaciones conocidas

- [x] Primera fase IPv6: decodificación Ethernet/VLAN IPv6 y mensajes ICMPv6 Neighbor Discovery RS/RA/NS/NA con validación de hop-limit 255, longitudes y opciones link-layer; atraviesa hasta 8 cabeceras Hop-by-Hop, Routing, Destination Options y AH; deja el tratamiento de fragmentos al reensamblador IPv6 acotado antes del análisis ND; contador de paquetes ND y malformed.
- [x] Primera detección pasiva de conflictos ND: correlación por interfaz + dirección IPv6, línea base MAC observada y alerta `IPV6_ND_ALERT rule=neighbor_mac_conflict` ante un cambio de MAC; incluye sondas DAD cuando ya existe una identidad observada. Solo alerta, no modifica PF.
- [x] Verificación del checksum ICMPv6 mediante pseudo-header IPv6 para los mensajes ND admitidos.
- [x] Transporte IPv6 TCP/UDP para los analizadores pasivos descritos en esta hoja de ruta, con soporte acotado de cabeceras de extensión.
- [x] Reensamblado IPv6 acotado integrado antes de los analizadores TCP/UDP/ICMPv6/ND: 8 datagramas simultáneos, máximo 65535 bytes por datagrama, máximo 256 fragmentos por datagrama, expiración por inactividad de 30 segundos y estado separado por interfaz + origen + destino + identification + next-header. Rechaza fragmentos solapados (incluidas retransmisiones), cabeceras inconsistentes, tamaños inválidos y datos posteriores al fragmento final; descarta datagramas incompletos. No hace recuperación de fragmentos perdidos ni modifica PF. La validación SEND está parcialmente implementada y sigue sin declarar autenticidad.
- [x] STATUS expone contadores acumulados del reensamblador IPv6: entradas de fragmentos recibidas, fragmentos encolados, entradas rechazadas, datagramas completados, expirados y expulsados por presión de capacidad, además del número de contextos activos. Los contadores se reinician al reiniciar el daemon. La expiración se contabiliza durante la recepción de fragmentos y también al consultar STATUS, que limpia los contextos vencidos; por tanto, el número de contextos activos refleja la expiración al momento de consultar el estado. Los rechazos incluyen paquetes IPv6 inválidos detectados por el reensamblador, no solo solapamientos.
- [x] Limitación aceptada: no se admiten link types distintos de Ethernet; el parser de esta fase trabaja con `DLT_EN10MB`.
- [x] Limitación aceptada: la visibilidad de `wlan0` depende de que el driver BPF entregue tramas Ethernet compatibles. No se fuerza monitor mode ni se descifra Wi-Fi.
- [x] Limitación aceptada: no se garantiza ver todo el tráfico de una LAN conmutada ni todo el tráfico entre clientes Wi-Fi.
- [x] Reintento de apertura BPF cada 10 segundos cuando una interfaz configurada no pudo abrirse al inicio o cuando una lectura falla; el slot se conserva y STATUS refleja `degraded`/`unavailable` hasta recuperar la captura. El contador de reaperturas queda en el log.
- [x] Sondeo cada 10 segundos del estado administrativo de cada interfaz configurada mediante `if_nametoindex` + `SIOCGIFFLAGS`: detecta interfaz retirada o `IFF_UP` desactivado aunque el descriptor BPF no haya fallado, cierra la captura mientras está down y vuelve a abrirla cuando reaparece/está up. Registra transiciones y recuperación; no fuerza cambios de estado ni activa monitor mode. No detecta necesariamente pérdida de carrier si el driver mantiene `IFF_UP`.
- [x] Validación operativa realizada en el host FreeBSD 15.1: BPF en `wlan0` permanece activo y entrega `DLT_EN10MB`/`EN10MB`; la visibilidad de tráfico sigue sujeta a las limitaciones del driver y de la red.

## 4. Detección de escaneos y reconocimiento

Todos los hallazgos de esta sección son observacionales: no bloquean la fuente y no demuestran por sí solos que se haya utilizado Nmap.

### Escaneo vertical TCP/UDP

- [x] Correlación acotada por interfaz, origen, destino, protocolo y firma.
- [x] Escaneo SYN-compatible.
- [x] Firmas FIN, NULL, Xmas y ACK, con la cautela de que ACK puede solaparse con tráfico legítimo.
- [x] Firmas TCP Maimon (FIN+ACK), SYN+FIN y SYN+RST como patrones de flags poco comunes; severidad/confianza siguen siendo heurísticas moderadas y no atribuyen herramienta ni intención.
- [x] Escaneo UDP por múltiples puertos.
- [x] Umbral de puertos y ventana temporal configurables.
- [x] Evidencia de respuesta TCP correlacionada con la campaña: SYN/ACK, RST y sus interpretaciones compatibles.
- [x] Correlación de secuencias TCP para reconocer un three-way handshake completo.
- [x] Una campaña SYN multi-puerto con al menos un handshake completo puede clasificarse como `tcp_connect_scan_compatible`, incluso si la mayoría de los puertos están cerrados.
- [x] Si no hay handshake completo, se conserva la clasificación genérica SYN-compatible. Los SYN a puertos cerrados no permiten distinguir siempre un connect scan de un SYN scan desde el punto de captura del destino.
- [x] ICMP Destination Unreachable con tupla UDP citada se correlaciona con campañas UDP activas.
- [x] Las respuestas ICMP por puerto destino se deduplican para evitar registrar repetidamente la misma evidencia.

### Escaneo horizontal y distribuido

- [x] Correlación de una fuente contra múltiples destinos IPv4.
- [x] Correlación de múltiples fuentes contra un destino común y una firma compatible.
- [x] Tablas de estado acotadas, expiración por ventana y contadores de evicción.
- [x] Exclusión de destinos IPv4 multicast y broadcast de las geometrías de escaneo.
- [x] Exclusión de ACK puros de las geometrías horizontal/distribuida para reducir falsos positivos; ACK vertical multi-puerto sigue siendo observable.
- [x] Exclusión de respuestas UDP comunes por puertos de origen DNS, DHCP, NTP, QUIC, SSDP y mDNS, para reducir falsos positivos.

### Descubrimiento de hosts

- [x] ICMP Echo Request IPv4.
- [x] TCP SYN de descubrimiento.
- [x] Sondeos UDP.
- [x] Correlación de una fuente contra varios destinos dentro de la ventana.
- [x] Barrido ARP who-has por interfaz y MAC de origen, con cardinalidad de objetivos configurable.
- [x] Contabilización de Neighbor Discovery y observación inicial de identidades IPv6.- [x] Barrido IPv6 Neighbor Solicitation: correlación por interfaz + IPv6 origen, objetivos IPv6 distintos, ventana/umbral de descubrimiento configurables y alerta `neighbor_solicitation_sweep` (alert_only).
- [x] Detección de Router Advertisements IPv6 no autorizados: fuente link-local + MAC, allowlist estática opcional `ipv6_trusted_routers` y alertas `router_advertisement_untrusted` / `router_advertisement_mac_mismatch` / `router_advertisement_link_layer_mismatch` (Ethernet vs SLLA); solo alert_only.
- [x] Detección DAD IPv6: correlaciona NS con origen no especificado por interfaz/objetivo; alerta ante dos MAC distintas sondeando la misma dirección y ante NA que responde a un DAD pendiente. Ventana acotada de 60 s, tabla de 128 objetivos y alert_only.
- [x] Correlación distribuida IPv6 de Neighbor Solicitation: múltiples fuentes IPv6 distintas consultando el mismo objetivo en la misma interfaz, ventana y umbral de fuentes configurables; tabla acotada y alerta `distributed_neighbor_solicitation` (alert_only). Las sondas DAD con origen no especificado quedan excluidas.
- [x] STATUS expone contadores de hallazgos, evicciones y campañas activas tanto para el barrido IPv6 NS como para la correlación distribuida IPv6 NS.
- [x] Correlación temporal de Neighbor Advertisement (NA) con campañas distribuidas NS ya alertadas: exige misma interfaz y dirección objetivo, dentro de la ventana configurada; registra MAC del emisor como evidencia `observe_only`, sin afirmar causalidad ni generar bloqueo. Contador `network_ipv6_nd_distributed_responses` en STATUS.
- [x] Correlación temporal de Neighbor Advertisement (NA) con barridos NS de una misma fuente ya alertados: exige misma interfaz y que el objetivo NA figure entre los objetivos del barrido, dentro de la ventana configurada; deduplica por objetivo, registra MAC del emisor como evidencia `observe_only` y no afirma causalidad ni bloquea. Contador `network_ipv6_nd_sweep_responses` en STATUS.
- [x] Campañas IPv6 Router Solicitation (RS): correlación por interfaz de MAC Ethernet de origen distintas dentro de `network_scan_window_seconds`; umbral `network_scan_unique_sources_threshold`, tabla acotada a 32 interfaces y 64 MAC por interfaz; ignora MAC cero/multicast, incluye RS con origen IPv6 no especificado (DAD/arranque), emite `router_solicitation_campaign` de severidad low/confianza moderate y `alert_only`. No identifica intención maliciosa ni bloquea.
- [x] Slow vertical scan IPv4: tabla independiente acotada (1024 campañas), correlación por interfaz/origen/destino/protocolo/firma, umbral de puertos y ventana de inactividad configurables (`network_slow_scan_unique_ports_threshold`, `network_slow_scan_window_seconds`). Solo alerta cuando la campaña supera la ventana rápida normal y alcanza el umbral; persiste el hallazgo de origen como `network_slow_vertical_scan`, medium/moderate, `alert_only`. No identifica herramienta ni bloquea.
- [x] Slow horizontal y distribuido IPv4: tablas independientes acotadas (1024 campañas por geometría), hasta 256 destinos o fuentes distintas por campaña, correlación por interfaz/origen o destino/protocolo/firma y expiración por inactividad lenta configurable hasta 7 días. Solo alerta tras superar la ventana rápida normal; excluye ACK TCP puros de estas geometrías, persiste `network_slow_horizontal_scan` o `network_slow_distributed_scan` como medium/moderate y `alert_only`. No identifica herramienta ni bloquea.
- [x] Slow vertical fragmentado IPv4: reconoce fragmentos iniciales (offset cero + MF), extrae de forma acotada el puerto destino cuando están presentes los primeros cuatro bytes L4 y correlaciona por interfaz/origen/destino/protocolo. Tabla de 512 campañas, hasta 64 puertos distintos; exige el umbral lento de puertos y que la campaña supere la ventana rápida. Registra `network_slow_fragmented_vertical_scan` medium/moderate, `alert_only`; no reconstruye datagramas ni atribuye herramienta.
- [x] Correlación de respuestas de escaneo IPv4 ampliada: SYN/ACK y RST TCP se correlacionan por tupla inversa + puerto destino y se deduplican por puerto y tipo de respuesta; ICMP Destination Unreachable se correlaciona tanto con sondas UDP como TCP usando la cabecera original citada. Distingue puerto abierto (SYN/ACK), RST en ACK (`target_unfiltered`), RST en otras firmas (`target_port_closed`), `port_unreachable` y filtrado administrativo. No infiere estado a partir del silencio.
- [x] Ampliar la capacidad de correlación de barridos horizontales y campañas distribuidas: las tablas IPv4 rápidas/lentas y las tablas TCP SYN IPv6 horizontal/distribuida conservan hasta 256 destinos o fuentes por campaña (antes 64). Las campañas lentas IPv4 usan `network_slow_scan_window_seconds`, configurable entre una ventana mayor que la rápida y 604800 segundos (7 días); el valor de muestra sigue siendo 7200 segundos (2 horas). La correlación continúa separada por interfaz, protocolo y firma/puerto cuando corresponde, con límites globales de campañas y evicción por antigüedad. No agrega direcciones de subred por prefijo ni presume que dos IP pertenezcan a la misma LAN; correlaciona endpoints realmente observados. Las alertas siguen siendo `alert_only` y no atribuyen herramienta ni intención.
- [x] Primera fase de reconocimiento pasivo de servicios TCP: registra una vez por interfaz/IP/puerto y ventana los destinos que completan un three-way handshake observado (SYN, SYN/ACK y ACK correlacionados). Etiqueta puertos conocidos solo como `service_hint`; catálogo ampliado con Kerberos (88), MSRPC (135), NetBIOS-SSN (139), LDAP (389), SMB (445), LDAPS (636), MS-SQL (1433), Oracle (1521), NFS (2049) y RDP (3389), además de los puertos anteriores. Evidencia `completed_three_way_handshake`, confianza moderate, tabla acotada a 512 entradas y expiración por `network_scan_window_seconds`. No inspecciona payload, no identifica versión/producto, no realiza probes activos ni modifica PF.
- [x] Primera correlación pasiva UDP: conserva solicitudes unicast dirigidas a un catálogo explícito de puertos conocidos y busca la tupla inversa en la misma interfaz dentro de la ventana rápida. Registra una sola respuesta correlacionada por flujo, con confianza low y evidencia `reverse_request_response_tuple`; tabla acotada a 512 entradas. También correlaciona ICMPv4 Destination Unreachable contra la tupla UDP original citada y registra `SERVICE_PROBE_RESPONSE` con la interpretación de puerto cerrado, filtrado administrativo o destino inalcanzable. Las retransmisiones en la misma dirección refrescan el flujo existente en lugar de consumir entradas duplicadas. No inspecciona payload, no valida semántica del protocolo ni demuestra que la aplicación procesó la solicitud.
- [x] Ampliar el catálogo UDP unicast con IKE, OpenVPN, L2TP, RADIUS, STUN, IPsec NAT-T, SIP/SIPS y WireGuard; los nombres siguen siendo `service_hint` basados exclusivamente en el puerto y la respuesta correlacionada, nunca identificación concluyente del protocolo.
- [x] Detección inicial de barridos TCP SYN verticales sobre IPv6: correlaciona puertos destino distintos por interfaz/origen/destino dentro de `network_scan_window_seconds`, aplica `network_scan_unique_ports_threshold`, conserva hasta 1024 campañas y hasta `NETWORK_SCAN_PORT_MAX` puertos por campaña. Registra `SCAN_ALERT rule=tcp6_syn_vertical_scan_compatible` y persiste el hallazgo IPv6 con la MAC Ethernet de origen; severidad medium/confianza moderate, `alert_only`. No identifica herramienta, no confirma que los puertos estén abiertos y no bloquea.
- [x] Detección inicial de barridos TCP SYN horizontales sobre IPv6: correlaciona destinos IPv6 distintos por interfaz/origen/puerto destino dentro de `network_scan_window_seconds`, aplica `network_scan_unique_hosts_threshold`, conserva hasta 1024 campañas y hasta 64 destinos por campaña. Registra `SCAN_ALERT rule=tcp6_syn_horizontal_scan_compatible` y persiste el hallazgo IPv6 con la MAC Ethernet de origen; severidad medium/confianza moderate, `alert_only`. No identifica herramienta, no confirma disponibilidad del destino y no bloquea.
- [x] Detección inicial de barridos TCP SYN distribuidos sobre IPv6: correlaciona fuentes IPv6 distintas contra el mismo destino y puerto TCP por interfaz dentro de `network_scan_window_seconds`, aplica `network_scan_unique_sources_threshold`, conserva hasta 512 campañas y hasta 64 fuentes por campaña. Registra `SCAN_ALERT rule=tcp6_syn_distributed_scan_compatible` y persiste el hallazgo IPv6 de la primera fuente observada; severidad medium/confianza moderate, `alert_only`. No identifica coordinación maliciosa ni bloquea.
- [x] Correlación de respuestas TCP para campañas verticales, horizontales y distribuidas SYN IPv6 ya alertadas: relaciona SYN/ACK y RST por interfaz, tupla IPv6 inversa, puerto destino y endpoint de campaña; deduplica cada tipo de respuesta por puerto/endpoint y registra `SCAN_RESPONSE protocol=tcp6` con `target_port_open` o `target_port_closed`. Solo usa evidencia observada, no infiere estado por silencio, no atribuye herramienta y no bloquea.
- [x] Correlación de errores ICMPv6 tipo 1–4 que citan tuplas TCP IPv6 originales con campañas SYN verticales, horizontales y distribuidas ya alertadas. Recorre hasta 8 cabeceras de extensión en el paquete citado, exige al menos los puertos TCP citados, deduplica por endpoint y registra `SCAN_RESPONSE protocol=tcp6 response=icmpv6_error`; identifica el tipo de error de red, no determina si el puerto está abierto/cerrado, no atribuye herramienta y no bloquea.
- [x] Correlación pasiva de respuestas a sondas TCP IPv4/IPv6: SYN/ACK con ACK válido del SYN observado se registra como `target_port_open`; RST (con ACK validado cuando está presente) correlacionado por interfaz y tupla inversa se registra como `target_port_closed`. Una respuesta por SYN observado, tablas de flujos acotadas y expiración por `network_scan_window_seconds`; evidencia `observe_only`, confianza moderate, etiqueta de puerto únicamente orientativa. No requiere completar handshake, no inspecciona payload, no infiere estado por silencio ni modifica PF.
- [x] Primera fase de reconocimiento pasivo de servicios TCP sobre IPv6 unicast: parser Ethernet/VLAN y cadena de hasta 8 cabeceras de extensión; acepta fragmentos IPv6 solo después de completar el reensamblado acotado; excluye ESP y destinos multicast. Correlaciona SYN, SYN/ACK y ACK por interfaz, direcciones, puertos y números de secuencia; registra `SERVICE_CANDIDATE protocol=tcp6` una vez por servidor/puerto y ventana, con evidencia `completed_three_way_handshake`, confianza moderate y `service_hint` basado solo en el puerto. Tabla de flujos acotada a 2048 y candidatos a 512; solo observación, sin payload, probes activos, identificación de producto ni cambios PF.\n- [x] Primera correlación pasiva UDP sobre IPv6 unicast: parser Ethernet/VLAN valida longitud UDP y checksum IPv6 no nulo; recorre hasta 8 cabeceras Hop-by-Hop, Routing, Destination Options, AH y Fragment atómico. Los fragmentos no atómicos se analizan solo tras completar el reensamblado acotado; ESP y multicast/broadcast siguen excluidos. Conserva tuplas de puertos del catálogo explícito y correlaciona respuesta por tupla inversa en la misma interfaz. Tabla independiente de 512 flujos, expiración por ventana y deduplicación de retransmisiones; emite `SERVICE_CANDIDATE protocol=udp6`, confianza low, `observe_only`. Sin inspección de payload ni validación semántica de aplicación.
- [x] Correlación de errores ICMPv6 tipo 1–4 con tuplas UDP IPv6 citadas directamente o precedidas por cabeceras de extensión IPv6 (hasta 8; fragmentos no atómicos excluidos): registra `SERVICE_PROBE_RESPONSE protocol=udp6` y distingue puerto cerrado, filtrado administrativo, sin ruta, destino fuera de alcance, dirección inalcanzable, MTU excedida, límite de saltos excedido y problema de parámetro. Requiere checksum ICMPv6 válido; admite el paquete exterior fragmentado solo tras reensamblado completo; una respuesta por flujo, solo observación, sin inspección de payload ni cambios PF.

### Interpretación correcta

- Los nombres `*_compatible` describen patrones compatibles con una técnica; no identifican la herramienta que los generó.
- FIN/NULL/Xmas dependen de la respuesta del sistema operativo y del firewall de destino.
- ACK multi-puerto puede ser legítimo o ambiguo; no se debe elevar a certeza por la firma aislada.
- La ausencia de respuesta no demuestra que un puerto esté cerrado.
- Idle, decoys, FTP bounce, SCTP y otras técnicas no están cubiertas salvo que se implemente y documente expresamente su soporte. Las firmas Maimon/SYN+FIN/SYN+RST solo clasifican combinaciones de flags; no identifican por sí solas una técnica o herramienta.

## 5. Protección y alertas ARP

### Funciones implementadas

- [x] Tabla acotada de observaciones IPv4/MAC por interfaz (máximo 256 vecinos).
- [x] Detección de una misma IPv4 anunciada con una MAC distinta de la primera MAC observada.
- [x] Clasificación diferenciada de conflictos observados en ARP gratuito (gratuitous ARP).
- [x] Registro de operación, IP anunciada, IP objetivo, MAC inicial y MAC observada.
- [x] Correlación de solicitudes ARP who-has con respuestas ARP posteriores en la misma interfaz.
- [x] Ventana de correlación de 10 segundos y tabla de solicitudes pendientes acotada (512 entradas).
- [x] Respuesta ARP unicast sin solicitud coincidente: `ARP_ALERT rule=unsolicited_arp_reply`, severidad y confianza bajas, acción `alert_only`. Es un indicador de contexto, no una prueba de poisoning: la solicitud pudo no ser visible en la captura.
- [x] Monitor de gateway IPv4 por defecto independiente del análisis de paquetes: obtiene gateway/interfaz mediante la tabla de rutas y consulta su MAC en la caché ARP de FreeBSD.
- [x] Persistencia de la primera línea base del gateway como no confirmada; no se reemplaza automáticamente ante un cambio.
- [x] Alerta de cambio de ruta/interfaz/MAC del gateway contra la línea base persistida.
- [x] Comparación directa de anuncios ARP capturados para la IP del gateway contra la MAC de la línea base persistida: `ARP_ALERT rule=gateway_ip_mac_mismatch`. Repeticiones idénticas se limitan a una alerta cada 30 segundos.
- [x] Todas las alertas ARP son informativas y no añaden IPs a tablas PF.

### Qué significa y qué no significa

- La primera MAC observada en la tabla de vecinos de captura no es una identidad verificada; puede ser legítima o no.
- La línea base persistida del gateway también comienza como `learned_unconfirmed`. La confianza solo puede elevarse mediante confirmación explícita del operador.
- Un ARP gratuito o una respuesta sin solicitud visible pueden aparecer por cambios legítimos de red, failover, renovación o pérdida de paquetes.
- Un conflicto IP/MAC es evidencia de anuncios contradictorios; no demuestra intención maliciosa.
- El monitor del gateway necesita que exista una ruta IPv4 por defecto y que el vecino ARP pueda resolverse.
- Las detecciones basadas en paquetes requieren captura activa y visibilidad ARP real en la interfaz seleccionada.

### Pendiente en ARP

- [x] Comando root-only `airbotz arp gateway confirm <ipv4> <mac>`: confirma la línea base solo si la IP/MAC suministrada coincide con la ruta por defecto, la caché ARP actual y la línea base persistida.
- [x] Comando root-only `airbotz arp gateway reset <ipv4> <mac>`: reemplaza explícitamente la línea base por la identidad que coincide con la ruta y caché ARP actuales; la nueva línea base queda como `learned_unconfirmed` y requiere confirmación separada.
- [x] Ambas operaciones se envían por el socket IPC root-only, quedan registradas en el log y no se ejecutan automáticamente. Si el guardado queda visible pero la durabilidad del directorio es incierta, el estado en memoria se actualiza y se informa del resultado incierto.
- [x] Configuración `arp_trusted_mappings` con hasta 32 pares IPv4=MAC, validación de IPv4/MAC, rechazo de IP duplicadas y MAC multicast.
- [x] Comparación de cada anuncio ARP (request/reply, incluido gratuitous) contra los mappings configurados; alerta `trusted_ip_mac_mismatch` con confianza fuerte y acción `alert_only`.
- [x] Contador `arp_trusted_mapping_mismatch_findings` en STATUS; supresión de la misma IP/MAC conflictiva durante 30 segundos.
- [x] Gestión IPC/CLI root-only de mappings dinámicos: `arp trusted list|add|remove`.
- [x] Persistencia atómica de mappings dinámicos en `arp_trusted.list`; se combinan con `arp_trusted_mappings` de configuración al iniciar.
- [x] Las entradas definidas en configuración no se pueden eliminar mediante el comando dinámico; si una IPv4 ya tiene otra MAC de confianza, se rechaza el cambio.
- [x] Validación de IPv4 canónica y MAC unicast; máximo combinado de 32 mappings.
- [x] Detección específica de anuncios ARP que reclaman una IPv4 configurada localmente con una MAC distinta de la MAC de la interfaz: `ARP_ALERT rule=local_ip_mac_spoof`, confianza fuerte y `alert_only`.
- [x] Detección de cambios repetidos de MAC para una misma IPv4: `ARP_ALERT rule=arp_mac_flip_flop`, al menos tres transiciones entre MAC distintas dentro de 60 segundos, confianza moderada y `alert_only`.
- [x] Supresión de alertas idénticas de suplantación local durante 30 segundos.
- [x] Contadores STATUS dedicados para alertas ARP de respuestas no solicitadas, discrepancias de MAC del gateway y cambios repetidos de MAC (`arp_unsolicited_reply_findings`, `arp_gateway_mismatch_findings`, `arp_mac_flip_flop_findings`).
- [x] Validación operativa de visibilidad ARP en el host FreeBSD 15.1: `airbotz status` confirmó paquetes ARP válidos capturados en `wlan0` (2 en la última muestra), sin paquetes ARP malformados. Esto confirma que el driver entrega observaciones ARP Ethernet a BPF; no garantiza visibilidad de todo el tráfico de la LAN ni de clientes Wi-Fi aislados.
- [x] Detección inicial de cambios IPv6/MAC en Neighbor Discovery (`neighbor_mac_conflict`), limitada a identidades observadas en la interfaz.
- [x] Primera línea base explícita de routers IPv6 por IPv6 link-local + MAC, configurable con `ipv6_trusted_routers` (máximo 32).
- [x] Gestión dinámica IPC/CLI root-only de routers IPv6 confiables: `ipv6 routers trusted list|add|remove`; almacenamiento atómico separado `ipv6_trusted_routers.list`, restauración al iniciar y combinación con `ipv6_trusted_routers` de configuración.
- [x] Las entradas definidas en configuración no se pueden eliminar por CLI; se valida IPv6 link-local `fe80::/10`, MAC unicast, conflictos de dirección y máximo combinado de 32 routers.
- [x] DAD avanzado: la ventana de 60 s se renueva con cada sonda (inactividad, no desde la primera); se cuentan las sondas repetidas y se conservan hasta 8 MAC de anunciantes distintos por objetivo/interfaz. Una MAC nueva genera `dad_probe_conflict`; una NA durante una campaña activa genera `dad_address_in_use`. Tabla limitada a 128 objetivos, evicción por antigüedad y supresión de alertas repetidas durante 30 s. Sigue siendo evidencia pasiva `alert_only`.


## 6. Inventario persistente de dispositivos

### Primera fase implementada

- [x] Inventario persistente alimentado por observaciones ARP válidas de las interfaces capturadas.
- [x] Identidad de observación compuesta por interfaz, IPv4 y MAC; un cambio de MAC no sobrescribe silenciosamente la identidad anterior.
- [x] Registro de primera observación, última observación y número acumulado de observaciones.
- [x] Persistencia en `network_devices.list`, dentro del directorio privado de almacenamiento existente, mediante reemplazo atómico.
- [x] Restauración del inventario al iniciar el daemon y guardado periódico (cada 30 segundos si hubo cambios), además del guardado durante el apagado.
- [x] Inventario acotado a 512 identidades; al alcanzar el límite se reutiliza la identidad con la observación más antigua.
- [x] Exponer listado paginado del inventario mediante `airbotz arp devices list [offset]` (25 entradas por página) y consulta por IPv4 mediante `airbotz arp devices show <ipv4>`; devuelve interfaz, IPv4, MAC, primera/última observación y contador acumulado. Las consultas son de solo lectura y usan el socket IPC existente.
- [x] Inventario IPv6 separado del inventario ARP/IPv4, alimentado por ND válido: NS con origen especificado, DAD NS (objetivo) y NA (objetivo), identidad interfaz/IPv6/MAC Ethernet. Conserva primera/última observación y contador; almacenamiento privado independiente `ipv6_devices.list`, escritura atómica, restauración al iniciar, guardado periódico y al apagar; máximo 512 identidades con evicción por antigüedad. CLI de solo lectura `ipv6 devices list [offset]` (25 por página) y `ipv6 devices show <ipv6>`. Solo registra identidades visibles mediante ND; no descubre hosts silenciosos ni deduce fabricante/modelo.
- [x] Consultas filtradas de inventarios ARP e IPv6 mediante `arp devices list-filtered` e `ipv6 devices list-filtered`; admiten filtro por interfaz y MAC (sin distinguir mayúsculas/minúsculas), orden por última observación reciente/antigua y páginas de 25 resultados. Informan el total coincidente y no alteran el orden ni los registros persistidos.
- [x] Clasificar identidades IPv4/IPv6 como `active` o `historical` según `network_device_active_seconds` (60–2592000 s; valor por defecto 86400). Las consultas `arp devices list`, `arp devices list-filtered`, `ipv6 devices list` e `ipv6 devices list-filtered` muestran también `age_seconds`; las identidades históricas se conservan y no se eliminan automáticamente, evitando pérdida silenciosa de historial.
- [x] Enriquecer alertas de escaneo vertical/horizontal/distribuido, TCP connect y descubrimiento IP con MAC e indicador `*_device_known`, resolviendo la identidad más recientemente observada para la misma interfaz e IPv4.
- [x] Historial persistente IPv6 separado en `ipv6_network_findings.list`, limitado a 512 eventos, restaurado al iniciar y guardado atómicamente cada 30 segundos si hay cambios y durante apagado. Registra conflictos de vecino IPv6/MAC, DAD, RA no confiables o inconsistentes, barridos NS, NS distribuidos, RS con origen IPv6 especificado y NA correlacionadas temporalmente. Identidad de riesgo: interfaz + IPv6 + MAC Ethernet; no se mezclan direcciones IPv4 e IPv6.
- [x] Historial persistente acotado a 512 hallazgos de escaneo vertical/horizontal/distribuido, TCP connect, descubrimiento IP y alertas ARP; restauración al iniciar, guardado atómico periódico y durante apagado.- [x] Consulta CLI/IPC `airbotz arp devices risk <ipv4>`: muestra puntuación por identidad interfaz/IP/MAC e historial retenido (hasta 20 eventos por consulta).
- [x] Puntuación explicable: critical=40, high=25, medium=15, low=5; confianza low reduce el peso a la mitad; máximo 100. No modifica PF ni bloquea.
- [x] Registrar en el mismo historial persistente las alertas ARP: respuestas no solicitadas, discrepancias de mappings confiables, suplantación de IP local, conflictos IP/MAC y gratuitous ARP, cambios repetidos de MAC, discrepancias del gateway y barridos ARP who-has.
- [x] Asociar cada hallazgo ARP a la identidad observada interfaz/IPv4/MAC del emisor; las sondas ARP con IPv4 de origen 0.0.0.0 se excluyen de la identidad de riesgo.
- [x] Incluir severidad `critical` en la persistencia y ponderarla con 40 puntos; high=25, medium=15, low=5, confianza low reduce el peso a la mitad, máximo 100.
- [x] Exponer en STATUS el número de hallazgos retenidos (`network_findings_retained`) y las evicciones desde el arranque (`network_findings_evictions`).
- [x] Clasificar identidades en `arp devices risk`: `known_trusted` solo si IPv4/MAC coincide con `arp_trusted_mappings`; `suspicious` desde 25 puntos; `dangerous` desde 60; el resto `unknown`. Una identidad observada sin alertas no se considera automáticamente confiable.
- [x] Etiquetas manuales persistentes por interfaz/IPv4/MAC; comandos `arp devices labels` y `arp devices label set|remove` (detallado en la sección final).

Los inventarios registran identidades observadas mediante ARP (IPv4) y Neighbor Discovery (IPv6). No descubren dispositivos que no sean visibles en la captura ni identifican fabricante/modelo. El inventario IPv4 dispone de puntuación e historial de riesgo por identidad; el inventario IPv6 mantiene un historial de hallazgos independiente. `active`/`historical` describe antigüedad de observación, no confianza ni riesgo.

## 7. PF y bloqueo

- [x] Mantener el gestor PF existente y sus tablas temporales/permanentes.
- [x] Bloqueo automático SSH según las políticas SSH configuradas.
- [x] Las alertas de escaneo, descubrimiento y ARP no modifican PF.
- [x] Mantener desactivado el bloqueo automático por eventos de red/ARP: decisión de seguridad cerrada para esta fase. Los detectores permanecen en `alert_only`/`observe_only`; cualquier futura política de bloqueo requerirá diseño independiente y aprobación explícita, como se detalla en la sección 4.

## 8. STATUS, logs y operación

### Implementado

- [x] STATUS informa estado y contadores principales de captura, interfaces, paquetes, bytes, drops, errores y truncamientos.
- [x] STATUS añade detalle por interfaz configurada: nombre, estado administrativo conocido (`up`/`down`/`unknown`), captura (`active`/`unavailable`), paquetes recibidos por BPF, drops del kernel y reaperturas; expone el link type (`ethernet`) usado por el parser.
- [x] STATUS informa observaciones/conflictos de vecinos ARP, ocupación/evicciones, hallazgos de escaneo y descubrimiento, y estado/cambios del monitor de gateway.
- [x] STATUS informa el número de identidades del inventario persistente y sus evicciones (`network_device_inventory_count`, `network_device_inventory_evictions`).
- [x] CLI/IPC permite consultar el inventario persistente por páginas o por dirección IPv4.
- [x] CLI/IPC permite consultar riesgo e historial retenido por IPv4 (`arp devices risk`).
- [x] STATUS expone `ipv6_network_findings_retained` y `ipv6_network_findings_evictions` para el historial IPv6 independiente.
- [x] CLI/IPC permite consultar puntuación e historial IPv6 por dirección (`ipv6 devices risk <ipv6>`); muestra identidades interfaz/IPv6/MAC y hasta 20 eventos recientes. La puntuación conserva los pesos de severidad del historial IPv4 (critical=40, high=25, medium=15, low=5; confidence low reduce a la mitad; máximo 100); no infiere confianza por ausencia de hallazgos.
- [x] Alertas con campos clave/valor y acción explícita `alert_only`.
- [x] No se registran cargas útiles completas ni credenciales.

### Pendiente

- [x] STATUS amplía el detalle por interfaz con contadores de ARP válido/malformado, IPv4, IPv6, ND válido/malformado, TCP y UDP, además de paquetes totales, drops, reaperturas y antigüedad del último paquete. Los contadores son observaciones del parser, no estimaciones del tráfico que la interfaz no entrega a BPF.
- [x] STATUS expone también los bytes capturados por BPF en cada interfaz (`bytes=`), además del total global; representa bytes entregados por BPF y contabilizados por el capturador.
- [x] STATUS expone el tamaño efectivo del buffer BPF asignado a cada interfaz (`bpf_buf=`), obtenido de `BIOCGBLEN` después de abrir el descriptor; permite comprobar el tamaño realmente concedido por FreeBSD, no solo el solicitado en configuración.
- [x] STATUS distingue los paquetes entregados por BPF (`bpf_recv=`) de los registros procesados por espacio de usuario (`packets`) y expone el porcentaje acumulado de drops del kernel (`drop_pct=` por interfaz y `network_kernel_drop_percent` global), calculado como `bs_drop / (bs_recv + bs_drop) * 100`. Los contadores son acumulados desde la apertura del descriptor y se reinician al reabrir la captura; no representan una tasa instantánea ni sustituyen la medición sostenida bajo carga.
- [x] Al cerrar un descriptor BPF por interfaz down/removida o por error de lectura, STATUS invalida inmediatamente sus contadores `bpf_recv`/`drop_pct`; no conserva como válidas métricas pertenecientes al descriptor anterior durante los 10 segundos previos al reintento.
- [x] Validez explícita de `BIOCGSTATS`: cada interfaz expone `bpf_stats=valid|unavailable` y `bpf_stats_errors=`; si falla el ioctl, los contadores BPF se ponen a cero, el porcentaje por interfaz pasa a `unknown` y la interfaz deja de contribuir a los totales/porcentaje globales hasta una lectura válida. Los errores se acumulan durante la vida del daemon; al abrir/reabrir un descriptor se invalidan y reinician los contadores de ese descriptor.
- [x] El buffer interno del detalle `network_capture_interfaces` en STATUS se amplía a 8192 bytes para poder representar las hasta 16 interfaces configuradas sin truncar la lista; el tamaño sigue acotado y queda por debajo del límite de respuesta IPC (65536 bytes).
- [x] STATUS global añade `network_kernel_stats_interfaces` (interfaces con estadísticas BPF válidas en la última consulta) y `network_kernel_stats_errors` (fallos acumulados de consulta). El porcentaje global se calcula solo con interfaces válidas, evitando mezclar lecturas antiguas con datos actuales.
- [x] STATUS expone por interfaz la antigüedad en segundos del último paquete recibido (`never` si aún no se ha recibido ninguno), medida con reloj monotónico; el detalle conserva estado administrativo, captura, paquetes, drops y reaperturas.
- [x] Resiliencia de asignación BPF: si `BIOCSBLEN` no puede reservar el tamaño solicitado, `net_capture_open()` reintenta con tamaños progresivamente menores hasta 4096 bytes; el tamaño efectivo sigue consultándose con `BIOCGBLEN` y se expone en STATUS como `bpf_buf=`. Si tampoco puede reservarse el mínimo, la apertura falla de forma explícita.
- [x] Cuantificar drops bajo carga sostenida: validación realizada en el host FreeBSD 15.1 y resultados medidos documentados en la sección 11, punto 2. No se ajusta el buffer porque las muestras no mostraron pérdidas.
- [x] Agrupar el historial persistente de hallazgos IPv4/IPv6 en episodios por identidad exacta (interfaz + IP + MAC + regla): observaciones repetidas dentro de 30 segundos de inactividad actualizan el episodio existente en vez de añadir eventos y elevar artificialmente el riesgo. Al superar 30 segundos sin repetición, la siguiente observación inicia un episodio nuevo. Se conserva el orden cronológico al refrescar un episodio; la caché está acotada por los límites existentes de 512 hallazgos por familia. Esta coalescencia afecta al historial/puntuación, no silencia las líneas de alerta del log ni cambia las acciones `alert_only`.
- [x] Documentar ejemplos operativos de comprobación de captura, consulta de inventarios y lectura contextual de alertas para `wlan0`.

## Ejemplos operativos

### Comprobar captura e inventarios

```sh
sudo airbotz status
sudo airbotz arp devices list
sudo airbotz arp devices list-filtered 0 wlan0 - recent
sudo airbotz ipv6 devices list
sudo airbotz ipv6 devices list-filtered 0 wlan0 - recent
```

En `status`, comprobar que `network_capture=active` y que `wlan0` aparece con estado administrativo `up` y captura `active`. `last_packet_age`/la antigüedad final del campo por interfaz indica cuánto tiempo ha pasado desde el último paquete entregado por BPF; `never` significa que aún no se recibió ninguno desde que arrancó el daemon. Los contadores son paquetes vistos por el capturador, no una medida de todo el tráfico de la red.

Los listados de dispositivos muestran `state=active|historical` y `age_seconds`. Es una clasificación temporal basada en `network_device_active_seconds`, no una evaluación de confianza.

### Consultar el contexto de una alerta

Las líneas `SCAN_ALERT`, `ARP_ALERT`, `IPV6_ND_ALERT` y `SERVICE_CANDIDATE` son observaciones pasivas. Leer siempre, cuando estén presentes, `interface`, direcciones origen/destino, puertos, `rule`, `severity`, `confidence`, `evidence` y `action`. `alert_only` y `observe_only` significan que AirBotz registra evidencia, pero no bloquea ni modifica PF. Una etiqueta `*_compatible` no identifica una herramienta ni demuestra intención maliciosa.

Para revisar el historial de riesgo persistido:
```sh
sudo airbotz arp devices risk <ipv4>
sudo airbotz ipv6 devices risk <ipv6>
```

El historial está limitado y puede agrupar observaciones repetidas en episodios. La puntuación es una heurística explicable, no una probabilidad de compromiso. Un dispositivo sin hallazgos no se considera automáticamente confiable.


- [x] Limitación temporal de líneas de alerta de red idénticas: las alertas WARN de escaneo, descubrimiento, ARP y ND pasan por un limitador en memoria acotado a 256 claves exactas, con ventana de 30 segundos. Las repeticiones idénticas dentro de la ventana se cuentan y, al volver a emitir, se añade `suppressed=N`. La clave incluye el mensaje completo; cambios en campos/contadores producen una clave distinta. No afecta a SERVICE_CANDIDATE, logs operativos de captura, SSH/PF, persistencia de hallazgos ni decisiones de bloqueo. El estado se reinicia al reiniciar el daemon.

## 9. Seguridad, límites y criterios de implementación

- Estado y buffers de captura deben permanecer acotados.
- Los parsers deben comprobar longitudes antes de leer campos y tratar los paquetes como datos hostiles.
- Las ventanas de correlación deben usar reloj monotónico.
- No almacenar payloads por defecto.
- Una caída de captura no debe detener SSH, PF ni IPC.
- Un fallo de una interfaz no debe impedir el trabajo de las demás interfaces configuradas.
- No crear procesos, servicios ni copias de instalación adicionales.
- No añadir claves de configuración decorativas.
- No marcar una característica como completa hasta que el daemon la ejecute realmente.
- No presentar falsos positivos como certezas; cada alerta debe indicar evidencia, severidad, confianza y acción.

## 10. Fuera del alcance actual

- Escanear activamente con Nmap o ejecutar Nmap en nombre del operador.
- Explotar vulnerabilidades, ejecutar payloads o recopilar credenciales.
- Bloquear automáticamente por escaneos o alertas ARP.
- Corregir ARP, transmitir anuncios ARP o modificar la caché de vecinos.
- Descifrar Wi-Fi, romper claves, contener puntos de acceso falsos o forzar monitor mode.- Garantizar visibilidad de todos los dispositivos o de todo el tráfico de una red conmutada.
- Afirmar que una alerta demuestra que se utilizó Nmap o que un host fue comprometido.

## 11. Próximas prioridades reales

El desarrollo funcional de los analizadores pasivos IPv4/IPv6, la correlación de respuestas, el inventario dual-stack, el historial de riesgo, la resiliencia básica de BPF y la validación estructural de opciones IPv6 ND descritos arriba está implementado. Las siguientes tareas pendientes son límites reales, no funciones que deban simularse mediante opciones de configuración:

1. [x] Validación operativa en FreeBSD 15.1: confirmado en el host que BPF en `wlan0` permanece activo y entrega tramas con tipo de enlace Ethernet (`DLT_EN10MB`/`EN10MB`); `airbotz status` y `tcpdump` reconocen ese tipo. La observación de RS/RA/NS/NA queda sin tráfico verificable porque IPv6 no está habilitado para uso en la red de prueba; no se considera un fallo de captura. La visibilidad depende del driver, del modo de operación y de la red; AirBotz no fuerza monitor mode ni descifra Wi-Fi.
2. [x] Medición de drops bajo carga sostenida: en seis muestras durante aproximadamente 56 segundos de tráfico real en `wlan0`, `bpf_recv` aumentó de 385828 a 449568 (63740 paquetes; aproximadamente 1138 paquetes/s), con `bpf_buf=524288`, `drop_pct=0.00`, `bpf_stats=valid`, `bpf_stats_errors=0`, `network_kernel_dropped=0`, `network_read_errors=0` y `network_truncated_packets=0` en todas las muestras. No se observaron pérdidas bajo la carga medida; esto no constituye una prueba de estrés del máximo rendimiento. No se modifica la recomendación de buffer sin evidencia de pérdidas.
3. [x] Validación criptográfica SEND para IPv6 ND — implementación cerrada a nivel de código. Se han integrado y revisado las comprobaciones CGA/RSA, anti-replay Timestamp, correlación Nonce, confianza por pins, validación de ruta X.509, EKU SEND, recursos RFC 3779 y Secure Proxy ND; la integración mantiene separados firma verificada, confianza de identidad y estado anti-replay, y registra `authentication=unknown`/`observe_only`. El cierre no afirma una validación operativa con tráfico IPv6 real ni la implementación de un receptor SEND completo o del comportamiento aguas arriba de proxies. Detalle de lo implementado y límites: el parser valida CGA (11), RSA Signature (12), Timestamp (13) y Nonce (14), asocia CGA con RSA Key Hash, valida CGA según RFC 3972 y verifica RSASSA-PKCS1-v1_5/SHA-1 cuando la clave CGA está incluida en el mismo mensaje. La caché anti-replay Timestamp conserva estado volátil para hasta 256 pares interfaz/identidad/Key Hash; en SEND estándar la identidad es la dirección IPv6 y, en Secure Proxy ND, es el proxy identificado por Key Hash independientemente de la dirección proxied. Solo acepta para seguimiento firmas verificadas, valida el primer Timestamp dentro de ±300 s del reloj local y aplica avance temporal con fuzz de 1 s y drift del 1 %. La correlación Nonce conserva hasta 256 solicitudes RS/NS firmadas y verificadas por interfaz durante 300 s, almacena solo SHA-256 del Nonce y reserva la correlación al emparejar RA/NA; la solicitud solo se consume después de que el Timestamp de la respuesta haya superado la validación anti-replay, evitando que una respuesta firmada antigua agote una solicitud válida; la caché Timestamp solo se actualiza después de que la solicitud haya sido registrada o de que el Nonce de una respuesta coincida, mientras que RA/NA sin Nonce pueden seguir el tratamiento de mensajes no solicitados; para NS/NA también exige coincidencia de Target Address. La entrada conserva la dirección origen de la solicitud: una respuesta solo empareja si su destino IPv6 coincide con ese origen (salvo solicitudes cuyo origen era `::`, como DAD o RS sin dirección), y la detección de Nonce duplicado se limita al mismo tipo de solicitud y origen. Mantiene separadas las solicitudes SEND estándar y Secure Proxy ND, por lo que una respuesta firmada con PS nunca se empareja con una solicitud RSA estándar ni a la inversa. Ambas cachés son observacionales: informan estados en logs, no descartan tráfico ni modifican PF, y se reinician al reiniciar el daemon. La caché volátil de claves conocidas ya permite verificar RSA cuando el mensaje no incluye CGA: conserva hasta 256 claves DER (máximo 2048 bytes por clave) durante una hora monotónica, identificadas por el Key Hash de 128 bits. Solo incorpora una clave después de validar CGA, Key Hash y firma RSA en un mismo mensaje; no expulsa entradas vigentes si se llena y se vacía al reiniciar el daemon. La política explícita de identidad ya se aplica mediante `ipv6_send_trusted_keys`: hasta 32 pins exactos interfaz + dirección IPv6 + RSA Key Hash de 128 bits. Solo se marca `trusted_pinned_key` cuando la CGA del mensaje valida, la firma RSA se verifica y coinciden los tres campos configurados; sin pin se registra `untrusted_no_pin`, sin CGA `untrusted_missing_cga` y una firma inválida/no verificada nunca obtiene confianza. La lista vacía (por defecto) no confía en ninguna identidad. Esta decisión es observacional y no bloquea ni modifica PF. La validación de la ruta X.509 ya puede completarse contra un almacén PEM local opcional configurado con `ipv6_send_trust_store`. El almacén solo acepta certificados CA en un archivo regular absoluto, abierto sin seguir symlinks, propiedad de root o del daemon y no escribible por grupo/otros. Cuando el CPA anuncia un Trust Anchor X.501 DER, su Subject debe coincidir con un CA local; cuando anuncia un FQDN DNS wire, el parser exige etiquetas ASCII con sintaxis DNS preferida (letras, dígitos y guion interno, sin guion inicial/final), y este debe coincidir exactamente (sin expansión de comodines) con un `dNSName` de `subjectAltName` de un CA local. La validación construye el almacén temporal de OpenSSL únicamente con el/los CA locales que coinciden con el Trust Anchor anunciado, de modo que la ruta no pueda terminar accidentalmente en otra CA del mismo archivo. OpenSSL verifica la ruta completa desde el certificado del emisor (componente 0), pasando por los intermediarios CPA, hasta ese Trust Anchor local. Antes de aceptar la ruta, el certificado final debe incluir Extended Key Usage no crítica con al menos uno de los cuatro OID SEND definidos por RFC 6494 (sendRouter, sendProxiedRouter, sendOwner o sendProxiedOwner); la ausencia de EKU, una EKU crítica o una EKU ajena a SEND se rechaza. También exige en cada certificado de la ruta y en cada CA del almacén una única extensión IP Address Delegation RFC 3779, crítica, canónica y con al menos un bloque IPv6 (AFI 2); OpenSSL aplica además la validación de delegación/encompass de recursos durante la validación de la ruta cuando su soporte RFC 3779 está disponible. La ruta confiable también genera una caché volátil del certificado hoja, indexada por los 128 bits del SHA-1 del DER SubjectPublicKeyInfo, que deben coincidir con el Key Hash del mensaje SEND. Solo se almacena después de validar la ruta completa; la caché admite 256 claves y expira a los 300 segundos, sin expulsar entradas vigentes, y conserva hasta 64 rangos IPv6 explícitos del certificado. En mensajes ND con CGA y firma verificados se exige sendRouter (.23) para RA/Redirect y sendOwner (.25) para RS/NS/NA. Además, para RA se comprueba que cada prefijo de Prefix Information (opción 3) con flag L o A activo quede completamente contenido en un rango IPv6 delegado; para RS se comprueba la dirección origen; para NS se comprueba la dirección origen o, en DAD con origen no especificado, el Target Address; para NA se comprueba el Target Address. Los prefijos RA se conservan hasta 32 por mensaje; el exceso no se autoriza. Los EKU de proxy (.24/.26) ya se aplican exclusivamente a mensajes con Proxy Signature (PS, opción 32): el parser aplica la precedencia de PS: detecta la primera opción 32, ignora las opciones CGA/RSA incluso si aparecen antes de PS tanto en el procesamiento ND como en la entrada criptográfica de la firma, conserva en la firma las demás opciones anteriores a PS y deja de procesar opciones desde la primera PS, conforme a RFC 6496, obtiene la clave por Key Hash desde la caché alimentada únicamente por una firma CGA previamente verificada o por una ruta X.509 local completa, y verifica RSASSA-PKCS1-v1_5/SHA-1 con el tag Secure Proxy ND de RFC 6496 sobre direcciones IPv6, cabecera ICMPv6 y opciones anteriores a PS. La identidad proxy requiere además el EKU correspondiente (.24 para RA/Redirect; .26 para RS/NS/NA) y recursos RFC 3779: cada prefijo RA usado para on-link/SLAAC (flag L o A), Target Address de Redirect o Source Address de RS/NS/NA debe quedar cubierto, conforme a RFC 6496. Timestamp y Nonce se someten a las mismas cachés de anti-replay/correlación y los logs distinguen PS verificada de clave no disponible. Esto autentica la clave proxy y su ámbito delegado cuando todas esas comprobaciones coinciden, pero no valida el comportamiento del proxy aguas arriba ni implementa el estado de Neighbor Discovery de un receptor SEND completo. Los certificados que usan herencia RFC 3779 resuelven ahora el conjunto efectivo recorriendo la cadena X.509 ya validada desde el certificado hoja hacia la CA: se utiliza el primer conjunto IPv6 explícito encontrado, y la validación de ruta de OpenSSL comprueba la delegación/encompass entre niveles. Si la cadena no permite llegar a recursos explícitos, no se almacena la identidad para autorización. La caché conserva los rangos efectivos, no la marca `inherit` del certificado hoja. En Redirect ya se extraen Target Address y Destination Address: si son iguales (destino anunciado como vecino on-link), se exige que esa dirección esté cubierta por un rango IPv6 del certificado; si son distintos, se exige que Target Address sea link-local (mejor router de primer salto), conforme a RFC 4861, y se aplica la autorización sendRouter del certificado sin exigir que el destino remoto esté dentro de los recursos del router, conforme a RFC 3971 sección 7.2. Un target distinto que no sea link-local no obtiene autorización positiva. La extensión RFC 3779 se exige crítica y canónica en toda la ruta; la cobertura de recursos implementada es conservadora y no basta por sí sola para declarar autenticación SEND completa. Sin almacén configurado no se confía en ninguna cadena. La confianza de la ruta no sustituye la validación completa de identidad SEND ni la asociación del certificado con la dirección IPv6; por ello no se declara autenticación SEND completa. RFC 3971 exige SHA-1 para la firma y el Key Hash; no sustituir algoritmos unilateralmente porque rompería interoperabilidad.
   Primera etapa histórica: el parser comenzó identificando la presencia de CGA, RSA Signature, Timestamp y Nonce y el daemon registraba `IPV6_ND_SEND` de forma limitada por frecuencia. Esa detección fue ampliada por las validaciones estructurales y criptográficas descritas a continuación; el registro actual diferencia firma `verified`, `invalid` y `not_performed_key_unavailable`, sin etiquetar el mensaje como autenticado.
   Endurecimiento adicional: Timestamp (tipo 13) solo se reconoce con longitud exacta de 16 bytes; al encontrar RSA Signature (tipo 12), el parser deja de interpretar las opciones posteriores, conforme a RFC 3971. La opción CGA valida ahora Pad Length, el mínimo de 25 bytes de campos fijos, Collision Count limitado a 0–2 y que la clave pública comience con una SEQUENCE DER completa y acotada (SubjectPublicKeyInfo); los bytes de extensión posteriores se conservan como opacos y no se interpretan, y Reserved/padding se ignoran como exige el RFC. RSA Signature valida la cabecera, Key Hash y al menos un byte de firma; los campos Reserved se ignoran. En CPA se valida que `Component` esté dentro de `All Components`, permitiendo recibir componentes posteriores; Trust Anchor solo se acepta en el primero. La validación CGA ahora calcula Hash1 sobre todos los parámetros (incluidas extensiones opacas), compara el prefijo /64 con la dirección IPv6 reclamada y compara Hash1 con el identificador de interfaz usando la máscara RFC 3972 (ignora Sec y los bits u/g). También calcula Hash2 con el prefijo y el contador de colisiones sustituidos por nueve bytes cero, y exige los primeros 16*Sec bits a cero. Para NS de DAD utiliza la Target Address; para los demás mensajes utiliza la Source Address y rechaza CGA con origen no especificado. Si falla cualquier condición, el paquete no se considera CGA válido. Cuando CGA aparece antes de RSA Signature en el mismo mensaje, calcula además SHA-1 sobre el DER completo de SubjectPublicKeyInfo y compara sus 128 bits más significativos con el Key Hash; si no coinciden, rechaza el paquete. Usa SHA-1 mediante OpenSSL EVP (`libcrypto`), compartiendo la misma implementación que la verificación RSA y evitando colisiones entre las cabeceras SHA de OpenSSL y libmd. Si RSA aparece sin una CGA precedente, el parser busca el Key Hash en la caché volátil de claves conocidas; cuando encuentra una clave aprendida de un mensaje cuya CGA, asociación Key Hash y firma RSA fueron verificadas, vuelve a verificar la firma del mensaje actual. El log distingue `signature_key_source=inline_cga` y `signature_key_source=cached_key`; si no hay clave disponible queda `not_performed_key_unavailable`. La caché está limitada a 256 claves DER de hasta 2048 bytes, expira cada clave tras una hora monotónica, no expulsa entradas vigentes bajo presión y se reinicia con el daemon. La firma RSA también se verifica cuando la opción CGA precedente del mismo mensaje proporciona la clave: decodifica DER SubjectPublicKeyInfo, exige clave RSA de 1024 a 8192 bits y verifica RSASSA-PKCS1-v1_5/SHA-1 sobre el tag SEND, direcciones IPv6, cabecera ICMPv6 y opciones anteriores a RSA Signature. La longitud de firma se deriva del tamaño de la clave y se limita el padding restante a siete bytes. El resultado se registra como `verified` o `invalid`; si no hay CGA precedente, queda `not_performed_key_unavailable`. La política de identidad por pins se describe en el párrafo inicial; la ruta X.509 ya se valida contra `ipv6_send_trust_store` cuando se configura y la clave pública del certificado hoja se asocia con el Key Hash CGA/RSA del mensaje. La autorización RFC 3779 de direcciones y prefijos para SEND estándar y Secure Proxy ND ya está implementada y descrita en los párrafos siguientes; la observación de mensajes proxy sigue sin sustituir la validación del comportamiento operativo del proxy aguas arriba ni el estado completo de Neighbor Discovery de un receptor SEND. La autenticación SEND integral sigue pendiente. La validación temporal y la caché anti-replay de Timestamp se describen en la primera etapa implementada más abajo. Por tanto, una firma válida no equivale todavía a autenticación SEND completa.
   Detección de descubrimiento de certificados SEND: el parser reconoce también ICMPv6 CPS (148) y CPA (149), con sus cabeceras fijas de 8 y 12 bytes, código 0, Hop Limit 255 y checksum ICMPv6 válido. En CPS registra la presencia de Trust Anchor (opción 15); en CPA registra Trust Anchor (15) y Certificate (16). El daemon emite `IPV6_SEND_CERT_DISCOVERY` de forma limitada por frecuencia y no introduce estos mensajes en el inventario ni en la correlación de vecinos ND. Se validan DER/X.509, los enlaces entre componentes CPA y, si `ipv6_send_trust_store` está configurado, la ruta completa hasta una CA local. El estado de ruta confiable no afirma por sí solo autenticidad de la identidad IPv6. También se comprueban los identificadores definidos por RFC 3971: CPS no admite identificador cero; CPA exige identificador cero al destino All-Nodes (`ff02::1`) y no cero para los demás destinos. El campo Reserved de CPA se ignora, como exige el RFC. Las comprobaciones de identificador son de formato; la verificación de enlaces y de ruta X.509 contra el almacén local se describe más abajo, sin atribuir por ello identidad IPv6 autenticada. Las opciones Trust Anchor (15) y Certificate (16) ya no se aceptan solo por su TLV externo: Trust Anchor valida Name Type (DER X.501 o FQDN DNS wire), Pad Length y la longitud exacta del nombre; Certificate exige Cert Type X.509v3, padding coherente y decodificación DER completa mediante OpenSSL; comprueba versión X.509 v3, vigencia temporal según notBefore/notAfter y clave pública RSA de 1024–8192 bits. Esto valida sintaxis, versión, vigencia declarada y tipo/tamaño de clave; las firmas de emisores se verifican entre componentes CPA y OpenSSL valida la ruta completa contra el almacén local configurado. No se acepta un almacén implícito ni se confía en certificados recibidos por la red como raíces. Se aplica además la regla de que el primer Trust Anchor de CPS sea DER y que Trust Anchor en CPA solo aparezca en el primer componente (permitiendo el anuncio sin certificados cuando `All Components=0` y `Component=0`). En CPA se admiten cero o más opciones Trust Anchor, únicamente en el primer componente del anuncio (`Component = All Components - 1`); todas se validan estructuralmente y el parser conserva hasta 8 candidatos acotados (tipo, longitud y nombre); la sesión CPA exige que las retransmisiones del primer componente repitan exactamente la misma lista, y la validación X.509 acepta la ruta si termina en cualquiera de las CA locales cuyo Subject X.501 o SAN dNSName coincide exactamente con uno de los candidatos anunciados. Solo esas CA coincidentes se incorporan al almacén temporal de OpenSSL; un candidato no anunciado no amplía la confianza. Las opciones Certificate solo se aceptan cuando `All Components` es mayor que cero y `Component` está dentro del rango anunciado; se permiten los componentes posteriores de la misma cadena, sin exigir que cada CPA repita Trust Anchor. Los campos reservados se ignoran donde el RFC lo exige. La correlación de CPA conserva de forma volátil hasta 8 sesiones por interfaz + origen/destino IPv6 + Identifier + All Components, con hasta 16 certificados por sesión, 8192 bytes DER por certificado y expiración absoluta a los 300 segundos desde la creación de la sesión (las retransmisiones no prolongan su vida). Respeta el orden de componentes definido por RFC 3971 y verifica cada enlace disponible entre certificados: coincidencia Issuer/Subject, certificado emisor apto como CA y firma X.509 del certificado hijo. Admite componentes fuera de orden y verifica el enlace cuando llega el emisor; un componente conflictivo no sustituye al ya almacenado. `trusted_certificate_path` significa que llegaron todos los componentes, se verificaron sus enlaces y OpenSSL construyó una ruta hasta una CA del almacén local configurado; no demuestra por sí solo que el certificado corresponda a la dirección IPv6 reclamada. El certificado más próximo al Trust Anchor (componente N-1) se valida como parte de la ruta hasta el almacén local. Si el CPA incluye un Trust Anchor X.501 DER, se exige coincidencia exacta con el Subject de una CA local; si incluye un Trust Anchor FQDN, se exige coincidencia exacta con un `dNSName` de `subjectAltName` de una CA local. La ruta confiable no se confunde con la confianza de identidad por CGA/pins. La caché es volátil y solo observa; no modifica PF.
4. [x] Mantener escaneos, ARP y ND en modo observacional (`alert_only`/`observe_only`). Cerrado como límite de seguridad de esta fase: los detectores y correladores de red registran hallazgos/evidencia y no solicitan altas ni bajas en PF; la integración PF queda reservada al subsistema de bloqueo SSH y a sus controles configurados. No se habilita bloqueo automático por escaneos, ARP o ND. Si en el futuro se propone una política PF para estos eventos, deberá diseñarse como función independiente, explícita y revisable, con umbrales, exclusiones, caducidad y recuperación manual.

No hay otro daemon, servicio, proceso auxiliar ni ruta de instalación pendiente: AirBotz continúa usando el único servicio y la única instalación en `/usr/local`.



## 12. Auditoría del sistema

La auditoría se ejecuta dentro del daemon existente mediante el socket IPC root-only. No crea otro servicio, proceso permanente ni ruta de instalación.

- [x] Integrar `airbotz audit` en el CLI, IPC y daemon existentes. El CLI envía `AUDIT`; el daemon genera el informe usando su configuración efectiva y estado en memoria.
- [x] Definir una auditoría de solo lectura. Comprueba: disponibilidad del daemon/IPC; estado efectivo de captura BPF y número de interfaces configuradas activas; estado de PF cuando está configurado; metadatos de seguridad del archivo de log SSH (tipo regular y ausencia de escritura por grupo/otros); y propietario/permisos del directorio de almacenamiento. No lee el contenido del log ni archivos de datos, no ejecuta sondas de red y no cambia configuración, PF, servicios, permisos ni persistencia.
- [x] Presentar una línea estructurada por comprobación con `check`, `status`, `severity`, `evidence` y `recommendation`. Los niveles emitidos son `info`, `warning` y `error`; los resultados no afirman que una comprobación no realizada haya sido satisfactoria.
- [x] Respetar privilegios mínimos y limitar datos: el socket IPC ya exige UID root mediante credenciales del peer; `airbotz audit` no acepta argumentos; el informe no muestra rutas absolutas, direcciones, credenciales, secretos ni contenido privado de logs. Solo consulta estado y metadatos de archivos mediante `stat`.
- [x] Documentar alcance y permisos. Ejecutar como root (`sudo airbotz audit`) porque el socket de control rechaza clientes no root. La auditoría no es un escáner de vulnerabilidades ni una certificación de seguridad; no comprueba el contenido de reglas PF, la corrección de toda la configuración, la integridad del sistema operativo, la exposición externa, ni el contenido o rotación de logs. Sus resultados son una instantánea del estado del daemon al recibir la petición.

## Etiquetas manuales de identidades de red

- [x] Persistir etiquetas de operador por identidad exacta (interfaz + IPv4 + MAC) en `device_labels.list`, usando el almacenamiento privado y escritura atómica existente.
- [x] Consultar, asignar/actualizar y eliminar etiquetas con `airbotz arp devices labels` y `airbotz arp devices label`.
- [x] Mostrar la etiqueta junto a cada identidad en `airbotz arp devices risk <ipv4>`.
- [x] Limitar etiquetas a 32 caracteres alfanuméricos, guion, guion bajo o punto; capacidad máxima 128 identidades etiquetadas.
- [x] Las etiquetas no alteran puntuación, clasificación de riesgo, configuración de confianza ARP ni reglas PF.

- [x] Preservar el código de error original de `net_capture_open()` antes de consultar el reloj monotónico para programar el reintento. Así, el WARN `Network capture unavailable` informa el errno real del fallo de apertura BPF y no un valor incidental de una operación posterior. No cambia la cadencia de reintentos ni el comportamiento de captura.

- [x] Preservar el errno de los fallos de configuración BPF al cerrar el descriptor parcialmente inicializado; si el tamaño de buffer devuelto es inválido sin un errno nuevo, informar `EIO`. Los argumentos inválidos de `net_capture_open()` informan `EINVAL`. Esto hace que el WARN de captura indique una causa determinista y evita que `close()` altere el error original. No cambia el comportamiento de captura ni los reintentos.

- [x] Preservar el errno original de `ioctl(SIOCGIFFLAGS)` al cerrar el socket usado para consultar el estado administrativo de una interfaz. Si falla la consulta, el diagnóstico conserva la causa real del sistema; no cambia el estado de captura ni la política de reintentos.

- [x] Distinguir en FreeBSD 15.1 una interfaz realmente inexistente (`if_nametoindex()` devuelve 0 con `ENXIO`) de un fallo al obtener la lista de interfaces (cualquier otro errno). Solo el primer caso se clasifica como `down_or_missing`; los errores reales conservan su errno y mantienen el estado de captura actual para reintentar en el siguiente ciclo.

- [x] Limpiar `errno` antes de `if_nametoindex()` para que una consulta que devuelve índice cero no herede un `ENXIO` residual de una operación anterior. Si la función devuelve cero sin establecer errno, clasificarlo como error de consulta (`EIO`) en lugar de asumir que la interfaz desapareció.

- [x] Hacer deterministas los errores de lectura BPF: `net_capture_process()` devuelve `EINVAL` ante argumentos o tamaños inválidos; la consulta `BIOCGBLEN` limpia errno residual y devuelve `EIO` si el kernel informa un tamaño fuera de rango sin fallar el ioctl. Así el WARN de recuperación identifica la causa real y no un errno heredado de un intento anterior de reducir el buffer.


- [x] Tratar interrupciones de `read()` BPF (`EINTR`) reintentando la siguiente lectura dentro del lote, sin contarlas como error ni finalizar prematuramente el procesamiento. `EAGAIN`/`EWOULDBLOCK` siguen indicando que no hay más datos disponibles en ese momento; los demás errores incrementan `read_errors` y activan la recuperación existente.


- [x] Unificar la puntuación de riesgo IPv4/IPv6 por identidad física observada (interfaz + MAC Ethernet): las consultas `arp devices risk <ipv4>` e `ipv6 devices risk <ipv6>` calculan ahora una puntuación conjunta con los hallazgos persistidos de ambas familias para la misma interfaz/MAC. Se conservan los historiales IPv4 e IPv6 separados y sus consultas de eventos siguen mostrando los hallazgos de la dirección consultada; la fila de identidad indica `risk_scope=interface_mac`. Los pesos y umbrales existentes no cambian (critical=40, high=25, medium=15, low=5; confidence low divide por dos; máximo 100). No modifica etiquetas, confianza, PF ni bloqueos.


- [x] Ampliar las filas de riesgo unificado por interfaz/MAC con desglose `ipv4_findings`/`ipv6_findings` y marcas temporales `risk_first_seen`/`risk_last_seen` (epoch Unix). Los tiempos se calculan sobre los hallazgos persistidos de ambas familias para esa identidad; los valores quedan en cero si no hay marcas temporales válidas. La puntuación y los umbrales permanecen sin cambios; los eventos históricos siguen consultándose desde sus comandos actuales.


- [x] Exponer la antigüedad de la evidencia más reciente en las consultas de riesgo IPv4/IPv6: `risk_age_seconds` y `risk_recency` (`fresh` hasta 1 h, `recent` hasta 24 h, `stale` por encima de 24 h, `unknown` si no existe una marca temporal válida o el reloj está antes de ella). Inicialmente era metadato descriptivo; desde la incorporación de `network_risk_decay_half_life_seconds`, la antigüedad también afecta al peso efectivo de cada hallazgo. No elimina evidencias ni cambia la respuesta PF.


- [x] Aplicar decaimiento temporal configurable a la puntuación unificada de riesgo por dispositivo. `network_risk_decay_half_life_seconds` define el intervalo tras el cual el peso de cada hallazgo se reduce a la mitad (por tramos de intervalos completos); rango 3600–31536000 segundos, valor inicial 604800. La confianza baja se aplica antes del decaimiento. El historial persistido y sus marcas temporales no se modifican; los hallazgos siguen visibles aunque su contribución llegue a cero. No activa ni modifica bloqueos PF.


- [x] Hacer transparente el decaimiento en las consultas de riesgo: cada identidad expone `risk_score` (puntuación efectiva tras decaimiento), `risk_score_raw` (suma ponderada antes del decaimiento) y `risk_decay_half_life_seconds` (intervalo realmente cargado). Ambos scores conservan el límite de 100; clasificación y nivel siguen basándose en `risk_score` efectivo.

- [x] Hacer que `arp devices risk <ipv4>` reconstruya las identidades desde los hallazgos IPv4 persistidos, agrupando por interfaz + MAC, en lugar de depender exclusivamente del inventario ARP acotado. Así una expulsión del inventario no oculta una identidad que aún conserva hallazgos. Se mantienen también las filas de inventario sin hallazgos con puntuación cero; la consulta sigue mostrando el historial IPv4 retenido y agrega el riesgo IPv4/IPv6 de la misma identidad. No modifica inventario, historial ni PF.

- [x] Evitar que los hallazgos con MAC desconocida (`-`) se mezclen en una única identidad por interfaz. En las consultas de riesgo, esos hallazgos se agregan solo para la dirección consultada y su familia IP; la agregación dual-stack por interfaz + MAC se conserva cuando existe una MAC válida. Evita atribuir a un dispositivo los eventos de otros equipos cuyo origen Ethernet no pudo identificarse.

- [x] Clasificar la antigüedad de inventario IPv4/IPv6 como `unknown` cuando el reloj no proporciona una hora válida o `last_seen` está en el futuro. En esos casos `age_seconds=unknown`; no se presenta erróneamente el dispositivo como `active`. Con una marca temporal válida se mantienen los estados `active`/`historical` y el umbral `network_device_active_seconds`.


- [x] Reducir falsos positivos de geometría de escaneo IPv4: las campañas horizontales/distribuidas rápidas y lentas se calculan solo para TCP; UDP conserva la detección vertical por múltiples puertos hacia un mismo destino. No se infiere un escaneo horizontal/distribuido UDP únicamente porque un cliente envíe datagramas a varios hosts. Esta decisión conservadora reduce cobertura de esos dos patrones UDP hasta disponer de correlación de solicitudes/respuestas más completa. Las alertas de geometría IPv4 incluyen ahora puertos de origen y destino.
- [x] Evitar clasificar FIN+ACK y otros paquetes de conexiones TCP ya establecidas como firmas de escaneo cuando AirBotz observó el three-way handshake completo. La tupla establecida se refresca con tráfico observado y queda excluida de las campañas rápidas/lentas; las respuestas correlacionadas se procesan antes de esa exclusión. Las conexiones cuyo handshake no fue observado siguen sujetas a la clasificación heurística de flags.

- [x] Procesar las opciones de dirección de capa 2 de Neighbor Discovery según el tipo de mensaje: Source Link-Layer Address en RS/RA/NS y Target Link-Layer Address en NA/Redirect. Rechazar opciones duplicadas (idénticas o contradictorias) en lugar de sobrescribir silenciosamente la primera MAC, evitando asociaciones IPv6/MAC ambiguas. No cambia la política PF ni habilita bloqueos automáticos.

- [x] Aplicar requisitos estructurales de Timestamp y Nonce de RFC 3971 a mensajes ND firmados: descartar mensajes con RSA Signature sin Timestamp y RS/NS firmados sin Nonce; Timestamp debe medir exactamente 16 bytes y Nonce debe incluir al menos seis bytes aleatorios (opción mínima de 8 bytes). Rechazar Timestamp y Nonce duplicados. El parser admite cualquier orden y deja de procesar opciones tras RSA Signature. La ventana temporal Timestamp y la correlación Nonce solicitud/respuesta ya disponen de primeras cachés volátiles observacionales, descritas arriba.