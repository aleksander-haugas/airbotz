#include <QApplication>
#include <QAction>
#include <QCloseEvent>
#include <QDateTime>
#include <QDesktopServices>
#include <QUrl>
#include <QColor>
#include <QHeaderView>
#include <QFrame>
#include <QFontDatabase>
#include <QFontMetrics>
#include <QHash>
#include <QFile>
#include <QFileInfo>
#include <QSet>
#include <QXmlStreamReader>
#include <QHBoxLayout>
#include <QSizePolicy>
#include <QLabel>
#include <QLocalSocket>
#include <QMainWindow>
#include <QMenu>
#include <QPainter>
#include <QPainterPath>
#include <QPixmap>
#include <QPushButton>
#include <QSystemTrayIcon>
#include <QScrollArea>
#include <QStackedWidget>
#include <QStyle>
#include <QStringList>
#include <QTimer>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QListWidget>
#include <QListWidgetItem>
#include <QDialog>
#include <QTextBrowser>
#include <QTabWidget>
#include <QAbstractItemView>
#include <QVBoxLayout>
#include <QWidget>

#include <unistd.h>

static QIcon
airbotz_tray_icon(const QString &state)
{
    QPixmap pixmap(64, 64);
    pixmap.fill(Qt::transparent);
    QPainter painter(&pixmap);
    painter.setRenderHint(QPainter::Antialiasing, true);
    painter.setPen(Qt::NoPen);
    painter.setBrush(QColor(QStringLiteral("#111827")));
    painter.drawEllipse(QRectF(5, 5, 54, 54));

    QColor accent(QStringLiteral("#94a3b8"));
    if (state == QStringLiteral("secured"))
        accent = QColor(QStringLiteral("#22c55e"));
    else if (state == QStringLiteral("working"))
        accent = QColor(QStringLiteral("#3b82f6"));
    else if (state == QStringLiteral("alert"))
        accent = QColor(QStringLiteral("#ef4444"));
    else if (state == QStringLiteral("idle"))
        accent = QColor(QStringLiteral("#9ca3af"));
    else if (state == QStringLiteral("error"))
        accent = QColor(QStringLiteral("#f97316"));

    QPen pen(accent, 5, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
    painter.setPen(pen);
    painter.setBrush(Qt::NoBrush);

    if (state == QStringLiteral("secured")) {
        QPainterPath shield;
        shield.moveTo(32, 11);
        shield.lineTo(49, 18);
        shield.lineTo(47, 37);
        shield.cubicTo(45, 46, 38, 51, 32, 54);
        shield.cubicTo(26, 51, 19, 46, 17, 37);
        shield.lineTo(15, 18);
        shield.closeSubpath();
        painter.drawPath(shield);
        painter.drawLine(QPointF(23, 32), QPointF(29, 38));
        painter.drawLine(QPointF(29, 38), QPointF(42, 25));
    } else if (state == QStringLiteral("working")) {
        painter.drawEllipse(QRectF(15, 15, 34, 34));
        painter.drawEllipse(QRectF(24, 24, 16, 16));
        painter.drawLine(QPointF(32, 8), QPointF(32, 15));
        painter.drawLine(QPointF(32, 32), QPointF(47, 20));
        painter.drawLine(QPointF(32, 49), QPointF(32, 56));
        painter.drawLine(QPointF(8, 32), QPointF(15, 32));
        painter.drawLine(QPointF(49, 32), QPointF(56, 32));
    } else if (state == QStringLiteral("alert")) {
        QPainterPath triangle;
        triangle.moveTo(32, 10);
        triangle.lineTo(55, 51);
        triangle.lineTo(9, 51);
        triangle.closeSubpath();
        painter.drawPath(triangle);
        painter.drawLine(QPointF(32, 24), QPointF(32, 38));
        painter.drawPoint(QPointF(32, 45));
    } else if (state == QStringLiteral("idle")) {
        painter.setPen(Qt::NoPen);
        painter.setBrush(accent);
        painter.drawEllipse(QRectF(17, 12, 32, 40));
        painter.setBrush(QColor(QStringLiteral("#111827")));
        painter.drawEllipse(QRectF(29, 7, 28, 34));
    } else {
        QPainterPath octagon;
        octagon.moveTo(22, 10);
        octagon.lineTo(42, 10);
        octagon.lineTo(54, 22);
        octagon.lineTo(54, 42);
        octagon.lineTo(42, 54);
        octagon.lineTo(22, 54);
        octagon.lineTo(10, 42);
        octagon.lineTo(10, 22);
        octagon.closeSubpath();
        painter.drawPath(octagon);
        painter.drawLine(QPointF(23, 23), QPointF(41, 41));
        painter.drawLine(QPointF(41, 23), QPointF(23, 41));
    }

    painter.end();
    return QIcon(pixmap);
}


static QString audit_summary_text(const QString &id, const QString &raw)
{
    static const QHash<QString, QString> map = {
        {QStringLiteral("SYS-PLATFORM-001"), QStringLiteral("Identifica la versión de FreeBSD y la arquitectura. Es contexto del sistema, no una evaluación de seguridad.")},
        {QStringLiteral("SYS-KERNEL-001"), QStringLiteral("Lee el nivel de seguridad activo del kernel (securelevel). Un valor negativo permite operaciones que pueden quedar restringidas con niveles superiores.")},
        {QStringLiteral("SYS-KERNEL-002"), QStringLiteral("Compara el securelevel configurado para el arranque con el valor que está usando ahora el kernel.")},
        {QStringLiteral("SYS-KERNEL-003"), QStringLiteral("Consulta controles del kernel que limitan la visibilidad de procesos y ciertas operaciones de depuración entre usuarios.")},
        {QStringLiteral("SYS-KERNEL-004"), QStringLiteral("Comprueba protecciones de memoria de ejecutables: ASLR, PIE, pila NX y restricciones de escritura/ejecución.")},
        {QStringLiteral("SYS-KERNEL-005"), QStringLiteral("Inventaría mitigaciones del kernel frente a vulnerabilidades de ejecución especulativa. Su disponibilidad depende del hardware.")},
        {QStringLiteral("SYS-KERNEL-006"), QStringLiteral("Consulta el estado del generador de números aleatorios y sus pruebas de salud.")},
        {QStringLiteral("SYS-KERNEL-007"), QStringLiteral("Comprueba si se permiten volcados de memoria y qué restricciones se aplican a procesos privilegiados.")},
        {QStringLiteral("SYS-KERNEL-008"), QStringLiteral("Muestra los límites globales y por proceso para procesos y descriptores de archivos. Son parámetros de capacidad, no un fallo por sí mismos.")},
        {QStringLiteral("SYS-KERNEL-009"), QStringLiteral("Comprueba si el equipo enruta tráfico IPv4/IPv6 y si envía mensajes de redirección. El reenvío puede ser normal en un router, pero inesperado en un equipo cliente.")},
        {QStringLiteral("SYS-KERNEL-010"), QStringLiteral("Consulta las protecciones TCP SYN y el comportamiento de descarte de paquetes TCP/UDP no atendidos.")},
        {QStringLiteral("SYS-KERNEL-011"), QStringLiteral("Consulta cómo el kernel trata redirecciones ICMP y limita determinadas respuestas ICMP.")},
        {QStringLiteral("SYS-KERNEL-012"), QStringLiteral("Comprueba si el kernel mantiene habilitado el modelo tradicional de privilegios del superusuario.")},
        {QStringLiteral("SYS-KERNEL-013"), QStringLiteral("Enumera los módulos del kernel cargados. El recuento no verifica por sí solo su procedencia ni legitimidad.")},
        {QStringLiteral("SYS-STORAGE-002"), QStringLiteral("Comprueba opciones de montaje como solo lectura, noexec y nosuid.")},
        {QStringLiteral("SYS-STORAGE-003"), QStringLiteral("Comprueba si directorios sensibles están separados en sistemas de archivos distintos.")},
        {QStringLiteral("SYS-STORAGE-004"), QStringLiteral("Comprueba espacio de bloques e inodos disponibles. El umbral del 5 % es una señal preventiva, no un diagnóstico de fallo.")},
        {QStringLiteral("SYS-STORAGE-005"), QStringLiteral("Mide el uso actual de swap. Debe interpretarse junto con la memoria disponible y su evolución.")},
        {QStringLiteral("SYS-FILES-004"), QStringLiteral("Enumera archivos SUID/SGID, que pueden ejecutar operaciones con privilegios distintos a los del usuario que los inicia.")},
        {QStringLiteral("SYS-PKG-001"), QStringLiteral("El verificador de paquetes informó diferencias de checksum. Hay que revisar los nombres y motivos concretos antes de concluir que existe manipulación.")},
        {QStringLiteral("SYS-PKG-002"), QStringLiteral("Compara los paquetes instalados con la base local de avisos de seguridad de FreeBSD. Muestra paquetes afectados y CVE conocidos; no actualiza la base durante la auditoría normal.")},
        {QStringLiteral("SYS-PKG-003"), QStringLiteral("Compara los CVE de los paquetes instalados con el catálogo CISA KEV. Una coincidencia indica que CISA incluye ese CVE entre vulnerabilidades explotadas conocidas; no demuestra que el equipo haya sido comprometido ni que el componente sea accesible.")},
        {QStringLiteral("SYS-INTEGRITY-001"), QStringLiteral("La comparación con la línea base detectó archivos añadidos o modificados. Pueden ser cambios legítimos tras actualizaciones; identifícalos antes de aceptar una nueva línea base.")},
        {QStringLiteral("SYS-SERVICES-001"), QStringLiteral("Inventaría scripts de servicios, servicios habilitados y sockets en escucha. No afirma que todos estén activos ni atribuye cada socket a un servicio rc.d.")},
        {QStringLiteral("SYS-AUDIT-001"), QStringLiteral("Comprueba la configuración de auditoría BSM de FreeBSD y si está habilitada para el arranque.")},
        {QStringLiteral("SYS-AUDIT-002"), QStringLiteral("Comprueba si auditd está ejecutándose y si existen registros BSM. No lee el contenido de esos registros.")},
        {QStringLiteral("daemon_ipc"), QStringLiteral("Confirma que el daemon atiende las consultas de solo lectura del panel. No ejecuta acciones administrativas desde la GUI.")},
        {QStringLiteral("effective_configuration"), QStringLiteral("Muestra el estado efectivo de la captura de red según la configuración cargada por el daemon.")},
        {QStringLiteral("pf"), QStringLiteral("Estado operativo de PF informado por el kernel. No sustituye a la comprobación de que el ruleset pueda inventariarse.")},
        {QStringLiteral("network_capture"), QStringLiteral("Indica si las interfaces configuradas para observación pasiva tienen una captura activa.")},
        {QStringLiteral("ssh_log"), QStringLiteral("Comprueba que el archivo de registro SSH configurado existe, es regular y no permite escritura al grupo o a otros usuarios.")},
        {QStringLiteral("storage_directory"), QStringLiteral("Comprueba que el directorio de almacenamiento existe, pertenece a root y no permite escritura al grupo o a otros usuarios.")}
    };
    if (map.contains(id)) return map.value(id);
    QString text = raw;
    text.replace(QLatin1Char('_'), QLatin1Char(' '));
    if (!text.isEmpty()) text[0] = text.at(0).toUpper();
    return text.endsWith(QLatin1Char('.')) ? text : text + QLatin1Char('.');
}

static QString audit_recommendation_text(const QString &raw)
{
    static const QHash<QString, QString> map = {
        {QStringLiteral("none"), QStringLiteral("No requiere una acción por sí solo. Este control es informativo o ha verificado correctamente el elemento indicado.")},
        {QStringLiteral("review_securelevel_policy_and_boot_runtime_consistency"), QStringLiteral("Decide qué nivel de securelevel necesita este equipo y comprueba que la configuración de arranque y el valor activo coincidan. No lo cambies sin revisar las necesidades de PF y administración.")},
        {QStringLiteral("review_securelevel_policy_for_host_role_and_pf_operational_requirements"), QStringLiteral("Evalúa si este equipo debe arrancar con securelevel reforzado. Comprueba primero las operaciones administrativas y de PF que deben seguir funcionando.")},
        {QStringLiteral("review_values_against_host_role_and_debugging_requirements"), QStringLiteral("Compara estos valores con el uso real del equipo. Restringe la inspección de procesos y la depuración solo si no afecta herramientas legítimas de administración.")},
        {QStringLiteral("review_aslr_nxstack_and_wx_policy_for_supported_abis"), QStringLiteral("Revisa las protecciones de memoria para cada ABI utilizado. Prioriza ASLR, PIE y pila NX; identifica por separado cualquier excepción heredada.")},
        {QStringLiteral("review_effective_mitigation_controls_and_cpu_support_without_blind_tuning"), QStringLiteral("Contrasta las mitigaciones activas con el modelo de CPU y la versión de FreeBSD. No fuerces sysctl sin confirmar que el hardware y el kernel lo soportan.")},
        {QStringLiteral("review_entropy_initialization_diagnostics_and_healthtest_policy"), QStringLiteral("Consulta los diagnósticos del generador aleatorio y determina si la política de pruebas de salud es adecuada para este equipo.")},
        {QStringLiteral("review_core_dump_exposure_retention_and_compression_policy"), QStringLiteral("Decide si necesitas volcados de memoria. Si se permiten, limita quién puede leerlos, dónde se almacenan y cuánto tiempo se conservan: pueden contener credenciales y datos privados.")},
        {QStringLiteral("review_process_and_file_limits_for_capacity_and_exhaustion_risk_without_blind_tuning"), QStringLiteral("Compara los límites con la carga esperada y los límites por usuario/proceso. Cambiarlos sin medir puede aumentar el consumo de recursos.")},
        {QStringLiteral("review_forwarding_and_redirect_behavior_for_ipv4_and_ipv6_without_changing_live_network_policy"), QStringLiteral("Si este equipo es un cliente, confirma que el reenvío IP esté deshabilitado y que las redirecciones no sean necesarias. Si actúa como router, valida que esos valores formen parte del diseño de red. No cambies la política en caliente.")},
        {QStringLiteral("review_tcp_syn_protection_and_refused_packet_behavior_without_blind_tuning"), QStringLiteral("Comprueba que la protección SYN y el comportamiento de paquetes rechazados se ajusten al papel del equipo y a los servicios que ofrece.")},
        {QStringLiteral("review_icmp_redirect_handling_and_reply_exposure_without_blind_tuning"), QStringLiteral("Verifica que el equipo no acepte ni emita redirecciones ICMP innecesarias y que los límites de respuesta sean adecuados para la red.")},
        {QStringLiteral("review_console_root_login_in_context_of_physical_access_controls"), QStringLiteral("Comprueba si el acceso root por consola es necesario y quién tiene acceso físico al equipo. Refuérzalo si el dispositivo está en un lugar compartido o desatendido.")},
        {QStringLiteral("review_loaded_kernel_modules_and_their_origin_outside_this_aggregate_inventory"), QStringLiteral("Revisa los módulos cargados y confirma su origen mediante paquetes, configuración del sistema o documentación del fabricante. Este control solo ofrece un recuento.")},
        {QStringLiteral("review_mount_flags_against_each_filesystem_role"), QStringLiteral("Valora noexec y nosuid en sistemas de archivos que no deban ejecutar programas ni conceder privilegios. No los apliques indiscriminadamente.")},
        {QStringLiteral("review_sensitive_path_filesystem_separation_against_capacity_and_recovery_requirements"), QStringLiteral("Decide si separar /var, /tmp y /home aporta aislamiento o facilita la recuperación. Ten en cuenta capacidad, mantenimiento y arranque.")},
        {QStringLiteral("review_capacity_trends_and_treat_the_5pct_threshold_as_a_heuristic"), QStringLiteral("Vigila la tendencia de espacio e inodos. Investiga antes de llegar al umbral bajo; el 5 % es preventivo y no implica por sí mismo una incidencia.")},
        {QStringLiteral("review_swap_usage_trends_and_memory_pressure_before_capacity_changes"), QStringLiteral("Interpreta el uso de swap junto con la memoria disponible y la carga. Un valor puntual no justifica por sí solo cambiar el tamaño de swap.")},
        {QStringLiteral("review_each_suid_sgid_binary_for_necessity_and_package_ownership"), QStringLiteral("Revisa cada binario SUID/SGID, confirma que pertenece a un paquete confiable y que necesita esos bits. No elimines permisos en bloque.")},
        {QStringLiteral("review_ssh_host_key_metadata_inventory_in_host_context"), QStringLiteral("Confirma propietario y permisos de las claves privadas SSH del host. Deben ser accesibles solo por las cuentas y servicios que las necesitan.")},
        {QStringLiteral("review_enabled_services_and_listening_sockets_against_host_role"), QStringLiteral("Revisa cada socket en escucha y servicio habilitado. Deshabilita solo lo que no necesites, tras confirmar dependencias y acceso remoto de administración.")},
        {QStringLiteral("review_pkg_checksum_diagnostics_and_verify_changes_against_trusted_package_sources"), QStringLiteral("Revisa la salida detallada de pkg check -s -a. Para cada archivo discrepante, determina si procede de una actualización, configuración local o cambio inesperado; compara con el paquete de un repositorio confiable antes de restaurarlo.")},
        {QStringLiteral("refresh_vulnerability_database_with_explicit_pkg_audit_F"), QStringLiteral("Actualiza explícitamente la base de avisos ejecutando «sudo airbotz audit refresh-vulnerabilities». Esta operación conecta con los repositorios configurados; después vuelve a ejecutar la auditoría para revisar los CVE.")},
        {QStringLiteral("review_each_advisory_and_update_affected_packages_from_trusted_repositories"), QStringLiteral("Abre cada aviso y verifica el CVE, el paquete y la versión instalada. Actualiza únicamente desde repositorios confiables y vuelve a ejecutar la auditoría para confirmar que el aviso ya no afecta al sistema.")},
        {QStringLiteral("review_truncated_pkg_audit_output"), QStringLiteral("La salida superó el límite de captura. Ejecuta «sudo pkg audit» en la terminal para revisar el listado completo y comprueba los avisos que no pudieron mostrarse aquí.")},
        {QStringLiteral("review_unparsed_pkg_audit_findings"), QStringLiteral("pkg audit indicó que existen avisos, pero el formato de salida no permitió extraer sus detalles. Ejecuta «sudo pkg audit» en la terminal y revisa el resultado completo; AirBotz no lo considera un resultado limpio.")},
        {QStringLiteral("investigate_changes_and_update_baseline_only_after_explicit_review"), QStringLiteral("Identifica los archivos añadidos o modificados y relaciónalos con actualizaciones o cambios administrativos. No actualices la línea base hasta verificar que todos son legítimos.")},
        {QStringLiteral("bsm_is_not_active_review_whether_auditd_should_be_enabled_for_host_role"), QStringLiteral("BSM no está registrando eventos actualmente. Decide si necesitas auditoría persistente; si la activas, configura política, rotación, espacio y protección de los registros.")}
    };
    if (map.contains(raw)) return map.value(raw);
    if (raw.isEmpty() || raw == QStringLiteral("none")) return map.value(QStringLiteral("none"));
    QString text = raw;
    text.replace(QStringLiteral("review_"), QStringLiteral("Revisa "));
    text.replace(QStringLiteral("investigate_"), QStringLiteral("Investiga "));
    text.replace(QLatin1Char('_'), QLatin1Char(' '));
    if (!text.isEmpty()) text[0] = text.at(0).toUpper();
    return text + QStringLiteral(". Contrasta el resultado con el uso previsto del equipo antes de cambiar la configuración.");
}

static QString audit_evidence_text(const QString &raw, const QString &source,
                                   const QString &privilege, const QString &duration)
{
    static const QHash<QString, QString> labels = {
        {QStringLiteral("system"), QStringLiteral("Sistema")},
        {QStringLiteral("release"), QStringLiteral("Versión")},
        {QStringLiteral("machine"), QStringLiteral("Arquitectura")},
        {QStringLiteral("securelevel_value"), QStringLiteral("Securelevel activo")},
        {QStringLiteral("boot_enable"), QStringLiteral("Securelevel al arranque habilitado")},
        {QStringLiteral("boot_securelevel"), QStringLiteral("Securelevel configurado al arrancar")},
        {QStringLiteral("runtime_securelevel"), QStringLiteral("Securelevel actual")},
        {QStringLiteral("available"), QStringLiteral("Parámetros consultados")},
        {QStringLiteral("unavailable"), QStringLiteral("Parámetros no disponibles")},
        {QStringLiteral("ipv4_forwarding"), QStringLiteral("Reenvío IPv4 habilitado")},
        {QStringLiteral("ipv6_forwarding"), QStringLiteral("Reenvío IPv6 habilitado")},
        {QStringLiteral("ipv4_send_redirects"), QStringLiteral("Envío de redirecciones IPv4")},
        {QStringLiteral("ipv6_send_redirects"), QStringLiteral("Envío de redirecciones IPv6")},
        {QStringLiteral("exit_code"), QStringLiteral("Código de salida")},
        {QStringLiteral("database_available"), QStringLiteral("Base de vulnerabilidades disponible")},
        {QStringLiteral("catalog_available"), QStringLiteral("Catálogo CISA KEV disponible")},
        {QStringLiteral("catalog_age_days"), QStringLiteral("Antigüedad del catálogo KEV (días)")},
        {QStringLiteral("kev_entries"), QStringLiteral("Entradas CVE en el catálogo KEV")},
        {QStringLiteral("kev_matches"), QStringLiteral("Coincidencias con paquetes instalados")},
        {QStringLiteral("kev_cves"), QStringLiteral("CVE incluidos en CISA KEV (muestra)")},
        {QStringLiteral("kev_cve_list_truncated"), QStringLiteral("Lista de coincidencias KEV incompleta")},
        {QStringLiteral("kev_details_count"), QStringLiteral("Avisos KEV detallados")},
        {QStringLiteral("kev_details_truncated"), QStringLiteral("Detalle de avisos KEV limitado")},
        {QStringLiteral("package_association_incomplete"), QStringLiteral("Asociación paquete/CVE incompleta")},
        {QStringLiteral("package_cve_inventory_incomplete"), QStringLiteral("Inventario de CVE de paquetes incompleto")},
        {QStringLiteral("database_age_days"), QStringLiteral("Antigüedad de la base (días)")},
        {QStringLiteral("vulnerable_packages"), QStringLiteral("Paquetes vulnerables")},
        {QStringLiteral("cve_count"), QStringLiteral("Referencias CVE (incluye repeticiones)")},
        {QStringLiteral("cve_unique_count"), QStringLiteral("Identificadores CVE únicos")},
        {QStringLiteral("package_advisories_truncated"), QStringLiteral("Relación paquete/aviso incompleta")},
        {QStringLiteral("packages"), QStringLiteral("Paquetes afectados")},
        {QStringLiteral("cves"), QStringLiteral("Identificadores CVE únicos (lista limitada por capacidad)")},
        {QStringLiteral("package_samples_truncated"), QStringLiteral("Muestra de paquetes incompleta")},
        {QStringLiteral("cve_samples_truncated"), QStringLiteral("Muestra de CVE incompleta")},
        {QStringLiteral("output_truncated"), QStringLiteral("Salida truncada")},
        {QStringLiteral("diagnostic_lines"), QStringLiteral("Líneas de diagnóstico")},
        {QStringLiteral("output_bytes"), QStringLiteral("Tamaño del diagnóstico")},
        {QStringLiteral("signature"), QStringLiteral("Firma de la línea base")},
        {QStringLiteral("entries"), QStringLiteral("Entradas comparadas")},
        {QStringLiteral("unchanged"), QStringLiteral("Sin cambios")},
        {QStringLiteral("added"), QStringLiteral("Añadidos")},
        {QStringLiteral("removed"), QStringLiteral("Eliminados")},
        {QStringLiteral("modified"), QStringLiteral("Modificados")},
        {QStringLiteral("bytes_hashed"), QStringLiteral("Bytes analizados")},
        {QStringLiteral("auditd_boot_enabled"), QStringLiteral("auditd habilitado al arrancar")},
        {QStringLiteral("kernel_audit_condition"), QStringLiteral("Estado de auditoría del kernel")},
        {QStringLiteral("auditd_processes"), QStringLiteral("Procesos auditd detectados")},
        {QStringLiteral("trail_regular_files"), QStringLiteral("Archivos de registro BSM")},
        {QStringLiteral("trail_total_bytes"), QStringLiteral("Tamaño total de registros")},
        {QStringLiteral("base_enabled"), QStringLiteral("Servicios base habilitados")},
        {QStringLiteral("optional_enabled"), QStringLiteral("Servicios opcionales habilitados")},
        {QStringLiteral("listening_sockets"), QStringLiteral("Sockets en escucha")},
        {QStringLiteral("listener_processes"), QStringLiteral("Procesos asociados a sockets")}
    };
    QStringList lines;
    for (const QString &pair : raw.split(QLatin1Char(';'), Qt::SkipEmptyParts)) {
        const qsizetype equals = pair.indexOf(QLatin1Char('='));
        if (equals <= 0) continue;
        const QString key = pair.left(equals);
        if (key == QStringLiteral("packages") || key == QStringLiteral("cves") ||
            key == QStringLiteral("package_advisories"))
            continue;
        if (key == QStringLiteral("kev_details")) {
            const QStringList records = pair.mid(equals + 1).split(QLatin1Char('|'), Qt::SkipEmptyParts);
            for (const QString &record : records) {
                const QStringList fields = record.split(QLatin1Char('~'));
                if (fields.size() < 9) {
                    lines.append(QStringLiteral("• Detalle KEV: registro incompleto"));
                    continue;
                }
                lines.append(QStringLiteral("• %1 · añadido %2 · límite %3")
                    .arg(fields.at(0), fields.at(1), fields.at(2)));
                lines.append(QStringLiteral("  Proveedor/producto: %1 / %2")
                    .arg(fields.at(3), fields.at(4)));
                lines.append(QStringLiteral("  Vulnerabilidad: %1")
                    .arg(fields.at(5)));
                lines.append(QStringLiteral("  Acción requerida: %1")
                    .arg(fields.at(6)));
                lines.append(QStringLiteral("  Descripción: %1")
                    .arg(fields.at(7)));
                lines.append(QStringLiteral("  Paquetes relacionados: %1")
                    .arg(fields.at(8)));
            }
            continue;
        }
        const QString label = labels.value(key, key).replace(QLatin1Char('_'), QLatin1Char(' '));
        lines.append(QStringLiteral("• %1: %2").arg(label, pair.mid(equals + 1)));
    }
    if (!source.isEmpty()) lines.append(QStringLiteral("• Fuente: %1").arg(source));
    if (!privilege.isEmpty()) lines.append(QStringLiteral("• Privilegios requeridos: %1").arg(privilege));
    if (!duration.isEmpty()) lines.append(QStringLiteral("• Duración: %1 ms").arg(duration));
    return lines.isEmpty() ? QStringLiteral("El control no proporcionó datos adicionales.") : lines.join(QLatin1Char('\n'));
}


/*
 * Enrich package/CVE associations with the local VuXML catalogue. This is a
 * read-only lookup: the dashboard never downloads or refreshes vuln.xml.
 */
static QString
vuxml_details_for_cves(const QStringList &requestedCves)
{
    QFile file(QStringLiteral("/var/db/pkg/vuln.xml"));
    QFileInfo info(file.fileName());
    if (!info.isFile() || info.isSymLink() || !file.open(QIODevice::ReadOnly))
        return QStringLiteral("<p>La base local VuXML no está disponible para ampliar los avisos.</p>");

    QSet<QString> wanted;
    for (const QString &cve : requestedCves) wanted.insert(cve);
    if (wanted.isEmpty()) return QString();

    QXmlStreamReader xml(&file);
    QString vid, topic, body;
    QStringList recordCves;
    QString html;
    int matchedRecords = 0;
    while (!xml.atEnd()) {
        xml.readNext();
        if (xml.isStartElement()) {
            const QString name = xml.name().toString();
            if (name == QStringLiteral("vuln")) {
                vid = xml.attributes().value(QStringLiteral("vid")).toString();
                topic.clear();
                body.clear();
                recordCves.clear();
            } else if (name == QStringLiteral("topic")) {
                topic = xml.readElementText(QXmlStreamReader::IncludeChildElements).simplified();
            } else if (name == QStringLiteral("body")) {
                body = xml.readElementText(QXmlStreamReader::IncludeChildElements).simplified();
            } else if (name == QStringLiteral("cvename")) {
                const QString cve = xml.readElementText(QXmlStreamReader::IncludeChildElements).trimmed();
                if (cve.startsWith(QStringLiteral("CVE-")) && !recordCves.contains(cve))
                    recordCves.append(cve);
            }
        } else if (xml.isEndElement() && xml.name() == QStringLiteral("vuln")) {
            bool relevant = false;
            for (const QString &cve : recordCves) {
                if (wanted.contains(cve)) { relevant = true; break; }
            }
            if (relevant && matchedRecords < 40) {
                const QString reference = QStringLiteral("https://vuxml.freebsd.org/freebsd/%1.html")
                    .arg(vid.toHtmlEscaped());
                html += QStringLiteral("<section><b>%1</b> · %2<p>%3</p><p><a href=\"%4\">Abrir aviso VuXML</a></p></section>")
                    .arg(topic.isEmpty() ? QStringLiteral("Aviso sin título") : topic.toHtmlEscaped(),
                         vid.toHtmlEscaped(),
                         body.left(1200).toHtmlEscaped(),
                         reference.toHtmlEscaped());
                ++matchedRecords;
            }
        }
        if (matchedRecords >= 40) break;
    }
    if (xml.hasError())
        return html + QStringLiteral("<p>La lectura de vuln.xml terminó con un error; los detalles mostrados pueden estar incompletos.</p>");
    if (matchedRecords == 0)
        return QStringLiteral("<p>No se encontraron avisos VuXML locales para los CVE asociados a este paquete.</p>");
    if (matchedRecords == 40)
        html += QStringLiteral("<p>Se muestran como máximo 40 avisos relacionados.</p>");
    return html;
}

class AdaptivePageStack final : public QStackedWidget {
public:
    using QStackedWidget::QStackedWidget;

    QSize sizeHint() const override {
        const QWidget *page = currentWidget();
        return page ? page->sizeHint() : QStackedWidget::sizeHint();
    }

    QSize minimumSizeHint() const override {
        const QWidget *page = currentWidget();
        return page ? page->minimumSizeHint() : QStackedWidget::minimumSizeHint();
    }
};

class AirBotzWindow final : public QMainWindow {
public:
    AirBotzWindow() {
        setWindowTitle(QStringLiteral("AirBotz"));
        resize(1240, 800);
        setMinimumSize(960, 640);
        auto *root = new QWidget(this);
        auto *layout = new QHBoxLayout(root);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(0);
        auto *sidebar = new QFrame(root);
        sidebar->setObjectName(QStringLiteral("sidebar"));
        sidebar->setFixedWidth(204);
        auto *side = new QVBoxLayout(sidebar);
        side->setContentsMargins(16, 18, 16, 16);
        side->setSpacing(6);
        auto *brand = new QLabel(QStringLiteral("AIRBOTZ"), sidebar);
        brand->setObjectName(QStringLiteral("brand"));
        side->addWidget(brand);
        auto *subtitle = new QLabel(QStringLiteral("HOST SECURITY"), sidebar);
        subtitle->setObjectName(QStringLiteral("muted"));
        side->addWidget(subtitle);
        side->addSpacing(28);
        stack_ = new AdaptivePageStack(root);
        const QStringList pages = {QStringLiteral("Resumen"), QStringLiteral("Alertas"), QStringLiteral("Red"), QStringLiteral("Auditoría"), QStringLiteral("Vulnerabilidades"), QStringLiteral("Integridad"), QStringLiteral("Configuración")};
        for (int i = 0; i < pages.size(); ++i) {
            auto *button = new QPushButton(pages.at(i), sidebar);
            button->setObjectName(QStringLiteral("navButton"));
            button->setCheckable(true);
            side->addWidget(button);
            connect(button, &QPushButton::clicked, this, [this, i, pages, button]() {
                stack_->setCurrentIndex(i);
                stack_->updateGeometry();
                if (stack_->parentWidget()) stack_->parentWidget()->adjustSize();
                for (auto *item : findChildren<QPushButton *>(QStringLiteral("navButton")))
                    item->setChecked(item == button);
                page_title_->setText(pages.at(i));
            });
            if (i == 0) button->setChecked(true);
        }
        side->addStretch();
        auto *version = new QLabel(QStringLiteral("Qt 6 · consulta local"), sidebar);
        version->setObjectName(QStringLiteral("muted"));
        side->addWidget(version);

        auto *content = new QWidget(root);
        auto *content_layout = new QVBoxLayout(content);
        content_layout->setContentsMargins(20, 16, 20, 18);
        content_layout->setSpacing(12);
        auto *top = new QHBoxLayout();
        page_title_ = new QLabel(QStringLiteral("Resumen"), content);
        page_title_->setObjectName(QStringLiteral("pageTitle"));
        top->addWidget(page_title_);
        top->addStretch();
        capture_state_ = new QLabel(QStringLiteral("CAPTURA · DISABLED"), content);
        capture_state_->setObjectName(QStringLiteral("statusBadge"));
        top->addWidget(capture_state_);
        scan_state_ = new QLabel(QStringLiteral("ESCANEOS · DISABLED"), content);
        scan_state_->setObjectName(QStringLiteral("statusBadge"));
        top->addWidget(scan_state_);
        connection_state_ = new QLabel(QStringLiteral("DAEMON · OFFLINE"), content);
        connection_state_->setObjectName(QStringLiteral("statusBadge"));
        top->addWidget(connection_state_);
        set_status_badge(capture_state_, QStringLiteral("CAPTURA · DISABLED"), false);
        set_status_badge(scan_state_, QStringLiteral("ESCANEOS · DISABLED"), false);
        set_status_badge(connection_state_, QStringLiteral("DAEMON · OFFLINE"), false, true);
        content_layout->addLayout(top);
        auto *scroll = new QScrollArea(content);
        scroll->setWidgetResizable(true);
        scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        scroll->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
        scroll->setAlignment(Qt::AlignLeft | Qt::AlignTop);
        scroll->setFrameShape(QFrame::NoFrame);
        auto *pages_widget = new QWidget(scroll);
        pages_widget->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);
        auto *pages_layout = new QVBoxLayout(pages_widget);
        pages_layout->setContentsMargins(0, 0, 0, 0);
        pages_layout->setSpacing(10);
        stack_->addWidget(make_overview());
        stack_->addWidget(make_alerts_page());
        stack_->addWidget(make_network_page());
        stack_->addWidget(make_audit_page());
        stack_->addWidget(make_vulnerabilities_page());
        stack_->addWidget(make_placeholder(QStringLiteral("Integridad"), QStringLiteral("Estado del baseline, última verificación y cambios detectados."), QStringLiteral("La actualización del baseline seguirá siendo una operación administrativa explícita.")));
        stack_->addWidget(make_placeholder(QStringLiteral("Configuración"), QStringLiteral("Vista de configuración efectiva y validación de parámetros."), QStringLiteral("Esta interfaz no modifica archivos, PF, servicios ni políticas.")));
        stack_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);
        pages_layout->addWidget(stack_);
        scroll->setWidget(pages_widget);
        content_layout->addWidget(scroll, 1);
        layout->addWidget(sidebar);
        layout->addWidget(content, 1);
        setCentralWidget(root);
        setup_tray();
        setStyleSheet(QStringLiteral(R"(
            QMainWindow, QWidget { background: #111827; color: #e5e7eb; font-family: sans-serif; font-size: 14px; }
            #sidebar { background: #0b1220; border-right: 1px solid #263244; }
            #brand { color: #f8fafc; font-size: 22px; font-weight: 800; letter-spacing: 3px; }
            #muted { color: #94a3b8; }
            #pageTitle { color: #f8fafc; font-size: 27px; font-weight: 700; }
            QLabel#statusBadge { border-radius: 12px; padding: 7px 10px; font-size: 10px; font-weight: 800; }
            QPushButton#navButton { text-align: left; color: #cbd5e1; background: transparent; border: 0; border-radius: 7px; padding: 11px 12px; }
            QPushButton#navButton:hover { background: #1e293b; }
            QPushButton#navButton:checked { color: #ffffff; background: #1d4ed8; font-weight: 700; }
            QFrame#panel { background: #172234; border: 1px solid #2b3a50; border-radius: 10px; }
            QLabel#panelTitle { color: #94a3b8; background: transparent; font-size: 12px; font-weight: 700; }
            QLabel#panelValue { color: #f8fafc; background: transparent; font-size: 19px; font-weight: 700; }
            QLabel#panelBody { color: #cbd5e1; background: transparent; }
            QScrollArea { background: transparent; }
        )"));

        socket_ = new QLocalSocket(this);
        connect(socket_, &QLocalSocket::connected, this, [this]() {
            const QByteArray request("STATUS\n");
            if (socket_->write(request) != request.size() || !socket_->flush()) {
                socket_->abort();
                mark_disconnected();
            }
        });
        connect(socket_, &QLocalSocket::readyRead, this, [this]() {
            socket_buffer_.append(socket_->readAll());
            if (socket_buffer_.size() > 4096) {
                socket_->abort();
                mark_disconnected();
                return;
            }
            const qsizetype newline = socket_buffer_.indexOf('\n');
            if (newline >= 0) {
                const QByteArray line = socket_buffer_.left(newline);
                socket_buffer_.clear();
                apply_status(line);
            }
        });
        connect(socket_, &QLocalSocket::errorOccurred, this,
                [this](QLocalSocket::LocalSocketError) {
            socket_buffer_.clear();
            if (!status_received_)
                mark_disconnected();
        });
        refresh_timer_ = new QTimer(this);
        refresh_timer_->setInterval(2000);
        connect(refresh_timer_, &QTimer::timeout, this, [this]() {
            refresh_status();
        });
        lan_socket_ = new QLocalSocket(this);
        connect(lan_socket_, &QLocalSocket::connected, this, [this]() {
            const QByteArray request = QByteArray("LAN_PAGE ") +
                QByteArray::number(lan_offset_) + QByteArray("\n");
            if (lan_socket_->write(request) != request.size() ||
                !lan_socket_->flush()) {
                lan_socket_->abort();
                network_lan_devices_body_->setText(QStringLiteral("No se pudo enviar la consulta del inventario."));
            }
        });
        connect(lan_socket_, &QLocalSocket::readyRead, this, [this]() {
            lan_socket_buffer_.append(lan_socket_->readAll());
            if (lan_socket_buffer_.size() > 4096) {
                lan_socket_->abort();
                network_lan_devices_body_->setText(QStringLiteral("Respuesta del inventario demasiado grande; consulta descartada."));
                return;
            }
            const qsizetype newline = lan_socket_buffer_.indexOf('\n');
            if (newline >= 0) {
                const QByteArray line = lan_socket_buffer_.left(newline);
                lan_socket_buffer_.clear();
                apply_lan_page(line);
                lan_socket_->disconnectFromServer();
            }
        });
        connect(lan_socket_, &QLocalSocket::errorOccurred, this,
                [this](QLocalSocket::LocalSocketError) {
            if (!lan_page_received_)
                network_lan_devices_body_->setText(QStringLiteral("No se pudo consultar la página del inventario LAN."));
            lan_page_received_ = false;
        });
        lan_detail_socket_ = new QLocalSocket(this);
        connect(lan_detail_socket_, &QLocalSocket::connected, this, [this]() {
            const QByteArray request = QByteArray("LAN_DEVICE ") +
                selected_mac_.toUtf8() + QByteArray(" ") +
                QByteArray::number(lan_detail_offset_) + QByteArray("\n");
            if (lan_detail_socket_->write(request) != request.size() ||
                !lan_detail_socket_->flush()) {
                lan_detail_socket_->abort();
                lan_detail_status_->setText(QStringLiteral("No se pudo enviar la consulta del historial."));
            }
        });
        connect(lan_detail_socket_, &QLocalSocket::readyRead, this, [this]() {
            lan_detail_socket_buffer_.append(lan_detail_socket_->readAll());
            if (lan_detail_socket_buffer_.size() > 4096) {
                lan_detail_socket_->abort();                lan_detail_status_->setText(QStringLiteral("Respuesta del historial demasiado grande; consulta descartada."));
                return;
            }
            const qsizetype newline = lan_detail_socket_buffer_.indexOf('\n');
            if (newline >= 0) {
                const QByteArray line = lan_detail_socket_buffer_.left(newline);
                lan_detail_socket_buffer_.clear();
                apply_lan_device_page(line);
                lan_detail_socket_->disconnectFromServer();
            }
        });
        connect(lan_detail_socket_, &QLocalSocket::errorOccurred, this,
                [this](QLocalSocket::LocalSocketError) {
            if (!lan_detail_received_)
                lan_detail_status_->setText(QStringLiteral("No se pudo consultar el historial del dispositivo."));
            lan_detail_received_ = false;
        });
        refresh_timer_->start();
        refresh_status();
    }

protected:
    void closeEvent(QCloseEvent *event) override {
        if (tray_available_) {
            hide();
            event->ignore();
            return;
        }
        QMainWindow::closeEvent(event);
    }

private:
    struct VulnerabilityTabState {
        QString type;
        QListWidget *list = nullptr;
        QLabel *page_label = nullptr;
        QPushButton *previous = nullptr;
        QPushButton *next = nullptr;
        size_t offset = 0;
        size_t total = 0;
    };

    void set_status_badge(QLabel *label, const QString &text, bool enabled,
                          bool disconnected = false) {
        if (!label)
            return;
        label->setText(text);
        const QString foreground = disconnected ? QStringLiteral("#fca5a5") :
            enabled ? QStringLiteral("#86efac") : QStringLiteral("#fde68a");
        const QString background = disconnected ? QStringLiteral("#3b151b") :
            enabled ? QStringLiteral("#123322") : QStringLiteral("#3b2d12");
        const QString border = disconnected ? QStringLiteral("#7f1d1d") :
            enabled ? QStringLiteral("#166534") : QStringLiteral("#854d0e");
        label->setStyleSheet(QStringLiteral(
            "QLabel { color: %1; background: %2; border: 1px solid %3; "
            "border-radius: 9px; padding: 4px 7px; font-size: 9px; "
            "font-weight: 700; }").arg(foreground, background, border));
    }

    static bool status_is_enabled(const QString &value) {
        const QString normalized = value.trimmed().toLower();
        return normalized == QStringLiteral("active") ||
            normalized == QStringLiteral("enabled") ||
            normalized == QStringLiteral("yes") ||
            normalized == QStringLiteral("true") ||
            normalized == QStringLiteral("1");
    }

    void setup_tray() {
        tray_available_ = QSystemTrayIcon::isSystemTrayAvailable();
        tray_ = new QSystemTrayIcon(this);
        tray_menu_ = new QMenu(this);
        tray_open_action_ = tray_menu_->addAction(QStringLiteral("Abrir AirBotz"));
        connect(tray_open_action_, &QAction::triggered, this, [this]() {
            show_dashboard();
        });
        tray_menu_->addSeparator();
        tray_status_action_ = tray_menu_->addAction(QStringLiteral("Estado: iniciando…"));
        tray_status_action_->setEnabled(false);
        tray_activity_action_ = tray_menu_->addAction(QStringLiteral("Alertas: comprobando…"));
        tray_activity_action_->setEnabled(false);
        tray_menu_->addSeparator();
        tray_alerts_action_ = tray_menu_->addAction(QStringLiteral("Ver alertas"));
        connect(tray_alerts_action_, &QAction::triggered, this, [this]() {
            stack_->setCurrentIndex(1);
            page_title_->setText(QStringLiteral("Alertas"));
            for (auto *item : findChildren<QPushButton *>(QStringLiteral("navButton")))
                item->setChecked(item->text() == QStringLiteral("Alertas"));
            show_dashboard();
        });
        tray_menu_->addSeparator();
        QAction *quit_action = tray_menu_->addAction(QStringLiteral("Salir de AirBotz (solo interfaz)"));
        connect(quit_action, &QAction::triggered, qApp, &QApplication::quit);

        tray_->setContextMenu(tray_menu_);
        tray_->setIcon(airbotz_tray_icon(QStringLiteral("error")));
        tray_->setToolTip(QStringLiteral("AirBotz · conectando con el daemon"));
        connect(tray_, &QSystemTrayIcon::activated, this,
                [this](QSystemTrayIcon::ActivationReason reason) {
            if (reason == QSystemTrayIcon::Trigger ||
                reason == QSystemTrayIcon::DoubleClick ||
                reason == QSystemTrayIcon::MiddleClick)
                show_dashboard();
        });
        if (tray_available_) {
            tray_->show();
            QApplication::setQuitOnLastWindowClosed(false);
        }
    }

    void show_dashboard() {
        show();
        raise();
        activateWindow();
    }

    void set_tray_state(const QString &state, const QString &label,
                        const QString &activity) {
        if (!tray_)
            return;
        tray_->setIcon(airbotz_tray_icon(state));
        tray_->setToolTip(QStringLiteral("AirBotz · %1").arg(label));
        if (tray_status_action_)
            tray_status_action_->setText(QStringLiteral("Estado: %1").arg(label));
        if (tray_activity_action_)
            tray_activity_action_->setText(activity);
    }

    void update_tray_state(const QHash<QString, QString> &values) {
        const QStringList finding_keys = {
            QStringLiteral("network_scan_findings"),
            QStringLiteral("network_findings_retained"),
            QStringLiteral("ipv6_network_findings_retained"),
            QStringLiteral("network_ipv6_udp_scan_threshold_alerts"),
            QStringLiteral("ssh_bruteforce_findings"),
            QStringLiteral("ssh_password_spray_findings"),
            QStringLiteral("ssh_invalid_account_enumeration_findings"),
            QStringLiteral("ssh_success_after_failure_findings")
        };
        bool findings = false;
        for (const QString &key : finding_keys) {
            bool ok = false;
            const qulonglong count = values.value(key).toULongLong(&ok);
            if (ok && count > 0) {
                findings = true;
                break;
            }
        }

        if (findings) {
            set_tray_state(QStringLiteral("alert"),
                QStringLiteral("Alert · acción requerida"),
                QStringLiteral("Hallazgos desde el inicio: revisar"));
        } else if (values.value(QStringLiteral("audit_worker_active")) ==
                   QStringLiteral("yes")) {
            set_tray_state(QStringLiteral("working"),
                QStringLiteral("Scanning · trabajando"),
                QStringLiteral("Auditoría en ejecución"));
        } else if (values.value(QStringLiteral("network_capture")) ==
                   QStringLiteral("active")) {
            set_tray_state(QStringLiteral("secured"),
                QStringLiteral("Secured · activo"),
                QStringLiteral("Sin hallazgos detectados desde el inicio"));
        } else {
            set_tray_state(QStringLiteral("idle"),
                QStringLiteral("Idle · standby"),
                QStringLiteral("Daemon conectado; monitorización en espera"));
        }
    }

    QWidget *make_panel(const QString &title, const QString &value,
                        const QString &body, QLabel **value_out = nullptr,
                        QLabel **body_out = nullptr) {
        auto *panel = new QFrame();
        panel->setObjectName(QStringLiteral("panel"));
        auto *box = new QVBoxLayout(panel);
        box->setContentsMargins(12, 10, 12, 10);
        box->setSpacing(5);
        auto *headingRow = new QHBoxLayout();
        headingRow->setSpacing(8);
        auto *icon = new QLabel(panel);
        icon->setFixedSize(20, 20);
        icon->setAlignment(Qt::AlignCenter);
        QStyle::StandardPixmap iconType = QStyle::SP_FileDialogInfoView;
        if (title.contains(QStringLiteral("RED"), Qt::CaseInsensitive) ||
            title.contains(QStringLiteral("GATEWAY"), Qt::CaseInsensitive) ||
            title.contains(QStringLiteral("ARP"), Qt::CaseInsensitive))
            iconType = QStyle::SP_DriveNetIcon;
        else if (title.contains(QStringLiteral("CAPTURA"), Qt::CaseInsensitive) ||
                 title.contains(QStringLiteral("PAQUETES"), Qt::CaseInsensitive))
            iconType = QStyle::SP_MediaPlay;
        else if (title.contains(QStringLiteral("ONLINE"), Qt::CaseInsensitive))
            iconType = QStyle::SP_DialogApplyButton;
        else if (title.contains(QStringLiteral("OFFLINE"), Qt::CaseInsensitive))
            iconType = QStyle::SP_DialogCancelButton;
        else if (title.contains(QStringLiteral("DISPOSITIVOS"), Qt::CaseInsensitive) ||
                 title.contains(QStringLiteral("HISTORIAL"), Qt::CaseInsensitive))
            iconType = QStyle::SP_ComputerIcon;
        else if (title.contains(QStringLiteral("ESCAN"), Qt::CaseInsensitive) ||
                 title.contains(QStringLiteral("DETECCIONES"), Qt::CaseInsensitive))
            iconType = QStyle::SP_MessageBoxWarning;
        icon->setPixmap(panel->style()->standardIcon(iconType).pixmap(18, 18));
        icon->setStyleSheet(QStringLiteral("background: transparent;"));
        auto *heading = new QLabel(title, panel);
        heading->setObjectName(QStringLiteral("panelTitle"));
        heading->setWordWrap(true);
        heading->setMinimumWidth(0);
        heading->setMinimumHeight(22);
        heading->setAlignment(Qt::AlignLeft | Qt::AlignVCenter);
        heading->setStyleSheet(QStringLiteral("background: transparent;"));
        headingRow->addWidget(icon);
        headingRow->addWidget(heading, 1);
        auto *main = new QLabel(value, panel);
        main->setStyleSheet(QStringLiteral("background: transparent;"));
        main->setObjectName(QStringLiteral("panelValue"));
        main->setWordWrap(true);
        main->setMinimumWidth(0);
        main->setMinimumHeight(24);
        main->setAlignment(Qt::AlignLeft | Qt::AlignVCenter);
        auto *detail = new QLabel(body, panel);
        detail->setObjectName(QStringLiteral("panelBody"));
        detail->setWordWrap(true);
        detail->setStyleSheet(QStringLiteral("background: transparent;"));
        detail->setMinimumWidth(0);
        detail->setAlignment(Qt::AlignLeft | Qt::AlignTop);
        if (value_out) *value_out = main;
        if (body_out) *body_out = detail;
        box->addLayout(headingRow);
        box->addWidget(main);
        box->addWidget(detail);
        panel->setMinimumWidth(0);
        panel->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
        panel->setMinimumHeight(118);
        return panel;
    }
    QWidget *make_overview() {
        auto *page = new QWidget();
        auto *layout = new QVBoxLayout(page);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(10);
        auto *grid = new QHBoxLayout();
        grid->setSpacing(10);
        grid->addWidget(make_panel(QStringLiteral("SERVICIO"), QStringLiteral("Sin consultar"), QStringLiteral("Estado del proceso AirBotz."), &service_value_));
        grid->addWidget(make_panel(QStringLiteral("CAPTURA DE RED"), QStringLiteral("Sin consultar"), QStringLiteral("Estado BPF y paquetes observados."), &network_value_));
        grid->addWidget(make_panel(QStringLiteral("PF"), QStringLiteral("Sin consultar"), QStringLiteral("Estado observado del filtro."), &pf_value_));
        layout->addLayout(grid);
        layout->addWidget(make_panel(QStringLiteral("RESUMEN DE ACTIVIDAD"), QStringLiteral("Esperando estado"), QStringLiteral("Las métricas aparecerán cuando el daemon responda por el socket de solo lectura."), nullptr, &summary_body_));
        layout->addWidget(make_panel(QStringLiteral("LÍMITE DE SEGURIDAD"), QStringLiteral("GUI sin privilegios"), QStringLiteral("El canal IPC expone consultas acotadas de estado, red, auditoría y vulnerabilidades. No permite bloquear IP, modificar PF, ejecutar auditorías ni cambiar configuración.")));
        return page;
    }
    QWidget *make_vulnerabilities_page() {
        auto *page = new QWidget();
        page->setMinimumWidth(0);
        auto *layout = new QVBoxLayout(page);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(12);

        auto *toolbar = new QHBoxLayout();
        toolbar->setContentsMargins(0, 0, 0, 0);
        toolbar->setSpacing(10);
        auto *refresh = new QPushButton(QStringLiteral("Leer informe local"), page);
        refresh->setObjectName(QStringLiteral("secondaryButton"));
        refresh->setMinimumWidth(150);
        vulnerability_status_value_ = new QLabel(QStringLiteral("Sin consultar"), page);
        vulnerability_status_value_->setObjectName(QStringLiteral("muted"));
        vulnerability_status_value_->setMinimumWidth(0);
        toolbar->addWidget(refresh);
        toolbar->addWidget(vulnerability_status_value_, 1);
        layout->addLayout(toolbar);

        auto *summary = new QHBoxLayout();
        summary->setContentsMargins(0, 0, 0, 0);
        summary->setSpacing(10);
        auto addMetric = [page, summary](const QString &heading,
                                         const QString &value, QLabel **out) {
            auto *panel = new QFrame(page);
            panel->setObjectName(QStringLiteral("panel"));
            panel->setMinimumWidth(0);
            panel->setFixedHeight(82);
            panel->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
            auto *box = new QVBoxLayout(panel);
            box->setContentsMargins(12, 9, 12, 9);
            box->setSpacing(5);
            auto *title = new QLabel(heading, panel);
            title->setObjectName(QStringLiteral("panelTitle"));
            title->setMinimumWidth(0);
            auto *number = new QLabel(value, panel);
            number->setObjectName(QStringLiteral("panelValue"));
            number->setMinimumWidth(0);
            number->setWordWrap(true);
            if (heading == QStringLiteral("PRIORIDAD"))
                number->setStyleSheet(QStringLiteral("font-size: 11px;"));
            box->addWidget(title);
            box->addWidget(number, 1);
            *out = number;
            summary->addWidget(panel, 1);
        };
        addMetric(QStringLiteral("PAQUETES INSTALADOS"), QStringLiteral("—"), &vulnerability_inventory_value_);
        addMetric(QStringLiteral("CVEs ÚNICAS"), QStringLiteral("—"), &vulnerability_cves_value_);
        addMetric(QStringLiteral("CVEs EN KEV"), QStringLiteral("—"), &vulnerability_kev_value_);
        addMetric(QStringLiteral("PRIORIDAD"), QStringLiteral("—"), &vulnerability_priority_value_);
        layout->addLayout(summary);

        auto *sourcesPanel = new QFrame(page);
        sourcesPanel->setObjectName(QStringLiteral("panel"));
        sourcesPanel->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Minimum);
        auto *sourcesLayout = new QVBoxLayout(sourcesPanel);
        sourcesLayout->setContentsMargins(12, 8, 12, 8);
        sourcesLayout->setSpacing(4);
        auto *riskLegend = new QLabel(QStringLiteral(
            "RIESGO   Rojo: CISA KEV   ·   Naranja: afectada según VuXML   ·   Verde: sin CVE afectada"), sourcesPanel);
        riskLegend->setObjectName(QStringLiteral("muted"));
        riskLegend->setWordWrap(true);
        vulnerability_sources_value_ = new QLabel(
            QStringLiteral("Fuentes locales: pendientes de lectura."), sourcesPanel);
        vulnerability_sources_value_->setObjectName(QStringLiteral("muted"));
        vulnerability_sources_value_->setWordWrap(true);
        vulnerability_sources_value_->setMinimumWidth(0);
        sourcesLayout->addWidget(riskLegend);
        sourcesLayout->addWidget(vulnerability_sources_value_);
        layout->addWidget(sourcesPanel);

        vulnerability_tabs_ = new QTabWidget(page);
        vulnerability_tabs_->setMinimumWidth(0);
        vulnerability_tabs_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
        const QStringList tabNames = {QStringLiteral("Paquetes afectados"),
            QStringLiteral("CVE y avisos"), QStringLiteral("Inventario completo")};
        const QStringList tabTypes = {QStringLiteral("packages"),
            QStringLiteral("findings"), QStringLiteral("inventory")};
        for (int i = 0; i < 3; ++i) {
            auto *tab = new QWidget(vulnerability_tabs_);
            tab->setMinimumWidth(0);
            auto *tabLayout = new QVBoxLayout(tab);
            tabLayout->setContentsMargins(0, 8, 0, 0);
            tabLayout->setSpacing(8);

            auto *list = new QListWidget(tab);
            list->setMinimumWidth(0);
            list->setMinimumHeight(54);
            list->setFixedHeight(54);
            list->setSelectionMode(QAbstractItemView::SingleSelection);
            list->setUniformItemSizes(true);
            list->setSpacing(3);
            list->setAlternatingRowColors(false);
            list->setWordWrap(false);
            list->setTextElideMode(Qt::ElideRight);
            list->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
            list->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
            list->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
            list->setStyleSheet(QStringLiteral(
                "QListWidget { background:#111c2c; border:1px solid #2b3a50; border-radius:8px; padding:4px; } "
                "QListWidget::item { border:1px solid #2b3a50; border-radius:6px; padding:5px 8px; margin:1px; } "
                "QListWidget::item:selected { background:#263b55; border:1px solid #60a5fa; }"));

            auto *pager = new QHBoxLayout();
            pager->setContentsMargins(0, 0, 0, 0);
            pager->setSpacing(8);
            auto *previous = new QPushButton(QStringLiteral("Anterior"), tab);
            auto *next = new QPushButton(QStringLiteral("Siguiente"), tab);
            auto *pageLabel = new QLabel(QStringLiteral("Sin datos"), tab);
            pageLabel->setObjectName(QStringLiteral("muted"));
            pager->addWidget(previous);
            pager->addWidget(next);
            pager->addStretch(1);
            pager->addWidget(pageLabel);
            tabLayout->addWidget(list);
            tabLayout->addLayout(pager);
            vulnerability_tabs_->addTab(tab, tabNames.at(i));

            vulnerability_tab_states_[i].type = tabTypes.at(i);
            vulnerability_tab_states_[i].list = list;
            vulnerability_tab_states_[i].page_label = pageLabel;
            vulnerability_tab_states_[i].previous = previous;
            vulnerability_tab_states_[i].next = next;
            connect(previous, &QPushButton::clicked, this, [this, i]() {
                auto &state = vulnerability_tab_states_[i];
                if (state.offset >= 10) { state.offset -= 10; load_vulnerability_tab(i); }
            });
            connect(next, &QPushButton::clicked, this, [this, i]() {
                auto &state = vulnerability_tab_states_[i];
                if (state.offset + 10 < state.total) { state.offset += 10; load_vulnerability_tab(i); }
            });
            connect(list, &QListWidget::itemClicked, this, [this, i](QListWidgetItem *item) {
                if (item) show_vulnerability_detail(item->data(Qt::UserRole).toString(),
                    vulnerability_tab_states_[i].type);
            });
        }
        layout->addWidget(vulnerability_tabs_, 0);

        connect(refresh, &QPushButton::clicked, this, [this]() {
            const int index = vulnerability_tabs_->currentIndex();
            vulnerability_tab_states_[index].offset = 0;
            request_vulnerability_summary();
            load_vulnerability_tab(index);
        });
        connect(vulnerability_tabs_, &QTabWidget::currentChanged, this,
            [this](int index) { load_vulnerability_tab(index); });
        request_vulnerability_summary();
        load_vulnerability_tab(0);
        return page;
    }

    static void apply_vulnerability_risk_style(QListWidgetItem *item,
                                                const QString &risk) {
        if (!item) return;
        if (risk == QStringLiteral("red")) {
            item->setForeground(QColor(QStringLiteral("#fecaca")));
            item->setBackground(QColor(QStringLiteral("#4c1d24")));
        } else if (risk == QStringLiteral("orange")) {
            item->setForeground(QColor(QStringLiteral("#fed7aa")));
            item->setBackground(QColor(QStringLiteral("#4a2b16")));
        } else if (risk == QStringLiteral("green")) {
            item->setForeground(QColor(QStringLiteral("#bbf7d0")));
            item->setBackground(QColor(QStringLiteral("#123322")));
        } else {
            item->setForeground(QColor(QStringLiteral("#cbd5e1")));
            item->setBackground(QColor(QStringLiteral("#273449")));
        }
    }

    void show_vulnerability_detail(const QString &record, const QString &type) {
        auto *dialog=new QDialog(this);
        dialog->setWindowTitle(type == QStringLiteral("inventory")?QStringLiteral("Detalle del paquete"):QStringLiteral("Detalle de vulnerabilidad"));
        dialog->setMinimumSize(720,520);
        auto *layout=new QVBoxLayout(dialog);
        auto *browser=new QTextBrowser(dialog);
        browser->setOpenExternalLinks(true);
        browser->setStyleSheet(QStringLiteral("QTextBrowser { background:#111c2c; color:#e5e7eb; border:1px solid #34445b; border-radius:8px; padding:12px; }"));
        QString html=QStringLiteral("<html><body style='font-family:sans-serif;color:#e5e7eb'>");
        auto field=[&html](const QString &k,const QString &v){
            if(!v.isEmpty()&&v != QStringLiteral("unknown"))html+=QStringLiteral("<p><b style='color:#93c5fd'>%1</b><br/>%2</p>").arg(k.toHtmlEscaped(),v.toHtmlEscaped());
        };
        if(type == QStringLiteral("inventory")){
            const QStringList c=record.split(QLatin1Char('|'));
            if(c.size()==3){field(QStringLiteral("Paquete"),c.at(0));field(QStringLiteral("Versión instalada"),c.at(1));field(QStringLiteral("Origen"),c.at(2));}
        }else{
            const QStringList t=record.split(QLatin1Char(' '),Qt::SkipEmptyParts);
            QHash<QString,QString> v;
            for(qsizetype n=1;n<t.size();++n){const qsizetype e=t.at(n).indexOf(QLatin1Char('='));if(e>0)v.insert(t.at(n).left(e),t.at(n).mid(e+1));}
            const qsizetype ts=record.indexOf(QStringLiteral(" topic=")), ds=record.indexOf(QStringLiteral(" description="));
            const QString topic=ts>=0?record.mid(ts+7,(ds>ts?ds:record.size())-(ts+7)):QString();
            const QString desc=ds>=0?record.mid(ds+13):QString();
            if(type == QStringLiteral("packages")){
                field(QStringLiteral("Paquete"),v.value(QStringLiteral("package")));field(QStringLiteral("Versión"),v.value(QStringLiteral("version")));
                field(QStringLiteral("CVEs afectadas"),v.value(QStringLiteral("affected_cves")));field(QStringLiteral("CVEs en CISA KEV"),v.value(QStringLiteral("kev_cves")));
                field(QStringLiteral("CVEs con EPSS"),v.value(QStringLiteral("epss_scored_cves")));field(QStringLiteral("EPSS máximo"),v.value(QStringLiteral("max_epss")));
                field(QStringLiteral("CVE prioritaria"),v.value(QStringLiteral("top_cve")));field(QStringLiteral("Prioridad"),v.value(QStringLiteral("top_priority")));
                field(QStringLiteral("KEV"),v.value(QStringLiteral("top_kev")));field(QStringLiteral("EPSS prioritario"),v.value(QStringLiteral("top_epss")));
                field(QStringLiteral("Rango VuXML"),v.value(QStringLiteral("top_range")));
            }else{
                field(QStringLiteral("CVE"),v.value(QStringLiteral("cve")));field(QStringLiteral("Paquete"),v.value(QStringLiteral("package")));field(QStringLiteral("Versión instalada"),v.value(QStringLiteral("version")));
                field(QStringLiteral("Prioridad"),v.value(QStringLiteral("priority")));field(QStringLiteral("CISA KEV"),v.value(QStringLiteral("kev")));field(QStringLiteral("EPSS"),v.value(QStringLiteral("epss")));
                field(QStringLiteral("Percentil EPSS"),v.value(QStringLiteral("epss_percentile")));field(QStringLiteral("Fecha EPSS"),v.value(QStringLiteral("epss_date")));
                field(QStringLiteral("Rango VuXML"),v.value(QStringLiteral("range")));field(QStringLiteral("Tema"),topic);field(QStringLiteral("Descripción"),desc);
            }
            const QString id=v.value(QStringLiteral("vuxml"),v.value(QStringLiteral("top_vuxml")));
            bool valid=id.size()==36;
            for(QChar ch:id)if(!(ch.isDigit()||(ch>='a'&&ch<='f')||(ch>='A'&&ch<='F')||ch=='-')){valid=false;break;}
            if(valid)html+=QStringLiteral("<p><a style='color:#60a5fa' href='https://vuxml.freebsd.org/freebsd/%1.html'>Abrir aviso VuXML %1</a></p>").arg(id.toHtmlEscaped());
        }
        html+=QStringLiteral("</body></html>");
        browser->setHtml(html);
        auto *close=new QPushButton(QStringLiteral("Cerrar"),dialog);
        connect(close,&QPushButton::clicked,dialog,&QDialog::accept);
        layout->addWidget(browser,1);layout->addWidget(close,0,Qt::AlignRight);
        dialog->exec();
        dialog->deleteLater();
    }

    void request_vulnerability_summary() {
        const QString path = QStringLiteral("/var/run/airbotz-readonly-%1.sock")
            .arg(static_cast<qulonglong>(getuid()));
        auto *socket = new QLocalSocket(this);
        socket->setProperty("responseBuffer", QByteArray());
        connect(socket, &QLocalSocket::connected, this, [socket]() {
            const QByteArray request("VULN_PAGE summary 0\n");
            if (socket->write(request) != request.size() || !socket->flush())
                socket->abort();
        });
        connect(socket, &QLocalSocket::readyRead, this, [socket, this]() {
            QByteArray buffer = socket->property("responseBuffer").toByteArray();
            buffer.append(socket->readAll());
            if (buffer.size() > 131072) {
                vulnerability_status_value_->setText(QStringLiteral("Respuesta demasiado grande"));
                socket->abort(); socket->deleteLater(); return;
            }
            const qsizetype newline = buffer.indexOf('\n');
            if (newline < 0) { socket->setProperty("responseBuffer", buffer); return; }
            const QString line = QString::fromUtf8(buffer.left(newline));
            const QStringList tokens = line.split(QLatin1Char(' '), Qt::SkipEmptyParts);
            QHash<QString, QString> values;
            for (qsizetype i = 1; i < tokens.size(); ++i) {
                const qsizetype equals = tokens.at(i).indexOf(QLatin1Char('='));
                if (equals > 0) values.insert(tokens.at(i).left(equals), tokens.at(i).mid(equals + 1));
            }
            if (tokens.size() < 2 || tokens.at(0) != QStringLiteral("OK")) {
                vulnerability_status_value_->setText(QStringLiteral("No se pudo leer el informe"));
            } else if (values.value(QStringLiteral("vuln_state")) != QStringLiteral("available")) {
                vulnerability_status_value_->setText(QStringLiteral("Sin informe. Ejecuta la correlación desde la CLI."));
                vulnerability_inventory_value_->setText(QStringLiteral("—"));
                vulnerability_cves_value_->setText(QStringLiteral("—"));
                vulnerability_kev_value_->setText(QStringLiteral("—"));
                vulnerability_priority_value_->setText(QStringLiteral("—"));
                vulnerability_sources_value_->setText(QStringLiteral("Genera primero el inventario y el informe de correlación local."));
            } else {
                vulnerability_inventory_value_->setText(values.value(QStringLiteral("inventory_packages"), QStringLiteral("—")));
                vulnerability_cves_value_->setText(values.value(QStringLiteral("unique_cves"), QStringLiteral("—")));
                vulnerability_kev_value_->setText(values.value(QStringLiteral("priority_known_exploited"), QStringLiteral("—")));
                vulnerability_priority_value_->setText(QStringLiteral("KEV %1 · EPSS alto %2 · medio %3 · bajo %4 · sin puntuación %5 · desconocido %6")
                    .arg(values.value(QStringLiteral("priority_known_exploited"), QStringLiteral("0")))
                    .arg(values.value(QStringLiteral("priority_elevated"), QStringLiteral("0")))
                    .arg(values.value(QStringLiteral("priority_moderate"), QStringLiteral("0")))
                    .arg(values.value(QStringLiteral("priority_lower"), QStringLiteral("0")))
                    .arg(values.value(QStringLiteral("priority_not_scored"), QStringLiteral("0")))
                    .arg(values.value(QStringLiteral("priority_unknown"), QStringLiteral("0"))));
                bool timestampOk = false;
                const qint64 timestamp = values.value(QStringLiteral("generated_at")).toLongLong(&timestampOk);
                const QString generated = timestampOk
                    ? QDateTime::fromSecsSinceEpoch(timestamp).toLocalTime().toString(Qt::ISODate)
                    : QStringLiteral("fecha desconocida");
                vulnerability_status_value_->setText(QStringLiteral("Informe local · %1").arg(generated));
                vulnerability_sources_value_->setText(QStringLiteral("VuXML: local · CISA KEV: %1 · FIRST EPSS: %2 · relaciones afectadas: %3 · paquetes afectados: %4 · CVE únicas: %5")
                    .arg(values.value(QStringLiteral("kev_catalog"), QStringLiteral("unknown")))
                    .arg(values.value(QStringLiteral("epss_catalog"), QStringLiteral("unknown")))
                    .arg(values.value(QStringLiteral("matches"), QStringLiteral("0")))
                    .arg(values.value(QStringLiteral("unique_packages"), QStringLiteral("0")))
                    .arg(values.value(QStringLiteral("unique_cves"), QStringLiteral("0"))));
            }
            socket->setProperty("responseComplete", true);
            socket->disconnectFromServer();
        });
        connect(socket, &QLocalSocket::errorOccurred, this,
            [socket, this](QLocalSocket::LocalSocketError) {
                if (socket->property("responseComplete").toBool()) return;
                vulnerability_status_value_->setText(QStringLiteral("Daemon no disponible o IPC rechazado"));
                socket->deleteLater();
            });
        connect(socket, &QLocalSocket::disconnected, socket, &QObject::deleteLater);
        socket->connectToServer(path, QIODevice::ReadWrite);
    }

    void load_vulnerability_tab(int index) {
        if (index < 0 || index >= 3) return;
        auto &state = vulnerability_tab_states_[index];
        state.list->clear();
        state.page_label->setText(QStringLiteral("Cargando…"));
        state.previous->setEnabled(state.offset > 0);
        state.next->setEnabled(false);
        request_vulnerability_tab_item(index);
    }

    void request_vulnerability_tab_item(int index) {
        auto &state = vulnerability_tab_states_[index];
        const size_t requested = state.offset;
        const QString path = QStringLiteral("/var/run/airbotz-readonly-%1.sock")
            .arg(static_cast<qulonglong>(getuid()));
        auto *socket = new QLocalSocket(this);
        socket->setProperty("responseBuffer", QByteArray());
        connect(socket, &QLocalSocket::connected, socket,
            [socket, type = state.type, requested]() {
                const QByteArray request = QByteArray("VULN_PAGE ") + type.toUtf8() +
                    QByteArray(" ") + QByteArray::number(requested) + QByteArray("\n");
                if (socket->write(request) != request.size() || !socket->flush())
                    socket->abort();
            });
        connect(socket, &QLocalSocket::readyRead, this, [socket, this, index]() {
            QByteArray buffer = socket->property("responseBuffer").toByteArray();
            buffer.append(socket->readAll());
            if (buffer.size() > 131072) {
                vulnerability_tab_states_[index].page_label->setText(
                    QStringLiteral("Respuesta demasiado grande"));
                socket->abort();
                return;
            }
            const qsizetype headerEnd = buffer.indexOf('\n');
            if (headerEnd < 0) {
                socket->setProperty("responseBuffer", buffer);
                return;
            }
            const QString header = QString::fromUtf8(buffer.left(headerEnd));
            const QStringList tokens = header.split(QLatin1Char(' '), Qt::SkipEmptyParts);
            QHash<QString, QString> values;
            for (qsizetype i = 1; i < tokens.size(); ++i) {
                const qsizetype equals = tokens.at(i).indexOf(QLatin1Char('='));
                if (equals > 0)
                    values.insert(tokens.at(i).left(equals), tokens.at(i).mid(equals + 1));
            }
            bool countOk = false;
            const int count = values.value(QStringLiteral("vuln_count")).toInt(&countOk);
            if (tokens.size() < 2 || tokens.at(0) != QStringLiteral("OK") ||
                !countOk || count < 0 || count > 10) {
                vulnerability_tab_states_[index].page_label->setText(
                    QStringLiteral("Respuesta IPC no válida"));
                socket->setProperty("responseComplete", true);
                socket->disconnectFromServer();
                return;
            }
            int receivedLines = 0;
            for (qsizetype i = headerEnd + 1; i < buffer.size(); ++i)
                if (buffer.at(i) == '\n') receivedLines++;
            if (receivedLines < count) {
                socket->setProperty("responseBuffer", buffer);
                return;
            }

            auto &state = vulnerability_tab_states_[index];
            bool totalOk = false;
            const qulonglong total = values.value(QStringLiteral("vuln_total")).toULongLong(&totalOk);
            if (!totalOk || total > 32768ULL) {
                state.page_label->setText(QStringLiteral("Total de registros no válido"));
                socket->setProperty("responseComplete", true);
                socket->disconnectFromServer();
                return;
            }
            state.total = static_cast<size_t>(total);
            const QString status = values.value(QStringLiteral("vuln_state"));
            const QStringList records = QString::fromUtf8(buffer.mid(headerEnd + 1))
                .split(QLatin1Char('\n'), Qt::SkipEmptyParts);
            if (status != QStringLiteral("available") || records.size() != count) {
                state.page_label->setText(status == QStringLiteral("missing")
                    ? QStringLiteral("Sin datos locales") :
                      QStringLiteral("Respuesta de datos incompleta"));
                socket->setProperty("responseComplete", true);
                socket->disconnectFromServer();
                return;
            }
            for (const QString &record : records) {
                QString display;
                if (state.type == QStringLiteral("inventory")) {
                    const QStringList c = record.split(QLatin1Char('|'));
                    if (c.size() != 3) continue;
                    display = QStringLiteral("%1  ·  %2\nOrigen: %3").arg(c.at(0), c.at(1), c.at(2));
                } else {
                    const QStringList t = record.split(QLatin1Char(' '), Qt::SkipEmptyParts);
                    QHash<QString, QString> v;
                    for (qsizetype n=1;n<t.size();++n) {
                        const qsizetype e=t.at(n).indexOf(QLatin1Char('='));
                        if(e>0)v.insert(t.at(n).left(e),t.at(n).mid(e+1));
                    }
                    if(state.type==QStringLiteral("packages")) {
                        const QString packageName = v.value(QStringLiteral("package"));
                        bool kevOk = false;
                        const int kevCount = v.value(QStringLiteral("kev_cves")).toInt(&kevOk);
                        const QString risk = kevOk && kevCount > 0 ? QStringLiteral("red") : QStringLiteral("orange");
                        vulnerability_package_risk_.insert(packageName, risk);
                        display=QStringLiteral("%1  ·  %2\n%3 CVE  ·  KEV: %4  ·  EPSS máx.: %5  ·  %6 · %7")
                            .arg(packageName,v.value(QStringLiteral("version")),v.value(QStringLiteral("affected_cves")),v.value(QStringLiteral("kev_cves")),v.value(QStringLiteral("max_epss")),v.value(QStringLiteral("top_priority")),v.value(QStringLiteral("top_cve")));
                    } else
                        display=QStringLiteral("%1  ·  %2 %3\nPrioridad: %4  ·  KEV: %5  ·  EPSS: %6  ·  Percentil: %7")
                            .arg(v.value(QStringLiteral("cve")),v.value(QStringLiteral("package")),v.value(QStringLiteral("version")),v.value(QStringLiteral("priority")),v.value(QStringLiteral("kev")),v.value(QStringLiteral("epss")),v.value(QStringLiteral("epss_percentile")));
                }
                auto *item=new QListWidgetItem(display,state.list);
                item->setSizeHint(QSize(0, 46));
                item->setData(Qt::UserRole,record);
                QString risk;
                if (state.type == QStringLiteral("inventory")) {
                    const QString packageName = record.section(QLatin1Char('|'), 0, 0);
                    risk = vulnerability_package_risk_loaded_
                        ? vulnerability_package_risk_.value(packageName, QStringLiteral("green"))
                        : QStringLiteral("unknown");
                } else if (state.type == QStringLiteral("packages")) {
                    risk = vulnerability_package_risk_.value(
                        record.section(QStringLiteral("package="), 1, 1).section(QLatin1Char(' '), 0, 0),
                        QStringLiteral("orange"));
                } else {
                    risk = record.contains(QStringLiteral("kev=listed"))
                        ? QStringLiteral("red") : QStringLiteral("orange");
                }
                apply_vulnerability_risk_style(item, risk);
            }

            if (state.type == QStringLiteral("packages")) {
                vulnerability_package_risk_loaded_ = true;
                auto &inventoryState = vulnerability_tab_states_[2];
                for (int row = 0; row < inventoryState.list->count(); ++row) {
                    auto *inventoryItem = inventoryState.list->item(row);
                    const QString packageName = inventoryItem->data(Qt::UserRole)
                        .toString().section(QLatin1Char('|'), 0, 0);
                    apply_vulnerability_risk_style(inventoryItem,
                        vulnerability_package_risk_.value(packageName,
                            QStringLiteral("green")));
                }
            }

            state.list->setFixedHeight(qMax(54, state.list->count() * 49 + 8));
            stack_->updateGeometry();
            if (stack_->parentWidget()) stack_->parentWidget()->adjustSize();
            const size_t visible = static_cast<size_t>(state.list->count());
            const size_t first = state.total == 0 ? 0 : state.offset + 1;
            const size_t last = state.offset + visible;
            state.page_label->setText(state.total == 0 ? QStringLiteral("Sin registros") :
                QStringLiteral("%1–%2 de %3").arg(first).arg(last).arg(state.total));
            state.previous->setEnabled(state.offset > 0);
            state.next->setEnabled(state.offset + 10 < state.total);
            socket->setProperty("responseComplete", true);
            socket->disconnectFromServer();
        });
        connect(socket, &QLocalSocket::errorOccurred, this,
            [socket, this, index](QLocalSocket::LocalSocketError) {
                if (socket->property("responseComplete").toBool()) return;
                vulnerability_tab_states_[index].page_label->setText(
                    QStringLiteral("Error al consultar el socket de solo lectura"));
                socket->deleteLater();
            });
        connect(socket, &QLocalSocket::disconnected, socket, &QObject::deleteLater);
        socket->connectToServer(path, QIODevice::ReadWrite);
    }

    QWidget *make_audit_page() {
        auto *page = new QWidget();
        auto *layout = new QVBoxLayout(page);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(10);
        auto *intro = new QVBoxLayout();
        intro->setSpacing(3);
        auto *title = new QLabel(QStringLiteral("Auditoría del host"), page);
        title->setStyleSheet(QStringLiteral("color: #f8fafc; background: transparent; font-size: 18px; font-weight: 700;"));
        auto *subtitle = new QLabel(QStringLiteral("Controles locales organizados por área. Los resultados mostrarán estado, severidad y evidencia verificable."), page);
        subtitle->setObjectName(QStringLiteral("muted"));
        subtitle->setWordWrap(true);
        intro->addWidget(title);
        intro->addWidget(subtitle);
        layout->addLayout(intro);
        auto *summary = new QHBoxLayout();
        summary->setSpacing(10);
        summary->addWidget(make_panel(QStringLiteral("ÚLTIMA AUDITORÍA"), QStringLiteral("Sin consultar"), QStringLiteral("Estado de la última ejecución disponible."), &audit_state_value_));
        summary->addWidget(make_panel(QStringLiteral("CONTROLES REGISTRADOS"), QStringLiteral("—"), QStringLiteral("Resultados de la última ejecución."), &audit_total_value_));
        summary->addWidget(make_panel(QStringLiteral("RESULTADO ACTUAL"), QStringLiteral("—"), QStringLiteral("Estado y severidad del control seleccionado."), &audit_result_value_));
        layout->addLayout(summary);
        auto *toolbar = new QHBoxLayout();
        auto *refreshAudit = new QPushButton(QStringLiteral("Consultar última auditoría"), page);
        auto *auditPrev = new QPushButton(QStringLiteral("Anterior"), page);
        auto *auditNext = new QPushButton(QStringLiteral("Siguiente"), page);
        audit_page_label_ = new QLabel(QStringLiteral("Sin datos"), page);
        audit_page_label_->setObjectName(QStringLiteral("muted"));
        toolbar->addWidget(refreshAudit);
        toolbar->addStretch();
        toolbar->addWidget(auditPrev);
        toolbar->addWidget(audit_page_label_);
        toolbar->addWidget(auditNext);
        layout->addLayout(toolbar);
        connect(refreshAudit, &QPushButton::clicked, this, [this]() { audit_offset_ = 0; request_audit_batch(); });
        connect(auditPrev, &QPushButton::clicked, this, [this]() { if (audit_offset_ >= 8) { audit_offset_ -= 8; request_audit_batch(); } });
        connect(auditNext, &QPushButton::clicked, this, [this]() { if (audit_offset_ + 8 < audit_total_) { audit_offset_ += 8; request_audit_batch(); } });
        audit_prev_button_ = auditPrev;
        audit_next_button_ = auditNext;
        audit_prev_button_->hide();
        audit_next_button_->hide();
        auto *areasTitle = new QLabel(QStringLiteral("Filtrar por área"), page);
        areasTitle->setStyleSheet(QStringLiteral("color: #f8fafc; background: transparent; font-size: 15px; font-weight: 700;"));
        layout->addWidget(areasTitle);
        auto *areas = new QHBoxLayout();
        areas->setSpacing(8);
        auto addAuditFilter = [this, page, areas](const QString &label, const QString &category) {
            auto *button = new QPushButton(label, page);
            button->setCheckable(true);
            button->setAutoExclusive(true);
            button->setStyleSheet(QStringLiteral(
                "QPushButton { background: #17263a; color: #cbd5e1; border: 1px solid #34445b; "
                "border-radius: 7px; padding: 7px 13px; } "
                "QPushButton:checked { background: #263b55; color: #ffffff; border: 1px solid #60a5fa; }"));
            areas->addWidget(button);
            connect(button, &QPushButton::clicked, this, [this, category]() {
                audit_category_filter_ = category;
                apply_audit_category_filter();
            });
            if (category.isEmpty()) button->setChecked(true);
        };
        addAuditFilter(QStringLiteral("Todas"), QString());
        addAuditFilter(QStringLiteral("Sistema"), QStringLiteral("system"));
        addAuditFilter(QStringLiteral("Cuentas"), QStringLiteral("accounts"));
        addAuditFilter(QStringLiteral("SSH"), QStringLiteral("ssh"));
        addAuditFilter(QStringLiteral("Red"), QStringLiteral("network"));
        addAuditFilter(QStringLiteral("Integridad"), QStringLiteral("integrity"));
        areas->addStretch();
        layout->addLayout(areas);
        auto *resultsTitle = new QLabel(QStringLiteral("Resultado del control"), page);
        resultsTitle->setStyleSheet(QStringLiteral("color: #f8fafc; background: transparent; font-size: 16px; font-weight: 700;"));
        layout->addWidget(resultsTitle);
        audit_table_ = new QTableWidget(page);
        audit_table_->setColumnCount(4);
        audit_table_->setHorizontalHeaderLabels({QStringLiteral("Control"), QStringLiteral("Estado"), QStringLiteral("Severidad"), QStringLiteral("Duración")});
        audit_table_->verticalHeader()->setVisible(false);
        audit_table_->horizontalHeader()->setStretchLastSection(false);
        audit_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
        audit_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
        audit_table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
        audit_table_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
        audit_table_->setSelectionBehavior(QAbstractItemView::SelectRows);
        audit_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        audit_table_->setAlternatingRowColors(true);
        audit_table_->setMinimumHeight(260);
        audit_table_->setMaximumHeight(340);
        audit_table_->setFont(QFont(QStringLiteral("Sans Serif"), 11));
        audit_table_->verticalHeader()->setDefaultSectionSize(34);
        audit_table_->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
        audit_table_->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
        layout->addWidget(audit_table_);
        connect(audit_table_, &QTableWidget::itemSelectionChanged, this, [this]() {
            const int row = audit_table_->currentRow();
            if (row < 0 || !audit_table_->item(row, 0)) return;
            bool ok = false;
            const size_t selected = audit_table_->item(row, 0)->data(Qt::UserRole).toULongLong(&ok);
            if (!ok) return;
            audit_selected_offset_ = selected;
            request_audit_page();
        });
        layout->addWidget(make_panel(QStringLiteral("COMPROBACIÓN"), QStringLiteral("—"), QStringLiteral("Resumen del control."), &audit_summary_value_));
        layout->addWidget(make_panel(QStringLiteral("EVIDENCIA"), QStringLiteral("—"), QStringLiteral("Evidencia registrada por el control."), &audit_evidence_value_));
        audit_package_title_ = new QLabel(QStringLiteral("Paquetes y avisos asociados"), page);
        audit_package_title_->setStyleSheet(QStringLiteral("color: #f8fafc; background: transparent; font-size: 16px; font-weight: 700;"));
        audit_package_title_->hide();
        layout->addWidget(audit_package_title_);
        audit_package_table_ = new QTableWidget(page);
        audit_package_table_->setColumnCount(2);
        audit_package_table_->setHorizontalHeaderLabels({QStringLiteral("Paquete afectado"), QStringLiteral("Referencias CVE")});
        audit_package_table_->verticalHeader()->setVisible(false);
        audit_package_table_->horizontalHeader()->setStretchLastSection(true);
        audit_package_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
        audit_package_table_->setSelectionBehavior(QAbstractItemView::SelectRows);
        audit_package_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        audit_package_table_->setMaximumHeight(240);
        audit_package_table_->hide();
        layout->addWidget(audit_package_table_);
        audit_package_detail_ = new QLabel(QStringLiteral("Selecciona un control SYS-PKG-002 para consultar la relación paquete → CVE → VuXML."), page);
        audit_package_detail_->setObjectName(QStringLiteral("panelBody"));
        audit_package_detail_->setWordWrap(true);
        audit_package_detail_->setTextFormat(Qt::RichText);
        audit_package_detail_->setOpenExternalLinks(true);
        audit_package_detail_->hide();
        layout->addWidget(audit_package_detail_);
        connect(audit_package_table_, &QTableWidget::itemSelectionChanged, this, [this]() {
            const int row = audit_package_table_->currentRow();
            if (row < 0 || !audit_package_table_->item(row, 0)) return;
            const QString package = audit_package_table_->item(row, 0)->text();
            const QStringList cves = audit_package_table_->item(row, 0)->data(Qt::UserRole).toString().split(QLatin1Char(','), Qt::SkipEmptyParts);
            const QStringList urls = audit_package_table_->item(row, 0)->data(Qt::UserRole + 1).toString().split(QLatin1Char(','), Qt::SkipEmptyParts);
            QString html = QStringLiteral("<b>%1</b><p>Identificadores CVE asociados:</p><p>%2</p>")
                .arg(package.toHtmlEscaped(), cves.isEmpty() ? QStringLiteral("No se identificaron CVE en este registro.") : cves.join(QStringLiteral(", ")).toHtmlEscaped());
            for (const QString &url : urls) {
                if (url.startsWith(QStringLiteral("https://vuxml.freebsd.org/")))
                    html += QStringLiteral("<p><a href=\"%1\">Consultar aviso VuXML original</a></p>").arg(url.toHtmlEscaped());
            }
            if (urls.isEmpty())
                html += QStringLiteral("<p>pkg audit no proporcionó una URL VuXML directa; se consultará el catálogo local por CVE.</p>");
            if (!cves.isEmpty()) {
                html += QStringLiteral("<p><i>Alcance de la correlación: los avisos siguientes comparten identificadores CVE con el paquete. Esta coincidencia no confirma por sí sola que la versión instalada esté dentro del rango afectado; consulta el apartado de paquetes y rangos del aviso original.</i></p>");
                html += vuxml_details_for_cves(cves);
            } else {
                html += QStringLiteral("<p>No hay CVE asociados para buscar avisos en el catálogo VuXML.</p>");
            }
            audit_package_detail_->setText(html);
        });
        layout->addWidget(make_panel(QStringLiteral("RECOMENDACIÓN"), QStringLiteral("—"), QStringLiteral("Acción recomendada por el control."), &audit_recommendation_value_));
        layout->addWidget(make_panel(QStringLiteral("EJECUCIÓN ADMINISTRATIVA"), QStringLiteral("CLI · sudo airbotz audit"), QStringLiteral("La GUI solo consulta el último informe; no inicia auditorías ni modifica controles.")));

        return page;
    }
    QWidget *make_placeholder(const QString &title, const QString &description, const QString &boundary) {
        auto *page = new QWidget();
        auto *layout = new QVBoxLayout(page);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(10);
        layout->addWidget(make_panel(title.toUpper(), QStringLiteral("Pendiente"), description));
        layout->addWidget(make_panel(QStringLiteral("LÍMITE OPERATIVO"), QStringLiteral("Solo lectura"), boundary));

        return page;
    }
    QWidget *make_alerts_page() {
        auto *page = new QWidget();
        auto *layout = new QVBoxLayout(page);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(10);
        auto *grid = new QHBoxLayout();
        grid->setSpacing(10);
        grid->addWidget(make_panel(QStringLiteral("FALLOS DE AUTENTICACIÓN SSH"), QStringLiteral("Sin consultar"), QStringLiteral("Contador acumulado del proceso."), &ssh_failures_value_));
        grid->addWidget(make_panel(QStringLiteral("HALLAZGOS DE FUERZA BRUTA"), QStringLiteral("Sin consultar"), QStringLiteral("Detecciones acumuladas."), &ssh_bruteforce_value_));
        grid->addWidget(make_panel(QStringLiteral("HALLAZGOS PASSWORD SPRAY"), QStringLiteral("Sin consultar"), QStringLiteral("Detecciones acumuladas."), &ssh_spray_value_));
        layout->addLayout(grid);
        layout->addWidget(make_panel(QStringLiteral("ORIGEN DE EVENTOS SSH"), QStringLiteral("Sin consultar"), QStringLiteral("Fuente de registros configurada."), &ssh_source_value_));
        auto *details = new QHBoxLayout();
        details->setSpacing(10);
        details->addWidget(make_panel(QStringLiteral("ENUMERACIÓN DE CUENTAS"), QStringLiteral("Sin consultar"), QStringLiteral("Hallazgos agregados de cuentas inválidas."), &ssh_invalid_accounts_value_));
        details->addWidget(make_panel(QStringLiteral("ÉXITO TRAS FALLOS"), QStringLiteral("Sin consultar"), QStringLiteral("Hallazgos de autenticación aceptada tras fallos correlacionados."), &ssh_success_after_failures_value_));
        details->addWidget(make_panel(QStringLiteral("VISIBILIDAD DEL DETECTOR"), QStringLiteral("Sin consultar"), QStringLiteral("Indica si hubo pérdida por capacidad del detector."), &ssh_detection_partial_value_));
        layout->addLayout(details);
        /* Se elimina la sección de límites de interpretación: la vista ya presenta los datos disponibles. */

        return page;
    }
    QWidget *make_network_page() {
        auto *page = new QWidget();
        auto *layout = new QVBoxLayout(page);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(8);

        auto addMetric = [this](QHBoxLayout *row, const QString &title,
                                QLabel **value, const QString &body) {
            auto *panel = make_panel(title, QStringLiteral("Sin consultar"),
                                     body, value);
            panel->setFixedHeight(108);
            row->addWidget(panel, 1);
        };

        auto *context = new QHBoxLayout();
        context->setSpacing(8);
        addMetric(context, QStringLiteral("RED ASOCIADA"), &network_context_value_,
            QStringLiteral("SSID, interfaz y BSSID del punto de acceso local observado."));
        addMetric(context, QStringLiteral("GATEWAY PREDETERMINADO"), &arp_gateway_state_value_,
            QStringLiteral("IP y MAC obtenidas de la ruta por defecto y la caché local."));
        addMetric(context, QStringLiteral("PAQUETES OBSERVADOS"), &network_packets_value_,
            QStringLiteral("Contador acumulado de la captura pasiva."));
        layout->addLayout(context);

        auto *inventory = new QHBoxLayout();
        inventory->setSpacing(8);
        addMetric(inventory, QStringLiteral("DISPOSITIVOS ONLINE"), &network_online_devices_value_,
            QStringLiteral("MAC observadas durante los últimos 5 minutos."));
        addMetric(inventory, QStringLiteral("DISPOSITIVOS OFFLINE"), &network_offline_devices_value_,
            QStringLiteral("Dispositivos del inventario sin observaciones recientes."));
        addMetric(inventory, QStringLiteral("REGISTROS IP PERSISTENTES"), &network_arp_inventory_value_,
            QStringLiteral("Histórico IP/MAC; una MAC puede conservar varias IP."));
        layout->addLayout(inventory);

        auto *lanPanel = new QFrame(page);
        lanPanel->setObjectName(QStringLiteral("panel"));
        lanPanel->setStyleSheet(QStringLiteral(
            "QFrame#panel { background: #ffffff; border: 1px solid #dce3ec; border-radius: 10px; }"
            "QLabel { color: #334155; background: transparent; }"
            "QPushButton { background: #eef2f7; color: #334155; border: 1px solid #dce3ec; border-radius: 6px; padding: 6px 10px; }"
            "QPushButton:hover { background: #e2e8f0; }"
            "QPushButton:disabled { color: #94a3b8; background: #f8fafc; }"));
        auto *lanLayout = new QVBoxLayout(lanPanel);
        lanLayout->setContentsMargins(12, 9, 12, 9);
        lanLayout->setSpacing(7);
        auto *lanHeading = new QHBoxLayout();
        auto *lanTitle = new QLabel(QStringLiteral("Dispositivos de esta LAN · agrupados por MAC"), lanPanel);
        lanTitle->setStyleSheet(QStringLiteral("font-size: 14px; font-weight: 700; color: #172338; background: transparent;"));
        auto *lanTag = new QLabel(QStringLiteral("INVENTARIO PASIVO"), lanPanel);
        lanTag->setStyleSheet(QStringLiteral("font-size: 9px; font-weight: 800; color: #64748b; background: transparent;"));
        lanHeading->addWidget(lanTitle);
        lanHeading->addStretch();
        lanHeading->addWidget(lanTag);
        lanLayout->addLayout(lanHeading);

        network_lan_devices_value_ = new QLabel(QStringLiteral("Sin consultar"), lanPanel);
        network_lan_devices_value_->setStyleSheet(QStringLiteral("font-size: 12px; font-weight: 650; color: #536176; background: transparent;"));
        network_lan_devices_body_ = new QLabel(QStringLiteral("El inventario agrupa las IP históricas bajo una MAC."), lanPanel);
        network_lan_devices_body_->setStyleSheet(QStringLiteral("color: #8491a5; background: transparent;"));
        network_lan_devices_body_->setWordWrap(true);
        lanLayout->addWidget(network_lan_devices_value_);
        lanLayout->addWidget(network_lan_devices_body_);

        lan_table_ = new QTableWidget(lanPanel);
        lan_table_->setColumnCount(7);
        lan_table_->setHorizontalHeaderLabels({
            QStringLiteral("MAC"), QStringLiteral("Estado"),
            QStringLiteral("Clasificación"), QStringLiteral("IP más reciente"),
            QStringLiteral("IPs"), QStringLiteral("Reapariciones"),
            QStringLiteral("Última observación")});
        lan_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        lan_table_->setSelectionBehavior(QAbstractItemView::SelectRows);
        lan_table_->setSelectionMode(QAbstractItemView::SingleSelection);
        lan_table_->setAlternatingRowColors(true);
        lan_table_->setSortingEnabled(false);
        lan_table_->verticalHeader()->setVisible(false);
        lan_table_->verticalHeader()->setDefaultSectionSize(30);
        lan_table_->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        lan_table_->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        lan_table_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        lan_table_->setFixedHeight(10 * 30 + 54);
        lan_table_->setStyleSheet(QStringLiteral(
            "QTableWidget { background: #ffffff; alternate-background-color: #f6f8fb; "
            "color: #253247; gridline-color: #e5eaf1; border: 1px solid #dce3ec; border-radius: 7px; }"
            "QHeaderView::section { background: #eef2f7; color: #536176; "
            "padding: 7px; border: 0; border-right: 1px solid #dce3ec; font-weight: 700; }"
            "QTableWidget::item { padding: 5px; }"
            "QTableWidget::item:selected { background: #dbeafe; color: #1e3a8a; }"));
        lanLayout->addWidget(lan_table_);

        auto *lanControls = new QHBoxLayout();
        lan_page_value_ = new QLabel(QStringLiteral("Página —"), lanPanel);
        lan_page_value_->setStyleSheet(QStringLiteral("color: #64748b; background: transparent;"));
        lan_history_button_ = new QPushButton(QStringLiteral("Ver historial del dispositivo"), lanPanel);
        lan_prev_ = new QPushButton(QStringLiteral("Anterior"), lanPanel);
        lan_next_ = new QPushButton(QStringLiteral("Siguiente"), lanPanel);
        lan_refresh_ = new QPushButton(QStringLiteral("Actualizar"), lanPanel);
        lan_prev_->setEnabled(false);
        lan_next_->setEnabled(false);
        lan_history_button_->setEnabled(false);
        lanControls->addWidget(lan_page_value_);
        lanControls->addStretch();
        lanControls->addWidget(lan_history_button_);
        lanControls->addWidget(lan_prev_);
        lanControls->addWidget(lan_next_);
        lanControls->addWidget(lan_refresh_);
        lanLayout->addLayout(lanControls);
        layout->addWidget(lanPanel);

        lan_history_dialog_ = new QDialog(this);
        lan_history_dialog_->setWindowTitle(QStringLiteral("Historial del dispositivo"));
        lan_history_dialog_->setModal(true);
        lan_history_dialog_->resize(1080, 430);
        lan_history_dialog_->setStyleSheet(QStringLiteral(
            "QDialog { background: #ffffff; }"
            "QLabel { color: #334155; background: transparent; }"
            "QPushButton { background: #eef2f7; color: #334155; border: 1px solid #dce3ec; border-radius: 6px; padding: 6px 10px; }"
            "QPushButton:hover { background: #e2e8f0; }"
            "QPushButton:disabled { color: #94a3b8; background: #f8fafc; }"));
        auto *historyLayout = new QVBoxLayout(lan_history_dialog_);
        historyLayout->setContentsMargins(14, 14, 14, 14);
        historyLayout->setSpacing(8);
        lan_detail_status_ = new QLabel(QStringLiteral("Selecciona una MAC para consultar su historial."), lan_history_dialog_);
        lan_detail_status_->setWordWrap(true);
        lan_detail_status_->setStyleSheet(QStringLiteral("font-weight: 650; color: #334155;"));
        historyLayout->addWidget(lan_detail_status_);
        lan_detail_table_ = new QTableWidget(lan_history_dialog_);
        lan_detail_table_->setColumnCount(10);
        lan_detail_table_->setHorizontalHeaderLabels({
            QStringLiteral("Interfaz"), QStringLiteral("IPv4"),
            QStringLiteral("Primera detección"), QStringLiteral("Última detección"),
            QStringLiteral("Observaciones"), QStringLiteral("SSID"),
            QStringLiteral("Red"), QStringLiteral("Prefijo"),
            QStringLiteral("Origen"), QStringLiteral("Reapariciones")});
        lan_detail_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        lan_detail_table_->setSelectionBehavior(QAbstractItemView::SelectRows);
        lan_detail_table_->setAlternatingRowColors(true);
        lan_detail_table_->verticalHeader()->setVisible(false);
        lan_detail_table_->verticalHeader()->setDefaultSectionSize(30);
        lan_detail_table_->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        lan_detail_table_->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        lan_detail_table_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        lan_detail_table_->setFixedHeight(8 * 30 + 54);
        const QString historyTableStyle = QStringLiteral(
            "QTableWidget { background: #ffffff; alternate-background-color: #f6f8fb; "
            "color: #253247; gridline-color: #e5eaf1; border: 1px solid #dce3ec; border-radius: 7px; }"
            "QHeaderView::section { background: #eef2f7; color: #536176; "
            "padding: 7px; border: 0; border-right: 1px solid #dce3ec; font-weight: 700; }"
            "QTableWidget::item { padding: 5px; }");
        lan_detail_table_->setStyleSheet(historyTableStyle);
        historyLayout->addWidget(lan_detail_table_);
        auto *historyControls = new QHBoxLayout();
        lan_detail_prev_ = new QPushButton(QStringLiteral("Anterior"), lan_history_dialog_);
        lan_detail_next_ = new QPushButton(QStringLiteral("Siguiente"), lan_history_dialog_);
        lan_detail_page_ = new QLabel(QStringLiteral("Registros —"), lan_history_dialog_);
        lan_detail_page_->setStyleSheet(QStringLiteral("color: #64748b; background: transparent;"));
        auto *historyClose = new QPushButton(QStringLiteral("Cerrar"), lan_history_dialog_);
        lan_detail_prev_->setEnabled(false);
        lan_detail_next_->setEnabled(false);
        historyControls->addWidget(lan_detail_prev_);
        historyControls->addWidget(lan_detail_page_);
        historyControls->addStretch();
        historyControls->addWidget(lan_detail_next_);
        historyControls->addWidget(historyClose);
        historyLayout->addLayout(historyControls);
        connect(historyClose, &QPushButton::clicked, lan_history_dialog_, &QDialog::close);

        auto *health = new QHBoxLayout();
        health->setSpacing(8);
        addMetric(health, QStringLiteral("DETECCIONES DE RED"), &network_findings_value_,
            QStringLiteral("Patrones detectados a partir del tráfico observado."));
        addMetric(health, QStringLiteral("DESCARTES DEL KERNEL"), &network_kernel_dropped_value_,
            QStringLiteral("Contador BPF del kernel, si está disponible."));
        addMetric(health, QStringLiteral("ERRORES DE CAPTURA"), &network_read_errors_value_,
            QStringLiteral("Errores observados al leer las interfaces."));
        layout->addLayout(health);

        auto *note = new QLabel(QStringLiteral(
            "ONLINE = observado en los últimos 5 minutos. OFFLINE = no observado recientemente; "
            "no implica desconexión física. La detección es pasiva y no aplica bloqueos PF."),
            page);
        note->setObjectName(QStringLiteral("muted"));
        note->setWordWrap(true);
        layout->addWidget(note);

        connect(lan_refresh_, &QPushButton::clicked, this, [this]() {
            refresh_lan_page();
        });
        connect(lan_prev_, &QPushButton::clicked, this, [this]() {
            if (lan_offset_ >= 10) {
                lan_offset_ -= 10;
                refresh_lan_page();
            }
        });
        connect(lan_next_, &QPushButton::clicked, this, [this]() {
            if (lan_offset_ + 10 < lan_matched_) {
                lan_offset_ += 10;
                refresh_lan_page();
            }
        });
        connect(lan_table_, &QTableWidget::itemSelectionChanged, this, [this]() {
            const int row = lan_table_->currentRow();
            const bool valid = row >= 0 && lan_table_->item(row, 0);
            lan_history_button_->setEnabled(valid);
            if (valid)
                selected_mac_ = lan_table_->item(row, 0)->text();
        });
        connect(lan_history_button_, &QPushButton::clicked,
                this, &AirBotzWindow::open_lan_history);
        connect(lan_table_, &QTableWidget::cellDoubleClicked, this,
                [this](int, int) { open_lan_history(); });
        connect(lan_detail_prev_, &QPushButton::clicked, this, [this]() {
            if (lan_detail_offset_ >= 8) {
                lan_detail_offset_ -= 8;
                refresh_lan_device();
            }
        });
        connect(lan_detail_next_, &QPushButton::clicked, this, [this]() {
            if (lan_detail_offset_ + 8 < lan_detail_count_) {
                lan_detail_offset_ += 8;
                refresh_lan_device();
            }
        });
        return page;
    }
    void open_lan_history() {
        const int row = lan_table_ ? lan_table_->currentRow() : -1;
        if (row < 0 || !lan_table_->item(row, 0) || !lan_history_dialog_)
            return;
        selected_mac_ = lan_table_->item(row, 0)->text();
        lan_detail_offset_ = 0;
        lan_detail_count_ = 0;
        lan_detail_table_->setRowCount(0);
        lan_detail_status_->setText(QStringLiteral("Consultando historial de %1…").arg(selected_mac_));
        lan_detail_page_->setText(QStringLiteral("Cargando historial…"));
        lan_detail_prev_->setEnabled(false);
        lan_detail_next_->setEnabled(false);
        lan_history_dialog_->show();
        lan_history_dialog_->raise();
        refresh_lan_device();
    }
    void apply_audit_category_filter() {
        if (!audit_table_) return;
        for (int row = 0; row < audit_table_->rowCount(); ++row) {
            const QString category = audit_table_->item(row, 0)
                ? audit_table_->item(row, 0)->data(Qt::UserRole + 1).toString()
                : QString();
            audit_table_->setRowHidden(row,
                !audit_category_filter_.isEmpty() &&
                category != audit_category_filter_);
        }
        int visible = 0;
        for (int row = 0; row < audit_table_->rowCount(); ++row)
            if (!audit_table_->isRowHidden(row)) ++visible;
        audit_page_label_->setText(QStringLiteral("%1 controles visibles · %2 total · %3")
            .arg(visible).arg(audit_total_).arg(audit_counts_label_));
    }
    void request_audit_batch() {
        audit_batch_start_ = audit_offset_;
        audit_batch_next_ = audit_offset_;
        audit_batch_end_ = 1024;
        audit_table_->setRowCount(0);
        audit_summary_value_->setText(QStringLiteral("Selecciona un control para consultar su detalle."));
        audit_evidence_value_->setText(QStringLiteral("—"));
        audit_recommendation_value_->setText(QStringLiteral("—"));
        audit_page_label_->setText(QStringLiteral("Cargando el informe completo…"));
        request_audit_batch_item();
    }
    void request_audit_batch_item() {
        if (audit_batch_next_ >= audit_batch_end_) {
            audit_page_label_->setText(audit_total_ == 0 ? QStringLiteral("Sin resultados") :
                QStringLiteral("%1 controles cargados de %2 · %3")
                    .arg(audit_table_->rowCount())
                    .arg(audit_total_)
                    .arg(audit_counts_label_));
            audit_prev_button_->setEnabled(audit_batch_start_ > 0);
            audit_next_button_->setEnabled(false);
            if (audit_table_->rowCount() > 0) {
                audit_table_->selectRow(0);
            } else {
                audit_result_value_->setText(QStringLiteral("—"));
                audit_summary_value_->setText(QStringLiteral("No existe un resultado de auditoría en memoria."));
            }
            return;
        }
        const size_t requested = audit_batch_next_;
        const QString path = QStringLiteral("/var/run/airbotz-readonly-%1.sock")
            .arg(static_cast<qulonglong>(getuid()));
        auto *auditSocket = new QLocalSocket(this);
        auditSocket->setProperty("responseBuffer", QByteArray());
        connect(auditSocket, &QLocalSocket::connected, this, [auditSocket, requested]() {
            const QByteArray request = QByteArray("AUDIT_PAGE ") + QByteArray::number(requested) + QByteArray("\n");
            if (auditSocket->write(request) != request.size() || !auditSocket->flush()) auditSocket->abort();
        });
        connect(auditSocket, &QLocalSocket::readyRead, this, [auditSocket, this, requested]() {
            QByteArray buffer = auditSocket->property("responseBuffer").toByteArray();
            buffer.append(auditSocket->readAll());
            if (buffer.size() > 131072) {
                audit_page_label_->setText(QStringLiteral("Respuesta demasiado grande"));
                auditSocket->abort(); auditSocket->deleteLater(); return;
            }
            const qsizetype newline = buffer.indexOf('\n');
            if (newline < 0) { auditSocket->setProperty("responseBuffer", buffer); return; }
            auditSocket->setProperty("responseComplete", true);
            const QStringList fields = QString::fromUtf8(buffer.left(newline)).split(QLatin1Char(' '), Qt::SkipEmptyParts);
            QHash<QString, QString> values;
            for (qsizetype i = 1; i < fields.size(); ++i) {
                const qsizetype equals = fields.at(i).indexOf(QLatin1Char('='));
                if (equals > 0) values.insert(fields.at(i).left(equals), fields.at(i).mid(equals + 1));
            }
            bool totalOk = false;
            const qulonglong total = values.value(QStringLiteral("audit_total")).toULongLong(&totalOk);
            if (totalOk && total <= 1024) {
                audit_total_ = static_cast<size_t>(total);
                audit_total_value_->setText(QString::number(audit_total_));
                const QString state = values.value(QStringLiteral("audit_state"));
                audit_state_value_->setText(state == QStringLiteral("complete") ? QStringLiteral("Completada") :
                    state == QStringLiteral("running") ? QStringLiteral("En ejecución") : QStringLiteral("Sin ejecución"));
                audit_counts_label_ = QStringLiteral("PASS %1 · WARN %2 · FAIL %3 · ERROR %4 · INFO %5")
                    .arg(values.value(QStringLiteral("audit_pass"), QStringLiteral("0")))
                    .arg(values.value(QStringLiteral("audit_warn"), QStringLiteral("0")))
                    .arg(values.value(QStringLiteral("audit_fail"), QStringLiteral("0")))
                    .arg(values.value(QStringLiteral("audit_error"), QStringLiteral("0")))
                    .arg(values.value(QStringLiteral("audit_info"), QStringLiteral("0")));
                audit_page_label_->setText(audit_counts_label_);
            }
            const QString record = values.value(QStringLiteral("audit_record"));
            if (fields.size() < 2 || fields.at(0) != QStringLiteral("OK") || record.isEmpty() || record == QStringLiteral("none")) {
                if (fields.size() >= 2 && fields.at(0) == QStringLiteral("OK") && requested >= audit_total_) {
                    audit_batch_next_ = audit_batch_end_;
                    finish_audit_batch_socket(auditSocket, true);
                    return;
                }
                audit_page_label_->setText(QStringLiteral("No se pudo cargar el control %1").arg(requested + 1));
                finish_audit_batch_socket(auditSocket, false); return;
            }
            QHash<QString, QString> item = values;
            QString checkId = item.value(QStringLiteral("check"));
            if (checkId.isEmpty()) {
                const QString rawRecord = item.value(QStringLiteral("audit_record"));
                if (rawRecord.startsWith(QStringLiteral("check=")))
                    checkId = rawRecord.mid(6);
            }
            item.insert(QStringLiteral("check"), checkId);
            const QHash<QString, QString> operationalNames = {
                {QStringLiteral("daemon_ipc"), QStringLiteral("IPC de solo lectura")},
                {QStringLiteral("effective_configuration"), QStringLiteral("Configuración efectiva")},
                {QStringLiteral("pf"), QStringLiteral("Estado de PF")},
                {QStringLiteral("network_capture"), QStringLiteral("Captura de red")},
                {QStringLiteral("ssh_log"), QStringLiteral("Registro SSH")},
                {QStringLiteral("storage_directory"), QStringLiteral("Almacenamiento")}
            };
            const bool operational = operationalNames.contains(checkId);
            const QString displayName = operational
                ? operationalNames.value(checkId)
                : (checkId.isEmpty() ? QStringLiteral("Control sin identificador") : checkId);
            const QString category = operational ? QStringLiteral("system")
                : item.value(QStringLiteral("category"));
            const int row = audit_table_->rowCount();
            audit_table_->insertRow(row);
            const QStringList cells = {
                displayName,
                item.value(QStringLiteral("status"), QStringLiteral("INFO")).toUpper(),
                item.value(QStringLiteral("severity"), QStringLiteral("INFO")).toUpper(),
                item.value(QStringLiteral("duration_ms"), QStringLiteral("—")) + QStringLiteral(" ms")
            };
            for (int column = 0; column < cells.size(); ++column) {
                auto *cell = new QTableWidgetItem(cells.at(column));
                if (column == 0) {
                    cell->setToolTip(checkId);
                    if (!operational)
                        cell->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                }
                if (column == 1 || column == 2) {
                    const QString state = cells.at(column);
                    const QColor color = state == QStringLiteral("PASS") || state == QStringLiteral("OK") ? QColor(QStringLiteral("#4ade80")) :
                        state == QStringLiteral("WARN") ? QColor(QStringLiteral("#fbbf24")) :
                        state == QStringLiteral("ERROR") || state == QStringLiteral("FAIL") ? QColor(QStringLiteral("#f87171")) :
                        QColor(QStringLiteral("#94a3b8"));
                    cell->setForeground(color);
                }
                audit_table_->setItem(row, column, cell);
            }
            audit_table_->item(row, 0)->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(requested));
            audit_table_->item(row, 0)->setData(Qt::UserRole + 1, category);
            audit_table_->setRowHidden(row, !audit_category_filter_.isEmpty() &&
                category != audit_category_filter_);
            audit_batch_next_ = requested + 1;
            finish_audit_batch_socket(auditSocket, true);
        });
        connect(auditSocket, &QLocalSocket::errorOccurred, this,
                [auditSocket, this](QLocalSocket::LocalSocketError) {
            if (auditSocket->property("responseComplete").toBool()) return;
            audit_page_label_->setText(QStringLiteral("Error al consultar los controles de auditoría."));
            auditSocket->deleteLater();
        });
        auditSocket->connectToServer(path, QIODevice::ReadWrite);
    }
    void finish_audit_batch_socket(QLocalSocket *auditSocket, bool continueBatch) {
        auto finish = [this, auditSocket, continueBatch]() {
            auditSocket->deleteLater();
            if (continueBatch)
                QTimer::singleShot(0, this, [this]() { request_audit_batch_item(); });
        };
        if (auditSocket->state() == QLocalSocket::UnconnectedState) {
            finish();
            return;
        }
        connect(auditSocket, &QLocalSocket::disconnected, this, finish);
        auditSocket->disconnectFromServer();
    }
    void request_audit_page() {
        const QString path = QStringLiteral("/var/run/airbotz-readonly-%1.sock")
            .arg(static_cast<qulonglong>(getuid()));
        auto *auditSocket = new QLocalSocket(this);
        auditSocket->setProperty("responseBuffer", QByteArray());
        connect(auditSocket, &QLocalSocket::connected, this, [auditSocket, this]() {
            const QByteArray request = QByteArray("AUDIT_PAGE ") +
                QByteArray::number(audit_selected_offset_) + QByteArray("\n");
            if (auditSocket->write(request) != request.size() || !auditSocket->flush()) auditSocket->abort();
        });
        connect(auditSocket, &QLocalSocket::readyRead, this, [auditSocket, this]() {
            QByteArray buffer = auditSocket->property("responseBuffer").toByteArray();
            buffer.append(auditSocket->readAll());
            if (buffer.size() > 131072) {
                audit_summary_value_->setText(QStringLiteral("Respuesta demasiado grande"));
                auditSocket->abort(); auditSocket->deleteLater(); return;
            }
            const qsizetype newline = buffer.indexOf('\n');
            if (newline < 0) { auditSocket->setProperty("responseBuffer", buffer); return; }
            const QStringList fields = QString::fromUtf8(buffer.left(newline)).split(QLatin1Char(' '), Qt::SkipEmptyParts);
            QHash<QString, QString> values;
            for (qsizetype i = 1; i < fields.size(); ++i) {
                const qsizetype equals = fields.at(i).indexOf(QLatin1Char('='));
                if (equals > 0) values.insert(fields.at(i).left(equals), fields.at(i).mid(equals + 1));
            }
            const QString record = values.value(QStringLiteral("audit_record"));
            if (fields.size() < 2 || fields.at(0) != QStringLiteral("OK") || record.isEmpty() || record == QStringLiteral("none")) {
                audit_summary_value_->setText(QStringLiteral("No se pudo consultar el detalle del control."));
                auditSocket->disconnectFromServer(); auditSocket->deleteLater(); return;
            }
            QHash<QString, QString> item = values;
            if (item.value(QStringLiteral("check")).isEmpty()) {
                const QString rawRecord = item.value(QStringLiteral("audit_record"));
                if (rawRecord.startsWith(QStringLiteral("check=")))
                    item.insert(QStringLiteral("check"), rawRecord.mid(6));
            }
            const QString status = item.value(QStringLiteral("status"), QStringLiteral("INFO"));
            const QString severity = item.value(QStringLiteral("severity"), QStringLiteral("INFO"));
            audit_result_value_->setText(status.toUpper() + QStringLiteral(" · ") + severity.toUpper());
            audit_summary_value_->setText(audit_summary_text(item.value(QStringLiteral("check")), item.value(QStringLiteral("summary"))));
            const QString evidence = item.value(QStringLiteral("evidence"));
            audit_evidence_value_->setText(audit_evidence_text(evidence, item.value(QStringLiteral("source")), item.value(QStringLiteral("required_privilege")), item.value(QStringLiteral("duration_ms"))));
            const bool packageAudit = item.value(QStringLiteral("check")) == QStringLiteral("SYS-PKG-002");
            audit_package_table_->setRowCount(0);
            audit_package_title_->setVisible(packageAudit);
            audit_package_table_->setVisible(packageAudit);
            audit_package_detail_->setVisible(packageAudit);
            if (packageAudit) {
                QString advisoryData;
                for (const QString &field : evidence.split(QLatin1Char(';'), Qt::SkipEmptyParts)) {
                    if (field.startsWith(QStringLiteral("package_advisories="))) {
                        advisoryData = field.mid(QStringLiteral("package_advisories=").size());
                        break;
                    }
                }
                const QStringList records = advisoryData.split(QLatin1Char('|'), Qt::SkipEmptyParts);
                QHash<QString, QStringList> packageCves, packageUrls;
                QStringList packageOrder;
                for (const QString &record : records) {
                    const QStringList parts = record.split(QLatin1Char('@'));
                    if (parts.size() != 3 || parts.at(0).isEmpty()) continue;
                    const QString package = parts.at(0);
                    if (!packageCves.contains(package)) packageOrder.append(package);
                    if (parts.at(1) != QStringLiteral("none")) {
                        for (const QString &cve : parts.at(1).split(QLatin1Char(','), Qt::SkipEmptyParts))
                            if (!packageCves[package].contains(cve)) packageCves[package].append(cve);
                    }
                    if (parts.at(2) != QStringLiteral("none")) {
                        for (const QString &url : parts.at(2).split(QLatin1Char(','), Qt::SkipEmptyParts))
                            if (!packageUrls[package].contains(url)) packageUrls[package].append(url);
                    }
                }
                for (const QString &package : packageOrder) {
                    const int row = audit_package_table_->rowCount();
                    audit_package_table_->insertRow(row);
                    auto *packageCell = new QTableWidgetItem(package);
                    packageCell->setData(Qt::UserRole, packageCves.value(package).join(QLatin1Char(',')));
                    packageCell->setData(Qt::UserRole + 1, packageUrls.value(package).join(QLatin1Char(',')));
                    audit_package_table_->setItem(row, 0, packageCell);
                    audit_package_table_->setItem(row, 1, new QTableWidgetItem(QString::number(packageCves.value(package).size())));
                }
                if (audit_package_table_->rowCount() > 0) {
                    audit_package_table_->selectRow(0);
                } else {
                    audit_package_detail_->setText(QStringLiteral("No hay asociaciones paquete/CVE en la salida capturada. Comprueba package_advisories_truncated y la versión de pkg."));
                }
            }
            audit_recommendation_value_->setText(audit_recommendation_text(item.value(QStringLiteral("recommendation"))));
            auditSocket->disconnectFromServer(); auditSocket->deleteLater();
        });
        connect(auditSocket, &QLocalSocket::errorOccurred, this,
                [auditSocket, this](QLocalSocket::LocalSocketError) {
            audit_summary_value_->setText(QStringLiteral("No se pudo consultar el detalle del control."));
            auditSocket->deleteLater();
        });
        auditSocket->connectToServer(path, QIODevice::ReadWrite);
    }
    void apply_audit_page(const QByteArray &) {}
    void refresh_status() {
        const QString path = QStringLiteral("/var/run/airbotz-readonly-%1.sock")
            .arg(static_cast<qulonglong>(getuid()));
        if (socket_->state() != QLocalSocket::UnconnectedState)
            socket_->abort();
        socket_buffer_.clear();
        status_received_ = false;
        socket_->connectToServer(path, QIODevice::ReadWrite);
    }
    void refresh_lan_page() {
        const QString path = QStringLiteral("/var/run/airbotz-readonly-%1.sock")
            .arg(static_cast<qulonglong>(getuid()));
        if (lan_socket_->state() != QLocalSocket::UnconnectedState)
            lan_socket_->abort();
        lan_socket_buffer_.clear();
        lan_page_received_ = false;
        lan_page_attempted_ = true;
        lan_socket_->connectToServer(path, QIODevice::ReadWrite);
    }
    void apply_lan_page(const QByteArray &line) {
        const QString response = QString::fromUtf8(line);
        const QStringList fields = response.split(QLatin1Char(' '), Qt::SkipEmptyParts);
        if (fields.size() < 2 || fields.at(0) != QStringLiteral("OK") ||
            fields.at(1) != QStringLiteral("schema=4")) {
            network_lan_devices_body_->setText(QStringLiteral("El daemon rechazó la consulta de inventario LAN o utiliza un protocolo antiguo."));
            return;
        }
        QHash<QString, QString> values;
        for (qsizetype i = 1; i < fields.size(); ++i) {
            const qsizetype equals = fields.at(i).indexOf(QLatin1Char('='));
            if (equals > 0)
                values.insert(fields.at(i).left(equals), fields.at(i).mid(equals + 1));
        }
        bool offsetOk = false, matchedOk = false, ipRecordsOk = false;
        bool onlineOk = false, offlineOk = false;
        const qulonglong offset = values.value(QStringLiteral("lan_offset")).toULongLong(&offsetOk);
        const qulonglong matched = values.value(QStringLiteral("lan_matched")).toULongLong(&matchedOk);
        const qulonglong ipRecords = values.value(QStringLiteral("lan_ip_records")).toULongLong(&ipRecordsOk);
        const qulonglong online = values.value(QStringLiteral("lan_online")).toULongLong(&onlineOk);
        const qulonglong offline = values.value(QStringLiteral("lan_offline")).toULongLong(&offlineOk);
        if (!offsetOk || !matchedOk || !ipRecordsOk || !onlineOk || !offlineOk ||
            offset > 4096ULL || matched > 4096ULL || ipRecords > 4096ULL ||
            online > matched || offline > matched || online + offline != matched) {
            network_lan_devices_body_->setText(QStringLiteral("Metadatos de paginación no válidos."));
            return;
        }
        lan_offset_ = static_cast<size_t>(offset);
        lan_matched_ = static_cast<size_t>(matched);
        network_online_devices_value_->setText(QString::number(online));
        network_offline_devices_value_->setText(QString::number(offline));
        const QString records = values.value(QStringLiteral("lan_records"));
        network_lan_devices_value_->setText(QStringLiteral(
            "%1 dispositivos MAC · %2 registros IP históricos")
            .arg(QString::number(lan_matched_), QString::number(ipRecords)));
        network_lan_devices_body_->setText(QStringLiteral(
            "Inventario pasivo agrupado por MAC · fechas en hora local"));
        lan_table_->setSortingEnabled(false);
        lan_table_->setRowCount(0);
        int rendered = 0;
        if (!records.isEmpty()) {
            const QStringList rows = records.split(QLatin1Char(';'), Qt::SkipEmptyParts);
            for (const QString &row : rows) {
                if (rendered >= 10)
                    break;
                const QStringList columns = row.split(QLatin1Char('@'));
                if (columns.size() != 11)
                    continue;
                bool firstOk = false, lastOk = false, observationsOk = false;
                bool addressCountOk = false, ipCountOk = false;
                bool networkCountOk = false, reappearancesOk = false;
                const qulonglong first = columns.at(2).toULongLong(&firstOk);
                const qulonglong last = columns.at(3).toULongLong(&lastOk);
                const qulonglong observations = columns.at(4).toULongLong(&observationsOk);
                const qulonglong addressCount = columns.at(5).toULongLong(&addressCountOk);
                const qulonglong ipCount = columns.at(7).toULongLong(&ipCountOk);
                const qulonglong networkCount = columns.at(8).toULongLong(&networkCountOk);
                const qulonglong reappearances = columns.at(9).toULongLong(&reappearancesOk);
                if (!firstOk || !lastOk || !observationsOk || !addressCountOk ||
                    !ipCountOk || !networkCountOk || !reappearancesOk)
                    continue;
                Q_UNUSED(first);
                Q_UNUSED(observations);
                Q_UNUSED(addressCount);
                Q_UNUSED(networkCount);
                const QString lastText = QDateTime::fromSecsSinceEpoch(
                    static_cast<qint64>(last)).toLocalTime().toString(
                        QStringLiteral("yyyy-MM-dd HH:mm:ss"));
                const int rowIndex = lan_table_->rowCount();
                lan_table_->insertRow(rowIndex);
                const QStringList cells = {
                    columns.at(0), columns.at(6), columns.at(10), columns.at(1),
                    QString::number(ipCount), QString::number(reappearances), lastText};
                for (int column = 0; column < cells.size(); ++column) {
                    auto *item = new QTableWidgetItem(cells.at(column));
                    if (column == 1) {
                        item->setTextAlignment(Qt::AlignCenter);
                        if (columns.at(6) == QStringLiteral("ONLINE"))
                            item->setForeground(QColor(QStringLiteral("#15803d")));
                        else
                            item->setForeground(QColor(QStringLiteral("#64748b")));
                    }
                    if (column == 0 || column == 3)
                        item->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                    if (column == 4 || column == 5)
                        item->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
                    lan_table_->setItem(rowIndex, column, item);
                }
                ++rendered;
            }
        }
        if (lan_table_->rowCount() == 0)
            network_lan_devices_body_->setText(QStringLiteral("No hay dispositivos en esta página del historial."));
        lan_page_value_->setText(QStringLiteral("%1–%2 de %3 MAC · 10 por página")
            .arg(QString::number(lan_matched_ == 0 ? 0 : lan_offset_ + 1),
                 QString::number(lan_offset_ + static_cast<size_t>(rendered)),
                 QString::number(lan_matched_)));
        lan_prev_->setEnabled(lan_offset_ > 0);
        lan_next_->setEnabled(lan_offset_ + 10 < lan_matched_);
        lan_history_button_->setEnabled(false);
        lan_page_received_ = true;
        lan_page_loaded_ = true;
    }
    static size_t rows_count(const QString &records) {
        if (records.isEmpty()) return 0;
        return static_cast<size_t>(records.count(QLatin1Char(';')) + 1);
    }
    void refresh_lan_device() {
        if (selected_mac_.isEmpty())
            return;
        const QString path = QStringLiteral("/var/run/airbotz-readonly-%1.sock")
            .arg(static_cast<qulonglong>(getuid()));
        if (lan_detail_socket_->state() != QLocalSocket::UnconnectedState)
            lan_detail_socket_->abort();
        lan_detail_socket_buffer_.clear();
        lan_detail_received_ = false;
        lan_detail_socket_->connectToServer(path, QIODevice::ReadWrite);
    }
    void apply_lan_device_page(const QByteArray &line) {
        const QString response = QString::fromUtf8(line);
        const QStringList fields = response.split(QLatin1Char(' '), Qt::SkipEmptyParts);
        if (fields.size() < 2 || fields.at(0) != QStringLiteral("OK") ||
            fields.at(1) != QStringLiteral("schema=1")) {
            lan_detail_status_->setText(QStringLiteral("El daemon rechazó la consulta o utiliza un protocolo incompatible."));
            return;
        }
        QHash<QString, QString> values;
        for (qsizetype i = 1; i < fields.size(); ++i) {
            const qsizetype equals = fields.at(i).indexOf(QLatin1Char('='));
            if (equals > 0)
                values.insert(fields.at(i).left(equals), fields.at(i).mid(equals + 1));
        }
        bool offsetOk = false, countOk = false;
        const qulonglong offset = values.value(QStringLiteral("device_offset")).toULongLong(&offsetOk);
        const qulonglong count = values.value(QStringLiteral("device_records")).toULongLong(&countOk);        if (!offsetOk || !countOk || offset > 512ULL || count > 512ULL ||
            values.value(QStringLiteral("device_mac")) != selected_mac_) {
            lan_detail_status_->setText(QStringLiteral("Metadatos del historial no válidos."));
            return;
        }
        lan_detail_offset_ = static_cast<size_t>(offset);
        lan_detail_count_ = static_cast<size_t>(count);
        const QString rowsText = values.value(QStringLiteral("device_rows"));
        lan_detail_table_->setRowCount(0);
        if (!rowsText.isEmpty()) {
            const QStringList rows = rowsText.split(QLatin1Char(';'), Qt::SkipEmptyParts);
            for (const QString &row : rows) {
                const QStringList columns = row.split(QLatin1Char('@'));
                if (columns.size() != 10)
                    continue;
                bool firstOk = false, lastOk = false, observationsOk = false;
                bool prefixOk = false, reappearancesOk = false;
                const qulonglong first = columns.at(2).toULongLong(&firstOk);
                const qulonglong last = columns.at(3).toULongLong(&lastOk);
                const qulonglong observations = columns.at(4).toULongLong(&observationsOk);
                const uint prefix = columns.at(7).toUInt(&prefixOk);
                const qulonglong reappearances = columns.at(9).toULongLong(&reappearancesOk);
                if (!firstOk || !lastOk || !observationsOk || !prefixOk ||
                    !reappearancesOk)
                    continue;
                const QString ssid = QString::fromUtf8(
                    QByteArray::fromHex(columns.at(5).toLatin1()));
                const QString firstText = QDateTime::fromSecsSinceEpoch(
                    static_cast<qint64>(first)).toLocalTime().toString(
                        QStringLiteral("yyyy-MM-dd HH:mm:ss"));
                const QString lastText = QDateTime::fromSecsSinceEpoch(
                    static_cast<qint64>(last)).toLocalTime().toString(
                        QStringLiteral("yyyy-MM-dd HH:mm:ss"));
                const QStringList cells = {
                    columns.at(0), columns.at(1), firstText, lastText,
                    QString::number(observations),
                    ssid.isEmpty() || columns.at(5) == QStringLiteral("-") ?
                        QStringLiteral("—") : ssid,
                    columns.at(6), QString::number(prefix), columns.at(8),
                    QString::number(reappearances)};
                const int rowIndex = lan_detail_table_->rowCount();
                lan_detail_table_->insertRow(rowIndex);
                for (int column = 0; column < cells.size(); ++column) {
                    auto *item = new QTableWidgetItem(cells.at(column));
                    if (column == 1 || column == 6)
                        item->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                    if (column == 4 || column == 7 || column == 9)
                        item->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
                    lan_detail_table_->setItem(rowIndex, column, item);
                }
            }
        }
        const size_t pageRows = rows_count(rowsText);
        lan_detail_status_->setText(QStringLiteral("%1 · %2 registros IP históricos · origen observado o atribución histórica indicada")
            .arg(selected_mac_, QString::number(lan_detail_count_)));
        lan_detail_page_->setText(QStringLiteral("%1–%2 de %3 registros")
            .arg(QString::number(lan_detail_count_ == 0 ? 0 : lan_detail_offset_ + 1),
                 QString::number(lan_detail_offset_ + pageRows),
                 QString::number(lan_detail_count_)));
        lan_detail_prev_->setEnabled(lan_detail_offset_ > 0);
        lan_detail_next_->setEnabled(lan_detail_offset_ + 8 < lan_detail_count_);
        lan_detail_received_ = true;
    }
    void mark_disconnected() {
        set_status_badge(connection_state_, QStringLiteral("DAEMON · DESCONECTADO"), false, true);
        set_status_badge(capture_state_, QStringLiteral("CAPTURA PASIVA · DISABLED"), false);
        set_status_badge(scan_state_, QStringLiteral("DETECCIÓN DE ESCANEOS · DISABLED"), false);
        service_value_->setText(QStringLiteral("Sin conexión"));
        network_value_->setText(QStringLiteral("—"));
        pf_value_->setText(QStringLiteral("—"));
        ssh_failures_value_->setText(QStringLiteral("—"));
        ssh_bruteforce_value_->setText(QStringLiteral("—"));
        ssh_spray_value_->setText(QStringLiteral("—"));
        ssh_source_value_->setText(QStringLiteral("—"));
        ssh_invalid_accounts_value_->setText(QStringLiteral("—"));
        ssh_success_after_failures_value_->setText(QStringLiteral("—"));
        ssh_detection_partial_value_->setText(QStringLiteral("—"));
        network_ipv6_udp_alerts_value_->setText(QStringLiteral("—"));
        network_ipv6_udp_active_value_->setText(QStringLiteral("—"));
        network_kernel_dropped_value_->setText(QStringLiteral("—"));
        network_truncated_value_->setText(QStringLiteral("—"));
        network_read_errors_value_->setText(QStringLiteral("—"));
        network_packets_value_->setText(QStringLiteral("—"));
        network_findings_value_->setText(QStringLiteral("—"));
        network_arp_neighbors_value_->setText(QStringLiteral("—"));
        network_arp_inventory_value_->setText(QStringLiteral("—"));
        arp_gateway_state_value_->setText(QStringLiteral("—"));
        arp_gateway_body_->setText(QStringLiteral("—"));
        network_context_value_->setText(QStringLiteral("—"));
        network_context_body_->setText(QStringLiteral("—"));
        network_lan_devices_value_->setText(QStringLiteral("—"));
        network_online_devices_value_->setText(QStringLiteral("—"));
        network_offline_devices_value_->setText(QStringLiteral("—"));
        network_lan_devices_body_->setText(QStringLiteral("Daemon desconectado; se conserva la última página cargada."));
        lan_page_value_->setText(QStringLiteral("Página —"));
        lan_prev_->setEnabled(false);
        lan_next_->setEnabled(false);
        lan_history_button_->setEnabled(false);
        lan_page_loaded_ = false;
        lan_page_attempted_ = false;
        if (lan_socket_->state() != QLocalSocket::UnconnectedState)
            lan_socket_->abort();
        if (lan_detail_socket_->state() != QLocalSocket::UnconnectedState)
            lan_detail_socket_->abort();
        lan_detail_prev_->setEnabled(false);
        lan_detail_next_->setEnabled(false);
        lan_detail_status_->setText(QStringLiteral("Daemon desconectado; se conserva el historial ya consultado."));
        lan_detail_received_ = false;
        summary_body_->setText(QStringLiteral("No se ha podido consultar el socket de solo lectura. Comprueba que readonly_socket_uid coincide con tu UID y que el daemon está ejecutándose."));
        status_received_ = false;
        set_tray_state(QStringLiteral("error"),
            QStringLiteral("Daemon sin conexión"),
            QStringLiteral("No se puede consultar el estado del daemon"));
    }
    void apply_status(const QByteArray &line) {
        const QString text = QString::fromUtf8(line);
        const QStringList fields = text.split(QLatin1Char(' '), Qt::SkipEmptyParts);
        if (fields.size() < 2 || fields.at(0) != QStringLiteral("OK") ||
            fields.at(1) != QStringLiteral("schema=1")) {
            mark_disconnected();
            return;
        }
        QHash<QString, QString> values;
        for (qsizetype i = 1; i < fields.size(); ++i) {
            const qsizetype equals = fields.at(i).indexOf(QLatin1Char('='));
            if (equals > 0)
                values.insert(fields.at(i).left(equals),
                              fields.at(i).mid(equals + 1));
        }
        set_status_badge(connection_state_, QStringLiteral("DAEMON · ONLINE"), true);
        const QString captureStatus = values.value(QStringLiteral("network_capture"));
        const bool captureEnabled = status_is_enabled(captureStatus);
        set_status_badge(capture_state_,
            QStringLiteral("CAPTURA · %1").arg(captureEnabled ?
                QStringLiteral("ACTIVE") : QStringLiteral("DISABLED")),
            captureEnabled);
        const QString scanStatus = values.value(QStringLiteral("network_scan_enabled"));
        const bool scanEnabled = status_is_enabled(scanStatus);
        set_status_badge(scan_state_,
            QStringLiteral("ESCANEOS · %1").arg(scanEnabled ?
                QStringLiteral("ENABLED") : QStringLiteral("DISABLED")),
            scanEnabled);
        update_tray_state(values);
        service_value_->setText(QStringLiteral("Activo"));
        network_value_->setText(values.value(QStringLiteral("network_capture"),
                                              QStringLiteral("Desconocido")));
        pf_value_->setText(values.value(QStringLiteral("pf"),
                                         QStringLiteral("Desconocido")));
        ssh_failures_value_->setText(values.value(QStringLiteral("ssh_auth_failures"), QStringLiteral("—")));
        ssh_bruteforce_value_->setText(values.value(QStringLiteral("ssh_bruteforce_findings"), QStringLiteral("—")));
        ssh_spray_value_->setText(values.value(QStringLiteral("ssh_password_spray_findings"), QStringLiteral("—")));
        ssh_source_value_->setText(values.value(QStringLiteral("ssh_source"), QStringLiteral("—")));
        ssh_invalid_accounts_value_->setText(values.value(QStringLiteral("ssh_invalid_account_enumeration_findings"), QStringLiteral("—")));
        ssh_success_after_failures_value_->setText(values.value(QStringLiteral("ssh_success_after_failure_findings"), QStringLiteral("—")));
        ssh_detection_partial_value_->setText(values.value(QStringLiteral("ssh_detection_partial"), QStringLiteral("—")));
        network_ipv6_udp_alerts_value_->setText(values.value(QStringLiteral("network_ipv6_udp_scan_threshold_alerts"), QStringLiteral("—")));
        network_ipv6_udp_active_value_->setText(values.value(QStringLiteral("network_ipv6_udp_scan_active"), QStringLiteral("—")));
        network_kernel_dropped_value_->setText(values.value(QStringLiteral("network_kernel_dropped"), QStringLiteral("—")));
        network_truncated_value_->setText(values.value(QStringLiteral("network_truncated_packets"), QStringLiteral("—")));
        network_read_errors_value_->setText(values.value(QStringLiteral("network_read_errors"), QStringLiteral("—")));
        network_packets_value_->setText(values.value(QStringLiteral("network_packets"), QStringLiteral("—")));
        network_findings_value_->setText(values.value(QStringLiteral("network_scan_findings"), QStringLiteral("—")));
        network_arp_neighbors_value_->setText(values.value(QStringLiteral("network_arp_neighbor_count"), QStringLiteral("—")));
        network_arp_inventory_value_->setText(values.value(QStringLiteral("network_device_inventory_count"), QStringLiteral("—")));
        arp_gateway_state_value_->setText(QStringLiteral("%1 · %2").arg(values.value(QStringLiteral("arp_gateway_ip"), QStringLiteral("IP —")), values.value(QStringLiteral("arp_gateway_state"), QStringLiteral("estado —"))));
        arp_gateway_body_->setText(QStringLiteral("MAC %1 · cambios detectados: %2").arg(values.value(QStringLiteral("arp_gateway_mac"), QStringLiteral("—")), values.value(QStringLiteral("arp_gateway_changes"), QStringLiteral("—"))));
        const QString contextSsid = QString::fromUtf8(QByteArray::fromHex(values.value(QStringLiteral("network_context_ssid_hex")).toLatin1()));
        network_context_value_->setText(QStringLiteral("%1 · %2").arg(contextSsid.isEmpty() ? QStringLiteral("SSID no disponible") : contextSsid, values.value(QStringLiteral("network_context_bssid"), QStringLiteral("BSSID no disponible"))));
        network_context_body_->setText(QStringLiteral("%1 · %2/%3 · BSSID de la interfaz observadora").arg(values.value(QStringLiteral("network_context_interface"), QStringLiteral("—")), values.value(QStringLiteral("network_context_network"), QStringLiteral("—")), values.value(QStringLiteral("network_context_prefix"), QStringLiteral("—"))));
        /* LAN history is rendered by LAN_PAGE and must not be overwritten by STATUS polling. */
        summary_body_->setText(
            QStringLiteral("Paquetes: %1   ·   Hallazgos de red: %2   ·   Fallos SSH: %3   ·   Fuerza bruta: %4   ·   Vecinos en caché ARP: %5   ·   Registros IP históricos: %6   ·   Bloqueo SSH: %7")
            .arg(values.value(QStringLiteral("network_packets"), QStringLiteral("—")),
                 values.value(QStringLiteral("network_scan_findings"), QStringLiteral("—")),
                 values.value(QStringLiteral("ssh_auth_failures"), QStringLiteral("—")),
                 values.value(QStringLiteral("ssh_bruteforce_findings"), QStringLiteral("—")),
                 values.value(QStringLiteral("network_arp_neighbor_count"), QStringLiteral("—")),
                 values.value(QStringLiteral("network_device_inventory_count"), QStringLiteral("—")),
                 values.value(QStringLiteral("ssh_auto_blocking"), QStringLiteral("—"))));
        status_received_ = true;
        if (!lan_page_attempted_ && lan_socket_->state() == QLocalSocket::UnconnectedState)
            refresh_lan_page();
    }

    QSystemTrayIcon *tray_ = nullptr;
    QMenu *tray_menu_ = nullptr;
    QAction *tray_open_action_ = nullptr;
    QAction *tray_status_action_ = nullptr;
    QAction *tray_activity_action_ = nullptr;
    QAction *tray_alerts_action_ = nullptr;
    bool tray_available_ = false;
    QStackedWidget *stack_ = nullptr;
    QLabel *page_title_ = nullptr;
    QLabel *connection_state_ = nullptr;
    QLabel *capture_state_ = nullptr;
    QLabel *scan_state_ = nullptr;
    QLabel *service_value_ = nullptr;
    QLabel *network_value_ = nullptr;
    QLabel *pf_value_ = nullptr;
    QLabel *summary_body_ = nullptr;
    QLabel *ssh_failures_value_ = nullptr;
    QLabel *ssh_bruteforce_value_ = nullptr;
    QLabel *ssh_spray_value_ = nullptr;
    QLabel *ssh_source_value_ = nullptr;
    QLabel *ssh_invalid_accounts_value_ = nullptr;
    QLabel *ssh_success_after_failures_value_ = nullptr;
    QLabel *ssh_detection_partial_value_ = nullptr;
    QLabel *network_ipv6_udp_alerts_value_ = nullptr;
    QLabel *network_ipv6_udp_active_value_ = nullptr;
    QLabel *network_kernel_dropped_value_ = nullptr;
    QLabel *network_truncated_value_ = nullptr;
    QLabel *network_read_errors_value_ = nullptr;
    QLabel *network_packets_value_ = nullptr;
    QLabel *network_findings_value_ = nullptr;
    QLabel *network_online_devices_value_ = nullptr;
    QLabel *network_offline_devices_value_ = nullptr;
    QLabel *network_arp_neighbors_value_ = nullptr;
    QLabel *network_arp_inventory_value_ = nullptr;
    QLabel *arp_gateway_state_value_ = nullptr;
    QLabel *arp_gateway_body_ = nullptr;
    QLabel *network_context_value_ = nullptr;
    QLabel *network_context_body_ = nullptr;
    QLabel *network_lan_devices_value_ = nullptr;
    QLabel *network_lan_devices_body_ = nullptr;
    QTableWidget *lan_table_ = nullptr;
    QTableWidget *lan_detail_table_ = nullptr;
    QDialog *lan_history_dialog_ = nullptr;
    QPushButton *lan_history_button_ = nullptr;
    QLabel *lan_detail_status_ = nullptr;
    QLabel *lan_detail_page_ = nullptr;
    QLocalSocket *socket_ = nullptr;
    QLocalSocket *lan_socket_ = nullptr;
    QLocalSocket *lan_detail_socket_ = nullptr;
    QLabel *audit_state_value_ = nullptr;
    QLabel *audit_total_value_ = nullptr;
    QLabel *audit_result_value_ = nullptr;
    QLabel *audit_summary_value_ = nullptr;
    QLabel *audit_evidence_value_ = nullptr;
    QLabel *audit_recommendation_value_ = nullptr;
    QLabel *audit_page_label_ = nullptr;
    QLabel *vulnerability_status_value_ = nullptr;
    QLabel *vulnerability_inventory_value_ = nullptr;
    QLabel *vulnerability_cves_value_ = nullptr;
    QLabel *vulnerability_kev_value_ = nullptr;
    QLabel *vulnerability_priority_value_ = nullptr;
    QLabel *vulnerability_sources_value_ = nullptr;
    QTabWidget *vulnerability_tabs_ = nullptr;
    VulnerabilityTabState vulnerability_tab_states_[3];
    QHash<QString, QString> vulnerability_package_risk_;
    bool vulnerability_package_risk_loaded_ = false;
    QTableWidget *audit_table_ = nullptr;
    QTableWidget *audit_package_table_ = nullptr;
    QLabel *audit_package_title_ = nullptr;
    QLabel *audit_package_detail_ = nullptr;
    QPushButton *audit_prev_button_ = nullptr;
    QPushButton *audit_next_button_ = nullptr;
    size_t audit_offset_ = 0;
    size_t audit_total_ = 0;
    size_t audit_batch_start_ = 0;
    size_t audit_batch_next_ = 0;
    size_t audit_batch_end_ = 0;
    size_t audit_selected_offset_ = 0;
    QString audit_counts_label_;
    QString audit_category_filter_;
    QPushButton *lan_prev_ = nullptr;
    QPushButton *lan_next_ = nullptr;
    QPushButton *lan_refresh_ = nullptr;
    QLabel *lan_page_value_ = nullptr;
    QPushButton *lan_detail_prev_ = nullptr;
    QPushButton *lan_detail_next_ = nullptr;
    QTimer *refresh_timer_ = nullptr;
    QByteArray socket_buffer_;
    QByteArray lan_socket_buffer_;
    QByteArray lan_detail_socket_buffer_;
    QString selected_mac_;
    size_t lan_detail_offset_ = 0;
    size_t lan_detail_count_ = 0;
    bool lan_detail_received_ = false;
    size_t lan_offset_ = 0;
    size_t lan_matched_ = 0;
    bool status_received_ = false;
    bool lan_page_received_ = false;
    bool lan_page_loaded_ = false;
    bool lan_page_attempted_ = false;
};

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("AirBotz"));
    QApplication::setOrganizationName(QStringLiteral("AirBotz"));
    AirBotzWindow window;
    window.show();
    return app.exec();
}
