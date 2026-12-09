#include <QApplication>
#include <QAction>
#include <QCloseEvent>
#include <QDateTime>
#include <QColor>
#include <QHeaderView>
#include <QFrame>
#include <QFontDatabase>
#include <QHash>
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

class AirBotzWindow final : public QMainWindow {
public:
    AirBotzWindow() {
        setWindowTitle(QStringLiteral("AirBotz"));
        resize(1180, 760);
        setMinimumSize(900, 600);
        auto *root = new QWidget(this);
        auto *layout = new QHBoxLayout(root);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(0);
        auto *sidebar = new QFrame(root);
        sidebar->setObjectName(QStringLiteral("sidebar"));
        sidebar->setFixedWidth(220);
        auto *side = new QVBoxLayout(sidebar);
        side->setContentsMargins(18, 24, 18, 18);
        side->setSpacing(8);
        auto *brand = new QLabel(QStringLiteral("AIRBOTZ"), sidebar);
        brand->setObjectName(QStringLiteral("brand"));
        side->addWidget(brand);
        auto *subtitle = new QLabel(QStringLiteral("HOST SECURITY"), sidebar);
        subtitle->setObjectName(QStringLiteral("muted"));
        side->addWidget(subtitle);
        side->addSpacing(28);
        stack_ = new QStackedWidget(root);
        const QStringList pages = {QStringLiteral("Resumen"), QStringLiteral("Alertas"), QStringLiteral("Red"), QStringLiteral("Auditoría"), QStringLiteral("Integridad"), QStringLiteral("Configuración")};
        for (int i = 0; i < pages.size(); ++i) {
            auto *button = new QPushButton(pages.at(i), sidebar);
            button->setObjectName(QStringLiteral("navButton"));
            button->setCheckable(true);
            side->addWidget(button);
            connect(button, &QPushButton::clicked, this, [this, i, pages, button]() {
                stack_->setCurrentIndex(i);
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
        content_layout->setContentsMargins(30, 24, 30, 28);
        content_layout->setSpacing(18);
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
        auto *description = new QLabel(QStringLiteral("Supervisión local mediante un canal IPC independiente y limitado a consultas de estado."), content);
        description->setObjectName(QStringLiteral("muted"));
        description->setWordWrap(true);
        content_layout->addWidget(description);
        auto *scroll = new QScrollArea(content);
        scroll->setWidgetResizable(true);
        scroll->setFrameShape(QFrame::NoFrame);
        auto *pages_widget = new QWidget(scroll);
        auto *pages_layout = new QVBoxLayout(pages_widget);
        pages_layout->setContentsMargins(0, 0, 4, 0);
        pages_layout->setSpacing(14);
        stack_->addWidget(make_overview());
        stack_->addWidget(make_alerts_page());
        stack_->addWidget(make_network_page());
        stack_->addWidget(make_audit_page());
        stack_->addWidget(make_placeholder(QStringLiteral("Integridad"), QStringLiteral("Estado del baseline, última verificación y cambios detectados."), QStringLiteral("La actualización del baseline seguirá siendo una operación administrativa explícita.")));
        stack_->addWidget(make_placeholder(QStringLiteral("Configuración"), QStringLiteral("Vista de configuración efectiva y validación de parámetros."), QStringLiteral("Esta interfaz no modifica archivos, PF, servicios ni políticas.")));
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
        box->setContentsMargins(16, 14, 16, 14);
        box->setSpacing(8);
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
        heading->setMinimumHeight(28);
        heading->setAlignment(Qt::AlignLeft | Qt::AlignVCenter);
        heading->setStyleSheet(QStringLiteral("background: transparent;"));
        headingRow->addWidget(icon);
        headingRow->addWidget(heading, 1);
        auto *main = new QLabel(value, panel);
        main->setStyleSheet(QStringLiteral("background: transparent;"));
        main->setObjectName(QStringLiteral("panelValue"));
        main->setWordWrap(true);
        main->setMinimumWidth(0);
        main->setMinimumHeight(28);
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
        box->addStretch();
        panel->setMinimumWidth(0);
        panel->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
        panel->setMinimumHeight(156);
        return panel;
    }
    QWidget *make_overview() {
        auto *page = new QWidget();
        auto *layout = new QVBoxLayout(page);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(14);
        auto *grid = new QHBoxLayout();
        grid->setSpacing(14);
        grid->addWidget(make_panel(QStringLiteral("SERVICIO"), QStringLiteral("Sin consultar"), QStringLiteral("Estado del proceso AirBotz."), &service_value_));
        grid->addWidget(make_panel(QStringLiteral("CAPTURA DE RED"), QStringLiteral("Sin consultar"), QStringLiteral("Estado BPF y paquetes observados."), &network_value_));
        grid->addWidget(make_panel(QStringLiteral("PF"), QStringLiteral("Sin consultar"), QStringLiteral("Estado observado del filtro."), &pf_value_));
        layout->addLayout(grid);
        layout->addWidget(make_panel(QStringLiteral("RESUMEN DE ACTIVIDAD"), QStringLiteral("Esperando estado"), QStringLiteral("Las métricas aparecerán cuando el daemon responda por el socket de solo lectura."), nullptr, &summary_body_));
        layout->addWidget(make_panel(QStringLiteral("LÍMITE DE SEGURIDAD"), QStringLiteral("GUI sin privilegios"), QStringLiteral("El socket acepta únicamente STATUS. No permite bloquear IP, modificar PF, iniciar auditorías ni cambiar configuración.")));
        layout->addStretch();
        return page;
    }
    QWidget *make_audit_page() {
        auto *page = new QWidget();
        auto *layout = new QVBoxLayout(page);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(14);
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
        summary->setSpacing(14);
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
        auto *areasTitle = new QLabel(QStringLiteral("Áreas de control"), page);
        areasTitle->setStyleSheet(QStringLiteral("color: #f8fafc; background: transparent; font-size: 16px; font-weight: 700;"));
        layout->addWidget(areasTitle);
        auto *areas = new QHBoxLayout();
        areas->setSpacing(14);
        areas->addWidget(make_panel(QStringLiteral("SYSTEM"), QStringLiteral("Sistema"), QStringLiteral("Kernel, arranque, almacenamiento, servicios, archivos críticos, paquetes y BSM.")));
        areas->addWidget(make_panel(QStringLiteral("ACCOUNTS"), QStringLiteral("Cuentas"), QStringLiteral("UID privilegiados, grupos, shells, metadatos y políticas de acceso.")));
        areas->addWidget(make_panel(QStringLiteral("SSH"), QStringLiteral("Acceso remoto"), QStringLiteral("OpenSSH, permisos, claves, algoritmos y PAM.")));
        areas->addWidget(make_panel(QStringLiteral("NETWORK"), QStringLiteral("Red y firewall"), QStringLiteral("Estado runtime de PF, reglas y tablas inventariadas en solo lectura.")));
        layout->addLayout(areas);
        auto *resultsTitle = new QLabel(QStringLiteral("Resultado del control"), page);
        resultsTitle->setStyleSheet(QStringLiteral("color: #f8fafc; background: transparent; font-size: 16px; font-weight: 700;"));
        layout->addWidget(resultsTitle);
        audit_table_ = new QTableWidget(page);
        audit_table_->setColumnCount(5);
        audit_table_->setHorizontalHeaderLabels({QStringLiteral("ID"), QStringLiteral("Área"), QStringLiteral("Estado"), QStringLiteral("Severidad"), QStringLiteral("Duración")});
        audit_table_->verticalHeader()->setVisible(false);
        audit_table_->horizontalHeader()->setStretchLastSection(true);
        audit_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
        audit_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
        audit_table_->setSelectionBehavior(QAbstractItemView::SelectRows);
        audit_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        audit_table_->setAlternatingRowColors(true);
        audit_table_->setMinimumHeight(260);
        audit_table_->setMaximumHeight(390);
        audit_table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
        audit_table_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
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
        layout->addWidget(make_panel(QStringLiteral("RECOMENDACIÓN"), QStringLiteral("—"), QStringLiteral("Acción recomendada por el control."), &audit_recommendation_value_));
        layout->addWidget(make_panel(QStringLiteral("EJECUCIÓN ADMINISTRATIVA"), QStringLiteral("CLI · sudo airbotz audit"), QStringLiteral("La GUI solo consulta el último informe; no inicia auditorías ni modifica controles.")));
        layout->addStretch();
        return page;
    }
    QWidget *make_placeholder(const QString &title, const QString &description, const QString &boundary) {
        auto *page = new QWidget();
        auto *layout = new QVBoxLayout(page);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(14);
        layout->addWidget(make_panel(title.toUpper(), QStringLiteral("Pendiente"), description));
        layout->addWidget(make_panel(QStringLiteral("LÍMITE OPERATIVO"), QStringLiteral("Solo lectura"), boundary));
        layout->addStretch();
        return page;
    }
    QWidget *make_alerts_page() {
        auto *page = new QWidget();
        auto *layout = new QVBoxLayout(page);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(14);
        auto *grid = new QHBoxLayout();
        grid->setSpacing(14);
        grid->addWidget(make_panel(QStringLiteral("FALLOS DE AUTENTICACIÓN SSH"), QStringLiteral("Sin consultar"), QStringLiteral("Contador acumulado del proceso."), &ssh_failures_value_));
        grid->addWidget(make_panel(QStringLiteral("HALLAZGOS DE FUERZA BRUTA"), QStringLiteral("Sin consultar"), QStringLiteral("Detecciones acumuladas."), &ssh_bruteforce_value_));
        grid->addWidget(make_panel(QStringLiteral("HALLAZGOS PASSWORD SPRAY"), QStringLiteral("Sin consultar"), QStringLiteral("Detecciones acumuladas."), &ssh_spray_value_));
        layout->addLayout(grid);
        layout->addWidget(make_panel(QStringLiteral("ORIGEN DE EVENTOS SSH"), QStringLiteral("Sin consultar"), QStringLiteral("Fuente de registros configurada."), &ssh_source_value_));
        auto *details = new QHBoxLayout();
        details->setSpacing(14);
        details->addWidget(make_panel(QStringLiteral("ENUMERACIÓN DE CUENTAS"), QStringLiteral("Sin consultar"), QStringLiteral("Hallazgos agregados de cuentas inválidas."), &ssh_invalid_accounts_value_));
        details->addWidget(make_panel(QStringLiteral("ÉXITO TRAS FALLOS"), QStringLiteral("Sin consultar"), QStringLiteral("Hallazgos de autenticación aceptada tras fallos correlacionados."), &ssh_success_after_failures_value_));
        details->addWidget(make_panel(QStringLiteral("VISIBILIDAD DEL DETECTOR"), QStringLiteral("Sin consultar"), QStringLiteral("Indica si hubo pérdida por capacidad del detector."), &ssh_detection_partial_value_));
        layout->addLayout(details);
        /* Se elimina la sección de límites de interpretación: la vista ya presenta los datos disponibles. */
        layout->addStretch();
        return page;
    }
    QWidget *make_network_page() {
        auto *page = new QWidget();
        auto *layout = new QVBoxLayout(page);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(14);

        auto *connectivityHeading = new QVBoxLayout();
        connectivityHeading->setSpacing(3);
        auto *connectivityTitle = new QLabel(QStringLiteral("Conectividad"), page);
        connectivityTitle->setStyleSheet(QStringLiteral("color: #f8fafc; background: transparent; font-size: 18px; font-weight: 700;"));
        auto *connectivitySubtitle = new QLabel(QStringLiteral("Contexto de la interfaz y estado de la observación pasiva."), page);
        connectivitySubtitle->setObjectName(QStringLiteral("muted"));
        connectivitySubtitle->setWordWrap(true);
        connectivityHeading->addWidget(connectivityTitle);
        connectivityHeading->addWidget(connectivitySubtitle);
        layout->addLayout(connectivityHeading);

        auto *grid = new QHBoxLayout();
        grid->setSpacing(14);
        grid->addWidget(make_panel(QStringLiteral("RED ASOCIADA"), QStringLiteral("Sin consultar"), QStringLiteral("SSID e interfaz observadora. El BSSID identifica el punto de acceso local."), &network_context_value_, &network_context_body_));
        grid->addWidget(make_panel(QStringLiteral("GATEWAY PREDETERMINADO"), QStringLiteral("Sin consultar"), QStringLiteral("IP y MAC leídas de la ruta por defecto y la caché ARP local; sin consultas a la red."), &arp_gateway_state_value_, &arp_gateway_body_));
        layout->addLayout(grid);

        auto *traffic = new QHBoxLayout();
        traffic->setSpacing(14);        traffic->addWidget(make_panel(QStringLiteral("PAQUETES OBSERVADOS"), QStringLiteral("Sin consultar"), QStringLiteral("Contador de paquetes vistos por la captura."), &network_packets_value_));
        traffic->addWidget(make_panel(QStringLiteral("DETECCIONES DE RED"), QStringLiteral("Sin consultar"), QStringLiteral("Hallazgos agregados de reconocimiento observacional."), &network_findings_value_));
        layout->addLayout(traffic);

        auto *presence = new QHBoxLayout();
        presence->setSpacing(14);
        presence->addWidget(make_panel(QStringLiteral("DISPOSITIVOS ONLINE"), QStringLiteral("Sin consultar"), QStringLiteral("MAC únicas observadas pasivamente durante los últimos 5 minutos."), &network_online_devices_value_));
        presence->addWidget(make_panel(QStringLiteral("DISPOSITIVOS OFFLINE"), QStringLiteral("Sin consultar"), QStringLiteral("MAC del inventario histórico sin observaciones durante los últimos 5 minutos."), &network_offline_devices_value_));
        layout->addLayout(presence);
        auto *details = new QHBoxLayout();
        details->setSpacing(14);
        details->addWidget(make_panel(QStringLiteral("OBSERVACIONES ARP DE AIRBOTZ"), QStringLiteral("Sin consultar"), QStringLiteral("Asociaciones IPv4→MAC aprendidas por AirBotz al observar paquetes ARP. No es el contenido de arp -an ni un recuento de todos los equipos conectados."), &network_arp_neighbors_value_));
        details->addWidget(make_panel(QStringLiteral("REGISTROS IP PERSISTENTES"), QStringLiteral("Sin consultar"), QStringLiteral("Asociaciones históricas IP/MAC guardadas en disco. Un mismo dispositivo puede tener varios registros IP."), &network_arp_inventory_value_));
        layout->addLayout(details);
        layout->addWidget(make_panel(QStringLiteral("DISPOSITIVOS DE ESTA LAN · AGRUPADOS POR MAC"), QStringLiteral("Sin consultar"), QStringLiteral("Inventario histórico pasivo agrupado por MAC. Incluye cambios de IP/red y reapariciones tras 5 minutos sin observaciones. ONLINE = observado en los últimos 5 minutos; OFFLINE = no observado recientemente."), &network_lan_devices_value_, &network_lan_devices_body_));
        lan_table_ = new QTableWidget(page);
        lan_table_->setColumnCount(11);
        lan_table_->setHorizontalHeaderLabels({
            QStringLiteral("MAC"), QStringLiteral("Estado"),
            QStringLiteral("Clasificación"), QStringLiteral("IP más reciente"),
            QStringLiteral("IPs distintas"), QStringLiteral("Redes"),
            QStringLiteral("Reapariciones"), QStringLiteral("Primera detección"),
            QStringLiteral("Última detección"), QStringLiteral("Observaciones"),
            QStringLiteral("Registros IP")});
        lan_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        lan_table_->setSelectionBehavior(QAbstractItemView::SelectRows);
        lan_table_->setSelectionMode(QAbstractItemView::SingleSelection);
        lan_table_->setAlternatingRowColors(true);
        lan_table_->setSortingEnabled(true);
        lan_table_->verticalHeader()->setVisible(false);
        lan_table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
        lan_table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
        lan_table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
        lan_table_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
        lan_table_->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
        lan_table_->horizontalHeader()->setSectionResizeMode(5, QHeaderView::ResizeToContents);
        for (int column = 6; column < 10; ++column)
            lan_table_->horizontalHeader()->setSectionResizeMode(column, QHeaderView::ResizeToContents);
        lan_table_->horizontalHeader()->setSectionResizeMode(10, QHeaderView::Stretch);
        lan_table_->setMinimumHeight(300);
        lan_table_->setStyleSheet(QStringLiteral(
            "QTableWidget { background: #101a2a; alternate-background-color: #17263a; "
            "gridline-color: #2b3a50; border: 1px solid #2b3a50; border-radius: 8px; }"
            "QHeaderView::section { background: #243247; color: #e2e8f0; "
            "padding: 8px; border: 0; border-right: 1px solid #34445b; }"
            "QTableWidget::item { padding: 6px; }"));
        layout->addWidget(lan_table_, 1);
        auto *lanControls = new QHBoxLayout();
        lan_prev_ = new QPushButton(QStringLiteral("Anterior"));
        lan_next_ = new QPushButton(QStringLiteral("Siguiente"));
        lan_page_value_ = new QLabel(QStringLiteral("Página —"));
        lan_refresh_ = new QPushButton(QStringLiteral("Actualizar"));
        lan_prev_->setEnabled(false);
        lan_next_->setEnabled(false);
        lanControls->addWidget(lan_prev_);
        lanControls->addWidget(lan_page_value_);
        lanControls->addWidget(lan_next_);
        lanControls->addWidget(lan_refresh_);
        lanControls->addStretch();
        connect(lan_refresh_, &QPushButton::clicked, this, [this]() {
            refresh_lan_page();
        });
        layout->addLayout(lanControls);
        layout->addWidget(make_panel(QStringLiteral("HISTORIAL DEL DISPOSITIVO SELECCIONADO"),
            QStringLiteral("Selecciona una MAC"), QStringLiteral("Consulta histórica de IP, red, interfaz y fechas. La selección solo consulta datos ya observados."), nullptr, &lan_detail_status_));
        lan_detail_table_ = new QTableWidget(page);
        lan_detail_table_->setColumnCount(10);
        lan_detail_table_->setHorizontalHeaderLabels({
            QStringLiteral("Interfaz"), QStringLiteral("IPv4"),
            QStringLiteral("Primera detección"), QStringLiteral("Última detección"),
            QStringLiteral("Observaciones"), QStringLiteral("SSID"),
            QStringLiteral("Red"), QStringLiteral("Prefijo"),
            QStringLiteral("Origen"), QStringLiteral("Reapariciones")});
        lan_detail_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        lan_detail_table_->setSelectionBehavior(QAbstractItemView::SelectRows);
        lan_detail_table_->setSelectionMode(QAbstractItemView::SingleSelection);
        lan_detail_table_->setAlternatingRowColors(true);
        lan_detail_table_->verticalHeader()->setVisible(false);
        lan_detail_table_->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        lan_detail_table_->horizontalHeader()->setStretchLastSection(true);
        lan_detail_table_->setMinimumHeight(190);
        lan_detail_table_->setStyleSheet(QStringLiteral(
            "QTableWidget { background: #101a2a; alternate-background-color: #17263a; "
            "gridline-color: #2b3a50; border: 1px solid #2b3a50; border-radius: 8px; }"
            "QHeaderView::section { background: #243247; color: #e2e8f0; "
            "padding: 8px; border: 0; border-right: 1px solid #34445b; }"
            "QTableWidget::item { padding: 6px; }"));
        layout->addWidget(lan_detail_table_);
        auto *detailControls = new QHBoxLayout();
        lan_detail_prev_ = new QPushButton(QStringLiteral("Historial anterior"));
        lan_detail_next_ = new QPushButton(QStringLiteral("Historial siguiente"));
        lan_detail_page_ = new QLabel(QStringLiteral("Registros —"));
        lan_detail_prev_->setEnabled(false);
        lan_detail_next_->setEnabled(false);
        detailControls->addWidget(lan_detail_prev_);
        detailControls->addWidget(lan_detail_page_);
        detailControls->addWidget(lan_detail_next_);
        detailControls->addStretch();
        layout->addLayout(detailControls);
        connect(lan_table_, &QTableWidget::itemSelectionChanged, this, [this]() {
            const int row = lan_table_->currentRow();
            if (row < 0 || !lan_table_->item(row, 0))
                return;
            const QString mac = lan_table_->item(row, 0)->text();
            if (mac == selected_mac_)
                return;
            selected_mac_ = mac;
            lan_detail_offset_ = 0;
            lan_detail_table_->setRowCount(0);
            lan_detail_status_->setText(QStringLiteral("Consultando historial de %1…").arg(selected_mac_));
            refresh_lan_device();
        });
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
        connect(lan_prev_, &QPushButton::clicked, this, [this]() {
            if (lan_offset_ >= 25) { lan_offset_ -= 25; refresh_lan_page(); }
        });
        connect(lan_next_, &QPushButton::clicked, this, [this]() {
            if (lan_offset_ + 25 < lan_matched_) { lan_offset_ += 25; refresh_lan_page(); }
        });
        auto *health = new QHBoxLayout();
        health->setSpacing(14);
        health->addWidget(make_panel(QStringLiteral("ESCANEOS UDP IPv6"), QStringLiteral("Sin consultar"), QStringLiteral("Cruces de umbral detectados."), &network_ipv6_udp_alerts_value_));
        health->addWidget(make_panel(QStringLiteral("CAMPAÑAS UDP IPv6 ACTIVAS"), QStringLiteral("Sin consultar"), QStringLiteral("Campañas retenidas dentro de la ventana."), &network_ipv6_udp_active_value_));
        layout->addLayout(health);
        auto *capture_health = new QHBoxLayout();
        capture_health->setSpacing(14);
        capture_health->addWidget(make_panel(QStringLiteral("DESCARTES DEL KERNEL"), QStringLiteral("Sin consultar"), QStringLiteral("Contador BPF del kernel, si está disponible."), &network_kernel_dropped_value_));
        capture_health->addWidget(make_panel(QStringLiteral("PAQUETES TRUNCADOS"), QStringLiteral("Sin consultar"), QStringLiteral("Paquetes cuyo tamaño capturado fue menor que el tamaño en cable."), &network_truncated_value_));
        capture_health->addWidget(make_panel(QStringLiteral("ERRORES DE LECTURA"), QStringLiteral("Sin consultar"), QStringLiteral("Errores observados al leer interfaces."), &network_read_errors_value_));
        layout->addLayout(capture_health);
        layout->addWidget(make_panel(QStringLiteral("LÍMITE DE INTERPRETACIÓN"), QStringLiteral("Observación, no confianza"), QStringLiteral("Los hallazgos son indicadores de actividad; no prueban por sí solos que un dispositivo sea malicioso. La detección de red no aplica bloqueos PF. Los contadores de descarte del kernel pueden no estar disponibles en todas las interfaces.")));
        layout->addStretch();
        return page;
    }
    void request_audit_batch() {
        audit_batch_start_ = audit_offset_;
        audit_batch_next_ = audit_offset_;
        audit_batch_end_ = audit_offset_ + 8;
        audit_table_->setRowCount(0);
        audit_summary_value_->setText(QStringLiteral("Selecciona un control para consultar su detalle."));
        audit_evidence_value_->setText(QStringLiteral("—"));
        audit_recommendation_value_->setText(QStringLiteral("—"));
        audit_page_label_->setText(QStringLiteral("Consultando controles…"));
        request_audit_batch_item();
    }
    void request_audit_batch_item() {
        if (audit_batch_next_ >= audit_batch_end_) {
            audit_page_label_->setText(audit_total_ == 0 ? QStringLiteral("Sin resultados") :
                QStringLiteral("Controles %1–%2 de %3 · %4")
                    .arg(audit_batch_start_ + 1)
                    .arg(audit_batch_start_ + static_cast<size_t>(audit_table_->rowCount()))
                    .arg(audit_total_)
                    .arg(audit_counts_label_));
            audit_prev_button_->setEnabled(audit_batch_start_ > 0);
            audit_next_button_->setEnabled(audit_batch_start_ + 8 < audit_total_);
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
            if (buffer.size() > 8192) {
                audit_page_label_->setText(QStringLiteral("Respuesta demasiado grande"));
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
                    auditSocket->disconnectFromServer(); auditSocket->deleteLater();
                    request_audit_batch_item();
                    return;
                }
                audit_page_label_->setText(QStringLiteral("No se pudo cargar el control %1").arg(requested + 1));
                auditSocket->disconnectFromServer(); auditSocket->deleteLater(); return;
            }
            const QHash<QString, QString> item = values;
            const int row = audit_table_->rowCount();
            audit_table_->insertRow(row);
            const QStringList cells = {
                item.value(QStringLiteral("check"), QStringLiteral("—")),
                item.value(QStringLiteral("category"), QStringLiteral("—")),
                item.value(QStringLiteral("status"), QStringLiteral("INFO")).toUpper(),
                item.value(QStringLiteral("severity"), QStringLiteral("INFO")).toUpper(),
                item.value(QStringLiteral("duration_ms"), QStringLiteral("—")) + QStringLiteral(" ms")
            };
            for (int column = 0; column < cells.size(); ++column) {
                auto *cell = new QTableWidgetItem(cells.at(column));
                if (column == 0) cell->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                if (column == 2 || column == 3) {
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
            audit_batch_next_ = requested + 1;
            auditSocket->disconnectFromServer(); auditSocket->deleteLater();
            request_audit_batch_item();
        });
        connect(auditSocket, &QLocalSocket::errorOccurred, this,
                [auditSocket, this](QLocalSocket::LocalSocketError) {
            audit_page_label_->setText(QStringLiteral("Error al consultar los controles de auditoría."));
            auditSocket->deleteLater();
        });
        auditSocket->connectToServer(path, QIODevice::ReadWrite);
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
            if (buffer.size() > 8192) {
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
            const QHash<QString, QString> item = values;
            const QString status = item.value(QStringLiteral("status"), QStringLiteral("INFO"));
            const QString severity = item.value(QStringLiteral("severity"), QStringLiteral("INFO"));
            audit_result_value_->setText(status.toUpper() + QStringLiteral(" · ") + severity.toUpper());
            audit_summary_value_->setText(item.value(QStringLiteral("summary"), QStringLiteral("—")).replace(QLatin1Char('_'), QLatin1Char(' ')));
            audit_evidence_value_->setText(item.value(QStringLiteral("evidence"), QStringLiteral("—")).replace(QLatin1Char('_'), QLatin1Char(' ')));
            audit_recommendation_value_->setText(item.value(QStringLiteral("recommendation"), QStringLiteral("—")).replace(QLatin1Char('_'), QLatin1Char(' ')));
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
            "Página %1 · %2 MAC mostradas · fechas en hora local")
            .arg(QString::number((lan_offset_ / 25) + 1),
                 QString::number(rows_count(records))));
        lan_table_->setSortingEnabled(false);
        lan_table_->setRowCount(0);
        const QString recordsForTable = values.value(QStringLiteral("lan_records"));
        if (!recordsForTable.isEmpty()) {
            const QStringList rows = recordsForTable.split(QLatin1Char(';'), Qt::SkipEmptyParts);
            for (const QString &row : rows) {
                const QStringList columns = row.split(QLatin1Char('@'));
                if (columns.size() != 11) continue;
                bool firstOk = false, lastOk = false, observationsOk = false;
                bool addressCountOk = false;
                bool ipCountOk = false, networkCountOk = false, reappearancesOk = false;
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
                const QString firstText = QDateTime::fromSecsSinceEpoch(
                    static_cast<qint64>(first)).toLocalTime().toString(
                        QStringLiteral("yyyy-MM-dd HH:mm:ss"));
                const QString lastText = QDateTime::fromSecsSinceEpoch(
                    static_cast<qint64>(last)).toLocalTime().toString(
                        QStringLiteral("yyyy-MM-dd HH:mm:ss"));
                const int rowIndex = lan_table_->rowCount();
                lan_table_->insertRow(rowIndex);
                const QStringList cells = {
                    columns.at(0), columns.at(6), columns.at(10), columns.at(1),
                    QString::number(ipCount), QString::number(networkCount),
                    QString::number(reappearances), firstText, lastText,
                    QString::number(observations), QString::number(addressCount)};
                for (int column = 0; column < cells.size(); ++column) {
                    auto *item = new QTableWidgetItem(cells.at(column));
                    if (column == 1) {
                        item->setTextAlignment(Qt::AlignCenter);
                        if (columns.at(6) == QStringLiteral("ONLINE"))
                            item->setForeground(QColor(QStringLiteral("#4ade80")));
                        else
                            item->setForeground(QColor(QStringLiteral("#fbbf24")));
                    }
                    if (column == 0 || column == 3)
                        item->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                    if (column >= 4 && column != 7 && column != 8)
                        item->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
                    lan_table_->setItem(rowIndex, column, item);
                }
            }
        }
        lan_table_->setSortingEnabled(true);
        if (lan_table_->rowCount() == 0)
            network_lan_devices_body_->setText(QStringLiteral("No hay dispositivos en esta página del historial."));
        const size_t pageRows = rows_count(records);
        lan_page_value_->setText(QStringLiteral("%1–%2 de %3 MAC")
            .arg(QString::number(lan_matched_ == 0 ? 0 : lan_offset_ + 1),
                 QString::number(lan_offset_ + pageRows),
                 QString::number(lan_matched_)));
        lan_prev_->setEnabled(lan_offset_ > 0);
        lan_next_->setEnabled(lan_offset_ + 25 < lan_matched_);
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
    QTableWidget *audit_table_ = nullptr;
    QPushButton *audit_prev_button_ = nullptr;
    QPushButton *audit_next_button_ = nullptr;
    size_t audit_offset_ = 0;
    size_t audit_total_ = 0;
    size_t audit_batch_start_ = 0;
    size_t audit_batch_next_ = 0;
    size_t audit_batch_end_ = 0;
    size_t audit_selected_offset_ = 0;
    QString audit_counts_label_;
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