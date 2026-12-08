#include <QApplication>
#include <QFrame>
#include <QHash>
#include <QHBoxLayout>
#include <QLabel>
#include <QLocalSocket>
#include <QMainWindow>
#include <QPushButton>
#include <QScrollArea>
#include <QStackedWidget>
#include <QStringList>
#include <QTimer>
#include <QVBoxLayout>
#include <QWidget>

#include <unistd.h>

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
        connection_state_ = new QLabel(QStringLiteral("DAEMON · SIN CONEXIÓN"), content);
        connection_state_->setObjectName(QStringLiteral("connectionState"));
        top->addWidget(connection_state_);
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
        stack_->addWidget(make_placeholder(QStringLiteral("Alertas"), QStringLiteral("Los eventos recientes se incorporarán en una fase posterior mediante una consulta específica de solo lectura."), QStringLiteral("No se muestran eventos simulados.")));
        stack_->addWidget(make_placeholder(QStringLiteral("Red"), QStringLiteral("Actividad de interfaces, observaciones ARP/IPv6 y patrones de escaneo."), QStringLiteral("Los dispositivos de la red se tratarán como no confiables por defecto; conocer una IP o MAC no la convierte en segura.")));
        stack_->addWidget(make_placeholder(QStringLiteral("Auditoría"), QStringLiteral("Resultados de controles del host, con estado, severidad, evidencia y recomendación."), QStringLiteral("La ejecución de auditorías privilegiadas no está disponible por el canal gráfico.")));
        stack_->addWidget(make_placeholder(QStringLiteral("Integridad"), QStringLiteral("Estado del baseline, última verificación y cambios detectados."), QStringLiteral("La actualización del baseline seguirá siendo una operación administrativa explícita.")));
        stack_->addWidget(make_placeholder(QStringLiteral("Configuración"), QStringLiteral("Vista de configuración efectiva y validación de parámetros."), QStringLiteral("Esta interfaz no modifica archivos, PF, servicios ni políticas.")));
        pages_layout->addWidget(stack_);
        scroll->setWidget(pages_widget);
        content_layout->addWidget(scroll, 1);
        layout->addWidget(sidebar);
        layout->addWidget(content, 1);
        setCentralWidget(root);
        setStyleSheet(QStringLiteral(R"(
            QMainWindow, QWidget { background: #111827; color: #e5e7eb; font-family: sans-serif; font-size: 14px; }
            #sidebar { background: #0b1220; border-right: 1px solid #263244; }
            #brand { color: #f8fafc; font-size: 22px; font-weight: 800; letter-spacing: 3px; }
            #muted { color: #94a3b8; }
            #pageTitle { color: #f8fafc; font-size: 27px; font-weight: 700; }
            #connectionState { color: #fbbf24; background: #33270f; border: 1px solid #72551b; border-radius: 12px; padding: 8px 12px; font-size: 11px; font-weight: 700; }
            QPushButton#navButton { text-align: left; color: #cbd5e1; background: transparent; border: 0; border-radius: 7px; padding: 11px 12px; }
            QPushButton#navButton:hover { background: #1e293b; }
            QPushButton#navButton:checked { color: #ffffff; background: #1d4ed8; font-weight: 700; }
            QFrame#panel { background: #172234; border: 1px solid #2b3a50; border-radius: 10px; }
            QLabel#panelTitle { color: #94a3b8; font-size: 12px; font-weight: 700; }
            QLabel#panelValue { color: #f8fafc; font-size: 19px; font-weight: 700; }
            QLabel#panelBody { color: #cbd5e1; }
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
        refresh_timer_->start();
        refresh_status();
    }

private:
    QWidget *make_panel(const QString &title, const QString &value,
                        const QString &body, QLabel **value_out = nullptr,
                        QLabel **body_out = nullptr) {
        auto *panel = new QFrame();
        panel->setObjectName(QStringLiteral("panel"));
        auto *box = new QVBoxLayout(panel);
        box->setContentsMargins(18, 16, 18, 16);
        box->setSpacing(9);
        auto *heading = new QLabel(title, panel);
        heading->setObjectName(QStringLiteral("panelTitle"));
        auto *main = new QLabel(value, panel);
        main->setObjectName(QStringLiteral("panelValue"));
        main->setWordWrap(true);
        auto *detail = new QLabel(body, panel);
        detail->setObjectName(QStringLiteral("panelBody"));
        detail->setWordWrap(true);
        if (value_out) *value_out = main;
        if (body_out) *body_out = detail;
        box->addWidget(heading);
        box->addWidget(main);
        box->addWidget(detail);
        box->addStretch();
        panel->setMinimumHeight(142);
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
    void refresh_status() {
        const QString path = QStringLiteral("/var/run/airbotz-readonly-%1.sock")
            .arg(static_cast<qulonglong>(getuid()));
        if (socket_->state() != QLocalSocket::UnconnectedState)
            socket_->abort();
        socket_buffer_.clear();
        status_received_ = false;
        socket_->connectToServer(path, QIODevice::ReadWrite);
    }
    void mark_disconnected() {
        connection_state_->setText(QStringLiteral("DAEMON · SIN CONEXIÓN"));
        service_value_->setText(QStringLiteral("Sin conexión"));
        network_value_->setText(QStringLiteral("—"));
        pf_value_->setText(QStringLiteral("—"));
        summary_body_->setText(QStringLiteral("No se ha podido consultar el socket de solo lectura. Comprueba que readonly_socket_uid coincide con tu UID y que el daemon está ejecutándose."));
        status_received_ = false;
    }
    void apply_status(const QByteArray &line) {
        const QString text = QString::fromUtf8(line);
        const QStringList fields = text.split(QLatin1Char(' '), Qt::SkipEmptyParts);
        if (fields.size() < 2 || fields.at(0) != QStringLiteral("OK") ||
            !fields.at(1).startsWith(QStringLiteral("schema="))) {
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
        connection_state_->setText(QStringLiteral("DAEMON · CONECTADO"));
        service_value_->setText(QStringLiteral("Activo"));
        network_value_->setText(values.value(QStringLiteral("network_capture"),
                                              QStringLiteral("Desconocido")));
        pf_value_->setText(values.value(QStringLiteral("pf"),
                                         QStringLiteral("Desconocido")));
        summary_body_->setText(
            QStringLiteral("Paquetes: %1   ·   Hallazgos de red: %2   ·   Fallos SSH: %3   ·   Fuerza bruta: %4   ·   Vecinos ARP: %5   ·   Bloqueo SSH: %6")
            .arg(values.value(QStringLiteral("network_packets"), QStringLiteral("—")),
                 values.value(QStringLiteral("network_scan_findings"), QStringLiteral("—")),
                 values.value(QStringLiteral("ssh_auth_failures"), QStringLiteral("—")),
                 values.value(QStringLiteral("ssh_bruteforce_findings"), QStringLiteral("—")),
                 values.value(QStringLiteral("network_arp_neighbor_count"), QStringLiteral("—")),
                 values.value(QStringLiteral("ssh_auto_blocking"), QStringLiteral("—"))));
        status_received_ = true;
    }

    QStackedWidget *stack_ = nullptr;
    QLabel *page_title_ = nullptr;
    QLabel *connection_state_ = nullptr;
    QLabel *service_value_ = nullptr;
    QLabel *network_value_ = nullptr;
    QLabel *pf_value_ = nullptr;
    QLabel *summary_body_ = nullptr;
    QLocalSocket *socket_ = nullptr;
    QTimer *refresh_timer_ = nullptr;
    QByteArray socket_buffer_;
    bool status_received_ = false;
};

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("AirBotz"));
    QApplication::setOrganizationName(QStringLiteral("AirBotz"));
    AirBotzWindow window;
    window.show();
    return app.exec();
}
