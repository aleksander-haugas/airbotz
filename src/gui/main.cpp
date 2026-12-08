#include <QApplication>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QMainWindow>
#include <QPushButton>
#include <QScrollArea>
#include <QStackedWidget>
#include <QStringList>
#include <QVBoxLayout>
#include <QWidget>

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
        auto *version = new QLabel(QStringLiteral("Interfaz inicial · Qt 6"), sidebar);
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
        auto *connection = new QLabel(QStringLiteral("DAEMON · SIN CONEXIÓN"), content);
        connection->setObjectName(QStringLiteral("connectionState"));
        top->addWidget(connection);
        content_layout->addLayout(top);
        auto *description = new QLabel(QStringLiteral("Panel de supervisión local. La consulta segura al daemon se integrará en la siguiente fase."), content);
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
        stack_->addWidget(make_placeholder(QStringLiteral("Alertas"), QStringLiteral("Los eventos recientes aparecerán aquí cuando se conecte la fuente de consulta de solo lectura."), QStringLiteral("No se muestran eventos simulados.")));
        stack_->addWidget(make_placeholder(QStringLiteral("Red"), QStringLiteral("Actividad de interfaces, observaciones ARP/IPv6 y patrones de escaneo."), QStringLiteral("Los dispositivos de la red se tratarán como no confiables por defecto; conocer una IP o MAC no la convierte en segura.")));
        stack_->addWidget(make_placeholder(QStringLiteral("Auditoría"), QStringLiteral("Resultados de controles del host, con estado, severidad, evidencia y recomendación."), QStringLiteral("La GUI solo presentará resultados. La ejecución de auditorías privilegiadas seguirá bajo control del daemon.")));
        stack_->addWidget(make_placeholder(QStringLiteral("Integridad"), QStringLiteral("Estado del baseline, última verificación y cambios detectados."), QStringLiteral("La actualización del baseline seguirá siendo una operación administrativa explícita.")));
        stack_->addWidget(make_placeholder(QStringLiteral("Configuración"), QStringLiteral("Vista de configuración efectiva y validación de parámetros."), QStringLiteral("Esta primera versión no modifica archivos, PF, servicios ni políticas.")));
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
    }
private:
    QWidget *make_panel(const QString &title, const QString &value, const QString &body) {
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
        grid->addWidget(make_panel(QStringLiteral("SERVICIO"), QStringLiteral("Sin consultar"), QStringLiteral("El estado real aparecerá al habilitar la API de lectura.")));
        grid->addWidget(make_panel(QStringLiteral("CAPTURA DE RED"), QStringLiteral("Sin consultar"), QStringLiteral("Interfaces y contadores BPF; sin inferir actividad.")));
        grid->addWidget(make_panel(QStringLiteral("PF"), QStringLiteral("Sin consultar"), QStringLiteral("Estado y resumen de reglas en modo observacional.")));
        layout->addLayout(grid);
        layout->addWidget(make_panel(QStringLiteral("ESTADO DE LA INTEGRACIÓN"), QStringLiteral("Conexión de solo lectura pendiente"), QStringLiteral("La interfaz gráfica todavía no consulta el socket administrativo. Se añadirá un canal independiente, con permisos y comandos estrictamente de lectura.")));
        layout->addWidget(make_panel(QStringLiteral("PRINCIPIOS DE SEGURIDAD"), QStringLiteral("GUI sin privilegios"), QStringLiteral("La ventana se ejecuta como usuario de escritorio. No cambia PF, no bloquea direcciones, no inicia ni detiene servicios y no escribe la configuración.")));
        layout->addStretch();
        return page;
    }
    QWidget *make_placeholder(const QString &title, const QString &description, const QString &boundary) {
        auto *page = new QWidget();
        auto *layout = new QVBoxLayout(page);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(14);
        layout->addWidget(make_panel(title.toUpper(), QStringLiteral("Pendiente de conexión"), description));
        layout->addWidget(make_panel(QStringLiteral("LÍMITE OPERATIVO"), QStringLiteral("Solo lectura"), boundary));
        layout->addStretch();
        return page;
    }
    QStackedWidget *stack_ = nullptr;
    QLabel *page_title_ = nullptr;
};
int main(int argc, char **argv) {
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("AirBotz"));
    QApplication::setOrganizationName(QStringLiteral("AirBotz"));
    AirBotzWindow window;
    window.show();
    return app.exec();
}
