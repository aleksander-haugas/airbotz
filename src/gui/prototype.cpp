#include <QApplication>
#include <QMainWindow>
#include <QWidget>
#include <QFrame>
#include <QLabel>
#include <QPushButton>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGridLayout>
#include <QStackedWidget>
#include <QTableWidget>
#include <QHeaderView>
#include <QPainter>
#include <QPaintEvent>
#include <QLineEdit>
#include <QComboBox>
#include <QDateTime>
#include <QScrollArea>
#include <QSizePolicy>
#include <QFont>
#include <QColor>
#include <QStringList>

class MiniChart final : public QWidget {
public:
    explicit MiniChart(QWidget *parent = nullptr) : QWidget(parent) {
        setMinimumHeight(190);
        setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    }
protected:
    void paintEvent(QPaintEvent *) override {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing);
        const int left = 34, right = width() - 12, top = 14, bottom = height() - 28;
        p.setPen(QPen(QColor("#e8edf4"), 1));
        for (int i = 0; i < 4; ++i) {
            int y = top + (bottom - top) * i / 3;
            p.drawLine(left, y, right, y);
        }
        const int vals[] = {42, 58, 46, 74, 62, 88, 54, 68, 48, 82, 59, 72};
        const int n = 12;
        const double step = double(right - left) / n;
        for (int i = 0; i < n; ++i) {
            int h = (bottom - top - 8) * vals[i] / 100;
            QRectF r(left + i * step + step * .22, bottom - h, step * .56, h);
            p.setPen(Qt::NoPen);
            p.setBrush(i == 9 ? QColor("#2563eb") : QColor("#bfdbfe"));
            p.drawRoundedRect(r, 4, 4);
        }
        p.setPen(QColor("#8491a5"));
        QFont f = p.font(); f.setPixelSize(10); p.setFont(f);
        const QString labels[] = {"08:00","09:00","10:00","11:00","12:00","13:00"};
        for (int i = 0; i < 6; ++i)
            p.drawText(QRectF(left + i * (right-left) / 5.0 - 20, bottom + 7, 42, 16), Qt::AlignCenter, labels[i]);
    }
};

static QLabel *label(const QString &s, const QString &style = QString()) {
    auto *w = new QLabel(s);
    if (!style.isEmpty()) w->setStyleSheet(style);
    return w;
}
static QFrame *panel() {
    auto *f = new QFrame;
    f->setObjectName("panel");
    f->setFrameShape(QFrame::NoFrame);
    return f;
}
static QPushButton *navButton(const QString &text, bool active = false) {
    auto *b = new QPushButton(text);
    b->setCheckable(true);
    b->setChecked(active);
    b->setCursor(Qt::PointingHandCursor);
    b->setProperty("nav", true);
    return b;
}
static QWidget *statCard(const QString &name, const QString &value, const QString &hint, const QString &accent) {
    auto *f = panel();
    auto *l = new QVBoxLayout(f);
    l->setContentsMargins(18, 15, 18, 14);
    l->setSpacing(7);
    auto *top = new QHBoxLayout;
    top->addWidget(label(name, "color:#68758a;font-size:12px;font-weight:600;"));
    top->addStretch();
    auto *dot = label("●", QString("color:%1;font-size:12px;").arg(accent));
    top->addWidget(dot);
    l->addLayout(top);
    l->addWidget(label(value, "color:#172338;font-size:27px;font-weight:700;"));
    l->addWidget(label(hint, "color:#8491a5;font-size:11px;"));
    return f;
}

class Prototype final : public QMainWindow {
    QStackedWidget *pages{};
    QList<QPushButton*> nav;
    QLabel *pageTitle{};
    QWidget *dashboardPage() {
        auto *page = new QWidget;
        auto *v = new QVBoxLayout(page);
        v->setContentsMargins(0,0,0,0); v->setSpacing(16);
        auto *stats = new QGridLayout; stats->setSpacing(12);
        stats->addWidget(statCard("DISPOSITIVOS OBSERVADOS", "24", "+3 en las últimas 24 h", "#16a34a"),0,0);
        stats->addWidget(statCard("EVENTOS DE RED", "1.284", "−8% frente a ayer", "#2563eb"),0,1);
        stats->addWidget(statCard("HALLAZGOS DE AUDITORÍA", "6", "2 requieren revisión", "#d97706"),0,2);
        stats->addWidget(statCard("CVEs AFECTADAS", "18", "3 con prioridad alta", "#dc2626"),0,3);
        v->addLayout(stats);

        auto *mid = new QHBoxLayout; mid->setSpacing(12);
        auto *traffic = panel(); traffic->setMinimumWidth(420);
        auto *tv = new QVBoxLayout(traffic); tv->setContentsMargins(18,16,18,12); tv->setSpacing(7);
        auto *th = new QHBoxLayout;
        th->addWidget(label("Actividad de red", "font-size:15px;font-weight:700;color:#172338;"));
        th->addStretch(); th->addWidget(label("Últimas 6 horas  ▾", "font-size:11px;color:#718096;"));
        tv->addLayout(th);
        tv->addWidget(label("Paquetes observados por intervalo · datos simulados", "font-size:11px;color:#8793a5;"));
        tv->addWidget(new MiniChart);
        auto *health = panel(); health->setMinimumWidth(250);
        auto *hv = new QVBoxLayout(health); hv->setContentsMargins(18,16,18,16); hv->setSpacing(12);
        hv->addWidget(label("Estado del sistema", "font-size:15px;font-weight:700;color:#172338;"));
        auto addHealth = [&](const QString &a, const QString &b, const QString &c) {
            auto *r = new QHBoxLayout;
            r->addWidget(label(a, "font-size:12px;color:#536176;")); r->addStretch();
            r->addWidget(label(b, QString("font-size:11px;font-weight:700;color:%1;").arg(c)));
            hv->addLayout(r);
        };
        addHealth("Captura pasiva","ACTIVA","#15803d");
        addHealth("Daemon","EN LÍNEA","#15803d");
        addHealth("Auditoría","COMPLETADA","#2563eb");
        addHealth("VuXML local","ACTUALIZADO","#15803d");
        addHealth("CISA KEV","DISPONIBLE","#15803d");
        addHealth("EPSS","DISPONIBLE","#15803d");
        hv->addStretch();
        auto *notice = label("●  Sin acciones automáticas", "background:#eff6ff;color:#1d4ed8;padding:10px;border-radius:7px;font-size:11px;font-weight:600;");
        hv->addWidget(notice);
        mid->addWidget(traffic, 3); mid->addWidget(health, 2);
        v->addLayout(mid);

        auto *bottom = new QHBoxLayout; bottom->setSpacing(12);
        auto *events = panel(); auto *ev = new QVBoxLayout(events); ev->setContentsMargins(18,15,18,14); ev->setSpacing(8);
        auto *eh = new QHBoxLayout; eh->addWidget(label("Eventos recientes", "font-size:15px;font-weight:700;color:#172338;")); eh->addStretch(); eh->addWidget(label("Ver todos  →", "font-size:11px;color:#2563eb;font-weight:600;")); ev->addLayout(eh);
        auto *table = new QTableWidget(4,4);
        table->setHorizontalHeaderLabels({"HORA","TIPO","ORIGEN","ESTADO"});
        table->verticalHeader()->hide(); table->setShowGrid(false); table->setAlternatingRowColors(false);
        table->setSelectionMode(QAbstractItemView::NoSelection); table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        table->setFixedHeight(172);
        const QString rows[4][4] = {
            {"13:42:08","Nuevo dispositivo","192.0.2.44","Observado"},
            {"13:37:51","Patrón de sondeo","198.51.100.23","Informativo"},
            {"13:21:16","Auditoría completada","localhost","Correcto"},
            {"12:58:02","CVE prioritaria","Inventario local","Revisión"}
        };
        for(int r=0;r<4;r++) for(int c=0;c<4;c++) {
            auto *it = new QTableWidgetItem(rows[r][c]); it->setForeground(QColor("#536176")); table->setItem(r,c,it);
        }
        ev->addWidget(table); bottom->addWidget(events, 3);
        auto *quick = panel(); auto *qv = new QVBoxLayout(quick); qv->setContentsMargins(18,15,18,14); qv->setSpacing(10);
        qv->addWidget(label("Accesos rápidos", "font-size:15px;font-weight:700;color:#172338;"));
        for (const QString &s : {"Abrir inventario de red  →","Consultar auditoría  →","Ver vulnerabilidades  →"}) {
            auto *b = new QPushButton(s); b->setObjectName("quick"); b->setCursor(Qt::PointingHandCursor); qv->addWidget(b);
        }
        qv->addStretch(); bottom->addWidget(quick, 2); v->addLayout(bottom);
        return page;
    }
    QWidget *dataPage(const QString &title, const QString &subtitle, const QStringList &headers, const QList<QStringList> &rows) {
        auto *page = new QWidget; auto *v = new QVBoxLayout(page);
        v->setContentsMargins(0,0,0,0); v->setSpacing(14);
        auto *intro = panel(); auto *iv = new QVBoxLayout(intro); iv->setContentsMargins(18,16,18,16); iv->setSpacing(5);
        iv->addWidget(label(title, "font-size:17px;font-weight:700;color:#172338;"));
        iv->addWidget(label(subtitle, "font-size:12px;color:#8491a5;"));
        v->addWidget(intro);
        auto *tools = new QHBoxLayout;
        auto *search = new QLineEdit; search->setPlaceholderText("Buscar en los datos simulados…"); search->setMaximumWidth(360);
        auto *filter = new QComboBox; filter->addItems({"Todos los estados","Activos","En revisión","Informativos"}); filter->setMaximumWidth(190);
        tools->addWidget(search); tools->addWidget(filter); tools->addStretch();
        tools->addWidget(label(QString("%1 registros de ejemplo").arg(rows.size()), "font-size:11px;color:#8491a5;"));
        v->addLayout(tools);
        auto *box = panel(); auto *bv = new QVBoxLayout(box); bv->setContentsMargins(12,12,12,12);
        auto *table = new QTableWidget(rows.size(), headers.size());
        table->setHorizontalHeaderLabels(headers); table->verticalHeader()->hide(); table->setShowGrid(false);
        table->setSelectionBehavior(QAbstractItemView::SelectRows); table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        table->verticalHeader()->setDefaultSectionSize(42);
        for(int r=0;r<rows.size();r++) for(int c=0;c<headers.size() && c<rows[r].size();c++) {
            auto *it = new QTableWidgetItem(rows[r][c]); it->setForeground(QColor("#536176")); table->setItem(r,c,it);
        }
        bv->addWidget(table); v->addWidget(box); v->addStretch();
        QObject::connect(search, &QLineEdit::textChanged, table, [table](const QString &s) {
            for(int r=0;r<table->rowCount();r++) {
                bool found = s.isEmpty();
                for(int c=0;c<table->columnCount();c++) if(table->item(r,c) && table->item(r,c)->text().contains(s,Qt::CaseInsensitive)) found=true;
                table->setRowHidden(r,!found);
            }
        });
        return page;
    }
public:
    Prototype() {
        setWindowTitle("AirBotz · UI Lab");
        resize(1440, 900); setMinimumSize(1100, 720);
        auto *root = new QWidget; auto *outer = new QHBoxLayout(root); outer->setContentsMargins(0,0,0,0); outer->setSpacing(0);
        auto *side = new QFrame; side->setObjectName("sidebar"); side->setFixedWidth(224);
        auto *sv = new QVBoxLayout(side); sv->setContentsMargins(18,22,18,18); sv->setSpacing(7);
        auto *brand = new QHBoxLayout;
        auto *mark = label("A", "background:#2563eb;color:white;font-size:19px;font-weight:800;border-radius:9px;padding:8px 12px;");
        brand->addWidget(mark); auto *bn = new QVBoxLayout; bn->setSpacing(0);
        bn->addWidget(label("AIRBOTZ", "color:#f8fafc;font-size:15px;font-weight:800;letter-spacing:1px;"));
        bn->addWidget(label("SECURITY CONSOLE", "color:#8190a7;font-size:9px;font-weight:600;letter-spacing:1px;"));
        brand->addLayout(bn); brand->addStretch(); sv->addLayout(brand); sv->addSpacing(26);
        sv->addWidget(label("PLATAFORMA", "color:#728198;font-size:9px;font-weight:700;letter-spacing:1.5px;padding:0 8px 5px;"));
        const QString names[] = {"◫   Resumen","⌁   Red","▤   Auditoría","⬡   Vulnerabilidades","◈   Integridad"};
        for(int i=0;i<5;i++) { auto *b=navButton(names[i],i==0); nav.append(b); sv->addWidget(b); }
        sv->addStretch();
        sv->addWidget(label("ENTORNO DE PRUEBA", "color:#8ea0b8;font-size:9px;font-weight:700;letter-spacing:1px;padding:0 8px;"));
        sv->addWidget(label("●  Datos ficticios\n   Sin conexión al daemon", "color:#a9b8cb;font-size:10px;line-height:1.5;background:#1e293b;border-radius:8px;padding:11px;"));
        auto *right = new QWidget; right->setObjectName("workspace"); auto *rv = new QVBoxLayout(right); rv->setContentsMargins(26,20,26,22); rv->setSpacing(16);
        auto *top = new QHBoxLayout;
        auto *titles = new QVBoxLayout; titles->setSpacing(2);
        pageTitle = label("Resumen general", "font-size:22px;font-weight:750;color:#172338;");
        titles->addWidget(pageTitle); titles->addWidget(label("Visión general del entorno monitorizado", "font-size:11px;color:#8793a5;"));
        top->addLayout(titles); top->addStretch();
        auto *demo = label("DEMO · DATOS SIMULADOS", "background:#eff6ff;color:#1d4ed8;border:1px solid #dbeafe;border-radius:6px;padding:7px 10px;font-size:10px;font-weight:700;");
        top->addWidget(demo); top->addSpacing(12);
        top->addWidget(label("●  SISTEMA DE EJEMPLO", "color:#15803d;font-size:10px;font-weight:700;"));
        rv->addLayout(top);
        auto *line = new QFrame; line->setFixedHeight(1); line->setStyleSheet("background:#e5eaf1;border:0;"); rv->addWidget(line);
        pages = new QStackedWidget; pages->setObjectName("pages");
        pages->addWidget(dashboardPage());
        pages->addWidget(dataPage("Inventario de red","Dispositivos ficticios detectados mediante observación pasiva.",{"IP","MAC","NOMBRE","INTERFAZ","ESTADO"},{
            {"192.0.2.10","02:00:00:00:00:10","workstation-demo","em0","Online"},
            {"192.0.2.21","02:00:00:00:00:21","nas-lab","em0","Online"},
            {"192.0.2.44","02:00:00:00:00:44","unknown-device","wlan0","Nuevo"},
            {"198.51.100.8","02:00:00:00:00:08","gateway-test","em0","Online"},
            {"203.0.113.17","02:00:00:00:00:17","printer-demo","wlan0","Offline"}}));
        pages->addWidget(dataPage("Auditoría del sistema","Controles de configuración de ejemplo; no se ejecuta ninguna comprobación real.",{"ID","CONTROL","ÁREA","RESULTADO","SEVERIDAD"},{
            {"SYS-SSH-001","Configuración SSH segura","SSH","Correcto","Info"},
            {"SYS-PF-002","Reglas de firewall","Red","Revisar","Media"},
            {"SYS-FS-004","Permisos de directorios","Sistema","Correcto","Info"},
            {"SYS-AUTH-003","Política de autenticación","Cuentas","Revisar","Baja"},
            {"SYS-LOG-001","Registro de eventos","Sistema","Correcto","Info"}}));
        pages->addWidget(dataPage("Inteligencia de vulnerabilidades","Correlación inventada de paquetes, VuXML, KEV y EPSS.",{"CVE","PAQUETE","VERSIÓN","KEV","EPSS","PRIORIDAD"},{
            {"CVE-2026-10001","browser-demo","12.4.1","Sí","0.97","Conocida"},
            {"CVE-2026-10002","libcrypto-demo","3.2.0","No","0.08","Moderada"},
            {"CVE-2026-10003","qt-demo","6.8.2","No","0.004","Baja"},
            {"CVE-2026-10004","kernel-demo","15.0","No","—","Sin puntuación"}}));
        pages->addWidget(dataPage("Integridad de archivos","Estado ficticio de una línea base local.",{"RUTA","ESTADO","ÚLTIMA MODIFICACIÓN","ACCIÓN"},{
            {"/etc/ssh/sshd_config","Sin cambios","Hoy · 09:14","Ninguna"},
            {"/etc/rc.conf","Modificado","Hoy · 08:42","Revisar"},
            {"/usr/local/bin/demo-agent","Sin cambios","Ayer · 17:20","Ninguna"},
            {"/boot/loader.conf","Añadido","Ayer · 16:02","Validar"}}));
        rv->addWidget(pages,1);
        outer->addWidget(side); outer->addWidget(right,1); setCentralWidget(root);
        for(int i=0;i<nav.size();i++) QObject::connect(nav[i],&QPushButton::clicked,this,[this,i]{
            for(int j=0;j<nav.size();j++) nav[j]->setChecked(j==i);
            pages->setCurrentIndex(i);
            const QString titles[]={"Resumen general","Red","Auditoría","Vulnerabilidades","Integridad"};
            pageTitle->setText(titles[i]);
        });
        setStyleSheet(R"(
            QMainWindow { background:#f4f6fa; }
            #sidebar { background:#111c2e; }
            #workspace { background:#f4f6fa; }
            #panel { background:#ffffff; border:1px solid #e6ebf2; border-radius:11px; }
            QPushButton[nav="true"] { text-align:left; color:#aebbd0; background:transparent; border:0; border-radius:7px; padding:11px 10px; font-size:12px; font-weight:600; }
            QPushButton[nav="true"]:hover { background:#1e2b40; color:#ffffff; }
            QPushButton[nav="true"]:checked { background:#263b5b; color:#ffffff; border-left:3px solid #60a5fa; padding-left:7px; }
            QPushButton#quick { text-align:left; color:#3e526d; background:#f8fafc; border:1px solid #e8edf4; border-radius:7px; padding:10px; font-size:11px; }
            QPushButton#quick:hover { background:#eff6ff; color:#1d4ed8; }
            QLineEdit, QComboBox { background:#ffffff; border:1px solid #e1e7ef; border-radius:7px; padding:8px 10px; color:#334155; font-size:11px; }
            QTableWidget { background:#ffffff; border:0; color:#536176; font-size:11px; selection-background-color:#eff6ff; selection-color:#1d4ed8; }
            QHeaderView::section { background:#f8fafc; color:#8995a7; border:0; border-bottom:1px solid #e8edf4; padding:9px 7px; font-size:9px; font-weight:700; }
            QTableWidget::item { border-bottom:1px solid #f0f3f7; padding-left:7px; }
            QScrollBar:vertical { background:transparent; width:8px; margin:0; }
            QScrollBar::handle:vertical { background:#cbd5e1; border-radius:4px; min-height:24px; }
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height:0; }
        )");
    }
};

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    app.setApplicationName("AirBotz UI Lab");
    Prototype window;
    window.show();
    return app.exec();
}
