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
#include <QDialog>
#include <QScrollArea>
#include <QSizePolicy>
#include <QFont>
#include <QColor>
#include <QStringList>
#include <memory>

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

    QWidget *networkPage() {
        auto *page=new QWidget;
        auto *v=new QVBoxLayout(page);
        v->setContentsMargins(0,0,0,0); v->setSpacing(8);

        auto addPanel=[&](QHBoxLayout *row,const QString &title,const QString &value,const QString &body) {
            auto *p=panel(); auto *box=new QVBoxLayout(p);
            box->setContentsMargins(12,8,12,8); box->setSpacing(3);
            box->addWidget(label(title,"font-size:9px;font-weight:800;color:#68758a;"));
            box->addWidget(label(value,"font-size:17px;font-weight:750;color:#172338;"));
            auto *d=label(body,"font-size:9px;color:#8491a5;"); d->setWordWrap(true); box->addWidget(d);
            p->setFixedHeight(82); row->addWidget(p,1);
        };
        auto *connectivity=new QHBoxLayout; connectivity->setSpacing(8);
        addPanel(connectivity,"RED ASOCIADA","Lab-WiFi-Demo","wlan0 · 192.0.2.0/24 · BSSID del observador");
        addPanel(connectivity,"GATEWAY PREDETERMINADO","192.0.2.1","Ruta local y caché ARP; sin consultas activas.");
        v->addLayout(connectivity);

        addPanel(connectivity,"PAQUETES OBSERVADOS","128.430","Contador acumulado de captura.");
        addPanel(connectivity,"DETECCIONES DE RED","3","Hallazgos observacionales agregados.");
        v->addLayout(connectivity);

        auto *inventoryStats=new QHBoxLayout; inventoryStats->setSpacing(8);
        addPanel(inventoryStats,"DISPOSITIVOS ONLINE","18","Vistos en los últimos 5 minutos.");
        addPanel(inventoryStats,"DISPOSITIVOS OFFLINE","6","Sin observaciones recientes.");
        addPanel(inventoryStats,"OBSERVACIONES ARP AIRBOTZ","24","Asociaciones aprendidas al observar tráfico ARP.");
        addPanel(inventoryStats,"REGISTROS IP PERSISTENTES","31","Histórico IP/MAC; una MAC puede tener varias IP.");
        v->addLayout(inventoryStats);

        auto *lan=panel(); auto *lanBox=new QVBoxLayout(lan);
        lanBox->setContentsMargins(12,9,12,9); lanBox->setSpacing(6);
        auto *lanHead=new QHBoxLayout;
        lanHead->addWidget(label("Dispositivos de esta LAN · agrupados por MAC","font-size:14px;font-weight:750;color:#172338;"));
        lanHead->addStretch();
        lanHead->addWidget(label("INVENTARIO PASIVO","font-size:9px;font-weight:800;color:#64748b;"));
        lanBox->addLayout(lanHead);
        auto *tools=new QHBoxLayout; tools->setSpacing(8);
        auto *search=new QLineEdit; search->setPlaceholderText("Filtrar MAC, IP o tipo…"); search->setMaximumWidth(250);
        auto *state=new QComboBox; state->addItems({"Todos","Online","Offline"}); state->setMaximumWidth(140);
        tools->addWidget(search); tools->addWidget(state); tools->addStretch();
        auto *count=label("24 dispositivos","font-size:10px;color:#8491a5;"); tools->addWidget(count);
        lanBox->addLayout(tools);

        const QList<QStringList> devices={
          {"02:00:00:00:00:10","ONLINE","Workstation","192.0.2.10","1","1","Ahora"},
          {"02:00:00:00:00:21","ONLINE","NAS","192.0.2.21","2","2","hace 22 s"},
          {"02:00:00:00:00:44","ONLINE","Desconocido","192.0.2.44","1","0","hace 1 min"},
          {"02:00:00:00:00:71","ONLINE","Móvil","192.0.2.71","3","4","hace 2 min"},
          {"02:00:00:00:00:08","ONLINE","Gateway","192.0.2.1","1","0","hace 3 min"},
          {"02:00:00:00:00:32","ONLINE","Portátil","192.0.2.32","2","1","hace 48 s"},
          {"02:00:00:00:00:53","ONLINE","Tablet","192.0.2.53","1","0","hace 90 s"},
          {"02:00:00:00:00:62","ONLINE","Televisor","192.0.2.62","1","2","hace 3 min"},
          {"02:00:00:00:00:84","ONLINE","Punto de acceso","192.0.2.84","2","1","hace 4 min"},
          {"02:00:00:00:00:95","ONLINE","Consola","192.0.2.95","1","0","hace 4 min"},
          {"02:00:00:00:00:77","OFFLINE","Impresora","192.0.2.77","1","2","hace 18 min"},
          {"02:00:00:00:00:91","OFFLINE","Sensor","192.0.2.91","2","1","hace 2 h"},
          {"02:00:00:00:00:12","OFFLINE","Móvil","192.0.2.12","2","3","hace 3 h"},
          {"02:00:00:00:00:25","OFFLINE","Workstation","192.0.2.25","1","0","ayer"},
          {"02:00:00:00:00:36","OFFLINE","Cámara","192.0.2.36","1","1","ayer"},
          {"02:00:00:00:00:47","OFFLINE","Desconocido","192.0.2.47","1","0","hace 2 días"},
          {"02:00:00:00:00:58","OFFLINE","Portátil","192.0.2.58","2","1","hace 2 días"},
          {"02:00:00:00:00:69","OFFLINE","Sensor","192.0.2.69","1","0","hace 3 días"},
          {"02:00:00:00:00:73","OFFLINE","Impresora","192.0.2.73","1","0","hace 4 días"},
          {"02:00:00:00:00:86","OFFLINE","Móvil","192.0.2.86","3","2","hace 5 días"},
          {"02:00:00:00:00:97","OFFLINE","NAS","192.0.2.97","2","1","hace 6 días"},
          {"02:00:00:00:00:a1","OFFLINE","Tablet","192.0.2.161","1","0","hace 7 días"},
          {"02:00:00:00:00:b2","OFFLINE","Cámara","192.0.2.178","1","0","hace 8 días"},
          {"02:00:00:00:00:c3","OFFLINE","Desconocido","192.0.2.195","1","0","hace 9 días"}
        };
        auto *table=new QTableWidget(10,7);
        QPalette tablePalette=table->palette();
        tablePalette.setColor(QPalette::Base,QColor("#ffffff"));
        tablePalette.setColor(QPalette::AlternateBase,QColor("#f8fafc"));
        tablePalette.setColor(QPalette::Text,QColor("#536176"));
        tablePalette.setColor(QPalette::Highlight,QColor("#dbeafe"));
        tablePalette.setColor(QPalette::HighlightedText,QColor("#1d4ed8"));
        table->setPalette(tablePalette);
        table->viewport()->setAutoFillBackground(true);
        table->setHorizontalHeaderLabels({"MAC","ESTADO","TIPO","IP MÁS RECIENTE","IPs","REAPARICIONES","ÚLTIMA OBSERVACIÓN"});
        table->verticalHeader()->hide(); table->setShowGrid(false); table->setAlternatingRowColors(true);
        table->setSelectionBehavior(QAbstractItemView::SelectRows); table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers); table->setSortingEnabled(false);
        table->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff); table->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        table->verticalHeader()->setDefaultSectionSize(27);
        table->setFixedHeight(10*27+58);
        lanBox->addWidget(table);

        auto *pageLine=new QHBoxLayout;
        auto *pageText=label("Página 1 de 3","font-size:10px;color:#8491a5;");
        auto *historyButton=new QPushButton("Ver historial del dispositivo");
        auto *prev=new QPushButton("Anterior"),*next=new QPushButton("Siguiente");
        pageLine->addWidget(pageText); pageLine->addStretch(); pageLine->addWidget(historyButton); pageLine->addWidget(prev); pageLine->addWidget(next);
        lanBox->addLayout(pageLine);
        v->addWidget(lan);

        auto *note=label("ONLINE = observado en los últimos 5 minutos. OFFLINE = no observado recientemente; no implica desconexión física. El inventario agrupa todas las IP históricas bajo una MAC.","font-size:10px;color:#64748b;");
        note->setWordWrap(true); v->addWidget(note);

        auto filtered=std::make_shared<QList<int>>();
        auto currentPage=std::make_shared<int>(0);
        auto openHistory=[=]() {
            const int row=table->currentRow();
            if(row<0) return;
            const int idx=filtered->value((*currentPage)*10+row,-1);
            if(idx<0) return;
            const auto device=devices[idx];
            QDialog dialog(this);
            dialog.setWindowTitle(QStringLiteral("Historial del dispositivo · ")+device[0]);
            dialog.setModal(true); dialog.resize(900,310);
            auto *layout=new QVBoxLayout(&dialog);
            layout->addWidget(label(device[0],"font-size:15px;font-weight:750;color:#172338;"));
            layout->addWidget(label(QStringLiteral("%1 · %2 · IP más reciente: %3").arg(device[2],device[1],device[3]),"font-size:11px;color:#64748b;"));
            auto *hist=new QTableWidget(3,6);
            hist->setHorizontalHeaderLabels({"IP","RED","INTERFAZ","PRIMERA VEZ","ÚLTIMA VEZ","OBSERVACIONES"});
            hist->verticalHeader()->hide(); hist->setShowGrid(false); hist->setEditTriggers(QAbstractItemView::NoEditTriggers);
            hist->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff); hist->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
            hist->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch); hist->verticalHeader()->setDefaultSectionSize(30);
            const QStringList ips={device[3],QStringLiteral("198.51.100.%1").arg(20+idx),QStringLiteral("192.0.2.%1").arg(120+idx)};
            const QStringList nets={"192.0.2.0/24","198.51.100.0/24","192.0.2.0/24"};
            const QStringList ifaces={"wlan0","bridge0","wlan0"};
            for(int r=0;r<3;r++) {
                const QStringList cells={ips[r],nets[r],ifaces[r],r==0?QStringLiteral("Primera observación"):QStringLiteral("Registro histórico"),r==0?device[6]:QStringLiteral("Hace días"),r==0?QStringLiteral("184"):QStringLiteral("17")};
                for(int c=0;c<cells.size();c++) hist->setItem(r,c,new QTableWidgetItem(cells[c]));
            }
            layout->addWidget(hist);
            auto *close=new QPushButton("Cerrar"); close->setDefault(true);
            auto *buttons=new QHBoxLayout; buttons->addStretch(); buttons->addWidget(close); layout->addLayout(buttons);
            QObject::connect(close,&QPushButton::clicked,&dialog,&QDialog::accept);
            dialog.exec();
        };
        auto refresh=[=]() {
            filtered->clear();
            const QString needle=search->text();
            const int mode=state->currentIndex();
            for(int i=0;i<devices.size();i++) {
                const auto d=devices[i];
                bool ok=mode==0||(mode==1&&d[1]=="ONLINE")||(mode==2&&d[1]=="OFFLINE");
                if(!d.join(" ").contains(needle,Qt::CaseInsensitive)) ok=false;
                if(ok) filtered->append(i);
            }
            const int pagesCount=qMax(1,(filtered->size()+9)/10);
            *currentPage=qBound(0,*currentPage,pagesCount-1);
            table->setRowCount(10);
            for(int r=0;r<10;r++) {
                const int pos=(*currentPage)*10+r;
                for(int c=0;c<7;c++) {
                    auto *item=new QTableWidgetItem;
                    if(pos<filtered->size()) {
                        const auto d=devices[filtered->at(pos)];
                        const QString value=(c==0?d[0]:c==1?d[1]:c==2?d[2]:c==3?d[3]:c==4?d[4]:c==5?d[5]:d[6]);
                        item->setText(value);
                        item->setForeground(c==1?(d[1]=="ONLINE"?QColor("#15803d"):QColor("#64748b")):QColor("#536176"));
                        if(c==0)item->setFont(QFont("Monospace",9));
                    }
                    table->setItem(r,c,item);
                }
            }
            const int first=filtered->isEmpty()?0:(*currentPage)*10+1;
            const int last=qMin(((*currentPage)+1)*10,filtered->size());
            count->setText(QStringLiteral("%1 dispositivos coincidentes").arg(filtered->size()));
            pageText->setText(QStringLiteral("Mostrando %1–%2 de %3 · Página %4 de %5").arg(first).arg(last).arg(filtered->size()).arg((*currentPage)+1).arg(pagesCount));
            prev->setEnabled(*currentPage>0); next->setEnabled((*currentPage)+1<pagesCount);
            table->clearSelection(); table->setCurrentCell(-1,-1);
        };
        QObject::connect(search,&QLineEdit::textChanged,this,[=]{*currentPage=0;refresh();});
        QObject::connect(state,qOverload<int>(&QComboBox::currentIndexChanged),this,[=]{*currentPage=0;refresh();});
        QObject::connect(prev,&QPushButton::clicked,this,[=]{(*currentPage)--;refresh();});
        QObject::connect(next,&QPushButton::clicked,this,[=]{(*currentPage)++;refresh();});
        QObject::connect(historyButton,&QPushButton::clicked,this,openHistory);
        QObject::connect(table,&QTableWidget::cellDoubleClicked,this,[=](int,int){openHistory();});
        refresh();
        auto *health=new QHBoxLayout; health->setSpacing(8);
        addPanel(health,"ESCANEOS UDP IPv6","0","Detecciones por observación.");
        addPanel(health,"DESCARTES DEL KERNEL","—","Contador BPF, si está disponible.");
        addPanel(health,"ERRORES DE CAPTURA","0","Errores observados al leer interfaces.");
        v->addLayout(health);
        return page;
    }

    QWidget *auditPage() {
        auto *page=new QWidget; auto *v=new QVBoxLayout(page);
        v->setContentsMargins(0,0,0,0); v->setSpacing(12);
        auto *stats=new QGridLayout; stats->setSpacing(10);
        stats->addWidget(statCard("CONTROLES","64","Catálogo de ejemplo","#2563eb"),0,0);
        stats->addWidget(statCard("CORRECTOS","52","81% del catálogo","#16a34a"),0,1);
        stats->addWidget(statCard("REVISAR","9","Requieren atención","#d97706"),0,2);
        stats->addWidget(statCard("ERRORES","3","Prioridad alta","#dc2626"),0,3);
        v->addLayout(stats);
        auto *areas=panel(); auto *av=new QVBoxLayout(areas);
        av->setContentsMargins(14,11,14,11); av->setSpacing(8);
        av->addWidget(label("Estado por área","font-size:13px;font-weight:700;color:#172338;"));
        auto *ar=new QHBoxLayout; ar->setSpacing(8);
        const QString areaNames[]={"Sistema","SSH","Red","Cuentas","Integridad"};
        const QString areaValues[]={"14/15","10/12","8/10","9/10","11/17"};
        const QString areaHints[]={"1 revisar","2 revisar","2 revisar","1 revisar","3 revisar"};
        for(int i=0;i<5;i++){
            auto *tile=new QFrame; tile->setObjectName("areaTile");
            auto *tv=new QVBoxLayout(tile); tv->setContentsMargins(11,8,11,8); tv->setSpacing(3);
            tv->addWidget(label(areaNames[i],"font-size:11px;font-weight:700;color:#526176;"));
            tv->addWidget(label(areaValues[i],"font-size:19px;font-weight:750;color:#172338;"));
            tv->addWidget(label(areaHints[i],"font-size:10px;color:#d97706;"));
            ar->addWidget(tile,1);
        }
        av->addLayout(ar); v->addWidget(areas);
        auto *body=new QHBoxLayout; body->setSpacing(12);
        auto *list=panel(); auto *lv=new QVBoxLayout(list); lv->setContentsMargins(14,12,14,12); lv->setSpacing(9);
        auto *lh=new QHBoxLayout; lh->addWidget(label("Controles de auditoría","font-size:14px;font-weight:700;color:#172338;")); lh->addStretch();
        auto *search=new QLineEdit; search->setPlaceholderText("Buscar control…"); search->setMaximumWidth(210); lh->addWidget(search); lv->addLayout(lh);
        auto *filters=new QHBoxLayout; filters->setSpacing(6);
        QStringList filterNames={"Todos","Revisar","Correctos","Errores"};
        QList<QPushButton*> filterButtons;
        for(int i=0;i<filterNames.size();i++){auto *b=new QPushButton(filterNames[i]);b->setCheckable(true);b->setChecked(i==0);b->setObjectName("filterChip");filterButtons<<b;filters->addWidget(b);}
        filters->addStretch();lv->addLayout(filters);
        auto *table=new QTableWidget(8,4); table->setHorizontalHeaderLabels({"CONTROL","ÁREA","RESULTADO","NIVEL"});
        table->verticalHeader()->hide();table->setShowGrid(false);table->setSelectionBehavior(QAbstractItemView::SelectRows);table->setSelectionMode(QAbstractItemView::SingleSelection);table->setEditTriggers(QAbstractItemView::NoEditTriggers);table->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);table->verticalHeader()->setDefaultSectionSize(35);
        const QString rows[8][4]={
          {"SSH · MAC heredados","SSH","Revisar","Baja"},{"PF · Reglas cargadas","Red","Correcto","—"},{"Integridad · Archivos","Integridad","Revisar","Alta"},{"Cuentas · Acceso remoto","Cuentas","Correcto","—"},{"Servicios · Exposición","Sistema","Correcto","—"},{"SSH · Restricciones","SSH","Revisar","Media"},{"PF · Estado del kernel","Red","Correcto","—"},{"BSM · Auditoría","Sistema","Informativo","—"}};
        for(int r=0;r<8;r++)for(int c=0;c<4;c++){auto *it=new QTableWidgetItem(rows[r][c]);it->setForeground(QColor("#536176"));table->setItem(r,c,it);}
        lv->addWidget(table,1);
        auto *detail=panel();detail->setMinimumWidth(255);auto *dv=new QVBoxLayout(detail);dv->setContentsMargins(16,14,16,14);dv->setSpacing(9);
        dv->addWidget(label("Detalle del control","font-size:14px;font-weight:700;color:#172338;"));
        auto *detailTitle=label("Selecciona un control","font-size:13px;font-weight:700;color:#334155;");dv->addWidget(detailTitle);
        auto *status=label("SIN SELECCIÓN","background:#f1f5f9;color:#64748b;border-radius:5px;padding:5px 8px;font-size:9px;font-weight:700;");dv->addWidget(status,0,Qt::AlignLeft);
        auto *evidence=label("La evidencia y la recomendación aparecerán aquí al seleccionar un control.", "font-size:11px;color:#64748b;");evidence->setWordWrap(true);dv->addWidget(evidence);
        dv->addWidget(label("EVIDENCIA","font-size:9px;font-weight:700;color:#8793a5;"));
        auto *raw=label("—");raw->setWordWrap(true);raw->setStyleSheet("background:#f8fafc;color:#536176;border:1px solid #edf1f5;border-radius:6px;padding:9px;font-size:10px;");dv->addWidget(raw);
        dv->addWidget(label("RECOMENDACIÓN","font-size:9px;font-weight:700;color:#8793a5;"));
        auto *rec=label("—");rec->setWordWrap(true);rec->setStyleSheet("font-size:11px;color:#536176;");dv->addWidget(rec);dv->addStretch();
        body->addWidget(list,7);body->addWidget(detail,3);v->addLayout(body,1);
        auto updateDetail=[=](int row){if(row<0)return;detailTitle->setText(rows[row][0]);status->setText(rows[row][2].toUpper());status->setStyleSheet(rows[row][2]=="Correcto"?"background:#dcfce7;color:#15803d;border-radius:5px;padding:5px 8px;font-size:9px;font-weight:700;":"background:#fff7ed;color:#c2410c;border-radius:5px;padding:5px 8px;font-size:9px;font-weight:700;");evidence->setText(QStringLiteral("Control simulado · Área: ")+rows[row][1]+QStringLiteral(". Resultado obtenido durante una ejecución ficticia de auditoría."));raw->setText(rows[row][2]=="Correcto"?"Estado verificado en el escenario de demostración.":"Se detectó una condición que merece revisión manual.");rec->setText(rows[row][2]=="Correcto"?"No se requiere ninguna acción.":"Revisar la configuración relacionada y validar el cambio antes de aplicarlo.");};
        QObject::connect(table,&QTableWidget::cellClicked,this,[=](int r,int){updateDetail(r);});
        QObject::connect(search,&QLineEdit::textChanged,table,[=](const QString&s){for(int r=0;r<table->rowCount();r++){bool ok=false;for(int c=0;c<table->columnCount();c++)if(table->item(r,c)->text().contains(s,Qt::CaseInsensitive))ok=true;table->setRowHidden(r,!ok);}});
        for(int i=0;i<filterButtons.size();i++)QObject::connect(filterButtons[i],&QPushButton::clicked,this,[=]{for(int j=0;j<filterButtons.size();j++)filterButtons[j]->setChecked(i==j);for(int r=0;r<table->rowCount();r++){QString s=table->item(r,2)->text();bool show=i==0||(i==1&&s=="Revisar")||(i==2&&s=="Correcto")||(i==3&&s=="Error");table->setRowHidden(r,!show);}});
        table->selectRow(0);updateDetail(0);return page;
    }
    QWidget *vulnerabilityPage() {
        auto *page=new QWidget;auto *v=new QVBoxLayout(page);v->setContentsMargins(0,0,0,0);v->setSpacing(12);
        auto *stats=new QGridLayout;stats->setSpacing(10);
        stats->addWidget(statCard("PAQUETES AFECTADOS","6","De 1.289 instalados","#d97706"),0,0);
        stats->addWidget(statCard("CVEs ÚNICAS","1.137","Según VuXML local","#2563eb"),0,1);
        stats->addWidget(statCard("CISA KEV","2","Explotación conocida","#dc2626"),0,2);
        stats->addWidget(statCard("EPSS ELEVADO","1","Probabilidad destacada","#ea580c"),0,3);
        v->addLayout(stats);
        auto *source=new QHBoxLayout;source->addWidget(label("CORRELACIÓN LOCAL · DATOS FICTICIOS","font-size:10px;font-weight:700;color:#64748b;"));source->addStretch();
        source->addWidget(label("VuXML  ●  KEV  ●  EPSS","font-size:10px;color:#15803d;font-weight:600;"));v->addLayout(source);
        auto *body=new QHBoxLayout;body->setSpacing(12);
        auto *left=panel();auto *lv=new QVBoxLayout(left);lv->setContentsMargins(14,12,14,12);lv->setSpacing(9);
        auto *head=new QHBoxLayout;head->addWidget(label("Hallazgos correlacionados","font-size:14px;font-weight:700;color:#172338;"));head->addStretch();
        auto *search=new QLineEdit;search->setPlaceholderText("Buscar CVE o paquete…");search->setMaximumWidth(220);head->addWidget(search);lv->addLayout(head);
        auto *filters=new QHBoxLayout;filters->setSpacing(6);
        auto *combo=new QComboBox;combo->addItems({"Todas las prioridades","Explotación conocida","EPSS moderado/alto","Prioridad baja"});combo->setMaximumWidth(210);filters->addWidget(combo);
        auto *kevOnly=new QPushButton("Solo KEV");kevOnly->setCheckable(true);kevOnly->setObjectName("filterChip");filters->addWidget(kevOnly);
        filters->addStretch();lv->addLayout(filters);
        auto *table=new QTableWidget(7,5);table->setHorizontalHeaderLabels({"CVE","PAQUETE","KEV","EPSS","PRIORIDAD"});table->verticalHeader()->hide();table->setShowGrid(false);table->setSelectionBehavior(QAbstractItemView::SelectRows);table->setSelectionMode(QAbstractItemView::SingleSelection);table->setEditTriggers(QAbstractItemView::NoEditTriggers);table->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);table->verticalHeader()->setDefaultSectionSize(36);
        const QString rows[7][5]={
          {"CVE-2026-125350","chromium","Sí","0.068","Conocida"},
          {"CVE-2026-111497","qt6-pdf","Sí","0.99998","Conocida"},
          {"CVE-2026-134401","qt6-pdf","No","0.02233","Moderada"},
          {"CVE-2026-147933","chromium","No","0.00440","Baja"},
          {"CVE-2025-31002","python312","No","0.00431","Baja"},
          {"CVE-2025-28411","libXfont2","No","0.00206","Baja"},
          {"CVE-2024-19001","zstd","No","0.00658","Baja"}};
        for(int r=0;r<7;r++)for(int c=0;c<5;c++){auto *it=new QTableWidgetItem(rows[r][c]);it->setForeground(QColor("#536176"));table->setItem(r,c,it);}
        lv->addWidget(table,1);
        auto *detail=panel();detail->setMinimumWidth(275);auto *dv=new QVBoxLayout(detail);dv->setContentsMargins(16,14,16,14);dv->setSpacing(8);
        dv->addWidget(label("Ficha de vulnerabilidad","font-size:14px;font-weight:700;color:#172338;"));
        auto *cve=label("Selecciona una CVE","font-size:13px;font-weight:750;color:#172338;");dv->addWidget(cve);
        auto *priority=label("SIN SELECCIÓN","background:#f1f5f9;color:#64748b;border-radius:5px;padding:5px 8px;font-size:9px;font-weight:700;");dv->addWidget(priority,0,Qt::AlignLeft);
        auto *package=label("Paquete: —\\nVersión instalada: —\\nKEV: —   EPSS: —","font-size:11px;color:#536176;");package->setWordWrap(true);dv->addWidget(package);
        dv->addWidget(label("DESCRIPCIÓN","font-size:9px;font-weight:700;color:#8793a5;"));
        auto *desc=label("Los detalles del hallazgo aparecerán aquí.");desc->setWordWrap(true);desc->setStyleSheet("font-size:11px;color:#64748b;");dv->addWidget(desc);
        dv->addWidget(label("AFECTACIÓN / FUENTE","font-size:9px;font-weight:700;color:#8793a5;"));
        auto *sourceDetail=label("—");sourceDetail->setWordWrap(true);sourceDetail->setStyleSheet("background:#f8fafc;color:#536176;border:1px solid #edf1f5;border-radius:6px;padding:9px;font-size:10px;");dv->addWidget(sourceDetail);
        dv->addWidget(label("INTERPRETACIÓN","font-size:9px;font-weight:700;color:#8793a5;"));
        auto *interpret=label("—");interpret->setWordWrap(true);interpret->setStyleSheet("font-size:11px;color:#536176;");dv->addWidget(interpret);dv->addStretch();
        body->addWidget(left,7);body->addWidget(detail,3);v->addLayout(body,1);
        auto updateDetail=[=](int r){if(r<0)return;cve->setText(rows[r][0]);priority->setText(rows[r][4].toUpper());priority->setStyleSheet(rows[r][2]=="Sí"?"background:#fee2e2;color:#b91c1c;border-radius:5px;padding:5px 8px;font-size:9px;font-weight:700;":(rows[r][4]=="Moderada"?"background:#ffedd5;color:#c2410c;border-radius:5px;padding:5px 8px;font-size:9px;font-weight:700;":"background:#dcfce7;color:#15803d;border-radius:5px;padding:5px 8px;font-size:9px;font-weight:700;"));package->setText(QStringLiteral("Paquete: ")+rows[r][1]+QStringLiteral("\\nVersión instalada: ")+(rows[r][1]=="chromium"?QStringLiteral("156.0.8078.47_1"):rows[r][1]=="qt6-pdf"?QStringLiteral("6.11.2"):QStringLiteral("versión de ejemplo"))+QStringLiteral("\\nKEV: ")+rows[r][2]+QStringLiteral("   EPSS: ")+rows[r][3]);desc->setText(QStringLiteral("Aviso de seguridad simulado asociado a ")+rows[r][1]+QStringLiteral(". La presencia en VuXML indica que la versión coincide con el rango afectado del ejemplo; no implica compromiso del sistema."));sourceDetail->setText(QStringLiteral("VuXML: UUID de demostración\\nRango: lt: versión corregida de ejemplo\\nCISA KEV: ")+(rows[r][2]=="Sí"?QStringLiteral("Incluida en el catálogo"):QStringLiteral("No incluida"))+QStringLiteral("\\nFIRST EPSS: ")+rows[r][3]);interpret->setText(rows[r][2]=="Sí"?"Prioridad superior: figura en KEV en este escenario ficticio.":"La puntuación EPSS es una estimación, no evidencia de explotación ni de compromiso.");};
        QObject::connect(table,&QTableWidget::cellClicked,this,[=](int r,int){updateDetail(r);});
        auto applyFilters=[=]{QString needle=search->text();int mode=combo->currentIndex();for(int r=0;r<table->rowCount();r++){bool match=true;QString priorityText=rows[r][4];if(mode==1)match=rows[r][2]=="Sí";else if(mode==2)match=priorityText=="Moderada"||priorityText=="Conocida";else if(mode==3)match=priorityText=="Baja";if(kevOnly->isChecked())match=match&&rows[r][2]=="Sí";QString all;for(int c=0;c<table->columnCount();c++)all+=table->item(r,c)->text()+" ";if(!all.contains(needle,Qt::CaseInsensitive))match=false;table->setRowHidden(r,!match);}};
        QObject::connect(search,&QLineEdit::textChanged,this,[=]{applyFilters();});QObject::connect(combo,qOverload<int>(&QComboBox::currentIndexChanged),this,[=]{applyFilters();});QObject::connect(kevOnly,&QPushButton::toggled,this,[=]{applyFilters();});
        table->selectRow(0);updateDetail(0);return page;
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
        pages->addWidget(networkPage());
        pages->addWidget(auditPage());
        pages->addWidget(vulnerabilityPage());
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
            #areaTile { background:#f8fafc; border:1px solid #edf1f5; border-radius:8px; }
            QPushButton#filterChip { background:#f8fafc; color:#64748b; border:1px solid #e5eaf1; border-radius:6px; padding:6px 9px; font-size:10px; }
            QPushButton#filterChip:checked { background:#eaf2ff; color:#1d4ed8; border-color:#bfdbfe; font-weight:700; }
            QPushButton[nav="true"] { text-align:left; color:#aebbd0; background:transparent; border:0; border-radius:7px; padding:11px 10px; font-size:12px; font-weight:600; }
            QPushButton[nav="true"]:hover { background:#1e2b40; color:#ffffff; }
            QPushButton[nav="true"]:checked { background:#263b5b; color:#ffffff; border-left:3px solid #60a5fa; padding-left:7px; }
            QPushButton#quick { text-align:left; color:#3e526d; background:#f8fafc; border:1px solid #e8edf4; border-radius:7px; padding:10px; font-size:11px; }
            QPushButton#quick:hover { background:#eff6ff; color:#1d4ed8; }
            QLineEdit, QComboBox { background:#ffffff; border:1px solid #e1e7ef; border-radius:7px; padding:8px 10px; color:#334155; font-size:11px; }
            QTableWidget, QTableView { background-color:#ffffff; alternate-background-color:#f8fafc; color:#536176; border:0; font-size:11px; }
            QTableWidget::item, QTableView::item { background-color:#ffffff; color:#536176; border-bottom:1px solid #f0f3f7; padding-left:7px; }
            QTableWidget::item:alternate, QTableView::item:alternate { background-color:#f8fafc; }
            QHeaderView::section { background:#f1f5f9; color:#64748b; border:0; border-bottom:1px solid #e2e8f0; padding:9px 7px; font-size:9px; font-weight:700; }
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
