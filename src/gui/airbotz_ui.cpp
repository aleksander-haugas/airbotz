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
#include <QLocalSocket>
#include <QTimer>
#include <QHash>
#include <QRegularExpression>
#include <QFontDatabase>
#include <functional>
#include <unistd.h>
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

class AirBotzDashboard final : public QMainWindow {
    QStackedWidget *pages{};
    QList<QPushButton*> nav;
    QLabel *pageTitle{};
    QLabel *networkContextValue{}, *networkContextBody{}, *networkGatewayValue{};
    QLabel *networkPacketsValue{}, *networkOnlineValue{}, *networkOfflineValue{}, *networkIpRecordsValue{};
    QLabel *networkFindingsValue{}, *networkKernelValue{}, *networkReadErrorsValue{};
    QLabel *networkLanSummary{}, *networkLanHint{}, *networkPageLabel{};
    QLabel *daemonBadge{}, *daemonStateLabel{};
    QTableWidget *networkLanTable{}, *networkHistoryTable{};
    QDialog *networkHistoryDialog{};
    QLabel *networkHistoryStatus{}, *networkHistoryPageLabel{};
    QPushButton *networkPrevious{}, *networkNext{}, *networkHistoryButton{};
    QPushButton *historyPrevious{}, *historyNext{};
    QTimer *networkRefreshTimer{};
    QString selectedNetworkMac;
    size_t networkLanOffset=0, networkLanTotal=0;
    size_t networkHistoryOffset=0, networkHistoryTotal=0;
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
        auto addMetric=[&](QHBoxLayout *row,const QString &title,QLabel **value,const QString &hint) {
            auto *p=panel(); auto *box=new QVBoxLayout(p);
            box->setContentsMargins(12,8,12,8); box->setSpacing(3);
            box->addWidget(label(title,"font-size:9px;font-weight:800;color:#68758a;"));
            *value=label("—","font-size:17px;font-weight:750;color:#172338;");
            box->addWidget(*value);
            auto *d=label(hint,"font-size:9px;color:#8491a5;"); d->setWordWrap(true); box->addWidget(d);
            if(title=="RED ASOCIADA") networkContextBody=d;
            p->setFixedHeight(82); row->addWidget(p,1);
        };
        auto *r1=new QHBoxLayout; r1->setSpacing(8);
        addMetric(r1,"RED ASOCIADA",&networkContextValue,"SSID y BSSID del punto de acceso local.");
        addMetric(r1,"GATEWAY PREDETERMINADO",&networkGatewayValue,"Estado y dirección de la puerta de enlace.");
        addMetric(r1,"PAQUETES OBSERVADOS",&networkPacketsValue,"Contador acumulado de captura pasiva.");
        v->addLayout(r1);
        auto *r2=new QHBoxLayout; r2->setSpacing(8);
        addMetric(r2,"DISPOSITIVOS ONLINE",&networkOnlineValue,"Observados durante los últimos cinco minutos.");
        addMetric(r2,"DISPOSITIVOS OFFLINE",&networkOfflineValue,"Sin observaciones recientes.");
        addMetric(r2,"REGISTROS IP PERSISTENTES",&networkIpRecordsValue,"Histórico de IP asociadas a las MAC.");
        v->addLayout(r2);
        auto *lan=panel(); auto *lb=new QVBoxLayout(lan);
        lb->setContentsMargins(12,9,12,9); lb->setSpacing(6);
        auto *head=new QHBoxLayout;
        head->addWidget(label("Dispositivos de esta LAN · agrupados por MAC","font-size:14px;font-weight:750;color:#172338;"));
        head->addStretch(); head->addWidget(label("INVENTARIO PASIVO","font-size:9px;font-weight:800;color:#64748b;"));
        lb->addLayout(head);
        networkLanSummary=label("Esperando datos del daemon…","font-size:11px;font-weight:650;color:#536176;");
        networkLanHint=label("Consulta de solo lectura al inventario persistente.","font-size:9px;color:#8491a5;");
        networkLanHint->setWordWrap(true); lb->addWidget(networkLanSummary); lb->addWidget(networkLanHint);
        networkLanTable=new QTableWidget(10,7);
        networkLanTable->setHorizontalHeaderLabels({"MAC","ESTADO","CLASIFICACIÓN","IP MÁS RECIENTE","IPs","REAPARICIONES","ÚLTIMA OBSERVACIÓN"});
        networkLanTable->verticalHeader()->hide(); networkLanTable->setShowGrid(false);
        networkLanTable->setAlternatingRowColors(true); networkLanTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        networkLanTable->setSelectionMode(QAbstractItemView::SingleSelection);
        networkLanTable->setEditTriggers(QAbstractItemView::NoEditTriggers); networkLanTable->setSortingEnabled(false);
        networkLanTable->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        networkLanTable->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        networkLanTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        networkLanTable->verticalHeader()->setDefaultSectionSize(27); networkLanTable->setFixedHeight(10*27+58);
        lb->addWidget(networkLanTable);
        auto *pages=new QHBoxLayout;
        networkPageLabel=label("Página —","font-size:10px;color:#8491a5;");
        networkPrevious=new QPushButton("Anterior"); networkNext=new QPushButton("Siguiente");
        networkPrevious->setEnabled(false); networkNext->setEnabled(false);
        pages->addWidget(networkPageLabel); pages->addStretch(); pages->addWidget(networkPrevious); pages->addWidget(networkNext);
        networkHistoryButton=new QPushButton("Historial por MAC");
        networkHistoryButton->setEnabled(false);
        pages->insertWidget(1,networkHistoryButton);
        lb->addLayout(pages); v->addWidget(lan);

        networkHistoryDialog=new QDialog(this);
        networkHistoryDialog->setWindowTitle("Historial del dispositivo");
        networkHistoryDialog->setModal(true);
        networkHistoryDialog->resize(1080,430);
        auto *historyLayout=new QVBoxLayout(networkHistoryDialog);
        historyLayout->setContentsMargins(14,14,14,14);
        historyLayout->setSpacing(8);
        networkHistoryStatus=label("Selecciona una MAC para consultar su historial.",
            "font-size:12px;font-weight:650;color:#334155;");
        historyLayout->addWidget(networkHistoryStatus);
        networkHistoryTable=new QTableWidget(8,10,networkHistoryDialog);
        networkHistoryTable->setHorizontalHeaderLabels({"INTERFAZ","IPv4","PRIMERA DETECCIÓN",
            "ÚLTIMA DETECCIÓN","OBSERVACIONES","SSID","RED","PREFIJO","ORIGEN","REAPARICIONES"});
        networkHistoryTable->verticalHeader()->hide();
        networkHistoryTable->setShowGrid(false);
        networkHistoryTable->setAlternatingRowColors(true);
        networkHistoryTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        networkHistoryTable->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        networkHistoryTable->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        networkHistoryTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        networkHistoryTable->verticalHeader()->setDefaultSectionSize(30);
        networkHistoryTable->setFixedHeight(8*30+58);
        historyLayout->addWidget(networkHistoryTable);
        auto *historyControls=new QHBoxLayout;
        historyPrevious=new QPushButton("Anterior");
        historyNext=new QPushButton("Siguiente");
        networkHistoryPageLabel=label("Registros —","font-size:10px;color:#64748b;");
        auto *historyClose=new QPushButton("Cerrar");
        historyPrevious->setEnabled(false); historyNext->setEnabled(false);
        historyControls->addWidget(historyPrevious);
        historyControls->addWidget(networkHistoryPageLabel);
        historyControls->addStretch();
        historyControls->addWidget(historyNext);
        historyControls->addWidget(historyClose);
        historyLayout->addLayout(historyControls);
        QObject::connect(historyClose,&QPushButton::clicked,networkHistoryDialog,&QDialog::close);
        QObject::connect(networkHistoryButton,&QPushButton::clicked,this,[this] { openNetworkHistory(); });
        QObject::connect(networkLanTable,&QTableWidget::itemSelectionChanged,this,[this] {
            const int row=networkLanTable->currentRow();
            const bool valid=row>=0 && networkLanTable->item(row,0);
            networkHistoryButton->setEnabled(valid);
            if(valid) selectedNetworkMac=networkLanTable->item(row,0)->text();
        });
        QObject::connect(networkLanTable,&QTableWidget::cellDoubleClicked,this,[this](int,int) {
            openNetworkHistory();
        });
        QObject::connect(historyPrevious,&QPushButton::clicked,this,[this] {
            if(networkHistoryOffset>=8) { networkHistoryOffset-=8; refreshNetworkHistory(); }
        });
        QObject::connect(historyNext,&QPushButton::clicked,this,[this] {
            if(networkHistoryOffset+8<networkHistoryTotal) { networkHistoryOffset+=8; refreshNetworkHistory(); }
        });

        auto *health=new QHBoxLayout; health->setSpacing(8);
        addMetric(health,"DETECCIONES DE RED",&networkFindingsValue,"Patrones detectados a partir del tráfico observado.");
        addMetric(health,"DESCARTES DEL KERNEL",&networkKernelValue,"Contador BPF del kernel, si está disponible.");
        addMetric(health,"ERRORES DE CAPTURA",&networkReadErrorsValue,"Errores al leer las interfaces.");
        v->addLayout(health);
        auto *note=label("ONLINE = observado en los últimos 5 minutos. OFFLINE = no observado recientemente; no implica desconexión física. AirBotz no realiza sondeos activos.","font-size:10px;color:#64748b;");
        note->setWordWrap(true); v->addWidget(note);
        QObject::connect(networkPrevious,&QPushButton::clicked,this,[this] {
            if(networkLanOffset>=10) { networkLanOffset-=10; refreshNetworkLan(); }
        });
        QObject::connect(networkNext,&QPushButton::clicked,this,[this] {
            if(networkLanOffset+10<networkLanTotal) { networkLanOffset+=10; refreshNetworkLan(); }
        });
        return page;
    }

    static QHash<QString,QString> ipcFields(const QByteArray &line) {
        QHash<QString,QString> out;
        const QStringList fields=QString::fromUtf8(line).split(QLatin1Char(' '),Qt::SkipEmptyParts);
        for(qsizetype i=1;i<fields.size();++i) {
            const qsizetype pos=fields.at(i).indexOf(QLatin1Char('='));
            if(pos>0) out.insert(fields.at(i).left(pos),fields.at(i).mid(pos+1));
        }
        return out;
    }

    void requestIpc(const QByteArray &command,const std::function<void(const QByteArray &)> &done,qsizetype limit=32768) {
        auto *sock=new QLocalSocket(this);
        auto *timer=new QTimer(sock); timer->setSingleShot(true);
        auto data=std::make_shared<QByteArray>();
        auto completed=std::make_shared<bool>(false);
        auto finish=[sock,timer,completed,done](const QByteArray &line) {
            if(*completed) return;
            *completed=true; timer->stop(); done(line);
            sock->disconnectFromServer(); sock->deleteLater();
        };
        QObject::connect(sock,&QLocalSocket::connected,sock,[sock,command] {
            const QByteArray request=command+QByteArray("\n");
            if(sock->write(request)!=request.size()||!sock->flush()) sock->abort();
        });
        QObject::connect(sock,&QLocalSocket::readyRead,sock,[sock,data,finish,limit] {
            data->append(sock->readAll());
            if(data->size()>limit) { finish("ERROR oversized IPC response"); sock->abort(); return; }
            const qsizetype newline=data->indexOf('\n');
            if(newline>=0) finish(data->left(newline));
        });
        QObject::connect(sock,&QLocalSocket::errorOccurred,sock,[finish](QLocalSocket::LocalSocketError) {
            finish("ERROR daemon IPC unavailable");
        });
        QObject::connect(timer,&QTimer::timeout,sock,[sock,finish] {
            finish("ERROR daemon IPC timeout"); sock->abort();
        });
        timer->start(3500);
        const QString path=QStringLiteral("/var/run/airbotz-readonly-%1.sock").arg(static_cast<qulonglong>(getuid()));
        sock->connectToServer(path,QIODevice::ReadWrite);
    }

    void refreshNetworkData() {
        requestIpc("STATUS",[this](const QByteArray &line) {
            if(!line.startsWith("OK schema=1")) {
                daemonBadge->setText("IPC · SIN CONEXIÓN");
                daemonStateLabel->setText("●  DAEMON NO DISPONIBLE");
                networkContextValue->setText("Sin datos"); networkGatewayValue->setText("Sin datos");
                networkPacketsValue->setText("—"); networkFindingsValue->setText("—");
                networkKernelValue->setText("—"); networkReadErrorsValue->setText("—");
                networkLanHint->setText("No se pudo consultar el daemon; se muestran estados vacíos, no datos simulados.");
                return;
            }
            const auto x=ipcFields(line);
            daemonBadge->setText("RED · DATOS REALES");
            daemonStateLabel->setText("●  DAEMON CONECTADO");
            const QString ssid=QString::fromUtf8(QByteArray::fromHex(x.value("network_context_ssid_hex").toLatin1()));
            const QString bssid=x.value("network_context_bssid");
            networkContextValue->setText(ssid.isEmpty()?"SSID no disponible":ssid);
            networkContextBody->setText(QStringLiteral("%1 · %2/%3 · BSSID %4")
                .arg(x.value("network_context_interface","—"),x.value("network_context_network","—"),
                     x.value("network_context_prefix","—"),bssid.isEmpty()?QStringLiteral("no disponible"):bssid));
            const QString gw=x.value("arp_gateway_ip");
            const QString gwState=x.value("arp_gateway_state");
            networkGatewayValue->setText(gw.isEmpty()?"No disponible":
                QStringLiteral("%1 · %2").arg(gw,gwState.isEmpty()?QStringLiteral("estado desconocido"):gwState));
            networkPacketsValue->setText(x.value("network_packets","—"));
            networkFindingsValue->setText(x.value("network_scan_findings","—"));
            networkKernelValue->setText(x.value("network_kernel_dropped","—"));
            networkReadErrorsValue->setText(x.value("network_read_errors","—"));
        });
        refreshNetworkLan();
    }

    void refreshNetworkLan() {
        requestIpc(QByteArray("LAN_PAGE ")+QByteArray::number(networkLanOffset),
            [this](const QByteArray &line) { applyNetworkLanPage(line); });
    }

    void applyNetworkLanPage(const QByteArray &line) {
        if(!line.startsWith("OK schema=4")) {
            networkLanSummary->setText("Inventario no disponible");
            networkLanHint->setText(QString::fromUtf8(line));
            networkLanTable->clearContents(); networkLanTable->setRowCount(10);
            networkPageLabel->setText("Página —"); networkPrevious->setEnabled(false); networkNext->setEnabled(false);
            return;
        }
        const auto x=ipcFields(line);
        bool offsetOk=false,totalOk=false,ipsOk=false,onOk=false,offOk=false;
        const qulonglong offset=x.value("lan_offset").toULongLong(&offsetOk);
        const qulonglong total=x.value("lan_matched").toULongLong(&totalOk);
        const qulonglong ips=x.value("lan_ip_records").toULongLong(&ipsOk);
        const qulonglong online=x.value("lan_online").toULongLong(&onOk);
        const qulonglong offline=x.value("lan_offline").toULongLong(&offOk);
        if(!offsetOk||!totalOk||!ipsOk||!onOk||!offOk||offset>4096||total>4096||ips>4096||
           online>total||offline>total||online+offline!=total) {
            networkLanHint->setText("Metadatos de inventario no válidos; respuesta descartada."); return;
        }
        networkLanOffset=static_cast<size_t>(offset); networkLanTotal=static_cast<size_t>(total);
        networkOnlineValue->setText(QString::number(online)); networkOfflineValue->setText(QString::number(offline));
        networkIpRecordsValue->setText(QString::number(ips));
        networkLanSummary->setText(QStringLiteral("%1 MAC · %2 registros IP históricos").arg(QString::number(total),QString::number(ips)));
        networkLanHint->setText("Inventario persistente agrupado por MAC · datos del daemon.");
        networkLanTable->clearContents(); networkLanTable->setRowCount(10);
        const QStringList records=x.value("lan_records").split(QLatin1Char(';'),Qt::SkipEmptyParts);
        int row=0;
        for(const QString &record:records) {
            if(row>=10) break;
            const QStringList c=record.split(QLatin1Char('@'));
            if(c.size()!=11) continue;
            bool firstOk=false,lastOk=false,obsOk=false,ipCountOk=false,reappearOk=false;
            (void)c.at(2).toULongLong(&firstOk); const qulonglong last=c.at(3).toULongLong(&lastOk);
            (void)c.at(4).toULongLong(&obsOk); const qulonglong ipCount=c.at(7).toULongLong(&ipCountOk);
            const qulonglong reappear=c.at(9).toULongLong(&reappearOk);
            if(!firstOk||!lastOk||!obsOk||!ipCountOk||!reappearOk) continue;
            const QString seen=QDateTime::fromSecsSinceEpoch(static_cast<qint64>(last)).toLocalTime().toString("yyyy-MM-dd HH:mm:ss");
            const QStringList cells={c.at(0),c.at(6),c.at(10),c.at(1),QString::number(ipCount),QString::number(reappear),seen};
            for(int col=0;col<cells.size();++col) {
                auto *item=new QTableWidgetItem(cells.at(col));
                if(col==1) item->setForeground(c.at(6)=="ONLINE"?QColor("#15803d"):QColor("#64748b"));
                if(col==0||col==3) item->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                if(col==4||col==5) item->setTextAlignment(Qt::AlignRight|Qt::AlignVCenter);
                networkLanTable->setItem(row,col,item);
            }
            ++row;
        }
        networkPageLabel->setText(QStringLiteral("%1–%2 de %3 MAC · 10 por página")
            .arg(total==0?QStringLiteral("0"):QString::number(offset+1),
                 QString::number(offset+static_cast<qulonglong>(row)),QString::number(total)));
        networkPrevious->setEnabled(networkLanOffset>0);
        networkNext->setEnabled(networkLanOffset+10<networkLanTotal);
    }

    void openNetworkHistory() {
        const int row=networkLanTable?networkLanTable->currentRow():-1;
        if(row<0||!networkLanTable->item(row,0)||!networkHistoryDialog) return;
        const QString mac=networkLanTable->item(row,0)->text();
        static const QRegularExpression macPattern("^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$");
        if(!macPattern.match(mac).hasMatch()) {
            networkHistoryStatus->setText("MAC no válida; consulta cancelada.");
            return;
        }
        selectedNetworkMac=mac;
        networkHistoryOffset=0;
        networkHistoryTotal=0;
        networkHistoryStatus->setText(QStringLiteral("Consultando historial de %1…").arg(mac));
        networkHistoryTable->clearContents();
        networkHistoryTable->setRowCount(8);
        networkHistoryPageLabel->setText("Cargando historial…");
        historyPrevious->setEnabled(false);
        historyNext->setEnabled(false);
        networkHistoryDialog->show();
        networkHistoryDialog->raise();
        refreshNetworkHistory();
    }

    void refreshNetworkHistory() {
        if(selectedNetworkMac.isEmpty()) return;
        const QByteArray command=QByteArray("LAN_DEVICE ")+selectedNetworkMac.toLatin1()+
            QByteArray(" ")+QByteArray::number(networkHistoryOffset);
        requestIpc(command,[this](const QByteArray &line) { applyNetworkHistoryPage(line); },32768);
    }

    void applyNetworkHistoryPage(const QByteArray &line) {
        if(!line.startsWith("OK schema=1 device_mac=")) {
            networkHistoryStatus->setText(QString::fromUtf8(line));
            networkHistoryTable->clearContents();
            historyPrevious->setEnabled(false);
            historyNext->setEnabled(false);
            return;
        }
        const auto x=ipcFields(line);
        bool offsetOk=false,totalOk=false;
        const qulonglong offset=x.value("device_offset").toULongLong(&offsetOk);
        const qulonglong total=x.value("device_records").toULongLong(&totalOk);
        if(!offsetOk||!totalOk||offset>4096||total>4096||
           x.value("device_mac")!=selectedNetworkMac) {
            networkHistoryStatus->setText("Metadatos del historial no válidos; respuesta descartada.");
            return;
        }
        networkHistoryOffset=static_cast<size_t>(offset);
        networkHistoryTotal=static_cast<size_t>(total);
        networkHistoryStatus->setText(QStringLiteral("Historial observado para %1 · %2 registros")
            .arg(selectedNetworkMac,QString::number(total)));
        networkHistoryTable->clearContents();
        networkHistoryTable->setRowCount(8);
        const QStringList records=x.value("device_rows").split(QLatin1Char(';'),Qt::SkipEmptyParts);
        int row=0;
        for(const QString &record:records) {
            if(row>=8) break;
            const QStringList c=record.split(QLatin1Char('@'));
            if(c.size()!=10) continue;
            bool firstOk=false,lastOk=false,observationsOk=false,prefixOk=false,reappearOk=false;
            const qulonglong first=c.at(2).toULongLong(&firstOk);
            const qulonglong last=c.at(3).toULongLong(&lastOk);
            const qulonglong observations=c.at(4).toULongLong(&observationsOk);
            const uint prefix=c.at(7).toUInt(&prefixOk);
            const qulonglong reappear=c.at(9).toULongLong(&reappearOk);
            if(!firstOk||!lastOk||!observationsOk||!prefixOk||!reappearOk) continue;
            const QString firstText=QDateTime::fromSecsSinceEpoch(static_cast<qint64>(first))
                .toLocalTime().toString("yyyy-MM-dd HH:mm:ss");
            const QString lastText=QDateTime::fromSecsSinceEpoch(static_cast<qint64>(last))
                .toLocalTime().toString("yyyy-MM-dd HH:mm:ss");
            const QString ssid=QString::fromUtf8(QByteArray::fromHex(c.at(5).toLatin1()));
            const QStringList cells={c.at(0),c.at(1),firstText,lastText,QString::number(observations),
                ssid.isEmpty()?QStringLiteral("—"):ssid,c.at(6),QString::number(prefix),c.at(8),
                QString::number(reappear)};
            for(int col=0;col<cells.size();++col) {
                auto *item=new QTableWidgetItem(cells.at(col));
                if(col==0||col==1) item->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                networkHistoryTable->setItem(row,col,item);
            }
            ++row;
        }
        networkHistoryPageLabel->setText(QStringLiteral("%1–%2 de %3 registros")
            .arg(total==0?QStringLiteral("0"):QString::number(offset+1),
                 QString::number(offset+static_cast<qulonglong>(row)),QString::number(total)));
        historyPrevious->setEnabled(networkHistoryOffset>0);
        historyNext->setEnabled(networkHistoryOffset+8<networkHistoryTotal);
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
    AirBotzDashboard() {
        setWindowTitle("AirBotz");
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
        sv->addWidget(label("CONEXIÓN LOCAL", "color:#8ea0b8;font-size:9px;font-weight:700;letter-spacing:1px;padding:0 8px;"));
        sv->addWidget(label("●  IPC de solo lectura\n   Integración por fases", "color:#a9b8cb;font-size:10px;background:#1e293b;border-radius:8px;padding:11px;"));
        auto *right = new QWidget; right->setObjectName("workspace"); auto *rv = new QVBoxLayout(right); rv->setContentsMargins(26,20,26,22); rv->setSpacing(16);
        auto *top = new QHBoxLayout;
        auto *titles = new QVBoxLayout; titles->setSpacing(2);
        pageTitle = label("Resumen general", "font-size:22px;font-weight:750;color:#172338;");
        titles->addWidget(pageTitle); titles->addWidget(label("Visión general del entorno monitorizado", "font-size:11px;color:#8793a5;"));
        top->addLayout(titles); top->addStretch();
        daemonBadge = label("RED · CONECTANDO", "background:#eff6ff;color:#1d4ed8;border:1px solid #dbeafe;border-radius:6px;padding:7px 10px;font-size:10px;font-weight:700;");
        top->addWidget(daemonBadge); top->addSpacing(12);
        daemonStateLabel=label("●  CONECTANDO CON DAEMON", "color:#64748b;font-size:10px;font-weight:700;");
        top->addWidget(daemonStateLabel);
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
        refreshNetworkData();
        networkRefreshTimer=new QTimer(this);
        networkRefreshTimer->setInterval(5000);
        QObject::connect(networkRefreshTimer,&QTimer::timeout,this,[this] { refreshNetworkData(); });
        networkRefreshTimer->start();
    }
};

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    app.setApplicationName("AirBotz");
    AirBotzDashboard window;
    window.show();
    return app.exec();
}
