#ifndef AIRBOTZ_GUI_SERVICE_ACTIVITY_H
#define AIRBOTZ_GUI_SERVICE_ACTIVITY_H

#include <QByteArray>
#include <QHash>
#include <QList>
#include <QString>
#include <QStringList>

namespace AirBotzServiceActivity {

struct State {
    QString status;
    QString pid;
    bool known=false;
    friend bool operator==(const State &a,const State &b) {
        return a.status==b.status && a.pid==b.pid && a.known==b.known;
    }
};

struct Event {
    QString name;
    QString type;
    QString result;
};

inline bool process(QHash<QString,State> &states,
                    const QList<QByteArray> &records,
                    QList<Event> &events) {
    QHash<QString,State> current;
    for(const QByteArray &record:records) {
        const QList<QByteArray> fields=record.split('|');
        if(fields.size()!=9) return false;
        const QString name=QString::fromUtf8(fields.at(0));
        const QString status=QString::fromUtf8(fields.at(1));
        const QString pid=QString::fromUtf8(fields.at(4));
        if(name.isEmpty() || status.isEmpty() ||
           (status!="running" && status!="stopped" && status!="unknown") ||
           current.contains(name))
            return false;
        if(pid!="-" && (pid.toLongLong()<=0 || pid.toLongLong()==0))
            return false;
        current.insert(name,State{status,pid,status!="unknown"});
    }

    QStringList names=current.keys();
    names.sort();
    for(const QString &name:names) {
        const State now=current.value(name);
        const auto previousIt=states.constFind(name);
        if(previousIt==states.cend()) {
            states.insert(name,now);
            continue;
        }

        const State previous=previousIt.value();
        if(!now.known) {
            if(!previous.known)
                states.insert(name,now);
            continue;
        }

        if(previous.known) {
            if(previous.status=="running" && now.status=="stopped")
                events.append({name,"DETENCIÓN","DETENIDO"});
            else if(previous.status=="stopped" && now.status=="running")
                events.append({name,"INICIO","ACTIVO"});
            else if(previous.status=="running" && now.status=="running" &&
                    previous.pid!="-" && now.pid!="-" &&
                    previous.pid!=now.pid)
                events.append({name,"REINICIO","ACTIVO"});
        }
        states.insert(name,now);
    }
    return true;
}

} // namespace AirBotzServiceActivity

#endif
