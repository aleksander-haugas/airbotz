#ifndef AIRBOTZ_GUI_JAIL_ACTIVITY_H
#define AIRBOTZ_GUI_JAIL_ACTIVITY_H

#include <QByteArray>
#include <QHash>
#include <QList>
#include <QString>
#include <QStringList>

namespace AirBotzJailActivity {

struct State {
    QString path;
    QString jid;
    bool active=false;
    friend bool operator==(const State &a,const State &b) {
        return a.path==b.path && a.jid==b.jid && a.active==b.active;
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
        bool jidOk=false;
        const QString jid=QString::fromUtf8(fields.value(0));
        const QString name=QString::fromUtf8(fields.value(1));
        const QString path=QString::fromUtf8(fields.value(2));
        const qulonglong jidValue=jid.toULongLong(&jidOk);
        if(fields.size()!=3 || !jidOk || jidValue==0 || name.isEmpty() ||
           path.isEmpty() || !path.startsWith('/') || current.contains(name))
            return false;
        current.insert(name,State{path,jid,true});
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
        if(!previous.active) {
            events.append({name,"INICIO DE JAIL","ACTIVO"});
        } else if(previous.path!=now.path) {
            events.append({name+" ("+previous.path+")",
                           "DETENCIÓN DE JAIL","DETENIDO"});
            events.append({name+" ("+now.path+")",
                           "INICIO DE JAIL","ACTIVO"});
        } else if(previous.jid!=now.jid) {
            events.append({name,"RECREACIÓN DE JAIL","RECREADA"});
        }
        states.insert(name,now);
    }

    QStringList previousNames=states.keys();
    previousNames.sort();
    for(const QString &name:previousNames) {
        if(current.contains(name)) continue;
        State previous=states.value(name);
        if(previous.active) {
            events.append({previous.path.isEmpty()?name:
                           name+" ("+previous.path+")",
                           "DETENCIÓN DE JAIL","DETENIDO"});
            previous.active=false;
            states.insert(name,previous);
        }
    }
    return true;
}

} // namespace AirBotzJailActivity

#endif
