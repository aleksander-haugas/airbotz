#include "jail_activity.h"

#include <cstdlib>
#include <iostream>
#include <initializer_list>

using AirBotzJailActivity::Event;
using AirBotzJailActivity::State;

static void check(bool condition,const char *message) {
    if(!condition) {
        std::cerr<<"FAIL: "<<message<<"\n";
        std::exit(1);
    }
}

static QList<QByteArray> inventory(std::initializer_list<const char*> rows) {
    QList<QByteArray> result;
    for(const char *row:rows) result.append(row);
    return result;
}

int main() {
    QHash<QString,State> states;
    QList<Event> events;

    check(AirBotzJailActivity::process(states,
        inventory({"11|postgresql|/jails/postgresql",
                   "12|nakama|/jails/nakama"}),events),
        "baseline inventory accepted");
    check(states.size()==2 && events.isEmpty(),
        "initial inventory creates baseline without events");

    check(AirBotzJailActivity::process(states,inventory({}),events),
        "empty inventory accepted");
    check(events.size()==2 &&
          events.at(0).type=="DETENCIÓN DE JAIL" &&
          events.at(1).type=="DETENCIÓN DE JAIL",
        "disappearance records one stop per active jail");
    check(!states.value("postgresql").active &&
          !states.value("nakama").active,
        "stopped states are retained");

    events.clear();
    check(AirBotzJailActivity::process(states,
        inventory({"21|postgresql|/jails/postgresql",
                   "22|nakama|/jails/nakama"}),events),
        "reappearing inventory accepted");
    check(events.size()==2 &&
          events.at(0).type=="INICIO DE JAIL" &&
          events.at(1).type=="INICIO DE JAIL",
        "reappearance records starts");

    events.clear();
    check(AirBotzJailActivity::process(states,
        inventory({"31|postgresql|/jails/postgresql",
                   "22|nakama|/jails/nakama"}),events),
        "recreated inventory accepted");
    check(events.size()==1 &&
          events.first().type=="RECREACIÓN DE JAIL",
        "changed JID records recreation only");

    events.clear();
    check(AirBotzJailActivity::process(states,
        inventory({"31|postgresql|/jails/postgresql",
                   "22|nakama|/jails/nakama"}),events),
        "unchanged inventory accepted");
    check(events.isEmpty(),"unchanged inventory creates no duplicate events");

    check(AirBotzJailActivity::process(states,
        inventory({"41|postgresql|/jails/postgresql-new",
                   "22|nakama|/jails/nakama"}),events),
        "changed path inventory accepted");
    check(events.size()==2 &&
          events.at(0).type=="DETENCIÓN DE JAIL" &&
          events.at(1).type=="INICIO DE JAIL",
        "changed path records old stop and new start");

    const auto before=states;
    events.clear();
    check(!AirBotzJailActivity::process(states,
        inventory({"0|invalid|/jails/invalid"}),events),
        "invalid JID rejected");
    check(states==before && events.isEmpty(),
        "invalid inventory does not mutate state or events");

    check(!AirBotzJailActivity::process(states,
        inventory({"51|duplicate|/jails/a",
                   "52|duplicate|/jails/b"}),events),
        "duplicate jail names rejected");

    std::cout<<"PASS: jail activity state-machine scenarios\n";
    return 0;
}
