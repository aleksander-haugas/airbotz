#include "service_activity.h"

#include <cstdlib>
#include <iostream>
#include <initializer_list>

using AirBotzServiceActivity::Event;
using AirBotzServiceActivity::State;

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

    check(AirBotzServiceActivity::process(states,
        inventory({"sshd|running|enabled|system|101|SSH|ok|0.2|1024",
                   "cron|stopped|enabled|system|-|Cron|ok|0|0",
                   "agent|unknown|manual|third_party|-|Agent|not checked|0|0"}),events),
        "mixed system, third-party and unknown inventory accepted");
    check(states.size()==3 && events.isEmpty(),
        "initial inventory establishes baseline without events");

    check(AirBotzServiceActivity::process(states,
        inventory({"sshd|unknown|enabled|system|-|SSH|not verifiable|0|0",
                   "cron|running|enabled|system|202|Cron|ok|0.1|512",
                   "agent|running|manual|third_party|303|Agent|ok|0.1|512"}),events),
        "temporary unknown states accepted");
    check(events.size()==1 && events.first().name=="cron" &&
          events.first().type=="INICIO",
        "known stopped-to-running transition records one start");
    check(states.value("sshd").status=="running" &&
          states.value("sshd").pid=="101",
        "unknown query preserves last confirmed running state");
    check(states.value("agent").known &&
          states.value("agent").status=="running",
        "first known state after unknown establishes baseline");

    events.clear();
    check(AirBotzServiceActivity::process(states,
        inventory({"sshd|running|enabled|system|404|SSH|ok|0.2|1024",
                   "cron|stopped|enabled|system|-|Cron|ok|0|0",
                   "agent|running|manual|third_party|303|Agent|ok|0.1|512"}),events),
        "confirmed transitions accepted");
    check(events.size()==3 &&
          events.at(0).type=="REINICIO" &&
          events.at(1).type=="DETENCIÓN" &&
          events.at(2).type=="DETENCIÓN",
        "PID replacement, stop and third-party stop are detected");

    const auto before=states;
    events.clear();
    check(!AirBotzServiceActivity::process(states,
        inventory({"sshd|running|enabled|system|505|SSH|ok|0|0",
                   "bad|invalid|manual|third_party|-|Bad|bad|0|0"}),events),
        "invalid status rejects entire inventory");
    check(states==before && events.isEmpty(),
        "invalid inventory does not mutate states or events");

    check(!AirBotzServiceActivity::process(states,
        inventory({"duplicate|running|enabled|system|1|A|ok|0|1",
                   "duplicate|stopped|enabled|system|-|B|ok|0|0"}),events),
        "duplicate service names rejected");

    std::cout<<"PASS: service activity state-machine scenarios\n";
    return 0;
}
