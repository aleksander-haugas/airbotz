# SSH message and event catalogue

Status: parser contract for the message families explicitly recognized by this branch. This is not a claim that every OpenSSH release or every FreeBSD vendor patch has been covered by live-host fixtures. The exact target-version fixture audit remains part of the release parser gate in docs/SSH_PRODUCTION_READINESS.md.

The parser accepts a valid sshd syslog envelope even when its message body is not recognized. Such a record remains SSH_EVENT_UNKNOWN; it is not guessed from loose keyword matching.

## Authentication

| Message family | Event | Classification | Detection weight |
|---|---|---|---|
| Failed password for ... | FAILED_PASSWORD | Authentication failure | 1, or N for a valid syslog repeat summary |
| Failed none for ... | FAILED_NONE | Authentication failure | 1, or N |
| Failed publickey for ... | FAILED_PUBLICKEY | Authentication failure | 1, or N |
| Failed keyboard-interactive[/pam] for ... | FAILED_KEYBOARD_INTERACTIVE | Authentication failure | 1, or N |
| Failed gssapi-with-mic for ... | FAILED_GSSAPI | Authentication failure | 1, or N |
| Failed hostbased for ... | FAILED_HOSTBASED | Authentication failure | 1, or N |
| Accepted password/publickey/keyboard-interactive[/pam]/hostbased/gssapi-with-mic | Corresponding ACCEPTED event | Authentication success | Not a failure |
| Partial method for ... | PARTIAL_AUTH | Authentication progress, not failure | Not a failure |
| Postponed method for ... | POSTPONED_AUTH | Deferred authentication progress, not failure | Not a failure |
| Invalid user ... | INVALID_USER | Account/identity diagnostic; only an associated failed-authentication event is counted by failure detections | Not independently counted |
| pam_unix(sshd:auth): authentication failure; | PAM_AUTH_FAILURE | PAM authentication diagnostic | Not independently counted by SSH detection rules |

Methods are represented distinctly: none, password, publickey, keyboard-interactive/PAM, GSSAPI and hostbased. Unknown methods are not coerced into a known method.

## Session and disconnect lifecycle

| Message family | Event | Classification |
|---|---|---|
| Received disconnect from ... | RECEIVED_DISCONNECT | Peer-originated protocol disconnect |
| Disconnecting: ... | SERVER_DISCONNECT | Server-originated disconnect |
| Connection closed / Disconnected from ... | CONNECTION_CLOSED | Connection lifecycle |
| pam_unix(sshd:session): session opened/closed ... | SESSION_OPENED / SESSION_CLOSED | Session lifecycle |

Disconnect reason text and reason code are metadata. Text supplied by the peer does not change the direction/classification of the event.

## PAM, account and session diagnostics

| Message family | Event | Classification | Authentication failure counter? |
|---|---|---|---|
| PAM account configuration denial | PAM_ACCOUNT_DENIED | Account policy denial | No |
| PAM session credential/setup error (pam_setcred) | PAM_SESSION_ERROR | Session setup diagnostic | No |
| pam_unix(sshd:auth): check pass | PAM_CHECK_PASS | PAM diagnostic | No |
| PAM failure summary | PAM_FAILURE_SUMMARY | Aggregate PAM diagnostic | No |
| PAM service(sshd) ignoring max retries | PAM_MAX_RETRIES | PAM rate/limit diagnostic | No |

These records can explain an authentication or session outcome, but they are not independent password attempts. They must not be added to failed-authentication totals by phrase matching.

## Transport, protocol and rate-limit events

| Message family | Event | Classification |
|---|---|---|
| Read from socket failed / Write failed / banner exchange / key-exchange identification / negotiation failures | TRANSPORT_ERROR | Transport or protocol negotiation |
| Bad remote protocol version identification / Bad protocol version identification | BAD_PROTOCOL_VERSION | Protocol diagnostic |
| Bad packet length N | BAD_PACKET_LENGTH | Protocol diagnostic with validated numeric length |
| Corrupted MAC on input | CORRUPTED_MAC | Transport/integrity diagnostic |
| MaxStartups beginning throttling / recovered | MAXSTARTUPS_THROTTLING / MAXSTARTUPS_RECOVERED | Server rate-limit state |
| MaxStartups drop connection | MAXSTARTUPS_DROP | Rate-limit drop |
| PerSourcePenalties drop / summary / deferred / activated | Corresponding PERSOURCE_PENALTY event | Per-source rate-limit state |
| Server listening on endpoint | SERVER_LISTENING | Server lifecycle |
| Reverse-DNS warning / missing identification string | REVERSE_DNS_WARNING / IDENTIFICATION_MISSING | Diagnostic |
| syslogin logout error | SYSLOGIN_LOGOUT_ERROR | Session cleanup diagnostic |
| error: ... / fatal: ... not otherwise recognized | SSHD_ERROR / SSHD_FATAL | Severity diagnostic |

Transport, rate-limit and diagnostic events are never authentication failures merely because their text contains words such as "connection", "failed", "drop" or "authentication".

## Unknown and malformed candidates

- A valid sshd envelope with an unrecognized body remains UNKNOWN.
- A malformed envelope, embedded NUL or over-limit record is rejected by the length-aware parser.
- Malformed repeat summaries (zero, overflow, missing wrapper delimiters or incomplete body) remain UNKNOWN and receive no synthetic count.
- An IP, username, port, PID, protocol version or reason code is populated only when its corresponding token passes the parser's validation. Missing fields remain absent.
- This catalogue lists explicit parser branches, not every possible OpenSSH diagnostic. New message families require a reviewed fixture and an explicit event contract before they are classified.
