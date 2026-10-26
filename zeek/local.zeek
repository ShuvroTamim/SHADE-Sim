##! SHADE-Sim Zeek site policy (D1-D2 skeleton).
##! Goal at this stage: conn.log, ssl.log, dns.log, x509.log written and non-empty.
##! Every identifier below is core Zeek -- an unknown one aborts startup, so do
##! not add redefs speculatively.

@load base/protocols/conn
@load base/protocols/dns
@load base/protocols/ssl
@load base/protocols/http
@load base/files/x509
@load misc/capture-loss

# Docker veth pairs produce bad checksums; without this ssl.log stays empty.
# (Belt and braces: zeek is also launched with -C.)
redef ignore_checksums = T;

# Interactive LLM sessions have long user think-time gaps.  The 5-minute
# default would split one conversation into several conn.log rows and destroy
# the session-rhythm features the project depends on.
redef tcp_inactivity_timeout = 30 min;
redef udp_inactivity_timeout = 5 min;

# Correct direction labelling in conn.log.
redef Site::local_nets = { 172.28.0.0/24 };

event zeek_init()
    {
    print "[zeek] SHADE-Sim policy loaded";
    }
