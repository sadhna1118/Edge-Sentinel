# EdgeSentinel Zeek Passive Edge Telemetry Script (Stage 2/3 Lab)
# Emits normalized JSON metadata for SSH, DNS, TLS, and WireGuard flows.

@load base/protocols/ssh
@load base/protocols/dns
@load base/protocols/conn
@load policy/tuning/json-logs.zeek

module EdgeSentinel;

export {
    redef enum Log::ID += { LOG };

    type EdgeEvent: record {
        ts: time &log;
        uid: string &log;
        src_ip: addr &log;
        dst_ip: addr &log;
        dst_port: port &log;
        proto: transport_proto &log;
        plane: string &log;
        summary: string &log;
    };
}

event zeek_init() {
    Log::create_stream(EdgeSentinel::LOG, [$columns=EdgeEvent, $path="edgesentinel_edge"]);
}

event ssh_auth_successful(c: connection, auth_method_none: bool) {
    Log::write(EdgeSentinel::LOG, [
        $ts=network_time(),
        $uid=c$uid,
        $src_ip=c$id$orig_h,
        $dst_ip=c$id$resp_h,
        $dst_port=c$id$resp_p,
        $proto=get_port_transport_proto(c$id$resp_p),
        $plane="auth",
        $summary="SSH authentication succeeded on monitored edge segment"
    ]);
}

event connection_state_remove(c: connection) {
    if ( c$id$resp_p == 51820/udp || c$id$resp_p == 51999/udp || c$orig$size > 10000000 ) {
        Log::write(EdgeSentinel::LOG, [
            $ts=network_time(),
            $uid=c$uid,
            $src_ip=c$id$orig_h,
            $dst_ip=c$id$resp_h,
            $dst_port=c$id$resp_p,
            $proto=get_port_transport_proto(c$id$resp_p),
            $plane="flow",
            $summary=fmt("High-volume or tunnel UDP flow (%d bytes out)", c$orig$size)
        ]);
    }
}
