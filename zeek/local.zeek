##! veilsight sensor policy: JSON logs, JA4, certificate validation, packet shape.

@load base/protocols/conn
@load base/protocols/ssl
@load base/protocols/dns
@load policy/protocols/ssl/validate-certs
@load policy/protocols/conn/known-hosts

# Installed with `zkg install ja4` (FoxIO JA4 package); adds `ja4` to ssl.log.
@load packages

@load ./flow-shape

redef LogAscii::use_json = T;
redef LogAscii::json_timestamps = JSON::TS_EPOCH;

# PCAP replays often have bad checksums from offloading; do not drop them.
redef ignore_checksums = T;
