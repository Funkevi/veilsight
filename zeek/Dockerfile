FROM zeek/zeek:lts
# The FoxIO JA4 package is a compiled Zeek plugin: it needs a C++ toolchain.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates cmake make g++ libpcap-dev libssl-dev \
 && zkg autoconfig --force \
 && zkg install --force --skiptests zeek/foxio/ja4 \
 && apt-get purge -y cmake make g++ && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*
COPY local.zeek flow-shape.zeek /opt/veilsight/
COPY run.sh /opt/veilsight/run.sh
RUN chmod +x /opt/veilsight/run.sh
ENTRYPOINT ["/opt/veilsight/run.sh"]
