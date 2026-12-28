FROM quay.io/frrouting/frr:10.2.1

RUN apk add --no-cache \
    bash \
    clang \
    iproute2 \
    iptables \
    linux-headers \
    python3

COPY passive/frr/daemons /etc/frr/daemons
COPY passive/frr/frr.conf.j2 /etc/frr/frr.conf.j2
COPY passive/filter/ /opt/filter/
COPY passive/entrypoint.sh /opt/passive/entrypoint.sh

RUN chmod +x /opt/filter/attach_filter.sh /opt/passive/entrypoint.sh \
    && clang -O2 -g -target bpf -Wall -Werror -c /opt/filter/announcement_filter.c -o /opt/filter/announcement_filter.o

ENTRYPOINT ["/opt/passive/entrypoint.sh"]
