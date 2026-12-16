# The test network's machine: see lab.sh.
FROM alpine:3.23
RUN apk add --no-cache iproute2 iproute2-tc iptables busybox-extras su-exec
COPY lab.sh /lab.sh
CMD ["sh", "/lab.sh"]
