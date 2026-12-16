#!/bin/sh
# A small internet in one container: a client, three routers and a server,
# each a network namespace, in a line:
#
#   client ── r1 ── r2 ── r3 ── server
#   10.1.0.2  10.1.0.1    10.3.0.2    10.4.0.2
#   fd01::2                           fd04::2
#
# For each scenario it breaks something, and runs the tests in /t/probe.test
# named after it, as nobody: plumb needs no root. `make lab` starts it.
set -eu

n() { ns=$1; shift; ip netns exec "$ns" "$@"; }

# link A B NET: connect A (.1) to B (.2) on 10.NET.0.0/24 and fdNET::/64.
link() {
	ip link add "v$3a" type veth peer name "v$3b"
	ip link set "v$3a" netns "$1" name "to$2"
	ip link set "v$3b" netns "$2" name "to$1"
	n "$1" ip addr add "10.$3.0.$4/24" dev "to$2"
	n "$2" ip addr add "10.$3.0.$5/24" dev "to$1"
	n "$1" ip addr add "fd0$3::$4/64" dev "to$2" nodad
	n "$2" ip addr add "fd0$3::$5/64" dev "to$1" nodad
	n "$1" ip link set "to$2" up
	n "$2" ip link set "to$1" up
}

down() { for x in client r1 r2 r3 server; do ip netns del $x 2>/dev/null || true; done; }

up() {
	down
	for x in client r1 r2 r3 server; do
		ip netns add $x
		n $x ip link set lo up
		n $x sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.icmp_ratelimit=0 net.ipv6.icmp.ratelimit=0
	done
	link client r1 1 2 1
	link r1 r2 2 1 2
	link r2 r3 3 1 2
	link r3 server 4 1 2
	for f in -4 -6; do
		p=10.; s=.0; [ $f = -6 ] && { p=fd0; s=:; }
		gw() { if [ $f = -4 ]; then echo "10.$1.0.$2"; else echo "fd0$1::$2"; fi; }
		n client ip $f route add default via "$(gw 1 1)"
		n server ip $f route add default via "$(gw 4 1)"
		n r1 ip $f route add default via "$(gw 2 2)"
		n r2 ip $f route add default via "$(gw 3 2)"
		n r3 ip $f route add default via "$(gw 3 1)"
		if [ $f = -4 ]; then n r2 ip route add 10.1.0.0/24 via 10.2.0.1; else n r2 ip -6 route add fd01::/64 via fd02::1; fi
	done
	mkdir -p /www && echo hello >/www/index.html
	n server httpd -p 80 -h /www
	n server httpd -p "[::]:80" -h /www 2>/dev/null || true
}

delay() { n r2 tc qdisc add dev tor3 root netem delay 40ms; }

[ -x /t/probe.test ] || { echo "no /t/probe.test: run make lab"; exit 1; }
failed=0
run() { # scenario
	echo "== $1"
	# sh -c: su-exec keeps the namespace, and drops root and every capability.
	if ! n client env PLUMB_LAB="$1" su-exec nobody /t/probe.test -test.run "^TestLab$" -test.v -test.count=1; then failed=1; fi
}

up; run plain
up; delay; run delay
# Every router answers, but the last link loses a third of the packets.
up; n r3 tc qdisc add dev toserver root netem loss 35%; run loss
# r2 forwards everything and says nothing: normal, and not loss.
up; n r2 iptables -A OUTPUT -p icmp -j DROP; run quiet
# r2 answers one probe in a while: normal too.
up; n r2 iptables -A OUTPUT -p icmp -m statistic --mode nth --every 3 --packet 0 -j ACCEPT; n r2 iptables -A OUTPUT -p icmp -j DROP; run limited
# A firewall at r3 drops what goes to the server's port 80, or refuses it.
up; n r3 iptables -A FORWARD -p tcp --dport 80 -j DROP; run drop
up; n r3 iptables -A FORWARD -p tcp --dport 80 -j REJECT --reject-with tcp-reset; run reset
up; n r3 iptables -A FORWARD -d 10.4.0.2 -j REJECT --reject-with icmp-admin-prohibited; run prohibited
# The last link takes 1400 bytes, and r3 says so, or (a black hole) not.
small() { n r3 ip link set toserver mtu 1400; n server ip link set tor3 mtu 1400; }
up; small; run mtu
up; small; n r3 iptables -A OUTPUT -p icmp --icmp-type fragmentation-needed -j DROP; run blackhole
up; n r1 ip route del default; run noroute
down
exit $failed
