package ui

import (
	"strings"

	"github.com/arthurdaquinosilva/tuikit/chrome"
	"github.com/arthurdaquinosilva/tuikit/learn"
	"github.com/arthurdaquinosilva/tuikit/widget"
	"github.com/charmbracelet/x/ansi"

	"github.com/arthurdaquinosilva/plumb/internal/explain"
)

const learnIntro = "What happens between you and an address, layer by layer from the bottom, and how plumb finds out. § is the section of the networking course that says more."

// topics explain what plumb shows, in the order of the course. Their titles
// are package explain's, so that w opens the page a finding names.
var topics = []learn.Topic{
	{
		Title:  explain.TopicVerdicts,
		Source: "plumb's own rules: internal/explain",
		Body: []string{
			"● is fine. ▲ works, with something worth knowing. ◆ is broken. ? cannot be told from what was measured, which is an answer too. ○ was not reached, because a layer below it failed. – was not asked for. · is still being measured.",
			"Each layer needs the ones below it: without an address there is nothing to connect to, and without a connection there is no encryption. So look at the lowest broken layer first; what is above it usually only repeats the news.",
			"plumb sees one path, from this machine, at this moment. An address that fails here may work from elsewhere, and the other way round.",
		},
	},
	{
		Title:  explain.TopicLocal,
		Source: "the routing table: netstat -rn, ip route · course §1, §2.4",
		Body: []string{
			"Before a packet leaves, the system looks the destination up in its routing table and takes the most specific entry that matches: the longest prefix. The entry says which interface to use, and which router (the gateway) to hand the packet to. When nothing closer matches, the default route does.",
			"The source address comes from the interface chosen. One from 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16 is private: your router replaces it with a public one on the way out (NAT), so the server never sees it.",
			"plumb asks the kernel for the route it would take to the target. That sends nothing.",
		},
	},
	{
		Title:  explain.TopicVPN,
		Source: "interfaces, the system's proxy settings, the certificate's issuer · course §2.4, §8",
		Body: []string{
			"A VPN adds an interface (utun, tun, wg) and routes that lead into it. Packets then travel inside other packets to the VPN's server, and appear on the internet there. Every layer changes: the path starts inside the tunnel, the MTU is smaller, and names may be answered by the company's resolver. A VPN can take only some destinations, so what counts is the route to this target, and that is what plumb reports.",
			"A proxy makes the connection in your place. plumb connects directly and says when a proxy is configured, since your browser may then see something else.",
			"A captive portal is the sign-in page of a hotel or airport network. Until you sign in, it answers in place of every server. With https it cannot show the right certificate, so it looks like an attack: a wrong name, or an authority nobody knows.",
		},
	},
	{
		Title:  explain.TopicMTU,
		Source: "packets marked \"don't fragment\" · course §1.5, §4.8",
		Body: []string{
			"The MTU is the largest packet a link carries: 1500 bytes on Ethernet and Wi-Fi, less inside a tunnel, which needs room for its own headers. The path's MTU is that of its narrowest link. A router that cannot pass a packet on should say so with an ICMP message (\"fragmentation needed\", or \"packet too big\" in IPv6), and the sender then makes smaller ones.",
			"Some firewalls drop those messages. Then large packets vanish without a word, while small ones pass: the connection opens, and hangs at the first full-size packet, which is usually the certificate. This is a path MTU black hole.",
			"plumb sends probes of several sizes that may not be split, and notes the largest that is answered. Many servers do not answer large probes at all, so silence alone proves little.",
		},
	},
	{
		Title:  explain.TopicPath,
		Source: "IP's time to live, ICMP \"time exceeded\" · course §2.7",
		Body: []string{
			"Every packet carries a counter, its time to live, and each router takes one from it. The router that reaches zero drops the packet and reports it to the sender. plumb sends probes that start at 1, 2, 3 and so on, and each distance names its router. This is how traceroute works.",
			"Forwarding is a router's work, done in hardware; answering probes is a favour, done by a slow processor, and often limited or turned off. So a hop that stays silent, or answers slowly, says nothing about your traffic as long as later hops answer. And when the target itself does not answer probes, only TCP can say whether it is up.",
			"Delay at a hop is the whole way there and back. The way back may be a different one, which no probe can show, and there may be several routers at the same distance when traffic is spread over parallel links (ECMP). Look for a rise that stays for every later hop: that is distance, or a queue.",
		},
	},
	{
		Title:  explain.TopicLoss,
		Source: "probes sent and answered, for each hop · course §2.7, §4",
		Body: []string{
			"Only loss that goes on to the target matters. 60% at hop 4 and none at the target means that hop 4 limits its answers; everything you sent went through it. Loss that begins at a hop and stays until the end happens just before that hop, or on the way back.",
			"A few rounds say little: one probe lost of five is 20%. The numbers become worth something after a minute or two.",
			"TCP hides loss by sending again, and pays in time: it also takes loss for a sign of congestion and slows down. 1% is enough to make a long, fast connection slow.",
		},
	},
	{
		Title:  explain.TopicTCP,
		Source: "connect(2), and the kernel's own counters (TCP_INFO) · course §3.4, §3.8",
		Body: []string{
			"A connection opens with three packets: SYN, SYN-ACK, ACK. The caller may send after one round trip, so the time connect takes is a good measure of the distance.",
			"When it fails, how it fails says where to look. Refused: the machine answered with a reset, so it is up, and nothing listens on that port. No answer: the packets are dropped, by a firewall or because nobody is there. Unreachable: a router or your own system says that it cannot deliver them.",
			"A refusal takes one round trip. Silence takes until the caller gives up: 5 seconds in plumb, more than a minute in many programs. A connection that takes just over a second usually lost its first packet, because the system waits a second before it tries again.",
		},
	},
	{
		Title:  explain.TopicFamilies,
		Source: "A and AAAA records, a connection to each · course §2.8, §2.9",
		Body: []string{
			"A name can have IPv4 addresses (A) and IPv6 ones (AAAA), and they are two networks: each has its own routes, and one can be broken while the other works.",
			"Browsers start with one and try the other after about a quarter of a second, then use whichever connects first (\"happy eyeballs\"). It hides the failure well. Simpler programs try one address after the other, and hang at the broken one. \"It works in the browser and not in my script\" is often this.",
			"No IPv6 route here is normal on many networks, and costs nothing: the system knows at once, and nobody waits.",
		},
	},
	{
		Title:  explain.TopicLoad,
		Source: "connection times while downloading (b) · course §5.8",
		Body: []string{
			"Every router keeps a queue for when packets arrive faster than they leave. With too much memory, the queue grows long before anything is dropped, and everything waits in it: a call stutters while someone else in the house downloads. This is bufferbloat.",
			"An idle line hides it. So b first measures the delay, then downloads from the target for 10 seconds at most, and 100 MiB at most, and measures again meanwhile. It asks first, as it uses data.",
			"The difference is what matters. The queue is usually at the slowest link, your own connection, and a router with smart queue management (fq_codel, CAKE) cures it. If the target is slower than your line, the line never fills and the test shows less than there is.",
		},
	},
	{
		Title:  explain.TopicDNS,
		Source: "your system's resolver, and plumb's own questions from the root · course §7.1 to §7.5",
		Body: []string{
			"Names are a tree, read from the right. The root servers know who holds com, com's servers know who holds example.com, and those have the answer. Each step is a referral: not me, ask them. An answer from a server that holds the zone is called authoritative.",
			"Your programs do not do this. They ask a resolver (your router, your provider, a public one), which does it once and remembers. The Names view shows both: what your resolver says, and the walk from the root, as a resolver with an empty cache would do it.",
			"plumb does not do the walk for names that only exist on your network, such as printer.local: that would tell the root servers about them.",
		},
	},
	{
		Title:  explain.TopicNegative,
		Source: "the answer's code, and an empty answer · course §7.6",
		Body: []string{
			"NXDOMAIN: the name does not exist, and neither does anything below it. A typing mistake, or a domain that was not renewed. NODATA: the name exists, but has no record of the type asked for, such as a name without an IPv6 address. That one is normal.",
			"SERVFAIL: the resolver could not find out. The zone's servers are down, or the signatures (DNSSEC) do not verify. The name may well exist.",
			"Negative answers are remembered too, for a time that the zone sets. A name you just created can stay missing for a while, for whoever asked too early.",
		},
	},
	{
		Title:  explain.TopicTTL,
		Source: "each record's TTL · course §7.4, §7.9",
		Body: []string{
			"Each record says for how many seconds it may be kept: its time to live. Resolvers count it down. After a change, caches keep the old answer until theirs runs out, so for that time different people get different answers. Nothing \"propagates\": the old copies expire.",
			"Answers also differ for good reasons. Large sites give each region servers nearby. Companies answer differently inside and outside (split DNS). A line in /etc/hosts comes before any resolver. Some resolvers block names, and answer 0.0.0.0.",
			"So a difference between your resolver and the walk is a fact to explain, not an error by itself.",
		},
	},
	{
		Title:  explain.TopicTLS,
		Source: "plumb's own handshake · course §8.1 to §8.6",
		Body: []string{
			"The handshake does two things: both sides agree on keys that nobody listening can work out, and the server proves who it is with a certificate. TLS 1.3 needs one round trip for it, TLS 1.2 two. Versions 1.0 and 1.1 have known weaknesses, and browsers stopped accepting them in 2020.",
			"The client says which name it wants (SNI), since one address can hold many sites, and which protocols it speaks (ALPN), which is how HTTP/2 is chosen without another round trip.",
			"plumb completes the handshake even when the certificate is bad, so that it can say what is wrong with it. It then closes the connection: nothing is sent over one that did not verify.",
		},
	},
	{
		Title:  explain.TopicCerts,
		Source: "the chain the server sends, checked against this machine's trusted roots · course §8.4, §8.10",
		Body: []string{
			"A certificate says: this key belongs to these names, until this date, signed by that authority. The authority's own certificate is signed by another, up to a root that your system already trusts. The server has to send all of them except the root.",
			"What goes wrong: it expired, because the renewal stopped working. It is for another name. The server forgot the intermediate one, which some browsers fetch by themselves, so that only other programs fail. It is self-signed. Or the authority is one that this machine does not know, such as a company's own.",
			"If every site has a bad certificate, the cause is on your side: the clock, a captive portal, or a program that opens encrypted connections to inspect them.",
		},
	},
	{
		Title:  explain.TopicHTTP,
		Source: "one GET request, and its redirects · course §9 to §12",
		Body: []string{
			"The first digit says it all: 2 worked, 3 is elsewhere, 4 the request is at fault, 5 the server is. 502, 503 and 504 usually come from a proxy in front: it is fine, and what is behind it is not.",
			"A CDN or a proxy often answers in the server's place, and leaves signs in the headers (Via, CF-Ray, X-Cache, Age). It matters for what you measured: a page from a cache nearby says nothing about the server it came from.",
			"plumb sends a plain GET without cookies or a login, and reads 256 KiB at most. Some sites refuse such a visitor with a 403 or 429 and serve a browser well. A redirect is followed 5 times at most.",
		},
	},
	{
		Title:  explain.TopicTime,
		Source: "the clock, at each step of the first request · course §3.4, §8.2, §9",
		Body: []string{
			"DNS, TCP, TLS, wait, download: the steps happen one after the other, and the longest is where to look. DNS is your resolver's time. TCP is one round trip. TLS is one or two more. The wait, until the first byte, is one round trip plus the server's thinking. The download depends on size and bandwidth.",
			"Distance multiplies: with a round trip of 150 ms, a first visit over TLS 1.3 takes 450 ms before the first byte, however fast the server is. More bandwidth does not help; a server nearby does, and so does keeping the connection open.",
			"plumb opens a new connection for each check. Your browser keeps its own, so later pages come faster than what you see here.",
		},
	},
	{
		Title:  explain.TopicQUIC,
		Source: "the Alt-Svc header or the HTTPS record, then one UDP packet · course §12",
		Body: []string{
			"HTTP/3 runs over QUIC, which does over UDP what TCP and TLS do together, in one round trip instead of two. A lost packet holds up only the stream it belongs to, where in TCP everything behind it waits.",
			"A server offers it in a header (Alt-Svc) or in DNS (an HTTPS record), and the browser uses it the next time. Some networks drop UDP on port 443. Browsers then stay with HTTP/2, so nothing breaks; it is only slower.",
			"plumb sends one QUIC packet with a version that does not exist, and a server that speaks QUIC answers with those it knows. That shows whether QUIC gets through. No page is requested over it.",
		},
	},
}

func (m *Model) sizeLearn() {
	w, h := chrome.BodySize(m.w, m.h)
	m.learn.Width, m.learn.Height = max(0, widget.CardInner(w)), max(0, widget.CardBody(h))
	m.learn.SetContent(learn.Render(learnIntro, topics, m.learn.Width))
}

// openLearn shows the page with a title, over the view it was asked from.
func (m *Model) openLearn(title string) {
	if m.tab != tabLearn {
		m.learning = true
	}
	m.learn.GotoTop()
	// A title may wrap in a narrow terminal: its first words are enough.
	start := []rune("● " + title)
	start = start[:min(len(start), max(m.learn.Width-12, 8), 30)]
	for i, l := range strings.Split(learn.Render(learnIntro, topics, m.learn.Width), "\n") {
		if strings.HasPrefix(ansi.Strip(l), strings.TrimSpace(string(start))) {
			m.learn.SetYOffset(i)
			return
		}
	}
}

// topic is the page about what is on screen.
func (m Model) topic() string {
	p := m.shown()
	about := func(l explain.Layer) string {
		for _, f := range p.j.Findings {
			if f.Layer == l {
				return f.Topic
			}
		}
		return [explain.Layers]string{explain.TopicLocal, explain.TopicDNS, explain.TopicPath, explain.TopicTCP, explain.TopicTLS, explain.TopicHTTP}[l]
	}
	switch {
	case m.tab == tabMachine:
		return explain.TopicTCP
	case m.tab == tabPath:
		return about(explain.Path)
	case m.tab == tabNames:
		return about(explain.DNS)
	case m.detail:
		return about(m.layer)
	case len(p.j.Findings) > 0:
		return p.j.Findings[0].Topic
	}
	return explain.TopicVerdicts
}
