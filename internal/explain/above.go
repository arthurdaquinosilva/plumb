package explain

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/report"
)

// tcp judges the connections.
func (j *judge) tcp() Verdict {
	t := j.r.TCP
	if v, ok := j.noneOfOnly(); ok {
		return v
	}
	if t == nil || len(t.Attempts) == 0 {
		return j.waiting(TCP)
	}
	if j.out.Layers[DNS].Status == Broken {
		return nowhere
	}
	if t.Chosen < 0 {
		return j.noConnection(t)
	}
	a := t.Attempts[t.Chosen]
	v := Verdict{Status: Fine, Headline: Ms(a.Time), Note: "over " + family(a.Addr.Addr())}
	v.Why = fmt.Sprintf("%s accepts connections on port %d. The handshake is one round trip: %s.", a.Addr.Addr(), a.Addr.Port(), Ms(a.Time))

	// The other addresses. No route for a family is this machine's normal
	// state on many networks, and no one waits for it.
	bad := map[bool][]report.Attempt{} // by family: IPv4
	good := map[bool]bool{}
	for _, x := range t.Attempts {
		four := x.Addr.Addr().Is4()
		if x.Outcome == report.Connected {
			good[four] = true
		} else {
			bad[four] = append(bad[four], x)
		}
	}
	for _, four := range []bool{false, true} {
		if len(bad[four]) == 0 {
			continue
		}
		x := bad[four][0]
		fam := family(x.Addr.Addr())
		switch {
		case good[four]:
			v.Status = Warn
			j.say(Warn, TCP, TopicTCP, fmt.Sprintf("One of the addresses does not work: %s %s.", x.Addr.Addr(), outcomeText(x.Outcome)),
				"Others of the same kind do. Programs that try only the first address they get fail now and then, depending on the order.")
		case x.Outcome == report.NoRoute:
			v.Why += fmt.Sprintf(" The target also has %s addresses, but this machine has no %s route.", fam, fam)
		default:
			v.Status = Warn
			detail := "Browsers try both and use the one that connects, so they hide this, at the cost of a pause. Programs that try one after the other wait much longer."
			if x.Outcome == report.TimedOut {
				detail = fmt.Sprintf("Connections over %s are dropped in silence. Browsers hide it: they try the other after a quarter of a second (\"happy eyeballs\"). Programs that do not may hang for a minute before they go on.", fam)
			}
			j.say(Warn, TCP, TopicFamilies, fmt.Sprintf("%s is broken here, and %s works.", fam, family(a.Addr.Addr())),
				fmt.Sprintf("%s %s. %s", x.Addr.Addr(), outcomeText(x.Outcome), detail))
		}
	}
	switch {
	case a.Info != nil && a.Time > 900*time.Millisecond && a.Info.RTT < a.Time/2:
		v.Status = Warn
		j.say(Warn, TCP, TopicLoss, "The first packet of the connection was lost.",
			fmt.Sprintf("The connection took %s, but a round trip takes only %s. The system waits a full second before it sends a lost first packet again.", Ms(a.Time), Ms(a.Info.RTT)))
	case a.Time >= slowHandshake:
		v.Status = Warn
		why := "Every step costs at least one such round trip, so everything above is slow. Either the server is far away, or packets wait in a queue on the way: the path shows where the delay begins."
		j.say(Warn, TCP, TopicTime, fmt.Sprintf("A round trip to the target takes %s.", Ms(a.Time)), why)
	}
	return v
}

func outcomeText(o string) string {
	switch o {
	case report.Connected:
		return "connects"
	case report.Refused:
		return "refuses the connection"
	case report.TimedOut:
		return "does not answer"
	case report.Unreachable:
		return "is reported unreachable"
	case report.NoRoute:
		return "has no route from here"
	case report.Reset:
		return "closes the connection at once"
	}
	return "fails"
}

// noneOfOnly is the verdict when only one kind of address was asked for
// (-4, -6) and the name has none of that kind.
func (j *judge) noneOfOnly() (Verdict, bool) {
	n, d := j.r.Only, j.r.DNS
	if n == 0 || d == nil || len(d.Addrs) == 0 || len(ofFamily(d.Addrs, n)) > 0 {
		return Verdict{}, false
	}
	other := 10 - n
	name := j.r.Target.Host
	v := Verdict{Broken, fmt.Sprintf("no IPv%d", n), fmt.Sprintf("-%d", n),
		fmt.Sprintf("You asked for IPv%d only (-%d), and %s has only IPv%d addresses: %s. Without -%d, plumb would connect to them.", n, n, name, other, addrList(d.Addrs), n)}
	j.say(Broken, TCP, TopicFamilies, fmt.Sprintf("%s has no IPv%d address, and -%d asks for IPv%d only.", name, n, n, n),
		fmt.Sprintf("Its addresses are all IPv%d: %s. Many sites still have no IPv6 address, and a few have no IPv4 one. Leave out -%d to use the ones it has.", other, addrList(d.Addrs), n))
	return v, true
}

// noConnection explains why no address accepts connections. The most
// telling outcome counts: an answer says more than silence.
func (j *judge) noConnection(t *report.TCP) Verdict {
	var a report.Attempt
	for _, o := range []string{report.Refused, report.Reset, report.Unreachable, report.TimedOut, report.Other, report.NoRoute} {
		if i := slices.IndexFunc(t.Attempts, func(x report.Attempt) bool { return x.Outcome == o }); i >= 0 {
			a = t.Attempts[i]
			break
		}
	}
	port, host := a.Addr.Port(), a.Addr.Addr()
	var also []string
	for _, x := range t.Attempts {
		if x.Outcome != a.Outcome {
			also = append(also, fmt.Sprintf("%s %s", x.Addr.Addr(), outcomeText(x.Outcome)))
		}
	}
	more := ""
	if len(also) > 0 {
		more = " Of the other addresses, " + and(also) + "."
	}
	p := j.r.Path
	arrived := p != nil && p.Reached && p.Dest == host
	switch a.Outcome {
	case report.Refused:
		detail := fmt.Sprintf("%s answered with a reset (RST): the machine is there and reachable, but no program accepts connections on port %d. The service is stopped, listens on another port, or only on 127.0.0.1. Some firewalls also answer so.", host, port)
		if host.IsLoopback() {
			detail = fmt.Sprintf("This machine answered itself with a reset (RST): nothing listens on port %d. The Machine tab lists what does.", port)
		}
		j.say(Broken, TCP, TopicTCP, fmt.Sprintf("Connection refused: nothing listens on port %d.", port), detail+more)
		return Verdict{Broken, "refused", fmt.Sprintf("port %d", port), "The machine answers, and says no program listens there."}
	case report.Reset:
		j.say(Broken, TCP, TopicTCP, "The connection is closed as soon as it opens.",
			"Something accepted it and reset it at once: a server that limits who may connect, or a filter on the way."+more)
		return Verdict{Broken, "reset", "", "Accepted, then closed at once."}
	case report.Unreachable:
		detail := "A router, or this machine's own network, said that packets cannot be delivered (ICMP unreachable, or no answer to ARP). This is an answer, not silence."
		if p != nil && p.Blocked != "" && len(p.Hops) > 0 {
			detail = fmt.Sprintf("Hop %d, %s, sent the packets back: %s.", len(p.Hops), hopName(p.Hops[len(p.Hops)-1]), p.Blocked)
		} else if host.IsPrivate() || host.IsLinkLocalUnicast() {
			detail += " The address is a private one: check that you are on its network, and that the machine is on. On macOS, a terminal without the Local Network permission (System Settings, Privacy & Security) gets the same answer."
		}
		j.say(Broken, TCP, TopicTCP, host.String()+" cannot be reached.", detail+more)
		return Verdict{Broken, "unreachable", "", "The network said that packets cannot be delivered."}
	case report.NoRoute:
		fam := family(host)
		j.say(Broken, TCP, TopicFamilies, fmt.Sprintf("The target only has %s addresses, and this machine has no %s.", fam, fam),
			fmt.Sprintf("Your network gives this machine no %s route, so it cannot reach them at all. Another network, or a VPN that carries %s, would.", fam, fam)+more)
		return Verdict{Broken, "no route", fam, "This machine has no route for that kind of address."}
	case report.TimedOut:
		detail := "Silence has two common causes, and from here they look the same: a firewall that drops the packets, or no machine at that address."
		why := "No answer came: neither yes nor no."
		if arrived {
			detail = fmt.Sprintf("The machine itself answers probes, so it is up and reachable: a firewall, at the target or just before it, drops what goes to port %d.", port)
		} else if p != nil && len(p.Hops) > 0 {
			detail += fmt.Sprintf(" The path is known up to hop %d, %s.", len(p.Hops), hopName(p.Hops[len(p.Hops)-1]))
		}
		j.say(Broken, TCP, TopicTCP, fmt.Sprintf("No answer from port %d: the packets are dropped.", port), detail+more)
		return Verdict{Broken, "no answer", fmt.Sprintf("in %s", Ms(a.Time)), why}
	}
	j.say(Broken, TCP, TopicTCP, "The connection failed: "+a.Err+".", "The system gave this reason, which plumb has no better explanation for."+more)
	return Verdict{Broken, "failed", "", a.Err}
}

// interceptors are makers of products that open encrypted connections, to
// inspect them or to debug, and sign them again with a certificate of their
// own.
var interceptors = []string{"Zscaler", "Netskope", "Fortinet", "FortiGate", "Palo Alto", "Blue Coat", "Symantec Web", "Sophos", "Check Point", "Cisco Umbrella", "Forcepoint", "WatchGuard", "Barracuda",
	"mitmproxy", "Charles Proxy", "Fiddler", "PortSwigger", "Proxyman", "Kaspersky", "Avast", "AVG ", "Bitdefender", "ESET", "AdGuard"}

// tls judges the handshake and the certificates.
func (j *judge) tls() Verdict {
	if !j.r.Target.TLS() {
		why := "The address is plain HTTP: what is sent can be read and changed by anyone on the way."
		if !j.r.Target.HTTP() {
			why = "The address asks for a TCP connection only. Write https:// or tls:// before it to go on."
		}
		return Verdict{NotAsked, "none", "", why}
	}
	t := j.r.TLS
	if t == nil {
		return j.waiting(TLS)
	}
	if t.Failure != "" {
		return j.noHandshake(t)
	}
	v := Verdict{Status: Fine, Headline: t.Version, Note: Ms(t.Time)}
	if len(t.Chain) == 0 {
		v.Status = Broken
		j.say(Broken, TLS, TopicCerts, "The server sent no certificate.", "Without one there is no telling who answers.")
		return v
	}
	c := t.Chain[0]
	by := ""
	if i := slices.IndexFunc(interceptors, func(s string) bool { return strings.Contains(c.Issuer, s) }); i >= 0 {
		by = strings.TrimSpace(interceptors[i])
	}
	if t.Problem != "" {
		return j.badCertificate(t, c, by, v)
	}
	left := c.NotAfter.Sub(j.now)
	v.Why = fmt.Sprintf("The certificate is for this name, is good for %s more, and %s vouches for it.", Days(left), t.Trusted)
	if by != "" {
		v.Status = Warn
		j.say(Warn, TLS, TopicVPN, "Something between you and the server opens the encryption.",
			fmt.Sprintf("The certificate was issued by %s, which is %s's, not by a public authority. Your company, your antivirus or a debugging proxy reads what passes, and this machine was set up to trust it.", c.Issuer, by))
	}
	life := c.NotAfter.Sub(c.NotBefore)
	if soon := min(14*24*time.Hour, life/5); left < soon {
		v.Status = Warn
		j.say(Warn, TLS, TopicCerts, fmt.Sprintf("The certificate expires in %s.", Days(left)),
			fmt.Sprintf("It ends on %s. Certificates are usually renewed by a program well before; this late, it may have stopped working.", c.NotAfter.Local().Format("January 2, 2006 at 15:04")))
	}
	if a := j.chosen(); a != nil && t.Time > 4*a.Time+400*time.Millisecond {
		v.Status = Warn
		j.say(Warn, TLS, TopicTLS, fmt.Sprintf("The TLS handshake took %s.", Ms(t.Time)),
			fmt.Sprintf("It needs one round trip with TLS 1.3 and two with 1.2, and a round trip is %s here. The rest is the server's own time: it is busy, or fetches the certificate from elsewhere.", Ms(a.Time)))
	}
	return v
}

func (j *judge) chosen() *report.Attempt {
	if t := j.r.TCP; t != nil && t.Chosen >= 0 && t.Chosen < len(t.Attempts) {
		return &t.Attempts[t.Chosen]
	}
	return nil
}

func (j *judge) noHandshake(t *report.TLS) Verdict {
	v := Verdict{Status: Broken, Headline: "no handshake"}
	port := j.r.Target.Port
	switch {
	case t.OnlyOld != "":
		v.Headline, v.Why = t.OnlyOld, "The server speaks no version that is still considered safe."
		j.say(Broken, TLS, TopicTLS, "The server only speaks "+t.OnlyOld+".",
			"Browsers stopped accepting it in 2020: it has known weaknesses. The server needs an update, or TLS 1.2 and 1.3 turned on.")
	case t.Failure == "nottls":
		v.Why = "What answers on this port does not speak TLS."
		j.say(Broken, TLS, TopicTLS, fmt.Sprintf("Port %d does not speak TLS.", port),
			fmt.Sprintf("The connection opens, but the answer is not TLS. It may be plain HTTP (try http://%s), or a protocol that starts in clear text and changes to TLS later, as mail servers do (STARTTLS).", j.r.Target.HostPort()))
	case t.Failure == "alert":
		v.Why = "The server refused the handshake: " + t.Err + "."
		detail := fmt.Sprintf("It sent the alert %q. ", t.Err)
		switch {
		case strings.Contains(t.Err, "unrecognized name"), strings.Contains(t.Err, "internal error"):
			detail += fmt.Sprintf("Servers that hold many sites answer so when they do not know the one asked for (SNI: %s): the name points at a server that was not set up for it.", t.ServerName)
		case strings.Contains(t.Err, "protocol version"):
			detail += "The server and plumb share no version of TLS."
		case strings.Contains(t.Err, "certificate required"), strings.Contains(t.Err, "bad certificate"):
			detail += "It wants the client to show a certificate too (mutual TLS)."
		default:
			detail += "The two found no cipher or setting in common, or the server does not know the name " + t.ServerName + "."
		}
		j.say(Broken, TLS, TopicTLS, "The server refuses the TLS handshake.", detail)
	case t.Failure == "timeout":
		v.Why = "The connection opens, and then nothing comes back."
		detail := "The server accepted the connection and said nothing more. It is stuck or overloaded, or what listens there waits for something else."
		if m := j.r.MTU; m != nil && (m.TooBig > 0 && m.Limit == 0 || m.Limit > 0 && m.Limit < m.Link) {
			detail = fmt.Sprintf("Small packets get through and large ones do not: of those tried, %d bytes was the largest that did. The certificate comes in full-size packets, so this is where it shows (a path MTU black hole). A tunnel or VPN on the way, with ICMP filtered, does this. Lowering this machine's MTU is a way to check.", max(m.Path, m.Limit))
			v.Why = "The connection opens, and then large packets disappear."
		}
		j.say(Broken, TLS, TopicTLS, "The connection opens, but the TLS handshake never finishes.", detail)
	case t.Failure == "closed":
		v.Why = "The server closed the connection in the middle of the handshake."
		j.say(Broken, TLS, TopicTLS, "The connection is cut during the TLS handshake.",
			fmt.Sprintf("It was closed right after plumb said which name it wants (%s). A server with no site by that name may do this, and so do filters that block names: if it works from another network, it is a filter.", t.ServerName))
	default:
		v.Why = t.Err
		j.say(Broken, TLS, TopicTLS, "The TLS handshake failed: "+t.Err+".", "The two sides did not agree. This is the reason the TLS library gave.")
	}
	return v
}

func (j *judge) badCertificate(t *report.TLS, c report.Cert, by string, v Verdict) Verdict {
	v.Status = Broken
	const portal = " On a hotel, airport or café network, it may be the sign-in page answering in the server's place: open any http:// page in a browser."
	switch t.Problem {
	case report.CertExpired:
		ago := Days(j.now.Sub(c.NotAfter))
		v.Headline, v.Why = "expired", fmt.Sprintf("The certificate ended %s ago.", ago)
		j.say(Broken, TLS, TopicCerts, fmt.Sprintf("The certificate expired %s ago.", ago),
			fmt.Sprintf("It was good until %s. Its owner has to renew it; the server may also have a new one on disk and need a reload. If every site seems expired, this machine's clock is wrong: it says %s.", c.NotAfter.Local().Format("January 2, 2006"), j.now.Local().Format("January 2, 2006")))
	case report.CertNotYet:
		v.Headline, v.Why = "not valid yet", "The certificate begins in the future."
		j.say(Broken, TLS, TopicCerts, "The certificate is not valid yet.",
			fmt.Sprintf("It begins on %s, and this machine's clock says %s. Check the clock first: it is the usual cause.", c.NotBefore.Local().Format("January 2, 2006 15:04"), j.now.Local().Format("January 2, 2006 15:04")))
	case report.CertWrongName:
		names := c.Names
		if len(names) == 0 {
			names = []string{c.Subject}
		}
		list := names[:min(3, len(names))]
		v.Headline, v.Why = "wrong name", "The certificate is for "+and(list)+"."
		detail := fmt.Sprintf("It is for %s", and(list))
		if n := len(names) - len(list) + c.MoreNames; n > 0 {
			detail += fmt.Sprintf(" (and %s more)", plural(n, "name"))
		}
		detail += ". The server was not set up for this name, or DNS leads to the wrong server." + portal
		j.say(Broken, TLS, TopicCerts, "The certificate is for another name, not "+t.ServerName+".", detail)
	case report.CertSelf:
		v.Headline, v.Why = "self-signed", "The certificate vouches for itself, and nothing else does."
		j.say(Broken, TLS, TopicCerts, "The certificate is self-signed: no one vouches for it.",
			"Routers, development servers and test machines do this. If it is yours, add it to this machine's trusted certificates. If it should be a public site, do not go on."+portal)
	case report.CertMissing:
		v.Headline, v.Why = "incomplete", "The server left out the intermediate certificate."
		j.say(Broken, TLS, TopicCerts, "The server does not send its whole certificate chain.",
			fmt.Sprintf("It sends its own certificate, but not the one of %s, which signed it. Some browsers fetch the missing one by themselves and hide the mistake; curl, most programs and phones do not. The server should send the full chain (with certbot, fullchain.pem).", c.Issuer))
	case report.CertUnknown:
		v.Headline, v.Why = "not trusted", "It is signed by "+c.Issuer+", which this machine does not trust."
		detail := fmt.Sprintf("It is signed by %s, which is not among the authorities this machine trusts. It may be a company's own authority, whose certificate has to be installed, or someone reading along."+portal, c.Issuer)
		if by != "" {
			detail = fmt.Sprintf("It is signed by %s: %s opens the connection to inspect it, and this machine does not trust it yet. If that is your company's, its certificate has to be installed.", c.Issuer, by)
		}
		j.say(Broken, TLS, TopicCerts, "The certificate comes from an authority this machine does not trust.", detail)
	default:
		v.Headline, v.Why = "not valid", t.Detail
		j.say(Broken, TLS, TopicCerts, "The certificate does not verify.", "The reason given: "+t.Detail+".")
	}
	return v
}

// http judges the answer.
func (j *judge) http() Verdict {
	if !j.r.Target.HTTP() {
		return Verdict{NotAsked, "none", "", "The address does not name HTTP, so no request was sent."}
	}
	h := j.r.HTTP
	if h == nil || len(h.Hops) == 0 {
		return j.waiting(HTTP)
	}
	e := h.Hops[len(h.Hops)-1]
	after := ""
	if n := len(h.Hops) - 1; n > 0 {
		after = " after " + plural(n, "redirect")
	}
	if e.Failure != "" {
		v := Verdict{Broken, "no response", after, "The request got no response: " + e.Err + "."}
		title, detail := "The request got no response.", "The reason given: "+e.Err+"."
		switch e.Failure {
		case "timeout":
			title = "The server accepts the request, and does not answer."
			detail = "The network and the encryption work; what is behind them does not answer in time. The program is stuck or overloaded, or waits for something itself, such as a database."
			v.Why = "The request was sent, and nothing came back."
		case "closed":
			title = "The server closes the connection without an answer."
			detail = "A program that crashes on the request, or a filter that does not like it, does this."
		case "tls":
			title = "A redirect leads to a server with a bad certificate."
			detail = e.URL + ": " + e.Err + "."
		}
		if len(h.Hops) > 1 && e.Failure != "tls" {
			detail += " This was at " + e.URL + "," + after + "."
		}
		j.say(Broken, HTTP, TopicHTTP, title, detail)
		return v
	}
	v := Verdict{Status: Fine, Headline: fmt.Sprintf("%d %s", e.Status, statusText(e.Status)), Note: protoName(e.Proto) + after}
	who := ""
	if c := CDN(e); c != "" {
		who = " It came through " + c + "."
	}
	total := e.Phases.Total()
	v.Why = fmt.Sprintf("%s answered in %s, %s of it waiting for the first byte.%s", hostOnly(e.URL), Ms(total), Ms(e.Phases.Wait), who)
	if h.Stopped != "" {
		v.Status = Warn
		if strings.Contains(h.Stopped, "circle") || strings.Contains(h.Stopped, "too many") {
			v.Status = Broken
		}
		j.say(v.Status, HTTP, TopicHTTP, "The redirects lead nowhere: "+h.Stopped+".",
			fmt.Sprintf("%s were followed, and the last came from %s. A site behind a proxy that does not know the visitor already uses https sends everyone to https for ever; a cookie that plumb does not keep can do the same.", plural(len(h.Hops), "redirect"), e.URL))
		return v
	}
	s, title, detail := judgeStatus(e)
	if s > Fine {
		v.Status = s
		j.say(s, HTTP, TopicHTTP, title, detail+who)
	}
	rtt := time.Duration(0)
	if a := j.chosen(); a != nil {
		rtt = a.Time
	}
	if e.Status < 400 && e.Phases.Wait-rtt > slowServer {
		v.Status = Warn
		j.say(Warn, HTTP, TopicTime, fmt.Sprintf("The server takes %s to begin its answer.", Ms(e.Phases.Wait)),
			fmt.Sprintf("A round trip is %s, so nearly all of that is the server thinking: building the page, or waiting for a database or another service. The network is not the cause.", Ms(rtt)))
	}
	if e.Err != "" {
		v.Status = max(v.Status, Warn)
		j.say(Warn, HTTP, TopicHTTP, "The answer began, but did not finish.", fmt.Sprintf("%d bytes came. Then %s.", e.Bytes, e.Err))
	}
	return v
}

func hostOnly(u string) string {
	_, s, _ := strings.Cut(u, "://")
	s, _, _ = strings.Cut(s, "/")
	return s
}

func protoName(p string) string {
	if p == "HTTP/2.0" {
		return "HTTP/2"
	}
	return p
}

// statusText is what a status is called, briefly enough for a card.
func statusText(c int) string {
	switch c {
	case 200:
		return "OK"
	case 204:
		return "No Content"
	case 301, 308:
		return "Moved"
	case 302, 303, 307:
		return "Found"
	case 304:
		return "Not Modified"
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 405:
		return "Not Allowed"
	case 410:
		return "Gone"
	case 429:
		return "Too Many"
	case 500:
		return "Server Error"
	case 502:
		return "Bad Gateway"
	case 503:
		return "Unavailable"
	case 504:
		return "Gateway Timeout"
	case 511:
		return "Sign In First"
	}
	switch c / 100 {
	case 2:
		return "OK"
	case 3:
		return "Redirect"
	case 4:
		return "Refused"
	}
	return "Error"
}

func judgeStatus(e report.Exchange) (Status, string, string) {
	c := e.Status
	switch {
	case c < 400:
		return Fine, "", ""
	case c == 401 || c == 407:
		return Warn, "The server wants you to sign in (401).", "It works, and gives this address only to those it knows. plumb never sends a login, so this is as far as it goes."
	case c == 403:
		return Warn, "The server answers, and refuses this page (403).", "Every layer works. It forbids this address to everyone, to your address or country, or to programs that are not browsers, which plumb says it is not."
	case c == 404 || c == 410:
		return Warn, fmt.Sprintf("The server answers, but has no such page (%d).", c), "Every layer works; only the path in the address leads nowhere. If it should exist, the request may have reached the wrong site on a shared server."
	case c == 429:
		return Warn, "The server says: too many requests (429).", "It limits how often an address may ask. Others behind the same public address (a company, a mobile network, a VPN) count too." + retry(e)
	case c < 500:
		return Warn, fmt.Sprintf("The server answers, and rejects the request (%d).", c), "Every layer works. The server objects to this request itself."
	case c == 502:
		return Broken, "A proxy answers, but the server behind it does not make sense to it (502).", "What you reach is a proxy or load balancer, and it works. The program behind it is down, refuses connections, or answers with something that is not HTTP."
	case c == 503:
		return Broken, "The service is not available (503).", "The server, or a proxy before it, says it cannot take the request now: it is overloaded, being updated, or has no healthy backend." + retry(e)
	case c == 504:
		return Broken, "A proxy answers, but the server behind it is too slow (504).", "What you reach is a proxy or load balancer, and it works. The program behind it did not answer it in time."
	case c == 511:
		return Broken, "This network wants you to sign in first (511).", "The answer comes from the network you are on, not from the target: a captive portal. Open any http:// page in a browser."
	case c >= 520 && c <= 527:
		return Broken, fmt.Sprintf("Cloudflare answers, but cannot use the server behind it (%d).", c), map[int]string{
			520: "The server behind Cloudflare gave an answer it could not read.", 521: "The server behind Cloudflare refuses its connections: it is down, or its firewall does not let Cloudflare in.",
			522: "Connections from Cloudflare to the server behind it time out.", 523: "Cloudflare cannot reach the server behind it.", 524: "The server behind Cloudflare accepted the request and did not answer in time.",
			525: "The TLS handshake between Cloudflare and the server behind it fails.", 526: "The server behind Cloudflare has a certificate that does not verify."}[c]
	}
	return Broken, fmt.Sprintf("The server failed to answer the request (%d).", c), "Every layer up to the server works. The program itself hit an error: its log will say which."
}

func retry(e report.Exchange) string {
	if s := e.Get("Retry-After"); s != "" {
		return " It says to try again after " + s + ifSo(!strings.Contains(s, " "), " seconds") + "."
	}
	return ""
}

// CDN names the network that answered for the server, going by the headers
// it left, or "".
func CDN(e report.Exchange) string {
	server := strings.ToLower(e.Get("Server"))
	hit := ""
	for _, h := range []string{"Cf-Cache-Status", "X-Cache", "X-Cache-Status"} {
		if v := strings.ToUpper(e.Get(h)); v != "" {
			if strings.Contains(v, "HIT") {
				hit = ", from its cache"
			}
			break
		}
	}
	for _, c := range []struct {
		name string
		ok   bool
	}{
		{"Cloudflare", e.Get("Cf-Ray") != "" || server == "cloudflare"},
		{"Amazon CloudFront", e.Get("X-Amz-Cf-Pop") != "" || strings.Contains(e.Get("Via"), "CloudFront")},
		{"Akamai", e.Get("X-Akamai-Transformed") != "" || strings.Contains(server, "akamai")},
		{"Fastly", strings.HasPrefix(e.Get("X-Served-By"), "cache-")},
		{"Azure Front Door", e.Get("X-Azure-Ref") != ""},
		{"Vercel", e.Get("X-Vercel-Id") != ""},
		{"Netlify", e.Get("X-Nf-Request-Id") != ""},
		{"Fly.io", e.Get("Fly-Request-Id") != ""},
		{"a Varnish cache", e.Get("X-Varnish") != ""},
	} {
		if c.ok {
			return c.name + hit
		}
	}
	if v := e.Get("Via"); v != "" {
		return "a proxy (Via: " + v + ")"
	}
	return ""
}

// extras judges what is not a layer of its own.
func (j *judge) extras() {
	if q := j.r.QUIC; q != nil && !q.Answered {
		j.say(Warn, HTTP, TopicQUIC, "The server offers HTTP/3, but QUIC does not get through.",
			fmt.Sprintf("It is announced by %s, and a QUIC packet to UDP port %d got no answer. Many company networks block UDP 443. Browsers go on with HTTP/2 over TCP, so this costs at most a moment.", q.Advertised, j.r.Target.Port))
	}
	if l := j.r.Load; l != nil && !l.Running && l.Err == "" {
		if s, title, detail := JudgeLoad(l); s > Fine {
			j.say(s, Path, TopicLoad, title, detail)
		}
	}
}

// JudgeLoad says how much a download slows other connections down.
func JudgeLoad(l *report.Load) (s Status, title, detail string) {
	more := l.Loaded - l.Idle
	rate := fmt.Sprintf("%.1f Mbit/s", l.Rate()*8/1e6)
	facts := fmt.Sprintf("Connections took %s on a quiet line, and %s while downloading at %s.", Ms(l.Idle), Ms(l.Loaded), rate)
	switch {
	case l.Loaded == 0 || l.Idle == 0:
		return Unknown, "The delay under load could not be measured.", "No connection succeeded during the download."
	case more > 100*time.Millisecond:
		return Warn, fmt.Sprintf("A busy line adds %s to every round trip.", Ms(more)),
			facts + " Packets wait in a queue that is too long, most often in the router at home (bufferbloat): calls and games stutter while someone downloads. A router with smart queue management (SQM, fq_codel, CAKE) cures it."
	case more > 30*time.Millisecond:
		return Fine, fmt.Sprintf("A busy line adds %s: noticeable, not bad.", Ms(more)), facts
	}
	return Fine, "The line stays quick while busy.", facts + fmt.Sprintf(" This says something about your line only if %s is close to its full speed.", rate)
}

// around adds what may lie behind a problem: a VPN, a proxy. They are named
// only when something is wrong, after it, as things to look at.
func (j *judge) around() {
	l := j.r.Local
	if l == nil || !slices.ContainsFunc(j.out.Findings, func(f Finding) bool { return f.Status == Broken && f.Layer > Local }) {
		return
	}
	if slices.ContainsFunc(l.Routes, func(r report.Route) bool { return r.Tunnel }) {
		j.say(Unknown, Local, TopicVPN, "The traffic goes through a VPN.", "What is wrong may be the VPN's doing: its servers, its DNS or its filters. Try without it, if you may.")
	} else if len(l.Tunnels) > 0 {
		j.say(Unknown, Local, TopicVPN, fmt.Sprintf("A VPN is up (%s), but does not carry this address.", and(l.Tunnels)), "If the target is inside the VPN's network, the VPN is not set up to route it.")
	}
	if len(l.Proxies) > 0 {
		j.say(Unknown, Local, TopicVPN, "This machine is set up to use a proxy.", "plumb connects directly. On a network that allows only the proxy, browsers work where plumb, and much else, does not. Configured: "+and(l.Proxies)+".")
	}
}

// Chosen is the address the layers above TCP used.
func Chosen(r *report.Report) netip.AddrPort {
	if t := r.TCP; t != nil && t.Chosen >= 0 && t.Chosen < len(t.Attempts) {
		return t.Attempts[t.Chosen].Addr
	}
	return netip.AddrPort{}
}
