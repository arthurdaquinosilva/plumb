package explain

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/dns"
	"github.com/arthurdaquinosilva/plumb/internal/report"
)

// local judges this machine's side.
func (j *judge) local() Verdict {
	l := j.r.Local
	if l == nil {
		return j.waiting(Local)
	}
	var ok []report.Route
	var dead []string
	for _, r := range l.Routes {
		if r.Err == "" {
			ok = append(ok, r)
		} else {
			dead = append(dead, family(r.Dest))
		}
	}
	if len(ok) == 0 {
		if l.Links == 0 {
			j.say(Broken, Local, TopicLocal, "This machine is not on a network.",
				"No interface, loopback aside, is up with an address that others can answer to. Check the Wi-Fi or the cable first: nothing above can work.")
			return Verdict{Broken, "offline", "", "No interface is up with a usable address."}
		}
		j.say(Broken, Local, TopicLocal, "This machine has no route to the target.",
			"It has a network, but its routing table has no entry that leads to this address, not even a default one. A VPN that was cut off, or a network that gave no gateway (DHCP), does this.")
		return Verdict{Broken, "no route", "", "The routing table has no entry for this address."}
	}
	r := ok[0]
	if t := j.r.TCP; t != nil && t.Chosen >= 0 { // the route in use
		for _, x := range ok {
			if x.Dest.Is4() == t.Attempts[t.Chosen].Addr.Addr().Is4() {
				r = x
				break
			}
		}
	}
	v := Verdict{Status: Fine, Headline: r.Iface, Note: "directly"}
	how := "on the same link, so packets go there without a router"
	if r.Gateway != "" {
		v.Note = "via " + r.Gateway
		how = "through the gateway " + r.Gateway
	}
	if r.Dest.IsLoopback() {
		v.Note, how = "this machine", "inside this machine: nothing leaves it"
	}
	v.Why = fmt.Sprintf("Packets leave through %s, %s.", r.Iface, how)
	if r.Tunnel {
		v.Note = "a VPN"
		v.Why = fmt.Sprintf("Packets leave through %s, a VPN's interface: the path, its delay and perhaps the DNS are the VPN's.", r.Iface)
	}
	if len(dead) > 0 {
		v.Why += fmt.Sprintf(" There is no route for %s here.", and(dead))
	}
	if len(l.Hosts) > 0 && !within(j.r.Target.Host, "localhost") && j.r.DNS != nil && !j.r.DNS.Literal {
		v.Status = Warn
		j.say(Warn, Local, TopicTTL, "The address comes from this machine's /etc/hosts, not from DNS.",
			fmt.Sprintf("/etc/hosts says %s is %s. That wins over DNS, so this machine may go somewhere others do not. Remove the line if it is left over from a test.", j.r.Target.Host, addrList(l.Hosts)))
	}
	return v
}

func family(a netip.Addr) string {
	if a.Is4() {
		return "IPv4"
	}
	return "IPv6"
}

func addrList(a []netip.Addr) string {
	var s []string
	for i, x := range a {
		if i == 3 {
			return strings.Join(s, ", ") + fmt.Sprintf(" and %d more", len(a)-3)
		}
		s = append(s, x.String())
	}
	return and(s)
}

func within(name, zone string) bool { return name == zone || strings.HasSuffix(name, "."+zone) }

// dns judges how the name became addresses.
func (j *judge) dns() Verdict {
	d := j.r.DNS
	if d == nil {
		return j.waiting(DNS)
	}
	if d.Literal {
		return Verdict{Fine, "no lookup", "already an address", "You gave an address, so there was no name to look up."}
	}
	name := j.r.Target.Host
	last := lastStep(d)
	if len(d.Addrs) == 0 {
		return j.noAddress(d, last, name)
	}
	v := Verdict{Status: Fine, Headline: Ms(d.Time), Note: plural(len(d.Addrs), "address")}
	v.Why = fmt.Sprintf("The system's resolver says %s is at %s.", name, addrList(d.Addrs))
	if n := j.r.Only; n != 0 && len(ofFamily(d.Addrs, n)) > 0 {
		v.Why += fmt.Sprintf(" Only the IPv%d ones are used (-%d).", n, n)
	}
	if ttl, ok := lowestTTL(d); ok {
		v.Why += fmt.Sprintf(" Caches may keep that for %s more.", seconds(ttl))
	}

	blocked := !slices.ContainsFunc(d.Addrs, func(a netip.Addr) bool { return !a.IsUnspecified() && !a.IsLoopback() })
	private := !slices.ContainsFunc(d.Addrs, dns.Public)
	var held []netip.Addr // what the name's own servers say
	if last != nil && last.Result == dns.Found {
		for _, r := range last.Records {
			if r.Addr.IsValid() {
				held = append(held, r.Addr)
			}
		}
	}
	public := slices.ContainsFunc(held, dns.Public)
	switch {
	case blocked && !within(name, "localhost") && len(j.hosts()) == 0:
		v.Status = Broken
		j.say(Broken, DNS, TopicTTL, "Your resolver says "+name+" is nowhere, as DNS blockers do.",
			fmt.Sprintf("It answered %s, an address that leads back to this machine. Ad blockers, parental controls and company filters answer so on purpose (Pi-hole, AdGuard, NextDNS).%s", addrList(d.Addrs), ifSo(public, " The name's own servers do have a public address: "+addrList(held)+".")))
	case private && public && len(j.hosts()) == 0:
		v.Status = Warn
		j.say(Warn, DNS, TopicTTL, "Your resolver gives a private address, and the public DNS a public one.",
			fmt.Sprintf("Here %s is %s; for everyone else it is %s. Companies do this on purpose (split DNS), and so do the sign-in pages of hotel and airport networks.", name, addrList(d.Addrs), addrList(held)))
	case d.Time >= slowLookup:
		v.Status = Warn
		j.say(Warn, DNS, TopicTime, fmt.Sprintf("Looking the name up took %s.", Ms(d.Time)),
			"A resolver that has the answer takes a few milliseconds, and one that has to ask around usually less than 200. The first resolver configured may not be answering, so that the second is asked after a timeout. Press r: if the next lookup is quick, only the cache was empty.")
	}
	if s := intercepted(d.Walk); s != nil {
		v.Status = max(v.Status, Warn)
		j.say(Warn, DNS, TopicDNS, "Something on your network answers DNS questions meant for others.",
			fmt.Sprintf("The root server %s (%s) was asked, and the answer was one that only a resolver gives. Some routers and providers take over all traffic to port 53, so the walk from the root shows their answer, not the world's.", s.Server, s.Addr))
	} else if last != nil && len(d.Walk) > 1 && !ended(last.Result) && last.Zone != "." {
		v.Status = max(v.Status, Warn)
		j.say(Warn, DNS, TopicDNS, fmt.Sprintf("The servers that hold %s do not answer well.", last.Zone),
			fmt.Sprintf("Your resolver still has an answer, perhaps from its cache. But of the servers of %s asked directly, none gave one (the last, %s: %s). When caches run out, the name may stop working.", last.Zone, last.Server, stepTrouble(*last)))
	} else if s := slices.IndexFunc(d.Walk, func(s dns.Step) bool {
		return s.Zone != "." && !ended(s.Result) && s.Result != dns.Referral && s.Result != dns.Alias
	}); s >= 0 && last != nil && ended(last.Result) {
		v.Why += fmt.Sprintf(" One of the servers of %s, %s, did not help (%s); another did.", d.Walk[s].Zone, d.Walk[s].Server, stepTrouble(d.Walk[s]))
	}
	return v
}

func ifSo(ok bool, s string) string {
	if ok {
		return s
	}
	return ""
}

func (j *judge) hosts() []netip.Addr {
	if j.r.Local == nil {
		return nil
	}
	return j.r.Local.Hosts
}

// noAddress says why a name has no address.
func (j *judge) noAddress(d *report.DNS, last *dns.Step, name string) Verdict {
	found := last != nil && last.Result == dns.Found
	rcode, nodata := -1, false
	for _, a := range d.Answers {
		if a.Err == "" && !a.DoH && (a.Type == dns.TypeA || a.Type == dns.TypeAAAA) {
			rcode = max(rcode, a.Rcode)
			nodata = a.Rcode == dns.NoError
		}
	}
	private := ""
	if dns.Local(name) {
		private = " The name has the form of a private one: it exists only on the network, or in the VPN, that defines it."
	}
	switch {
	case d.Failure == "timeout":
		v := Verdict{Broken, "no answer", "", "The resolver did not answer in time."}
		servers := "your resolver"
		if l := j.r.Local; l != nil && len(l.Resolvers) > 0 {
			servers = "your resolvers (" + and(l.Resolvers) + ")"
		}
		detail := fmt.Sprintf("Nothing came back from %s. Without DNS no name works, and this one is no exception: the trouble is between this machine and the resolver, or in the resolver.", servers)
		if found {
			detail += " The servers that hold the name do answer when asked directly, so another resolver would help."
		}
		j.say(Broken, DNS, TopicDNS, "The name could not be looked up: the resolver does not answer.", detail)
		return v
	case found:
		j.say(Broken, DNS, TopicTTL, "Your resolver does not find "+name+", but the name exists.",
			fmt.Sprintf("Asked directly, %s, which holds the name, has an answer. Your resolver may still remember from before the name was created, filter it, or refuse an answer whose DNSSEC signature is wrong.", last.Server))
		return Verdict{Broken, "not found here", "", "Your resolver finds no address, though the name's own servers have one."}
	case rcode == dns.NXDomain || rcode < 0 && last != nil && last.Result == dns.NoName:
		detail := "The answer was NXDOMAIN: there is no such name." + private
		if last != nil && last.Result == dns.NoName {
			detail = fmt.Sprintf("The answer was NXDOMAIN, and the servers of %s, which would know, say the same.", zoneName(last.Zone))
			if last.Zone != "." && !strings.Contains(last.Zone, ".") { // com, org: they list what is registered
				detail += fmt.Sprintf(" %s is not registered, or its registration ran out.", registrable(name))
			} else {
				detail += " Look for a typing mistake, or a record that was never created."
			}
		}
		j.say(Broken, DNS, TopicNegative, name+" does not exist.", detail)
		return Verdict{Broken, "NXDOMAIN", "", "There is no such name."}
	case rcode == dns.NoError && nodata:
		j.say(Broken, DNS, TopicNegative, name+" exists, but has no address.",
			"The answer was empty (NODATA): the name has no A and no AAAA record. It may hold other records, such as MX for mail, or the address belongs to another name, such as one beginning with www."+private)
		return Verdict{Broken, "NODATA", "", "The name exists without an address."}
	case rcode > 0:
		j.say(Broken, DNS, TopicNegative, fmt.Sprintf("Your resolver failed to look %s up (%s).", name, dns.RcodeName(rcode)),
			"SERVFAIL means that the resolver asked, and got nothing it could use: the name's servers do not answer, or a DNSSEC signature is wrong. REFUSED means that it will not ask for you."+lastTrouble(last)+private)
		return Verdict{Broken, dns.RcodeName(rcode), "", "The resolver tried, and failed."}
	}
	j.say(Broken, DNS, TopicNegative, "No address was found for "+name+".", "The system's resolver says: "+d.Err+"."+lastTrouble(last)+private)
	return Verdict{Broken, "not found", "", "The resolver found no address."}
}

func lastTrouble(s *dns.Step) string {
	if s == nil || ended(s.Result) {
		return ""
	}
	return fmt.Sprintf(" The walk from the root stopped at the servers of %s: %s.", zoneName(s.Zone), stepTrouble(*s))
}

// registrable guesses the part of a name that is registered: its last two
// labels, which is wrong under co.uk and the like, and then only less
// precise.
func registrable(name string) string {
	l := strings.Split(name, ".")
	return strings.Join(l[max(0, len(l)-2):], ".")
}

func zoneName(z string) string {
	if z == "." {
		return "the root"
	}
	return z
}

func lastStep(d *report.DNS) *dns.Step {
	if len(d.Walk) == 0 {
		return nil
	}
	return &d.Walk[len(d.Walk)-1]
}

// ended reports whether a walk's step answered the question.
func ended(r dns.Result) bool { return r == dns.Found || r == dns.NoName || r == dns.NoData }

func stepTrouble(s dns.Step) string {
	switch s.Result {
	case dns.Silent:
		return "no answer"
	case dns.Referral:
		return "its servers could not be asked"
	case dns.Alias:
		return "too many aliases"
	}
	return s.Err
}

// intercepted finds a sign that port 53 is taken over: a root server never
// answers for anything but the root, and never offers to ask around.
func intercepted(walk []dns.Step) *dns.Step {
	for i, s := range walk {
		if s.Zone == "." && (s.Result == dns.Found || s.Result == dns.Alias || s.RA) {
			return &walk[i]
		}
	}
	return nil
}

// lowestTTL is the shortest time a resolver may keep one of the answers.
func lowestTTL(d *report.DNS) (uint32, bool) {
	ttl, ok := uint32(0), false
	for _, a := range d.Answers {
		if a.DoH || a.Type == dns.TypeHTTPS {
			continue
		}
		for _, r := range a.Records {
			if !ok || r.TTL < ttl {
				ttl, ok = r.TTL, true
			}
		}
	}
	return ttl, ok
}

func seconds(s uint32) string {
	if s < 120 {
		return plural(int(s), "second")
	}
	return Days(time.Duration(s) * time.Second)
}

// nowhere is the verdict on what was measured of a wrong address.
var nowhere = Verdict{NotReached, "not reached", "", "The address DNS gave is not the target's, so what it does says nothing."}

// path judges the routers on the way.
func (j *judge) path() Verdict {
	p := j.r.Path
	if p == nil {
		if n := j.r.Only; n != 0 && j.r.DNS != nil && len(j.r.DNS.Addrs) > 0 && len(ofFamily(j.r.DNS.Addrs, n)) == 0 {
			return Verdict{NotReached, "not traced", "", fmt.Sprintf("There is no IPv%d address to trace the path to.", n)}
		}
		return j.waiting(Path)
	}
	if p.Err != "" && len(p.Hops) == 0 {
		return Verdict{Unknown, "cannot tell", "", "The probes could not be sent: " + p.Err + "."}
	}
	if j.out.Layers[DNS].Status == Broken {
		return nowhere
	}
	works := j.out.Layers[TCP].Status == Fine || j.out.Layers[TCP].Status == Warn
	n := len(p.Hops)
	if n == 0 {
		v := Verdict{Unknown, "no answers", "", "No router answered a probe. Many networks drop them, so this says nothing by itself."}
		if works {
			v.Status = Fine
			v.Why += " TCP gets through, so there is a path."
		}
		return v
	}
	end := p.Hops[n-1]
	v := Verdict{Status: Fine, Headline: plural(n, "hop"), Note: Ms(end.Avg()) + " to the last"}
	if loop := loopAt(p); loop > 0 {
		v.Status = Broken
		v.Headline, v.Why = "a loop", fmt.Sprintf("From hop %d on, packets go round between the same routers.", loop)
		if !works {
			j.say(Broken, Path, TopicPath, fmt.Sprintf("Packets go round in a circle from hop %d on.", loop),
				"The same routers answer again and again: each believes the other is closer to the target. Only whoever runs them can repair it; "+hopName(p.Hops[loop-1])+" is one of them.")
		}
		return v
	}
	if p.Blocked != "" && !works {
		v.Status, v.Headline = Broken, "blocked"
		v.Note = fmt.Sprintf("at hop %d", n)
		v.Why = fmt.Sprintf("Hop %d, %s, says: %s.", n, hopName(end), p.Blocked)
		return v
	}
	if !p.Reached {
		if works {
			v.Headline = fmt.Sprintf("%d+ hops", n)
			v.Why = "The target does not answer probes, which is its choice: TCP gets through, and that decides."
			if p.Blocked != "" {
				v.Why = fmt.Sprintf("Hop %d turns probes away (%s), but TCP gets through, and that decides.", n, p.Blocked)
			}
		} else {
			v.Status, v.Headline = Unknown, fmt.Sprintf("%d+ hops", n)
			v.Why = fmt.Sprintf("The last to answer is hop %d, %s. Beyond it there is silence: the trouble may be there, or the routers after it just do not answer.", n, hopName(end))
		}
		return v
	}
	if from, loss := Loss(p); from > 0 {
		v.Status = Warn
		v.Note = fmt.Sprintf("%.0f%% loss", loss*100)
		v.Why = fmt.Sprintf("%.0f%% of the probes to the target are lost, from hop %d on.", loss*100, from)
		where := fmt.Sprintf("It is first seen at hop %d, %s, and goes on to the target: it happens just before that hop, or on the way back.", from, hopName(p.Hops[from-1]))
		if from == 1 {
			where = "It begins at the first hop: your own network, most often Wi-Fi."
		} else if from == n {
			where = "Only the target shows it: the last link, or a target that answers only so many probes."
		}
		j.say(Warn, Path, TopicLoss, fmt.Sprintf("Packets are lost on the way: %.0f%% of %d probes.", loss*100, end.Sent),
			where+" TCP sends lost packets again, which shows as pauses.")
		return v
	}
	if h := p.Hops[0]; h.Got >= 5 && n > 1 && h.Avg() > slowFirstHop {
		v.Status = Warn
		j.say(Warn, Path, TopicLocal, fmt.Sprintf("The delay begins at home: the first router takes %s.", Ms(h.Avg())),
			"A router in the same building answers within a few milliseconds. Weak or crowded Wi-Fi, or someone filling the line, makes everything behind it slow too. Try a cable, or move closer.")
	}
	v.Why = "Every probe of the target was answered."
	if end.Got < end.Sent {
		v.Why = fmt.Sprintf("%d of %d probes of the target were answered.", end.Got, end.Sent)
	}
	if a, b, d := Jump(p); d > end.Best/2 && d > 5*time.Millisecond {
		v.Why += fmt.Sprintf(" Most of the delay, %s, comes between hops %d and %d: usually distance.", Ms(d), a, b)
	}
	return v
}

// hopName is a hop's router, as well as it is known.
func hopName(h report.Hop) string {
	if len(h.Addrs) == 0 {
		return "a silent router"
	}
	if a := h.Addrs[0]; a.Name != "" {
		return a.Name
	}
	return h.Addrs[0].Addr.String()
}

// Loss is the loss that matters: what continues to the target, and the hop
// it begins at. A hop that answers less than those after it limits its
// answers, and loses nothing. from is 0 when there is none to speak of.
func Loss(p *report.Path) (from int, loss float64) {
	n := len(p.Hops)
	if !p.Reached || n == 0 {
		return 0, 0
	}
	end := p.Hops[n-1]
	if end.Sent-end.Got < minLost || end.Loss() < minLoss {
		return 0, 0
	}
	from = n
	least := end.Loss() // of the hops after the one looked at: loss on the way goes on to the end
	for i := n - 2; i >= 0; i-- {
		h := p.Hops[i]
		if h.Got == 0 {
			continue // silent: it says nothing either way
		}
		if h.Loss() > 1.5*least+0.05 {
			continue // clearly more than later hops lose: it limits its answers, and says nothing either
		}
		least = min(least, h.Loss())
		if h.Loss() < end.Loss()/2 {
			break
		}
		from = i + 1
	}
	return from, end.Loss()
}

// Jump is the pair of hops with the largest rise of the delay that lasts to
// the target. A rise that the next hop does not share is a router that is
// slow to answer, not slow to forward.
func Jump(p *report.Path) (from, to int, rise time.Duration) {
	n := len(p.Hops)
	low := make([]time.Duration, n) // the least delay from here on
	least := time.Duration(1 << 62)
	for i := n - 1; i >= 0; i-- {
		if p.Hops[i].Got > 0 {
			least = min(least, p.Hops[i].Best)
		}
		low[i] = least
	}
	last, at := time.Duration(0), 0
	for i, h := range p.Hops {
		if h.Got == 0 {
			continue
		}
		if d := low[i] - last; d > rise {
			from, to, rise = at, i+1, d
		}
		last, at = low[i], i+1
	}
	return max(from, 0), to, rise
}

// loopAt is the first hop of a routing loop, or 0: the same address at
// three distances or more, each two or more apart.
func loopAt(p *report.Path) int {
	seen := map[netip.Addr][]int{}
	for i, h := range p.Hops {
		if len(h.Addrs) != 1 {
			continue
		}
		a := h.Addrs[0].Addr
		if s := seen[a]; len(s) == 0 || i-s[len(s)-1] >= 2 {
			if seen[a] = append(s, i); len(seen[a]) == 3 {
				return seen[a][0] + 1
			}
		}
	}
	return 0
}

// HopNote says what a hop's answers mean, when they invite a mistake.
func HopNote(p *report.Path, i int) (string, Status) {
	h := p.Hops[i]
	from, _ := Loss(p)
	last := i == len(p.Hops)-1
	switch {
	case p.Blocked != "" && last:
		return p.Blocked, Broken
	case from > 0 && i+1 >= from && h.Got > 0 && h.Got < h.Sent:
		return "loss that reaches the target", Warn
	case h.Got == 0:
		return "does not answer, but forwards", Fine
	case h.Sent-h.Got >= minLost && h.Loss() >= minLoss && !last:
		return "limits its answers: later hops lose less", Fine
	case len(h.Addrs) > 1:
		return plural(len(h.Addrs), "router") + " share the load", Fine
	case !last && h.Got >= 3 && slowToAnswer(p, i):
		return "slow to answer, not to forward", Fine
	case last && p.Reached:
		return "the target", Fine
	}
	return "", Fine
}

func slowToAnswer(p *report.Path, i int) bool {
	for _, h := range p.Hops[i+1:] {
		if h.Got > 0 && h.Best+10*time.Millisecond < p.Hops[i].Best {
			return true
		}
	}
	return false
}

// ofFamily keeps the addresses of family 4 or 6.
func ofFamily(addrs []netip.Addr, family int) []netip.Addr {
	var out []netip.Addr
	for _, a := range addrs {
		if a.Is4() == (family == 4) {
			out = append(out, a)
		}
	}
	return out
}
