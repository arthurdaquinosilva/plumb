package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/plumb/internal/target"
)

// maxNames is how many of a certificate's names are kept: some hold
// hundreds.
const maxNames = 24

// handshake performs a TLS handshake that accepts any certificate, so that
// a bad one can be described, and then verifies it separately. Nothing is
// sent over the connection.
func (l *Live) handshake(ctx context.Context, t target.Target, to netip.AddrPort) *report.TLS {
	out := &report.TLS{ServerName: t.Host}
	if t.IP.IsValid() {
		out.ServerName = t.IP.WithZone("").String()
	}
	cfg := &tls.Config{ServerName: out.ServerName, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	if t.Scheme == "https" {
		cfg.NextProtos = []string{"h2", "http/1.1"}
	}
	start := time.Now()
	st, took, err := l.shake(ctx, to, cfg)
	out.Time = took
	if err != nil {
		out.Failure, out.Err = tlsFailure(err)
		if out.Failure == "alert" || out.Failure == "closed" {
			old := cfg.Clone()
			old.MinVersion = tls.VersionTLS10
			old.MaxVersion = tls.VersionTLS11
			if st, _, err := l.shake(ctx, to, old); err == nil {
				out.OnlyOld = tls.VersionName(st.Version)
			}
		}
		l.trace("tls "+to.String(), start, out.Err)
		return out
	}
	out.Version, out.Cipher, out.ALPN = tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite), st.NegotiatedProtocol
	if st.CurveID != 0 {
		out.Curve = st.CurveID.String()
	}
	now := time.Now()
	for _, c := range st.PeerCertificates {
		out.Chain = append(out.Chain, describe(c))
	}
	out.Trusted, out.Problem, out.Detail = l.verify(st.PeerCertificates, out.ServerName, now)
	l.trace("tls "+to.String(), start, out.Version+" "+out.Problem)
	return out
}

func (l *Live) shake(ctx context.Context, to netip.AddrPort, cfg *tls.Config) (tls.ConnectionState, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, l.wait(handshakeTimeout))
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", to.String())
	if err != nil {
		return tls.ConnectionState{}, 0, err
	}
	defer c.Close()
	tc := tls.Client(c, cfg)
	start := time.Now()
	err = tc.HandshakeContext(ctx)
	return tc.ConnectionState(), time.Since(start), err
}

// tlsFailure sorts the reasons a handshake does not complete.
func tlsFailure(err error) (kind, text string) {
	var rh tls.RecordHeaderError
	var op *net.OpError
	switch {
	case errors.As(err, &rh):
		return "nottls", "the answer is not TLS"
	case errors.As(err, &op) && op.Op == "remote error": // an alert (RFC 8446 §6)
		return "alert", strings.TrimPrefix(op.Err.Error(), "tls: ")
	}
	switch outcome(err) {
	case report.TimedOut:
		return "timeout", "no answer in time"
	case report.Reset:
		return "closed", cause(err)
	}
	if c := cause(err); c == "the server closed the connection" {
		return "closed", c
	}
	return "error", strings.TrimPrefix(cause(err), "tls: ")
}

// verify checks the certificates as a browser would, and names the first
// problem. The system's verifier reports only one, and says little about a
// missing intermediate, so the common ones are looked for here.
func (l *Live) verify(chain []*x509.Certificate, name string, now time.Time) (trusted, problem, detail string) {
	if len(chain) == 0 {
		return "", report.CertOther, "the server sent no certificate"
	}
	leaf := chain[0]
	opts := x509.VerifyOptions{DNSName: name, Roots: l.roots, Intermediates: x509.NewCertPool(), CurrentTime: now}
	for _, c := range chain[1:] {
		opts.Intermediates.AddCert(c)
	}
	chains, err := leaf.Verify(opts)
	if err == nil {
		if c := chains[0]; len(c) > 0 {
			trusted = nameOf(c[len(c)-1])
		}
		return trusted, "", ""
	}
	detail = strings.TrimPrefix(err.Error(), "x509: ")
	switch {
	case now.After(leaf.NotAfter):
		return "", report.CertExpired, detail
	case now.Before(leaf.NotBefore):
		return "", report.CertNotYet, detail
	case leaf.VerifyHostname(name) != nil:
		return "", report.CertWrongName, detail
	case selfSigned(leaf):
		return "", report.CertSelf, detail
	}
	for _, c := range chain[1:] {
		if now.After(c.NotAfter) && !selfSigned(c) {
			return "", report.CertOther, "the intermediate certificate " + nameOf(c) + " expired on " + c.NotAfter.Format("2006-01-02")
		}
	}
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) || strings.Contains(detail, "not trusted") || strings.Contains(detail, "unknown authority") {
		if last := chain[len(chain)-1]; len(chain) == 1 && !selfSigned(last) && len(last.IssuingCertificateURL) > 0 {
			return "", report.CertMissing, detail
		}
		return "", report.CertUnknown, detail
	}
	return "", report.CertOther, detail
}

func selfSigned(c *x509.Certificate) bool {
	return string(c.RawSubject) == string(c.RawIssuer) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

func nameOf(c *x509.Certificate) string {
	switch {
	case c.Subject.CommonName != "" && len(c.Subject.Organization) > 0 && !strings.Contains(c.Subject.CommonName, c.Subject.Organization[0]) && c.IsCA:
		return c.Subject.CommonName + " (" + c.Subject.Organization[0] + ")"
	case c.Subject.CommonName != "":
		return c.Subject.CommonName
	case len(c.Subject.Organization) > 0:
		return c.Subject.Organization[0]
	case len(c.DNSNames) > 0:
		return c.DNSNames[0]
	}
	return "unnamed"
}

func describe(c *x509.Certificate) report.Cert {
	out := report.Cert{Subject: nameOf(c), NotBefore: c.NotBefore, NotAfter: c.NotAfter, Signature: c.SignatureAlgorithm.String(), CA: c.IsCA, Self: selfSigned(c)}
	out.Issuer = nameOf(&x509.Certificate{Subject: c.Issuer, IsCA: true})
	out.Names = append(out.Names, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		out.Names = append(out.Names, ip.String())
	}
	if len(out.Names) > maxNames {
		out.Names, out.MoreNames = out.Names[:maxNames:maxNames], len(out.Names)-maxNames
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		out.Key = fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		out.Key = "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		out.Key = "Ed25519"
	default:
		out.Key = c.PublicKeyAlgorithm.String()
	}
	return out
}
