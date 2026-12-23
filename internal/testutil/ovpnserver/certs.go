// Package ovpnserver creates the keys and configs for a real OpenVPN test
// server, and on Linux runs it inside a network namespace.
package ovpnserver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// PKI holds PEM encoded certificates and keys for one test server.
type PKI struct {
	CA                    string
	ServerCert, ServerKey string
	ClientCert, ClientKey string
}

func pemBlock(typ string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
}

func issue(template, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, string, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, "", "", err
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	template.SerialNumber = serial
	template.NotBefore = time.Now().Add(-time.Hour)
	template.NotAfter = time.Now().Add(24 * time.Hour)
	if parent == nil {
		parent, parentKey = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		return nil, nil, "", "", err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, "", "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, "", "", err
	}
	return cert, key, pemBlock("CERTIFICATE", der), pemBlock("PRIVATE KEY", keyDER), nil
}

// NewPKI creates a CA, a server certificate (with the TLS server usage that
// "remote-cert-tls server" checks) and a client certificate.
func NewPKI() (*PKI, error) {
	ca, caKey, caPEM, _, err := issue(&x509.Certificate{
		Subject:               pkix.Name{CommonName: "Green Ping Client Test CA"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, nil)
	if err != nil {
		return nil, err
	}
	_, _, srvPEM, srvKey, err := issue(&x509.Certificate{
		Subject:     pkix.Name{CommonName: "server"},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca, caKey)
	if err != nil {
		return nil, err
	}
	_, _, cliPEM, cliKey, err := issue(&x509.Certificate{
		Subject:     pkix.Name{CommonName: "client"},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, ca, caKey)
	if err != nil {
		return nil, err
	}
	return &PKI{CA: caPEM, ServerCert: srvPEM, ServerKey: srvKey, ClientCert: cliPEM, ClientKey: cliKey}, nil
}

func inline(tag, body string) string {
	return fmt.Sprintf("<%s>\n%s\n</%s>\n", tag, strings.TrimSpace(body), tag)
}

// ServerOptions describe the test server.
type ServerOptions struct {
	Port  int
	Proto string // udp (default) or tcp
	// Subnet is the VPN network, e.g. "10.98.0.0 255.255.255.0".
	Subnet string
	// AuthScript, when set, is the path of an auth-user-pass-verify script
	// (via-file); the client must then send a username and password.
	AuthScript string
	// Push lists options pushed to clients (e.g. "redirect-gateway def1").
	Push []string
	// Extra are more config lines.
	Extra []string
}

// ServerConfig returns the server's config text.
func (p *PKI) ServerConfig(o ServerOptions) string {
	proto := o.Proto
	if proto == "" {
		proto = "udp"
	}
	if proto == "tcp" {
		proto = "tcp-server"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "port %d\nproto %s\ndev tun\ntopology subnet\nserver %s\n", o.Port, proto, o.Subnet)
	b.WriteString("dh none\nkeepalive 2 10\nverb 3\npersist-key\npersist-tun\n")
	for _, l := range o.Extra {
		b.WriteString(l + "\n")
	}
	for _, p := range o.Push {
		fmt.Fprintf(&b, "push %q\n", p)
	}
	if o.AuthScript != "" {
		fmt.Fprintf(&b, "script-security 2\nauth-user-pass-verify %s via-file\n", o.AuthScript)
	}
	b.WriteString(inline("ca", p.CA))
	b.WriteString(inline("cert", p.ServerCert))
	b.WriteString(inline("key", p.ServerKey))
	return b.String()
}

// ClientConfig returns a client profile for the server at host:port.
func (p *PKI) ClientConfig(host string, port int, proto string, withAuth bool) string {
	if proto == "" {
		proto = "udp"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "client\ndev tun\nproto %s\nremote %s %d\nnobind\nremote-cert-tls server\nconnect-retry 1\n", proto, host, port)
	if withAuth {
		b.WriteString("auth-user-pass\n")
	}
	b.WriteString(inline("ca", p.CA))
	b.WriteString(inline("cert", p.ClientCert))
	b.WriteString(inline("key", p.ClientKey))
	return b.String()
}
