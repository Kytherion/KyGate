package guard

// Certificates for mutual TLS between gateways and the Guard, for
// installations with no other way to make them ('kygate guard certs', the
// Team Compose file). The Helm chart makes its own.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// The files WriteCerts writes. The CA's own key is not kept: nothing can sign
// another certificate for this link, and new names or a renewal mean new
// files and a restart of the Guard and the gateways.
const (
	CAFile          = "ca.crt"      // the CA: the gateways' KYGATE_GUARD_TLS_CA, the Guard's --tls-client-ca
	ServerCertFile  = "guard.crt"   // the Guard's --tls-cert
	ServerKeyFile   = "guard.key"   // the Guard's --tls-key
	GatewayCertFile = "gateway.crt" // the gateways' KYGATE_GUARD_TLS_CERT
	GatewayKeyFile  = "gateway.key" // the gateways' KYGATE_GUARD_TLS_KEY
)

// WriteCerts makes a CA, the Guard's server certificate for names (host
// names or IP addresses, the first one also its common name), and the
// gateways' client certificate, valid for valid from now, and writes them to
// dir. Keys are readable by their owner only. It returns the end of validity.
func WriteCerts(dir string, names []string, valid time.Duration) (time.Time, error) {
	if len(names) == 0 {
		return time.Time{}, errors.New("the Guard's certificate needs at least one name or address")
	}
	from := time.Now().Add(-5 * time.Minute) // a little slack for clocks
	until := from.Add(valid)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return time.Time{}, err
	}
	ca := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: "KyGate Guard link CA"},
		NotBefore: from, NotAfter: until, IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return time.Time{}, err
	}
	if ca, err = x509.ParseCertificate(caDER); err != nil {
		return time.Time{}, err
	}
	leaf := func(cn string, usage x509.ExtKeyUsage, names []string) (certPEM, keyPEM []byte, err error) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		t := &x509.Certificate{
			SerialNumber: serial(), Subject: pkix.Name{CommonName: cn}, NotBefore: from, NotAfter: until,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		}
		for _, n := range names {
			if ip := net.ParseIP(n); ip != nil {
				t.IPAddresses = append(t.IPAddresses, ip)
			} else {
				t.DNSNames = append(t.DNSNames, n)
			}
		}
		der, err := x509.CreateCertificate(rand.Reader, t, ca, &key.PublicKey, caKey)
		if err != nil {
			return nil, nil, err
		}
		pk, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, nil, err
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), nil
	}
	serverCert, serverKey, err := leaf(names[0], x509.ExtKeyUsageServerAuth, names)
	if err != nil {
		return time.Time{}, err
	}
	gatewayCert, gatewayKey, err := leaf("kygate-gateway", x509.ExtKeyUsageClientAuth, nil)
	if err != nil {
		return time.Time{}, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- certificates are public; the keys get 0600 below
		return time.Time{}, err
	}
	for _, f := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644},
		{ServerCertFile, serverCert, 0o644},
		{ServerKeyFile, serverKey, 0o600},
		{GatewayCertFile, gatewayCert, 0o644},
		{GatewayKeyFile, gatewayKey, 0o600},
	} {
		path := filepath.Join(dir, f.name)
		os.Remove(path) // a new file takes the mode below; WriteFile keeps an existing file's
		if err := os.WriteFile(path, f.data, f.mode); err != nil {
			return time.Time{}, err
		}
	}
	return until, nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127)) // crypto/rand's Reader never returns an error
	return n
}
