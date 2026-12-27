package edge

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/pantech-dynamics/pantech-tunnel/internal/apiwire"
)

func selfSigned(t *testing.T, names []string, notBefore, notAfter time.Time) (certPEM, keyPEM string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]},
		DNSNames: names, NotBefore: notBefore, NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}))
}

func TestCertStoreSelectsBySNI(t *testing.T) {
	t.Parallel()
	now := time.Now()
	wc, wk := selfSigned(t, []string{"*.pfargotunnel.com"}, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	cc, ck := selfSigned(t, []string{"app.example.com"}, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	s := NewCertStore()
	n, rejected, err := s.Load(apiwire.CertificatesResponse{ETag: `"1"`, Certificates: []apiwire.Certificate{
		{Names: []string{"*.pfargotunnel.com"}, CertificatePEM: wc, PrivateKeyPEM: wk},
		{Names: []string{"app.example.com"}, CertificatePEM: cc, PrivateKeyPEM: ck},
	}}, now)
	if err != nil || n != 2 || len(rejected) != 0 || s.ETag() != `"1"` {
		t.Fatalf("Load = %d %v %v", n, rejected, err)
	}
	for host, wantCN := range map[string]string{"myapp.pfargotunnel.com": "*.pfargotunnel.com", "MyApp.PfargoTunnel.com.": "*.pfargotunnel.com", "app.example.com": "app.example.com"} {
		c, err := s.GetCertificate(&tls.ClientHelloInfo{ServerName: host})
		if err != nil || c.Leaf.Subject.CommonName != wantCN {
			t.Errorf("%s: %v", host, err)
		}
	}
	for _, host := range []string{"a.b.pfargotunnel.com", "pfargotunnel.com", "other.example.com", ""} {
		if _, err := s.GetCertificate(&tls.ClientHelloInfo{ServerName: host}); err == nil {
			t.Errorf("%s: got a certificate", host)
		}
	}
}

func TestCertStoreRefusesBadCertificates(t *testing.T) {
	t.Parallel()
	now := time.Now()
	good, goodKey := selfSigned(t, []string{"*.pfargotunnel.com"}, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	expiring, expKey := selfSigned(t, []string{"*.pfargotunnel.com"}, now.Add(-time.Hour), now.Add(30*time.Minute))
	future, futKey := selfSigned(t, []string{"*.pfargotunnel.com"}, now.Add(time.Hour), now.Add(48*time.Hour))
	_, otherKey := selfSigned(t, []string{"x.example"}, now.Add(-time.Hour), now.Add(48*time.Hour))
	s := NewCertStore()
	if _, _, err := s.Load(apiwire.CertificatesResponse{ETag: "a", Certificates: []apiwire.Certificate{{Names: []string{"*.pfargotunnel.com"}, CertificatePEM: good, PrivateKeyPEM: goodKey}}}, now); err != nil {
		t.Fatal(err)
	}
	bad := []apiwire.Certificate{
		{Names: []string{"*.pfargotunnel.com"}, CertificatePEM: expiring, PrivateKeyPEM: expKey},
		{Names: []string{"*.pfargotunnel.com"}, CertificatePEM: future, PrivateKeyPEM: futKey},
		{Names: []string{"*.pfargotunnel.com"}, CertificatePEM: good, PrivateKeyPEM: otherKey},
		{Names: []string{"bank.example"}, CertificatePEM: good, PrivateKeyPEM: goodKey},
		{Names: nil, CertificatePEM: good, PrivateKeyPEM: goodKey},
		{Names: []string{"*.pfargotunnel.com"}, CertificatePEM: "junk", PrivateKeyPEM: "junk"},
	}
	n, rejected, err := s.Load(apiwire.CertificatesResponse{ETag: "b", Certificates: bad}, now)
	if err == nil || n != 0 || len(rejected) != len(bad) {
		t.Fatalf("bad document: %d %d %v", n, len(rejected), err)
	}
	if s.ETag() != "a" || s.Lookup("x.pfargotunnel.com") == nil {
		t.Fatal("a refused document replaced the good certificates")
	}
}

func TestCertStatePersists(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	doc := apiwire.CertificatesResponse{ETag: "e", Certificates: []apiwire.Certificate{{Names: []string{"a"}, CertificatePEM: "c", PrivateKeyPEM: "k"}}}
	if err := SaveCertState(dir, doc); err != nil {
		t.Fatal(err)
	}
	got, err := LoadCertState(dir)
	if err != nil || got.ETag != "e" || got.Certificates[0].PrivateKeyPEM != "k" {
		t.Fatalf("%+v %v", got, err)
	}
}
