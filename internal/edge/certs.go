package edge

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/pantech-dynamics/pantech-tunnel/internal/apiwire"
)

// certMinRemaining is how long a certificate must still be valid to be
// taken: one about to expire is refused and the one in use is kept.
const certMinRemaining = time.Hour

// CertStore holds the certificates the edge serves, chosen by SNI: an
// exact name first, then the wildcard one label up.
type CertStore struct {
	mu    sync.RWMutex
	etag  string
	names map[string]*tls.Certificate
	count int
	// earliest is the soonest expiry among the loaded certificates.
	earliest time.Time
}

// NewCertStore returns an empty store.
func NewCertStore() *CertStore {
	return &CertStore{names: map[string]*tls.Certificate{}}
}

// ETag is the loaded document's ETag.
func (s *CertStore) ETag() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.etag
}

// Count is how many certificates are loaded.
func (s *CertStore) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.count
}

// EarliestExpiry is the soonest expiry among the loaded certificates.
func (s *CertStore) EarliestExpiry() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.earliest
}

// GetCertificate is tls.Config.GetCertificate.
func (s *CertStore) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c := s.Lookup(hello.ServerName); c != nil {
		return c, nil
	}
	return nil, fmt.Errorf("no certificate for %q", hello.ServerName)
}

// Lookup returns the certificate for a host name, or nil.
func (s *CertStore) Lookup(name string) *tls.Certificate {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	s.mu.RLock()
	defer s.mu.RUnlock()
	if c, ok := s.names[name]; ok {
		return c
	}
	if i := strings.IndexByte(name, '.'); i > 0 {
		if c, ok := s.names["*"+name[i:]]; ok {
			return c
		}
	}
	return nil
}

// Load checks every certificate of a document and, when at least one is
// good, replaces the store with the good ones. A document whose
// certificates are all unusable leaves the store as it is.
func (s *CertStore) Load(doc apiwire.CertificatesResponse, now time.Time) (loaded int, rejected []error, err error) {
	names := map[string]*tls.Certificate{}
	var earliest time.Time
	for i, c := range doc.Certificates {
		cert, leaf, err := parseCertificate(c, now)
		if err != nil {
			rejected = append(rejected, fmt.Errorf("certificate %d (%s): %w", i, strings.Join(c.Names, ","), err))
			continue
		}
		for _, n := range c.Names {
			names[strings.ToLower(n)] = cert
		}
		if earliest.IsZero() || leaf.NotAfter.Before(earliest) {
			earliest = leaf.NotAfter
		}
		loaded++
	}
	if loaded == 0 {
		return 0, rejected, errors.New("no usable certificate in the document")
	}
	s.mu.Lock()
	s.names, s.etag, s.count, s.earliest = names, doc.ETag, loaded, earliest
	s.mu.Unlock()
	return loaded, rejected, nil
}

// parseCertificate checks that the key matches the leaf, the leaf is valid
// now and for at least certMinRemaining, and covers every listed name.
func parseCertificate(c apiwire.Certificate, now time.Time) (*tls.Certificate, *x509.Certificate, error) {
	if len(c.Names) == 0 {
		return nil, nil, errors.New("no names")
	}
	pair, err := tls.X509KeyPair([]byte(c.CertificatePEM), []byte(c.PrivateKeyPEM))
	if err != nil {
		return nil, nil, fmt.Errorf("certificate and key: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, nil, fmt.Errorf("leaf: %w", err)
	}
	if now.Before(leaf.NotBefore) {
		return nil, nil, errors.New("not valid yet")
	}
	if leaf.NotAfter.Sub(now) < certMinRemaining {
		return nil, nil, errors.New("expired or about to expire")
	}
	for _, n := range c.Names {
		if err := leaf.VerifyHostname(hostnameProbe(n)); err != nil {
			return nil, nil, fmt.Errorf("does not cover %s", n)
		}
	}
	pair.Leaf = leaf
	return &pair, leaf, nil
}

// hostnameProbe turns a wildcard into a concrete name the leaf must cover:
// "*.example.com" is checked as "pantech-probe.example.com".
func hostnameProbe(name string) string {
	if strings.HasPrefix(name, "*.") {
		return "pantech-probe" + name[1:]
	}
	return name
}

const certStateFile = "certificates.json"

// SaveCertState writes the document to dir, readable only by the edge.
func SaveCertState(dir string, doc apiwire.CertificatesResponse) error {
	data, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, certStateFile), data, 0o600)
}

// LoadCertState reads the last good document from dir.
func LoadCertState(dir string) (apiwire.CertificatesResponse, error) {
	var doc apiwire.CertificatesResponse
	data, err := os.ReadFile(filepath.Join(dir, certStateFile))
	if err != nil {
		return doc, err
	}
	err = json.Unmarshal(data, &doc)
	return doc, err
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
