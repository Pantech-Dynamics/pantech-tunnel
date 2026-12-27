// Package edgeauth signs the edge's requests to the Pantech API. The edge
// token never crosses the network: each request carries
//
//	Authorization: PantechEdge edge_id=<id>, ts=<unix seconds>, v=2, sig=<hex>
//
// where sig is HMAC-SHA256 keyed with the token's ASCII hex bytes over
//
//	"PantechEdge-v2" "\n" ts "\n" METHOD "\n" path "\n" canonical query "\n" hex(SHA-256(body))
//
// (see CanonicalQuery). The API refuses a timestamp more than MaxSkew from
// its clock, and any signature version but Version: the version is both a
// header field and the first line of the signed message, so a signature
// made for one version never verifies as another. Version 1 did not cover
// the query string; it was never deployed and is not accepted.
package edgeauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Scheme is the Authorization scheme.
const Scheme = "PantechEdge"

// MaxSkew is how far a request's timestamp may be from the verifier's clock.
const MaxSkew = 300 * time.Second

// Version is the signature version this package signs and accepts.
const Version = "2"

// label starts every signed message (domain separation between versions).
const label = Scheme + "-v" + Version

// MaxQuery bounds the raw query string a signed request may carry.
const MaxQuery = 2048

// CanonicalQuery is a raw query string as it is signed: every key=value
// pair decoded, then percent-encoded again leaving only RFC 3986's
// unreserved characters (A-Z a-z 0-9 - . _ ~) as they are, with upper-case
// hex digits, sorted by key then value and joined with "&". "" for no
// query. A query that does not decode (a bad escape, a semicolon) or is
// longer than MaxQuery is an error: it is refused rather than signed over
// something the API would read differently.
func CanonicalQuery(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if len(raw) > MaxQuery {
		return "", errors.New("query string too long to sign")
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "", errors.New("query string does not decode")
	}
	pairs := make([]string, 0, len(values))
	for key, list := range values {
		for _, value := range list {
			pairs = append(pairs, escape(key)+"="+escape(value))
		}
	}
	sort.Strings(pairs)
	return strings.Join(pairs, "&"), nil
}

// escape percent-encodes everything but the unreserved characters.
func escape(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~':
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		}
	}
	return b.String()
}

// Signature computes the hex signature of one request; canonicalQuery is
// CanonicalQuery's result for the request's raw query.
func Signature(token string, ts int64, method, path, canonicalQuery string, body []byte) string {
	bodySum := sha256.Sum256(body)
	mac := hmac.New(sha256.New, []byte(token))
	fmt.Fprintf(mac, "%s\n%d\n%s\n%s\n%s\n%s", label, ts, strings.ToUpper(method), path, canonicalQuery, hex.EncodeToString(bodySum[:]))
	return hex.EncodeToString(mac.Sum(nil))
}

// Header builds the Authorization header value for a request to path with
// the raw query rawQuery.
func Header(edgeID, token string, ts int64, method, path, rawQuery string, body []byte) (string, error) {
	query, err := CanonicalQuery(rawQuery)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s edge_id=%s, ts=%d, v=%s, sig=%s", Scheme, edgeID, ts, Version, Signature(token, ts, method, path, query, body)), nil
}

// Signer returns a function that signs requests for one edge.
func Signer(edgeID, token string, now func() time.Time) func(*http.Request, []byte) error {
	if now == nil {
		now = time.Now
	}
	return func(r *http.Request, body []byte) error {
		h, err := Header(edgeID, token, now().Unix(), r.Method, r.URL.Path, r.URL.RawQuery, body)
		if err != nil {
			return err
		}
		r.Header.Set("Authorization", h)
		return nil
	}
}

// Parsed is a parsed Authorization header.
type Parsed struct {
	EdgeID  string
	TS      int64
	Version string
	Sig     string
}

// Parse reads an Authorization header value.
func Parse(value string) (Parsed, error) {
	var p Parsed
	rest, ok := strings.CutPrefix(value, Scheme+" ")
	if !ok {
		return p, errors.New("not a PantechEdge authorization")
	}
	seen := map[string]bool{}
	for _, part := range strings.Split(rest, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || seen[k] {
			return p, errors.New("malformed authorization")
		}
		seen[k] = true
		switch k {
		case "edge_id":
			p.EdgeID = v
		case "ts":
			ts, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return p, errors.New("malformed timestamp")
			}
			p.TS = ts
		case "v":
			p.Version = v
		case "sig":
			p.Sig = v
		default:
			return p, errors.New("unknown authorization field")
		}
	}
	if p.EdgeID == "" || p.TS == 0 || p.Sig == "" || p.Version == "" {
		return p, errors.New("incomplete authorization")
	}
	if p.Version != Version {
		return p, errors.New("unsupported signature version")
	}
	return p, nil
}

// Verify checks a request's header against the token for its edge id
// (tokenFor returns "" for an unknown edge), over the method, path, raw
// query and body. It compares in constant time.
func Verify(value string, tokenFor func(edgeID string) string, now time.Time, method, path, rawQuery string, body []byte) (string, error) {
	p, err := Parse(value)
	if err != nil {
		return "", err
	}
	token := tokenFor(p.EdgeID)
	if token == "" {
		return "", errors.New("unknown edge")
	}
	skew := now.Sub(time.Unix(p.TS, 0))
	if skew > MaxSkew || skew < -MaxSkew {
		return "", errors.New("timestamp outside the allowed window")
	}
	query, err := CanonicalQuery(rawQuery)
	if err != nil {
		return "", err
	}
	want := Signature(token, p.TS, method, path, query, body)
	if !hmac.Equal([]byte(want), []byte(p.Sig)) {
		return "", errors.New("signature mismatch")
	}
	return p.EdgeID, nil
}

// DeriveToken is the edge token the platform derives from its secret:
// hex(HMAC-SHA256(secret, "tunnel-edge:" + edgeID)). Used by tests and to
// document the derivation; the edge itself only reads its token file.
func DeriveToken(secret, edgeID string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("tunnel-edge:" + edgeID))
	return hex.EncodeToString(mac.Sum(nil))
}
