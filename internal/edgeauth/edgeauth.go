// Package edgeauth signs the edge's requests to the Pantech API. The edge
// token never crosses the network: each request carries
//
//	Authorization: PantechEdge edge_id=<id>, ts=<unix seconds>, sig=<hex>
//
// where sig is HMAC-SHA256 keyed with the token's ASCII hex bytes over
// ts "\n" METHOD "\n" path "\n" hex(SHA-256(body)). The API refuses a
// timestamp more than MaxSkew from its clock.
package edgeauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Scheme is the Authorization scheme.
const Scheme = "PantechEdge"

// MaxSkew is how far a request's timestamp may be from the verifier's clock.
const MaxSkew = 300 * time.Second

// Signature computes the hex signature of one request.
func Signature(token string, ts int64, method, path string, body []byte) string {
	bodySum := sha256.Sum256(body)
	mac := hmac.New(sha256.New, []byte(token))
	fmt.Fprintf(mac, "%d\n%s\n%s\n%s", ts, strings.ToUpper(method), path, hex.EncodeToString(bodySum[:]))
	return hex.EncodeToString(mac.Sum(nil))
}

// Header builds the Authorization header value.
func Header(edgeID, token string, ts int64, method, path string, body []byte) string {
	return fmt.Sprintf("%s edge_id=%s, ts=%d, sig=%s", Scheme, edgeID, ts, Signature(token, ts, method, path, body))
}

// Signer returns a function that signs requests for one edge.
func Signer(edgeID, token string, now func() time.Time) func(*http.Request, []byte) error {
	if now == nil {
		now = time.Now
	}
	return func(r *http.Request, body []byte) error {
		r.Header.Set("Authorization", Header(edgeID, token, now().Unix(), r.Method, r.URL.Path, body))
		return nil
	}
}

// Parsed is a parsed Authorization header.
type Parsed struct {
	EdgeID string
	TS     int64
	Sig    string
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
		case "sig":
			p.Sig = v
		default:
			return p, errors.New("unknown authorization field")
		}
	}
	if p.EdgeID == "" || p.TS == 0 || p.Sig == "" {
		return p, errors.New("incomplete authorization")
	}
	return p, nil
}

// Verify checks a request's header against the token for its edge id
// (tokenFor returns "" for an unknown edge). It compares in constant time.
func Verify(value string, tokenFor func(edgeID string) string, now time.Time, method, path string, body []byte) (string, error) {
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
	want := Signature(token, p.TS, method, path, body)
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
