package ct

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Source fetches the issuances for one domain.
type Source interface {
	Name() string
	// Fetch returns the unexpired issuances for domain (and its
	// subdomains when subdomains is true).
	Fetch(ctx context.Context, domain string, subdomains bool) ([]*Cert, error)
}

// HTTP performs GET requests with a per-request timeout, bounded retries
// with exponential backoff on transient failures (network errors, 429,
// 5xx) and a response size limit.
type HTTP struct {
	Client    *http.Client
	Timeout   time.Duration // per attempt; default 60s
	Retries   int           // extra attempts; default 2
	Backoff   time.Duration // first backoff; default 2s
	MaxBytes  int64         // default 256 MiB
	UserAgent string
	// Log, when non-nil, receives one line per request.
	Log io.Writer
	// sleep is replaced in tests.
	sleep func(context.Context, time.Duration) error
}

// ErrStatus is wrapped by errors caused by a non-2xx HTTP status.
var ErrStatus = errors.New("unexpected HTTP status")

func (h *HTTP) get(ctx context.Context, rawURL string, hdr http.Header) ([]byte, http.Header, error) {
	client := h.Client
	if client == nil {
		client = &http.Client{}
	}
	timeout := h.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	backoff := h.Backoff
	if backoff <= 0 {
		backoff = 2 * time.Second
	}
	maxBytes := h.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 256 << 20
	}
	sleep := h.sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	var lastErr error
	for attempt := 0; attempt <= max(h.Retries, 0); attempt++ {
		if attempt > 0 {
			wait := backoff << (attempt - 1)
			var se *statusError
			if errors.As(lastErr, &se) && se.retryAfter > 0 {
				wait = min(se.retryAfter, 2*time.Minute)
			}
			if err := sleep(ctx, wait); err != nil {
				return nil, nil, err
			}
		}
		body, rh, err := h.once(ctx, client, rawURL, hdr, timeout, maxBytes)
		if h.Log != nil {
			if err != nil {
				fmt.Fprintf(h.Log, "GET %s: %v\n", redactURL(rawURL), err)
			} else {
				fmt.Fprintf(h.Log, "GET %s: %d bytes\n", redactURL(rawURL), len(body))
			}
		}
		if err == nil {
			return body, rh, nil
		}
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		lastErr = err
		if !retryable(err) {
			break
		}
	}
	return nil, nil, lastErr
}

type statusError struct {
	code       int
	msg        string
	retryAfter time.Duration
}

func (e *statusError) Error() string {
	if e.msg != "" {
		return fmt.Sprintf("HTTP %d: %s", e.code, e.msg)
	}
	return fmt.Sprintf("HTTP %d", e.code)
}

func (e *statusError) Unwrap() error { return ErrStatus }

func retryable(err error) bool {
	var se *statusError
	if errors.As(err, &se) {
		return se.code == http.StatusTooManyRequests || se.code >= 500
	}
	var tooBig *tooLargeError
	return !errors.As(err, &tooBig)
}

type tooLargeError struct{ limit int64 }

func (e *tooLargeError) Error() string {
	return fmt.Sprintf("response larger than %d bytes", e.limit)
}

func (h *HTTP) once(ctx context.Context, client *http.Client, rawURL string, hdr http.Header, timeout time.Duration, maxBytes int64) ([]byte, http.Header, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	req.Header.Set("Accept", "application/json")
	if h.UserAgent != "" {
		req.Header.Set("User-Agent", h.UserAgent)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("reading response: %w", err)
	}
	if int64(len(body)) > maxBytes {
		return nil, nil, &tooLargeError{maxBytes}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		se := &statusError{code: resp.StatusCode, msg: errorMessage(body)}
		if ra, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && ra > 0 {
			se.retryAfter = time.Duration(ra) * time.Second
		}
		return nil, nil, se
	}
	return body, resp.Header, nil
}

// errorMessage extracts a short message from an error body: Cert Spotter
// returns {"code":..,"message":..}; crt.sh returns HTML.
func errorMessage(body []byte) string {
	var e struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &e) == nil && (e.Code != "" || e.Message != "") {
		return strings.TrimSpace(e.Code + " " + e.Message)
	}
	return ""
}

func redactURL(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return s
	}
	u.User = nil
	return u.String()
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// InScope reports whether name is domain or one of its subdomains (only
// domain itself when subdomains is false). A wildcard name "*.x" is in
// scope when x is.
func InScope(name, domain string, subdomains bool) bool {
	name = strings.TrimPrefix(name, "*.")
	if name == domain {
		return true
	}
	return subdomains && strings.HasSuffix(name, "."+domain)
}

func anyInScope(c *Cert, domain string, subdomains bool) bool {
	for _, n := range c.DNSNames {
		if InScope(n, domain, subdomains) {
			return true
		}
	}
	return false
}

// ---- crt.sh -------------------------------------------------------------

// CrtSh queries the crt.sh JSON interface.
type CrtSh struct {
	HTTP *HTTP
	// BaseURL defaults to https://crt.sh/.
	BaseURL string
	// Now is used to drop expired certificates; defaults to time.Now.
	Now func() time.Time
}

// Name implements Source.
func (s *CrtSh) Name() string { return "crtsh" }

type crtshEntry struct {
	ID             int64  `json:"id"`
	IssuerCAID     int64  `json:"issuer_ca_id"`
	IssuerName     string `json:"issuer_name"`
	CommonName     string `json:"common_name"`
	NameValue      string `json:"name_value"`
	EntryTimestamp string `json:"entry_timestamp"`
	NotBefore      string `json:"not_before"`
	NotAfter       string `json:"not_after"`
	SerialNumber   string `json:"serial_number"`
}

// Fetch implements Source. It sends one identity query for the domain
// itself and, with subdomains, one for "%.domain"; crt.sh's
// deduplicate=Y folds precertificates into their certificates.
func (s *CrtSh) Fetch(ctx context.Context, domain string, subdomains bool) ([]*Cert, error) {
	queries := []string{domain}
	if subdomains {
		queries = append(queries, "%."+domain)
	}
	base := s.BaseURL
	if base == "" {
		base = "https://crt.sh/"
	}
	var all []*Cert
	for _, q := range queries {
		v := url.Values{"q": {q}, "output": {"json"}, "exclude": {"expired"}, "deduplicate": {"Y"}}
		body, _, err := s.HTTP.get(ctx, base+"?"+v.Encode(), nil)
		if err != nil {
			return nil, fmt.Errorf("crt.sh query %q: %w", q, err)
		}
		certs, err := ParseCrtSh(body, "crtsh")
		if err != nil {
			return nil, fmt.Errorf("crt.sh query %q: %w", q, err)
		}
		all = append(all, certs...)
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	var out []*Cert
	for _, c := range Merge(all) {
		if c.NotAfter.After(now()) && anyInScope(c, domain, subdomains) {
			out = append(out, c)
		}
	}
	return out, nil
}

var crtshLayouts = []string{"2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05Z07:00", "2006-01-02 15:04:05"}

func parseCrtshTime(s string) (time.Time, error) {
	for _, l := range crtshLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("bad timestamp %q", s)
}

// ParseCrtSh decodes a crt.sh JSON answer. An empty body (crt.sh's answer
// when nothing matches, on some versions) is an empty list.
func ParseCrtSh(body []byte, source string) ([]*Cert, error) {
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil, nil
	}
	var entries []crtshEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("decoding crt.sh JSON: %w", err)
	}
	var out []*Cert
	for _, e := range entries {
		nb, err := parseCrtshTime(e.NotBefore)
		if err != nil {
			return nil, fmt.Errorf("crt.sh id %d: not_before: %w", e.ID, err)
		}
		na, err := parseCrtshTime(e.NotAfter)
		if err != nil {
			return nil, fmt.Errorf("crt.sh id %d: not_after: %w", e.ID, err)
		}
		names := strings.Split(e.NameValue, "\n")
		if strings.Contains(e.CommonName, ".") {
			names = append(names, e.CommonName)
		}
		c := &Cert{
			Sources:   []string{fmt.Sprintf("%s:%d", source, e.ID)},
			Issuer:    e.IssuerName,
			Serial:    NormSerial(e.SerialNumber),
			DNSNames:  normNames(names),
			NotBefore: nb,
			NotAfter:  na,
		}
		if lt, err := parseCrtshTime(e.EntryTimestamp); err == nil {
			c.LoggedAt = lt
		}
		c.IssuerOrg, c.IssuerCN = dnParts(e.IssuerName)
		c.setKey(fmt.Sprintf("%s:%d", source, e.ID))
		out = append(out, c)
	}
	return out, nil
}

// ---- Cert Spotter -------------------------------------------------------

// CertSpotter queries the SSLMate Cert Spotter API v1.
type CertSpotter struct {
	HTTP *HTTP
	// BaseURL defaults to https://api.certspotter.com/v1/issuances.
	BaseURL string
	// Token is an optional API key, sent as a bearer token.
	Token string
	// MaxPages bounds pagination; default 200.
	MaxPages int
	Now      func() time.Time
}

// Name implements Source.
func (s *CertSpotter) Name() string { return "certspotter" }

type csIssuance struct {
	ID         string    `json:"id"`
	TBSSHA256  string    `json:"tbs_sha256"`
	CertSHA256 string    `json:"cert_sha256"`
	DNSNames   []string  `json:"dns_names"`
	PubkeySHA  string    `json:"pubkey_sha256"`
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	Revoked    bool      `json:"revoked"`
	CertDER    string    `json:"cert_der"`
	Issuer     *struct {
		FriendlyName string   `json:"friendly_name"`
		Name         string   `json:"name"`
		CAADomains   []string `json:"caa_domains"`
	} `json:"issuer"`
	Revocation *struct {
		Time *string `json:"time"`
	} `json:"revocation"`
}

// Fetch implements Source. Pages are requested with after=<last id> until
// an empty page.
func (s *CertSpotter) Fetch(ctx context.Context, domain string, subdomains bool) ([]*Cert, error) {
	base := s.BaseURL
	if base == "" {
		base = "https://api.certspotter.com/v1/issuances"
	}
	maxPages := s.MaxPages
	if maxPages <= 0 {
		maxPages = 200
	}
	var hdr http.Header
	if s.Token != "" {
		hdr = http.Header{"Authorization": {"Bearer " + s.Token}}
	}
	var all []*Cert
	after := ""
	for page := 0; ; page++ {
		if page >= maxPages {
			return nil, fmt.Errorf("certspotter: more than %d pages for %s, giving up", maxPages, domain)
		}
		v := url.Values{
			"domain":             {domain},
			"include_subdomains": {strconv.FormatBool(subdomains)},
			"match_wildcards":    {"true"},
			"expand":             {"dns_names", "issuer", "issuer.caa_domains", "revocation", "cert_der"},
		}
		if after != "" {
			v.Set("after", after)
		}
		body, _, err := s.HTTP.get(ctx, base+"?"+v.Encode(), hdr)
		if err != nil {
			return nil, fmt.Errorf("certspotter %s: %w", domain, err)
		}
		certs, last, err := ParseCertSpotter(body, "certspotter")
		if err != nil {
			return nil, fmt.Errorf("certspotter %s: %w", domain, err)
		}
		if len(certs) == 0 {
			break
		}
		if last == after {
			return nil, fmt.Errorf("certspotter %s: pagination did not advance", domain)
		}
		all = append(all, certs...)
		after = last
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	var out []*Cert
	for _, c := range Merge(all) {
		if c.NotAfter.After(now()) && anyInScope(c, domain, subdomains) {
			out = append(out, c)
		}
	}
	return out, nil
}

// ParseCertSpotter decodes one page of Cert Spotter issuances and returns
// the id of the last one (for pagination).
func ParseCertSpotter(body []byte, source string) ([]*Cert, string, error) {
	var items []csIssuance
	if err := json.Unmarshal(body, &items); err != nil {
		return nil, "", fmt.Errorf("decoding Cert Spotter JSON: %w", err)
	}
	var out []*Cert
	last := ""
	for _, it := range items {
		last = it.ID
		src := source + ":" + it.ID
		var c *Cert
		if it.CertDER != "" {
			der, err := base64.StdEncoding.DecodeString(it.CertDER)
			if err != nil {
				return nil, "", fmt.Errorf("issuance %s: cert_der: %w", it.ID, err)
			}
			x, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, "", fmt.Errorf("issuance %s: cert_der: %w", it.ID, err)
			}
			c = FromX509(x, src)
		} else {
			c = &Cert{Sources: []string{src}, DNSNames: normNames(it.DNSNames), NotBefore: it.NotBefore.UTC(), NotAfter: it.NotAfter.UTC()}
		}
		if it.CertSHA256 != "" {
			c.CertSHA256 = strings.ToLower(it.CertSHA256)
		}
		if c.SPKISHA256 == "" {
			c.SPKISHA256 = strings.ToLower(it.PubkeySHA)
		}
		if len(it.DNSNames) > 0 {
			c.DNSNames = normNames(append(c.DNSNames, it.DNSNames...))
		}
		if it.Issuer != nil {
			c.IssuerFriendly = it.Issuer.FriendlyName
			c.IssuerCAADomains = it.Issuer.CAADomains
			if c.Issuer == "" {
				c.Issuer = it.Issuer.Name
				c.IssuerOrg, c.IssuerCN = dnParts(it.Issuer.Name)
			}
		}
		c.Revoked = it.Revoked || (it.Revocation != nil && it.Revocation.Time != nil && *it.Revocation.Time != "")
		key := ""
		if it.TBSSHA256 != "" {
			key = "tbs:" + strings.ToLower(it.TBSSHA256)
		}
		c.setKey(key)
		out = append(out, c)
	}
	return out, last, nil
}
