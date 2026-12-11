// Package deploy reads tlsaudit JSON reports and tells which CT-logged
// certificates are actually served by the audited endpoints.
package deploy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/ct"
)

// Served is one leaf certificate seen on one endpoint.
type Served struct {
	Endpoint string
	// Name is the name tlsaudit connected to (SNI), "" for IP targets.
	Name      string
	Serial    string
	SHA256    string
	DNSNames  []string
	NotBefore time.Time
}

// Inventory is what tlsaudit saw in production.
type Inventory struct {
	Served []Served
	// Names are the names tlsaudit audited successfully (SNI / target
	// names with a certificate), which define the scope in which "not
	// deployed" can be asserted. Unreachable endpoints do not count.
	Names map[string]bool
	// Endpoints counts endpoints with a certificate.
	Endpoints int
}

type report struct {
	Target      string `json:"target"`
	Name        string `json:"name"`
	ServerName  string `json:"server_name"`
	Error       string `json:"error"`
	Certificate *struct {
		Serial    string    `json:"serial"`
		SHA256    string    `json:"sha256_fingerprint"`
		DNSNames  []string  `json:"dns_names"`
		NotBefore time.Time `json:"not_before"`
	} `json:"certificate"`
}

// Load reads one or more tlsaudit --json files (each an array of reports,
// or a single report object).
func Load(paths ...string) (*Inventory, error) {
	inv := &Inventory{Names: map[string]bool{}}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		if err := inv.add(b); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
	}
	return inv, nil
}

func (inv *Inventory) add(b []byte) error {
	var reps []report
	t := strings.TrimSpace(string(b))
	switch {
	case strings.HasPrefix(t, "["):
		if err := json.Unmarshal(b, &reps); err != nil {
			return fmt.Errorf("decoding tlsaudit JSON: %w", err)
		}
	case strings.HasPrefix(t, "{"):
		var r report
		if err := json.Unmarshal(b, &r); err != nil {
			return fmt.Errorf("decoding tlsaudit JSON: %w", err)
		}
		reps = []report{r}
	default:
		return errors.New("not a tlsaudit --json output")
	}
	for _, r := range reps {
		if r.Target == "" && r.Name == "" {
			return errors.New("not a tlsaudit --json output (report without target)")
		}
		name := ct.NormName(r.ServerName)
		if name == "" {
			name = ct.NormName(r.Name)
		}
		if name != "" && ct.LooksLikeIP(name) {
			name = ""
		}
		if r.Certificate == nil || r.Error != "" {
			continue
		}
		if name != "" {
			inv.Names[name] = true
		}
		inv.Endpoints++
		var names []string
		for _, n := range r.Certificate.DNSNames {
			if n = ct.NormName(n); n != "" {
				names = append(names, n)
			}
		}
		sort.Strings(names)
		inv.Served = append(inv.Served, Served{
			Endpoint:  r.Target,
			Name:      name,
			Serial:    ct.NormSerial(r.Certificate.Serial),
			SHA256:    strings.ToLower(strings.ReplaceAll(r.Certificate.SHA256, ":", "")),
			DNSNames:  names,
			NotBefore: r.Certificate.NotBefore,
		})
	}
	return nil
}

// Status of a CT certificate against the inventory.
type Status string

// Statuses.
const (
	Deployed    Status = "deployed"
	Superseded  Status = "superseded"
	Recent      Status = "recent"
	NotDeployed Status = "not-deployed"
	OutOfScope  Status = "out-of-scope"
)

// Result is the deployment status of one certificate.
type Result struct {
	Status Status `json:"status"`
	// Endpoints serving the certificate (Deployed) or its successor
	// (Superseded).
	Endpoints []string `json:"endpoints,omitempty"`
}

// Match finds where c is served. A certificate that is not served is:
//   - out of scope when none of its names was audited successfully by
//     tlsaudit (unreachable endpoints prove nothing);
//   - superseded when every endpoint of every audited name of c serves a
//     newer certificate valid for that name (a renewed certificate);
//   - recent when it was issued less than grace ago (renewal in
//     progress);
//   - not deployed otherwise: a valid certificate for audited names that
//     nobody serves, which deserves an explanation.
func (inv *Inventory) Match(c *ct.Cert, now time.Time, grace time.Duration) Result {
	var eps []string
	for _, s := range inv.Served {
		if (c.Serial != "" && s.Serial == c.Serial) || (c.CertSHA256 != "" && s.SHA256 == c.CertSHA256) {
			eps = append(eps, s.Endpoint)
		}
	}
	if len(eps) > 0 {
		return Result{Status: Deployed, Endpoints: uniq(eps)}
	}
	audited := 0
	superseded := 0
	var succ []string
	for _, n := range c.DNSNames {
		var eps []Served
		for _, s := range inv.Served {
			if s.Name != "" && (s.Name == n || coversOne(n, s.Name)) {
				eps = append(eps, s)
			}
		}
		if len(eps) == 0 {
			continue
		}
		audited++
		newer := true
		for _, s := range eps {
			if !s.NotBefore.After(c.NotBefore) || !covers(s.DNSNames, s.Name) {
				newer = false
				break
			}
		}
		if newer {
			superseded++
			for _, s := range eps {
				succ = append(succ, s.Endpoint)
			}
		}
	}
	if audited == 0 {
		return Result{Status: OutOfScope}
	}
	if superseded == audited {
		return Result{Status: Superseded, Endpoints: uniq(succ)}
	}
	if now.Sub(c.NotBefore) < grace {
		return Result{Status: Recent}
	}
	return Result{Status: NotDeployed}
}

// coversOne reports whether the wildcard pattern ("*.example.com") covers
// host (exactly one label more).
func coversOne(pattern, host string) bool {
	base, ok := strings.CutPrefix(pattern, "*.")
	if !ok {
		return false
	}
	h, ok := strings.CutSuffix(host, "."+base)
	return ok && h != "" && !strings.Contains(h, ".")
}

// covers reports whether a certificate with names covers host (exact or
// one-label wildcard).
func covers(names []string, host string) bool {
	for _, n := range names {
		if n == host {
			return true
		}
		if coversOne(n, host) {
			return true
		}
	}
	return false
}

func uniq(l []string) []string {
	sort.Strings(l)
	var out []string
	for i, s := range l {
		if i == 0 || s != l[i-1] {
			out = append(out, s)
		}
	}
	return out
}
