// Package audit turns scan results into findings: weak algorithms, weak
// or obsolete host keys, invalid signatures, host certificates, drift
// against known_hosts or a baseline, host keys shared between machines
// and inconsistent keys behind one name.
package audit

import (
	"bytes"
	"crypto/dsa" //nolint:staticcheck // DSA CA keys must be recognised to be reported.
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/baseline"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/finding"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/knownhosts"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/scan"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshkey"
	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshwire"
)

// Check identifiers (usable with --ignore).
var Checks = []string{
	"scan", "protocol", "kex", "post-quantum", "hostkey-alg", "cipher", "mac",
	"compression", "terrapin", "key", "signature", "certificate",
	"known-hosts", "baseline", "shared-key", "address-drift",
}

// Options configure the analysis.
type Options struct {
	// MinRSABits: RSA keys below are a warning (below 2048: critical).
	MinRSABits int
	// CertWarn: host certificates expiring within it are a warning.
	CertWarn time.Duration
	// RequirePQ makes the absence of a post-quantum key exchange a
	// warning instead of an informational note.
	RequirePQ bool
	// Allow lists algorithm names accepted by local policy.
	Allow map[string]bool
	// Ignore lists check identifiers whose findings are dropped.
	Ignore map[string]bool
	// KnownHosts enables the known_hosts comparison.
	KnownHosts *knownhosts.DB
	// Baseline enables the baseline comparison.
	Baseline *baseline.File
	// Quick is set when only one key per server was collected.
	Quick bool
	// Now is the reference time.
	Now time.Time
}

// CertReport describes a host certificate.
type CertReport struct {
	Type               string   `json:"type"`
	KeyID              string   `json:"key_id"`
	Serial             uint64   `json:"serial"`
	Principals         []string `json:"principals"`
	ValidAfter         string   `json:"valid_after,omitempty"`
	ValidBefore        string   `json:"valid_before"`
	CAType             string   `json:"ca_type"`
	CAFingerprint      string   `json:"ca_fingerprint"`
	SignatureAlgorithm string   `json:"signature_algorithm"`
	SignatureValid     bool     `json:"signature_valid"`
	CriticalOptions    []string `json:"critical_options,omitempty"`
}

// KeyReport describes one collected host key.
type KeyReport struct {
	Algorithm   string      `json:"algorithm"`
	Type        string      `json:"type,omitempty"`
	Bits        int         `json:"bits,omitempty"`
	Fingerprint string      `json:"fingerprint,omitempty"`
	MD5         string      `json:"fingerprint_md5,omitempty"`
	PublicKey   string      `json:"public_key,omitempty"`
	Verified    bool        `json:"signature_verified"`
	Kex         string      `json:"kex,omitempty"`
	Error       string      `json:"error,omitempty"`
	Addresses   []string    `json:"addresses"`
	Certificate *CertReport `json:"certificate,omitempty"`

	key *sshkey.PublicKey
}

// Key returns the decoded key (nil when collection failed).
func (k *KeyReport) Key() *sshkey.PublicKey { return k.key }

// Algorithms are the server's KEXINIT lists.
type Algorithms struct {
	Kex                     []string `json:"kex"`
	HostKey                 []string `json:"host_key"`
	CiphersClientServer     []string `json:"ciphers_client_to_server"`
	CiphersServerClient     []string `json:"ciphers_server_to_client"`
	MACsClientServer        []string `json:"macs_client_to_server"`
	MACsServerClient        []string `json:"macs_server_to_client"`
	CompressionClientServer []string `json:"compression_client_to_server"`
	CompressionServerClient []string `json:"compression_server_to_client"`
}

// AddressReport is the per-address part of a report.
type AddressReport struct {
	Address        string   `json:"address"`
	Identification string   `json:"identification,omitempty"`
	Software       string   `json:"software,omitempty"`
	Comments       string   `json:"comments,omitempty"`
	Preamble       []string `json:"preamble,omitempty"`
	Connections    int      `json:"connections"`
	ElapsedMS      int64    `json:"elapsed_ms"`
	Error          string   `json:"error,omitempty"`
}

// Report is the audit of one target.
type Report struct {
	Target     string            `json:"target"`
	Host       string            `json:"host"`
	Port       int               `json:"port"`
	Status     finding.Severity  `json:"status"`
	Addresses  []AddressReport   `json:"addresses"`
	Algorithms *Algorithms       `json:"algorithms,omitempty"`
	HostKeys   []*KeyReport      `json:"host_keys"`
	Findings   []finding.Finding `json:"findings"`
}

// Analyze builds one report per target. results[i] holds the scan
// results of every address of target i.
func Analyze(results [][]*scan.Result, o Options) []*Report {
	if o.MinRSABits <= 0 {
		o.MinRSABits = 3072
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	reports := make([]*Report, 0, len(results))
	for _, rs := range results {
		if len(rs) == 0 {
			continue
		}
		reports = append(reports, analyzeTarget(rs, o))
	}
	sharedKeys(reports, results)
	for _, r := range reports {
		r.Findings = filter(r.Findings, o.Ignore)
		sortFindings(r.Findings)
		r.Status = finding.Status(r.Findings)
		if r.Findings == nil {
			r.Findings = []finding.Finding{}
		}
	}
	return reports
}

func filter(fs []finding.Finding, ignore map[string]bool) []finding.Finding {
	if len(ignore) == 0 {
		return fs
	}
	out := fs[:0]
	for _, f := range fs {
		if !ignore[f.Check] {
			out = append(out, f)
		}
	}
	return out
}

func sortFindings(fs []finding.Finding) {
	sort.SliceStable(fs, func(i, j int) bool { return fs[i].Severity > fs[j].Severity })
}

func analyzeTarget(rs []*scan.Result, o Options) *Report {
	t := rs[0].Target
	rep := &Report{Target: t.String(), Host: t.Host, Port: t.Port, HostKeys: []*KeyReport{}}
	var fl finding.List
	var reached []*scan.Result
	for _, r := range rs {
		rep.Addresses = append(rep.Addresses, AddressReport{
			Address: r.Address, Identification: r.Ident, Software: r.Software,
			Comments: r.Comments, Preamble: r.Preamble, Connections: r.ConnCount,
			ElapsedMS: r.Elapsed.Milliseconds(), Error: r.Err,
		})
		if r.KexInit == nil {
			fl.Add("scan", finding.Unknown, r.Address, "SSH scan failed: %s", r.Err)
			continue
		}
		if r.Err != "" {
			fl.Add("scan", finding.Unknown, r.Address, "no host key collected: %s", r.Err)
		}
		reached = append(reached, r)
	}
	if len(reached) == 0 {
		rep.Findings = fl
		return rep
	}
	first := reached[0]
	ki := first.KexInit
	rep.Algorithms = &Algorithms{
		Kex: ki.KexAlgos, HostKey: ki.HostKeyAlgos,
		CiphersClientServer: ki.CiphersClientServer, CiphersServerClient: ki.CiphersServerClient,
		MACsClientServer: ki.MACsClientServer, MACsServerClient: ki.MACsServerClient,
		CompressionClientServer: ki.CompressionClientServer, CompressionServerClient: ki.CompressionServerClient,
	}
	checkProtocol(&fl, reached)
	checkAlgorithms(&fl, rep.Algorithms, o)
	for _, r := range reached[1:] {
		if diff := kexinitDiff(ki, r.KexInit); diff != "" {
			fl.Add("address-drift", finding.Warning, r.Address,
				"advertises different %s than %s: the addresses behind %s are not configured alike", diff, first.Address, t.Host)
		}
	}

	// Merge host keys across addresses.
	byID := map[string]*KeyReport{}
	for _, r := range reached {
		for _, hk := range r.HostKeys {
			id := hk.Algorithm + "\x00" + hk.Error
			if hk.Key != nil {
				id = hk.Algorithm + "\x00" + string(hk.Key.Blob)
			}
			kr := byID[id]
			if kr == nil {
				kr = newKeyReport(hk)
				byID[id] = kr
				rep.HostKeys = append(rep.HostKeys, kr)
			}
			kr.Addresses = append(kr.Addresses, r.Address)
		}
	}
	for _, kr := range rep.HostKeys {
		checkKey(&fl, kr, t, o)
	}
	checkAddressKeys(&fl, rep, reached)
	if o.KnownHosts != nil {
		checkKnownHosts(&fl, rep, reached, o)
	}
	if o.Baseline != nil {
		checkBaseline(&fl, rep, reached, o)
	}
	rep.Findings = fl
	return rep
}

func newKeyReport(hk scan.HostKey) *KeyReport {
	kr := &KeyReport{Algorithm: hk.Algorithm, Kex: hk.Kex, Verified: hk.Verified, Error: hk.Error, key: hk.Key}
	if k := hk.Key; k != nil {
		kr.Type, kr.Bits = k.PlainType(), k.Bits
		kr.Fingerprint = k.Fingerprint()
		kr.MD5 = sshkey.FingerprintMD5(k.PlainBlob())
		kr.PublicKey = k.AuthorizedLine()
		if c := k.Cert; c != nil {
			cr := &CertReport{
				KeyID: c.KeyID, Serial: c.Serial, Principals: c.Principals,
				CAType: c.SignatureKey.Type, CAFingerprint: c.SignatureKey.Fingerprint(),
				SignatureAlgorithm: c.SignatureAlgo, SignatureValid: c.SignatureValid,
				CriticalOptions: c.CriticalOptions,
			}
			if cr.Principals == nil {
				cr.Principals = []string{}
			}
			switch c.Type {
			case sshkey.CertTypeHost:
				cr.Type = "host"
			case sshkey.CertTypeUser:
				cr.Type = "user"
			default:
				cr.Type = strconv.Itoa(int(c.Type))
			}
			if t := c.ValidAfterTime(); !t.IsZero() {
				cr.ValidAfter = t.Format(time.RFC3339)
			}
			if c.Forever() {
				cr.ValidBefore = "forever"
			} else {
				cr.ValidBefore = c.ValidBeforeTime().Format(time.RFC3339)
			}
			kr.Certificate = cr
		}
	}
	return kr
}

func checkProtocol(fl *finding.List, rs []*scan.Result) {
	for _, r := range rs {
		if r.Proto == "1.99" {
			fl.Add("protocol", finding.Warning, r.Address, "identification %q announces SSH-1 compatibility (protocol 1.99)", r.Ident)
		}
		if len(r.Preamble) > 0 {
			fl.Add("protocol", finding.Info, r.Address, "%d line(s) sent before the identification string", len(r.Preamble))
		}
	}
	fl.Add("protocol", finding.Info, rs[0].Address, "server identification: %s", rs[0].Ident)
}

func checkAlgorithms(fl *finding.List, a *Algorithms, o Options) {
	rateList := func(check, what string, table map[string]rating, names []string) {
		for _, n := range names {
			if o.Allow[n] {
				continue
			}
			r, known := rate(table, n)
			if !known {
				fl.Add(check, finding.Info, n, "unrecognised %s %q", what, n)
				continue
			}
			if r.sev != finding.OK {
				fl.Add(check, r.sev, n, "%s %s offered: %s", what, n, r.reason)
			}
		}
	}
	rateList("kex", "key exchange", kexRatings, a.Kex)
	rateList("hostkey-alg", "host key algorithm", hostKeyAlgRatings, a.HostKey)
	rateList("cipher", "cipher", cipherRatings, union(a.CiphersClientServer, a.CiphersServerClient))
	rateList("mac", "MAC", macRatings, union(a.MACsClientServer, a.MACsServerClient))
	rateList("compression", "compression", compressionRatings, union(a.CompressionClientServer, a.CompressionServerClient))

	pq := false
	for _, k := range a.Kex {
		pq = pq || postQuantum[k]
	}
	if !pq {
		sev := finding.Info
		if o.RequirePQ {
			sev = finding.Warning
		}
		fl.Add("post-quantum", sev, "", "no post-quantum hybrid key exchange (mlkem768x25519-sha256, sntrup761x25519-sha512): sessions are exposed to \"store now, decrypt later\"")
	}
	ciphers := union(a.CiphersClientServer, a.CiphersServerClient)
	macs := union(a.MACsClientServer, a.MACsServerClient)
	// Terrapin depends on the combination, so --allow does not hide it.
	if exposed, why := terrapinExposed(a.Kex, ciphers, macs); exposed {
		fl.Add("terrapin", finding.Warning, "", "vulnerable to the Terrapin prefix truncation attack (CVE-2023-48795): %s offered without strict key exchange (kex-strict-s-v00@openssh.com)", why)
	}
}

func union(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range [][]string{a, b} {
		for _, s := range l {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

func kexinitDiff(ka, kb *sshwire.KexInit) string {
	var diffs []string
	if !sameSet(ka.KexAlgos, kb.KexAlgos) {
		diffs = append(diffs, "key exchange methods")
	}
	if !sameSet(ka.HostKeyAlgos, kb.HostKeyAlgos) {
		diffs = append(diffs, "host key algorithms")
	}
	if !sameSet(union(ka.CiphersClientServer, ka.CiphersServerClient), union(kb.CiphersClientServer, kb.CiphersServerClient)) {
		diffs = append(diffs, "ciphers")
	}
	if !sameSet(union(ka.MACsClientServer, ka.MACsServerClient), union(kb.MACsClientServer, kb.MACsServerClient)) {
		diffs = append(diffs, "MACs")
	}
	return strings.Join(diffs, ", ")
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]int{}
	for _, s := range a {
		m[s]++
	}
	for _, s := range b {
		m[s]--
	}
	for _, v := range m {
		if v != 0 {
			return false
		}
	}
	return true
}

func checkKey(fl *finding.List, kr *KeyReport, t scan.Target, o Options) {
	k := kr.key
	if k == nil {
		sev := finding.Unknown
		if strings.Contains(kr.Error, "decode") || strings.Contains(kr.Error, "sent a") {
			sev = finding.Critical
		}
		fl.Add("scan", sev, kr.Algorithm, "could not collect the %s host key: %s", kr.Algorithm, kr.Error)
		return
	}
	subj := kr.Type + " " + kr.Fingerprint
	if !kr.Verified {
		fl.Add("signature", finding.Critical, subj, "the server's signature over the key exchange does not verify with its %s host key: %s", kr.Algorithm, kr.Error)
	}
	if kr.Certificate == nil {
		keyStrength(fl, "key", subj, "host key", k, o)
	}
	if c := k.Cert; c != nil {
		checkCert(fl, kr, c, t, o)
	}
}

func keyStrength(fl *finding.List, check, subj, what string, k *sshkey.PublicKey, o Options) {
	switch pk := k.Key.(type) {
	case *rsa.PublicKey:
		bits := pk.N.BitLen()
		switch {
		case bits < 2048:
			fl.Add(check, finding.Critical, subj, "RSA %s of %d bits (< 2048; rejected by OpenSSH clients since 9.1 for < 1024)", what, bits)
		case bits < o.MinRSABits:
			fl.Add(check, finding.Warning, subj, "RSA %s of %d bits (< %d; NIST SP 800-57 requires 3072 bits beyond 2030)", what, bits, o.MinRSABits)
		}
	case *dsa.PublicKey:
		fl.Add(check, finding.Critical, subj, "DSA %s (%d bits, SHA-1 only; removed in OpenSSH 10.0)", what, k.Bits)
	}
}

func checkCert(fl *finding.List, kr *KeyReport, c *sshkey.Certificate, t scan.Target, o Options) {
	subj := "cert " + c.KeyID
	if c.Type != sshkey.CertTypeHost {
		fl.Add("certificate", finding.Critical, subj, "the server presents a %s certificate as host certificate", kr.Certificate.Type)
	}
	if !c.SignatureValid {
		fl.Add("certificate", finding.Critical, subj, "certificate signature by the CA does not verify: %s", c.SignatureError)
	}
	now := uint64(o.Now.Unix())
	switch {
	case c.ValidAfter > now:
		fl.Add("certificate", finding.Critical, subj, "certificate not valid before %s", c.ValidAfterTime().Format(time.RFC3339))
	case !c.Forever() && c.ValidBefore <= now:
		fl.Add("certificate", finding.Critical, subj, "certificate expired on %s", c.ValidBeforeTime().Format(time.RFC3339))
	case !c.Forever() && o.CertWarn > 0 && c.ValidBeforeTime().Before(o.Now.Add(o.CertWarn)):
		fl.Add("certificate", finding.Warning, subj, "certificate expires on %s (in %s)", c.ValidBeforeTime().Format(time.RFC3339), humanDuration(c.ValidBeforeTime().Sub(o.Now)))
	}
	if len(c.Principals) == 0 {
		fl.Add("certificate", finding.Warning, subj, "host certificate without principals: OpenSSH clients reject it and fall back to known_hosts")
	} else if !principalMatch(c.Principals, t.Host) {
		fl.Add("certificate", finding.Warning, subj, "%q is not among the certificate principals (%s): clients connecting by this name fall back to known_hosts", t.Host, strings.Join(c.Principals, ", "))
	}
	if c.SignatureAlgo == "ssh-rsa" {
		fl.Add("certificate", finding.Warning, subj, "certificate signed with ssh-rsa (SHA-1): rejected by default since OpenSSH 8.2 (CASignatureAlgorithms)")
	}
	keyStrength(fl, "certificate", subj, "CA key", c.SignatureKey, o)
	keyStrength(fl, "key", kr.Type+" "+kr.Fingerprint, "host key", kr.key, o)
	if len(c.CriticalOptions) > 0 {
		fl.Add("certificate", finding.Info, subj, "host certificate carries critical options (%s), which clients do not support for host certificates", strings.Join(c.CriticalOptions, ", "))
	}
}

func principalMatch(principals []string, host string) bool {
	h := strings.ToLower(host)
	for _, p := range principals {
		if knownhosts.Wildcard(strings.ToLower(p), h) {
			return true
		}
	}
	return false
}

func humanDuration(d time.Duration) string {
	if d < 48*time.Hour {
		return d.Truncate(time.Minute).String()
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

// checkAddressKeys reports addresses of one name that present different
// keys of the same type (load balancer or DNS round robin without shared
// host keys: clients get "host key changed" depending on the address).
func checkAddressKeys(fl *finding.List, rep *Report, reached []*scan.Result) {
	if len(reached) < 2 {
		return
	}
	byType := map[string]map[string][]string{}
	for _, kr := range rep.HostKeys {
		if kr.key == nil {
			continue
		}
		if byType[kr.Type] == nil {
			byType[kr.Type] = map[string][]string{}
		}
		byType[kr.Type][kr.Fingerprint] = append(byType[kr.Type][kr.Fingerprint], kr.Addresses...)
	}
	types := sortedKeys(byType)
	for _, typ := range types {
		fps := byType[typ]
		if len(fps) < 2 {
			continue
		}
		var parts []string
		for _, fp := range sortedKeys(fps) {
			parts = append(parts, fmt.Sprintf("%s on %s", fp, strings.Join(uniq(fps[fp]), ",")))
		}
		fl.Add("address-drift", finding.Warning, typ, "the addresses of %s present different %s keys (%s): clients see \"host key changed\" depending on the address they reach", rep.Host, typ, strings.Join(parts, "; "))
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func uniq(l []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range l {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// lookupNames returns the names known_hosts is searched with: the target
// as given and every address that answered.
func lookupNames(t scan.Target, reached []*scan.Result) []string {
	names := []string{knownhosts.HostString(t.Host, t.Port)}
	for _, r := range reached {
		if h, _, err := net.SplitHostPort(r.Address); err == nil {
			if a, err := netip.ParseAddr(h); err == nil {
				names = append(names, knownhosts.HostString(a.Unmap().String(), t.Port))
			}
		}
	}
	return uniq(names)
}

func checkKnownHosts(fl *finding.List, rep *Report, reached []*scan.Result, o Options) {
	t := reached[0].Target
	names := lookupNames(t, reached)
	entries := o.KnownHosts.Lookup(names...)
	var plain, cas []*knownhosts.Entry
	for _, e := range entries {
		switch e.Marker {
		case knownhosts.MarkerNone:
			plain = append(plain, e)
		case knownhosts.MarkerCertAuthority:
			cas = append(cas, e)
		}
	}
	if len(plain) == 0 && len(cas) == 0 {
		fl.Add("known-hosts", finding.Warning, "", "%s is not in known_hosts (searched as %s)", t.Host, strings.Join(names, ", "))
	}
	matchedEntry := map[*knownhosts.Entry]bool{}
	for _, kr := range rep.HostKeys {
		k := kr.key
		if k == nil {
			continue
		}
		subj := kr.Type + " " + kr.Fingerprint
		if e := o.KnownHosts.Revoked(k.PlainBlob(), names...); e != nil {
			fl.Add("known-hosts", finding.Critical, subj, "host key is marked @revoked (%s)", e.Where())
		}
		if c := k.Cert; c != nil {
			if e := o.KnownHosts.Revoked(c.SignatureKey.Blob, names...); e != nil {
				fl.Add("known-hosts", finding.Critical, "cert "+c.KeyID, "certificate CA key is marked @revoked (%s)", e.Where())
			}
			trusted := false
			for _, ca := range cas {
				if bytes.Equal(ca.Key.PlainBlob(), c.SignatureKey.Blob) {
					trusted = true
					matchedEntry[ca] = true
				}
			}
			if trusted {
				continue
			}
			if len(cas) > 0 {
				fl.Add("known-hosts", finding.Warning, "cert "+c.KeyID, "certificate signed by CA %s, which is not a @cert-authority for this host", c.SignatureKey.Fingerprint())
			}
		}
		found := false
		var sameType []*knownhosts.Entry
		for _, e := range plain {
			if bytes.Equal(e.Key.PlainBlob(), k.PlainBlob()) {
				found = true
				matchedEntry[e] = true
			} else if e.Key.PlainType() == k.PlainType() {
				sameType = append(sameType, e)
			}
		}
		switch {
		case found:
		case len(sameType) > 0:
			var was []string
			for _, e := range sameType {
				was = append(was, e.Key.Fingerprint()+" at "+e.Where())
			}
			fl.Add("known-hosts", finding.Critical, subj, "HOST KEY CHANGED: known_hosts has %s (reinstalled host, cloned key or man-in-the-middle)", strings.Join(was, ", "))
		case len(plain) > 0:
			fl.Add("known-hosts", finding.Info, subj, "%s key not recorded in known_hosts (other key types are)", kr.Type)
		}
	}
	if o.Quick || !allCollected(rep) {
		return
	}
	offered := map[string]bool{}
	for _, kr := range rep.HostKeys {
		if kr.key != nil {
			offered[kr.Type] = true
		}
	}
	for _, e := range plain {
		if !matchedEntry[e] && !offered[e.Key.PlainType()] {
			fl.Add("known-hosts", finding.Info, e.Key.PlainType()+" "+e.Key.Fingerprint(), "stale known_hosts entry at %s: the server no longer offers a %s key", e.Where(), e.Key.PlainType())
		}
	}
}

func allCollected(rep *Report) bool {
	for _, a := range rep.Addresses {
		if a.Error != "" {
			return false
		}
	}
	for _, kr := range rep.HostKeys {
		if kr.key == nil {
			return false
		}
	}
	return true
}

// BaselineKeys returns the plain keys of a report to record in a baseline
// (verified keys only; certificates are recorded by their certified key).
func BaselineKeys(rep *Report) []baseline.Key {
	seen := map[string]bool{}
	var out []baseline.Key
	for _, kr := range rep.HostKeys {
		if kr.key == nil || !kr.Verified {
			continue
		}
		b := base64.StdEncoding.EncodeToString(kr.key.PlainBlob())
		if seen[b] {
			continue
		}
		seen[b] = true
		out = append(out, baseline.Key{Type: kr.Type, Fingerprint: kr.Fingerprint, Key: b})
	}
	return out
}

func checkBaseline(fl *finding.List, rep *Report, reached []*scan.Result, o Options) {
	h := o.Baseline.Hosts[rep.Target]
	if h == nil {
		fl.Add("baseline", finding.Info, "", "%s is not in the baseline yet", rep.Target)
		return
	}
	now := BaselineKeys(rep)
	cur := map[string][]baseline.Key{}
	for _, k := range now {
		cur[k.Type] = append(cur[k.Type], k)
	}
	old := map[string][]baseline.Key{}
	for _, k := range h.Keys {
		old[k.Type] = append(old[k.Type], k)
	}
	for _, typ := range sortedKeys(cur) {
		was, ok := old[typ]
		if !ok {
			fl.Add("baseline", finding.Info, typ, "new %s key %s since the baseline (%s)", typ, cur[typ][0].Fingerprint, h.LastSeen.Format("2006-01-02"))
			continue
		}
		for _, k := range cur[typ] {
			match := false
			for _, w := range was {
				match = match || w.Key == k.Key
			}
			if !match {
				fl.Add("baseline", finding.Critical, typ, "HOST KEY CHANGED since the baseline (%s): %s, was %s", h.LastSeen.Format("2006-01-02"), k.Fingerprint, was[0].Fingerprint)
			}
		}
	}
	if o.Quick || !allCollected(rep) {
		return
	}
	for _, typ := range sortedKeys(old) {
		if _, ok := cur[typ]; !ok {
			fl.Add("baseline", finding.Warning, typ, "%s key %s recorded in the baseline is no longer offered", typ, old[typ][0].Fingerprint)
		}
	}
}

// sharedKeys reports host keys presented by several targets that do not
// share an address (cloned VM images or containers with baked-in keys).
func sharedKeys(reports []*Report, results [][]*scan.Result) {
	type owner struct {
		rep   *Report
		addrs map[string]bool
	}
	byFP := map[string][]owner{}
	for i, rep := range reports {
		addrs := map[string]bool{}
		for _, r := range results[i] {
			if h, _, err := net.SplitHostPort(r.Address); err == nil {
				addrs[h] = true
			}
		}
		seen := map[string]bool{}
		for _, kr := range rep.HostKeys {
			if kr.key == nil || !kr.Verified || seen[kr.Fingerprint] {
				continue
			}
			seen[kr.Fingerprint] = true
			byFP[kr.Fingerprint] = append(byFP[kr.Fingerprint], owner{rep, addrs})
		}
	}
	for _, fp := range sortedKeys(byFP) {
		owners := byFP[fp]
		for i, a := range owners {
			var others []string
			for j, b := range owners {
				if i == j || a.rep.Host == b.rep.Host || overlap(a.addrs, b.addrs) {
					continue
				}
				others = append(others, b.rep.Target)
			}
			if len(others) > 0 {
				fl := finding.List(a.rep.Findings)
				fl.Add("shared-key", finding.Warning, fp, "the same host key is used by %s (cloned image or copied keys: one compromise exposes all of them)", strings.Join(others, ", "))
				a.rep.Findings = fl
			}
		}
	}
}

func overlap(a, b map[string]bool) bool {
	for k := range a {
		if b[k] {
			return true
		}
	}
	return false
}
