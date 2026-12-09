package audit

import (
	"strings"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/finding"
)

// rating is the assessment of one algorithm name.
type rating struct {
	sev    finding.Severity // OK means acceptable
	reason string
}

// Sources: RFC 9142 (key exchange), RFC 8332 / RFC 8709 (host keys),
// RFC 4253 / RFC 4344 / RFC 5647 (ciphers and MACs), OpenSSH release
// notes (DSA removal in 10.0, SHA-1 ssh-rsa disabled in 8.8, CBC and
// 64-bit MACs off by default), CVE-2008-5161 (CBC plaintext recovery),
// CVE-2023-48795 (Terrapin), Sweet32 (64-bit block ciphers).
var kexRatings = map[string]rating{
	"diffie-hellman-group1-sha1":           {finding.Critical, "1024-bit MODP group and SHA-1 (RFC 9142: MUST NOT)"},
	"diffie-hellman-group14-sha1":          {finding.Warning, "SHA-1 exchange hash (RFC 9142: SHOULD NOT)"},
	"diffie-hellman-group-exchange-sha1":   {finding.Warning, "SHA-1 exchange hash with server-chosen modulus (RFC 9142: SHOULD NOT)"},
	"rsa1024-sha1":                         {finding.Critical, "1024-bit RSA key transport and SHA-1 (RFC 9142: MUST NOT)"},
	"rsa2048-sha256":                       {finding.Warning, "RSA key transport without forward secrecy"},
	"ecdh-sha2-1.3.132.0.10":               {finding.Warning, "secp256k1 curve, not recommended for key exchange"},
	"diffie-hellman-group14-sha256":        {finding.OK, ""},
	"diffie-hellman-group15-sha512":        {finding.OK, ""},
	"diffie-hellman-group16-sha512":        {finding.OK, ""},
	"diffie-hellman-group17-sha512":        {finding.OK, ""},
	"diffie-hellman-group18-sha512":        {finding.OK, ""},
	"diffie-hellman-group-exchange-sha256": {finding.OK, ""},
	"ecdh-sha2-nistp256":                   {finding.OK, ""},
	"ecdh-sha2-nistp384":                   {finding.OK, ""},
	"ecdh-sha2-nistp521":                   {finding.OK, ""},
	"curve25519-sha256":                    {finding.OK, ""},
	"curve25519-sha256@libssh.org":         {finding.OK, ""},
	"curve448-sha512":                      {finding.OK, ""},
	"sntrup761x25519-sha512":               {finding.OK, ""},
	"sntrup761x25519-sha512@openssh.com":   {finding.OK, ""},
	"mlkem768x25519-sha256":                {finding.OK, ""},
	"mlkem768nistp256-sha256":              {finding.OK, ""},
	"mlkem1024nistp384-sha384":             {finding.OK, ""},
	"ext-info-s":                           {finding.OK, ""},
	"ext-info-c":                           {finding.OK, ""},
	"kex-strict-s-v00@openssh.com":         {finding.OK, ""},
	"kex-strict-c-v00@openssh.com":         {finding.OK, ""},
}

// postQuantum lists hybrid key exchange methods resisting "store now,
// decrypt later" attacks.
var postQuantum = map[string]bool{
	"sntrup761x25519-sha512":             true,
	"sntrup761x25519-sha512@openssh.com": true,
	"mlkem768x25519-sha256":              true,
	"mlkem768nistp256-sha256":            true,
	"mlkem1024nistp384-sha384":           true,
}

var hostKeyAlgRatings = map[string]rating{
	"ssh-dss":                            {finding.Critical, "DSA host keys are limited to 1024 bits and SHA-1 (removed in OpenSSH 10.0)"},
	"ssh-rsa":                            {finding.Warning, "RSA signatures with SHA-1 (disabled by default since OpenSSH 8.8; RFC 8332 rsa-sha2-* exist)"},
	"rsa-sha2-256":                       {finding.OK, ""},
	"rsa-sha2-512":                       {finding.OK, ""},
	"ssh-ed25519":                        {finding.OK, ""},
	"ssh-ed448":                          {finding.OK, ""},
	"ecdsa-sha2-nistp256":                {finding.OK, ""},
	"ecdsa-sha2-nistp384":                {finding.OK, ""},
	"ecdsa-sha2-nistp521":                {finding.OK, ""},
	"sk-ssh-ed25519@openssh.com":         {finding.OK, ""},
	"sk-ecdsa-sha2-nistp256@openssh.com": {finding.OK, ""},
}

var cipherRatings = map[string]rating{
	"none":                          {finding.Critical, "no encryption"},
	"des-cbc":                       {finding.Critical, "56-bit DES"},
	"des-cbc@ssh.com":               {finding.Critical, "56-bit DES"},
	"3des-cbc":                      {finding.Critical, "64-bit block cipher (Sweet32) in CBC mode"},
	"3des-ctr":                      {finding.Critical, "64-bit block cipher (Sweet32)"},
	"blowfish-cbc":                  {finding.Critical, "64-bit block cipher (Sweet32) in CBC mode"},
	"blowfish-ctr":                  {finding.Critical, "64-bit block cipher (Sweet32)"},
	"cast128-cbc":                   {finding.Critical, "64-bit block cipher (Sweet32) in CBC mode"},
	"cast128-ctr":                   {finding.Critical, "64-bit block cipher (Sweet32)"},
	"idea-cbc":                      {finding.Critical, "64-bit block cipher (Sweet32) in CBC mode"},
	"arcfour":                       {finding.Critical, "RC4 (broken, RFC 8758)"},
	"arcfour128":                    {finding.Critical, "RC4 (broken, RFC 8758)"},
	"arcfour256":                    {finding.Critical, "RC4 (broken, RFC 8758)"},
	"rijndael-cbc@lysator.liu.se":   {finding.Warning, "CBC mode (CVE-2008-5161), non-standard alias of aes256-cbc"},
	"aes128-cbc":                    {finding.Warning, "CBC mode (CVE-2008-5161 plaintext recovery; Terrapin with EtM MACs)"},
	"aes192-cbc":                    {finding.Warning, "CBC mode (CVE-2008-5161 plaintext recovery; Terrapin with EtM MACs)"},
	"aes256-cbc":                    {finding.Warning, "CBC mode (CVE-2008-5161 plaintext recovery; Terrapin with EtM MACs)"},
	"twofish-cbc":                   {finding.Warning, "CBC mode"},
	"twofish128-cbc":                {finding.Warning, "CBC mode"},
	"twofish256-cbc":                {finding.Warning, "CBC mode"},
	"serpent128-cbc":                {finding.Warning, "CBC mode"},
	"serpent256-cbc":                {finding.Warning, "CBC mode"},
	"aes128-ctr":                    {finding.OK, ""},
	"aes192-ctr":                    {finding.OK, ""},
	"aes256-ctr":                    {finding.OK, ""},
	"aes128-gcm@openssh.com":        {finding.OK, ""},
	"aes256-gcm@openssh.com":        {finding.OK, ""},
	"aes128-gcm":                    {finding.OK, ""},
	"aes256-gcm":                    {finding.OK, ""},
	"chacha20-poly1305@openssh.com": {finding.OK, ""},
}

var macRatings = map[string]rating{
	"none":                           {finding.Critical, "no integrity protection"},
	"hmac-md5":                       {finding.Critical, "MD5"},
	"hmac-md5-96":                    {finding.Critical, "MD5, truncated to 96 bits"},
	"hmac-md5-etm@openssh.com":       {finding.Critical, "MD5"},
	"hmac-md5-96-etm@openssh.com":    {finding.Critical, "MD5, truncated to 96 bits"},
	"hmac-sha1-96":                   {finding.Critical, "SHA-1 truncated to 96 bits"},
	"hmac-sha1-96-etm@openssh.com":   {finding.Critical, "SHA-1 truncated to 96 bits"},
	"umac-32@openssh.com":            {finding.Critical, "32-bit tag"},
	"hmac-sha1":                      {finding.Warning, "SHA-1, encrypt-and-MAC"},
	"hmac-sha1-etm@openssh.com":      {finding.Warning, "SHA-1"},
	"hmac-ripemd160":                 {finding.Warning, "RIPEMD-160, encrypt-and-MAC"},
	"hmac-ripemd160@openssh.com":     {finding.Warning, "RIPEMD-160, encrypt-and-MAC"},
	"hmac-ripemd160-etm@openssh.com": {finding.Warning, "RIPEMD-160"},
	"umac-64@openssh.com":            {finding.Warning, "64-bit tag, encrypt-and-MAC"},
	"umac-64-etm@openssh.com":        {finding.Warning, "64-bit tag"},
	"hmac-sha2-256":                  {finding.Info, "encrypt-and-MAC (the -etm@openssh.com variant is preferred)"},
	"hmac-sha2-512":                  {finding.Info, "encrypt-and-MAC (the -etm@openssh.com variant is preferred)"},
	"umac-128@openssh.com":           {finding.Info, "encrypt-and-MAC (the -etm@openssh.com variant is preferred)"},
	"hmac-sha2-256-etm@openssh.com":  {finding.OK, ""},
	"hmac-sha2-512-etm@openssh.com":  {finding.OK, ""},
	"umac-128-etm@openssh.com":       {finding.OK, ""},
}

var compressionRatings = map[string]rating{
	"none":             {finding.OK, ""},
	"zlib@openssh.com": {finding.OK, ""},
	"zlib":             {finding.Warning, "compression before authentication exposes the zlib code to unauthenticated clients"},
}

// rate returns the rating of an algorithm; unknown names are reported as
// informational, x509v3 and gss names are rated by their hash.
func rate(table map[string]rating, name string) (rating, bool) {
	if r, ok := table[name]; ok {
		return r, true
	}
	if cert, ok := strings.CutSuffix(name, "-cert-v01@openssh.com"); ok {
		if r, ok := table[cert]; ok {
			return r, true
		}
	}
	if strings.HasPrefix(name, "gss-") {
		switch {
		case strings.Contains(name, "group1-sha1"):
			return rating{finding.Critical, "GSSAPI key exchange with the 1024-bit group and SHA-1"}, true
		case strings.Contains(name, "sha1"):
			return rating{finding.Warning, "GSSAPI key exchange with SHA-1"}, true
		default:
			return rating{finding.OK, ""}, true
		}
	}
	if strings.HasPrefix(name, "x509v3-") {
		if strings.Contains(name, "dss") {
			return rating{finding.Critical, "X.509 DSA host keys"}, true
		}
		if name == "x509v3-sign-rsa" {
			return rating{finding.Warning, "X.509 RSA signatures with SHA-1"}, true
		}
		return rating{finding.OK, ""}, true
	}
	return rating{}, false
}

// terrapinExposed reports whether the server's cipher/MAC lists allow the
// prefix truncation attack of CVE-2023-48795 and strict key exchange is
// not advertised.
func terrapinExposed(kexAlgos, ciphers, macs []string) (bool, string) {
	for _, k := range kexAlgos {
		if k == "kex-strict-s-v00@openssh.com" {
			return false, ""
		}
	}
	for _, c := range ciphers {
		if c == "chacha20-poly1305@openssh.com" {
			return true, "chacha20-poly1305@openssh.com"
		}
	}
	hasCBC, etm := "", ""
	for _, c := range ciphers {
		if strings.HasSuffix(c, "-cbc") || strings.HasSuffix(c, "-cbc@lysator.liu.se") {
			hasCBC = c
			break
		}
	}
	for _, m := range macs {
		if strings.HasSuffix(m, "-etm@openssh.com") {
			etm = m
			break
		}
	}
	if hasCBC != "" && etm != "" {
		return true, hasCBC + " with " + etm
	}
	return false, ""
}
