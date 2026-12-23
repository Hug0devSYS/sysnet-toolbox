package audit

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
)

// oidSignedData is id-signedData (RFC 5652 5.1).
var oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

// parsePKCS7Certs extracts the certificates of a "certs-only" PKCS#7 /
// CMS SignedData structure, the format of .p7c files published at many AIA
// caIssuers URLs (RFC 5280 4.2.2.1). Signatures are not checked: the
// certificates are only candidates, each one is verified against the chain.
func parsePKCS7Certs(der []byte) ([]*x509.Certificate, error) {
	var ci struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,tag:0"`
	}
	rest, err := asn1.Unmarshal(der, &ci)
	if err != nil {
		return nil, err
	}
	if len(rest) > 0 {
		return nil, errors.New("trailing data after PKCS#7 ContentInfo")
	}
	if !ci.ContentType.Equal(oidSignedData) {
		return nil, errors.New("PKCS#7 content is not SignedData")
	}
	// encoding/asn1 leaves the [0] EXPLICIT wrapper in the RawValue.
	inner := ci.Content.FullBytes
	if ci.Content.Class == asn1.ClassContextSpecific {
		inner = ci.Content.Bytes
	}
	var sd asn1.RawValue
	if _, err := asn1.Unmarshal(inner, &sd); err != nil {
		return nil, err
	}
	if sd.Class != asn1.ClassUniversal || sd.Tag != asn1.TagSequence {
		return nil, errors.New("malformed PKCS#7 SignedData")
	}
	// SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo,
	//   certificates [0] IMPLICIT CertificateSet OPTIONAL, crls [1] ..., signerInfos }
	body := sd.Bytes
	for len(body) > 0 {
		var el asn1.RawValue
		body, err = asn1.Unmarshal(body, &el)
		if err != nil {
			return nil, err
		}
		if el.Class == asn1.ClassContextSpecific && el.Tag == 0 && el.IsCompound {
			certs, err := x509.ParseCertificates(el.Bytes)
			if err != nil {
				return nil, err
			}
			return certs, nil
		}
	}
	return nil, errors.New("PKCS#7 SignedData without certificates")
}
