package dane

import (
	"bufio"
	"crypto/x509"
	"strings"
)

type x509Cert = x509.Certificate

func bufioReader(s string) *bufio.Reader { return bufio.NewReader(strings.NewReader(s)) }
