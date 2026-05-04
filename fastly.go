package urlsigner

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

func (s *Signer) signFastly(p Policy) (string, error) {
	policyEncoded := buildFastlyPolicy(p)

	sig, err := s.signRSAPKCS1v15SHA1([]byte(policyEncoded))
	if err != nil {
		return "", err
	}

	return fmt.Sprintf(
		"FS-Policy=%s&FS-Signature=%s&FS-Key-Id=%s",
		base64.StdEncoding.EncodeToString([]byte(policyEncoded)),
		base64.StdEncoding.EncodeToString(sig),
		s.keys.FastlyKeyID,
	), nil
}

// buildFastlyPolicy assembles the URL-encoded query string that Fastly signs.
// Order is fixed: resources, then start_time / end_time / ip_addresses if
// present. Hand-built because Go's url.Values.Encode() sorts keys
// alphabetically — the Python signer relies on dict insertion order.
//
// Mirrors urllib.parse.urlencode: '/' and '*' are escaped, ':' becomes %3A.
func buildFastlyPolicy(p Policy) string {
	var sb strings.Builder
	sb.WriteString("resources=")
	sb.WriteString(url.QueryEscape(p.Resources))
	if p.Condition.StartTime != nil {
		sb.WriteString("&start_time=")
		sb.WriteString(strconv.FormatInt(*p.Condition.StartTime, 10))
	}
	if p.Condition.EndTime != 0 {
		sb.WriteString("&end_time=")
		sb.WriteString(strconv.FormatInt(p.Condition.EndTime, 10))
	}
	if p.Condition.IPAddresses != nil {
		sb.WriteString("&ip_addresses=")
		sb.WriteString(url.QueryEscape(*p.Condition.IPAddresses))
	}
	return sb.String()
}
