package urlsigner

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
)

func (s *Signer) signCloudFront(p Policy) (string, error) {
	policyJSON := buildCloudFrontPolicy(p)

	sig, err := s.signRSAPKCS1v15SHA1(policyJSON)
	if err != nil {
		return "", err
	}

	return fmt.Sprintf(
		"Policy=%s&Signature=%s&Key-Pair-Id=%s",
		urlBase64EncodeCF(policyJSON),
		urlBase64EncodeCF(sig),
		s.keys.CloudFrontKeyID,
	), nil
}

// buildCloudFrontPolicy emits the AWS policy JSON in the exact field order the
// Python signer produces: Statement[0].Resource, then .Condition with
// DateLessThan, optional DateGreaterThan, optional IpAddress. Hand-built (not
// encoding/json on a map) because Go's JSON encoder sorts map keys
// alphabetically, which would change the signed bytes.
func buildCloudFrontPolicy(p Policy) []byte {
	var buf bytes.Buffer
	buf.WriteString(`{"Statement":[{"Resource":`)
	writeJSONString(&buf, p.Resources)
	buf.WriteString(`,"Condition":{"DateLessThan":{"AWS:EpochTime":`)
	fmt.Fprintf(&buf, "%d", p.Condition.EndTime)
	buf.WriteString(`}`)
	if p.Condition.StartTime != nil {
		buf.WriteString(`,"DateGreaterThan":{"AWS:EpochTime":`)
		fmt.Fprintf(&buf, "%d", *p.Condition.StartTime)
		buf.WriteString(`}`)
	}
	if p.Condition.IPAddresses != nil {
		buf.WriteString(`,"IpAddress":{"AWS:SourceIp":`)
		writeJSONString(&buf, *p.Condition.IPAddresses)
		buf.WriteString(`}`)
	}
	buf.WriteString(`}}]}`)
	return buf.Bytes()
}

// writeJSONString writes a JSON-encoded string. The values we encode here
// (URLs, IPs) never contain control characters or non-ASCII, but escape
// quotes and backslashes for safety.
func writeJSONString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"', '\\':
			buf.WriteByte('\\')
			buf.WriteByte(c)
		default:
			buf.WriteByte(c)
		}
	}
	buf.WriteByte('"')
}

var cfBase64Replacer = strings.NewReplacer("+", "-", "=", "_", "/", "~")

func urlBase64EncodeCF(data []byte) string {
	return cfBase64Replacer.Replace(base64.StdEncoding.EncodeToString(data))
}
