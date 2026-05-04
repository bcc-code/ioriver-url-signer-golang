package urlsigner

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// signAkamai produces an Akamai EdgeAuth ACL token in the format
//
//	[ip=<ip>~][st=<start>~]exp=<end>~acl=<resource>~hmac=<sha256_hex>
//
// matching the Python akamai-edgeauth library's `generate_acl_token`.
//
// We hand-roll this rather than using a third-party Go library because the
// available options either reject past expirations (so they cannot reproduce
// historical test vectors) or have field-prefix bugs. The token format is
// stable and small.
func (s *Signer) signAkamai(p Policy) (string, error) {
	key, err := hex.DecodeString(s.encryptionKey)
	if err != nil {
		return "", fmt.Errorf("decode encryption key: %w", err)
	}

	var fields []string
	if p.Condition.IPAddresses != nil {
		fields = append(fields, "ip="+*p.Condition.IPAddresses)
	}
	if p.Condition.StartTime != nil {
		fields = append(fields, "st="+strconv.FormatInt(*p.Condition.StartTime, 10))
	}
	fields = append(fields, "exp="+strconv.FormatInt(p.Condition.EndTime, 10))
	fields = append(fields, "acl="+p.Resources)

	signedPayload := strings.Join(fields, "~")

	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(signedPayload))
	token := signedPayload + "~hmac=" + hex.EncodeToString(mac.Sum(nil))

	return fmt.Sprintf("AK-Signature-%s=%s", s.keys.AkamaiKeyID, token), nil
}
