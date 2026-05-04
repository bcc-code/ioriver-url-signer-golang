# ioriver-url-signer-golang

Go port of [`ioriver/url-signer-python`](https://github.com/ioriver/url-signer-python).
Generates CDN signed-URL parameter strings for CloudFront, Fastly, and Akamai.

Output is **byte-identical** to the Python signer for the same inputs. Parity
is enforced by the tests in [`signer_test.go`](signer_test.go), which use the
same private key and expected strings as the upstream Python repo.

Library only — no service, no CLI.

## Install

```sh
go get github.com/bcc-media/ioriver-url-signer-golang
```

Requires Go 1.26.1 or newer.

## Usage

```go
package main

import (
	"fmt"
	"os"

	urlsigner "github.com/bcc-media/ioriver-url-signer-golang"
)

func main() {
	pem, err := os.ReadFile("private_key.pem")
	if err != nil {
		panic(err)
	}

	// encryptionKey is the hex-encoded Akamai EdgeAuth key.
	// It is unused unless KeyInfo.AkamaiKeyID is set.
	signer, err := urlsigner.NewSigner(pem, "abcdef1234", urlsigner.KeyInfo{
		CloudFrontKeyID: "1234",
		FastlyKeyID:     "5678",
	})
	if err != nil {
		panic(err)
	}

	params, err := signer.Sign(urlsigner.Policy{
		Resources: "https://www.example.com/*",
		Condition: urlsigner.Condition{
			EndTime: 3313526400,
		},
	})
	if err != nil {
		panic(err)
	}

	fmt.Println(params)
	// Policy=...&Signature=...&Key-Pair-Id=1234&FS-Policy=...&FS-Signature=...&FS-Key-Id=5678
}
```

Enable a CDN by setting its key ID on `KeyInfo`; leave the field blank to skip
that provider. `Sign` joins the enabled providers' parameters with `&`, ready
to append to a URL.

## API

- `NewSigner(privateKeyPEM []byte, encryptionKey string, keys KeyInfo) (*Signer, error)` —
  parses an RSA private key in PKCS#1 (`RSA PRIVATE KEY`) or PKCS#8
  (`PRIVATE KEY`) PEM form. `encryptionKey` is the hex-encoded Akamai
  EdgeAuth key; it is only used when `keys.AkamaiKeyID` is set.
- `(*Signer).Sign(p Policy) (string, error)` — returns the joined query-string
  parameters for every CDN configured in `KeyInfo`.
- `Policy{Resources string, Condition Condition}`.
- `Condition{EndTime int64, StartTime *int64, IPAddresses *string}` —
  pointer fields are optional; `nil` omits them from the signed payload.
- `KeyInfo{CloudFrontKeyID, FastlyKeyID, AkamaiKeyID string}`.

### Output formats

- CloudFront: `Policy=<base64>&Signature=<base64>&Key-Pair-Id=<id>`
- Fastly: `FS-Policy=<base64>&FS-Signature=<base64>&FS-Key-Id=<id>`
- Akamai: `AK-Signature-<id>=[ip=<ip>~][st=<start>~]exp=<end>~acl=<resource>~hmac=<sha256_hex>`

## Parity notes

The CloudFront policy JSON and the Fastly query string are emitted in the
exact field order the Python signer produces (Python dict insertion order),
not alphabetical. They are built by hand instead of via `encoding/json` on a
map or `url.Values.Encode()`, both of which sort keys and would break the
signature. See [`CLAUDE.md`](CLAUDE.md) for the full rationale.

## Development

```sh
make test       # go test ./...
make vet        # go vet ./...
make fmt        # gofmt -w .
make cover      # coverage summary
make cover-html # coverage HTML report
```

## License

MIT — see [`LICENSE.md`](LICENSE.md).
