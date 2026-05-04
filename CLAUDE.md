# ioriver-url-signer-golang

Library-only Go port of [`ioriver/url-signer-python`](https://github.com/ioriver/url-signer-python) (the `ioriver` Python package). Generates CDN signed-URL parameter strings for CloudFront, Fastly, and Akamai. No service, no CLI.

## Parity rule

Output must remain **byte-identical** to the Python signer's output for the same inputs. The two tests in `signer_test.go` use the same private key and the same expected strings as the Python repo and are the parity oracle. If you change a signing path, both tests must still pass.

The shared private key lives at `testdata/private_key.pem` (copy of [`tests/private_key.pem`](https://github.com/ioriver/url-signer-python/blob/main/tests/private_key.pem) from the upstream Python repo).

## Field-ordering gotchas

Both signing schemes rely on Python dict insertion order. Go's standard libraries sort keys alphabetically and would silently break parity:

- **CloudFront policy JSON**: do **not** use `encoding/json` on a `map`. Build the JSON by hand (see `buildCloudFrontPolicy` in `cloudfront.go`) so the field order matches Python: `Resource`, then `Condition` with `DateLessThan`, optional `DateGreaterThan`, optional `IpAddress`.
- **Fastly query string**: do **not** use `url.Values.Encode()`. Build the query string by hand (see `buildFastlyPolicy` in `fastly.go`) in the order `resources`, `start_time`, `end_time`, `ip_addresses`.

## Akamai

Implemented natively in `akamai.go` (~30 lines, HMAC-SHA256). Two existing Go ports were rejected:

- `mobilerider/EdgeAuth-Token-Golang` appends the `IP` value without the required `ip=` prefix and rejects past `EndTime` values, so it cannot reproduce the test vectors.
- `jindal2209/akamai-edgeauthtoken-golang` was not evaluated; the native implementation is small enough that the dependency wasn't worth it.

The token format is `[ip=...~][st=...~]exp=...~acl=...~hmac=<sha256_hex>`. The encryption key is hex-decoded before being used as the HMAC key.

## Cross-reference

When behavior is unclear, check the upstream Python source: [`ioriver/url_signer.py`](https://github.com/ioriver/url-signer-python/blob/main/ioriver/url_signer.py).
