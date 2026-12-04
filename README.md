# Clevis PIN for Trustee

A [Clevis](https://github.com/latchset/clevis) PIN that binds LUKSv1/v2 volumes
(and arbitrary data) to remote attestation performed by
[Key Broker Service (KBS) / Trustee](https://github.com/confidential-containers/trustee)
from the Confidential Containers project.

The PIN fetches a key from a Trustee KBS by running
[`trustee-attester`](https://github.com/confidential-containers/trustee)
against the configured servers. The KBS only releases the key if the host
passes remote attestation, so the encrypted data can only be unlocked on
trusted, measured platforms. The fetched key is used as a JWK to encrypt the
data as a compact JWE (`dir` key encryption), and the Clevis configuration is
stored in the JWE header so that decryption repeats the same
attestation-backed key fetch.

## How it works

### Encryption

1. The configuration (see below) is parsed from the command line.
2. If `attestation_key` is configured, a TPM 2.0 attestation key (AK) is
   generated with `tpm2_createak` and persisted with `tpm2_evictcontrol`
   (unless one already exists in `/var/tpm`). The AK can then be registered
   with the configured registration endpoint via an HTTP `PUT`.
3. The key is fetched from the first available KBS server by invoking
   `trustee-attester get-resource`. If the request fails, the PIN retries
   (see `num_retries`) and fails over to the next configured server.
4. The fetched key (a base64-encoded JWK) is used to encrypt the standard
   input as a compact JWE, which is written to standard output.

### Decryption

1. The JWE is read from standard input and its `clevis` header is parsed to
   recover the Trustee configuration.
2. The key is fetched again through `trustee-attester`, exactly as during
   encryption (attestation must pass for the KBS to release the key).
3. The JWE is decrypted and the plaintext is written to standard output.

## Configuration

The PIN is configured with a JSON object:

```json
{
    "servers": [
        {
            "url": "https://kbs.example.com",
            "cert": "<PEM certificate to trust the server, empty for system CAs>"
        }
    ],
    "path": "conf-cluster/12345/root",
    "initdata": "{\"foo\":\"bar\"}",
    "num_retries": 10,
    "attestation_key": {
        "registration": {
            "url": "https://verifier.example.com/register",
            "cert": "",
            "uuid": "12345678-1234-1234-1234-123456789012"
        }
    }
}
```

| Field | Required | Description |
| ----- | -------- | ----------- |
| `servers` | yes | List of KBS servers (`url`) with an optional TLS `cert` (PEM) to trust. Servers are tried in order. |
| `path` | yes | Resource path of the key in the KBS. |
| `initdata` | no | Initdata for the verifier, as a JSON object of strings. It is wrapped in the TOML envelope expected by the Trustee attestation service. The stored form (as shown by `clevis luks list`) is also accepted on re-encryption. |
| `num_retries` | no | Number of fetch attempts before giving up: a positive integer or `"infinity"`. Defaults to `10`, with a 5-second delay between attempts. |
| `attestation_key` | no | If set, generates a TPM attestation key and, when `registration.url` is non-empty, registers it with the given endpoint. |

## Usage

### With Clevis (LUKS binding)

```bash
# Bind a LUKSv2 volume to Trustee
clevis luks bind -d /dev/sda2 trustee '{"servers":[{"url":"https://kbs.example.com","cert":""}],"path":"conf-cluster/12345/root"}'

# List bindings
clevis luks list -d /dev/sda2

# Unlock (e.g. in early boot or manually)
clevis luks unlock -d /dev/sda2 -n myroot
```

See `test.sh` for a complete LUKS bind/unlock round trip against a KBS
running on `localhost:8080` (configured in `data.json`).

### Standalone (arbitrary data)

```bash
echo "secret" | clevis encrypt trustee '{"servers":[...],"path":"..."}' > secret.jwe
clevis decrypt < secret.jwe
```

The `clevis-encrypt-trustee` and `clevis-decrypt-trustee` scripts are thin
wrappers around the `clevis-pin-trustee encrypt` and `clevis-pin-trustee
decrypt` subcommands, and follow the Clevis PIN interface. The encrypt
subcommand also accepts a dummy `-y` option for compatibility with other
PINs.

## Requirements

- Clevis (for LUKS integration)
- [trustee-attester](https://github.com/confidential-containers/trustee) (in `PATH`, used for all KBS communication)
- TPM 2.0 device and `tpm2-tools` (`tpm2_createak`, `tpm2_evictcontrol`), only needed when `attestation_key` is configured

## Building

Rust 1.88 or later is required.

```bash
cargo build --release
```

The workspace contains two crates:

- `lib/` (`clevis-pin-trustee-lib`): configuration and data types.
- `cli/` (`clevis-pin-trustee`): the PIN executable.

A minimal container image can be built with the provided `Containerfile`:

```bash
podman build -t clevis-pin-trustee .
```

## Testing

```bash
# Unit tests (no KBS required)
cargo test

# LUKS integration test (requires a running KBS, clevis, cryptsetup and sudo)
./test.sh
```

## Early boot (dracut)

A dracut module is provided in `dracut/clevis-pin-trustee` so that LUKS
volumes bound to Trustee can be unlocked during early boot. It depends on
the `clevis` and `network` modules and requires `clevis-decrypt-trustee`,
`clevis-pin-trustee` and `trustee-attester` to be installed.

## Licenses

See [LICENSES](LICENSES).
