# Cryptography and FIPS

OpenShell routes first-party security-sensitive cryptography through
`openshell-crypto`. The workspace selects AWS-LC as the production backend,
which applies the [cryptography profile](#cryptography-profile).
The opt-in `openssl` feature supplies a system-OpenSSL backend for explicit
context selection. Neither backend asserts deployment FIPS compliance, and strict
posture requests fail closed. Application startup, dependency-owned transports,
and downstream packaging/qualification remain separate OpenSSL integration work.

## Cryptography profile

OpenShell follows Veoveo's cryptography profile, based on CNSA 2.0. The default
AWS-LC backend implements it; the facade offers no weaker configuration, and
material from an earlier release is regenerated or refused rather than migrated.

| Area | Profile |
| --- | --- |
| TLS | TLS 1.3 only, with `TLS_AES_256_GCM_SHA384` only. Key-exchange groups in preference order: `MLKEM1024`, `X25519MLKEM768`, `secp384r1`. Clients add `X25519` and `secp256r1` last, for an outside server that has nothing else; servers accept only the three. |
| Certificates | ECDSA P-384 keys signed with ECDSA-SHA384. CAs last three years and renew with one year left; leaf certificates last 365 days and renew with 30 days left. Validity starts one hour early to absorb clock skew. |
| Signatures OpenShell issues | ML-DSA-87 compact JWS (RFC 9964) through `openshell_crypto::jws`: header `alg` `ML-DSA-87`, JWK `kty` `AKP` with `pub`, and `kid` the key's RFC 7638 thumbprint. This covers sandbox session JWTs, gateway-caller and extension tokens, and the gateway JWKS. |
| Tokens from outside identity providers | RS256, RS384, RS512, PS256, PS384, PS512, ES384, and ML-DSA-87. ES256, EdDSA, and HMAC tokens are refused. |
| SSH | Host keys `ecdsa-sha2-nistp384`; key exchange `mlkem768x25519-sha256` only; cipher `aes256-gcm@openssh.com`; MAC `hmac-sha2-512-etm@openssh.com`, which AES-GCM does not use. The supervisor's server and the gateway's exec client both restrict to this list (`openshell_core::ssh_profile`). |
| Symmetric encryption and digests | AES-256-GCM. New digests use SHA-384; SHA-256 remains where a protocol or stored format fixes it. |

`tls::PROTOCOL_VERSIONS` and the facade builders apply the TLS profile to every
first-party client and listener. Server builders use `tls::provider()`, with
only the three groups. Client builders use `tls::client_provider()`, which
offers the same groups first and then `X25519` and `secp256r1`. A server with a
profile group still negotiates it, because TLS 1.3 authenticates the client's
offer; a server with only a classical group asks for it with a
HelloRetryRequest. So a connection between two OpenShell ends lands on ML-KEM,
and the egress proxy's upstream leg can reach a server such as GitHub's.

The gateway, CLI, and SDK install `tls::provider()` as Rustls's process default
before building any client, so listeners built without an explicit provider,
and tonic, kube, and reqwest clients that use that default, accept or offer
only the three groups. Reqwest clients that reach outside servers lacking them
build their TLS with `tls::try_https_client_config` instead: the credential
issuer's GitHub App and OAuth refresh, OAuth token grants, and the gateway's
OIDC discovery and JWKS. A peer that offers only TLS 1.2, another cipher suite,
or none of the three groups fails the handshake with an OpenShell server.
`tls::negotiated` reports the version, group, and suite of a completed
handshake; the egress proxy logs both legs of each TLS connection it
terminates.

`pki::CA_LIFETIME` and `pki::LEAF_LIFETIME` bound every certificate OpenShell
issues:

| Certificate | Lifetime and rotation |
| --- | --- |
| Gateway CA, server, and client certificates (`generate-certs`, Helm `pkiInitJob`) | Certgen runs at each start or upgrade (package units, compose files, and the Helm pre-install/pre-upgrade hook). With a local CA key it reissues due leaf certificates from that CA and replaces a due or non-P-384 CA. In Kubernetes, whose Secrets do not hold the CA key, it replaces the whole bundle with a new CA. It also replaces sandbox JWT signing material that is not ML-DSA-87 named by its thumbprint. The gateway reloads its TLS files without a restart. |
| cert-manager PKI (Helm `certManager`) | P-384 keys. `caDuration` defaults to three years, `certificateDuration` to one year; cert-manager renews them. |
| Sandbox session TLS CA and server certificate | One P-384 pair per sandbox generation, valid for the CA lifetime; the CA key is discarded after issuance. A generation that outlives it must be relaunched. |
| Egress proxy CA (Kubernetes driver, supervisor) | Generated per sandbox for the CA lifetime. A durable CA that is not P-384 or is outside its validity period is refused. |
| Egress proxy leaf certificates | Issued per host for the leaf lifetime and reissued from the cache when renewal is due. |

### Remaining classical and fixed algorithms

These uses remain outside the profile because an outside party or protocol
fixes them:

| Use | Reason |
| --- | --- |
| `X25519MLKEM768` and `secp384r1` TLS groups | Fallbacks for peers without `MLKEM1024`; `secp384r1` alone is classical. |
| `X25519` and `secp256r1` TLS groups | Offered last by clients, for outside servers that have no other group. GitHub's servers (`github.com`, `api.github.com`, `codeload.github.com`, `ghcr.io`, and its OIDC issuer) accept only these. OpenShell's servers never accept them. |
| Peer certificate signatures | Verification accepts the signature algorithms of the selected Rustls provider so OpenShell can reach public services and identity providers whose certificates use RSA or P-256. |
| Dependency-owned TLS without the process default | Clients that carry their own provider, such as the AWS SDK's STS client, negotiate their own configuration. See the [crate README](README.md#compatibility-and-exclusions). |
| RS256 assertions to Google and GitHub (`openshell-credential-issuer`) | The token endpoints define the algorithm and the key type of the account's credential. |
| SPIRE JWT-SVIDs | The SPIRE server's configured key type signs them; `openshell-spire` verifies them with the `spiffe` crate. |
| Outside identity-provider tokens signed with RSA or ES384 | Accepted for compatibility with common identity providers; issuers can move to ML-DSA-87. |
| SSH `mlkem768x25519-sha256` | The only post-quantum SSH key exchange that OpenSSH and russh share; its hash is SHA-256. OpenSSH clients need version 9.9 or later. |
| SHA-256 SSH fingerprints, RFC 7638 thumbprints, OCI digests, AWS SigV4, and the other SHA-256 uses listed in the [crate README](README.md#compatibility-and-exclusions) | The protocol or stored format defines the digest. |

An outside identity provider's ML-DSA-87 key must carry its RFC 7638
thumbprint as `kid`, because `veoveo-jose` binds each verifying key to that
identifier.

## Backend boundary

Application code owns protocol choices, authorization policy, and persisted
formats. The backend owns cryptographic implementations and key resources.
`CryptoBackend` provides randomness, incremental SHA-256, and AES-256-GCM;
`ProtocolBackend` adapts Rustls, certificate signing, key import/generation,
ML-DSA-87 JWS, and JWT verification for outside identity providers. Backend neutrality preserves explicit algorithm choices required
by existing protocols and stored data.

Signing keys retain backend ownership and may refuse private-key export.
rcgen encodes certificates using those keys. Persisted CA metadata is parsed
without a cryptographic verification backend; parsing does not establish trust.
The proxy checks certificate/key matching through the selected TLS provider and
retains the original CA certificate in issued chains.

Backend failures propagate to callers without selecting another implementation.
Authentication failures must not expose plaintext or secret-bearing diagnostics.
Existing ciphertext layouts and digest inputs remain compatibility constraints
when adding or changing a backend; a backend that cannot provide the profile
refuses the operation instead of offering another algorithm.

## Selection and initialization

Consumer crates inherit the workspace's backend choice and enable integration
features on the facade. A build without the default backend must install a
context before facade use. Select the context before constructing clients,
listeners, or dependencies that initialize process-wide crypto providers.

Explicit context selection controls first-party TLS builders even when a
dependency initialized Rustls first. Without explicit selection, those builders
preserve an embedder's installed provider. JWT adapters retain jsonwebtoken's
process-global provider constraints; that provider cannot be replaced safely.
Neither behavior redirects dependency-owned cryptography automatically. Enabling
OpenSSL does not replace the AWS-LC default; an embedder must install its context
explicitly. System libraries and provider configuration belong to the deployment;
the backend does not modify provider policy.

Runtime TLS configuration uses the facade's `try_client_builder` and
`try_server_builder` APIs (including explicit protocol-version variants). A
provider with no usable cipher suites or compatible key-exchange groups produces
a configuration error without panic or fallback. The older infallible builders
are compatibility helpers, not the runtime error-handling contract.

## Contributor rules and coverage

Route new first-party security-sensitive hashing, randomness, encryption,
signing, verification, and TLS/PKI/JWT operations through `openshell-crypto`.
If an operation is missing, extend the facade and backend implementation rather
than calling an external cryptographic implementation from an application crate.
Test backend dispatch, failure handling, and any affected compatibility contract.

Protocol and parsing types may remain in application code. Non-security uses
and dependency-owned operations require explicit classification; do not claim
that the selected backend covers them or silently expand an existing exception.
The [crate README](README.md#compatibility-and-exclusions)
records current coverage, including remaining artifact-integrity hashes, policy
cache fingerprints, UUID entropy, SSH, and other dependency-owned operations.
Review changes against that scope. Cargo features and contributor instructions
alone do not prove exclusive backend ownership.

## Dependency guardrail

The root `deny.toml` uses cargo-deny's `bans.deny` and `wrappers` rules to reject
unapproved direct dependencies on named crypto implementations. AWS-LC and OpenSSL
are accessible through `openshell-crypto` and the explicitly listed libraries
that own their own crypto operations. Native `*-sys` crates and the OpenSSL
protocol adapters have separate rules to prevent bypassing the provider boundary.
`openssl-src` is banned without wrapper exceptions: OpenSSL must come from the
system, including when enabled transitively through another dependency.
The catalog also covers RustCrypto hashes, MACs, ciphers, and signature libraries.
Protocol/parsing types remain usable in application crates.

Cargo Deny in Branch Checks enforces the policy with all workspace features and
no target filter, including build and development dependencies. Renaming a
dependency in `Cargo.toml` does not bypass a package-name ban. An allowed wrapper
on one path does not excuse another unapproved direct parent of the same package.
Run the policy and its offline regression fixtures with:

```shell
mise run rust:deny:policy
```

Run just the regression fixtures with `mise run rust:deny:crypto-test`. They use
the cargo-deny version pinned in `mise.toml`, as does the Branch Checks job; the
fixtures reject a mismatched tool version before checking dependency graphs. They use
local stub packages to exercise cargo-deny without compiling cryptography or
downloading dependencies. They test allowed provider paths, shared-dependency
bypasses, aliases, build/dev/target dependencies, and unapproved intermediary
wrappers. The normal policy check separately validates the real dependency graph.

### Existing direct first-party exceptions

These are package-level allowances, not permission to add new security-sensitive
operations outside the facade. Migration must preserve protocols and stored
identities and propagate backend failures. Remove an allowance when its last use
is migrated or deleted.

| Dependency | Allowed application crates | Classification |
| --- | --- | --- |
| `sha2` | `openshell-core` | Endpoint identities and canonical policy hashes; policy binding still requires migration. |
| `sha2` | `openshell-driver-docker`, `openshell-driver-kubernetes-secrets`, `openshell-driver-vault` | Deterministic volume and credential-storage names, not authentication. |
| `sha2` | `openshell-driver-kubernetes`, `openshell-driver-podman` | Destination-trust ConfigMap names and operator-bundle generation labels, not authenticity proofs. Trust relies on immutable staging, exact-byte validation, and TLS verification; see the README's destination-trust classification. |
| `sha2` | `openshell-driver-vm`, `openshell-isolation-interface`, `openshell-supervisor-network` | Artifact integrity, outer-fence evidence, and DNS policy binding; security-sensitive migration remains required. |
| `sha2` | `openshell-gateway-interceptors` | Provider-profile snapshot revision hashes; content identity outside backend dispatch. |
| `sha2` | `openshell-supervisor-process` | Diagnostic debug-token fingerprints. |
| `sha2`, `hmac` | `openshell-server` | Naming, coordination, request matching, and tests, plus security-sensitive bearer-cache keys, launch-session derivation, policy/review bindings, credential handles, and protected mutation fingerprints. The security-sensitive uses must migrate; the HMAC exception is for `grpc::mutation_replay`'s protection against offline guessing. |
| `rsa` | `openshell-server` | Development dependency for OIDC test keys. Cargo-deny cannot restrict a wrapper exception to development dependencies. |
| `sha1` | `openshell-supervisor-network` | WebSocket accept-handshake hashing, a protocol requirement rather than cryptographic authentication. |

The other wrappers in `deny.toml` cover dependency-owned operations: SSH,
TLS/X.509/JWT, AWS SigV4, OAuth PKCE, database protocols, archive handling,
artifact/content hashing, and implementation-to-implementation dependencies.

RSA 0.10's `hmac` dependency implements HMAC-SHA256 fallback derivation for
PKCS#1 v1.5 implicit rejection, mitigating timing attacks. The `rsa` wrapper
allows this dependency-owned operation outside `openshell-crypto` backend dispatch.

The existing Rustls/Ring exceptions support the Z3 downloader; wrapper rules
constrain direct parents, not an entire ancestry exclusively to Z3. Dependency
upgrades that introduce a new parent must receive review instead of automatically
adding that parent to the allowlist.

The `lalrpop` wrapper on `sha3` covers `cedar-policy-core`'s build-time parser
generator, which hashes grammar inputs during compilation and does not ship in
runtime binaries. No runtime migration is required.

This is an enumerated dependency guardrail, not a source scanner or a FIPS
attestation. It does not automatically recognize a new cryptographic crate,
detect hand-written cryptography, inspect calls through re-exports, or prevent
new uses inside an already allowed package. Generic entropy sources such as
`rand`, `getrandom`, and `uuid` remain outside this catalog because ordinary
scheduling and dependency-owned entropy coexist with the outstanding
security-sensitive UUID uses. Standalone Cargo workspaces require their own
policy invocation. Review source changes as well as manifests, extend the catalog
when introducing a crypto library, and document every new exception here with
its scope and migration requirement. Do not weaken the policy merely to pass CI.

## OpenSSL and FIPS follow-up

Backend capability reporting describes that backend's operations. A backend name,
successful operation, dynamic link, or clean dependency scan alone does not
establish deployment compliance. A production OpenSSL/FIPS profile requires:

- A defined supported feature set and disposition for every security-sensitive
  crypto path, including dependencies and all shipped processes.
- Dynamic linking to the intended system OpenSSL and provider packages in the
  supported runtime image, with recorded versions and provenance.
- Separate evidence for provider ownership, effective provider policy, host
  operating mode, and actual TLS configurations. A strict requirement must
  reject missing evidence or unsupported operations without fallback.
- TLS policy validation for clients, listeners, and reload paths, including the
  TLS 1.2 Extended Master Secret requirement for the intended FIPS profile.
- Checks of the selected build graph and shipped artifacts, including dynamic
  dependencies, bundled crypto, and an accurate dependency manifest. Required
  evidence must fail validation when unavailable.
- Tests in the qualified target environment covering TLS/mTLS, JWT, persisted CA
  loading, credential encryption, and negative startup/algorithm cases.

These are follow-up requirements, not guarantees of the current backends. The
OpenSSL protocol adapters also have infallible callbacks and provider-ownership
limitations documented in the crate README; backend tests do not resolve those
deployment requirements.
Implementation details and extension APIs live in the
[crypto crate README](README.md).
