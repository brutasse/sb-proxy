# sb-proxy

A standalone Go library for transparent egress proxying of sandboxes. It reads
the traffic a sandbox sends, asks a policy for a verdict on each destination,
records what the policy saw, and moves the traffic — MITM where it must read
it, blind tunnel where it must not — without copying a body it would only
fingerprint. It can serve is a replacement for mitmproxy for embedding in
golang projects, and the credential substitution it carries is the Anthropic
managed-agents `environment_variable` model: the sandbox environment holds an
opaque placeholder, the value lives only in the proxy, and the substitution
happens at egress.

## The proxy

One process, one listener, one goroutine per connection. The consumer owns
the listener's place in the kernel, the verdict, the record sink, and the
vault:

```go
ca, _ := proxy.CAEnsure("/var/lib/proxy/ca", proxy.CAParams{
    CommonName:   "my sandbox CA",
    Organization: "me",
})
sink := &sink{path: "/var/log/proxy/requests.ndjson"}
srv, _ := proxy.New(proxy.Config{
    Mode:   proxy.Redirect,
    Listen: "192.0.2.1:8443",
    CA:     ca,
    Decide: func(d proxy.Dep) proxy.Verdict { return policy.Decide(d) },
    Record: sink.Add,
    Vault:  func(client string) *proxy.Vault { return vaults[client] },
})
srv.Start()
// ... traffic flows ...
srv.Close()
```

`Decide` is the policy's answer, asked before a connection speaks:

- the **address question**, `Name` empty, as soon as the destination is
  known;
- the **name question**, `Name` set to the SNI (or the `Host` header on the
  plain leg), the moment a name is known;
- per request, when a keep-alive connection names a host the proxy has not
  asked about.

A nil `Decide` answers every question open, which is the test-bed shape. A
question the consumer cannot answer is its own refusal: return
`Allowed: false` with a `Why`, never guess open.

`Record` receives a `Record` when the fact settles — for a request, at the
response's completion, at a stream's end when the response streams. The
consumer writes `r.Line() + "\n"`; `Line` is the wire shape, and the
library owns it.

`Vault` gives a client its credentials from the client address — the only
attribution the proxy carries — or nils them when the client has none.

### Config

| Field | Meaning | Default |
|---|---|---|
| `Mode` | `Redirect` or `TProxy` | must be set |
| `Listen` | the address the listener binds, `"ip:port"` | must be set |
| `Decide` | the policy callback | open for all |
| `Record` | the record sink | no records |
| `CA` | the signing authority | must be set |
| `Vault` | per-client credentials | no substitution |
| `InsecureSkipVerify` | skip the upstream leg's certificate check | off |
| `Roots` | upstream trust pool when the check stands | system pool |
| `DropAltSvc` | drop the `alt-svc` header on responses | off |
| `HashCap` | body bytes the record's hash covers | 4096 |
| `Unfinished` | first-request deadline | 5s |
| `UnfinishedWhy` | the record's word for an unfinished session | the default sentence |
| `DialTimeout` | the dial to the real destination | 30s |

The upstream leg verifies the upstream's certificate by contract, against
`Roots` — the system pool when it is nil — and `InsecureSkipVerify` is the
opt-out: a check that was skipped stands in every record as
`"upstream_verified": false`, which is the record saying which of the
session's two connections it looked at.

### The kernel

In `Redirect` mode the kernel rewrites the destination to the listener and
the proxy reads the original destination back off the accepted socket:

```
table ip intercept {
    chain natpre { type nat hook preouting priority dstnat; }
}
add rule ip intercept natpre tcp dport { 80, 443 } \
    redirect to :8443
```

Traffic the redirect never touches gets its destination from the socket's
own address. That is the shape of a test that connects to the listener
directly.

In `TProxy` mode the kernel delivers with the original destination on the
socket's local address, for the consumer that binds the listener somewhere
the traffic's destination is not. The socket carries
`SO_IP_TRANSPARENT` before the bind; the destination is the socket's own
address and there is no option to ask.

The listener binds IPv4.

## The record line

One JSON object per line. Five shapes, one key order each, stable to the
byte against the records interceptap has always read:

```
{"kind":"flow","mitm":"intercepted","client":{"ip":"192.0.2.12","port":54321},"sni":"example.com","alpn":"http/1.1","tls_version":"TLSv1.3","method":"GET","url":"https://example.com/","credential_headers":[],"masked_params":[],"sent_headers":["accept","host"],"status":200,"body":{"bytes":42,"hashed":42,"type":"text/plain"},"resp":{"bytes":1024,"type":"application/json"},"server":"93.184.216.34:443","at":1767192000.5,"upstream_verified":true}
{"kind":"flow","mitm":"refused_policy","client":{"ip":"192.0.2.12","port":54321},"sni":null,"server":"93.184.216.34:443","why":"no rule allows this destination","at":1767192000.6,"upstream_verified":false}
{"kind":"flow","mitm":"error","client":{"ip":"192.0.2.12","port":54321},"sni":"example.com","error":"reaching the upstream: connection refused","at":1767192000.7,"upstream_verified":false}
{"kind":"flow","mitm":"tls_unfinished","client":{"ip":"192.0.2.12","port":54321},"sni":"example.com","why":"the TLS handshake completed as far as the proxy and no request had arrived within 5 seconds; a client that rejected the certificate the proxy signed behaves this way, and so does one that hung up","at":1767192000.8,"upstream_verified":false}
{"kind":"flow","mitm":"refused_certificate","client":{"ip":"192.0.2.12","port":54321},"sni":"example.com","at":1767192000.9,"upstream_verified":false}
```

The fields that say nothing say nothing the way the reader expects:

- `sni`, `alpn`, `tls_version` are `null`, not absent, when the connection
  said no name or carried no TLS. Absence would mean the proxy never read
  the connection; null means it read a connection that said nothing.
- `credential_headers`, `masked_params`, `sent_headers` are `[]`, not
  absent, on a request the proxy read: empty is the proxy saying the
  request carried none, and absence is the proxy never having read the
  request.
- `body` and `resp` are absent when there was nothing to say about the
  size.
- A declared response body that was sent but never read is
  `"resp":{"bytes":N,"hashed":0,"truncated":true}`.

What a record does not carry: the request's query values except the masked
ones, the header values, the body, or anything the vault substituted.
`Record.Injected` and `Record.PassThrough` name the vault secrets a request
carried, and they are not on the wire until the record protocol bumps: the
reader is the consumer's, and a new key in an old file is the consumer's
problem to notice.

## The vault

The placeholder model: `Add` registers a secret and returns the placeholder
the consumer puts in the sandbox's environment. The placeholder is opaque —
random, unguessable, and not shaped like the value — because a client that
computes a signature from the secret, or validates its format before
sending, sees the placeholder and fails, which is the model's contract.

```go
vault := proxy.NewVault()
ph, _ := vault.Add("GITHUB_TOKEN", "ghp_...", proxy.HostScope{
    Hosts: []string{"api.github.com"},
}, proxy.Locations{Header: true})
```

- **Host scope**: exact host match, case-insensitive, or `Unrestricted`.
  A request to a host outside the scope goes out carrying the placeholder
  literally, and the record names it in `PassThrough`.
- **Locations**: header and/or body, outbound only. A credential that
  substitutes nowhere is refused at `Add`.
- **Rotation**: `Set` replaces a value live. Running connections keep the
  snapshot they took at their start; the new value applies to the
  connections that start after. No connection mixes two vault versions.
- **Removal**: `Remove` drops a secret; its placeholder goes out literally
  from the connections that start after.
- A keep-alive connection can name a different host on every request, so
  the host and location checks run per request over the connection's frozen
  set. The record's `Injected` and `PassThrough` name the secrets a request
  used — the placeholders it carried, and the client certificate its leg
  stood behind — never their values.
- **Client certificates**: `AddClientCert` registers an upstream-leg client
  certificate under a name, scoped like a secret. There is no placeholder —
  a certificate is a fact of the transport, not something the sandbox's
  request carries, so there is nothing for the environment to hold. When
  the leg asks a name the scope covers, the pair is presented to the
  upstream and its name stands in the record's `Injected` where the
  substituted secrets stand. The pair is parsed at registration, so a
  certificate that would not stand fails at `AddClientCert`, not at the
  dial that would fail on it; rotation is `SetClientCert`, under the same
  snapshot contract.

The body is scanned for placeholders with a bounded lookahead, so a read
boundary can never split a placeholder without being held for the bytes
that decide it. A compressed request body is one the scanner cannot see
into: it moves untouched, without substitution or a pass-through mark,
because the placeholder is not in the bytes on the wire.

When substitution could change a body's length, the proxy re-frames it as
chunked on the upstream leg: a declared length that moved is a framing the
origin would read wrong.

The record's body hash covers the first `HashCap` bytes of what the sandbox
sent, not what the vault substituted: the record describes the sandbox's
traffic, and a secret's value is not part of it.

## The authority

The store is mitmproxy's confdir layout, in both directions:

```
mitmproxy-ca.pem       CA certificate and PKCS#8 private key, concatenated
mitmproxy-ca-cert.pem  the certificate only
```

`CAEnsure` loads the store in the directory, or generates one into a
directory that is not there yet. An existing certificate wins over the
parameters: a second authority would invalidate every sandbox that trusts
the first. `CALoad` refuses a store that is missing, a certificate without
its key, or a key that does not match. `Fingerprint` is the shape a person
compares against `openssl`: 32 colon-separated hex bytes.

The guest leg offers only X25519, because a guest stack that offers its
curves first dies on the point encodings the two disagree on, and a
sandbox's curl is one of them. The leaf for a name is minted for the name;
for a destination that gave none, for its address, because a client that
verifies an IP target verifies it against an IP.

## How a session ends

- **intercepted**: the request went out and an answer came back. Written at
  the answer's completion, or at the stream's end when the response streams.
- **refused_policy**: the policy said no, at the address or the name. The
  connection closes before the client has said more than its first bytes —
  the refusal is answered by the close, which is the only thing the other
  side receives.
- **refused_certificate**: the client rejected the leaf on purpose, with an
  alert the proxy read. The name says the cause.
- **tls_unfinished**: the handshake completed as far as the proxy and no
  request arrived within `Unfinished`. Applies to both legs, and a session
  that hung up early is recorded at the hang-up, with the same words.
- **error**: the proxy could not serve the connection or the request. The
  close is the answer; a synthesized 502 would be the proxy speaking where
  it has no policy to speak from.

What the old writer could not see, this one does:

- a client that rejected the certificate is read from the alert it sent,
  not inferred from a deadline that swept it;
- a non-alert handshake failure (a client that stopped speaking mid-
  handshake without an alert) is an `error` record, where the old sweep
  called it unfinished;
- the first-request deadline applies to the plain leg too, not only TLS;
- a connection that carries no protocol this proxy reads is blind-tunneled
  to its destination, with an `error` record only when the dial fails.

## Where it differs from the addon

The record line is stable against the addon's, field by field, in every
shape both write. Where the two proxies answer a fact differently, the
difference is named here and measured against a live mitmdump with the
addon:

- **A `CONNECT` to the listener.** The addon writes an `error` record —
  "mitmproxy received an HTTP CONNECT request even though it is not
  running in regular/upstream mode" — and closes the connection, whatever
  the guest meant to send over it. This proxy tunnels the connection to
  its destination, and writes the tunnel's record at the tunnel's end: the
  200 the proxy wrote itself, as an `intercepted` record with method
  CONNECT, the name as asked in `url`, the destination as dialed in
  `server`, and no body, because the tunnel carried nothing the record
  could see. The policy question is asked of the destination either way,
  so a tunnel carries nothing the policy has not seen.
- **A connection that sends nothing.** The addon writes no record. This
  proxy writes an `error` record: "client disconnected before any data
  was received". The fact is real and someone connected, and the report
  prefers a line over an absence.
- **`sent_headers`.** The addon lists every name the request carried,
  lowercased and sorted. This proxy lists the same, except the names
  `connection`, `content-length` and `transfer-encoding`, which the
  request parser keeps out of the header map it reads. A request that
  carries one of them shows fewer names in the record.
- **`credential_headers` order.** The addon lists the names in the order
  the request sent them. The header map carries no order, so this proxy
  lists them sorted, with their case as sent. A request that carried
  several credential headers shows them in a different order in the
  record.
- **The request body's hash.** The addon hashes what it buffered, and a
  body over its streaming threshold is `hashed: 0` with no hash, because
  it buffered nothing. This proxy streams the body and hashes the first
  `HashCap` bytes it passed, so a large body carries a hash in the record
  where the addon's did not.
- **The response's size.** The addon records no `resp` for a body it
  streamed, because it held no size for it. This proxy counts the bytes
  it passed and writes them, so a streamed or event-streamed response
  carries a `resp` in the record where the addon's did not.
- **`server` on a refused name.** The addon's timer thread that reports
  a refused name whose client never sent a request holds only the
  client's address, so its `refused_policy` stands at `server: null`.
  This proxy asks the name the moment it is known, while the destination
  is in hand, so its refusal carries the destination in `server`. The
  refusal is the same fact, answered with more of it.
- **Upstream verification.** The addon ran with `ssl_insecure=true`: it
  never looked at the upstream's certificate, so its lines stand at
  `"upstream_verified": false` whether or not an upstream stood behind
  the session. This proxy verifies the upstream's certificate by
  contract, so a leg that looked stands at `"upstream_verified": true`,
  and an upstream whose certificate does not stand is refused with an
  `error` record where the addon would have forwarded.

The HTTP the proxy speaks is HTTP/1.1, both directions; an `alpn` in the
record is `http/1.1`, and a client that insists on h2 gets the fallback it
offered. Hop-by-hop headers do not cross either direction, and `alt-svc` is
dropped by config because the advertised alternative is a destination
nothing is watching.
