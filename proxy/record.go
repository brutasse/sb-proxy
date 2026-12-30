package proxy

import "encoding/json"

// Outcome is what happened to a connection or a request, in the record's
// words. A consumer that grows a new outcome should widen its report rather
// than drop the line, which is why this set is small and stable.
type Outcome string

const (
	// OutcomeIntercepted is a request the proxy read and forwarded as it
	// arrived: what the sandbox sent is what the origin received.
	OutcomeIntercepted Outcome = "intercepted"
	// OutcomeTLSUnfinished is a handshake the proxy completed as far as its
	// side and that never became a request: a client that rejected the
	// certificate the proxy signed behaves this way, and so does one that
	// hung up.
	OutcomeTLSUnfinished Outcome = "tls_unfinished"
	// OutcomeRefusedCertificate is a handshake the client ended on purpose,
	// with an alert the proxy read: the name says the cause rather than
	// guessing at it, the way the unfinished shape leaves it open.
	OutcomeRefusedCertificate Outcome = "refused_certificate"
	// OutcomeRefusedPolicy is a destination the policy closed: the
	// connection is refused like a firewall refuses, and the Why is the
	// entry that said no.
	OutcomeRefusedPolicy Outcome = "refused_policy"
	// OutcomeError is a connection or request the proxy could not serve,
	// with the reason in Error.
	OutcomeError Outcome = "error"
)

// Body is what a message carried, as far as the proxy could tell. Sized and
// hashed, never copied: a hash plus a size answers "what was sent" without
// answering "what it said". Hashed is the number of bytes the hash covers,
// which is not the number of bytes sent whenever the body was bigger than
// the hash limit. The field names are the record line's: the wire shape of
// a body is the body, and the tags say so.
type Body struct {
	// Bytes in the body: the declared content-length when it had one,
	// otherwise what was read. Absent means the proxy could not tell.
	Bytes *int64 `json:"bytes,omitempty"`
	// Bytes the SHA256 below covers.
	Hashed *int64  `json:"hashed,omitempty"`
	SHA256 *string `json:"sha256,omitempty"`
	// True when the body was larger than what was hashed.
	Truncated *bool `json:"truncated,omitempty"`
	// The declared content type, which is what makes a byte count mean
	// something.
	Type *string `json:"type,omitempty"`
}

// Record is one thing the proxy saw: a completed request, a refused
// connection, or a handshake that never became a request. The sink the
// consumer passes in gets it when the fact is settled — for a request, at
// the response's completion, the way a stream's record arrives at the
// stream's end.
type Record struct {
	// At is the moment the record stands, as a unix time in float seconds.
	At      float64
	Outcome Outcome

	// ClientIP is the sandbox's address as the proxy saw it; empty means
	// the proxy could not say, and the consumer's report calls that
	// unattributed rather than guessing.
	ClientIP   string
	ClientPort *int64

	// Server is where the request was forwarded to, as the proxy resolved
	// it, "host:port".
	Server string

	SNI        string
	ALPN       string
	TLSVersion string
	Method     string
	// URL is the URL as asked, with the value of any credential carried in
	// its query replaced by MaskedMarker and its name kept. The request is
	// forwarded as it arrived, so this masks the record and nothing else.
	URL    string
	Status *int64

	RequestBody *Body
	// ResponseBytes of response body, a floor when ResponseTruncated is
	// set.
	ResponseBytes *int64
	// ResponseTruncated says the response's declared body was sent but
	// nothing of it was read, which is the response-side case the request's
	// truncated does not cover.
	ResponseTruncated bool
	// ResponseType is the response's declared content type, the half of the
	// response's body record that is not a byte count.
	ResponseType *string

	// Why explains a refusal or an unfinished handshake; Error explains an
	// error. They are the same line's explanation, and the error is the
	// more specific of the two.
	Why   string
	Error string

	// CredentialHeaders are the names of headers that carry a credential
	// and went out with the request. Names only, always: an empty list is
	// the proxy saying this request carried no credential, and its absence
	// is the proxy never having read the request.
	CredentialHeaders []string
	// MaskedParams are the query parameters whose value this record
	// replaced with the marker, by name.
	MaskedParams []string
	// SentHeaders are every header that was transmitted, credentials
	// included, lowercased and sorted, duplicates included.
	SentHeaders []string

	// Injected are the vault secrets this request used: the secret names
	// whose placeholder the request carried and the proxy replaced, for
	// this connection's host, and the client certificate the upstream leg
	// stood behind, when the vault held one.
	Injected []string
	// PassThrough are the vault secret names whose placeholder this
	// request carried to a host the secret is not licensed for, or to a
	// location the secret does not cover: the placeholder went out
	// literally, and the record says so rather than letting it pass
	// unremarked.
	PassThrough []string

	// UpstreamVerified says the upstream leg looked at the upstream's
	// certificate and it stood: a TLS session is two connections, and a
	// report that calls it secure has to say which one it looked at.
	UpstreamVerified bool
}

// RecordFunc is the consumer's sink for records. It is called from the
// connection's goroutine and must not block on the connection: a sink that
// waits on the traffic it records is a proxy that stops moving it.
type RecordFunc func(Record)

// Line is the record as one line of JSON, in the wire shape the records
// have always been read in: one object per line, the key order and the
// nulls the reader's eyes are set to. A line this writes parses where the
// old one read, and the old one reads beside it, which is what keeps an
// upgrade from splitting the history of one file.
//
// The fields that say nothing say nothing the way the old writer said it:
// sni is null, not absent, when nothing named a host, because its absence
// is the proxy never having read the connection and its null is the proxy
// reading a connection that said no name. The same split holds for the
// credential lists, which are empty rather than absent on a request that
// was read and carried none.
func (r Record) Line() string {
	client := wireClient{IP: r.ClientIP, Port: r.ClientPort}
	switch r.Outcome {
	case OutcomeIntercepted:
		w := interceptedWire{
			Kind:              "flow",
			Mitm:              string(r.Outcome),
			Client:            client,
			SNI:               nullOr(r.SNI),
			ALPN:              nullOr(r.ALPN),
			TLSVersion:        nullOr(r.TLSVersion),
			Method:            r.Method,
			URL:               r.URL,
			CredentialHeaders: nonNil(r.CredentialHeaders),
			MaskedParams:      nonNil(r.MaskedParams),
			SentHeaders:       nonNil(r.SentHeaders),
			Status:            0,
			Body:              r.RequestBody,
			Server:            r.Server,
			At:                r.At,
			UpstreamVerified:  r.UpstreamVerified,
		}
		if r.Status != nil {
			w.Status = *r.Status
		}
		if r.ResponseBytes != nil {
			resp := &Body{Bytes: r.ResponseBytes}
			if r.ResponseTruncated {
				zero, yes := int64(0), true
				resp.Hashed = &zero
				resp.Truncated = &yes
			}
			if r.ResponseType != nil {
				resp.Type = r.ResponseType
			}
			w.Resp = resp
		}
		return marshalLine(w)
	case OutcomeRefusedPolicy:
		w := refusedWire{
			Kind:             "flow",
			Mitm:             string(r.Outcome),
			Client:           client,
			SNI:              nullOr(r.SNI),
			Server:           nullOr(r.Server),
			Why:              r.Why,
			At:               r.At,
			UpstreamVerified: r.UpstreamVerified,
		}
		return marshalLine(w)
	case OutcomeError:
		w := errorWire{
			Kind:             "flow",
			Mitm:             string(r.Outcome),
			Client:           client,
			SNI:              nullOr(r.SNI),
			Error:            r.Error,
			At:               r.At,
			UpstreamVerified: r.UpstreamVerified,
		}
		return marshalLine(w)
	case OutcomeTLSUnfinished:
		w := unfinishedWire{
			Kind:             "flow",
			Mitm:             string(r.Outcome),
			Client:           client,
			SNI:              nullOr(r.SNI),
			Why:              r.Why,
			At:               r.At,
			UpstreamVerified: r.UpstreamVerified,
		}
		return marshalLine(w)
	case OutcomeRefusedCertificate:
		w := refusedCertificateWire{
			Kind:             "flow",
			Mitm:             string(r.Outcome),
			Client:           client,
			SNI:              nullOr(r.SNI),
			At:               r.At,
			UpstreamVerified: r.UpstreamVerified,
		}
		return marshalLine(w)
	}
	return ""
}

type wireClient struct {
	IP   string `json:"ip"`
	Port *int64 `json:"port,omitempty"`
}

type interceptedWire struct {
	Kind              string     `json:"kind"`
	Mitm              string     `json:"mitm"`
	Client            wireClient `json:"client"`
	SNI               *string    `json:"sni"`
	ALPN              *string    `json:"alpn"`
	TLSVersion        *string    `json:"tls_version"`
	Method            string     `json:"method"`
	URL               string     `json:"url"`
	CredentialHeaders []string   `json:"credential_headers"`
	MaskedParams      []string   `json:"masked_params"`
	SentHeaders       []string   `json:"sent_headers"`
	Status            int64      `json:"status"`
	Body              *Body      `json:"body,omitempty"`
	Resp              *Body      `json:"resp,omitempty"`
	Server            string     `json:"server"`
	At                float64    `json:"at"`
	UpstreamVerified  bool       `json:"upstream_verified"`
}

type refusedWire struct {
	Kind             string     `json:"kind"`
	Mitm             string     `json:"mitm"`
	Client           wireClient `json:"client"`
	SNI              *string    `json:"sni"`
	Server           *string    `json:"server"`
	Why              string     `json:"why"`
	At               float64    `json:"at"`
	UpstreamVerified bool       `json:"upstream_verified"`
}

type errorWire struct {
	Kind             string     `json:"kind"`
	Mitm             string     `json:"mitm"`
	Client           wireClient `json:"client"`
	SNI              *string    `json:"sni"`
	Error            string     `json:"error"`
	At               float64    `json:"at"`
	UpstreamVerified bool       `json:"upstream_verified"`
}

type unfinishedWire struct {
	Kind             string     `json:"kind"`
	Mitm             string     `json:"mitm"`
	Client           wireClient `json:"client"`
	SNI              *string    `json:"sni"`
	Why              string     `json:"why"`
	At               float64    `json:"at"`
	UpstreamVerified bool       `json:"upstream_verified"`
}

type refusedCertificateWire struct {
	Kind             string     `json:"kind"`
	Mitm             string     `json:"mitm"`
	Client           wireClient `json:"client"`
	SNI              *string    `json:"sni"`
	At               float64    `json:"at"`
	UpstreamVerified bool       `json:"upstream_verified"`
}

// nullOr is the record line's answer to "this was empty": null, never the
// absent key, for the fields whose absence would mean a different thing.
func nullOr(text string) *string {
	if text == "" {
		return nil
	}
	return &text
}

func nonNil(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

func marshalLine(wire any) string {
	body, err := json.Marshal(wire)
	if err != nil {
		// A record that cannot be written is a record that cannot be
		// reported; the shape here cannot fail to marshal, and a failure
		// is the library's rather than the consumer's to explain.
		return `{"kind":"flow","mitm":"error","error":"the record could not be written"}`
	}
	return string(body)
}
