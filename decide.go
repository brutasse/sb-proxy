package proxy

// The verdict seam. The proxy sees destinations its consumer's policy may
// have never heard of, so it asks, over this callback, before it lets a
// connection speak. The callback is called twice per connection, at most
// once per question:
//
//   - the address question, with Name empty, as soon as the destination is
//     known and before the client has said anything else;
//   - the name question, with Name set to the SNI (or the HTTP Host header,
//     when the connection carried no SNI), the moment a name is known.
//
// A question that cannot be answered is refused by the asker: a proxy that
// guessed open would be a policy that quietly stopped holding the moment the
// policy stopped answering. The callback may therefore return Allowed=false
// with a Why when it has no answer; it must never block for long, because
// the connection it is asked about is holding a sandbox.
type Decide func(Dep) Verdict

// Dep is the proxy's one question about one destination: which address the
// traffic came from (the tie every attribution the consumer makes is built
// on), what the client said it was aiming at when something said a name, and
// the address and port the connection actually stands in front of.
type Dep struct {
	// Client is the sandbox's address as the proxy saw it.
	Client string
	// Name is the destination as named by the client, empty while nothing
	// has said a name.
	Name string
	// Address is the address the connection stands in front of. Empty when
	// it is not known yet, which is the honest state of a connection whose
	// name has not been resolved.
	Address string
	Port    int
}

// Verdict is the answer to a Dep, with the entry or default that gave it,
// when the answer is no.
type Verdict struct {
	Allowed bool
	Why     string
}
