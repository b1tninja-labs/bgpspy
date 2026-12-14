# bgpspy

**Pre-alpha.** A passive, receive-only BGP-4 speaker: it waits for one peer to connect, brings the session up,
keeps it alive and reports what the peer sends. It never dials and never sends an UPDATE. It has only been run
against itself and scripted peers on loopback, never against a router. [ROADMAP.md](ROADMAP.md) says what is owed.

## Using it

    bgpspy listen --local-as 64496 --bgp-id 192.0.2.1 --peer-as 64497

It listens on 127.0.0.1 port 1790 and prints one JSON object per line. It takes IPv4 and IPv6 unicast and
messages up to 65,535 octets. A `disabled` field names a family whose routes are no longer to be believed. To accept a router on the network, name
both the address to bind and the one source allowed: `--bind 192.0.2.1 --allow-peer 192.0.2.2`. There is no
TCP-AO or MD5, so nothing authenticates the peer.

For a peer one IP hop away, `--interface ADDRESS/LENGTH` (repeatable, IPv4 or IPv6) gives our address on a
shared subnet. Routes whose next hop (NEXT_HOP, or that of MP_REACH_NLRI) is one of our addresses, or is neither
the peer's address nor on such a subnet (external peers only), are not announced: they are listed in
`next_hop_ignored` and `withdrawn`. Without `--interface` only the connection's own local address is known. The
subnet rule is applied to IPv4 next hops when an IPv4 subnet is given and to global IPv6 ones when a subnet that
is not link-local is given, so give every shared subnet of a family you give one of. It does not judge a
link-local next hop.

An update that announces routes has `as_path` (hex), with `as_path_four_octet_as` for the width of its AS
numbers: for a peer without four-octet AS numbers it is rebuilt from AS_PATH and AS4_PATH (RFC 6793). A
malformed UPDATE is printed with its `issues`, `nlri` and the whole `message`. When it ends the session, the
`down` line has the `nlri` and `message`, and its `reason` says what was wrong.

For a directly connected peer, `--gtsm` adds the TTL check of RFC 5082: the router must send with TTL (or Hop
Limit) 255, and must be configured to do so. bgpspy enforces it on Linux only, through `IP_MINTTL` and
`IPV6_MINHOPCOUNT` (tried on a 6.6 kernel, on loopback), and refuses the option elsewhere. It does not set or
check the TTL of ICMP errors.

`--role provider|rs|rs-client|customer|peer` (with `--peer-as`) advertises our RFC 9234 Role and refuses a peer
whose Role does not correspond; `--strict-role` also refuses one that sends none. With a Role, the OTC
ingress procedure of section 5 is applied: a route leak is never in `announced`; it is in `withdrawn` and in
`leaked`, with the reason in `leak`, and `otc` is the value an update's routes end with. Without `--role` no
route is judged. `--max-prefixes N` ends the session when the peer has more than N prefixes announced in one
address family. `--shutdown-message TEXT` (at most 128 octets of UTF-8) goes to the peer when bgpspy is stopped with
Ctrl-C.

A peer that answers our OPEN with Unsupported Optional Parameter gets one without capabilities on its
next connection (RFC 5492 section 3), which leaves IPv4 unicast, 4096-octet messages and two-octet AS numbers.
With `--role` the capabilities stay, so such a peer cannot be served.

The Send Hold Timer (RFC 9687) ends a session whose peer takes nothing for 8 minutes, or twice the Hold Time
if that is longer, and resets the connection; with a Hold Time of zero it does not
run. The listener can see that soon on Linux, and on Windows from version 1703 (tried on Windows 11, on loopback), neither needing privileges; elsewhere the kernel's send buffer
has to fill first, which KEEPALIVEs alone take a long time to do.

Everything the peer sends is untrusted data.

As a library, `Session` is the state machine without sockets or clocks, and `Listener` runs it over asyncio.
If you drive a `Session` yourself, call `transmitted(now)` when what it asked you to send has gone, or the Send
Hold Timer ends the session, and hand `omit_capabilities` on to the peer's next `Session`.

With the `events` extra, `bgpspy.events.EventMapper` turns what a session reports into
[`bgpfeed`](https://github.com/b1tninja/bgpfeed) events: one per announced or withdrawn prefix, and one per state
change. You name the peer and give the time, and routes are yours to drop when the session goes down:

    mapper = EventMapper(Peer(ipaddress.ip_address("192.0.2.2"), 64497))

    def on_event(output):
        for event in mapper.events(output, datetime.datetime.now(datetime.UTC)):
            ...

    listener = Listener(config, on_event)

## The one dependency

Message and path attribute encoding is [`pathattr`](https://github.com/b1tninja/pathattr), a sibling project, so
that there is one BGP codec and not two. It is not published: install it from a checkout beside this one, at c777385
or later (on 2026-12-14 that commit had not been pushed to GitHub). The `events` extra needs `bgpfeed`, also
unpublished.

    python -m pip install -e ../pathattr
    python -m pip install -e ../bgpfeed
    python -m pip install -e ".[dev,events]"

## Related projects

`asnkit` (MRT), `bgpfeed` (RouteViews and RIS), `bmpkit` (BMP) and `routevalid` (origin validation) each cover
their own part of BGP. To announce routes today, use ExaBGP, FRR or BIRD.
