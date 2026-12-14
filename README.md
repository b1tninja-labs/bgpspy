# bgpspy

**Pre-alpha.** A passive, receive-only BGP-4 speaker: it waits for one peer to connect, brings the session up,
keeps it alive and reports what the peer sends. It never dials and never sends an UPDATE. It has only been run
against itself and scripted peers on loopback, never against a router. [ROADMAP.md](ROADMAP.md) says what is owed.

## Using it

    bgpspy listen --local-as 64496 --bgp-id 192.0.2.1 --peer-as 64497

It listens on 127.0.0.1 port 1790 and prints one JSON object per line. To accept a router on the network, name
both the address to bind and the one source allowed: `--bind 192.0.2.1 --allow-peer 192.0.2.2`. There is no
TCP-AO or MD5, so nothing authenticates the peer.

For a directly connected peer, `--gtsm` adds the TTL check of RFC 5082: the router must send with TTL (or Hop
Limit) 255, and must be configured to do so. bgpspy enforces it on Linux only, through `IP_MINTTL` and
`IPV6_MINHOPCOUNT` (tried on a 6.6 kernel, on loopback), and refuses the option elsewhere. It does not set or
check the TTL of ICMP errors.

Everything the peer sends is untrusted data.

As a library, `Session` is the state machine without sockets or clocks, and `Listener` runs it over asyncio.

## The one dependency

Message and path attribute encoding is [`pathattr`](https://github.com/b1tninja/pathattr), a sibling project, so
that there is one BGP codec and not two. It is not published: install it from a checkout beside this one.

    python -m pip install -e ../pathattr
    python -m pip install -e ".[dev]"

## Related projects

`asnkit` (MRT), `bgpfeed` (RouteViews and RIS), `bmpkit` (BMP) and `routevalid` (origin validation) each cover
their own part of BGP. To announce routes today, use ExaBGP, FRR or BIRD.
