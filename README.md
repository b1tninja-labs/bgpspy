# bgpspy

**Pre-alpha.** A passive, receive-only BGP-4 speaker: it waits for one peer to connect, brings the session up,
keeps it alive and reports what the peer sends. It never dials and never sends an UPDATE. It has only been run
against itself and scripted peers on loopback, never against a router. [ROADMAP.md](ROADMAP.md) says what is owed.

## Using it

    bgpspy listen --local-as 64496 --bgp-id 192.0.2.1 --peer-as 64497

It listens on 127.0.0.1 port 1790 and prints one JSON object per line. It takes IPv4 and IPv6 unicast and
messages up to 65,535 octets. A `disabled` field names a family whose routes are no longer to be believed. To accept a router on the network, name
both the address to bind and the one source allowed: `--bind 192.0.2.1 --allow-peer 192.0.2.2`. There is no
TCP-AO, MD5 or TTL check yet, so the source address is the only restriction.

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
