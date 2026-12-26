# bgpspy

**Pre-alpha.** BGP in pure Python, with no third-party dependencies. Nothing here has been run against a router.

| Module | What it does | State | Notes |
|---|---|---|---|
| `bgpspy.codec` | reads and writes BGP messages and path attributes | works | [codec](https://github.com/b1tninja-labs/bgpspy/blob/main/docs/codec/README.md) |
| `bgpspy.speaker` | a passive, receive-only BGP-4 speaker | works | [speaker](https://github.com/b1tninja-labs/bgpspy/blob/main/docs/speaker/README.md) |
| `bgpspy.archive` | MRT files, RIB dumps, longest-prefix match, history | works | [archive](https://github.com/b1tninja-labs/bgpspy/blob/main/docs/archive/README.md) |
| `bgpspy.feeds` | RouteViews and RIS updates as events | partial: no live sockets | [feeds](https://github.com/b1tninja-labs/bgpspy/blob/main/docs/feeds/README.md) |
| `bgpspy.bmp` | BGP Monitoring Protocol | works | [bmp](https://github.com/b1tninja-labs/bgpspy/blob/main/docs/bmp/README.md) |
| `bgpspy.validate` | origin validation, route leaks, ASPA | partial | [validate](https://github.com/b1tninja-labs/bgpspy/blob/main/docs/validate/README.md) |
| `bgpspy.irr` | RPSL objects and Internet Routing Registry queries | partial | [irr](https://github.com/b1tninja-labs/bgpspy/blob/main/docs/irr/README.md) |

[ROADMAP.md](https://github.com/b1tninja-labs/bgpspy/blob/main/ROADMAP.md) says row by row what is done and what is owed. `bgpspy.model` holds the event model the
feed, BMP and speaker modules share. `bgpspy.codec` imports no other module, and `tests/test_layers.py` keeps it so.

## Using it

    pip install bgpspy
    bgpspy listen --local-as 64496 --bgp-id 192.0.2.1 --peer-as 64497

`listen` is the one command that opens a socket. These read local files, make no network connection and print JSON:

    bgpspy codec decode ffffffffffffffffffffffffffffffff001304
    bgpspy archive lookup --rib rib.20260101.0000.bz2 192.0.2.1
    bgpspy feeds replay updates.20260101.0000.bz2
    bgpspy bmp decode session.bmp
    bgpspy validate origin --vrps vrps.txt 192.0.2.0/24 64496
    bgpspy irr parse objects.rpsl
    bgpspy irr expand AS-EXAMPLE sets.rpsl routes.rpsl

`codec decode` takes BGP messages in hex or, with `--file`, raw. `archive lookup` matches addresses against a local
RIB dump and gives no validation state. `feeds replay` prints the events of local MRT updates files. `--help` on
each gives the input formats and exit statuses. The RPKI side of `bgpspy.validate` can also take
input from `rpkit` and `rtrkit`, separate projects that are not published and so are not declared as dependencies.

## Where it came from

Seven repositories, merged with their history on 2026-12-14: `pathattr` (codec), `asnkit` (archive), `bgpfeed`
(feeds and model), `bmpkit` (bmp), `routevalid` (validate), `rpslkit` (irr) and
`bgpspy` (speaker). Their older documents are under
`docs/`, one folder per module.

## License

Apache-2.0, see [LICENSE](https://github.com/b1tninja-labs/bgpspy/blob/main/LICENSE).
