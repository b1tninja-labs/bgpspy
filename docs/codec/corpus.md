# The codec on real dumps

Measured 2026-12-24 by `tests/codec/test_obligations.py`, which asserts every figure below. The files are pinned by
URL, size and SHA-256 in `tools/archive/corpus.json`, are not vendored, and the tests skip without them.
The two tests over the updates files take about 90 seconds and run only with `BGPSPY_SLOW_TESTS=1`.

| File | Contents | SHA-256 |
|---|---|---|
| `routeviews-route-views2-updates.20261112.0000.bz2` | RouteViews route-views2 updates, 15 minutes | `7ae4a8f406351d8c9bdefe58e9d54a7b0db477afb3aa4efc2e97a74d063191a1` |
| `ris-rrc00-updates.20261112.0000.gz` | RIS rrc00 updates, 5 minutes | `824f9ff95636d83b2a7479ae2737a97a923fe80c16e4da102dc2694483af8e84` |
| `routeviews-iraq-ixp.bgw-rib.20261112.0000.bz2` | RouteViews iraq-ixp.bgw RIB excerpt, 1,323 entries | `3648576db6b270d1f99d3d4e24abbb305d338a622688912206e990b51042306d` |

## What was decoded

| | route-views2 | rrc00 |
|---|---|---|
| MRT records | 100,953 | 194,896 |
| UPDATE | 100,953 | 194,162 |
| KEEPALIVE, OPEN, NOTIFICATION | 0 | 547, 11, 6 |
| BGP4MP state changes | 0 | 170 |
| Attributes of type 255, kept raw | 10 | 27 |

Every MRT octet belongs to a record. Every BGP message decodes and re-encodes to the octets received. No UPDATE has an
RFC 7606 issue and no attribute value is undecodable. AS_PATH, AS4_PATH, MP_REACH_NLRI and MP_UNREACH_NLRI re-encode to
their octets, and the decoded communities cover their attribute. The only attribute left undecoded is type 255, which
the IANA BGP Path Attributes registry reserves for development. No decoder defect was found.

The multiprotocol NLRI in these files is IPv6 unicast only. They hold no ADD-PATH records, so ADD-PATH, the other
address families and the families kept raw are not exercised here. No non-Python decoder has read the same files.

## `DEFAULT_BUDGET` against the data

Largest value of each dimension in one UPDATE, or in one RIB entry for the RIB.

| Dimension | Default | route-views2 | rrc00 | RIB excerpt | Largest as a share of the default |
|---|---|---|---|---|---|
| `attributes` | 64 | 9 | 10 | 7 | 16% |
| `as_path_segments` | 64 | 2 | 2 | 1 | 3% |
| `as_path_asns` (AS_PATH plus AS4_PATH) | 1,024 | 38 | 60 | 24 | 6% |
| `communities` | 4,096 | 94 | 154 | 3 | 4% |
| `extended_communities` | 2,048 | 14 | 14 | 0 | under 1% |
| `large_communities` | 2,048 | 71 | 72 | 4 | 4% |
| `nlri` | 16,384 | 454 | 529 | not applicable | 3% |
| `withdrawn` | 16,384 | 248 | 454 | not applicable | 3% |

The longest message is 3,786 octets (rrc00; 1,924 in route-views2). No count exceeds a default, and the defaults are
unchanged. Nothing in the package applies `DEFAULT_BUDGET` unless a caller asks for `limits.check`.

This is one 15-minute and one 5-minute updates file and one small RIB, not a full table, so the figures are what these files hold and not a
bound on what peers send. They do not show that a default can be lowered.
