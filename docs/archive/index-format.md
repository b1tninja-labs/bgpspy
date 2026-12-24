# Archive index file, format 1

One file holds the index of one TABLE_DUMP_V2 dump, so that a lookup does not read the dump again.
The layout is bgpspy's own; no RFC defines it. Code: `bgpspy/archive/indexfile.py`.

```python
info = archive.add_path(dump, collector="route-views2")
digest = archive.save_index(info, path)
later = history.Archive()
later.add_index(path, expected_sha256=digest)  # the pin is optional
```

The whole file is read and the in-memory index is rebuilt from it; it is not searched in place.

## Layout

All integers are unsigned and big-endian.

| Header field | Octets | Value |
|---|---|---|
| magic | 8 | `BGPSIDX` and a zero octet |
| version | 2 | 1 |
| reserved | 2 | 0 |
| body length | 8 | octets after the header |
| SHA-256 | 32 | over the 20 octets above, then the body |

The body, in order:

| Body field | Octets | Meaning |
|---|---|---|
| collector | 2 + n | length, then UTF-8 |
| dump name | 2 + n | length, then UTF-8 |
| timestamp | 4 | MRT timestamp of the dump; the date is its UTC date |
| routes | 8 | RIB entries read |
| unreadable | 8 | entries whose AS_PATH did not decode |
| peers | 4 | distinct peers (address and AS) in the dump |
| peer count | 2 | entries in the peer table |
| peer table | per peer | family (1: 4 or 6), address (4 or 16), AS (4) |
| prefix count | 4 | prefix records that follow |
| prefix records | per prefix | below |

A prefix record:

| Field | Octets | Meaning |
|---|---|---|
| family | 1 | 4 or 6 |
| length | 1 | prefix length in bits |
| prefix | (length + 7) / 8, rounded down | leading octets of the address |
| ambiguous peers | peer set | peers whose route named no single origin (AS_SET) |
| origin count | 4 | origins that follow |
| origins | per origin | AS (4), then a peer set |

A peer set is a 2-octet count followed by that many 2-octet positions in the peer table.

## What a reader refuses

`IndexFormatError`, and nothing is added to the archive, for:

- a magic other than the one above, a version other than 1, a reserved field that is not zero;
- a file over `max_size` (default 512 MiB), checked from the file's size before the body is read;
- a body length that is not the file size less the header, so truncated and extended files;
- a SHA-256 mismatch, or a digest other than `expected_sha256` when the caller gives one;
- a field that runs past the end, or octets after the last prefix record;
- a name that is not UTF-8, an unknown address family, a prefix that is too long or has host bits set;
- a peer table, prefixes (family, address, length), origins or peer positions that are not strictly
  ascending, which also excludes duplicates;
- a peer position beyond the table, an origin without a peer, a prefix without any route;
- `routes` below `unreadable` plus the peer positions held, or `peers` below the peer count.

The reader builds nothing from a count before reading the octets it stands for. Nothing in the file
is executed or unpickled.

## What the hash does not do

It finds accidental damage. It is not a signature: anyone who can rewrite the file can rewrite the
hash, and a file altered that way, within the rules above, is accepted and gives the altered answers.
Keep the digest `save_index` returns somewhere the file's writer cannot change and pass it as
`expected_sha256`, or keep the index where only you can write. Nothing ties an index to the octets of
the dump it came from beyond the name and timestamp it records.

## Limits and versions

- At most 65535 distinct peers per index; `save_index` refuses more.
- A writer gives the same octets for the same content. The file is written beside the target and
  renamed over it.
- Any change to the layout takes a new version number. A reader reads version 1 only; rebuild an
  index of another version from its dump.
- Loading takes much more memory than the file's size, and `max_size` bounds the file, not the memory.
  One synthetic input, 100,000 /24 prefixes with one origin and one peer each (1,900,097 octets),
  held 122.5 MB of traced Python allocations after loading (CPython 3.14, Windows), about 64 times the
  file. Lower `max_size` for a file from someone else.
- Size, load time and memory for a full RIB have not been measured.
