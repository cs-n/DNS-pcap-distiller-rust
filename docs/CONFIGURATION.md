# Configuration — `dpd`

YAML config with camelCase keys. Precedence: **CLI flag > `DPD_*` environment
variable > YAML file > built-in defaults**. The default config path is
`/etc/dpd/dpd.yaml`; a missing explicit `--config` file is an error (offline
`--read` runs may rely on defaults).

Example production configuration:

```yaml
distiller:
  intf: eth0                 # capture interface; "any" where the platform supports it
  snaplen: 65535
  promiscuous: true

  hostname: ""               # empty => OS hostname (FQDN as reported)
  legacyShortHost: false     # true => truncate at first "." (legacy behavior only)
  utc: true                  # production MUST use UTC
  tz: UTC                    # only used when utc: false

  gzip: true                 # finalize as .dmp.gz
  rotation: 60s              # one file per minute in production
  shutdownDrain: 2s          # SIGTERM drain budget before finalizing

  filename:
    granularity: minute      # minute | second (second is diagnostics-only)

  directory:
    temp: /var/lib/dpd/tmp   # same filesystem as data
    data: /var/lib/dpd/data
    create: false            # true => mkdir -p at startup (0750)

  queue:
    maxSize: 20000
    maxBytes: 134217728      # 128 MiB
    statsInterval: 1s

  tcp:
    reassemble: true
    maxFlows: 4096
    maxBytesPerFlow: 131072
    maxPendingPerFlow: 65536
    idleTimeout: 60s

logging:
  level: info                # debug | info | warn | error
  format: text               # text | json
```

Canonical copy: [`deploy/dpd.example.yaml`](../deploy/dpd.example.yaml).

## Key reference

| Key | Default | Meaning |
|---|---|---|
| `distiller.intf` | (required, live mode) | Capture interface name, or `any` where supported |
| `distiller.snaplen` | `65535` | Capture snapshot length |
| `distiller.promiscuous` | `true` | Promiscuous mode (needs `CAP_NET_ADMIN`) |
| `distiller.hostname` | OS hostname | Host embedded in filenames/header; use the FQDN |
| `distiller.legacyShortHost` | `false` | Truncate host at first `.` |
| `distiller.utc` | `true` | UTC filenames (production) |
| `distiller.tz` | `UTC` | Timezone when `utc: false` |
| `distiller.gzip` | `true` | Finalize as `.dmp.gz` instead of `.dmp` |
| `distiller.rotation` | `60s` | Bucket (file) size; production is `60s` |
| `distiller.shutdownDrain` | `2s` | How long SIGTERM waits for the queue to drain |
| `distiller.filename.granularity` | `minute` | `minute` \| `second` (diagnostics only) |
| `distiller.directory.temp` | `/var/lib/dpd/tmp` | In-progress `.tmp` files; **same filesystem as `data`** |
| `distiller.directory.data` | `/var/lib/dpd/data` | Finalized files watched by DNSAuth/a shipper |
| `distiller.directory.create` | `false` | Create temp/data at startup (`0750`) when missing |
| `distiller.queue.maxSize` | `20000` | Bounded queue capacity in events |
| `distiller.queue.maxBytes` | `134217728` | Bounded queue payload budget (bytes) |
| `distiller.queue.statsInterval` | `1s` | Periodic queue/drop stats log interval |
| `distiller.tcp.reassemble` | `true` | Reassemble TCP streams before DNS decode |
| `distiller.tcp.maxFlows` | `4096` | Max concurrently reassembled TCP flows |
| `distiller.tcp.maxBytesPerFlow` | `131072` | Per-flow reassembly buffer cap |
| `distiller.tcp.maxPendingPerFlow` | `65536` | Per-flow pending (undecoded) byte cap |
| `distiller.tcp.idleTimeout` | `60s` | Idle TCP flow eviction |
| `logging.level` | `info` | `debug` \| `info` \| `warn` \| `error` |
| `logging.format` | `text` | `text` \| `json` |

Unknown keys warn at startup but do not fail.

## CLI flags

| Flag | Meaning |
|---|---|
| `--config PATH` | YAML config (default `/etc/dpd/dpd.yaml`) |
| `--read PATH` | Offline pcap input; exits at EOF; requires no privileges |
| `--intf NAME` | Override capture interface (live mode) |
| `--stdout` | Emit only `Q`/`R` lines to stdout; no files, no header/trailer |
| `--deterministic` | Reproducible header/trailer (zeroed memory/queue stats) for diagnostics |
| `--out-dir DIR` | Override both temp and data directories |
| `--host NAME` | Override hostname used in filenames/header |
| `--legacy-short-host` | Truncate host at first `.` |
| `--utc` / `--no-utc` | Filename timezone (default UTC) |
| `--tz ZONE` | Timezone when `--no-utc` |
| `--gzip` / `--no-gzip` | Finalize as `.dmp.gz` |
| `--rotate DURATION` | Bucket size override |
| `--filename-granularity minute\|second` | Filename timestamp granularity |
| `--tcp-reassemble` / `--no-tcp-reassemble` | TCP reassembly toggle |
| `--log-level LEVEL` | Override logging level |
| `--check-config` | Validate config, directories, and interface; exit 0/1 |
| `--list-interfaces` | Print interface names; exit 0 |
| `--version` | Print version and exit |

## Startup validation

Startup fails non-zero with an actionable message when:

- the config does not parse, or `intf` does not exist (live mode, unless the
  platform supports `any`);
- `directory.temp` / `directory.data` do not exist or are not writable
  (unless `directory.create: true`, which creates them `0750`);
- required values are out of range.

It warns when temp and data are on different devices (every rotation would
take the copy fallback — see DEPLOYMENT.md §4).

`--check-config` performs exactly this validation without starting capture.
