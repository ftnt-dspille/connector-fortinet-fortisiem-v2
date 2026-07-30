# connector-fortinet-fortisiem-v2

A FortiSOAR connector -- **Fortinet FortiSIEM v2**, `name: fortinet-fortisiemv2` --
for querying and mutating FortiSIEM: incidents, events, the CMDB, watch lists and
lookup tables, plus MCP-backed investigation tools and native incident ingestion.

**58 operations.** Requires FortiSIEM 7.1.0 or later.

## Why this exists / what changed

This is a revamp of the v1 FortiSIEM connector, built on
[`pyfortisiem`](https://github.com/ftnt-dspille/pyfortisiem):

| Area | v1 connector | This connector |
|---|---|---|
| REST client | hand-rolled, sync only | **`pyfortisiem`** async client, with a sync adapter |
| Event loop | `asyncio.new_event_loop()` anti-pattern | `run_async()` (`asyncio.run`) |
| Investigation | -- | **19 MCP operations** -- entity context, reputation, IOCs, risky users/devices, direct Postgres/ClickHouse query |
| Ingestion | playbook-driven, watermark handled in the chain | native **`ingest_incidents`** op with paging + optional event enrichment |
| Field mapping | inline in playbooks | dedicated `field_mapping.py` (incident type, MITRE ATT&CK, source/target attributes) |
| Credentials | manual | `create` / `list` / `revoke` OAuth credential ops |
| Tests | none | **39 offline + 44 live**, see below |

## Layout

```
fortinet-fortisiemv2/      # the FortiSOAR connector package (FSR loads fortinet-fortisiemv2.connector)
  info.json                # manifest: 58 operations + parameters
  connector.py             # thin Connector adapter (execute / check_health)
  operations.py            # incident, event, CMDB, MCP and credential operations
  connections.py           # FortiSIEM REST client + async/MCP session factories
  ingestion.py             # native incident ingestion (paging, enrichment)
  field_mapping.py         # FortiSIEM incident -> FortiSOAR alert mapping
  watch_list_actions.py    # watch-list operations
  lookup_table_actions.py  # lookup-table operations
  resource_list_actions.py # h5-session helpers for the resource-list endpoints
  attributes_list.py       # static event-attribute catalogue
  schema.py / utils.py / constants.py
  events/events.json       # ingestion event definitions
  playbooks/               # sample playbook collection
tests/                     # pytest -- offline (FSR + network stubbed) and live (real appliance)
```

## Operations

| Group | Count |
|---|---|
| MCP / investigation | 19 |
| Watch list | 8 |
| Lookup table | 8 |
| Events / search | 7 |
| Incidents | 6 |
| CMDB / organizations | 6 |
| Credential management | 3 |
| Ingestion | 1 |

## Testing

Two suites. The offline suite stubs FortiSOAR's SDK and the network, so it runs
anywhere; the live suite talks to a real appliance and is opt-in.

```bash
python3 -m venv .venv
./.venv/bin/pip install -r tests/requirements.txt

./.venv/bin/python -m pytest tests/test_offline.py     # 39 tests, no appliance needed
```

### Live tests

Copy `tests/.env.example` to `tests/.env` and fill in your appliance details, or
point `FSM_ENV_FILE` at a credentials file kept outside the repo:

```bash
./.venv/bin/python -m pytest tests/test_live.py -m live              # read-only
FSM_ALLOW_MUTATE=true ./.venv/bin/python -m pytest tests/test_live.py -m live   # + mutating
```

Without credentials the live suite skips rather than fails. Mutating tests are
gated behind `FSM_ALLOW_MUTATE=true`; each one owns what it creates and tears it
down in a `finally`, so a mid-test failure does not strand objects on the
appliance.

### Known limitations

* **`import_lookup_table_data` / `check_import_task_status`** are covered by an
  `xfail` test. `POST /rest/pub/lookupTable/{id}/import` answers HTTP 500 for
  every payload encoding tried (python-repr mapping, JSON object, JSON list,
  index map; `skipHeader` on and off; with and without a header row). Dropping a
  required form field flips the response to 422, so the request shape is accepted
  and the failure is downstream of validation. CSV import is the only row-insert
  path this API exposes (`POST {id}/data` answers 405), so a row cannot be created
  another way and `update_lookup_table_data` cannot be round-tripped either.
* **Lookup table names must be alphanumeric.** A name containing `_` or `-`, or
  starting with a digit, makes the appliance answer 500 rather than 400.
* The **file-fetch half of `import_lookup_table_data`** (crudhub attachment /
  file IRI) only exists on a FortiSOAR node, so the live test stubs it and
  exercises the FortiSIEM half.

## Build / import into FortiSOAR

```bash
tar --exclude='__pycache__' --exclude='*.pyc' -czf fortinet-fortisiemv2.tgz fortinet-fortisiemv2
```

Import `fortinet-fortisiemv2.tgz` via **Content Hub → Manage Connectors → Import**.
Pushing a `v*` tag builds and attaches the tarball to a GitHub Release (see
`.github/workflows/release.yml`).

## License

MIT -- see [LICENSE](LICENSE).
