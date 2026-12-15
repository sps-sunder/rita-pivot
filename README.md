# rita-pivot

Turn an interesting [RITA](https://github.com/activecm/rita) finding into an answer: **which machine, which program, which user** talked to that IP or domain, and who owns the IP.

RITA finds beacons and long connections in Zeek logs. It tells you that `10.0.0.25` talked to `203.0.113.10` every 60 seconds. It can't tell you that the connection came from `C:\Users\alice\AppData\Local\SomeApp\agent.exe`. If your endpoints send process-level network telemetry to a SIEM, `rita-pivot` makes that lookup in one command:

```
$ sudo rita-pivot 203.0.113.10
=== 203.0.113.10  (last 3d, namespace acme)
  owner: EXAMPLE-NET | Example ISP Inc. | 203.0.113.0 - 203.0.113.255
  endpoint events: 21
  host workstation-01  (21 events)
    C:\Users\alice\AppData\Local\SomeApp\agent.exe
      user: alice | ports: 38345, 43125 | 21 events | 2026-12-14T16:19:35 .. 2026-12-15T21:38:22 UTC
```

It only reads. It runs searches and never changes anything.

## What it does today

- **IP:** looks up the registered owner (RDAP), then searches Elastic endpoint network events (`logs-endpoint.events.network-*`) to or from the IP. It groups the results host → process → user, with ports and first and last seen.
- **Domain:** searches endpoint DNS events for that name (`*` wildcards work) and groups them the same way.
- **Scope:** searches one Elastic `data_stream.namespace`. By default that's the `client.id` from the config. Use `-N NAME` to pick a different namespace, or `--all-clients` to search them all.

Requires Python 3.8+ with the standard library only, plus Elastic Agent (Elastic Defend) on the endpoints with network and DNS events enabled.

## Install

```
sudo curl -fsSL https://raw.githubusercontent.com/sps-sunder/rita-pivot/main/rita-pivot.py -o /usr/local/bin/rita-pivot
sudo chmod 755 /usr/local/bin/rita-pivot
```

## Configure

Today it reads a YAML file in the same shape as the [RITA Alert Bridge](https://github.com/sps-sunder) (private) config. Only these keys are used:

```yaml
client:
  id: "acme"                      # default Elastic data_stream.namespace to search

elasticsearch:
  urls:
    - "https://your-deployment.es.example.com:9243"
  username: "readonly-user"
  password: "..."
```

The default path is `/opt/rita-bridge/config.yaml`. Pass `--config PATH` to use another file. Keep the file root-only (`chmod 600`), and use an Elastic user that can only read.

## Usage

```
sudo rita-pivot [-d DAYS] [-H HOSTNAME] [-N NAMESPACE | --all-clients] [--no-rdap] IP|DOMAIN [...]
```

| Option | Meaning |
|---|---|
| `-d DAYS` | look back 1 to 90 days (default 3) |
| `-H HOST` | only this endpoint `host.name` |
| `-N NAME` | search this Elastic namespace instead of `client.id` |
| `--all-clients` | search every namespace |
| `--no-rdap` | skip the owner lookup |

If you get 0 events, the endpoint may not run Elastic Agent with network events, nothing may have matched in the window (try `-d 7`), or the namespace may be wrong.

## Roadmap

1. **Standalone config:** `/etc/rita-pivot.conf` or environment variables, plus Elastic API key support.
2. **Zeek backend, no SIEM needed:** search the RITA box's own Zeek logs for the internal hosts, the DNS names they resolved, and the TLS server names and certificates.
3. **More SIEM backends**, one adapter each:
   - Splunk or Wazuh (Sysmon events 3 and 22)
   - Microsoft Defender or Sentinel (`DeviceNetworkEvents`)
   - CrowdStrike

## Privacy

The output contains usernames, hostnames and process paths from your environment. Treat it like any other SIEM data, and don't paste it into public issues.

## License

MIT. See [LICENSE](LICENSE).
