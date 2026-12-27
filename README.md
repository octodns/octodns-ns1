## NS1 provider for octoDNS

An [octoDNS](https://github.com/octodns/octodns/) provider that targets [NS1](https://ns1.com/products/managed-dns).

### Installation

#### Command line

```
pip install octodns-ns1
```

#### requirements.txt/setup.py

Pinning specific versions or SHAs is recommended to avoid unplanned upgrades.

##### Versions

```
# Start with the latest versions and don't just copy what's here
octodns==0.9.14
octodns-ns1==0.0.1
```

##### SHAs

```
# Start with the latest/specific versions and don't just copy what's here
-e git+https://git@github.com/octodns/octodns.git@9da19749e28f68407a1c246dfdf65663cdc1c422#egg=octodns
-e git+https://git@github.com/octodns/octodns-ns1.git@ec9661f8b335241ae4746eea467a8509205e6a30#egg=octodns_ns1
```

### Configuration

```yaml
providers:
  ns1:
    class: octodns_ns1.Ns1Provider
    api_key: env/NS1_API_KEY
    # Only required if using dynamic records
    monitor_regions:
      - lga
    # Optional. Default: false. true is Recommended, but not the default
    # for backwards compatibility reasons. If true, all NS1 monitors will
    # use a shared notify list rather than one per record & value
    # combination. See CHANGELOG,
    # https://github.com/octodns/octodns/blob/master/CHANGELOG.md, for more
    # information before enabling this behavior.
    shared_notifylist: false
    # Optional. Default: None. If set, back off in advance to avoid 429s
    # from rate-limiting. Generally this should be set to the number
    # of processes or workers hitting the API, e.g. the value of
    # `max_workers`.
    parallelism: 11
    # Optional. Default: 4. Number of times to retry if a 429 response
    # is received.
    retry_count: 4
    # Optional. Default: None. Additional options or overrides passed to
    # the NS1 SDK config, as key-value pairs.
    client_config:
        endpoint: my.nsone.endpoint # Default: api.nsone.net
        ignore-ssl-errors: true     # Default: false
        follow_pagination: false    # Default: true
    # Optional. Default: false. Use modern HTTP monitor (true) or the legacy
    # HTTP-emulating TCP monitor (false) for HTTP(s) healthchecks.
    use_http_monitors: false
    # Optional. Default: HTTP/1.0. Default HTTP protocol to use when
    # health-checking dynamic record endpoints. See "Health Check Options"
    # README section below to override per dynamic record.
    # This is only supported when use_http_monitors is set to false. If it
    # is set to true, HTTP/1.1 will be used and it cannot be changed.
    default_healthcheck_http_version: HTTP/1.0

```

### Support Information

#### Records

All octoDNS record types are supported.

#### Root NS Records

Ns1Provider supports full root NS record management.

#### Dynamic

Ns1Provider supports dynamic records.

#### Subnet targeting

Ns1Provider supports [subnet targeting](https://github.com/octodns/octodns/blob/main/docs/dynamic_records.md#subnets) in dynamic records.

#### Health Check Options

See https://github.com/octodns/octodns/blob/master/docs/dynamic_records.md#health-checks for information on health checking for dynamic records. Ns1Provider supports the following options:

| Key  | Description | Default |
|--|--|--|
| policy | One of:<ol><li>`all` - down if every region is down</li><li>`quorum` - down if majority regions are down</li><li>`one` - down if any region is down</ol> | `quorum` |
| frequency | Frequency (in seconds) of health-check | 60 |
| connect_timeout | Timeout (in seconds) before we give up trying to connect | 2 |
| response_timeout | Timeout (in seconds) after connecting to wait for output | 10 |
| rapid_recheck | Enable or disable a second, automatic verification test before changing the status of a host. Enabling this option can help prevent false positives. | False |
| http_version | Specify HTTP version to use when HTTP health-checking a host. Only applicable if `use_http_monitors=False`. One of <ol><li>`HTTP/1.0`</li><li>`HTTP/1.1`</li><ol> | `HTTP/1.0` |

```yaml
---
  octodns:
    ns1:
      healthcheck:
        policy: quorum
        frequency: 60
        connect_timeout: 2
        response_timeout: 10
        rapid_recheck: True
        http_version: HTTP/1.1
```

#### DNSSEC

The provider can turn DNSSEC signing on and off with octoDNS's zone-level
`dnssec` configuration. This depends on DNSSEC support in octoDNS core that
hasn't been released yet. With released octoDNS, which has no DNSSEC support,
the provider works as before and offers no DNSSEC.

```yaml
zones:
  example.com.:
    sources:
      - config
    targets:
      - ns1
    dnssec:
      enabled: true
```

Enabling sets the zone's `dnssec` flag through the API. NS1 generates an
ECDSAP256SHA256 (algorithm 13) KSK and ZSK. Once the zone is signing, run
`octodns-dnssec --output-format records` to get the DS records for the parent.
Add the DS at the parent only once NS1's nameservers are the only ones in the
zone's delegation, since every nameserver there has to serve the signed zone.

Requirements and behavior:

- Your account must have DNSSEC enabled by NS1 support. Without it, enabling
  fails with an error from the NS1 API.
- NS1's API doesn't report key states. Its delegation information names the
  KSK whose DS belongs at the parent, so that key is reported as `active` and
  any other KSK, for example one pre-published for a rollover, as `published`.
  Only the `active` key's DS is offered for publishing. ZSKs have no `state`.
  Without delegation information that names one of the keys, no key has a
  `state` and every KSK's DS is offered.
  NS1 doesn't roll keys on its own, ask NS1 support for a rollover.
- NS1's DS record is passed along, and octoDNS checks it against the one it
  computes from the key.
- Linked and secondary zones aren't signed by NS1, and `enabled: true` is
  refused for them. A linked zone can't be configured, change its target zone
  instead. A secondary zone serves its primary's signatures, if any.
- Multi-signer setups aren't supported. NS1 lists keys imported through its
  external keys API alongside its own and doesn't mark them, so they'd be
  reported as NS1's keys. An imported KSK isn't in NS1's delegation
  information, so it would show as `published` and its DS wouldn't be offered,
  unless there's no delegation information.

> [!WARNING]
> NS1 doesn't check the parent before it stops signing. Remove the DS record
> at the parent and wait for its TTL to expire before you disable DNSSEC.
> While the DS is still there, the zone fails validation.

### Development

See the [/script/](/script/) directory for some tools to help with the development process. They generally follow the [Script to rule them all](https://github.com/github/scripts-to-rule-them-all) pattern. Most useful is `./script/bootstrap` which will create a venv and install both the runtime and development related requirements. It will also hook up a pre-commit hook that covers most of what's run by CI.
