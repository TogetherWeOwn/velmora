# Opening-day capacity assessment

Assessment as of 2026-11-30 UTC. **Launch headroom is unverified.** A read-only cloud inventory found no staging Worker with isolated S3 storage and both PostgreSQL bindings. The shared drill lock tool reported all three bucket sets held. The existing local drill defaults to D1. Running it would not measure the production storage path. No load was sent.

## Workload and acceptance

The [opening-day runner](README.md) is closed loop. The same account sends its next request only after its current work and pacing permit it. An underpowered service can reduce observed demand. Use offered requests and upload bytes, wait and rejection rates, and the last uncongested run alongside accepted throughput. Keep the same traffic mix and distribute generators so staging bottlenecks, rather than generator saturation, limit the result. PAYG fixtures are paid accounts.

| Shape | 1× | 2× | 5× | 10× |
| --- | ---: | ---: | ---: | ---: |
| Paid accounts (Founding/PAYG) | 50/300 | 100/600 | 250/1,500 | 500/3,000 |
| Active multipart uploaders | 10 | 20 | 50 | 100 |
| Concurrent multipart part requests, upper bound | 40 | 80 | 200 | 400 |
| Small PUT and verification-GET pairs/s, pacing upper bound | 340 | 680 | 1,700 | 3,400 |
| Small upload MB/s, steady-mix pacing upper bound | 90.1 | 180.2 | 450.5 | 901 |
| Independent seed GET/s, pacing upper bound | 175 | 350 | 875 | 1,750 |

These bounds omit network time. The small upload mean is 265 kB. The multipart throughput depends on part completion latency and cannot be inferred from the 40-way concurrency bound. Include setup and cleanup when sizing their operational windows, and distinguish workload hold from expected 24-hour use. The $5,000/month launch target alone specifies neither a usage mix nor a duty cycle.

For each resource require rated capacity ≥ max(2 × expected peak, 3 × expected sustained). Rate capacity at the highest observed load with stable latency and no accumulating backlog of accepted work, using the weakest independent shard/pool and healthy recovery path. Use an actual daily demand assumption for the sustained estimate and confirm it with a longer hold and drain after the 20-minute opening-day hold. The first bottleneck is the first component whose wait, backlog, refusals or resource-limit failures rise while its completion rate flattens. When a generator runs out first, repeat that scale with additional generators. Track peak and sustained independently and advance an invite wave only when the measured lower bound supports the next wave.

The tables show planning formulas where observation is still missing. Each lowercase variable is the identified 1× incremental demand. Each uppercase base is existing usage at the time of the drill. Linear columns are test targets and arithmetic projections. Occupancy, backlog and latency can increase nonlinearly at saturation. For a rate with capacity `C` and combined peak demand `P`, peak headroom is `1 − P/C`. Sustained headroom uses the same calculation with sustained demand.

## Usenet.Farm, posting, verification and retention

| Resource | Capacity and evidence | 1× | 2× | 5× | 10× | Headroom and scaling |
| --- | --- | --- | --- | --- | --- | --- |
| Direct Usenet.Farm posting connections | Two independent paid block accounts. Latest ops config recorded 48 + 59 = 107 configured connections, 105 background posting slots after reserves. The disabled bundle login contributes zero. Current concurrent usage is unmeasured. | `c` | `2c` | `5c` | `10c` | Config permits 52 aggregate expected peak or 35 sustained sessions under the margins, subject to the per-account limit. Buy distinct accounts for more capacity after an isolated retest. |
| Direct Usenet.Farm posting rate | On Nov 23, account A delivered 26.0/36.0/87.7 MiB/s at 16/32/54 accepted sockets (1.63/1.13/1.62 MiB/s per socket), the final peak measured over 6.5 s. Account B delivered 131.6 MiB/s at 60 sockets (2.19 MiB/s/socket) in a 90-second Workers drill. The published cap for new accounts is 50. | `u` MiB/s | `2u` | `5u` | `10u` | Combined end-to-end and multi-hour account plateaus unmeasured. Rate each new account independently at its published limit before counting its contribution. |
| Posting pipeline | Eight shards × three jobs, six requested sockets per job. Older 12-job pipeline reached about 30 MiB/s under backlog. Up to 144 sockets could be requested with 24 full-width jobs across all posting accounts. | `p` | `2p` | `5p` | `10p` | Launch headroom unknown. Each shard shares an isolate memory budget. Use the existing caps until wait telemetry shows which limit binds. Another shard is a setting/code change and adds usage costs. |
| Verification/release | Four shards × eight jobs shared with release. Checked-in body mode previously measured about 14 MiB/s with four shards × six jobs, where provider slots bound. Historical light-mode observations use a different workload. Confirm effective deployed mode before using either number. | `v` | `2v` | `5v` | `10v` | Verification/release was the historical next constraint after posting improvements. Release must keep up with ingest over the sustained window. Tune slots or purchase independently readable capacity only after drilling. |
| Binary retention | Vendor advertises 3,000+ days of text and variable binary retention. Release requires two independently verified backbones. Another block account on the same backbone adds posting capacity only. | `d` days | `d` | `d` | `d` | Use the second-longest qualified age among independent backbones. Age demand stays the same for a fixed product policy. Measure scrub survival by age and load, then budget repairs before adding a backbone or retention tier. |

For account purchases use the higher of connection and throughput needs. Let `s_peak` and `s_sustain` be posting sockets required on these direct accounts after allowing for a per-account imbalance and protected reads. A conservative advertised slot calculation is `ceil(max(0, 2 × s_peak − 105, 3 × s_sustain − 105) / 49)` additional distinct accounts. Also calculate `ceil(max(0, 2 × u_peak − rated_peak, 3 × u_sustain − rated_sustain) / rated_new)` using measured payload rates at the same service level. Confirm both the socket and throughput requirements for an account outage before relying on redundancy. Actual scale bottlenecks at 1×, 2×, 5× and 10× are unmeasured.

[Usenet.Farm pricing](https://usenet.farm/) · [Offer schedule in vendor page script](https://usenet.farm/assets/main.8a783c0449cdae0e1994bd243b87af0d.js) · [Vendor FAQ](https://usenet.farm/faq.html)

## PostgreSQL and Hyperdrive

| Resource | Capacity and evidence | 1× | 2× | 5× | 10× | Headroom and scaling |
| --- | --- | --- | --- | --- | --- | --- |
| PostgreSQL origin connections | PS-40 rehearsal recorded 25 total, three reserved, 22 usable. Read + write Hyperdrive pool ceilings total 13, leaving nine for direct, operational and other sessions if the limits hold. | `B+c` | `B+2c` | `B+5c` | `B+10c` | Nine is configuration slack before other users, not measured load headroom. Rebalance only inside the origin and role budgets. |
| PostgreSQL write service | PS-40 synthetic rehearsal through Hyperdrive completed 180 write transactions/s for 20 minutes alongside 30 reads/s. Lock wait p99 13.3 ms, zero failed write families. CPU gauge read 100% in all 19 loaded minutes. | `B+w` tx/s | `B+2w` | `B+5w` | `B+10w` | No demonstrated headroom at 180. Benchmark the mixed request-to-transaction multiplier. Optimize commits or upgrade fixed compute if the free settings and query changes cannot meet both margins. |
| PostgreSQL storage | Network-attached pricing includes the first 10 GB. The actual allocated volume, autoscaling ceiling and current SQL/WAL growth were not established. | `B+g` at chosen horizon | `B+2g` | `B+5g` | `B+10g` | Autoscaling is a setting on eligible storage, and growth beyond 10 GB is billed. Read allocation, limit and bytes used together. |
| Hyperdrive | Live config pool caps 5 write / 8 read. Two distinct origin pools. | `(w,r)` | `(2w,2r)` | `(5w,5r)` | `(10w,10r)` | Warn at a peak of 3 write or 4 read in use. Provisioned pools grow connections to their configured caps. Increasing either cap is a free setting with possible origin saturation. |

[PlanetScale pricing](https://planetscale.com/docs/postgres/pricing.md) · [PlanetScale storage](https://planetscale.com/docs/postgres/cluster-configuration/cluster-storage.md) · [Hyperdrive limits](https://developers.cloudflare.com/hyperdrive/platform/limits/)

## Cloudflare and account API

| Resource | Capacity and evidence | 1× | 2× | 5× | 10× | Headroom and scaling |
| --- | --- | --- | --- | --- | --- | --- |
| Queues per shard | 5,000 messages/s, 25 GB backlog, up to 14 days retention. Configured batch size one; 24 post, 32 verify and six aux consumer slots total. | `q` messages/s, `b` backlog bytes | `2q,2b` | `5q,5b` | `10q,10b` | Inspect per-shard publish, drain, age and consumer occupancy. Autoscaling is bounded by consumer settings, and retries are billable. Verify configured retention separately from the platform maximum. |
| Worker CPU, subrequests and memory | 300,000 CPU ms configured, 10,000 default Paid subrequests/invocation, 128 MiB/isolate. Application budgets 48 MiB ingress and 90 MiB jobs, each per isolate. | `m₁,n₁,j₁` | `m₂,n₂,j₂` | `m₅,n₅,j₅` | `m₁₀,n₁₀,j₁₀` | Compute and request handling scale out. Per-invocation p99 CPU and subrequests and per-isolate memory are measured at each level, rather than multiplied with accounts. A higher subrequest ceiling is a setting, CPU is already at the maximum. |
| PermitGate | One Durable Object per provider pool/account by default. Vendor soft target 1,000 requests/s per object and 10 GB SQLite per object. Provider connection limits still apply. | `a` requests/s | `2a` | `5a` | `10a` | Track the busiest gate and its rejection/wait rate. It can be sharded by configuration with the repo’s cutover procedure if a gate saturates. Added Worker and DO usage is billable. |
| R2 staging and SAFETY | Bucket storage scales automatically with use. Each collision on the same key can contend with the 1 write/s same-key limit. SAFETY includes staging, pinned data and recovery records. | `B+t` bytes | `B+2t` | `B+5t` | `B+10t` | Size against byte and budget envelopes. Compute `t` from multipart residence, verification/release lag and outage backlog. Use separate staging and pinned measurements without double-counting bytes shared by both categories. Storage and operations are billable. |
| R2 hot cache | 100 GiB evictable static cap in checked-in config. | `H+h` working-set bytes | `H+2h` | `H+5h` | `H+10h` | Compare repeated-read working set to effective cap and check cache-miss and eviction rates. Occupancy alone tends toward the cap. Raising the cap increases billed storage. |
| Account API D1 | Paid 10 GB/db, 1 TB/account, 1,000 queries/invocation. Each DB executes one query at a time. Effective query rate depends on workload. | `B+d` bytes, `k` queries/s | `B+2d,2k` | `B+5d,5k` | `B+10d,10k` | Test paid enrollment, billing and account management separately in staging. S3 object I/O does not imply D1 queries. Batch/account-query improvements first. Database sharding is a design change with usage charges. |

[Queues limits](https://developers.cloudflare.com/queues/platform/limits/) · [Workers limits](https://developers.cloudflare.com/workers/platform/limits/) · [Durable Objects limits](https://developers.cloudflare.com/durable-objects/platform/limits/) · [R2 limits](https://developers.cloudflare.com/r2/platform/limits/) · [D1 limits](https://developers.cloudflare.com/d1/platform/limits/)

## Purchases and free changes

- **Usenet.Farm Block, order 0 now.** €7.50 one time during the 50% Cyber Monday promotion, which ends at 00:00 UTC on 2026-12-07, then €15 list. Advertised 500 GB prepaid and 50 connections. Posting does not debit the prepaid block. A top-up merges credits into the existing login. A purchase intended to add connections must create a distinct account. Recompute the order from the measured requirements above. [Vendor pricing, checked 2026-11-30](https://usenet.farm/) · [Offer cutoff](https://usenet.farm/assets/main.8a783c0449cdae0e1994bd243b87af0d.js) · [Vendor FAQ](https://usenet.farm/faq.html)
- **PlanetScale PS-80 ARM single node, 0 upgrades now.** $50/month versus $28/month at PS-40, with no advertised discount cutoff. Test a larger synthetic tier if the measured PS-40 write/CPU headroom fails. [PlanetScale pricing](https://planetscale.com/docs/postgres/pricing.md)
- **PlanetScale disk, R2, queue/DO, and D1 usage, 0 upfront purchases now.** Usage or allocated capacity is billed at provider rates. No one-time discount identified. Size these envelopes after measuring storage and service demand. [PlanetScale storage prices](https://planetscale.com/docs/postgres/pricing.md) · [Workers Paid pricing](https://developers.cloudflare.com/workers/platform/pricing/) · [R2 pricing](https://developers.cloudflare.com/r2/pricing/)

The runner now supports synchronized generator shards and distinguishes offered from accepted uploads. The existing S3 ingress budget, multipart response and PostgreSQL overload handling already return `503 SlowDown` with a positive `Retry-After`. Even offers from the test fixtures do not prove cross-key tenant fairness. Measure with one tenant using multiple keys and compare the other tenants' successful admissions during observed waits. Production settings and invite releases remain pending a passing staging run and clearance of the merge freeze.

## GET unit cost

**Paired samples 0. Cost/GB and confidence range unavailable.** Earlier combined fetch CPU and separate response-length aggregates cannot be paired. The extendable receipts and estimator in [the runner guide](README.md#paired-get-cost) compute the Workers-only request and CPU cost per decimal GB. The estimate includes the cost of paired failed attempts and uses successfully verified body bytes as the denominator. The 95% range resamples whole hold minutes to preserve within-minute traffic mix. Report hot, cold and range shapes separately if their mix changes, and add read-side R2/DO costs when their invocations can be attributed. Leave the unit cost absent when evidence coverage is incomplete.
