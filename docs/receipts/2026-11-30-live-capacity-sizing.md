# Kofra opening-day capacity drill, 2026-11-30 UTC

**Live capacity and download unit cost remain unverified.** The existing Cloudflare
account had exhausted the allowances needed for a zero-spend run. The isolated
PostgreSQL 18 bootstrap passed and was torn down. The run used the tree at
`2f58ca7`, which includes the [capacity harness from #369](https://github.com/TogetherWeOwn/velmora/pull/369).

## Staging and current allowances

The November 1–29 account usage meter reported the following totals across 29
complete daily observations. Allowances apply at account scope. A separate Worker,
bucket, or queue on the same account draws on the same allowance.

| Meter | November 1–29 | Monthly included |
| --- | ---: | ---: |
| Workers requests | 14.43 million | 10 million |
| Workers CPU | 2,036.74 million ms | 30 million ms |
| Standard R2 Class A | 3.73 million | 1 million |
| Standard R2 Class B | 11.42 million | 10 million |
| Queue operations | 24.03 million | 1 million |

An isolated loopback PostgreSQL 18.6 instance applied all 12 catalogue migrations.
The schema and grants passed verification. The app login defaulted to read-only
and saw zero tenants and buckets. The read-pool role had SELECT and lacked
INSERT, UPDATE, and DELETE on the tested catalogue table. The instance contained
only the fresh schema and seed rows. A production-sized PostgreSQL capacity
verdict remains open.

The scoped Cloudflare credential could list Workers, queues, tunnels, and
Hyperdrive. R2 bucket listing returned HTTP 403. The staging handoff showed
zero verified paid Kofra Stripe test entitlements. The synthetic roster exercises
manifest validation only. The live staging deployment, paid cohort, and isolated
posting and verification paths remain unprovisioned.

## Load verdicts and download cost

| Scale | Founding / paid PAYG | Requests | Saturation verdict |
| --- | ---: | ---: | --- |
| 1× | 50 / 300 | 0 | Unmeasured |
| 2× | 100 / 600 | 0 | Unmeasured |
| 5× | 250 / 1,500 | 0 | Unmeasured |
| 10× | 500 / 3,000 | 0 | Unmeasured |

The first staging bottleneck is unknown. Verified download bytes and paired
GET samples both total zero. The Workers and R2 cost per downloaded GB and its
range are unavailable. Billing go-live headroom and the download input to the
price proposal remain open.

## Direct Usenet.Farm posting

| Direct account | Configured connections | Prior posting evidence | Three-minute plateau |
| --- | ---: | --- | --- |
| A | 48 | 87.68 MiB/s over 6.5 s at 54 accepted drill sessions | Unmeasured |
| B | 59 | 131.64 MiB/s over 90 s at 60 drill sessions | Unmeasured |

Read-only production telemetry showed an estimated 2.07 MiB/s on account A in
its busiest three-minute window in the preceding 24 hours, based on 13 sampled
successful jobs. This was observed traffic under normal demand. The configured
total is 107 connections and 105 posting slots after reserving one read slot per
account. F1 would use at most six extra sessions on account A, keeping configured
production plus drill sessions at 54. Posting does not draw down the block. The
drill Worker would consume billed CPU and requests, so F1 stayed at zero posts.

For planning, assume 150 MiB/s of peak logical ingest and 3.5 decimal TB/day
sustained (10 GB per account across 350 accounts), equivalent to 38.63 MiB/s.
The peak scenario assumes 86 MiB/s of small PUTs and 64 MiB/s of multipart
traffic. Assume the direct accounts post one copy of all logical ingest before
any allowance for retries, redundancy, or protocol overhead. The capacity
targets are 300 MiB/s at 2× peak demand and 115.90 MiB/s at 3× sustained demand.
[Headroom criteria](../../bench/opening-day/CAPACITY.md#workload-and-acceptance)

The November 23 drills supplied the lower measured rates used in the model.
Account A's 32-session burst delivered 36.033 MiB/s, the lowest per-session rate
in its session ramp. Account B's run with five Workers and 12 sessions per
Worker delivered 125.58 MiB/s, the lowest of four 90-second runs at 60 sessions.
Scaling those rates to 47 and 58 posting slots gives 174.32 MiB/s as the combined
peak estimate. A new 50-connection account with one read reserve and A's modeled
per-slot rate adds 55.18 MiB/s. Those assumptions give **three additional accounts
for the 2× peak target**.
The sustained count needs measured three-minute rates for the existing and
prospective accounts. With existing sustained rates `A` and `B`, new-account
sustained rate `N`, and sustained demand `D`, all in MiB/s, the count is
`ceil(max(0, 3 × D - A - B) / N)`. Use the higher of the peak and sustained
counts once measured. The three-account scenario is a planning estimate, and
the purchase recommendation is zero pending measurement.

## Cost decisions and teardown

- **Cloudflare live S3 drill.** One-time metered usage at $0.30/million Worker
  requests, $0.02/million CPU-ms, $4.50/million R2 Class A operations,
  $0.36/million Class B operations, $0.40/million queue operations, plus storage
  and other usage. At runner pacing ceilings, the four runs could generate
  9.18 million small PUTs. One Class A operation per PUT alone would be about
  $41.31 at list rates before billing-unit rounding. Leave the run off under
  the zero-spend limit. [Workers pricing](https://developers.cloudflare.com/workers/platform/pricing/) · [R2 pricing](https://developers.cloudflare.com/r2/pricing/)
- **F1.** About $0.00074 one time in Workers CPU at 11 MiB/s for 180 seconds
  and the prior probe's 18.6 CPU-ms/MiB, plus the request charge. Leave the run
  off under the zero-spend limit.
- **Production-matching PlanetScale PS-40 ARM single node.** $28/month prorated,
  about $1/day. Continue to use lane-local PostgreSQL for schema rehearsal.
  [PlanetScale pricing](https://planetscale.com/docs/postgres/pricing.md)
- **Additional Usenet.Farm block.** €7.50 one time during the November promotion,
  then €15 list. Purchase zero before measuring sustained demand and capacity.
  [Usenet.Farm pricing](https://usenet.farm/)

Final account inventory found zero matching Worker scripts, queues, tunnels,
and Hyperdrive configurations. R2 listing remained permission-denied and the
lane issued zero bucket operations. The local database stopped, its data
directory and socket were removed, and its port had no listener before the
scoped drill lock was released. The lane created zero cloud resources, Stripe
objects, or Cargo build artifacts. Thirteen focused opening-day tests passed.
