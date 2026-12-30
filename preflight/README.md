# Kancil Preflight

**Audit + fix sebelum rilis untuk aplikasi dan agent buatan AI.**
**A pre-launch audit + fix service for AI-built apps and agents.**

---

## Bahasa Indonesia (ringkas)

Kancil Preflight adalah jasa pemeriksaan pra-rilis untuk aplikasi web, SaaS kecil,
dan agent AI yang dibangun cepat — misalnya dengan bantuan AI coding tools — dan
akan segera menerima pengguna atau pembayaran sungguhan.

Yang diperiksa bukan gaya kode, melainkan hal yang paling sering membuat rilis
pertama bocor atau rugi: isolasi antar-tenant, pembayaran dan webhook, kehilangan
data, secret dan deployment, integrasi, izin tool agent/MCP, batas biaya agent,
serta kesiapan rilis dan pemulihan. Daftar lengkapnya ada di
[CHECKLIST.md](CHECKLIST.md).

Hasilnya ringkasan eksekutif singkat yang tegas — status **Ready**, **Ready
after fixes**, atau **Hold**, terikat environment + build yang diperiksa — plus
lampiran bukti: cakupan yang diuji/ditunda/tidak berlaku per area, tiga risiko
teratas, tabel temuan P0/P1/P2 dengan bukti, dampak, dan perbaikan, urutan rilis
yang disarankan, dan hasil retest (paket Audit + Patch + Retest).
Contohnya (aplikasi fiktif) ada di [examples/sample-report.md](examples/sample-report.md).

Istilahnya, dengan bahasa polos: **P0** = perbaiki sebelum rilis,
**P1** = perbaiki sebelum atau segera sesudah rilis, **P2** = layak
diperbaiki sebelum menggigit nanti; **tenant** adalah satu pelanggan
atau akun terpisah di aplikasi yang sama, **webhook** adalah pesan
otomatis antar-sistem (misalnya pemberitahuan pembayaran), dan
**rollback** adalah jalan kembali ke versi sebelumnya bila rilis
bermasalah.

### Paket dan harga

| Paket | Harga | Isi |
| --- | --- | --- |
| Audit | $80 | Satu aplikasi, satu environment, jalur kritis yang disepakati (timebox audit 2 jam), ringkasan eksekutif + lampiran bukti, kirim 3 hari sejak akses siap |
| Audit + Patch + Retest | $100 | Audit, perbaikan maks. 3 temuan yang disepakati (timebox patch 2 jam), satu putaran retest 30 menit, kirim 5 hari sejak akses siap |
| Premium | $210 | Lingkup lebih besar: lebih dari satu environment, banyak integrasi, atau perbaikan di luar batas paket standar |

### Cara kerja

1. **Scoping singkat** — aplikasi apa, stack apa, kapan target rilis, apa yang
   paling dikhawatirkan. Bila lingkup tidak cocok, dikatakan di awal.
2. **Akses siap, jam mulai** — waktu pengerjaan dihitung sejak akses yang
   dibutuhkan benar-benar bisa dipakai, bukan sejak pembayaran.
3. **Audit** — pemeriksaan manual mengikuti checklist, dengan bukti konkret
   untuk setiap temuan (bukan daftar generik hasil scanner).
4. **Laporan** — status rilis, risiko teratas, temuan terprioritas, urutan rilis.
5. **Patch (paket Audit + Patch + Retest)** — perbaikan temuan yang disepakati, lalu satu putaran
   retest untuk membuktikan perbaikannya bekerja.

### Batas yang jujur

- Ini audit pra-rilis terfokus, **bukan** penetration test penuh, bukan audit
  kepatuhan (SOC 2, ISO, PCI, HIPAA, dan sejenisnya), dan bukan jaminan aplikasi
  bebas celah. Laporan menyatakan apa yang diperiksa dan apa yang tidak.
- Satu paket = satu aplikasi, satu environment. Rewrite dan fitur baru adalah
  penawaran terpisah.
- Perubahan ke production hanya dengan persetujuan pemilik dan rencana rollback.
- Pekerjaan ditolak bila tidak ada otorisasi atas aplikasi yang diperiksa, atau
  bila tujuannya malware, sertifikasi kepatuhan, atau klaim "dijamin aman".

---

## English (summary)

Kancil Preflight is a pre-launch audit + fix service for web apps, small SaaS
products, and AI agents that were built fast — often with AI coding tools — and
are about to take real users or real payments.

The review targets what most often breaks a first launch: tenant isolation,
payments and webhooks, data loss, secrets and deployment, integrations, agent
tool/MCP permissions, agent spend limits, and launch/recovery readiness. The
full list is in [CHECKLIST.md](CHECKLIST.md).

You get a short executive summary with a clear verdict — **Ready**, **Ready
after fixes**, or **Hold**, bound to the environment and build reviewed — plus
an evidence appendix: per-area tested/partially-tested/not-applicable status,
the top three risks, a P0/P1/P2 findings table with evidence, impact, and fix
for each item, a recommended launch order, and retest results (Audit + Patch + Retest package). See the fictional example in
[examples/sample-report.md](examples/sample-report.md).

In plain terms: **P0** means fix before launch, **P1** means fix
before or immediately after launch, and **P2** means worth fixing
before it bites later; a **tenant** is one separate customer or
account inside the same app, a **webhook** is an automatic message
between systems (for example a payment notification), and a
**rollback** is the way back to the previous version if a release
goes wrong.

### Packages

| Package | Price | Includes |
| --- | --- | --- |
| Audit | $80 | One app, one environment, agreed critical paths (2-hour audit timebox), executive summary + evidence appendix, delivered in 3 days from access ready |
| Audit + Patch + Retest | $100 | Audit, fixes for up to 3 agreed findings (2-hour patch timebox), one 30-minute retest round, delivered in 5 days from access ready |
| Premium | $210 | Larger scope: multiple environments, many integrations, or fixes beyond the standard package |

### How it works

1. **Short scoping** — what the app is, the stack, the launch date, and what
   worries you most. If the scope does not fit, that is said up front.
2. **Access ready, clock starts** — turnaround counts from when the needed
   access actually works, not from payment.
3. **Audit** — manual review against the checklist, with concrete evidence for
   every finding, not a generic scanner dump.
4. **Report** — launch verdict, top risks, prioritized findings, launch order.
5. **Patch (Audit + Patch + Retest package)** — agreed fixes, then one retest round to prove
   each fix works.

### Honest limits

- This is a focused pre-launch audit, **not** a full penetration test, not a
  compliance audit (SOC 2, ISO, PCI, HIPAA, etc.), and not a guarantee that an
  app is free of vulnerabilities. The report states what was checked and what
  was not.
- One package covers one app and one environment. Rewrites and new features
  are quoted separately.
- Production changes happen only with the owner's approval and a rollback plan.
- Work is declined without authorization over the app being reviewed, or when
  the goal is malware, compliance certification, or a "guaranteed safe" claim.

---

## Scope, access, and stop rules (agreed before payment)

- **Agreed critical paths, not the whole checklist.** The checklist is the
  catalog; each order names the flows, accounts/tenants, and integrations in
  scope. Every area in the report is marked tested, partially tested, not
  applicable (with a reason), or not tested. Untested agreed scope never
  reads as a pass, and running out of the timebox means "not verified", not
  "fine".
- **Authorization and access.** Only apps the buyer owns or is authorized to
  have reviewed. Staging preferred, synthetic test accounts and data,
  payments in sandbox/test mode, scoped revocable access agreed after the
  order exists. Never send production secrets, passwords, private keys, real
  customer data, or card details in chat; access is revoked/rotated after
  delivery and evidence is deleted on request.
- **Stop and escalate.** If real customer data, another tenant's data, a live
  production secret, a staging system wired to production, or a risk of
  financial/external side effects appears, testing stops at minimal evidence,
  the owner is told immediately, and nothing is exploited further.
- **Patch fences (Audit + Patch + Retest package).** Up to three agreed finding IDs within the patch
  timebox; redesigns (auth/payment), migrations, and multi-environment work
  are a separate quote agreed before work starts. No production deploy in the
  standard package; the owner approves and deploys, with a rollback step.
  The retest covers only the agreed IDs on the agreed build; extra rounds
  are quoted separately.
- **If access never becomes ready**, the delivery clock never starts and the
  order is cancelled/refunded under the marketplace rules rather than
  reported as done. A partial review is labeled partial and never carries a
  Ready verdict.
- **The report is confidential and conditional.** The verdict is bound to
  the named environment, build, and date, and expires when code, config, or
  integrations change. It must not be quoted as a certification, a security
  badge, or a "guaranteed safe" claim.

## Patch delivery

Access stays read-only. Fixes arrive as a patch file or a pull request from a
fork; the owner applies and deploys it to staging, and the retest runs on that
new build. The delivery clock pauses while waiting for that staging deploy.

## Report generator

Reports are produced with a small Rust CLI in [generator/](generator/) so every
report has the same structure and client text is always escaped safely in the
HTML version. It has no external dependencies.

```sh
cd generator
cargo build --release
./target/release/kancil-preflight-report ../examples/findings.json --out-dir /tmp/preflight-out
# writes /tmp/preflight-out/report.md and /tmp/preflight-out/report.html
```

Input format and options: [generator/README.md](generator/README.md).

## Files in this package

- `README.md` — this overview (Indonesian + English)
- `CHECKLIST.md` — the full audit checklist, with the evidence sought per item
- `examples/sample-report.md` / `.html` — fictional sample report
- `examples/findings.json` — the input that generates the sample report
- `generator/` — Rust CLI that turns findings JSON into Markdown + HTML reports

By blacktoshi. Part of the Kancil family:
[Kancil](../README.md) runs agents with hard budget caps, exact-action
approvals, and a tamper-evident audit log;
[Kancil Guard](https://github.com/jacksonsaifudin/kancil-guard) pins
approved skills and MCP configs in a signed lockfile and alarms on drift;
Preflight is the hands-on review before launch.
