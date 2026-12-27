# runx_module

**English** | [По-русски](README.md)

This is a short English summary of [README.md](README.md). The Russian README is the full description and prevails if the two differ.

**Status as of 26 December 2026: prototype, work in progress, no match has been played through RunX yet.** Build 0.2.25 and scheme B are verified on the project owner's console: Splatoon 3 accepted the RunX certificate, entered the online lobby without an error window (with the BCAT verification-key patch) and created a matchmaking ticket. By 23 December 2026, verified on a real console: the console connecting to the RunX server, linking a RunX account to a console profile (with a link code and with the RunX Link app), the profile page, friends and membership. There is no public RunX service: during development each contributor runs their own RunX server, and the console talks only to that server. Install the module only if you develop it.

RunX Network is an independent community project ([main repository](https://github.com/explorerTNT/RunX)). It is not a Nintendo product and is not affiliated with Nintendo Co., Ltd.

## What the module does

A system module for a Nintendo Switch running [Atmosphère](https://github.com/Atmosphere-NX/Atmosphere). When enabled, it intercepts the console's TLS services (`ssl` and `ssl:s`) for the processes on its list and decides for every server name a process passes to the TLS service:

| Decision | Condition | What happens |
|---|---|---|
| Replace | The name matches a rule from `hosts.txt` | The TLS service receives the RunX server name. The console verifies the real public RunX certificate itself |
| Block | The name was not replaced and ends with a Nintendo domain | The request is not passed to the service, no connection is made, the process gets an error |
| Pass | Other names | The request goes to the service unchanged |

For the account linking browser the module can also, behind a flag, replace the server name in the page address and hand a link code to the console as the browser's result.

### The RunX root in the root certificate list

Games with their own TLS implementation (Splatoon 3, for example) do not build their connection through the system service: they only take the root certificate list from it and verify the server themselves. Replacing the server name has no effect on them. So when a process asks the `ssl` or `ssl:s` service for the certificate list, the module adds the RunX root to it (scheme B, decision of the project owner of 26 December 2026): the root takes the place of the obsolete DST Root CA X3 when that one is in the list, otherwise it is appended. For Nintendo server names the RunX server presents a certificate signed by this root, and the game accepts it with its own verification, without game patches.

The root is added only in place of the outdated root in the service answer. When a process asks for roots by its own list and the outdated root is not in the answer (the console browser does this), the answer stays unchanged: also, in builds 0.2.24 to 0.2.26 the handler modified the buffer before the real service filled it, and the browser crashed on opening; since 0.2.27 the module first asks the real service for the list and only then changes it.

Certificate verification in processes stays enabled. The module changes neither the system certificate store nor the system software: only the reply of the service to one process. The private key of the root is kept by the project owner outside the repository; the module carries one root certificate (`runx_module/source/runx_root_ca_data.cpp`, built by `tools/gen-root-ca-data.sh`). The list logic is checked on a computer by `tools/test-root-certificates.sh`.

The reply of the service is laid out as an array of 24-byte entries (identifier, trust status, size, data offset) followed by the certificates themselves. The module changes the reply in the same format: the entry of the root gets the trusted status and the data of the list is packed again in order. In the module log this shows as the lines about the obsolete root in the certificate store and about the RunX root added to the certificate list of the service. Verification on a real console is in progress (build 0.2.25).

## What the module does not do

- It does not disable certificate verification or change its settings.
- It does not install or substitute certificate authorities in the console system. The one addition: the module adds the RunX root to the certificate list the service hands to a process (see above).
- It does not record traffic.
- It does not use Nintendo keys, certificates or data.
- The module itself does not modify the console system software. The one change to the system is the separate BCAT verification-key patch (section «BCAT verification-key patch»), decision of the project owner of 26 December 2026.
- It does not see traffic that bypasses the TLS services (games with their own TLS implementation, for example Splatoon 3). For such processes the module adds the RunX root to the root certificate list they take from the TLS service.

## Safety

- The module is off by default. It is enabled only by the lease file `enable.txt`, and only for as many boots as written in it.
- It cannot damage emuNAND or sysNAND: it writes only its own log and the lease file to the SD card. The worst a failure does is a hang of the current boot, which a reboot fixes.
- It must not be installed next to other modules that intercept `ssl` or `ssl:s`, including network_mitm: identical lines in the `mitm.lst` files of two modules break the boot.
- How to disable it and what to do on failure: see the Russian README, section «Если что-то пошло не так».

## Build

Needs devkitPro (`devkitA64` and the `switch-dev` package), `libnx` from the master branch, `switch-libjpeg-turbo`, `git`, `make`, `zip`, `openssl` and `xxd`. The first build takes about ten minutes.

```bash
git submodule update --init --recursive
DEVKITPRO=/opt/devkitpro DEVKITA64=/opt/devkitpro/devkitA64 make -j8
```

The result is in `out/sd/atmosphere/contents/4200000000005258/`. Installation and configuration are described in the Russian README.

## Account linking: the RunX Link app

The linking window of the console cannot show a RunX page, so the account is linked by a code. A homebrew app, **RunX Link** (`runx-link/`, in this repository), puts that code on the card without a computer: the user signs in or registers with the system keyboard, the app sends the nickname and password to the RunX server over HTTPS with full certificate verification, receives a link code and writes it to the module's file. The module (build 0.2.21 and later) picks the file up within two seconds, no reboot. Then the user presses "Sign in and link" in the console settings and the console creates the profile. Verified on a real console on 23 December 2026: the whole linking path works, with no error on the screen. Details in `docs/runx-link.md` (in Russian).

## Verified on a real console

By 23 December 2026 (module build 0.2.23, firmware 22.5.0, Atmosphère 1.11.2):

- the console passes the connection test and talks only to the RunX server; the Let's Encrypt certificate is verified the usual way;
- a RunX account is linked to a console profile with a link code and without a computer through RunX Link; the module picks the code up within two seconds;
- the profile page opens without a crash; friends and membership are answered by the RunX server;
- the module log over UDP, and the log file that survives a single failed write to the memory card.

On 26 December 2026 (build 0.2.25, scheme B): Splatoon 3 accepted the RunX certificate for the tenant name (the module log says the RunX root was added to the root certificate list of the ssl service) and entered the online lobby without an error window, once the server served a signed game data list and the BCAT verification-key patch was on the console. The game created a matchmaking ticket. The match is unverified.

Not working yet: the QR code parameter on the profile page, news content (RunX does not serve it yet), single sign-on (the console does not accept the server answer), a match (a matchmaking ticket is created, the match is unverified). For Splatoon 3 replacing the server name in the TLS service has no effect: the game builds its TLS connections with its own implementation, so scheme B works for it (section «The RunX root in the root certificate list»).

## BCAT verification-key patch

The console downloads game and news data (BCAT) as containers with an RSA-2048 signature and verifies the signature with a key built into the `bcat` system module. The RunX server has no Nintendo key, so the console rejects anything RunX signs: Splatoon 3 shows `2122-0081` on entering the game and in the lobby.

Decision of the project owner of 26 December 2026: plaza news and festival resources must work. For that the console gets one data patch: in the `bcat` module the public verification key is replaced with the public key of RunX. Signature verification stays enabled; only the key it is done with changes.

- File: `patches/runx_bcat_key/6D9772A733E2370B3F401EFEB7CA8F664309BD66000000000000000000000000.ips`, 270 bytes. It replaces 257 bytes at offset 0x220C24 of the `bcat` module (firmware build 22.5.0): a zero byte and the RSA-2048 modulus. The exponent and everything else stay. The public key is next to it: `patches/runx_bcat_key/runx-bcat-public.pem`. The private signing key is kept by the project owner outside the repository.
- Offset, build and format come from the open implementation OpenPak (`news/tools/news-patch/README.md`, `news/cmd/newspatch`), where they were verified on a real console: with such a patch the console accepts signed containers.
- Installation: put the file into `atmosphere/exefs_patches/runx_bcat_key/` and reboot the console. Rollback: delete the file and reboot. The file is selected by the module build and does not apply on other firmware.
- While the patch is installed the console accepts only containers signed by RunX. The console does not talk to Nintendo servers anyway.
- What it gives (verified on a console on 26 December 2026): with the patch and the signed list of the server (`deploy/bcat` in the server repository, four empty region directories) the error window is gone and the game enters the online lobby. RunX does not serve news content yet: the directories in the list are empty.

## Contributing

The project is volunteer-run. You may write in Russian or in English. Only the project owner can check the module on a real console. Tasks for the module carry the `switch-module` label in the [main repository](https://github.com/explorerTNT/RunX/labels/switch-module). During development there is no support for installing the module on a console.

## Legal note

The full review dated 19 December 2026 is in the Russian README, section «Юридические блокеры». Summary: under paragraph 2 of Article 1299 of the Civil Code of the Russian Federation the project's interpretation is that the module does not fall under the ban. It disables no technical protection measure: signature checks, encryption and the console's certificate verification stay in force, and the module only routes the console's connections to an independent server. Paragraph 108 of the Plenum of the Supreme Court of the Russian Federation No. 10 of 23 April 2019 says the ban does not cover technologies originally developed and distributed for purposes unrelated to circumvention. This is an interpretation, not a court-tested conclusion, and no lawyer has reviewed it.

Addition of 26 December 2026 (decision of the project owner, scheme B): the module adds the RunX root to the root certificate list the TLS service hands to a process. Certificate verification in processes stays enabled: the console verifies the RunX server certificate for Nintendo server names against the RunX root. The module changes neither the system certificate store nor the system software. The note on this decision (statutes, interpretations, questions for a lawyer) is kept by the project owner outside the repository. Verified on the project owner's console on 26 December 2026: Splatoon 3 accepted the RunX certificate for the tenant name and entered the online lobby.

Another decision of 26 December 2026: the BCAT verification-key patch in the `bcat` system module. Replacing a verification key may be treated as removing restrictions imposed by a technical protection measure (paragraph 2 of Article 1299 of the Civil Code of the Russian Federation); signature verification stays, only the key changes. The risk was assessed and accepted by the project owner; a lawyer has not checked this decision.

## Origin and licence

The module is based on [network_mitm](https://github.com/nookingtons/network_mitm) by nookingtons. Licence: GPL-2.0, see [LICENSE](LICENSE). Copyright notices of the original authors are preserved.
