<h1 align="center">🦉 OImplant</h1>

<p align="center"><b>Implant Config Builder / Analyzer</b><br/>
marker scan · IOC extraction · detectability score · Sigma & YARA rules</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OAttack-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OImplant/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only in authorised red-team labs and engagements. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OImplant is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OImplant is an offline implant config builder / analyzer written in Go. Building and reviewing implant configs meant one tool to craft, another to hunt, and a third to emit rules. I wanted a single offline binary that scans markers, extracts IOCs, scores detectability, and emits Sigma and YARA from the same catalog. Reports export as txt, Markdown, JSON, CSV or SARIF where applicable, and everything runs as one static binary with no third-party modules.

---

## 💭 Why I built this

Building and reviewing implant configs meant one tool to craft, another to hunt, and a third to emit rules. I wanted a single offline binary that scans markers, extracts IOCs, scores detectability, and emits Sigma and YARA from the same catalog. That is OImplant.

— Khaled.s.Haddad

---

## ✨ Features

- **Marker scan** and entropy / decoder pass over implant configs
- **IOC extraction**, timelines and detectability scoring
- Emits **Sigma** and **YARA** from the technique catalog
- ATT&CK tactic coverage and report diffing
- Interactive menu, demo and self-test
- Standard library only — one static binary, fully offline

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OImplant` from the
[v1.0 release](https://github.com/owlsecx/OImplant/releases/tag/v1.0):

```bash
chmod +x OImplant
./OImplant
```

**From source:**

```bash
git clone https://github.com/owlsecx/OImplant.git
cd OImplant
go build -o OImplant .
./OImplant
# or install it into your Go bin directory:
go install github.com/owlsecx/OImplant@latest
```

---

## 🚀 Usage

```bash
# scan a sample config -> graded findings, as SARIF
OImplant --scan sample.conf --format sarif --output out.sarif

# detectability score
OImplant --score sample.conf

# emit hunting rules from the catalog
OImplant --yara --output rules.yar
OImplant --sigma --output rules.yml

# ATT&CK tactic coverage
OImplant --coverage
```

Run `OImplant` with no flags for the interactive menu. `--help` lists every flag.
---

## 🗂️ Project layout

```
main.go      flags, entry point and usage
ui.go        colours, banner, prompts and tables
report.go    finding model, grading and txt/md/json/csv/sarif export
catalog.go   the technique / binary catalog and its queries
scan.go      marker matching, entropy and decoders (base64/hex/rot13/xor)
ioc.go       IOC extraction, timelines, scoring and report diffing
config.go    implant-config parsing and config-map auditing
mitre.go     ATT&CK coverage and Sigma / YARA rule generation
howto.go     how-to / legal sections
util.go      small string helpers
tui.go       interactive menu, planner and scan screens
selftest.go  built-in self-tests
```

---

## 🔍 Transparency

OImplant is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OImplant/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OImplant is part of the **OwlSec Toolkit**: 275+ original security and privacy
tools, shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
