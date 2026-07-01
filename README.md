# 🛡️ Mantle Risk Scout

**DeFi Protocol Risk Assessment Tool for Mantle L2**

A Python CLI tool that fetches Mantle L2 DeFi protocol data from [DeFiLlama](https://defillama.com/) and generates risk scores (0-100) for each protocol based on TVL, trends, audits, and exploit history.

Built for the **Mantle Research Challenge** — Track 2: Research Tool.

## ✨ Features

- 📊 Fetches all DeFi protocols on any chain (default: Mantle L2)
- 🔍 Analyzes TVL, 7d/30d trends, audit status, and exploit history
- 🎯 Generates risk scores (0-100) with component breakdown
- 📋 Outputs formatted terminal table with emoji indicators
- 📝 Generates markdown reports for sharing
- 💾 JSON export for programmatic use
- 🚀 Zero config — just run and go

## 📦 Installation

```bash
# Clone the repo
git clone https://github.com/Esc1200/mantle-risk-scout.git
cd mantle-risk-scout

# Install dependency
pip install requests

# Run
python risk_scorer.py
```

## 🚀 Usage

```bash
# Basic usage — analyze Mantle protocols
python risk_scorer.py

# Specify chain
python risk_scorer.py --chain mantle

# Save markdown report
python risk_scorer.py --output report.md

# JSON output
python risk_scorer.py --json

# JSON to file
python risk_scorer.py --json --output data.json

# Show only top 20 protocols
python risk_scorer.py --top 20
```

## 📊 Sample Output

```
====================================================================================================
  MANTLE PROTOCOL RISK SCORER — MANTLE CHAIN
  Generated: 2025-07-01 19:00 UTC
  Protocols analyzed: 141
====================================================================================================

#   Protocol               Category       Chain TVL    7d Δ   30d Δ  Chains  Audits  Score     Risk
----------------------------------------------------------------------------------------------------
 1  Aave V3                Lending         $45.2M    +3.2%   +12.5%      21       2     85  🟢    LOW
 2  Merchant Moe           DEX             $28.1M    +1.8%    +8.3%       2       1     72  🟡 MEDIUM
 3  Agni Finance           DEX             $15.4M    -2.1%    +5.7%       1       1     65  🟡 MEDIUM
 4  Fluxion                Lending          $2.3M    +5.4%   +22.1%       1       0     42  🟠   HIGH

  Risk Distribution: 🟢 Low: 15  🟡 Medium: 45  🟠 High: 52  🔴 Critical: 29
  Average Score: 58.3/100
  Exploited Protocols: 8
```

## 🎯 Risk Scoring Methodology

Each protocol is scored 0-100 based on four equally weighted components:

| Component | Weight | Scoring Logic |
|-----------|--------|---------------|
| **TVL Score** | 0-25 | Higher TVL = lower risk. >$100M→25, >$50M→20, >$10M→15, >$1M→10, >$100K→5, ≤$100K→2 |
| **Trend Score** | 0-25 | Positive 7d/30d trends = lower risk. Combines 40% 7d + 60% 30d weighting |
| **Audit Score** | 0-25 | More audits = lower risk. 3+→25, 2→20, 1→15, 0→5 |
| **History Score** | 0-25 | No exploits = 25, 1 exploit = 5, 2+ exploits = 0 |

### Risk Labels

| Label | Score | Meaning |
|-------|-------|---------|
| 🟢 LOW | 80-100 | Well-established, audited, positive trends |
| 🟡 MEDIUM | 60-79 | Generally safe with minor concerns |
| 🟠 HIGH | 40-59 | Notable risks — smaller TVL, fewer audits, or declining TVL |
| 🔴 CRITICAL | 0-39 | Significant risk factors — exploit history, tiny TVL, or no audits |

## 📡 Data Sources

- **Protocol Data**: [DeFiLlama `/protocols`](https://defillama.com/) API — TVL, chains, categories, audits
- **Exploit History**: [DeFiLlama `/hacks`](https://defillama.com/hacks) API — historical exploit records

## 🔧 CLI Options

| Flag | Description |
|------|-------------|
| `--chain CHAIN` | Chain to analyze (default: `mantle`) |
| `--output FILE` | Save report to file (markdown or JSON) |
| `--json` | Output results as JSON |
| `--top N` | Show only top N protocols by score |

## 📁 Project Structure

```
mantle-risk-scout/
├── risk_scorer.py      # Main CLI tool
├── requirements.txt    # Python dependencies
├── .gitignore          # Git ignore rules
└── README.md           # This file
```

## ⚠️ Disclaimer

This tool is for **research and educational purposes only**. Risk scores are algorithmic estimates based on available data and should NOT be the sole basis for investment decisions. Always do your own research (DYOR).

## 📄 License

MIT License

---

*Built for the Mantle Research Challenge — Track 2: Research Tool*
