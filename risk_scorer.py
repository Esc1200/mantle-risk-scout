#!/usr/bin/env python3
"""
Mantle Protocol Risk Scorer — DeFi Risk Assessment Tool
Fetches Mantle L2 DeFi protocol data from DeFiLlama and generates risk scores.

Built for the Mantle Research Challenge — Track 2: Research Tool.
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from dataclasses import dataclass, asdict
from typing import Optional

try:
    import requests
except ImportError:
    print("Error: 'requests' package required. Install with: pip install requests")
    sys.exit(1)

# ── Configuration ──────────────────────────────────────────────────────────

DEFILLAMA_PROTOCOLS_URL = "https://api.llama.fi/protocols"
DEFILLAMA_HACKS_URL = "https://api.llama.fi/hacks"
DEFAULT_CHAIN = "mantle"
REQUEST_TIMEOUT = 30

# Risk score weights (total = 100)
TVL_MAX = 25
TREND_MAX = 25
AUDIT_MAX = 25
HISTORY_MAX = 25

# ── Data Models ────────────────────────────────────────────────────────────


@dataclass
class RiskScore:
    """Risk assessment result for a protocol."""
    name: str
    category: str
    tvl_usd: float
    chain_tvl_usd: float
    change_7d: Optional[float]
    change_30d: Optional[float]
    chain_count: int
    audits: int
    listed_at: str
    exploit_history: bool
    exploit_count: int
    total_score: int
    tvl_score: int
    trend_score: int
    audit_score: int
    history_score: int
    risk_label: str


# ── Data Fetcher ───────────────────────────────────────────────────────────


def fetch_protocols(chain: str) -> list[dict]:
    """Fetch all protocols from DeFiLlama and filter by chain."""
    print(f"📊 Fetching protocol data from DeFiLlama...")
    try:
        r = requests.get(DEFILLAMA_PROTOCOLS_URL, timeout=REQUEST_TIMEOUT)
        r.raise_for_status()
        data = r.json()
    except requests.RequestException as e:
        print(f"✗ Failed to fetch protocols: {e}")
        sys.exit(1)
    except json.JSONDecodeError:
        print("✗ Invalid JSON response from DeFiLlama")
        sys.exit(1)

    # Filter for target chain (case-insensitive)
    chain_lower = chain.lower()
    protocols = []
    for p in data:
        chains = p.get("chains", [])
        if any(c.lower() == chain_lower for c in chains):
            protocols.append(p)

    print(f"  Found {len(protocols)} protocols on {chain}")
    return protocols


def fetch_exploits() -> list[dict]:
    """Fetch exploit/hack history from DeFiLlama."""
    print("🔍 Fetching exploit history...")
    try:
        r = requests.get(DEFILLAMA_HACKS_URL, timeout=REQUEST_TIMEOUT)
        r.raise_for_status()
        data = r.json()
        print(f"  Loaded {len(data)} exploit records")
        return data
    except Exception as e:
        print(f"⚠ Could not fetch exploit data: {e}")
        return []


# ── Risk Scoring Engine ───────────────────────────────────────────────────


def score_tvl(tvl: float) -> int:
    """
    TVL Score (0-25): Higher TVL = lower risk.
    
    Tiers:
      > $100M  → 25
      > $50M   → 20
      > $10M   → 15
      > $1M    → 10
      > $100K  → 5
      ≤ $100K  → 2
    """
    if tvl >= 100_000_000:
        return 25
    elif tvl >= 50_000_000:
        return 20
    elif tvl >= 10_000_000:
        return 15
    elif tvl >= 1_000_000:
        return 10
    elif tvl >= 100_000:
        return 5
    else:
        return 2


def score_trend(change_7d: Optional[float], change_30d: Optional[float]) -> int:
    """
    Trend Score (0-25): Positive trends = lower risk.
    
    Uses 7d and 30d TVL changes when available.
    When only one is available, scores based on that alone.
    When both available, weights 30d more heavily (0.6 vs 0.4).
    """
    has_7d = change_7d is not None
    has_30d = change_30d is not None

    if not has_7d and not has_30d:
        return 12  # Neutral if no data

    # If both available, weight 30d more heavily (longer trend)
    # If only one available, use it directly
    if has_7d and has_30d:
        combined = change_7d * 0.4 + change_30d * 0.6
    elif has_7d:
        combined = change_7d
    else:
        combined = change_30d

    if combined >= 20:
        return 25
    elif combined >= 10:
        return 22
    elif combined >= 5:
        return 20
    elif combined >= 0:
        return 17
    elif combined >= -5:
        return 14
    elif combined >= -10:
        return 10
    elif combined >= -20:
        return 7
    elif combined >= -50:
        return 3
    else:
        return 0


def score_audits(audit_count: int) -> int:
    """
    Audit Score (0-25): More audits = lower risk.
    
    Tiers:
      3+ audits → 25
      2 audits  → 20
      1 audit   → 15
      0 audits  → 5
    """
    if audit_count >= 3:
        return 25
    elif audit_count >= 2:
        return 20
    elif audit_count >= 1:
        return 15
    else:
        return 5


def score_history(has_exploits: bool, exploit_count: int) -> int:
    """
    History Score (0-25): No exploits = 25, past exploit = 0-10.
    
    Tiers:
      No exploits        → 25
      1 exploit          → 5
      2+ exploits        → 0
    """
    if not has_exploits:
        return 25
    elif exploit_count >= 2:
        return 0
    else:
        return 5


def risk_label(score: int) -> str:
    """Convert numeric score to risk label."""
    if score >= 80:
        return "LOW"
    elif score >= 60:
        return "MEDIUM"
    elif score >= 40:
        return "HIGH"
    else:
        return "CRITICAL"


# ── Analysis Pipeline ──────────────────────────────────────────────────────


def build_exploit_index(exploits: list[dict]) -> dict:
    """Build lookup index: defillamaId → exploit list, and name → exploit list."""
    by_id = {}
    by_name = {}

    for e in exploits:
        eid = e.get("defillamaId")
        name = (e.get("name") or "").strip().lower()

        if eid:
            by_id.setdefault(str(eid), []).append(e)
        if name:
            by_name.setdefault(name, []).append(e)

    return {"by_id": by_id, "by_name": by_name}


def check_exploits(protocol: dict, exploit_index: dict) -> tuple[bool, int]:
    """Check if a protocol has exploit history."""
    pid = str(protocol.get("id", ""))
    name = (protocol.get("name") or "").strip().lower()

    exploits = []

    # Match by DeFiLlama ID
    if pid in exploit_index["by_id"]:
        exploits.extend(exploit_index["by_id"][pid])

    # Match by name (fuzzy)
    if name in exploit_index["by_name"]:
        exploits.extend(exploit_index["by_name"][name])

    # Also check parent protocol ID
    parent = protocol.get("parentProtocolId")
    if parent:
        for e in exploit_index["by_id"].get(str(parent), []):
            if e not in exploits:
                exploits.append(e)

    # Deduplicate
    unique = []
    seen = set()
    for e in exploits:
        key = (e.get("name", ""), e.get("date", 0))
        if key not in seen:
            seen.add(key)
            unique.append(e)

    return (len(unique) > 0, len(unique))


def analyze_protocols(
    protocols: list[dict],
    exploit_index: dict,
    chain: str,
) -> list[RiskScore]:
    """Analyze protocols and generate risk scores."""
    chain_lower = chain.lower()
    results = []

    for p in protocols:
        # Get chain-specific TVL
        chain_tvls = p.get("chainTvls", {})
        chain_tvl = 0
        for c, tvl in chain_tvls.items():
            if c.lower() == chain_lower:
                chain_tvl = tvl or 0
                break

        total_tvl = p.get("tvl") or 0
        change_7d = p.get("change_7d")
        change_1m = p.get("change_1m")  # 30-day change
        chain_count = len(p.get("chains", []))

        # Parse audit count
        audits_raw = p.get("audits", "0")
        if isinstance(audits_raw, int):
            audits = audits_raw
        elif isinstance(audits_raw, str):
            try:
                audits = int(audits_raw)
            except ValueError:
                audits = 0
        else:
            audits = 0

        # Listed date
        listed_at = p.get("listedAt", 0)
        if listed_at:
            try:
                listed_date = datetime.fromtimestamp(listed_at, tz=timezone.utc).strftime("%Y-%m-%d")
            except (ValueError, OSError):
                listed_date = "Unknown"
        else:
            listed_date = "Unknown"

        # Check exploits
        has_exploits, exploit_count = check_exploits(p, exploit_index)

        # Calculate component scores
        t_score = score_tvl(chain_tvl if chain_tvl > 0 else total_tvl)
        tr_score = score_trend(change_7d, change_1m)
        a_score = score_audits(audits)
        h_score = score_history(has_exploits, exploit_count)

        total = t_score + tr_score + a_score + h_score

        results.append(RiskScore(
            name=p.get("name", "Unknown"),
            category=p.get("category", "N/A"),
            tvl_usd=total_tvl,
            chain_tvl_usd=chain_tvl,
            change_7d=change_7d,
            change_30d=change_1m,
            chain_count=chain_count,
            audits=audits,
            listed_at=listed_date,
            exploit_history=has_exploits,
            exploit_count=exploit_count,
            total_score=total,
            tvl_score=t_score,
            trend_score=tr_score,
            audit_score=a_score,
            history_score=h_score,
            risk_label=risk_label(total),
        ))

    # Sort by score descending (safest first)
    results.sort(key=lambda r: r.total_score, reverse=True)
    return results


# ── Output Formatters ──────────────────────────────────────────────────────


def fmt_tvl(val: float) -> str:
    """Format TVL value to human-readable string."""
    if val >= 1_000_000_000:
        return f"${val/1_000_000_000:.2f}B"
    elif val >= 1_000_000:
        return f"${val/1_000_000:.2f}M"
    elif val >= 1_000:
        return f"${val/1_000:.1f}K"
    else:
        return f"${val:.0f}"


def fmt_pct(val: Optional[float]) -> str:
    """Format percentage change."""
    if val is None:
        return "N/A"
    sign = "+" if val >= 0 else ""
    return f"{sign}{val:.1f}%"


def print_table(results: list[RiskScore], chain: str) -> None:
    """Print formatted table to stdout."""
    print()
    print(f"{'='*100}")
    print(f"  MANTLE PROTOCOL RISK SCORER — {chain.upper()} CHAIN")
    print(f"  Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    print(f"  Protocols analyzed: {len(results)}")
    print(f"{'='*100}")
    print()

    # Header
    header = (
        f"{'#':>3}  {'Protocol':<22} {'Category':<14} {'Chain TVL':>10} "
        f"{'7d Δ':>7} {'30d Δ':>7} {'Chains':>6} {'Audits':>6} "
        f"{'Score':>5} {'Risk':>8}"
    )
    print(header)
    print("-" * 100)

    for i, r in enumerate(results, 1):
        tvl_str = fmt_tvl(r.chain_tvl_usd) if r.chain_tvl_usd > 0 else fmt_tvl(r.tvl_usd)
        c7 = fmt_pct(r.change_7d)
        c30 = fmt_pct(r.change_30d)

        # Color indicator
        if r.risk_label == "LOW":
            indicator = "🟢"
        elif r.risk_label == "MEDIUM":
            indicator = "🟡"
        elif r.risk_label == "HIGH":
            indicator = "🟠"
        else:
            indicator = "🔴"

        row = (
            f"{i:>3}  {r.name[:22]:<22} {r.category[:14]:<14} {tvl_str:>10} "
            f"{c7:>7} {c30:>7} {r.chain_count:>6} {r.audits:>6} "
            f"{r.total_score:>5} {indicator} {r.risk_label:>6}"
        )
        print(row)

    print()

    # Summary stats
    scores = [r.total_score for r in results]
    if not scores:
        print("  No protocols to display.")
        return
    low = sum(1 for s in scores if s >= 80)
    med = sum(1 for s in scores if 60 <= s < 80)
    high = sum(1 for s in scores if 40 <= s < 60)
    crit = sum(1 for s in scores if s < 40)

    print(f"  Risk Distribution: 🟢 Low: {low}  🟡 Medium: {med}  🟠 High: {high}  🔴 Critical: {crit}")
    print(f"  Average Score: {sum(scores)/len(scores):.1f}/100")
    print(f"  Exploited Protocols: {sum(1 for r in results if r.exploit_history)}")
    print()


def generate_markdown(results: list[RiskScore], chain: str) -> str:
    """Generate markdown report."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    scores = [r.total_score for r in results]
    avg = sum(scores) / len(scores) if scores else 0

    low = sum(1 for s in scores if s >= 80)
    med = sum(1 for s in scores if 60 <= s < 80)
    high = sum(1 for s in scores if 40 <= s < 60)
    crit = sum(1 for s in scores if s < 40)
    exploited = sum(1 for r in results if r.exploit_history)

    lines = []
    lines.append(f"# 🛡️ Mantle Protocol Risk Report")
    lines.append(f"")
    lines.append(f"**Chain:** {chain.upper()}  ")
    lines.append(f"**Generated:** {now}  ")
    lines.append(f"**Protocols Analyzed:** {len(results)}  ")
    lines.append(f"**Average Score:** {avg:.1f}/100")
    lines.append(f"")
    lines.append(f"## 📊 Risk Distribution")
    lines.append(f"")
    lines.append(f"| Risk Level | Count | Percentage |")
    lines.append(f"|------------|-------|------------|")
    total = len(results) or 1
    lines.append(f"| 🟢 Low (80-100)     | {low} | {low/total*100:.1f}% |")
    lines.append(f"| 🟡 Medium (60-79)   | {med} | {med/total*100:.1f}% |")
    lines.append(f"| 🟠 High (40-59)     | {high} | {high/total*100:.1f}% |")
    lines.append(f"| 🔴 Critical (0-39)  | {crit} | {crit/total*100:.1f}% |")
    lines.append(f"")
    lines.append(f"## 📋 Protocol Risk Scores")
    lines.append(f"")
    lines.append(f"| # | Protocol | Category | TVL | 7d Δ | 30d Δ | Chains | Audits | Score | Risk |")
    lines.append(f"|---|----------|----------|-----|------|-------|--------|--------|-------|------|")

    for i, r in enumerate(results, 1):
        tvl = fmt_tvl(r.chain_tvl_usd) if r.chain_tvl_usd > 0 else fmt_tvl(r.tvl_usd)
        c7 = fmt_pct(r.change_7d)
        c30 = fmt_pct(r.change_30d)
        if r.risk_label == "LOW":
            icon = "🟢"
        elif r.risk_label == "MEDIUM":
            icon = "🟡"
        elif r.risk_label == "HIGH":
            icon = "🟠"
        else:
            icon = "🔴"
        lines.append(
            f"| {i} | {r.name} | {r.category} | {tvl} | {c7} | {c30} | "
            f"{r.chain_count} | {r.audits} | {r.total_score} | {icon} {r.risk_label} |"
        )

    lines.append(f"")
    lines.append(f"## 🔍 Methodology")
    lines.append(f"")
    lines.append(f"Each protocol is scored 0-100 based on four components:")
    lines.append(f"")
    lines.append(f"| Component | Weight | Description |")
    lines.append(f"|-----------|--------|-------------|")
    lines.append(f"| **TVL** | 0-25 | Higher TVL indicates established protocol with more at stake |")
    lines.append(f"| **Trend** | 0-25 | Positive 7d/30d TVL trends indicate growing confidence |")
    lines.append(f"| **Audit** | 0-25 | Multiple audits reduce smart contract risk |")
    lines.append(f"| **History** | 0-25 | No exploit history indicates safer track record |")
    lines.append(f"")
    lines.append(f"### Risk Labels")
    lines.append(f"- 🟢 **LOW** (80-100): Well-established, audited, positive trends")
    lines.append(f"- 🟡 **MEDIUM** (60-79): Generally safe with minor concerns")
    lines.append(f"- 🟠 **HIGH** (40-59): Notable risks — smaller TVL, fewer audits, or declining TVL")
    lines.append(f"- 🔴 **CRITICAL** (0-39): Significant risk factors — exploit history, tiny TVL, or no audits")
    lines.append(f"")
    lines.append(f"### Data Sources")
    lines.append(f"- Protocol data: [DeFiLlama API](https://defillama.com/) (`/protocols`)")
    lines.append(f"- Exploit history: [DeFiLlama Hacks](https://defillama.com/hacks) (`/hacks`)")
    lines.append(f"")
    lines.append(f"---")
    lines.append(f"*Generated by [Mantle Risk Scout](https://github.com/Esc1200/mantle-risk-scout)*")

    return "\n".join(lines)


# ── Main Entry Point ──────────────────────────────────────────────────────


def main():
    parser = argparse.ArgumentParser(
        description="🛡️ Mantle Protocol Risk Scorer — DeFi risk assessment for L2 protocols",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python risk_scorer.py                       # Analyze Mantle protocols
  python risk_scorer.py --chain mantle        # Explicit chain
  python risk_scorer.py --output report.md    # Save markdown report
  python risk_scorer.py --json                # JSON output
  python risk_scorer.py --json --output data.json
  python risk_scorer.py --top 20              # Show only top 20
        """,
    )
    parser.add_argument(
        "--chain", default=DEFAULT_CHAIN,
        help=f"Chain to analyze (default: {DEFAULT_CHAIN})"
    )
    parser.add_argument(
        "--output", "-o",
        help="Save report to file (markdown or JSON)"
    )
    parser.add_argument(
        "--json", action="store_true", dest="json_output",
        help="Output results as JSON"
    )
    parser.add_argument(
        "--top", type=int,
        help="Show only top N protocols by score"
    )
    args = parser.parse_args()

    if args.top is not None and args.top < 1:
        parser.error("--top must be a positive integer")

    # Fetch data
    protocols = fetch_protocols(args.chain)
    if not protocols:
        print(f"No protocols found for chain: {args.chain}")
        sys.exit(1)

    exploits = fetch_exploits()
    exploit_index = build_exploit_index(exploits)

    # Analyze
    print(f"\n⚙️  Analyzing {len(protocols)} protocols...")
    results = analyze_protocols(protocols, exploit_index, args.chain)

    if args.top:
        results = results[:args.top]

    # Output
    if args.json_output:
        output = json.dumps(
            [asdict(r) for r in results],
            indent=2,
            default=str,
        )
        if args.output:
            try:
                with open(args.output, "w", encoding="utf-8") as f:
                    f.write(output)
                print(f"✓ JSON saved to {args.output}")
            except OSError as e:
                print(f"✗ Failed to write {args.output}: {e}")
                sys.exit(1)
        else:
            print(output)
    else:
        print_table(results, args.chain)

        # Generate markdown report
        md = generate_markdown(results, args.chain)
        try:
            if args.output:
                with open(args.output, "w", encoding="utf-8") as f:
                    f.write(md)
                print(f"✓ Report saved to {args.output}")
            else:
                # Always save to default location
                default_path = "risk_report.md"
                with open(default_path, "w", encoding="utf-8") as f:
                    f.write(md)
                print(f"✓ Report saved to {default_path}")
        except OSError as e:
            print(f"✗ Failed to write report: {e}")
            sys.exit(1)

    print("\n✅ Done!")


if __name__ == "__main__":
    main()
