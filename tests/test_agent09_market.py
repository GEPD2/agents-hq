import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("agent09", ROOT / "agent_09_market_intel" / "agent_09_market_intel.py")
agent09 = importlib.util.module_from_spec(spec)
sys.modules["agent09"] = agent09
spec.loader.exec_module(agent09)


def test_daily_change_uses_previous_day_not_range_start(monkeypatch):
    closes = [200.0] * 60 + [146.0, 140.3]           # 3 months ago 200, yesterday 146, today 140.3
    chart = {"chart": {"result": [{"meta": {"regularMarketPrice": 140.3, "chartPreviousClose": 200.0},
                                   "indicators": {"quote": [{"close": closes, "volume": [1] * len(closes)}]}}]}}
    monkeypatch.setattr(agent09, "_http_get", lambda url, headers=None: json.dumps(chart).encode())
    d = agent09.collect_yahoo_ohlcv("NVDA")
    pct = next(v for k, v in d.items() if "chg" in k or "change" in k)
    assert round(pct, 1) == -3.9


def test_sec_hit_name_cik_and_link():
    hit = {"_id": "0001193125-26-123456:d123.htm",
           "_source": {"display_names": ["ACME CORP  (ACME)  (CIK 0000012345)"], "ciks": ["0000012345"],
                       "adsh": "0001193125-26-123456", "file_date": "2026-11-26"}}
    entity, cik, link = agent09._sec_filing(hit)
    assert entity.startswith("ACME CORP") and "CIK" not in entity and cik == "12345"
    assert link == "https://www.sec.gov/Archives/edgar/data/12345/000119312526123456/0001193125-26-123456-index.htm"



def test_sec_scores_by_keyword_and_filer():
    assert agent09._sec_score('"material cybersecurity"', "ACME CORP") == 100
    assert agent09._sec_score('"data breach"', "ACME CORP") == 65
    assert agent09._sec_score('"material cybersecurity"', "Ford Credit Auto Lease Trust 2024-A") == 30
    assert agent09._sec_score('"ransomware"', "Vanguard Index FUNDS") == 30



def test_score_item_keeps_the_sec_score():
    trust = {"track": "sec", "score": agent09._sec_score('"material cybersecurity"', "Auto Lease Trust 2024-A")}
    real = {"track": "sec", "score": agent09._sec_score('"material cybersecurity"', "ACME CORP")}
    assert agent09.score_item(trust) == 30 and agent09.score_item(real) == 100


def test_news_keywords_are_not_critical_without_incident_wording():
    s = lambda t: agent09.score_item({"title": t, "summary": "", "track": "news"})
    assert s("Japan's crypto security group taps SEAL to speed up hack response") < 80
    assert s("AI is driving a flood of crypto bug reports, hackers adapt") < 80
    assert s("Exchange XYZ was hacked, $40 million drained") >= 80
    assert s("Company confirms data breach affecting 2M users") >= 80


def test_rsi_and_move_labels():
    assert agent09.rsi_label(38) == "neutral" and agent09.rsi_label(28) == "oversold" and agent09.rsi_label(72) == "overbought"
    assert agent09.move_label(-1.25) == "small move" and agent09.move_label(-7) == "large move" and agent09.move_label(12) == "very large move"


def test_ohlcv_item_text_carries_the_labels():
    d = {"ticker": "MSFT", "name": "Microsoft", "current": 410.0, "chg_pct": -1.25, "vol_ratio": 1.0, "rsi": 39.0,
         "macd": {"macd": -1.0, "histogram": -0.2}, "bb": {"pct_b": 20, "bandwidth": 5.0}, "top_signal": "MACD_BEARISH",
         "score": 50}
    item = agent09.ohlcv_to_intel_items([d])[0]
    assert "small move" in item["summary"] and "RSI: 39 (neutral)" in item["summary"]


def test_prompt_routes_8k_to_osint_not_recon():
    p = agent09.build_system_prompt(["MSFT"], 5, 10, "2026-11-28 10:00 UTC")
    assert "never to Agent-02" in p and "oversold only below 30" in p
