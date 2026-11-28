"""Report prefixes and IOC regexes (lab audit 2026-11-28)."""
from services.report_parser import WALLET_BTC_RE, get_agent_type


def test_every_agent_report_prefix_is_known():
    names = {"OSINT_a.md": "01", "recon_b.md": "02", "MASTER_c.md": "04", "REDTEAM_d.md": "05",
             "RE_e.md": "06", "CRYPTO_f.md": "07", "INTEL_g.md": "08", "MARKET_h.md": "09", "DARKWEB_i.md": "10"}
    assert {n: get_agent_type(n) for n in names} == names


def test_btc_regex_finds_bech32_and_legacy():
    text = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq and 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
    assert set(WALLET_BTC_RE.findall(text)) == {"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
                                                 "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"}
