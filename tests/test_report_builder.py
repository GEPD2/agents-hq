import report_builder as rb

TEMPLATE_ONLY = """# Brief - now
## Run Metadata
## CRITICAL - New Victims
## Credential Leaks
## Platform Recommendations
- Agent-01: OSINT on acme.example
"""

ITEMS = [
    {"title": "[RANSOMWARE] LOCKBIT -> Acme", "score": 90, "source": "ransomware.live", "date": "2026-11-27",
     "url": "https://www.ransomware.live/group/lockbit", "summary": "Sector: Energy"},
    {"title": "Breach <img src=x onerror=1> [click](javascript:x)", "score": 40, "source": "hibp", "url": "javascript:alert(1)"},
    {"title": "chatter", "score": 10},
]


def test_empty_template_headings_removed():
    out = rb.strip_empty_sections(TEMPLATE_ONLY)
    assert "## Run Metadata" not in out and "## CRITICAL" not in out and "## Credential" not in out
    assert "# Brief - now" in out and "## Platform Recommendations" in out and "acme.example" in out


def test_items_grouped_by_tier_and_neutralised():
    sec = rb.items_section(ITEMS)
    assert "### CRITICAL (1)" in sec and "### MEDIUM (1)" in sec and "### LOW (1)" in sec and "### HIGH" not in sec
    assert "([source](https://www.ransomware.live/group/lockbit))" in sec
    assert "javascript:" not in sec.split("### MEDIUM")[1].split("### LOW")[0].replace("(click)(javascript:x)", "")  # no link built
    assert "<img" not in sec and "](javascript" not in sec


def test_compose_unescapes_and_appends_data():
    out = rb.compose("# Brief\\n\\n## Executive Summary\\nOne line.", ITEMS, {"agent": "Agent-10", "empty": ""})
    assert out.startswith("# Brief\n") and "## Executive Summary\nOne line." in out
    assert "## Run Metadata" in out and "| agent | Agent-10 |" in out and "| empty |" not in out
    assert out.index("## Run Metadata") < out.index("## Collected Items by Priority")


def test_no_items():
    assert "No items in this run." in rb.items_section([])


def test_placeholder_sections_dropped():
    md = "# B\n## Executive Summary\nReal text.\n## Notable Patent Filings\nNone.\n## Exploits\n- N/A\n## Key Findings\n- item\n"
    out = rb.strip_empty_sections(md)
    assert "Patent" not in out and "Exploits" not in out and "None." not in out and "N/A" not in out
    assert "Real text." in out and "- item" in out


def test_counts_sentence_in_items_and_prompt():
    c = {"CRITICAL": 16, "HIGH": 11, "MEDIUM": 18, "LOW": 0}
    assert "16 CRITICAL, 11 HIGH, 18 MEDIUM and 0 LOW" in rb.items_section(ITEMS, c)
    assert "never relabel" in rb.counts_instruction(c) and "16 CRITICAL" in rb.counts_instruction(c)


def test_fill_summary_moves_final_into_empty_report(tmp_path):
    p = tmp_path / "DARKWEB_x.md"
    p.write_text("# Brief - now\n## Executive Summary\n## Key Findings\n\n## Run Metadata\n\n| Field | Value |\n")
    assert rb.fill_summary(p, "Qilin hit 3 energy firms.")
    text = p.read_text()
    assert text.startswith("# Brief - now\n\n## Executive Summary\n\nQilin hit 3 energy firms.\n")
    assert "## Run Metadata" in text and "## Key Findings" not in text


def test_fill_summary_leaves_real_analysis_alone(tmp_path):
    p = tmp_path / "INTEL_x.md"
    p.write_text("# B\n## Executive Summary\nReal.\n\n## Run Metadata\n")
    assert not rb.fill_summary(p, "other text")
    assert "Real." in p.read_text() and "other text" not in p.read_text()


def test_unverified_finding_is_flagged():
    items = [{"title": "[SEC 8-K] ACME CORP - data breach", "score": 65, "entity": "ACME CORP"},
             {"title": "[OHLCV] NVDA (NVIDIA): -3.9%", "score": 40, "ticker": "NVDA"}]
    md = "# B\n## Key Findings\n- ACME disclosed a breach in its 8-K.\n- NVDA fell 3.9%.\n- Microsoft and the FAA reported a nationwide outage.\n"
    out, n = rb.ground_findings(md, items)
    assert n == 1 and "FAA reported a nationwide outage. _(unverified" in out
    assert "ACME disclosed a breach in its 8-K.\n" in out + "\n"


def test_counts_line_heads_the_summary():
    c = {"CRITICAL": 15, "HIGH": 2, "MEDIUM": 20, "LOW": 0}
    out = rb.compose("# B\n## Executive Summary\nMostly medium items.\n", ITEMS, {}, c)
    assert "## Executive Summary\n\n**This run scored 15 CRITICAL, 2 HIGH, 20 MEDIUM and 0 LOW items.**\nMostly medium" in out


def test_invented_and_mangled_cves_are_flagged():
    items = [{"title": "ZIP Slip in Epiphany browser CVE-2026-77679", "score": 85},
             {"title": "Same-origin bypass in Acme Portal", "score": 60}]
    md = ("# B\n## Key Findings\n"
          "- **CVE-22319 / CVE-52342**: Same vulnerability reported under multiple identifiers.\n"
          "- **CVE-26794**: ZIP Slip vulnerability in Epiphany browser.\n"
          "- **CVE-2026-77679**: ZIP Slip in Epiphany.\n"
          "- Acme Portal has a same-origin bypass.\n")
    out, n = rb.ground_findings(md, items)
    lines = out.splitlines()
    assert "CVE-22319, CVE-52342 not in the collected items" in lines[2]
    assert "CVE-26794 not in the collected items" in lines[3]
    assert "unverified" not in lines[4] and "unverified" not in lines[5]
    assert n == 2


def test_sentence_initial_word_does_not_ground_a_bullet():
    items = [{"title": "Same day patch for Foo", "score": 40}]
    out, n = rb.ground_findings("# B\n## Key Findings\n- Same Martians attacked Zorblax.\n", items)
    assert n == 1


OHLCV = [{"title": "[OHLCV] NVDA (NVIDIA): -3.15% - MACD_BEARISH", "score": 50, "summary": "Price: $170 (-3.15%, small move) | RSI: 37 (neutral)"},
         {"title": "[OHLCV] SAIC (Science Applications International Corporation): +4.47% - NORMAL", "score": 40,
          "summary": "Price: $110 (+4.47%, small move) | RSI: 57 (neutral)"},
         {"title": "[SEC 8-K] KAVILCO INC - material cybersecurity", "score": 100, "summary": "Filed 2026-11-27"}]


def test_ticker_as_first_word_grounds_the_bullet():
    out, n = rb.ground_findings("# B\n## Key Findings\n- SAIC: Strong gain of 4.47% in a bearish market.\n", OHLCV)
    assert n == 0 and "unverified" not in out


def test_hype_on_a_small_move_is_tempered():
    md = "# B\n## Key Findings\n- NVDA: Sharp decline of 3.15%, weak MACD.\n- SAIC: Strong gain of 4.47%; shares surged.\n"
    out = rb.temper_moves(md, OHLCV)
    assert "NVDA: small decline of 3.15%" in out and "(item labels NVDA a small move)" in out
    assert "SAIC: small gain of 4.47%; shares rose." in out


def test_missing_findings_are_filled_from_critical_items():
    out = rb.ensure_findings("# B\n## Executive Summary\nQuiet night.\n## Platform Recommendations\n- Agent-01: x\n", OHLCV)
    assert "## Key Findings" in out and "KAVILCO INC" in out
    assert out.index("## Key Findings") < out.index("## Platform Recommendations")
    assert "NVDA" not in out.split("## Key Findings")[1].split("##")[0]


def test_existing_findings_are_left_alone():
    md = "# B\n## Key Findings\n- KAVILCO filing mentions material cybersecurity.\n"
    assert rb.ensure_findings(md, OHLCV) == md


R14 = [{"title": "[OHLCV] META (Meta Platforms): ▲6.64% - VOL_SPIKE_3X", "score": 65, "summary": "Price: $600 (▲6.64%, large move) | RSI: 52 (neutral)"},
       {"title": "[OHLCV] MSFT (Microsoft): ▼1.25% - MACD_BEARISH", "score": 50, "summary": "Price: $410 (▼1.25%, small move) | RSI: 38 (neutral)"},
       {"title": "[SEC 8-K] BOSTON SCIENTIFIC CORP - cybersecurity incident", "score": 85, "entity": "BOSTON SCIENTIFIC CORP"},
       {"title": "[RANSOMWARE] INCRANSOM → Brit Ltd (GB)", "score": 90, "victim": "Brit Ltd", "group": "INCRANSOM"},
       {"title": "TRENDnet router flaw CVE-2026-80245 actively exploited", "score": 95}]


def test_critical_items_added_even_with_an_off_target_bullet():
    md = "# B\n## Key Findings\n- SternKlinik listed by INCRANSOM.\n## Platform Recommendations\n- Agent-01: OSINT\n"
    out = rb.ensure_findings(md, R14)
    kf = out.split("## Key Findings")[1].split("## Platform")[0]
    assert "BOSTON SCIENTIFIC CORP" in kf and "TRENDnet router flaw CVE-2026-80245" in kf
    assert "Brit Ltd" in kf               # INCRANSOM is named, but the victim item is Brit, also listed
    assert "do not mention" in kf


def test_covered_critical_items_are_not_repeated():
    md = ("# B\n## Key Findings\n- Brit Ltd hit by INCRANSOM.\n- BOSTON SCIENTIFIC CORP 8-K mentions a cybersecurity incident.\n"
          "- CVE-2026-80245 in TRENDnet routers is exploited.\n")
    assert rb.ensure_findings(md, R14) == md


def test_wrong_figures_get_the_item_data():
    md = "# B\n## Key Findings\n- META -0.3% and MSFT RSI 52 suggest weakness.\n- MSFT -1.25%, RSI 38.\n"
    out = rb.check_numbers(md, R14).splitlines()
    assert "(item data: META +6.64%, RSI 52, price $600.00; MSFT -1.25%, RSI 38, price $410.00)" in out[2]
    assert "item data" not in out[3]


def test_cve_placeholder_is_flagged():
    out, n = rb.ground_findings("# B\n## Key Findings\n- TRENDnet flaw CVE-XXXX-XXXX is exploited.\n", R14)
    assert n == 1 and "CVE-XXXX-XXXX not in the collected items" in out


def test_recommendation_without_agent_is_marked():
    md = "# B\n## Platform Recommendations\n- Consider defensive investment strategies.\n- Agent-01: OSINT on bostonscientific.com\n"
    out = rb.check_recommendations(md).splitlines()
    assert "names no agent" in out[2] and "names no agent" not in out[3]


def test_fill_summary_works_after_platform_findings(tmp_path):
    # lab audit 2026-11-28: ensure_findings wrote first, so fill_summary dropped the model's FINAL text
    item = {"title": "(RANSOMWARE) QILIN -> Acme Corp (US)", "summary": "victim", "score": 90,
            "track": "ransomware", "group": "QILIN", "victim": "Acme Corp"}
    p = tmp_path / "DARKWEB_x.md"
    p.write_text(rb.compose("# T\n## Executive Summary\n## Key Findings\n", [item], {},
                            {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0}))
    assert rb.fill_summary(p, "Qilin hit Acme Corp.")
    head = p.read_text().split("## Run Metadata")[0]
    assert head.count("## Executive Summary") == 1
    assert head.index("Qilin hit Acme Corp.") < head.index("## Key Findings")
    assert "Acme Corp" in head.split("## Key Findings")[1]


# lab result-016: shared matcher, hard block on active agents, prices / signs in check_numbers


def _crit(**kw):
    base = {"score": 90, "summary": ""}
    base.update(kw)
    return base


def test_item_mentioned_tolerates_spelling_variants():
    filer = _crit(title="(SEC 8-K) Standard Nuclear, Inc. (STDN) - cybersecurity incident", entity="Standard Nuclear, Inc. (STDN)", track="sec")
    victim = _crit(title="(RANSOMWARE) INCRANSOM -> Brit Ltd / Brit Insurance (britinsurance.com) (GB)",
                   victim="Brit Ltd / Brit Insurance (britinsurance.com)", group="INCRANSOM", track="ransomware")
    assert rb.item_mentioned("**[CRITICAL] [SEC] STANDARD NUCLEAR, INC./STDN/**: filed an 8-K", filer)
    assert rb.item_mentioned("- **Brit Ltd** (UK): victim of INCRANSOM", victim)
    assert rb.item_mentioned("see www.britinsurance.com", victim)
    assert not rb.item_mentioned("INCRANSOM is active", victim)          # the group does not cover a victim
    assert not rb.item_mentioned("Standard Chartered reported a breach", filer)


def test_ensure_findings_does_not_reappend_named_items():
    filer = _crit(title="(SEC 8-K) Elmet Group Co. (ELMT) - cybersecurity incident", entity="Elmet Group Co. (ELMT)", track="sec")
    md = "# T\n## Key Findings\n- **[CRITICAL] [SEC] ELMET GROUP CO/ELMT/**: filed an 8-K.\n"
    assert "_Platform:" not in rb.ensure_findings(md, [filer])


def test_active_agent_at_third_party_is_removed():
    victim = _crit(title="(RANSOMWARE) INCRANSOM -> Brit Ltd / Brit Insurance (britinsurance.com) (GB)",
                   victim="Brit Ltd / Brit Insurance (britinsurance.com)", track="ransomware")
    md = ("# T\n## Platform Recommendations\n"
          "- Recommend Agent-02 to investigate whether any systems within Brit Ltd / Brit Insurance are compromised.\n"
          "- Recommend Agent-02 conduct a CVE analysis of the victim systems.\n"
          "- Run Agent-01 against britinsurance.com for passive OSINT.\n"
          "- Run Agent-02 against 10.0.0.5 in the operator's lab.\n")
    out = rb.check_recommendations(md, [victim])
    assert out.count("Platform removed a recommendation") == 2
    assert "investigate whether any systems within" not in out
    assert "Run Agent-01 against britinsurance.com" in out and "Run Agent-02 against 10.0.0.5" in out


OH = [{"title": "[OHLCV] NVDA (NVIDIA)", "summary": "NVDA $150.49 (+0.80%, small move) | RSI: 38 (neutral) | BB %B: 28"},
      {"title": "[OHLCV] AAPL (Apple)", "summary": "AAPL $230.10 (-1.20%, small move) | RSI: 55 (neutral)"}]


def test_check_numbers_prices_signs_and_segments():
    md = ("# T\n## Key Findings\n"
          "- NVDA: Price $392.85, RSI 38, BB %B 28%\n"            # wrong price only; %B is not a change
          "- AAPL rose +1.20% (RSI(14) at 55)\n"                   # wrong sign; RSI(14) means 55
          "- NVDA +0.80% and AAPL -1.20%, RSI 55\n"                # both right, each in its own segment
          "- AAPL $230.10, -1.20%, RSI 55\n")                      # right
    lines = rb.check_numbers(md, OH).splitlines()
    assert "item data: NVDA +0.80%, RSI 38, price $150.49" in lines[2]
    assert "item data: AAPL -1.20%" in lines[3]
    assert "item data" not in lines[4] and "item data" not in lines[5]


def test_check_numbers_item_without_change_does_not_crash():
    items = [{"title": "[OHLCV] XYZ (Xyz)", "summary": "XYZ $10.00 | RSI: 50 (neutral)"}]
    out = rb.check_numbers("# T\n## Key Findings\n- XYZ at $12.00, RSI 50\n", items)
    assert "item data: XYZ, RSI 50, price $10.00" in out


def test_counts_line_created_when_summary_is_missing_and_final_goes_below(tmp_path):
    item = _crit(title="(RANSOMWARE) QILIN -> Acme Corp (US)", victim="Acme Corp", track="ransomware")
    p = tmp_path / "DARKWEB_y.md"
    p.write_text(rb.compose("# T\n## Executive Summary\n## Key Findings\n", [item], {},
                            {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0}))
    assert "**This run scored 1 CRITICAL" in p.read_text()
    assert rb.fill_summary(p, "Qilin hit Acme Corp.")
    head = p.read_text().split("## Run Metadata")[0]
    assert head.count("## Executive Summary") == 1
    assert head.index("**This run scored") < head.index("Qilin hit Acme Corp.") < head.index("## Key Findings")


# lab audit 2026-11-28: one section/bullet iterator; placeholder rule no longer deletes content


def test_numbered_and_subsection_bullets_are_checked():
    items = [{"title": "[SEC 8-K] ACME CORP - data breach", "score": 65, "entity": "ACME CORP"}]
    md = ("# B\n## Key Findings\n1. CVE-9999-0001 hit FakeCorp.\n### Ransomware\n- CVE-2099-1111 at Zorblax.\n"
          "## Platform Recommendations\n1) Monitor ACME CORP closely.\n")
    out, n = rb.ground_findings(md, items)
    assert n == 2 and "CVE-9999-0001 not in the collected items" in out and "CVE-2099-1111 not in" in out
    assert "names no agent" in rb.check_recommendations(out, items)


def test_platform_counts_numbered_findings_as_findings():
    item = {"title": "(RANSOMWARE) QILIN -> Acme Corp (US)", "score": 90, "victim": "Acme Corp", "track": "ransomware"}
    out = rb.ensure_findings("# B\n## Key Findings\n1. Acme Corp was hit by QILIN.\n", [item])
    assert "The model wrote no findings" not in out and "_Platform:" not in out


def test_placeholder_rule_keeps_content():
    md = "# B\n## Key Findings\nNo findings of note, but Acme Corp was hit by QILIN.\n## Patents\nNone.\n## Geo\nNo data this run.\n"
    out = rb.strip_empty_sections(md)
    assert "Acme Corp was hit by QILIN" in out and "## Key Findings" in out
    assert "## Patents" not in out and "## Geo" not in out


GROUND = [{"title": "[RANSOMWARE] INCRANSOM → Brit Ltd (GB)", "score": 90, "victim": "Brit Ltd", "group": "INCRANSOM",
           "summary": "Insurance company listed on the INCRANSOM leak site"}]


def test_stale_victim_next_to_a_real_group_is_flagged():
    out, n = rb.ground_findings("# B\n## Key Findings\n- SternKlinik listed by INCRANSOM.\n", GROUND)
    assert n == 1 and "SternKlinik".lower() in out.lower() and "not in the collected items" in out


def test_group_level_finding_is_supported():
    out, n = rb.ground_findings("# B\n## Key Findings\n- INCRANSOM listed an insurance company.\n", GROUND)
    assert n == 0


def test_vague_finding_is_marked():
    out, n = rb.ground_findings("# B\n## Key Findings\n- Threat activity remains elevated.\n", GROUND)
    assert n == 1 and "names no collected item" in out


def test_temper_touches_only_the_small_ticker_clause():
    items = [{"title": "[OHLCV] NVDA (NVIDIA): -3.15%", "summary": "(-3.15%, small move)"},
             {"title": "[OHLCV] META (Meta): +9.10%", "summary": "(+9.10%, large move)"}]
    out = rb.temper_moves("# B\n## Key Findings\n- META surged 9.10% while NVDA saw a sharp drop.\n", items)
    assert "META surged 9.10%" in out and "NVDA saw a small drop" in out


def test_one_letter_ticker_needs_a_clear_form():
    items = [{"title": "[OHLCV] T (AT&T): -1.0%", "summary": "(-1.0%, small move)"}]
    md = "# B\n## Key Findings\n- Sharp rise in U.S. T-bill demand.\n- T: sharp decline of 1.0%.\n"
    out = rb.temper_moves(md, items).splitlines()
    assert out[2] == "- Sharp rise in U.S. T-bill demand." and "small decline" in out[3]


def test_platform_builds_a_report_when_the_model_wrote_none():
    assert "platform" in rb.NO_MODEL_REPORT and "no report" in rb.NO_MODEL_REPORT
