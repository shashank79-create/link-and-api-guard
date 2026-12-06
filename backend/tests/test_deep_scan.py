"""Page analysis tests. All pages here are small synthetic HTML strings."""

from app.deep_scan import analyze, clean_title, parse_page

SBI_PHISH_HTML = """
<html><head><title>SBI Online - Update KYC</title></head>
<body>
  <h1>State Bank of India: complete your KYC or your account will be blocked</h1>
  <form action="https://collector-xyz.top/save.php" method="post">
    <input name="username" placeholder="Username">
    <input type="password" name="pass">
    <input name="otpCode" placeholder="Enter OTP">
  </form>
  <iframe src="https://track.example" width="0" height="0"></iframe>
  <script>var sbi = "not text";</script>
</body></html>
"""

BAKERY_HTML = """
<html><head><title>Sharma Bakery - Menu</title></head>
<body><h1>Fresh cakes daily</h1>
<form action="/order"><input name="name"><input name="pincode" placeholder="Pincode"><input name="company"></form>
<p>We accept UPI and Paytm.</p></body></html>
"""

CHALLAN_HTML = """
<html><head><title>Pay your e-Challan</title></head><body>
<p>Your traffic challan is pending. Pay now to avoid court action.</p>
<form><input name="cardNumber"><input name="cvv"><input name="expiry"></form></body></html>
"""


def result(task_url, page_url=None, malicious=False, score=0, brands=None, requests=None):
    return {
        "task": {"url": task_url},
        "page": {"url": page_url or task_url, "domain": ""},
        "verdicts": {"overall": {"malicious": malicious, "score": score, "brands": brands or []}},
        "data": {"requests": requests or []},
        "lists": {"urls": []},
    }


def test_parse_page_finds_secret_fields_external_form_and_hidden_iframe():
    f = parse_page(SBI_PHISH_HTML, "https://sbi-kyc.example-host.in/login")
    assert f.password_fields == 1
    assert "a one-time password (OTP)" in f.sensitive
    assert f.external_form_domains == {"collector-xyz.top"}
    assert f.hidden_iframes == 1
    assert "sbi" in f.title_tokens
    assert "not" not in f.text_tokens  # script contents are not page text


def test_pincode_and_company_are_not_pin_or_pan():
    f = parse_page(BAKERY_HTML, "https://sharmabakery.in/")
    assert f.sensitive == set() and f.password_fields == 0


def test_brand_phishing_page_is_dangerous():
    d = analyze(result("https://sbi-kyc.example-host.in/login"), SBI_PHISH_HTML, fast_score=40, fast_reasons=["x"])
    assert d.verdict == "dangerous"
    assert any("SBI" in r for r in d.reasons)
    assert "brand_page_asks_secrets" in d.signals and "external_form" in d.signals


def test_harmless_page_brings_suspicious_link_down_to_safe():
    d = analyze(result("https://sharmabakery.in/menu"), BAKERY_HTML, fast_score=45, fast_reasons=["The website is new."])
    assert d.verdict == "safe"
    assert d.score == 22


def test_urlscan_malicious_wins():
    d = analyze(result("https://x.example.org/", malicious=True, brands=[{"name": "PayPal"}]), None, 0, [])
    assert d.verdict == "dangerous" and d.score == 100 and d.malicious_by_urlscan
    assert "PayPal" in d.reasons[0]


def test_apk_download_detected():
    reqs = [{"request": {"request": {"url": "https://cdn.example.org/files/WeddingCard.apk"}},
             "response": {"response": {"mimeType": "application/vnd.android.package-archive"}}}]
    d = analyze(result("https://invite.example.org/"), "<html></html>", 30, [])
    assert "apk_download" not in d.signals
    d = analyze(result("https://invite.example.org/", requests=reqs), "<html></html>", 30, [])
    assert "apk_download" in d.signals and d.verdict == "suspicious"


def test_redirect_to_trusted_site_is_fine():
    d = analyze(result("https://bit.ly/abc", page_url="https://www.amazon.in/deal"), "<html></html>", 20, [])
    assert d.redirected and d.final_domain == "amazon.in"
    assert d.verdict == "safe"


def test_redirect_to_lookalike_is_flagged():
    d = analyze(result("https://bit.ly/abc", page_url="https://hdfcbsnk.com/login"), "<html></html>", 20, [])
    assert "lookalike_domain" in d.signals
    assert d.verdict != "safe"
    # A normal link that bounces to another site still counts the redirect.
    d = analyze(result("https://offers.example.org/x", page_url="https://hdfcbsnk.com/login"), "<html></html>", 20, [])
    assert "redirect_other_site" in d.signals


def test_shortener_to_its_own_homepage_with_tracking_frames_is_safe():
    # Live bit.ly result: SVG icon <title>s and an analytics iframe made it Suspicious 34.
    dom = """<html><head><title>Bitly | Short URLs, QR Codes, and More</title></head><body>
    <svg><title>Search Icon</title></svg><a>Create a Short Link</a>
    <iframe src="https://www.googletagmanager.com/ns.html" height="0" width="0" style="display:none"></iframe>
    </body></html>"""
    d = analyze(result("https://bit.ly/", page_url="https://bitly.com/"), dom, 19, [])
    assert d.redirected and d.final_domain == "bitly.com"
    assert d.verdict == "safe"
    assert d.page_title == "Bitly | Short URLs, QR Codes, and More"


def test_hidden_frame_counts_on_a_page_asking_for_secrets():
    d = analyze(result("https://sbi-kyc.example-host.in/login"), SBI_PHISH_HTML, fast_score=40, fast_reasons=["x"])
    assert "hidden_iframe" in d.signals


def test_government_payment_page_on_private_site():
    d = analyze(result("https://echallan-pay.example.in/"), CHALLAN_HTML, 30, [])
    assert "gov_page_asks_payment" in d.signals
    assert d.verdict == "dangerous"


def test_same_page_on_real_gov_site_not_flagged_as_gov_lure():
    d = analyze(result("https://echallan.parivahan.gov.in/"), CHALLAN_HTML, 0, [])
    assert "gov_page_asks_payment" not in d.signals
    assert d.verdict == "safe"


def test_malformed_html_and_hostile_title_do_not_break():
    d = analyze(result("https://x.example.org/"), "<html><title>\x00Bad‮ title" + "A" * 500 + "<form <input", 0, [])
    assert d.verdict in ("safe", "suspicious", "dangerous")
    assert "\x00" not in d.page_title and len(d.page_title) <= 120
    assert clean_title("ok‮title") == "oktitle"


def test_no_dom_falls_back_to_fast_score():
    d = analyze(result("https://x.example.org/"), None, 80, ["Uses the name SBI…"])
    assert d.score == 40 and d.reasons == ["Uses the name SBI…"]
