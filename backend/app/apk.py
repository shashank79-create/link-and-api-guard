"""APK pre-install check.

The phone reads the APK with Android's own parser (static: no code runs) and
sends us its SHA-256 plus metadata. The APK file itself never leaves the phone.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from .features import tokens
from .rules import RuleHit
from .scoring import verdict_for
from .services.virustotal import VirusTotalClient, VtReport
from .threat_db import ThreatDB

P = "android.permission."

# Permission -> (weight, plain-words explanation shown to the user).
RISKY_PERMISSIONS: dict[str, tuple[int, str]] = {
    P + "RECEIVE_SMS": (25, "Read incoming SMS, including bank OTPs"),
    P + "READ_SMS": (25, "Read your SMS messages, including bank OTPs"),
    P + "SEND_SMS": (20, "Send SMS from your phone (can cost money or spread the scam)"),
    P + "SYSTEM_ALERT_WINDOW": (15, "Draw over other apps (used for fake login screens)"),
    P + "REQUEST_INSTALL_PACKAGES": (15, "Install other apps"),
    P + "READ_CONTACTS": (10, "Read your contacts (used to spread scam messages)"),
    P + "READ_CALL_LOG": (10, "Read your call history"),
    P + "CALL_PHONE": (10, "Make phone calls (used for call-forwarding scams)"),
    P + "ANSWER_PHONE_CALLS": (10, "Answer or block your calls"),
    P + "PROCESS_OUTGOING_CALLS": (10, "See and redirect your outgoing calls"),
    P + "READ_PHONE_NUMBERS": (5, "Read your phone number"),
    P + "QUERY_ALL_PACKAGES": (5, "See every app installed on your phone"),
    P + "REQUEST_DELETE_PACKAGES": (10, "Uninstall other apps"),
}
SMS_READ = {P + "RECEIVE_SMS", P + "READ_SMS"}
# What an app is able to do, as opposed to scam patterns (fake brand, lure name, OTP-stealer combo, wrong signature).
CAPABILITY_CODES = ("perm_", "accessibility", "notification_listener", "device_admin")
CLEAN_CAPABILITY_CAP = 25  # below Suspicious (30)

# App names scam APKs commonly use in India.
LURE_WORDS = {
    "invitation", "invite", "wedding", "shaadi", "challan", "echallan", "rto", "kyc",
    "electricity", "bill", "reward", "rewards", "gift", "lottery", "refund", "pmkisan",
    "yojana", "subsidy", "aadhar", "aadhaar", "pan",
}

# Brand -> (words in the app name or package, official package names).
# Real banking/UPI/government apps come from the Play Store; a sideloaded APK
# claiming to be one of these is a classic OTP-stealer lure.
# NOTE: verify these package names on the Play Store before the demo.
BRAND_APPS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "SBI (YONO)": (("sbi", "yono"), ("com.sbi.lotusintouch", "com.sbi.SBIFreedomPlus", "com.sbi.upi")),
    "HDFC Bank": (("hdfc",), ("com.snapwork.hdfc",)),
    "ICICI Bank": (("icici", "imobile"), ("com.csam.icici.bank.imobile",)),
    "Axis Bank": (("axisbank",), ("com.axis.mobile",)),
    "Kotak": (("kotak",), ("com.msf.kbank.mobile",)),
    "Paytm": (("paytm",), ("net.one97.paytm",)),
    "PhonePe": (("phonepe",), ("com.phonepe.app",)),
    "Google Pay": (("gpay",), ("com.google.android.apps.nbu.paisa.user",)),
    "BHIM": (("bhim",), ("in.org.npci.upiapp",)),
    "mAadhaar": (("maadhaar", "uidai"), ("in.gov.uidai.mAadhaarPlus",)),
    "mParivahan": (("parivahan", "mparivahan"), ("com.nic.mparivahan",)),
    "WhatsApp": (("whatsapp",), ("com.whatsapp", "com.whatsapp.w4b")),
    "Amazon": (("amazon",), ("in.amazon.mShop.android.shopping", "com.amazon.mShop.android.shopping",
                              "com.amazon.avod.thirdpartyclient", "com.amazon.mp3", "com.amazon.dee.app", "com.amazon.kindle")),
    "Flipkart": (("flipkart",), ("com.flipkart.android",)),
}

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


class ApkReport(BaseModel):
    """What the phone learned about the APK. Strings are untrusted (they come from the APK)."""

    sha256: str = Field(..., pattern=r"^[0-9a-fA-F]{64}$")
    package_name: str = Field(..., max_length=255, pattern=r"^[A-Za-z0-9_.]+$")
    label: str = Field("", max_length=200)
    version_name: str | None = Field(None, max_length=100)
    file_size: int = Field(0, ge=0)
    permissions: list[str] = Field(default_factory=list, max_length=1000)
    has_accessibility_service: bool = False
    has_notification_listener: bool = False
    has_device_admin: bool = False
    cert_sha256: list[str] = Field(default_factory=list, max_length=10)
    cert_subjects: list[str] = Field(default_factory=list, max_length=10)
    # Certificate of an already-installed app with the same package name, if any.
    installed_cert_sha256: list[str] | None = Field(None, max_length=10)

    @field_validator("permissions")
    @classmethod
    def _perms(cls, v: list[str]) -> list[str]:
        return sorted({p for p in v if isinstance(p, str) and len(p) <= 200})

    @field_validator("cert_sha256", "installed_cert_sha256")
    @classmethod
    def _certs(cls, v):
        if v is None:
            return v
        return [c.lower() for c in v if isinstance(c, str) and _HEX64.match(c)]

    @field_validator("cert_subjects")
    @classmethod
    def _subjects(cls, v: list[str]) -> list[str]:
        return [s[:300] for s in v if isinstance(s, str)]


class ApkVerdict(BaseModel):
    verdict: Literal["safe", "suspicious", "dangerous"]
    score: int
    reasons: list[str]
    can_do: list[str]  # every risky capability in plain words, for "What this app can do"
    virustotal: dict | None
    checks_unavailable: list[str]
    sha256: str


def _brand_hit(r: ApkReport) -> RuleHit | None:
    name_tokens = set(tokens(r.label)) | set(tokens(r.package_name.replace(".", " ")))
    squashed = re.sub(r"[^a-z]", "", r.label.lower())
    for brand, (keywords, official) in BRAND_APPS.items():
        if r.package_name in official:
            return None
        if any(k in name_tokens or (len(k) >= 5 and k in squashed) for k in keywords):
            return RuleHit(
                "fake_brand_app", 40,
                f"Calls itself {brand}, but it is not the official {brand} app. Get banking and payment apps only from the Play Store.",
            )
    return None


def apk_rules(r: ApkReport) -> tuple[list[RuleHit], list[str]]:
    hits: list[RuleHit] = []
    can_do: list[str] = []
    perms = set(r.permissions)
    reads_sms = bool(perms & SMS_READ)

    if reads_sms and r.has_accessibility_service:
        hits.append(RuleHit(
            "otp_stealer_combo", 60,
            "Can read your SMS and control your screen: the typical pattern of apps that steal bank OTPs.",
        ))
    if r.has_accessibility_service:
        hits.append(RuleHit("accessibility", 30, "Asks for Accessibility access, which lets it see and control everything on your screen."))
        can_do.append("Control your screen and read everything on it")
    if r.has_notification_listener:
        hits.append(RuleHit("notification_listener", 20, "Can read all your notifications, including OTPs."))
        can_do.append("Read all your notifications, including OTPs")
    if r.has_device_admin:
        hits.append(RuleHit("device_admin", 25, "Can make itself hard to uninstall (device administrator)."))
        can_do.append("Make itself hard to uninstall")

    for perm in sorted(perms):
        if perm in RISKY_PERMISSIONS:
            weight, text = RISKY_PERMISSIONS[perm]
            can_do.append(text)
            if not (reads_sms and r.has_accessibility_service and perm in SMS_READ):
                hits.append(RuleHit("perm_" + perm.rsplit(".", 1)[-1].lower(), weight, f"Can {text[0].lower()}{text[1:]}."))

    if (h := _brand_hit(r)) is not None:
        hits.append(h)

    lure = (set(tokens(r.label)) | set(tokens(r.package_name.replace(".", " ")))) & LURE_WORDS
    if lure:
        hits.append(RuleHit("lure_name", 20, f"Its name ('{r.label or r.package_name}') looks like a common scam lure."))

    if r.installed_cert_sha256 and r.cert_sha256 and not set(r.cert_sha256) & set(r.installed_cert_sha256):
        hits.append(RuleHit(
            "signature_mismatch", 60,
            f"Pretends to be an update of an app you already have ({r.package_name}), but it is signed by someone else.",
        ))
    if any("android debug" in s.lower() for s in r.cert_subjects):
        hits.append(RuleHit("debug_cert", 15, "Signed with a developer test key, not a published app's key."))
    if not r.cert_sha256:
        hits.append(RuleHit("unsigned", 20, "The app's signature could not be read."))

    # Deduplicate (e.g. READ_SMS + RECEIVE_SMS both say "read SMS").
    seen, uniq = set(), []
    for t in can_do:
        if t not in seen:
            seen.add(t)
            uniq.append(t)
    return hits, uniq


def score_apk(r: ApkReport, vt: VtReport | None) -> ApkVerdict:
    hits, can_do = apk_rules(r)
    unavailable = [] if vt is not None else ["virustotal"]
    vt_dict = vt.as_dict() if vt else None

    if vt and vt.found and vt.malicious >= 3:
        label = f" ({vt.threat_label})" if vt.threat_label else ""
        reasons = [f"{vt.malicious} of {vt.engines} antivirus engines on VirusTotal flag this file as malware{label}."]
        reasons += [h.reason for h in sorted(hits, key=lambda h: h.weight, reverse=True)[:2]]
        return ApkVerdict(verdict="dangerous", score=100, reasons=reasons, can_do=can_do,
                          virustotal=vt_dict, checks_unavailable=unavailable, sha256=r.sha256.lower())
    if vt and vt.found and vt.malicious > 0:
        hits.append(RuleHit("vt_some", 30, f"{vt.malicious} antivirus engine(s) on VirusTotal flag this file."))
    elif vt and not vt.found:
        hits.append(RuleHit("vt_unknown", 5, "VirusTotal has never seen this file: it is new or rare."))

    vt_clean = bool(vt and vt.found and vt.malicious == 0 and vt.engines)
    if vt_clean:
        # A known file no engine flags: permissions alone are normal for real apps (Flipkart reads SMS for OTPs,
        # Duolingo uses Accessibility), so together they count at most 25 and cannot make it Suspicious.
        # Scam patterns (OTP stealer, fake brand, lure name, wrong signature) keep full weight.
        room, capped = CLEAN_CAPABILITY_CAP, []
        for h in sorted((h for h in hits if h.code.startswith(CAPABILITY_CODES)), key=lambda h: h.weight, reverse=True):
            capped.append(RuleHit(h.code, min(h.weight, room), h.reason))
            room -= capped[-1].weight
        hits = [h for h in hits if not h.code.startswith(CAPABILITY_CODES)] + capped

    total = min(100, sum(h.weight for h in hits))
    hits.sort(key=lambda h: h.weight, reverse=True)
    reasons = [h.reason for h in hits[:3]] or ["No risky permissions or warning signs found."]
    if vt_clean:
        reasons.append(f"None of {vt.engines} antivirus engines on VirusTotal flag it.")
    return ApkVerdict(verdict=verdict_for(total), score=total, reasons=reasons, can_do=can_do,
                      virustotal=vt_dict, checks_unavailable=unavailable, sha256=r.sha256.lower())


class ApkChecker:
    def __init__(self, db: ThreatDB, vt: VirusTotalClient, ttl_found_s: int = 7 * 86400, ttl_unknown_s: int = 86400):
        self.db = db
        self.vt = vt
        self.ttl_found_s = ttl_found_s
        self.ttl_unknown_s = ttl_unknown_s

    async def check(self, r: ApkReport) -> ApkVerdict:
        sha = r.sha256.lower()
        vt: VtReport | None = None
        if (cached := self.db.get_vt(sha)) is not None:
            cached.pop("engines", None)
            vt = VtReport(**cached)
        else:
            vt = await self.vt.lookup(sha)
            if vt is not None:
                self.db.put_vt(sha, vt.as_dict(), self.ttl_found_s if vt.found else self.ttl_unknown_s)
        return score_apk(r, vt)
