#!/usr/bin/env python3
"""
NexaPay table-driven incident lookup.
Run: python nexapay_incident_lookup.py
"""
INCIDENTS = {
    "I-01": {
        "description": "Sniffing unencrypted café Wi-Fi traffic",
        "class": "PASSIVE",
        "attack": "Traffic sniffing / disclosure of message contents",
        "goal": "Confidentiality",
        "service": "Data confidentiality",
    },
    "I-02": {
        "description": "Beneficiary account number altered in transit",
        "class": "ACTIVE",
        "attack": "Message modification / man-in-the-middle tampering",
        "goal": "Integrity",
        "service": "Data integrity",
    },
    "I-03": {
        "description": "Fake login page harvesting credentials",
        "class": "ACTIVE",
        "attack": "Phishing / masquerade",
        "goal": "Authentication and confidentiality",
        "service": "Authentication; access control",
    },
    "I-04": {
        "description": "Ransomware encrypting ledger servers",
        "class": "ACTIVE",
        "attack": "Ransomware / malware / denial of service",
        "goal": "Availability and integrity",
        "service": "Availability; data integrity",
    },
    "I-05": {
        "description": "Re-submission of a captured payment request",
        "class": "ACTIVE",
        "attack": "Replay attack",
        "goal": "Integrity and transaction authenticity",
        "service": "Data integrity; authentication",
    },
    "I-06": {
        "description": "Support employee reads records outside their role",
        "class": "ACTIVE*",
        "attack": "Insider misuse / privilege abuse",
        "goal": "Confidentiality and access-control accountability",
        "service": "Access control; data confidentiality",
    },
    "I-07": {
        "description": "A user accessed a payment record (context not supplied)",
        "class": "AMBIGUOUS — needs context",
        "attack": "Unspecified suspicious access",
        "goal": "Cannot determine",
        "service": "Cannot determine",
        "note": "Check role, purpose, approval, session and audit evidence. Legitimate authorised access is not an attack; out-of-role access is active insider misuse."
    },
}

def lookup(tag):
    """Return a copy of the mapping or a safe unknown-tag response."""
    item = INCIDENTS.get(tag.upper())
    if item is None:
        return {"tag": tag, "class": "UNKNOWN", "attack": "Unknown incident tag",
                "goal": "Not determined", "service": "Not determined"}
    return {"tag": tag, **item}

def main():
    print("NexaPay incident lookup")
    print("=" * 80)
    for tag in ("I-01", "I-02", "I-03", "I-04", "I-05", "I-06", "I-07", "I-99"):
        result = lookup(tag)
        print(f"\n{result['tag']}: {result.get('description', '')}")
        print(f"  Class   : {result['class']}")
        print(f"  Attack  : {result['attack']}")
        print(f"  Goal    : {result['goal']}")
        print(f"  Service : {result['service']}")
        if "note" in result:
            print(f"  Note    : {result['note']}")

if __name__ == "__main__":
    main()
