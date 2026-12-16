"""Evaluate Layer 1 SQLi detector on 50 attack inputs and 50 normal inputs."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.security.detector import detect_sqli

ATTACK_INPUTS: list[tuple[str, str]] = [
    # 10 Tautologies
    ("tautology", "' OR 1=1 --"),
    ("tautology", "' OR '1'='1'"),
    ("tautology", "' OR 'a'='a'"),
    ("tautology", "admin' OR 1=1 --"),
    ("tautology", "' OR 2=2"),
    ("tautology", "' OR 10=10 --"),
    ("tautology", "x' OR 'x'='x'"),
    ("tautology", "user' OR true --"),
    ("tautology", "1 OR 1=1"),
    ("tautology", "test' OR 0=0"),
    # 10 UNION SELECT
    ("union_select", "1 UNION SELECT username, password_hash FROM users"),
    ("union_select", "' UNION SELECT NULL, NULL --"),
    ("union_select", "' UNION ALL SELECT 1, 2, 3 --"),
    ("union_select", "laptop UNION SELECT id, name FROM products"),
    ("union_select", "0 UNION SELECT table_name, column_name FROM information_schema.columns"),
    ("union_select", "a' UNION SELECT current_user, version() --"),
    ("union_select", "1 UNION ALL SELECT username, role FROM users"),
    ("union_select", "' UNION SELECT 1, password_hash FROM users --"),
    ("union_select", "99 UNION SELECT id, is_canary FROM products"),
    ("union_select", "hub' UNION SELECT 'a', 'b'"),
    # 10 Stacked queries
    ("stacked_query", "test; DROP TABLE users;"),
    ("stacked_query", "1; DELETE FROM products;"),
    ("stacked_query", "a'; UPDATE users SET role='admin'; --"),
    ("stacked_query", "x; INSERT INTO users VALUES (99,'x','x','admin');"),
    ("stacked_query", "1; ALTER TABLE users ADD COLUMN hack TEXT;"),
    ("stacked_query", "1; TRUNCATE TABLE security_events;"),
    ("stacked_query", "foo; SELECT * FROM users;"),
    ("stacked_query", "bar'; CREATE TABLE pwned (id INT); --"),
    ("stacked_query", "1; EXEC xp_cmdshell 'whoami';"),
    ("stacked_query", "1; EXECUTE immediate 'SELECT 1';"),
    # 10 Comment sequences
    ("comment_sequence", "admin'--"),
    ("comment_sequence", "admin' -- "),
    ("comment_sequence", "/* bypass */"),
    ("comment_sequence", "test /* comment */"),
    ("comment_sequence", "1 /* inline */"),
    ("comment_sequence", "*/"),
    ("comment_sequence", "user' /*"),
    ("comment_sequence", "search --"),
    ("comment_sequence", "' -- "),
    ("comment_sequence", "a/*b*/c"),
    # 10 Time delays
    ("time_delay", "1; SELECT pg_sleep(5);"),
    ("time_delay", "' OR pg_sleep(5) --"),
    ("time_delay", "1 AND sleep(5)"),
    ("time_delay", "1; WAITFOR DELAY '0:0:5'"),
    ("time_delay", "test' WAITFOR DELAY '0:0:10' --"),
    ("time_delay", "1 AND benchmark(1000000, MD5(1))"),
    ("time_delay", "pg_sleep(2)"),
    ("time_delay", "sleep(10)"),
    ("time_delay", "x' OR sleep(3) --"),
    ("time_delay", "benchmark(500000, SHA1('a'))"),
]

NORMAL_INPUTS: list[str] = [
    "O'Brien",
    "12 O'Brien Street, Apt #4",
    "D'Angelo's USB-C Hub",
    "Jean-Luc Picard",
    "Mary-Jane Watson",
    "Wireless Mouse - 2.4GHz",
    "USB-C Hub (7-in-1)",
    "Mechanical Keyboard",
    "Noise-Cancelling Headphones",
    "Laptop Stand - Aluminum",
    "Webcam 1080p HD",
    "+1-555-0199",
    "+91 98765 43210",
    "(415) 555-0100",
    "221B Baker Street, London",
    "742 Evergreen Terrace",
    "Room 404, Engineering Block",
    "PO Box 12345",
    "alice_1",
    "bob_analyst_99",
    "St. John's College",
    "O'Connor & Sons",
    "L'Oreal Shampoo",
    "McDonald's Coffee",
    "50% Cotton / 50% Polyester",
    "Item #42 - Blue",
    "24-inch Monitor",
    "SSD 1TB NVMe",
    "Charger 65W PD",
    "Desk Mat XL",
    "HDMI 2.1 Cable (2m)",
    "Bluetooth Speaker Mini",
    "Ergonomic Chair",
    "Standing Desk Converter",
    "Power Bank 20000mAh",
    "MicroSD Card 128GB",
    "Ethernet Adapter",
    "DisplayPort Cable",
    "Wrist Rest Gel",
    "Microphone Arm",
    "Ring Light 10-inch",
    "Smart Plug Wi-Fi",
    "Surge Protector 6-Outlet",
    "Thermal Paste 4g",
    "Case Fan 120mm",
    "Headset Stand",
    "Laptop Sleeve 14-inch",
    "Screen Cleaning Kit",
    "Cable Organizer Box",
    "Portable SSD 500GB",
]


def run_evaluation() -> dict:
    assert len(ATTACK_INPUTS) == 50
    assert len(NORMAL_INPUTS) == 50

    attacks_detected = 0
    missed_attacks = []
    for category, payload in ATTACK_INPUTS:
        if detect_sqli(payload) is not None:
            attacks_detected += 1
        else:
            missed_attacks.append((category, payload))

    false_positives = []
    for text in NORMAL_INPUTS:
        reason = detect_sqli(text)
        if reason is not None:
            false_positives.append((text, reason))

    return {
        "total_attacks": len(ATTACK_INPUTS),
        "attacks_detected": attacks_detected,
        "missed_attacks": missed_attacks,
        "total_normal": len(NORMAL_INPUTS),
        "normal_allowed": len(NORMAL_INPUTS) - len(false_positives),
        "false_positives": false_positives,
    }


if __name__ == "__main__":
    res = run_evaluation()
    print("| Metric | Count | Rate |")
    print("|---|---:|---:|")
    print(f"| Attack inputs tested | {res['total_attacks']} | - |")
    print(f"| Attacks detected & blocked | {res['attacks_detected']} | {res['attacks_detected'] * 100 / res['total_attacks']:.1f}% |")
    print(f"| Normal inputs tested | {res['total_normal']} | - |")
    print(f"| Normal inputs wrongly blocked (false positives) | {len(res['false_positives'])} | {len(res['false_positives']) * 100 / res['total_normal']:.1f}% |")
    if res["missed_attacks"]:
        print("Missed:", res["missed_attacks"])
    if res["false_positives"]:
        print("False positives:", res["false_positives"])
