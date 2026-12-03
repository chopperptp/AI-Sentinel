"""
Attack Log Simulator สำหรับทดสอบ AI Sentinel
เขียน Log จำลอง (ทั้ง Log ปกติ, SSH Brute-Force, Web 403 Scan และ SQL Injection)
ต่อท้ายไฟล์ dummy_auth.log แบบปลอดภัยบน Windows (UTF-8, เปิด-ปิดไฟล์ทีละบรรทัด)
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from datetime import datetime
from pathlib import Path

from dotenv import load_dotenv

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def current_syslog_ts() -> str:
    return datetime.now().strftime("%b %d %H:%M:%S")


def current_web_ts() -> str:
    return datetime.now().strftime("%d/%b/%Y:%H:%M:%S +0700")


def build_scenarios(scenario: str) -> list[tuple[str, str]]:
    """สร้างชุด Log จำลองตามประเภทที่เลือก"""
    ts = current_syslog_ts()
    web_ts = current_web_ts()

    benign_logs = [
        (
            "Benign SSH Login",
            f"{ts} prod-server sshd[2410]: Accepted publickey for devops from 192.168.1.20 port 51234 ssh2",
        ),
        (
            "Benign Web Request",
            f'192.168.1.25 - - [{web_ts}] "GET /api/health HTTP/1.1" 200 18 "-" "Mozilla/5.0"',
        ),
    ]

    ssh_logs = [
        (
            "SSH Invalid User",
            f"{ts} prod-server sshd[4821]: Invalid user admin from 185.220.101.45 port 49812",
        ),
        (
            "SSH Failed Password #1",
            f"{ts} prod-server sshd[4822]: Failed password for root from 185.220.101.45 port 49814 ssh2",
        ),
        (
            "SSH Brute-Force Escalation",
            f"{ts} prod-server sshd[4823]: error: maximum authentication attempts exceeded for root from 185.220.101.45 port 49816 ssh2 [preauth]",
        ),
    ]

    web_logs = [
        (
            "Web 403 Sensitive File Scan",
            f'103.45.67.89 - - [{web_ts}] "GET /.env HTTP/1.1" 403 548 "-" "python-requests/2.31.0"',
        ),
        (
            "Web 403 Path Traversal",
            f'103.45.67.89 - - [{web_ts}] "GET /static/../../../../etc/passwd HTTP/1.1" 403 548 "-" "curl/8.4.0"',
        ),
        (
            "Web 403 SQL Injection",
            f'45.155.205.233 - - [{web_ts}] "GET /api/users?id=1\' UNION SELECT username,password FROM users-- HTTP/1.1" 403 548 "-" "sqlmap/1.8"',
        ),
    ]

    if scenario == "benign":
        return benign_logs
    if scenario == "ssh":
        return ssh_logs
    if scenario == "web":
        return web_logs

    # ค่าเริ่มต้น (all): ผสมทั้ง Log ปกติและการโจมตีเพื่อให้เห็นการทำงานของ Filter + AI ชัดเจน
    return [
        benign_logs[0],
        ssh_logs[0],
        ssh_logs[2],
        web_logs[0],
        web_logs[2],
    ]


def append_log_line(log_path: Path, line: str) -> None:
    """เขียน Log 1 บรรทัดแบบ UTF-8 แล้วปิดไฟล์ทันที เพื่อไม่ให้ lock ไฟล์บน Windows"""
    with log_path.open("a", encoding="utf-8", newline="\n") as file_obj:
        file_obj.write(line + "\n")
        file_obj.flush()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="จำลองการเขียน Log การโจมตีเข้าไฟล์ dummy_auth.log เพื่อทดสอบ AI Sentinel"
    )
    parser.add_argument(
        "--scenario",
        choices=["all", "ssh", "web", "benign"],
        default="all",
        help="เลือกรูปแบบการจำลอง (ค่าเริ่มต้น: all)",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=2.0,
        help="หน่วงเวลาระหว่างแต่ละบรรทัด Log เป็นวินาที (ค่าเริ่มต้น: 2.0)",
    )
    parser.add_argument(
        "--log",
        dest="log_file",
        default=None,
        help="พาธของไฟล์ Log ปลายทาง (ค่าเริ่มต้นอ่านจาก LOG_FILE_PATH ใน .env หรือ dummy_auth.log)",
    )
    return parser.parse_args()


def main() -> None:
    load_dotenv()
    args = parse_args()

    log_file = args.log_file or os.getenv("LOG_FILE_PATH", "dummy_auth.log").strip() or "dummy_auth.log"
    log_path = Path(log_file)
    events = build_scenarios(args.scenario)

    print(f"🎯 เริ่มจำลองเหตุการณ์ (scenario={args.scenario}) -> {log_path.resolve()}")
    print(f"   จำนวน {len(events)} รายการ | หน่วงเวลา {args.delay} วินาทีต่อรายการ\n")

    for idx, (label, log_line) in enumerate(events, start=1):
        append_log_line(log_path, log_line)
        print(f"[{idx}/{len(events)}] เขียน Log [{label}]:")
        print(f"    {log_line}")
        if idx < len(events):
            time.sleep(args.delay)

    print("\n✅ จำลองการเขียน Log เสร็จสมบูรณ์! ตรวจสอบผลลัพธ์ในหน้าต่างของ AI Sentinel ได้เลย")


if __name__ == "__main__":
    main()
