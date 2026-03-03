#!/usr/bin/env python3
"""Mail checker: sintaxis + DNS MX/A + verificación SMTP (Gmail/Hotmail)."""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import re
import smtplib
import socket
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable

EMAIL_RE = re.compile(
    r"^(?=.{1,254}$)(?=.{1,64}@)[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)

PROVIDER_DOMAINS = {
    "gmail": {"gmail.com", "googlemail.com"},
    "hotmail": {
        "hotmail.com",
        "hotmail.es",
        "outlook.com",
        "outlook.es",
        "live.com",
        "msn.com",
    },
}


@dataclass(slots=True)
class CheckResult:
    email: str
    is_valid: bool
    reason: str
    mx_hosts: list[str]
    smtp_status: str
    smtp_code: int
    smtp_message: str
    latency_ms: int


class RateLimiter:
    def __init__(self, rate_per_minute: int):
        if rate_per_minute <= 0:
            raise ValueError("rate_per_minute debe ser mayor a 0")
        self.rate_per_minute = rate_per_minute
        self.events: list[float] = []
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        while True:
            async with self._lock:
                now = time.monotonic()
                start = now - 60
                self.events = [t for t in self.events if t >= start]
                if len(self.events) < self.rate_per_minute:
                    self.events.append(now)
                    return
                wait_for = 60 - (now - self.events[0])
            await asyncio.sleep(max(wait_for, 0.001))


def parse_nslookup_mx(text: str) -> list[str]:
    mx_hosts: list[str] = []
    for line in text.splitlines():
        low = line.lower()
        if "mail exchanger" in low and "=" in line:
            host = line.split("=", 1)[1].strip().rstrip(".")
            if host:
                mx_hosts.append(host)

    if not mx_hosts:
        for line in text.splitlines():
            low = line.lower()
            if "mail exchanger" in low:
                right = line.split("mail exchanger", 1)[-1]
                if "=" in right:
                    host = right.split("=", 1)[1].strip().rstrip(".")
                    if host:
                        mx_hosts.append(host)

    return sorted(set(mx_hosts))


async def query_mx_nslookup(domain: str, timeout: float) -> list[str]:
    proc = await asyncio.create_subprocess_exec(
        "nslookup",
        "-type=mx",
        domain,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        return []

    text = (stdout + b"\n" + stderr).decode("utf-8", errors="ignore")
    if proc.returncode != 0 and "mail exchanger" not in text.lower():
        return []
    return parse_nslookup_mx(text)


async def has_a_record(domain: str) -> bool:
    try:
        await asyncio.to_thread(socket.getaddrinfo, domain, None, proto=socket.IPPROTO_TCP)
        return True
    except socket.gaierror:
        return False


def provider_matches(email: str, provider: str) -> bool:
    if provider == "all":
        return True
    domain = email.split("@", 1)[1].lower()
    return domain in PROVIDER_DOMAINS[provider]


def smtp_probe_sync(mx_host: str, recipient: str, timeout: float) -> tuple[str, int, str]:
    """Retorna (status, code, message). status: exists|not_exists|unknown."""
    try:
        with smtplib.SMTP(mx_host, 25, timeout=timeout) as smtp:
            smtp.ehlo_or_helo_if_needed()
            smtp.mail("probe@localhost")
            code, msg = smtp.rcpt(recipient)
            text = (msg or b"").decode("utf-8", errors="ignore") if isinstance(msg, bytes) else str(msg)
            if code in (250, 251):
                return ("exists", int(code), text)
            if code in (550, 551, 553):
                return ("not_exists", int(code), text)
            return ("unknown", int(code), text)
    except Exception as exc:
        return ("unknown", 0, str(exc))


async def smtp_probe(mx_hosts: list[str], recipient: str, timeout: float) -> tuple[str, int, str]:
    if not mx_hosts:
        return ("unknown", 0, "no_mx_hosts")

    for host in mx_hosts[:2]:
        status, code, msg = await asyncio.to_thread(smtp_probe_sync, host, recipient, timeout)
        if status != "unknown":
            return (status, code, msg)
    return ("unknown", 0, "smtp_probe_inconclusive")


class MailChecker:
    def __init__(
        self,
        rate_per_minute: int,
        concurrency: int,
        dns_timeout: float = 3.0,
        smtp_timeout: float = 6.0,
        provider: str = "all",
    ):
        self.limiter = RateLimiter(rate_per_minute)
        self.semaphore = asyncio.Semaphore(concurrency)
        self.dns_timeout = dns_timeout
        self.smtp_timeout = smtp_timeout
        self.provider = provider

    async def check(self, email: str) -> CheckResult:
        clean_email = email.strip().lower()
        started = time.perf_counter()

        if not clean_email:
            return CheckResult(email=email, is_valid=False, reason="empty", mx_hosts=[], smtp_status="unknown", smtp_code=0, smtp_message="empty", latency_ms=0)

        if not EMAIL_RE.match(clean_email):
            return CheckResult(
                email=clean_email,
                is_valid=False,
                reason="invalid_syntax",
                mx_hosts=[],
                smtp_status="unknown",
                smtp_code=0,
                smtp_message="invalid_syntax",
                latency_ms=int((time.perf_counter() - started) * 1000),
            )

        if not provider_matches(clean_email, self.provider):
            return CheckResult(
                email=clean_email,
                is_valid=False,
                reason=f"provider_mismatch_{self.provider}",
                mx_hosts=[],
                smtp_status="unknown",
                smtp_code=0,
                smtp_message="provider_mismatch",
                latency_ms=int((time.perf_counter() - started) * 1000),
            )

        domain = clean_email.split("@", 1)[1]

        async with self.semaphore:
            await self.limiter.acquire()
            mx_hosts = await query_mx_nslookup(domain, timeout=self.dns_timeout)
            if not mx_hosts and not await has_a_record(domain):
                return CheckResult(
                    email=clean_email,
                    is_valid=False,
                    reason="dns_no_mx_no_a",
                    mx_hosts=[],
                    smtp_status="unknown",
                    smtp_code=0,
                    smtp_message="dns_no_mx_no_a",
                    latency_ms=int((time.perf_counter() - started) * 1000),
                )

            smtp_status, smtp_code, smtp_message = await smtp_probe(mx_hosts, clean_email, self.smtp_timeout)

            if smtp_status == "exists":
                reason = "smtp_rcpt_ok"
                is_valid = True
            elif smtp_status == "not_exists":
                reason = "smtp_rcpt_rejected"
                is_valid = False
            else:
                reason = "smtp_inconclusive"
                is_valid = False

        return CheckResult(
            email=clean_email,
            is_valid=is_valid,
            reason=reason,
            mx_hosts=mx_hosts,
            smtp_status=smtp_status,
            smtp_code=smtp_code,
            smtp_message=smtp_message,
            latency_ms=int((time.perf_counter() - started) * 1000),
        )


async def run_check(emails: Iterable[str], checker: MailChecker) -> list[CheckResult]:
    tasks = [asyncio.create_task(checker.check(email)) for email in emails]
    return await asyncio.gather(*tasks)


def load_emails(path: Path) -> list[str]:
    with path.open("r", encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip()]


def save_json(results: list[CheckResult], output: Path) -> None:
    payload = [asdict(r) for r in results]
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def save_csv(results: list[CheckResult], output: Path) -> None:
    with output.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "email",
                "is_valid",
                "reason",
                "mx_hosts",
                "smtp_status",
                "smtp_code",
                "smtp_message",
                "latency_ms",
            ],
        )
        writer.writeheader()
        for row in results:
            data = asdict(row)
            data["mx_hosts"] = ";".join(row.mx_hosts)
            writer.writerow(data)


def choose_provider_interactive() -> str:
    print("Selecciona proveedor a validar:")
    print("1) Gmail")
    print("2) Hotmail/Outlook")
    print("3) Todos")
    while True:
        choice = input("Opción [1-3]: ").strip()
        if choice == "1":
            return "gmail"
        if choice == "2":
            return "hotmail"
        if choice == "3":
            return "all"
        print("Opción inválida.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validador asíncrono Gmail/Hotmail con validación SMTP RCPT."
    )
    parser.add_argument("input", type=Path, help="Archivo .txt con 1 email por línea")
    parser.add_argument("--output", type=Path, default=Path("results.json"), help="Archivo de salida")
    parser.add_argument("--format", choices=["json", "csv"], default="json", help="Formato de salida")
    parser.add_argument("--provider", choices=["gmail", "hotmail", "all"], help="Proveedor a validar")
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="Muestra menú para seleccionar proveedor (gmail/hotmail/all)",
    )
    parser.add_argument("--rate-per-minute", type=int, default=1000, help="Límite máximo de checks por minuto")
    parser.add_argument("--concurrency", type=int, default=80, help="Número de checks concurrentes")
    parser.add_argument("--dns-timeout", type=float, default=3.0, help="Timeout DNS por consulta")
    parser.add_argument("--smtp-timeout", type=float, default=6.0, help="Timeout SMTP por consulta")
    return parser


def print_summary(results: list[CheckResult], started: float, provider: str) -> None:
    total = len(results)
    valids = sum(1 for r in results if r.is_valid)
    invalids = total - valids
    elapsed = max(time.perf_counter() - started, 0.001)
    rpm = total / elapsed * 60
    print("=== Resumen ===")
    print(f"Proveedor: {provider}")
    print(f"Total: {total}")
    print(f"Válidos (RCPT OK): {valids}")
    print(f"No válidos/inconclusos: {invalids}")
    print(f"Tiempo: {elapsed:.2f}s")
    print(f"Ritmo aproximado: {rpm:.1f} checks/min")


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    provider = args.provider or "all"
    if args.interactive:
        provider = choose_provider_interactive()

    emails = load_emails(args.input)
    if not emails:
        raise SystemExit("No se encontraron correos en el archivo de entrada")

    checker = MailChecker(
        rate_per_minute=args.rate_per_minute,
        concurrency=args.concurrency,
        dns_timeout=args.dns_timeout,
        smtp_timeout=args.smtp_timeout,
        provider=provider,
    )

    started = time.perf_counter()
    results = asyncio.run(run_check(emails, checker))

    if args.format == "json":
        save_json(results, args.output)
    else:
        save_csv(results, args.output)

    print_summary(results, started, provider)
    print(f"Resultados guardados en: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
