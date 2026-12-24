"""Exact classic PCAP seconds in the parser, integer nanoseconds for ISO comparisons."""
from datetime import datetime, timezone
from decimal import Decimal
import re

NS = 1_000_000_000
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def packet_seconds(packet, nano):
    # Scapy's EDecimal preserves the epoch value but may drop trailing zeroes.
    return Decimal(packet.time).quantize(Decimal('1e-9' if nano else '1e-6'))


def iso_ns(stamp, digits=9):
    seconds, fraction = divmod(stamp, NS)
    prefix = datetime.fromtimestamp(seconds, timezone.utc).strftime('%Y-%m-%dT%H:%M:%S')
    if not digits:
        return prefix + '+00:00'
    return prefix + '.' + f'{fraction:09d}'[:digits] + '+00:00'


def utc(value):
    if isinstance(value, Decimal):
        return iso_ns(int(value * NS), -value.as_tuple().exponent)
    # Existing callers may supply numeric records outside PCAP parsing.
    return datetime.fromtimestamp(value, timezone.utc).isoformat()


def epoch_ns(value):
    if isinstance(value, datetime):
        date = value
        fraction = date.microsecond * 1000
    else:
        match = re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)', value)
        if not match:
            raise ValueError('Expected ISO timestamp with timezone and at most nine fractional digits')
        whole, digits, zone = match.groups()
        date = datetime.fromisoformat(whole + zone.replace('Z', '+00:00'))
        fraction = int((digits or '').ljust(9, '0'))
    if date.tzinfo is None:
        raise ValueError('Input timestamps must include timezone information')
    delta = date.replace(microsecond=0) - EPOCH
    return (delta.days * 86400 + delta.seconds) * NS + fraction


def canonical(value):
    """Normalize the timezone without adding digits to whole seconds."""
    if value is None:
        return None
    if isinstance(value, datetime):
        value = value.isoformat()
    return iso_ns(epoch_ns(value), fraction_digits(value))


def fraction_digits(value):
    fraction = re.search(r'\.(\d+)', value)
    return len(fraction[1]) if fraction else 0
