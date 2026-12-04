"""Live-database cohort planning, skip reasons, and rough cost/time estimates."""
import re
from urllib.parse import urlparse

SKIP_TOMBSTONE = 'tombstoned'
SKIP_DELETE_TRACKING = 'delete_blobs_tracking'
SKIP_EXPIRED = 'expired'
SKIP_MISSING_OBJECT = 'missing_object'
SKIP_UNAVAILABLE = 'unavailable'
SKIP_LEASE_DESYNC = 'lease_desync'
SKIP_OPT_OUT = 'opted_out'
SKIP_NO_ACCOUNT = 'no_account'


def parse_database_host(database_url):
    parsed = urlparse(database_url)
    if parsed.scheme not in ('postgres', 'postgresql'):
        raise ValueError('DATABASE_URL must be a postgres URL.')
    return parsed.hostname or ''


def production_memwal_host_refused(hostname, allow_production, network):
    """Return an error message when a production-looking host is used without opt-in."""
    if allow_production:
        return None
    host = (hostname or '').lower()
    if not host:
        return None
    production_db = 'neon.tech' in host and re.search(r'memwal|memory|prod', host)
    mainnet_db = network == 'mainnet' or ('mainnet' in host and 'memwal' in host)
    if production_db or mainnet_db:
        return ('Database host %r looks like production memwal data; pass --allow-production to continue.'
                % hostname)
    return None


def classify_skip(entry, *, tombstoned, delete_tracked, opted_out, object_resolved, expired):
    if tombstoned:
        return SKIP_TOMBSTONE
    if delete_tracked:
        return SKIP_DELETE_TRACKING
    if opted_out:
        return SKIP_OPT_OUT
    if expired:
        return SKIP_EXPIRED
    if object_resolved is False:
        return SKIP_MISSING_OBJECT
    if not entry.get('account_id'):
        return SKIP_NO_ACCOUNT
    return None


def rough_cost_estimate(count, total_ciphertext_bytes, renewal_epochs, unit_prices=None):
    prices = unit_prices or {}
    sui_per_item = float(prices.get('suiMistPerRenew', 25_000_000))
    wal_per_byte_epoch = float(prices.get('walFrostPerByteEpoch', 0))
    avg_bytes = total_ciphertext_bytes / count if count else 0
    wal_items = wal_per_byte_epoch * avg_bytes * renewal_epochs * count
    sui_total = sui_per_item * count
    return {
        'eligibleCount': count,
        'avgCiphertextBytes': int(avg_bytes),
        'renewalEpochs': renewal_epochs,
        'estimatedSuiMist': int(sui_total),
        'estimatedWalFrost': int(wal_items),
        'unitPrices': prices,
        'note': 'Rough planning estimate; exact fees come from the cost audit after migration.',
    }


def rough_eta_minutes(count, workers, writer_count, items_per_min_per_wallet=None):
    rate = items_per_min_per_wallet or 4.0
    effective = max(1, workers) * max(1, writer_count) * rate
    minutes = count / effective if effective else None
    return {
        'workers': workers,
        'writerCount': writer_count,
        'itemsPerMinuteHeuristic': effective,
        'estimatedMinutes': round(minutes, 1) if minutes is not None else None,
    }