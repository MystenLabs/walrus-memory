"""Multi-writer public metadata resolution for renewal exercise funding."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STATE_ROOT = ROOT / '.grok' / 'renewal-testnet'


def _tool():
    import orchestrate as tool
    return tool


def writers_from_file(path):
    tool = _tool()
    data = tool.load_json(path)
    if not isinstance(data, list) or not data:
        raise tool.Failure('writers file must be a JSON array with at least one writer.')
    writers = []
    for item in data:
        if not isinstance(item, dict):
            raise tool.Failure('Each writers file entry must be an object.')
        writer = tool.operator_from_values(item.get('fundingAlias'), item.get('fundingPublicKey'))
        if item.get('fundingAddress') and item['fundingAddress'] != writer['fundingAddress']:
            raise tool.Failure('Writer fundingAddress does not match fundingPublicKey.')
        writers.append(writer)
    return writers


def writers_fingerprint(writers):
    tool = _tool()
    canonical = [tool.operator_from_values(w['fundingAlias'], w['fundingPublicKey']) for w in writers]
    payload = json.dumps(canonical, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(payload.encode()).hexdigest()


def resolve_writers(args):
    tool = _tool()
    file = getattr(args, 'writers_file', None)
    if file:
        return writers_from_file(Path(file))
    aliases = getattr(args, 'funding_aliases', None) or []
    keys = getattr(args, 'funding_public_keys', None) or []
    if aliases or keys:
        if len(aliases) != len(keys) or not aliases:
            raise tool.Failure('Repeat --funding-alias and --funding-public-key the same number of times.')
        return [tool.operator_from_values(a, k) for a, k in zip(aliases, keys)]
    alias = getattr(args, 'funding_alias', None)
    public_key = getattr(args, 'funding_public_key', None)
    if (alias is None) != (public_key is None):
        raise tool.Failure('Provide --funding-alias and --funding-public-key together.')
    if alias is not None:
        return [tool.operator_from_values(alias, public_key)]
    saved = STATE_ROOT / 'writers.json'
    if saved.is_file():
        try:
            return writers_from_file(saved)
        except (tool.Failure, OSError, ValueError, KeyError):
            raise tool.Failure('Invalid local writers.json; replace with --writers-file or explicit flags.') from None
    operator = STATE_ROOT / 'operator.json'
    if operator.is_file():
        try:
            data = tool.load_json(operator)
            return [tool.operator_from_values(data.get('fundingAlias'), data.get('fundingPublicKey'))]
        except (tool.Failure, OSError, ValueError, KeyError):
            raise tool.Failure('Invalid local operator.json; provide writer flags.') from None
    raise tool.Failure('Live runs require --writers-file JSON or repeated --funding-alias/--funding-public-key pairs.')


def persist_writers(writers):
    _tool().atomic_json(STATE_ROOT / 'writers.json', writers)


def bind_writers(state, writers):
    fingerprint = writers_fingerprint(writers)
    expected = state.get('writersFingerprint') or state.get('operatorFingerprint')
    if expected and expected != fingerprint:
        raise RuntimeError('BIND_WRITER_MISMATCH')