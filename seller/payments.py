"""Crypto payment detection via public chain APIs (no keys, no custody).

Coins: LTC, BTC, ETH, TRX, USDT_TRC20, USDT_ERC20.
- BTC: mempool.space address txs (+ blockcypher fallback)
- LTC: litecoinspace.org (mempool fork) address txs (+ blockcypher)
- TRX / USDT_TRC20: TronGrid account transactions
- ETH / USDT_ERC20: Blockscout (eth.blockscout.com) address API
Price: CoinGecko simple/price, Binance ticker fallback. USD->coin at
order creation, locked for the order window. Each order gets a
UNIQUE amount (tiny per-order offset) so an incoming payment maps to
exactly one order; txids are recorded once (anti-replay in store).
Buyer may also paste a TXID — verified against the same APIs.
"""
from decimal import Decimal, ROUND_UP

import requests

COINS = {
    "LTC": {"label": "Litecoin (LTC)", "gecko": "litecoin",
            "binance": "LTCUSDT", "decimals": 8, "tag_unit": "0.000001"},
    "BTC": {"label": "Bitcoin (BTC)", "gecko": "bitcoin",
            "binance": "BTCUSDT", "decimals": 8, "tag_unit": "0.00000001"},
    "ETH": {"label": "Ethereum (ETH)", "gecko": "ethereum",
            "binance": "ETHUSDT", "decimals": 8, "tag_unit": "0.000001"},
    "TRX": {"label": "Tron (TRX)", "gecko": "tron",
            "binance": "TRXUSDT", "decimals": 6, "tag_unit": "0.0001"},
    "USDT_TRC20": {"label": "USDT (TRC20)", "gecko": "tether",
                   "binance": None, "decimals": 6,
                   "tag_unit": "0.0001"},
    "USDT_ERC20": {"label": "USDT (ERC20)", "gecko": "tether",
                   "binance": None, "decimals": 6,
                   "tag_unit": "0.0001"},
}
USDT_ERC20_CONTRACT = "0xdAC17F958D2ee523a2206206994597C13D831ec7"
USDT_TRC20_CONTRACT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"

UA = {"User-Agent": "crunchy-seller-bot/1.0"}


def _get_json(url, params=None, timeout=20):
    resp = requests.get(url, params=params, headers=UA, timeout=timeout)
    resp.raise_for_status()
    return resp.json()


# ------------------------------------------------------------- price
def usd_price(coin, get_json=_get_json):
    """USD per 1 coin as Decimal. USDT pinned near 1 via CoinGecko,
    fallback exactly 1."""
    meta = COINS[coin]
    try:
        data = get_json(
            "https://api.coingecko.com/api/v3/simple/price",
            {"ids": meta["gecko"], "vs_currencies": "usd"})
        price = Decimal(str(data[meta["gecko"]]["usd"]))
        if price > 0:
            return price
    except Exception:
        pass
    if meta["binance"]:
        data = get_json("https://api.binance.com/api/v3/ticker/price",
                        {"symbol": meta["binance"]})
        return Decimal(str(data["price"]))
    return Decimal("1")


def quote(coin, usd_cents, order_id, get_json=_get_json):
    """(coin_amount Decimal unique-tagged, rate Decimal).

    Base amount rounded UP to coin decimals, plus order_id tag units
    so no two open orders share an amount."""
    rate = usd_price(coin, get_json=get_json)
    meta = COINS[coin]
    usd = Decimal(usd_cents) / Decimal(100)
    quantum = Decimal(1).scaleb(-meta["decimals"])
    base = (usd / rate).quantize(quantum, rounding=ROUND_UP)
    amount = base + Decimal(meta["tag_unit"]) * Decimal(order_id % 10000)
    return amount, rate


def amount_matches(received, expected):
    """EXACT payment gate: received must cover the full unique
    amount. Underpayment NEVER matches (no delivery, no partial
    delivery for partial payment). Overpay is accepted."""
    return Decimal(str(received)) >= Decimal(str(expected))


def find_underpayment(coin, address, expected_amount, since_ts=0,
                      get_json=_get_json):
    """A likely underpayment for this order: incoming tx since the
    order, at least half the expected amount but below it.
    Returns (txid, amount, remaining) or None."""
    expected = Decimal(str(expected_amount))
    best = None
    for txid, amount, ts in incoming(coin, address, get_json):
        if ts and since_ts and ts < since_ts - 900:
            continue
        if expected / 2 <= amount < expected:
            if best is None or amount > best[1]:
                best = (txid, amount, expected - amount)
    return best


# ------------------------------------------------- chain: BTC / LTC
def _utxo_incoming(coin, address, get_json):
    """[(txid, Decimal amount, timestamp)] incoming to address."""
    out = []
    if coin == "BTC":
        url = "https://mempool.space/api/address/%s/txs" % address
    else:
        url = "https://litecoinspace.org/api/address/%s/txs" % address
    try:
        txs = get_json(url)
        for tx in txs or []:
            total = Decimal(0)
            for vout in tx.get("vout") or []:
                if vout.get("scriptpubkey_address") == address:
                    total += Decimal(vout.get("value") or 0)
            if total > 0:
                ts = (tx.get("status") or {}).get("block_time") or 0
                out.append((tx.get("txid"), total / Decimal(10 ** 8), ts))
        return out
    except Exception:
        pass
    # BlockCypher fallback
    net = "btc" if coin == "BTC" else "ltc"
    data = get_json("https://api.blockcypher.com/v1/%s/main/addrs/%s"
                    % (net, address))
    for ref in data.get("txrefs") or []:
        if (ref.get("value") or 0) > 0 and not ref.get("spent"):
            out.append((ref.get("tx_hash"),
                        Decimal(ref["value"]) / Decimal(10 ** 8), 0))
    for ref in data.get("unconfirmed_txrefs") or []:
        if (ref.get("value") or 0) > 0:
            out.append((ref.get("tx_hash"),
                        Decimal(ref["value"]) / Decimal(10 ** 8), 0))
    return out


def _utxo_tx(coin, address, txid, get_json):
    for tid, amount, _ts in _utxo_incoming(coin, address, get_json):
        if tid == txid:
            return amount
    return None


# ------------------------------------------------- chain: TRON
def _tron_incoming(coin, address, get_json):
    out = []
    if coin == "USDT_TRC20":
        data = get_json(
            "https://api.trongrid.io/v1/accounts/%s/transactions/trc20"
            % address,
            {"limit": 50, "only_to": "true",
             "contract_address": USDT_TRC20_CONTRACT})
        for tx in data.get("data") or []:
            if tx.get("to") == address:
                out.append((tx.get("transaction_id"),
                            Decimal(tx.get("value") or 0)
                            / Decimal(10 ** 6),
                            (tx.get("block_timestamp") or 0) // 1000))
    else:  # TRX native
        data = get_json(
            "https://api.trongrid.io/v1/accounts/%s/transactions"
            % address, {"limit": 50, "only_to": "true"})
        for tx in data.get("data") or []:
            for contract in (tx.get("raw_data") or {}).get(
                    "contract") or []:
                val = (contract.get("parameter") or {}).get("value") or {}
                # TronGrid returns base58 in newer payloads, hex in old
                if val.get("to_address") in (address,):
                    out.append((tx.get("txID"),
                                Decimal(val.get("amount") or 0)
                                / Decimal(10 ** 6),
                                (tx.get("block_timestamp") or 0) // 1000))
    return out


# ------------------------------------------------- chain: ETH
def _eth_incoming(coin, address, get_json):
    out = []
    base = "https://eth.blockscout.com/api/v2/addresses/%s" % address
    if coin == "USDT_ERC20":
        data = get_json(base + "/token-transfers",
                        {"type": "ERC-20", "filter": "to"})
        for item in data.get("items") or []:
            token = item.get("token") or {}
            if (token.get("address") or "").lower() != \
                    USDT_ERC20_CONTRACT.lower():
                continue
            to = (item.get("to") or {}).get("hash") or ""
            if to.lower() != address.lower():
                continue
            total = item.get("total") or {}
            decimals = int(total.get("decimals") or 6)
            out.append((item.get("transaction_hash"),
                        Decimal(total.get("value") or 0)
                        / Decimal(10 ** decimals), 0))
    else:
        data = get_json(base + "/transactions", {"filter": "to"})
        for item in data.get("items") or []:
            to = (item.get("to") or {}).get("hash") or ""
            if to.lower() != address.lower():
                continue
            out.append((item.get("hash"),
                        Decimal(item.get("value") or 0)
                        / Decimal(10 ** 18), 0))
    return out


def incoming(coin, address, get_json=_get_json):
    if coin in ("BTC", "LTC"):
        return _utxo_incoming(coin, address, get_json)
    if coin in ("TRX", "USDT_TRC20"):
        return _tron_incoming(coin, address, get_json)
    return _eth_incoming(coin, address, get_json)


def find_payment(coin, address, expected_amount, since_ts=0,
                 get_json=_get_json):
    """Return (txid, amount) of first incoming tx covering the unique
    expected amount, not older than since_ts (when ts known)."""
    expected = Decimal(str(expected_amount))
    candidates = []
    for txid, amount, ts in incoming(coin, address, get_json):
        if ts and since_ts and ts < since_ts - 900:
            continue
        if amount_matches(amount, expected):
            return txid, amount
        if amount > 0:
            candidates.append((txid, amount))
    # Exact top-up pair: underpayment + remaining == expected
    # exactly. Anything less in total never delivers.
    for i, (txid1, amount1) in enumerate(candidates):
        for txid2, amount2 in candidates[i + 1:]:
            if amount1 + amount2 == expected:
                return "%s+%s" % (txid1, txid2), expected
    return None


def verify_txid(coin, address, txid, expected_amount,
                get_json=_get_json):
    """Buyer-pasted TXID fallback: True amount if tx pays address
    at least the expected unique amount, else None."""
    txid = (txid or "").strip()
    for tid, amount, _ts in incoming(coin, address, get_json):
        if tid and tid.lower() == txid.lower():
            return amount if amount_matches(amount,
                                            expected_amount) else None
    return None


EXPLORERS = {
    "BTC": "https://mempool.space/tx/%s",
    "LTC": "https://litecoinspace.org/tx/%s",
    "ETH": "https://etherscan.io/tx/%s",
    "USDT_ERC20": "https://etherscan.io/tx/%s",
    "TRX": "https://tronscan.org/#/transaction/%s",
    "USDT_TRC20": "https://tronscan.org/#/transaction/%s",
}


def explorer_url(coin, txid):
    """Block-explorer link for a txid, or None (balance/manual)."""
    txid = (txid or "").strip()
    template = EXPLORERS.get(coin)
    if not template or not txid or txid in ("balance", "manual"):
        return None
    return template % txid.split("+")[0]


def tx_confirmations(coin, txid, get_json=_get_json):
    """Best-effort confirmation count, None when the public API
    does not report it. Never raises (admin-notification only)."""
    txid = (txid or "").strip().split("+")[0]
    if not txid or txid in ("balance", "manual"):
        return None
    try:
        if coin in ("BTC", "LTC"):
            base = ("https://mempool.space" if coin == "BTC"
                    else "https://litecoinspace.org")
            status = (get_json("%s/api/tx/%s" % (base, txid))
                      or {}).get("status") or {}
            if not status.get("confirmed"):
                return 0
            height = status.get("block_height")
            tip = get_json("%s/api/blocks/tip/height" % base)
            if height and isinstance(tip, int):
                return max(1, tip - int(height) + 1)
            return 1
        if coin in ("ETH", "USDT_ERC20"):
            data = get_json(
                "https://eth.blockscout.com/api/v2/transactions/%s"
                % txid) or {}
            conf = data.get("confirmations")
            return int(conf) if conf is not None else None
    except Exception:
        return None
    return None  # TronGrid does not report a count here


def check_txid(coin, address, txid, expected_amount,
               get_json=_get_json):
    """(status, amount, remaining): 'exact' | 'underpaid' |
    'not_found'. Underpaid never delivers; remaining is exact."""
    txid = (txid or "").strip()
    expected = Decimal(str(expected_amount))
    for tid, amount, _ts in incoming(coin, address, get_json):
        if tid and tid.lower() == txid.lower():
            if amount_matches(amount, expected):
                return "exact", amount, Decimal(0)
            return "underpaid", amount, expected - amount
    return "not_found", None, expected
