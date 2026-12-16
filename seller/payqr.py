"""Payment QR codes per coin/order.

URI schemes (amount included where the coin supports it):
- BTC  bitcoin:<addr>?amount=<btc>
- LTC  litecoin:<addr>?amount=<ltc>
- ETH  ethereum:<addr>?value=<wei>
- TRX  tron:<addr>?amount=<trx>
- USDT-TRC20  tron:<addr>?amount=<usdt>&contract=<trc20 contract>
- USDT-ERC20  EIP-681 ethereum:<contract>/transfer?address=<addr>
              &uint256=<amount x 10^6>
QR PNG rendered with qrcode+PIL (available in the bot venv).
"""
import io
from decimal import Decimal, InvalidOperation

USDT_ERC20_CONTRACT = "0xdAC17F958D2ee523a2206206994597C13D831ec7"
USDT_TRC20_CONTRACT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"


def _dec(amount):
    try:
        return Decimal(str(amount))
    except (InvalidOperation, ValueError):
        return Decimal("0")


def payment_uri(coin, address, amount, order_id=None):
    addr = str(address or "").strip()
    amt = _dec(amount)
    amt_s = format(amt.normalize(), "f") if amt else "0"
    label = ("&label=NexaOrder%s" % order_id) if order_id else ""
    if coin == "BTC":
        return "bitcoin:%s?amount=%s%s" % (addr, amt_s, label)
    if coin == "LTC":
        return "litecoin:%s?amount=%s%s" % (addr, amt_s, label)
    if coin == "ETH":
        wei = int(amt * (Decimal(10) ** 18))
        return "ethereum:%s?value=%d" % (addr, wei)
    if coin == "TRX":
        return "tron:%s?amount=%s" % (addr, amt_s)
    if coin == "USDT_TRC20":
        return ("tron:%s?amount=%s&contract=%s"
                % (addr, amt_s, USDT_TRC20_CONTRACT))
    if coin == "USDT_ERC20":
        units = int(amt * (Decimal(10) ** 6))
        return ("ethereum:%s/transfer?address=%s&uint256=%d"
                % (USDT_ERC20_CONTRACT, addr, units))
    return addr


def qr_png_bytes(uri, box_size=10, border=2):
    """PNG bytes of a QR code for `uri` (dark on white, scannable
    from a phone camera pointed at another screen)."""
    import qrcode
    qr = qrcode.QRCode(
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=box_size, border=border)
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#111111", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
