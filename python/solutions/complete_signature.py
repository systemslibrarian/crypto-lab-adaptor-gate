N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # the group order n


def number(data):
    """32 bytes -> a whole number, most significant byte first."""
    return int.from_bytes(data, "big")


def sign_of(pre):
    """+1 when R + T has an even y, -1 when it has an odd y."""
    return 1 if pre["parity"] == "even" else -1


def recover(oracle) -> bytes:
    info = oracle.info()
    pre_b = info["ledger_b"]["pre_signature"]
    signature_b = info["ledger_b"]["signature"]
    pre_a = info["ledger_a"]["pre_signature"]

    # 1. On ledger B, s = s_hat + t or s = s_hat - t. The sign follows R + T of ledger B.
    t = sign_of(pre_b) * (number(signature_b[32:]) - number(pre_b["s_hat"])) % N

    # 2. The same t completes Alice's pre-signature. Its R is another point,
    #    so it has its own R + T and its own sign.
    s = (number(pre_a["s_hat"]) + sign_of(pre_a) * t) % N

    # 3. A BIP-340 signature is x(R + T), then s.
    return pre_a["sum_x"] + s.to_bytes(32, "big")
