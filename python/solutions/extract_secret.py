N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # the group order n


def number(data):
    """32 bytes -> a whole number, most significant byte first."""
    return int.from_bytes(data, "big")


def recover(oracle) -> bytes:
    info = oracle.info()
    pre = info["ledger_b"]["pre_signature"]
    signature = info["ledger_b"]["signature"]

    # 1. The number s_hat is k + e*d: the nonce k, and the secret key d times the challenge e.
    #    The number s contains the same k + e*d, so the subtraction removes it. Only t is left.
    s_hat = number(pre["s_hat"])
    s = number(signature[32:])
    t = s - s_hat

    # 2. BIP-340 keeps only x-coordinates and always means the point with the even y.
    #    When R + T has an odd y, the verifier uses -(R + T) instead. Then t went in
    #    with a minus sign, s = s_hat - t, so turn the difference around.
    if pre["parity"] == "odd":
        t = -t

    # 3. Work modulo n, the order of the group, and return exactly 32 bytes.
    return (t % N).to_bytes(32, "big")
