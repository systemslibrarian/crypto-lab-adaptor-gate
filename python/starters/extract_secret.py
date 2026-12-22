N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # the group order n


def number(data):
    """32 bytes -> a whole number, most significant byte first."""
    return int.from_bytes(data, "big")


def recover(oracle) -> bytes:
    info = oracle.info()
    pre = info["ledger_b"]["pre_signature"]    # what you, Bob, sent to Alice
    signature = info["ledger_b"]["signature"]  # what Alice published: x(R + T), then s

    s_hat = number(pre["s_hat"])     # the number in your pre-signature
    s = number(signature[32:])       # the number in the completed signature
    parity = pre["parity"]           # "even" or "odd": the y-coordinate of R + T
    print("s_hat =", s_hat)
    print("s     =", s)
    print("R + T has an", parity, "y")

    # TODO: Alice put her secret t into s_hat to get s. Work out t from s_hat and s.
    # All arithmetic is modulo N. Python's % N always gives a number from 0 to N - 1.
    # For now this returns s itself, which is not the secret.
    t = s
    return t.to_bytes(32, "big")
